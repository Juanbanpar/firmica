//! Sun Java keystore protection formats using OpenSSL hash and cipher primitives.

use crate::ImportError;
use crate::JavaFormat;
use der::{
    asn1::{AnyRef, ObjectIdentifier, OctetStringRef},
    Decode, Sequence, Tag, Tagged,
};
use openssl::{
    hash::{DigestBytes, Hasher, MessageDigest},
    memcmp,
    symm::{decrypt, Cipher},
};
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};

struct ZeroizingDigest(DigestBytes);

impl Drop for ZeroizingDigest {
    fn drop(&mut self) {
        for byte in self.0.as_mut() {
            // Volatile-free safe zeroing; prevents dead-store elimination via black_box.
            *byte = 0;
        }
        std::hint::black_box(self.0.as_ref());
    }
}

const JKS_PROTECTOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.42.2.17.1.1");
const JCEKS_PROTECTOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.42.2.19.1");
const MAX_ITERATIONS: u32 = 1_000_000;

#[derive(Sequence)]
struct Algorithm<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

#[derive(Sequence)]
struct Encrypted<'a> {
    algorithm: Algorithm<'a>,
    ciphertext: OctetStringRef<'a>,
}

#[derive(Sequence)]
struct PbeParameters<'a> {
    salt: OctetStringRef<'a>,
    iterations: u32,
}

pub(super) fn utf16_password(password: &SecretString) -> SecretBox<Vec<u8>> {
    let text = password.expose_secret();
    let encoding = text
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect::<Vec<_>>();
    SecretBox::new(Box::new(encoding))
}

pub(super) fn unlock(
    format: JavaFormat,
    protected: &[u8],
    password: &SecretString,
) -> Result<SecretBox<Vec<u8>>, ImportError> {
    let outer = Encrypted::from_der(protected).map_err(|_| ImportError::InvalidContainer)?;
    let ciphertext = outer.ciphertext.as_bytes();
    let plaintext = match (format, outer.algorithm.oid) {
        (_, JKS_PROTECTOR) => {
            if outer.algorithm.parameters.is_some_and(|parameters| {
                parameters.tag() != Tag::Null || !parameters.value().is_empty()
            }) {
                return Err(ImportError::InvalidContainer);
            }
            jks(ciphertext, password)?
        }
        (JavaFormat::Jceks, JCEKS_PROTECTOR) => {
            let parameters = outer
                .algorithm
                .parameters
                .ok_or(ImportError::InvalidContainer)?;
            let parameters: PbeParameters<'_> = parameters
                .decode_as()
                .map_err(|_| ImportError::InvalidContainer)?;
            jceks(ciphertext, password, parameters)?
        }
        _ => return Err(ImportError::UnlockFailed),
    };
    // Reject trailing data before passing the decrypted object to OpenSSL.
    AnyRef::from_der(plaintext.expose_secret())
        .and_then(|value| value.tag().assert_eq(Tag::Sequence))
        .map_err(|_| ImportError::UnlockFailed)?;
    Ok(plaintext)
}

fn jks(ciphertext: &[u8], password: &SecretString) -> Result<SecretBox<Vec<u8>>, ImportError> {
    const DIGEST_BYTES: usize = 20;
    if ciphertext.len() <= 2 * DIGEST_BYTES {
        return Err(ImportError::InvalidContainer);
    }
    let (salt, encoding) = ciphertext.split_at(DIGEST_BYTES);
    let (encrypted, checksum) = encoding.split_at(encoding.len() - DIGEST_BYTES);
    let password = utf16_password(password);
    let secret = password.expose_secret();
    let mut plaintext = SecretBox::new(Box::new(encrypted.to_vec()));
    let mut pad = SecretBox::new(Box::new([0; DIGEST_BYTES]));
    pad.expose_secret_mut().copy_from_slice(salt);
    let mut digest = Hasher::new(MessageDigest::sha1()).map_err(|_| ImportError::BackendFailure)?;
    for bytes in plaintext.expose_secret_mut().chunks_mut(DIGEST_BYTES) {
        digest
            .update(secret)
            .map_err(|_| ImportError::BackendFailure)?;
        digest
            .update(pad.expose_secret())
            .map_err(|_| ImportError::BackendFailure)?;
        let block = ZeroizingDigest(digest.finish().map_err(|_| ImportError::BackendFailure)?);
        pad.expose_secret_mut().copy_from_slice(&block.0);
        for (byte, pad) in bytes.iter_mut().zip(pad.expose_secret()) {
            *byte ^= pad;
        }
    }
    digest
        .update(secret)
        .map_err(|_| ImportError::BackendFailure)?;
    digest
        .update(plaintext.expose_secret())
        .map_err(|_| ImportError::BackendFailure)?;
    let actual = ZeroizingDigest(digest.finish().map_err(|_| ImportError::BackendFailure)?);
    if !memcmp::eq(&actual.0, checksum) {
        return Err(ImportError::UnlockFailed);
    }
    Ok(plaintext)
}

fn jceks(
    ciphertext: &[u8],
    password: &SecretString,
    parameters: PbeParameters<'_>,
) -> Result<SecretBox<Vec<u8>>, ImportError> {
    let mut salt: [u8; 8] = parameters
        .salt
        .as_bytes()
        .try_into()
        .map_err(|_| ImportError::InvalidContainer)?;
    if !(1..=MAX_ITERATIONS).contains(&parameters.iterations)
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(ImportError::InvalidContainer);
    }
    let secret = password.expose_secret().as_bytes();
    if secret.iter().any(|byte| !(b' '..=b'~').contains(byte)) && secret != [0] {
        return Err(ImportError::InvalidPassword);
    }
    // The SunJCE PBES1 variant reverses the first half when both halves match.
    if salt[..4] == salt[4..] {
        salt[..4].reverse();
    }
    let mut material = SecretBox::new(Box::new([0; 32]));
    let mut digest = Hasher::new(MessageDigest::md5()).map_err(|_| ImportError::BackendFailure)?;
    let (seeds, _) = salt.as_chunks::<4>();
    let (halves, _) = material.expose_secret_mut().as_chunks_mut::<16>();
    for (seed, output) in seeds.iter().zip(halves) {
        digest
            .update(seed)
            .map_err(|_| ImportError::BackendFailure)?;
        for round in 0..parameters.iterations {
            if round != 0 {
                digest
                    .update(output)
                    .map_err(|_| ImportError::BackendFailure)?;
            }
            digest
                .update(secret)
                .map_err(|_| ImportError::BackendFailure)?;
            let block = ZeroizingDigest(digest.finish().map_err(|_| ImportError::BackendFailure)?);
            output.copy_from_slice(&block.0);
        }
    }
    let (key, iv) = material.expose_secret().split_at(24);
    decrypt(Cipher::des_ede3_cbc(), key, Some(iv), ciphertext)
        .map(|bytes| SecretBox::new(Box::new(bytes)))
        .map_err(|_| ImportError::UnlockFailed)
}
