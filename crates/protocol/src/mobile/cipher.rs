use super::{Fields, MobileError, MAX_INLINE_BASE64_BYTES, MAX_RETRIEVAL_BYTES, MAX_URI_BYTES};
use aes::Aes256;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE},
    Engine,
};
use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use serde::Deserialize;
use zeroize::Zeroizing;

// The indirect request is encrypted XML containing a single Base64 document.
// Allow both decoded metadata and bounded XML markup within the same limit.
pub(super) const MAX_XML_BYTES: usize = MAX_INLINE_BASE64_BYTES + MAX_URI_BYTES;

#[derive(PartialEq, Eq)]
pub(super) struct Cipher {
    key: Zeroizing<[u8; 32]>,
    iv: [u8; 16],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration<'a> {
    algo: &'a str,
    key: &'a str,
    iv: &'a str,
    #[serde(rename = "legDes")]
    legacy: Option<&'a str>,
}

impl Cipher {
    pub(super) fn take(fields: &mut Fields) -> Result<Self, MobileError> {
        let legacy = fields.remove("key").map(Zeroizing::new);
        let encoded = Zeroizing::new(fields.remove("cipher").ok_or(MobileError::Cipher)?);
        if encoded.len() > 512 {
            return Err(MobileError::Cipher);
        }
        let json = Zeroizing::new(decode(&encoded)?);
        let config: Configuration<'_> =
            serde_json::from_slice(&json).map_err(|_| MobileError::Cipher)?;
        // AutoScript includes the legacy key beside its AES parameters.
        // Check consistency when both are present, then discard it.
        if config.algo != "AES"
            || legacy
                .as_deref()
                .is_some_and(|value| Some(value.as_str()) != config.legacy)
            || config
                .legacy
                .is_some_and(|value| value.len() != 8 || !value.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(MobileError::Cipher);
        }
        let key_bytes = Zeroizing::new(decode(config.key)?);
        let mut key = Zeroizing::new([0; 32]);
        if key_bytes.len() != key.len() {
            return Err(MobileError::Cipher);
        }
        key.copy_from_slice(&key_bytes);
        let iv = decode(config.iv)?
            .try_into()
            .map_err(|_| MobileError::Cipher)?;
        Ok(Self { key, iv })
    }

    pub(super) fn decrypt(&self, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, MobileError> {
        if body.len() > MAX_RETRIEVAL_BYTES + 2 {
            return Err(MobileError::Invalid);
        }
        let encoded = std::str::from_utf8(body).map_err(|_| MobileError::Cipher)?;
        let encoded = encoded
            .strip_suffix("\r\n")
            .or_else(|| encoded.strip_suffix('\n'))
            .unwrap_or(encoded);
        if encoded.len() > MAX_RETRIEVAL_BYTES {
            return Err(MobileError::Invalid);
        }
        let mut bytes = Zeroizing::new(decode(encoded)?);
        let length = cbc::Decryptor::<Aes256>::new((&*self.key).into(), (&self.iv).into())
            .decrypt_padded::<Pkcs7>(&mut bytes)
            .map_err(|_| MobileError::Cipher)?
            .len();
        if length > MAX_XML_BYTES {
            return Err(MobileError::Invalid);
        }
        bytes.truncate(length);
        Ok(bytes)
    }

    pub(super) fn encrypt(&self, bytes: &[u8]) -> String {
        let ciphertext = cbc::Encryptor::<Aes256>::new((&*self.key).into(), (&self.iv).into())
            .encrypt_padded_vec::<Pkcs7>(bytes);
        URL_SAFE.encode(ciphertext)
    }
}

fn decode(value: &str) -> Result<Vec<u8>, MobileError> {
    URL_SAFE
        .decode(value)
        .or_else(|_| STANDARD.decode(value))
        .map_err(|_| MobileError::Cipher)
}
