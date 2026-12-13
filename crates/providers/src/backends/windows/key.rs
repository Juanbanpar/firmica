use super::store::Context;
use crate::Error;
use firmica_signing::SignatureAlgorithm;
use std::ptr;
use windows_sys::Win32::Security::Cryptography::{
    CryptAcquireCertificatePrivateKey, CryptCreateHash, CryptDestroyHash, CryptReleaseContext,
    CryptSetHashParam, CryptSignHashW, NCryptFreeObject, NCryptSignHash, AT_KEYEXCHANGE,
    AT_SIGNATURE, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_PSS_PADDING_INFO, BCRYPT_SHA256_ALGORITHM,
    BCRYPT_SHA384_ALGORITHM, BCRYPT_SHA512_ALGORITHM, CALG_SHA_256, CALG_SHA_384, CALG_SHA_512,
    CERT_NCRYPT_KEY_SPEC, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, CRYPT_ACQUIRE_COMPARE_KEY_FLAG,
    CRYPT_ACQUIRE_NO_HEALING, HP_HASHVAL, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PAD_PSS_FLAG,
};

pub(super) fn sign(
    context: &Context,
    algorithm: SignatureAlgorithm,
    digest: &[u8],
    width: usize,
    cng: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<u8>, Error> {
    if cancelled() {
        return Err(Error::Backend);
    }
    let key = Key::acquire(context)?;
    let result = match (key.spec, cng) {
        _ if cancelled() => Err(Error::Backend),
        (CERT_NCRYPT_KEY_SPEC, true) => key.sign_cng(algorithm, digest, width),
        (AT_SIGNATURE | AT_KEYEXCHANGE, false) if algorithm.is_rsa() && !algorithm.is_rsa_pss() => {
            key.sign_csp(algorithm, digest, width, cancelled)
        }
        _ => Err(Error::StaleIdentity),
    };
    key.close()?;
    result
}

struct Key {
    handle: usize,
    spec: u32,
    owned: bool,
}

impl Key {
    fn acquire(context: &Context) -> Result<Self, Error> {
        let (mut handle, mut spec, mut owned) = (0, 0, 0);
        // SAFETY: context is retained until this key is released. Only this signing
        // call may invoke native authorization UI. No cache or store repair is requested.
        let result = unsafe {
            CryptAcquireCertificatePrivateKey(
                context.as_ptr(),
                CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG
                    | CRYPT_ACQUIRE_COMPARE_KEY_FLAG
                    | CRYPT_ACQUIRE_NO_HEALING,
                ptr::null(),
                &mut handle,
                &mut spec,
                &mut owned,
            )
        };
        if result == 0 || handle == 0 {
            return Err(Error::Backend);
        }
        Ok(Self {
            handle,
            spec,
            owned: owned != 0,
        })
    }

    fn sign_cng(
        &self,
        algorithm: SignatureAlgorithm,
        digest: &[u8],
        width: usize,
    ) -> Result<Vec<u8>, Error> {
        let hash_id = match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha256 | SignatureAlgorithm::RsaPssSha256 => {
                BCRYPT_SHA256_ALGORITHM
            }
            SignatureAlgorithm::RsaPkcs1v15Sha384 | SignatureAlgorithm::RsaPssSha384 => {
                BCRYPT_SHA384_ALGORITHM
            }
            SignatureAlgorithm::RsaPkcs1v15Sha512 | SignatureAlgorithm::RsaPssSha512 => {
                BCRYPT_SHA512_ALGORITHM
            }
            SignatureAlgorithm::EcdsaP256Sha256
            | SignatureAlgorithm::EcdsaP384Sha384
            | SignatureAlgorithm::EcdsaP521Sha512 => ptr::null(),
            SignatureAlgorithm::Ed25519 => return Err(Error::Backend),
        };
        let pkcs1_padding = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: hash_id };
        let pss_padding = BCRYPT_PSS_PADDING_INFO {
            pszAlgId: hash_id,
            cbSalt: algorithm.digest().digest_len() as u32,
        };
        let (parameters, flags) = if algorithm.is_rsa_pss() {
            (ptr::from_ref(&pss_padding).cast(), NCRYPT_PAD_PSS_FLAG)
        } else if algorithm.is_rsa() {
            (ptr::from_ref(&pkcs1_padding).cast(), NCRYPT_PAD_PKCS1_FLAG)
        } else {
            (ptr::null(), 0)
        };
        let mut bytes = vec![0; width];
        let mut length = 0;
        // SAFETY: the CNG handle is live. The digest, output and optional padding
        // structure remain valid and the supplied lengths match their buffers.
        let status = unsafe {
            NCryptSignHash(
                self.handle,
                parameters,
                digest.as_ptr(),
                digest.len() as u32,
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                &mut length,
                flags,
            )
        };
        if status != 0 || length as usize != width {
            return Err(Error::Backend);
        }
        if let Some(coord_len) = algorithm.ecdsa_coord_len() {
            return firmica_certificates::ecdsa_fixed_to_der(&bytes, coord_len)
                .map_err(|_| Error::Backend);
        }
        Ok(bytes)
    }

    fn sign_csp(
        &self,
        algorithm: SignatureAlgorithm,
        digest: &[u8],
        width: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, Error> {
        let hash_alg = match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha256 => CALG_SHA_256,
            SignatureAlgorithm::RsaPkcs1v15Sha384 => CALG_SHA_384,
            SignatureAlgorithm::RsaPkcs1v15Sha512 => CALG_SHA_512,
            _ => return Err(Error::Backend),
        };
        let mut hash = 0;
        // SAFETY: this is the live legacy provider handle returned by CryptoAPI.
        if unsafe { CryptCreateHash(self.handle, hash_alg, 0, 0, &mut hash) } == 0 {
            return Err(Error::Backend);
        }
        let hash = Hash(hash);
        let mut bytes = vec![0; width];
        let mut length = bytes.len() as u32;
        // SAFETY: HP_HASHVAL expects the exact digest length matching hash_alg. The
        // signing output and length remain writable for the duration of the call.
        let signed = unsafe {
            CryptSetHashParam(hash.0, HP_HASHVAL, digest.as_ptr(), 0) != 0
                && !cancelled()
                && CryptSignHashW(
                    hash.0,
                    self.spec,
                    ptr::null(),
                    0,
                    bytes.as_mut_ptr(),
                    &mut length,
                ) != 0
        };
        hash.close()?;
        if !signed || length as usize != width {
            return Err(Error::Backend);
        }
        // CryptoAPI returns Microsoft CSP RSA signatures in little-endian order.
        bytes.reverse();
        Ok(bytes)
    }

    fn close(mut self) -> Result<(), Error> {
        if self.release() {
            Ok(())
        } else {
            Err(Error::Cleanup)
        }
    }

    fn release(&mut self) -> bool {
        if !std::mem::take(&mut self.owned) {
            return true;
        }
        // SAFETY: only caller-owned handles are released, using the corresponding API.
        unsafe {
            if self.spec == CERT_NCRYPT_KEY_SPEC {
                NCryptFreeObject(self.handle) == 0
            } else {
                CryptReleaseContext(self.handle, 0) != 0
            }
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        self.release();
    }
}

struct Hash(usize);

impl Hash {
    fn close(mut self) -> Result<(), Error> {
        let handle = std::mem::take(&mut self.0);
        // SAFETY: this hash handle belongs to this call and has not been closed.
        if unsafe { CryptDestroyHash(handle) } == 0 {
            return Err(Error::Cleanup);
        }
        Ok(())
    }
}

impl Drop for Hash {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: release the still-owned hash on an early return.
            unsafe { CryptDestroyHash(self.0) };
        }
    }
}
