use super::{
    des_legacy, Fields, MobileError, MAX_INLINE_BASE64_BYTES, MAX_RETRIEVAL_BYTES, MAX_URI_BYTES,
};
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
pub(super) const MAX_XML_BYTES: usize =
    MAX_INLINE_BASE64_BYTES + crate::envelope::MAX_PROPERTIES_BASE64_BYTES + MAX_URI_BYTES;

#[derive(PartialEq, Eq)]
pub(super) struct Cipher {
    key: Zeroizing<[u8; 32]>,
    iv: [u8; 16],
    legacy_des: Option<Zeroizing<[u8; 8]>>,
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
        // AutoScript includes the legacy 8-digit DES key alongside its mandatory AES-256
        // parameters so the very first indirect retrieval in a session can be decrypted
        // before the client upgrades AutoScript to AES-256-CBC on the first response.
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
        let legacy_des = config.legacy.map(|value| {
            let mut key = Zeroizing::new([0u8; 8]);
            key.copy_from_slice(value.as_bytes());
            key
        });
        let key_bytes = Zeroizing::new(decode(config.key)?);
        let mut key = Zeroizing::new([0; 32]);
        if key_bytes.len() != key.len() {
            return Err(MobileError::Cipher);
        }
        key.copy_from_slice(&key_bytes);
        let iv = decode(config.iv)?
            .try_into()
            .map_err(|_| MobileError::Cipher)?;
        Ok(Self {
            key,
            iv,
            legacy_des,
        })
    }

    pub(super) fn decrypt(&self, body: &[u8]) -> Result<Zeroizing<Vec<u8>>, MobileError> {
        if body.len() > MAX_RETRIEVAL_BYTES + 4 {
            return Err(MobileError::Invalid);
        }
        let encoded = std::str::from_utf8(body).map_err(|_| MobileError::Cipher)?;
        let encoded = encoded
            .strip_suffix("\r\n")
            .or_else(|| encoded.strip_suffix('\n'))
            .unwrap_or(encoded);
        if let Some((pad_str, b64)) = encoded.split_once('.') {
            return self.decrypt_legacy_des(pad_str, b64);
        }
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

    fn decrypt_legacy_des(
        &self,
        pad_str: &str,
        b64: &str,
    ) -> Result<Zeroizing<Vec<u8>>, MobileError> {
        let Some(des_key) = &self.legacy_des else {
            return Err(MobileError::Cipher);
        };
        if pad_str.len() != 1 || b64.len() > MAX_RETRIEVAL_BYTES {
            return Err(MobileError::Cipher);
        }
        let pad_byte = pad_str.as_bytes()[0];
        if !(b'0'..=b'7').contains(&pad_byte) {
            return Err(MobileError::Cipher);
        }
        let pad = usize::from(pad_byte - b'0');
        let mut bytes = Zeroizing::new(decode(b64)?);
        if bytes.is_empty() || bytes.len() % 8 != 0 || bytes.len() > MAX_XML_BYTES + 8 {
            return Err(MobileError::Cipher);
        }
        des_legacy::decrypt_ecb_in_place(&mut bytes, des_key);
        if pad > bytes.len() || !bytes[bytes.len() - pad..].iter().all(|&b| b == 0) {
            return Err(MobileError::Cipher);
        }
        let length = bytes.len() - pad;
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
