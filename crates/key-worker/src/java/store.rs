use super::protection;
use crate::{
    keystore::{MAX_ALIAS_BYTES, MAX_ENTRIES},
    JavaCertificate, JavaFormat,
};
use firmica_certificates::{signature_algorithm, CertificateError, SoftwareKey};
use firmica_signing::{
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES},
    CertificateIdentity, SignatureAlgorithm,
};
use openssl::{
    hash::{Hasher, MessageDigest},
    memcmp,
    x509::X509,
};
use secrecy::{ExposeSecret, SecretString};
use std::collections::HashSet;

const MAX_PROTECTED_KEY_BYTES: usize = 64 * 1024;
const INTEGRITY_BYTES: usize = 20;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], CertificateError> {
        let (value, rest) = self
            .0
            .split_at_checked(count)
            .ok_or(CertificateError::InvalidContainer)?;
        self.0 = rest;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, CertificateError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn count(&mut self, maximum: usize) -> Result<usize, CertificateError> {
        let count = self.u32()? as usize;
        if count > maximum {
            return Err(CertificateError::InvalidContainer);
        }
        Ok(count)
    }

    fn block(&mut self, maximum: usize) -> Result<&'a [u8], CertificateError> {
        let count = self.count(maximum)?;
        if count == 0 {
            return Err(CertificateError::InvalidContainer);
        }
        self.take(count)
    }

    fn utf(&mut self, maximum: usize) -> Result<String, CertificateError> {
        let length = usize::from(u16::from_be_bytes(self.take(2)?.try_into().unwrap()));
        if length > maximum {
            return Err(CertificateError::InvalidContainer);
        }
        let encoded = self.take(length)?;
        let value =
            cesu8::from_java_cesu8(encoded).map_err(|_| CertificateError::InvalidContainer)?;
        if cesu8::to_java_cesu8(&value) != encoded {
            return Err(CertificateError::InvalidContainer);
        }
        Ok(value.into_owned())
    }

    fn certificate(&mut self, version: u32) -> Result<(&'a [u8], X509), CertificateError> {
        if version == 2 && !matches!(self.utf(16)?.as_str(), "X.509" | "X509") {
            return Err(CertificateError::InvalidContainer);
        }
        let encoding = self.block(MAX_CERTIFICATE_BYTES)?;
        let certificate =
            X509::from_der(encoding).map_err(|_| CertificateError::InvalidContainer)?;
        if certificate
            .to_der()
            .map_err(|_| CertificateError::InvalidContainer)?
            != encoding
        {
            return Err(CertificateError::InvalidContainer);
        }
        Ok((encoding, certificate))
    }
}

pub(crate) struct Store<'a> {
    pub format: JavaFormat,
    entries: Vec<Entry<'a>>,
}

struct Entry<'a> {
    alias: String,
    chain: Vec<&'a [u8]>,
    protected: Option<&'a [u8]>,
    algorithm: Option<SignatureAlgorithm>,
}

fn integrity(
    body: &[u8],
    password: &SecretString,
) -> Result<openssl::hash::DigestBytes, CertificateError> {
    let secret = protection::utf16_password(password);
    let mut digest =
        Hasher::new(MessageDigest::sha1()).map_err(|_| CertificateError::BackendFailure)?;
    digest
        .update(secret.expose_secret())
        .map_err(|_| CertificateError::BackendFailure)?;
    digest
        .update(b"Mighty Aphrodite")
        .map_err(|_| CertificateError::BackendFailure)?;
    digest
        .update(body)
        .map_err(|_| CertificateError::BackendFailure)?;
    digest
        .finish()
        .map_err(|_| CertificateError::BackendFailure)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn accepts_body(body: &[u8]) -> bool {
    if body.len() > 64 * 1024 {
        return false;
    }
    let password = SecretString::from("synthetic");
    let Ok(digest) = integrity(body, &password) else {
        return false;
    };
    let mut store = Vec::with_capacity(body.len() + INTEGRITY_BYTES);
    store.extend_from_slice(body);
    store.extend_from_slice(&digest);
    Store::parse(&store, &password).is_ok()
}

impl<'a> Store<'a> {
    pub fn parse(bytes: &'a [u8], password: &SecretString) -> Result<Self, CertificateError> {
        let split = bytes
            .len()
            .checked_sub(INTEGRITY_BYTES)
            .ok_or(CertificateError::InvalidContainer)?;
        let (body, trailer) = bytes.split_at(split);
        let mut reader = Reader(body);
        let format = match reader.u32()? {
            0xfeed_feed => JavaFormat::Jks,
            0xcece_cece => JavaFormat::Jceks,
            _ => return Err(CertificateError::InvalidContainer),
        };
        let version = reader.u32()?;
        if !matches!(version, 1 | 2) {
            return Err(CertificateError::InvalidContainer);
        }
        let count = reader.count(MAX_ENTRIES)?;
        if !memcmp::eq(&integrity(body, password)?, trailer) {
            return Err(CertificateError::UnlockFailed);
        }

        let mut entries = Vec::with_capacity(count);
        let mut aliases = HashSet::with_capacity(count);
        for _ in 0..count {
            let tag = reader.u32()?;
            // JCEKS secret-key entries contain a Java serialization stream with
            // no generic record length. Reject it without decoding any objects.
            if !matches!(tag, 1 | 2) {
                return Err(CertificateError::InvalidContainer);
            }
            let alias = reader.utf(MAX_ALIAS_BYTES)?;
            if alias.is_empty()
                || alias.chars().any(char::is_control)
                || !aliases.insert(alias.clone())
            {
                return Err(CertificateError::InvalidContainer);
            }
            reader.take(8)?; // creation timestamp
            let (protected, chain_count) = if tag == 1 {
                (
                    Some(reader.block(MAX_PROTECTED_KEY_BYTES)?),
                    reader.count(MAX_CERTIFICATES)?,
                )
            } else {
                (None, 1)
            };
            let mut chain = Vec::with_capacity(chain_count);
            let mut algorithm = None;
            for index in 0..chain_count {
                let (encoding, certificate) = reader.certificate(version)?;
                if index == 0 && protected.is_some() {
                    algorithm = certificate
                        .public_key()
                        .ok()
                        .and_then(|key| signature_algorithm(&key).ok());
                }
                chain.push(encoding);
            }
            entries.push(Entry {
                alias,
                chain,
                protected,
                algorithm,
            });
        }
        if !reader.0.is_empty() {
            return Err(CertificateError::InvalidContainer);
        }
        Ok(Self { format, entries })
    }

    pub fn certificates(&self) -> impl Iterator<Item = JavaCertificate> + '_ {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                Some(JavaCertificate {
                    index: index as u8,
                    alias: entry.alias.clone(),
                    identity: CertificateIdentity {
                        certificate_der: entry.chain.first()?.to_vec(),
                        additional_certificates: entry.chain[1..]
                            .iter()
                            .map(|cert| cert.to_vec())
                            .collect(),
                    },
                    algorithm: entry.algorithm,
                    needs_password: entry.algorithm.is_some(),
                })
            })
    }

    pub fn open(
        &self,
        index: u8,
        password: &SecretString,
    ) -> Result<SoftwareKey, CertificateError> {
        let entry = self
            .entries
            .get(usize::from(index))
            .ok_or(CertificateError::MissingIdentity)?;
        let (protected, first) = entry
            .protected
            .zip(entry.chain.first())
            .ok_or(CertificateError::MissingIdentity)?;
        if entry.algorithm.is_none() {
            return Err(CertificateError::UnsupportedKey);
        }
        let plaintext = protection::unlock(self.format, protected, password)?;
        SoftwareKey::from_pkcs8(
            plaintext.expose_secret(),
            CertificateIdentity {
                certificate_der: first.to_vec(),
                additional_certificates: entry.chain[1..]
                    .iter()
                    .map(|cert| cert.to_vec())
                    .collect(),
            },
        )
    }
}
