//! OpenSSL's SafeBag API. Owned stacks outlive borrowed bags, including locked keys.

mod association;
mod native;
mod protection;

use association::{pair, Entry, EntryKey};
use native::{
    at, free_bag, free_safe, stack_len, Bag, OwnedStack, PKCS12_SAFEBAG_get0_attrs,
    PKCS12_SAFEBAG_get0_p8inf, PKCS12_SAFEBAG_get0_safes, PKCS12_SAFEBAG_get1_cert,
    PKCS12_SAFEBAG_get_bag_nid, PKCS12_SAFEBAG_get_nid, PKCS12_decrypt_skey, PKCS12_mac_present,
    PKCS12_unpack_authsafes, PKCS12_unpack_p7data, PKCS12_unpack_p7encdata, PKCS12_verify_mac,
};

use crate::ImportError as Error;
use crate::{
    keystore::{MAX_ALIAS_BYTES, MAX_ENTRIES},
    KeyStoreEntry, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES,
};
use firmica_certificates::SoftwareKey;
use foreign_types::ForeignType;
use openssl::{
    error::ErrorStack,
    pkcs12::Pkcs12,
    pkey::{PKey, Public},
    provider::Provider,
    x509::X509,
};
use openssl_sys as ffi;
use protection::Budget;
use secrecy::{ExposeSecret, SecretBox};
use std::{
    ffi::{c_char, c_int},
    ptr::{self, NonNull},
    slice,
    sync::OnceLock,
};

/// Lazily load OpenSSL 3's `default` + `legacy` providers on demand so legacy RC2-40-CBC / RC4
/// PKCS#12 files (common from older FNMT/Windows/Java exports) can be unlocked without affecting
/// modern containers.
fn ensure_legacy_provider() -> bool {
    static LEGACY_PROVIDERS: OnceLock<Option<(Provider, Provider)>> = OnceLock::new();
    LEGACY_PROVIDERS
        .get_or_init(|| {
            let default = Provider::load(None, "default").ok()?;
            let legacy = Provider::load(None, "legacy").ok()?;
            Some((default, legacy))
        })
        .is_some()
}

const MAX_BAGS: usize = 128;
const MAX_DEPTH: usize = 8;
const MAX_LOCAL_ID_BYTES: usize = 256;

#[derive(Clone, Copy)]
struct Password<'a>(Option<&'a [u8]>);

impl Password<'_> {
    fn parts(self) -> (*const c_char, c_int) {
        self.0.map_or((ptr::null(), 0), |value| {
            (value.as_ptr().cast(), (value.len() - 1) as c_int)
        })
    }
}

fn nul_terminated(password: &str) -> SecretBox<Vec<u8>> {
    let mut bytes = Vec::with_capacity(password.len() + 1);
    bytes.extend_from_slice(password.as_bytes());
    bytes.push(0);
    SecretBox::new(Box::new(bytes))
}

fn verify_mac<'a>(pfx: &Pkcs12, password: &'a [u8]) -> Result<Password<'a>, Error> {
    let provided = Password(Some(password));
    if unsafe { PKCS12_mac_present(pfx.as_ptr()) } == 0 {
        return Ok(provided);
    }
    let verify = |password: Password<'a>| {
        let (ptr, len) = password.parts();
        unsafe { PKCS12_verify_mac(pfx.as_ptr(), ptr, len) == 1 }
    };
    // OpenSSL distinguishes an absent password from an empty string.
    if password.len() == 1 && verify(Password(None)) {
        return Ok(Password(None));
    }
    if verify(provided) {
        return Ok(provided);
    }
    Err(Error::UnlockFailed)
}

#[derive(Default)]
struct Attributes {
    local_id: Option<Vec<u8>>,
    alias: Option<String>,
}

fn attributes(bag: NonNull<Bag>) -> Result<Attributes, Error> {
    let stack = unsafe { PKCS12_SAFEBAG_get0_attrs(bag.as_ptr()) };
    let mut result = Attributes::default();
    if stack.is_null() {
        return Ok(result);
    }
    let count = stack_len(stack)?;
    if count > MAX_ENTRIES {
        return Err(Error::InvalidContainer);
    }
    let mut seen_alias = false;
    for index in 0..count {
        let attr = at::<ffi::X509_ATTRIBUTE>(stack, index)?.as_ptr();
        let nid = unsafe { ffi::OBJ_obj2nid(ffi::X509_ATTRIBUTE_get0_object(attr)) };
        if !matches!(nid, ffi::NID_localKeyID | ffi::NID_friendlyName) {
            continue;
        }
        if unsafe { ffi::X509_ATTRIBUTE_count(attr) } != 1 {
            return Err(Error::InvalidContainer);
        }
        let value = NonNull::new(unsafe { ffi::X509_ATTRIBUTE_get0_type(attr, 0) })
            .ok_or(Error::InvalidContainer)?;
        let tag = unsafe { value.as_ref().type_ };
        let string = match (nid, tag) {
            (ffi::NID_localKeyID, ffi::V_ASN1_OCTET_STRING) if result.local_id.is_none() => (
                unsafe { value.as_ref().value.asn1_string },
                MAX_LOCAL_ID_BYTES,
            ),
            (ffi::NID_friendlyName, ffi::V_ASN1_BMPSTRING | ffi::V_ASN1_UTF8STRING)
                if !seen_alias =>
            {
                (
                    unsafe { value.as_ref().value.asn1_string },
                    MAX_ALIAS_BYTES * 2,
                )
            }
            _ => return Err(Error::InvalidContainer),
        };
        let bytes = asn1_string(string.0, string.1)?;
        if nid == ffi::NID_localKeyID {
            if bytes.is_empty() {
                return Err(Error::InvalidContainer);
            }
            result.local_id = Some(bytes);
        } else {
            seen_alias = true;
            let text = match tag {
                ffi::V_ASN1_BMPSTRING if bytes.len().is_multiple_of(2) => String::from_utf16(
                    &bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|pair| u16::from_be_bytes(*pair))
                        .collect::<Vec<_>>(),
                )
                .ok(),
                ffi::V_ASN1_UTF8STRING => String::from_utf8(bytes).ok(),
                _ => None,
            };
            result.alias = text.filter(|text| {
                !text.is_empty()
                    && text.len() <= MAX_ALIAS_BYTES
                    && !text.chars().any(char::is_control)
            });
        }
    }
    Ok(result)
}

fn asn1_string(string: *const ffi::ASN1_STRING, max: usize) -> Result<Vec<u8>, Error> {
    if string.is_null() {
        return Err(Error::InvalidContainer);
    }
    let len = usize::try_from(unsafe { ffi::ASN1_STRING_length(string) })
        .map_err(|_| Error::InvalidContainer)?;
    if len > max {
        return Err(Error::InvalidContainer);
    }
    if len == 0 {
        return Ok(Vec::new());
    }
    let ptr = unsafe { ffi::ASN1_STRING_get0_data(string) };
    if ptr.is_null() {
        return Err(Error::InvalidContainer);
    }
    Ok(unsafe { slice::from_raw_parts(ptr, len) }.to_vec())
}

struct Certificate {
    attrs: Attributes,
    cert: X509,
    public: PKey<Public>,
    der: Vec<u8>,
}

impl Certificate {
    fn parse(bag: NonNull<Bag>) -> Result<Self, Error> {
        let ptr = NonNull::new(unsafe { PKCS12_SAFEBAG_get1_cert(bag.as_ptr()) })
            .ok_or(Error::InvalidContainer)?;
        let cert = unsafe { X509::from_ptr(ptr.as_ptr()) };
        let public = cert.public_key().map_err(|_| Error::InvalidContainer)?;
        let der = cert.to_der().map_err(|_| Error::InvalidContainer)?;
        if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
            return Err(Error::InvalidContainer);
        }
        Ok(Self {
            attrs: attributes(bag)?,
            cert,
            public,
            der,
        })
    }
}

enum Private {
    Open(PKey<PrivateKey>),
    Locked(NonNull<Bag>),
}

type PrivateKey = openssl::pkey::Private;

struct Key {
    attrs: Attributes,
    private: Private,
}

fn decode_key(info: *const ffi::PKCS8_PRIV_KEY_INFO) -> Result<PKey<PrivateKey>, Error> {
    if info.is_null() {
        return Err(Error::InvalidContainer);
    }
    let key = NonNull::new(unsafe { ffi::EVP_PKCS82PKEY(info) }).ok_or(Error::UnsupportedKey)?;
    Ok(unsafe { PKey::from_ptr(key.as_ptr()) })
}

fn decrypt(bag: NonNull<Bag>, password: Password<'_>) -> Result<PKey<PrivateKey>, Error> {
    let (ptr, len) = password.parts();
    let info = unsafe { PKCS12_decrypt_skey(bag.as_ptr(), ptr, len) };
    if info.is_null() {
        let _ = ErrorStack::get();
        return Err(Error::UnlockFailed);
    }
    let key = decode_key(info);
    unsafe { ffi::PKCS8_PRIV_KEY_INFO_free(info) };
    key
}

#[derive(Default)]
struct Contents {
    keys: Vec<Key>,
    certificates: Vec<Certificate>,
    seen: usize,
}

impl Contents {
    fn visit(
        &mut self,
        stack: *const ffi::OPENSSL_STACK,
        password: Option<Password<'_>>,
        budget: &mut Budget,
        depth: usize,
    ) -> Result<(), Error> {
        let count = stack_len(stack)?;
        self.seen = self
            .seen
            .checked_add(count)
            .ok_or(Error::InvalidContainer)?;
        if self.seen > MAX_BAGS || depth > MAX_DEPTH {
            return Err(Error::InvalidContainer);
        }
        for index in 0..count {
            let bag = at::<Bag>(stack, index)?;
            match unsafe { PKCS12_SAFEBAG_get_nid(bag.as_ptr()) } {
                ffi::NID_keyBag => {
                    let private = decode_key(unsafe { PKCS12_SAFEBAG_get0_p8inf(bag.as_ptr()) })?;
                    self.keys.push(Key {
                        attrs: attributes(bag)?,
                        private: Private::Open(private),
                    });
                }
                ffi::NID_pkcs8ShroudedKeyBag => {
                    budget.shrouded_key(bag)?;
                    let private = match password.map(|password| decrypt(bag, password)) {
                        Some(Ok(key)) => Private::Open(key),
                        Some(Err(Error::UnlockFailed)) | None => Private::Locked(bag),
                        Some(Err(error)) => return Err(error),
                    };
                    self.keys.push(Key {
                        attrs: attributes(bag)?,
                        private,
                    });
                }
                ffi::NID_certBag
                    if unsafe { PKCS12_SAFEBAG_get_bag_nid(bag.as_ptr()) }
                        == ffi::NID_x509Certificate =>
                {
                    self.certificates.push(Certificate::parse(bag)?);
                }
                ffi::NID_safeContentsBag => {
                    let children = unsafe { PKCS12_SAFEBAG_get0_safes(bag.as_ptr()) };
                    self.visit(children, password, budget, depth + 1)?;
                }
                _ => {} // Other bag types cannot establish an X.509 signing identity.
            }
        }
        Ok(())
    }
}

pub(crate) struct Snapshot {
    entries: Vec<Entry>,
    _bags: Vec<OwnedStack>,
}

impl Snapshot {
    pub fn parse(bytes: &[u8], secret: &str) -> Result<Self, Error> {
        let pfx = decode(bytes)?;
        let mut budget = Budget::default();
        budget.mac(&pfx, if secret.is_empty() { 2 } else { 1 })?;
        let secret = nul_terminated(secret);
        let password = verify_mac(&pfx, secret.expose_secret())?;
        Self::from_safes(&pfx, Some(password), &mut budget)
    }

    fn from_safes(
        pfx: &Pkcs12,
        password: Option<Password<'_>>,
        budget: &mut Budget,
    ) -> Result<Self, Error> {
        let safes = OwnedStack::new(unsafe { PKCS12_unpack_authsafes(pfx.as_ptr()) }, free_safe)
            .ok_or(Error::InvalidContainer)?;
        let count = stack_len(safes.ptr.as_ptr())?;
        if count > MAX_ENTRIES {
            return Err(Error::InvalidContainer);
        }
        let mut bags = Vec::with_capacity(count);
        let mut contents = Contents::default();
        for index in 0..count {
            let safe = at::<ffi::PKCS7>(safes.ptr.as_ptr(), index)?;
            let typ = unsafe { ffi::OBJ_obj2nid(safe.as_ref().type_) };
            let (stack, unpack_err) = match typ {
                ffi::NID_pkcs7_data => (
                    unsafe { PKCS12_unpack_p7data(safe.as_ptr()) },
                    Error::InvalidContainer,
                ),
                ffi::NID_pkcs7_encrypted => {
                    budget.encrypted_safe(safe)?;
                    let Some(password) = password else {
                        continue;
                    };
                    let (ptr, len) = password.parts();
                    let mut raw = unsafe { PKCS12_unpack_p7encdata(safe.as_ptr(), ptr, len) };
                    if raw.is_null() && ensure_legacy_provider() {
                        // Retry once with OpenSSL 3's legacy provider loaded for RC2/RC4 PBE bags.
                        let _ = ErrorStack::get();
                        raw = unsafe { PKCS12_unpack_p7encdata(safe.as_ptr(), ptr, len) };
                    }
                    (raw, Error::UnlockFailed)
                }
                _ => return Err(Error::InvalidContainer),
            };
            let stack = OwnedStack::new(stack, free_bag).ok_or(unpack_err)?;
            contents.visit(stack.ptr.as_ptr(), password, budget, 0)?;
            bags.push(stack);
        }
        let entries = pair(contents)?;
        Ok(Self {
            entries,
            _bags: bags,
        })
    }

    pub fn certificates(&self) -> impl Iterator<Item = &KeyStoreEntry> {
        self.entries.iter().map(|entry| &entry.metadata)
    }

    pub fn open(mut self, index: u8, password: &str) -> Result<SoftwareKey, Error> {
        let index = usize::from(index);
        if index >= self.entries.len() {
            return Err(Error::MissingIdentity);
        }
        let entry = self.entries.swap_remove(index);
        match entry.key {
            EntryKey::Ready(key) => Ok(key),
            EntryKey::Locked(bag) => {
                let secret = nul_terminated(password);
                let key =
                    decrypt(bag, Password(Some(secret.expose_secret()))).or_else(|error| {
                        if password.is_empty() && error == Error::UnlockFailed {
                            decrypt(bag, Password(None))
                        } else {
                            Err(error)
                        }
                    })?;
                SoftwareKey::with_certificate(key, entry.metadata.identity).map_err(Error::from)
            }
            EntryKey::Public => Err(Error::MissingIdentity),
        }
    }
}

fn decode(bytes: &[u8]) -> Result<Pkcs12, Error> {
    let pfx = Pkcs12::from_der(bytes).map_err(|_| Error::InvalidContainer)?;
    if pfx.to_der().map_err(|_| Error::InvalidContainer)? != bytes {
        return Err(Error::InvalidContainer);
    }
    Ok(pfx)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn accepts_safes(bytes: &[u8]) -> bool {
    // Visit plaintext bags and associate identities without authenticating or
    // decrypting attacker-selected parameters.
    bytes.len() <= 64 * 1024
        && decode(bytes)
            .and_then(|pfx| {
                let mut budget = Budget::default();
                budget.mac(&pfx, 1)?;
                Snapshot::from_safes(&pfx, None, &mut budget)
            })
            .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{asn1::Asn1Time, hash::MessageDigest, rsa::Rsa, x509::X509Name};

    fn key() -> PKey<PrivateKey> {
        PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
    }

    fn cert(private: &PKey<PrivateKey>, name: &str, id: Option<u8>) -> Certificate {
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut builder = X509::builder().unwrap();
        builder.set_subject_name(&subject).unwrap();
        builder.set_issuer_name(&subject).unwrap();
        builder.set_pubkey(private).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        builder.sign(private, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        Certificate {
            attrs: Attributes {
                local_id: id.map(|id| vec![id]),
                alias: None,
            },
            public: cert.public_key().unwrap(),
            der: cert.to_der().unwrap(),
            cert,
        }
    }

    fn entry(key: PKey<PrivateKey>, id: Option<u8>) -> Key {
        Key {
            attrs: Attributes {
                local_id: id.map(|id| vec![id]),
                alias: Some("duplicate name".into()),
            },
            private: Private::Open(key),
        }
    }

    #[test]
    fn snapshots_preserve_single_identity_with_an_empty_password() {
        let private = key();
        let leaf = cert(&private, "Single", None);
        let der = Pkcs12::builder()
            .name("single")
            .pkey(&private)
            .cert(&leaf.cert)
            .build2("")
            .unwrap()
            .to_der()
            .unwrap();
        let snapshot = Snapshot::parse(&der, "").unwrap();
        let entry = snapshot.certificates().next().unwrap();
        assert_eq!(entry.alias, "single");
        assert!(!entry.needs_password);
        assert_eq!(entry.identity.certificate_der, leaf.der);
        assert!(snapshot.open(0, "").is_ok());
    }

    #[test]
    fn rejects_excessive_mac_iterations_before_password_verification() {
        let private = key();
        let leaf = cert(&private, "Synthetic", None);
        let mut der = Pkcs12::builder()
            .pkey(&private)
            .cert(&leaf.cert)
            .mac_iter(65_536)
            .build2("synthetic")
            .unwrap()
            .to_der()
            .unwrap();
        assert!(matches!(
            Snapshot::parse(&der, "wrong"),
            Err(Error::UnlockFailed)
        ));

        // The trailing MacData integer has the same DER width after replacement.
        assert!(der.ends_with(&[0x02, 0x03, 0x01, 0x00, 0x00]));
        let offset = der.len() - 3;
        der[offset..].copy_from_slice(&[0x0f, 0x42, 0x41]);
        assert!(matches!(
            Snapshot::parse(&der, "wrong"),
            Err(Error::InvalidContainer)
        ));
    }

    #[test]
    fn duplicate_aliases_and_shared_ids_do_not_override_public_key_matching() {
        let first = key();
        let second = key();
        let first_cert = cert(&first, "First", Some(4));
        let second_cert = cert(&second, "Second", Some(4));
        let expected = [first_cert.der.clone(), second_cert.der.clone()];
        let entries = pair(Contents {
            keys: vec![entry(first, Some(4)), entry(second, Some(4))],
            certificates: vec![second_cert, first_cert],
            seen: 4,
        })
        .unwrap();
        assert_eq!(entries.len(), 2);
        for (index, entry) in entries.iter().enumerate() {
            assert_eq!(entry.metadata.index as usize, index);
            assert_eq!(entry.metadata.alias, "duplicate name");
            assert_eq!(entry.metadata.identity.certificate_der, expected[index]);
        }
    }

    #[test]
    fn rejects_ambiguous_or_conflicting_associations() {
        let first = key();
        let second = key();
        assert!(matches!(
            pair(Contents {
                keys: vec![entry(first.clone(), None)],
                certificates: vec![cert(&first, "First", None), cert(&first, "Second", None)],
                seen: 3,
            }),
            Err(Error::KeyMismatch)
        ));
        assert!(matches!(
            pair(Contents {
                keys: vec![entry(first.clone(), Some(2))],
                certificates: vec![
                    cert(&second, "Declared id", Some(2)),
                    cert(&first, "Unlabelled", None)
                ],
                seen: 3,
            }),
            Err(Error::KeyMismatch)
        ));
        let expected = cert(&first, "Only match", None);
        let der = expected.der.clone();
        let fallback = pair(Contents {
            keys: vec![entry(first, None)],
            certificates: vec![cert(&second, "Unrelated", None), expected],
            seen: 3,
        })
        .unwrap();
        assert_eq!(fallback[0].metadata.identity.certificate_der, der);
    }
}
