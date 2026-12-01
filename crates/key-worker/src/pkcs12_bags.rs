//! OpenSSL's SafeBag API. Owned stacks outlive borrowed bags, including locked keys.

mod protection;

use crate::{
    keystore::{MAX_ALIAS_BYTES, MAX_ENTRIES},
    KeyStoreEntry, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES,
};
use firmica_certificates::{signature_algorithm, CertificateError as Error, SoftwareKey};
use firmica_signing::CertificateIdentity;
use foreign_types::ForeignType;
use openssl::{
    error::ErrorStack,
    pkcs12::Pkcs12,
    pkey::{PKey, Public},
    x509::{X509VerifyResult, X509},
};
use openssl_sys as ffi;
use protection::Budget;
use secrecy::{ExposeSecret, SecretBox};
use std::{
    ffi::{c_char, c_int, c_void},
    ptr::{self, NonNull},
    slice,
};

enum Bag {}

unsafe extern "C" {
    fn PKCS12_mac_present(pfx: *const ffi::PKCS12) -> c_int;
    fn PKCS12_verify_mac(pfx: *mut ffi::PKCS12, password: *const c_char, len: c_int) -> c_int;
    fn PKCS12_unpack_authsafes(pfx: *const ffi::PKCS12) -> *mut ffi::OPENSSL_STACK;
    fn PKCS12_unpack_p7data(safe: *mut ffi::PKCS7) -> *mut ffi::OPENSSL_STACK;
    fn PKCS12_unpack_p7encdata(
        safe: *mut ffi::PKCS7,
        password: *const c_char,
        len: c_int,
    ) -> *mut ffi::OPENSSL_STACK;
    fn PKCS12_SAFEBAG_free(bag: *mut Bag);
    fn PKCS12_SAFEBAG_get_nid(bag: *const Bag) -> c_int;
    fn PKCS12_SAFEBAG_get_bag_nid(bag: *const Bag) -> c_int;
    fn PKCS12_SAFEBAG_get0_safes(bag: *const Bag) -> *const ffi::OPENSSL_STACK;
    fn PKCS12_SAFEBAG_get0_p8inf(bag: *const Bag) -> *const ffi::PKCS8_PRIV_KEY_INFO;
    fn PKCS12_SAFEBAG_get1_cert(bag: *const Bag) -> *mut ffi::X509;
    fn PKCS12_SAFEBAG_get0_attrs(bag: *const Bag) -> *const ffi::OPENSSL_STACK;
    fn PKCS12_decrypt_skey(
        bag: *const Bag,
        password: *const c_char,
        len: c_int,
    ) -> *mut ffi::PKCS8_PRIV_KEY_INFO;
}

const MAX_BAGS: usize = 128;
const MAX_DEPTH: usize = 8;
const MAX_LOCAL_ID_BYTES: usize = 256;

// OpenSSL owns the objects in these two stack types. Borrowed nested stacks
// belong to their containing bag and are never freed independently.
struct OwnedStack {
    ptr: NonNull<ffi::OPENSSL_STACK>,
    free: unsafe extern "C" fn(*mut c_void),
}

impl OwnedStack {
    fn new(ptr: *mut ffi::OPENSSL_STACK, free: unsafe extern "C" fn(*mut c_void)) -> Option<Self> {
        Some(Self {
            ptr: NonNull::new(ptr)?,
            free,
        })
    }
}

impl Drop for OwnedStack {
    fn drop(&mut self) {
        unsafe { ffi::OPENSSL_sk_pop_free(self.ptr.as_ptr(), Some(self.free)) };
    }
}

unsafe extern "C" fn free_safe(safe: *mut c_void) {
    unsafe { ffi::PKCS7_free(safe.cast()) };
}

unsafe extern "C" fn free_bag(bag: *mut c_void) {
    unsafe { PKCS12_SAFEBAG_free(bag.cast()) };
}

fn stack_len(stack: *const ffi::OPENSSL_STACK) -> Result<usize, Error> {
    if stack.is_null() {
        return Err(Error::InvalidContainer);
    }
    usize::try_from(unsafe { ffi::OPENSSL_sk_num(stack) }).map_err(|_| Error::InvalidContainer)
}

fn at<T>(stack: *const ffi::OPENSSL_STACK, index: usize) -> Result<NonNull<T>, Error> {
    NonNull::new(unsafe { ffi::OPENSSL_sk_value(stack, index as c_int) }.cast())
        .ok_or(Error::InvalidContainer)
}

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

enum EntryKey {
    Ready(SoftwareKey),
    Locked(NonNull<Bag>),
    Public,
}

struct Entry {
    metadata: KeyStoreEntry,
    key: EntryKey,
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
            let stack = match typ {
                ffi::NID_pkcs7_data => unsafe { PKCS12_unpack_p7data(safe.as_ptr()) },
                ffi::NID_pkcs7_encrypted => {
                    budget.encrypted_safe(safe)?;
                    let Some(password) = password else {
                        continue;
                    };
                    let (ptr, len) = password.parts();
                    unsafe { PKCS12_unpack_p7encdata(safe.as_ptr(), ptr, len) }
                }
                _ => return Err(Error::InvalidContainer),
            };
            let stack = OwnedStack::new(stack, free_bag).ok_or(Error::UnlockFailed)?;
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
                SoftwareKey::with_certificate(key, entry.metadata.identity)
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

fn pair(contents: Contents) -> Result<Vec<Entry>, Error> {
    let Contents {
        keys, certificates, ..
    } = contents;
    if keys.len() > MAX_ENTRIES || certificates.len() > MAX_ENTRIES {
        return Err(Error::InvalidContainer);
    }
    let mut entries = Vec::new();
    let mut budget = crate::wire::MAX_REPLY_BYTES - 3;
    let mut used = vec![false; certificates.len()];
    let mut locked_ids = std::collections::HashMap::new();
    for key in &keys {
        if let Some(id) = &key.attrs.local_id {
            *locked_ids.entry(id.clone()).or_insert(0) += 1;
        }
    }
    for key in keys {
        let id = key.attrs.local_id.as_deref();
        let selected = match &key.private {
            Private::Open(private) => {
                let explicit_id =
                    |cert: &Certificate| id.is_some() && cert.attrs.local_id.as_deref() == id;
                let has_id = certificates.iter().any(explicit_id);
                unique(&certificates, |cert| {
                    (if has_id {
                        explicit_id(cert)
                    } else {
                        id.is_none() || cert.attrs.local_id.is_none()
                    }) && private.public_eq(&cert.public)
                })?
            }
            Private::Locked(_) => {
                let id = id.ok_or(Error::UnlockFailed)?;
                if locked_ids.get(id) != Some(&1) {
                    return Err(Error::KeyMismatch);
                }
                unique(&certificates, |cert| {
                    cert.attrs.local_id.as_deref() == Some(id)
                })?
            }
        }
        .ok_or(Error::KeyMismatch)?;
        if std::mem::replace(&mut used[selected], true) {
            return Err(Error::KeyMismatch);
        }
        let cert = &certificates[selected];
        let alias = key.attrs.alias.or_else(|| cert.attrs.alias.clone());
        let algorithm = signature_algorithm(&cert.public).ok();
        let identity = CertificateIdentity {
            certificate_der: cert.der.clone(),
            additional_certificates: chain(&certificates, selected)?,
        };
        let key = match (key.private, algorithm) {
            (Private::Open(key), Some(_)) => {
                EntryKey::Ready(SoftwareKey::with_certificate(key, identity.clone())?)
            }
            (Private::Locked(bag), Some(_)) => EntryKey::Locked(bag),
            _ => EntryKey::Public,
        };
        let needs_password = matches!(key, EntryKey::Locked(_));
        append(
            &mut entries,
            &mut budget,
            alias,
            identity,
            algorithm,
            key,
            needs_password,
        )?;
    }
    for (index, cert) in certificates.into_iter().enumerate() {
        if !used[index] {
            append(
                &mut entries,
                &mut budget,
                cert.attrs.alias,
                CertificateIdentity {
                    certificate_der: cert.der,
                    additional_certificates: Vec::new(),
                },
                None,
                EntryKey::Public,
                false,
            )?;
        }
    }
    Ok(entries)
}

fn unique(
    certificates: &[Certificate],
    mut matches: impl FnMut(&Certificate) -> bool,
) -> Result<Option<usize>, Error> {
    let mut candidates = certificates
        .iter()
        .enumerate()
        .filter(|(_, cert)| matches(cert));
    let selected = candidates.next().map(|(index, _)| index);
    if candidates.next().is_some() {
        return Err(Error::KeyMismatch);
    }
    Ok(selected)
}

fn chain(certificates: &[Certificate], leaf: usize) -> Result<Vec<Vec<u8>>, Error> {
    let mut current = &certificates[leaf];
    let mut chain = Vec::new();
    loop {
        if current.cert.issued(&current.cert) == X509VerifyResult::OK
            && current.cert.verify(&current.public).unwrap_or(false)
        {
            break;
        }
        let mut issuer: Option<&Certificate> = None;
        for candidate in certificates {
            if candidate.der == current.der
                || candidate.cert.issued(&current.cert) != X509VerifyResult::OK
            {
                continue;
            }
            if !current.cert.verify(&candidate.public).unwrap_or(false) {
                continue;
            }
            if issuer.is_some_and(|existing| existing.der != candidate.der) {
                return Err(Error::InvalidContainer);
            }
            issuer = Some(candidate);
        }
        let Some(issuer) = issuer else { break };
        if chain.len() == MAX_CERTIFICATES - 1
            || issuer.der == certificates[leaf].der
            || chain.contains(&issuer.der)
        {
            return Err(Error::InvalidContainer);
        }
        chain.push(issuer.der.clone());
        current = issuer;
    }
    Ok(chain)
}

fn append(
    entries: &mut Vec<Entry>,
    budget: &mut usize,
    alias: Option<String>,
    identity: CertificateIdentity,
    algorithm: Option<firmica_signing::SignatureAlgorithm>,
    key: EntryKey,
    needs_password: bool,
) -> Result<(), Error> {
    if entries.len() == MAX_ENTRIES {
        return Err(Error::InvalidContainer);
    }
    let index = entries.len() as u8;
    let alias = alias.unwrap_or_else(|| (u16::from(index) + 1).to_string());
    let size = 8
        + alias.len()
        + 4
        + identity.certificate_der.len()
        + identity
            .additional_certificates
            .iter()
            .map(|cert| 4 + cert.len())
            .sum::<usize>();
    *budget = budget.checked_sub(size).ok_or(Error::InvalidContainer)?;
    entries.push(Entry {
        metadata: KeyStoreEntry {
            index,
            alias,
            identity,
            algorithm,
            needs_password,
        },
        key,
    });
    Ok(())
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
