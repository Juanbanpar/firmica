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

use crate::{
    keystore::{MAX_ALIAS_BYTES, MAX_ENTRIES},
    KeyStoreEntry, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES,
};
use firmica_certificates::{CertificateError as Error, SoftwareKey};
use foreign_types::ForeignType;
use openssl::{
    error::ErrorStack,
    pkcs12::Pkcs12,
    pkey::{PKey, Public},
    x509::X509,
};
use openssl_sys as ffi;
use protection::Budget;
use secrecy::{ExposeSecret, SecretBox};
use std::{
    ffi::{c_char, c_int},
    ptr::{self, NonNull},
    slice,
};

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

#[cfg(test)]
mod tests;
