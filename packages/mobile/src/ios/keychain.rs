use std::{ptr, sync::Mutex};

use super::{
    certificate_key, signing_algorithm, CertificateIdentity, ImportedSigningIdentity, InputKind,
    SecCertificate, Signature, SignatureAlgorithm, SigningCapability, SigningError, SigningInput,
    SigningKey, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_IDENTITIES,
};
#[cfg(feature = "mobile")]
use super::{sign_and_verify, SecKey, MAX_CONTENT_BYTES};
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::{CFDictionary, CFDictionaryCreateMutableCopy, CFMutableDictionary},
    string::{CFString, CFStringRef},
};
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework_sys::{
    access_control::{kSecAccessControlUserPresence, kSecAttrAccessibleWhenUnlockedThisDeviceOnly},
    base::{
        errSecDuplicateItem as DUPLICATE, errSecItemNotFound as MISSING, errSecSuccess as SUCCESS,
    },
    item::*,
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete},
};
use sha2::{Digest, Sha256};

const SERVICE: &str = "org.firmica.client.signing-certificates.v1";
static MUTATIONS: Mutex<()> = Mutex::new(());

/// A failure accessing Firmica's app-scoped Keychain items.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum KeychainError {
    /// The Keychain rejected the operation. A device passcode is required for import.
    #[error("the iOS Keychain rejected the operation")]
    Unavailable,
    /// Firmica has reached its limit on stored identities.
    #[error("too many stored signing identities")]
    Limit,
    /// An item has invalid certificate data.
    #[error("invalid certificate metadata in the iOS Keychain")]
    InvalidIdentity,
}

/// Firmica's own Keychain keys and public certificate records.
///
/// These operations can block and belong on a worker. Enumeration reads public data only.
/// The Keychain protects private keys with device-only storage and user presence.
pub struct Keychain;

impl Keychain {
    /// Load the public certificate records for imported identities without authenticating.
    pub fn identities() -> Result<Vec<StoredSigningIdentity>, KeychainError> {
        let query = metadata_query(None);
        // Security.framework owns all dictionary keys and matching constants.
        let query = unsafe {
            with(
                query,
                &[
                    (kSecReturnData, CFBoolean::true_value().as_CFType()),
                    (kSecMatchLimit, value(kSecMatchLimitAll)),
                ],
            )
        };
        let Some(items) = find(&query)? else {
            return Ok(Vec::new());
        };
        let items = items
            .downcast::<CFArray>()
            .ok_or(KeychainError::InvalidIdentity)?;
        if items.len() as usize > MAX_IDENTITIES {
            return Err(KeychainError::Limit);
        }
        items
            .iter()
            .map(|item| {
                // CFArray retains its CFType entries.
                let item = unsafe { CFType::wrap_under_get_rule(*item) };
                let data = item
                    .downcast::<CFData>()
                    .ok_or(KeychainError::InvalidIdentity)?;
                decode(data.bytes())
            })
            .collect()
    }

    /// Persist one user-selected identity. The password and container are not stored.
    ///
    /// Reimporting an existing certificate repairs missing key or certificate records.
    /// An iOS device passcode is required.
    pub fn store(
        imported: ImportedSigningIdentity,
    ) -> Result<StoredSigningIdentity, KeychainError> {
        let _guard = MUTATIONS.lock().map_err(|_| KeychainError::Unavailable)?;
        let certificate = imported.certificate;
        let fingerprint: [u8; 32] = Sha256::digest(&certificate.certificate_der).into();
        let stored = Self::identities()?;
        let count = stored.len();
        let existing = stored
            .into_iter()
            .find(|item| item.fingerprint == fingerprint);
        if existing.is_none() && count >= MAX_IDENTITIES {
            return Err(KeychainError::Limit);
        }
        let key = imported
            .native
            .private_key()
            .map_err(|_| KeychainError::InvalidIdentity)?;
        let protected = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
            kSecAccessControlUserPresence,
        )
        .map_err(|_| KeychainError::Unavailable)?;
        let key_query = private_query(&fingerprint);
        let record = metadata_query(Some(&fingerprint));
        // Security.framework owns all constants. SecItemAdd borrows the dictionaries.
        unsafe {
            let add_key = with(
                key_query.clone(),
                &[
                    (kSecValueRef, key.as_CFType()),
                    (kSecAttrAccessControl, protected.as_CFType()),
                ],
            );
            let key_status = SecItemAdd(add_key.as_concrete_TypeRef(), ptr::null_mut());
            if !matches!(key_status, SUCCESS | DUPLICATE) {
                return Err(KeychainError::Unavailable);
            }
            let add_record = with(
                record,
                &[
                    (
                        kSecAttrAccessible,
                        value(kSecAttrAccessibleWhenUnlockedThisDeviceOnly),
                    ),
                    (
                        kSecValueData,
                        CFData::from_buffer(&encode(&certificate)).as_CFType(),
                    ),
                ],
            );
            let record_status = SecItemAdd(add_record.as_concrete_TypeRef(), ptr::null_mut());
            if !matches!(record_status, SUCCESS | DUPLICATE) {
                if key_status == SUCCESS {
                    delete(&key_query)?;
                }
                return Err(KeychainError::Unavailable);
            }
        }
        Ok(existing.unwrap_or(StoredSigningIdentity {
            certificate,
            capability: imported.capability,
            fingerprint,
        }))
    }

    /// Delete the selected identity, including its private key. Repeat calls are safe.
    pub fn delete(identity: &StoredSigningIdentity) -> Result<(), KeychainError> {
        let _guard = MUTATIONS.lock().map_err(|_| KeychainError::Unavailable)?;
        delete(&private_query(&identity.fingerprint))?;
        delete(&metadata_query(Some(&identity.fingerprint)))
    }
}

/// Public metadata for a Firmica-managed Keychain identity.
///
/// Holds no native key reference or authorization. Reopening the protected key is part of
/// each signing operation.
#[derive(Clone)]
pub struct StoredSigningIdentity {
    certificate: CertificateIdentity,
    capability: [SigningCapability; 1],
    fingerprint: [u8; 32],
}

impl StoredSigningIdentity {
    /// SHA-256 fingerprint of the DER leaf certificate.
    pub fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// Signature algorithm corresponding to the certificate's public key.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.capability[0].algorithm
    }

    /// Bind signing to a fresh native authorization context owned by the caller.
    #[cfg(feature = "mobile")]
    pub fn with_authorization<'a>(
        &'a self,
        authorization: &'a super::documents::DeviceAuthorization,
    ) -> impl SigningKey + 'a {
        AuthorizedIdentity {
            identity: self,
            authorization,
        }
    }
}

impl SigningKey for StoredSigningIdentity {
    fn identity(&self) -> &CertificateIdentity {
        &self.certificate
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capability
    }

    fn sign(
        &mut self,
        _algorithm: SignatureAlgorithm,
        _input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        // Only this public view of the identity participates in review preparation.
        Err(SigningError::UnsupportedOperation)
    }
}

#[cfg(feature = "mobile")]
struct AuthorizedIdentity<'a> {
    identity: &'a StoredSigningIdentity,
    authorization: &'a super::documents::DeviceAuthorization,
}

#[cfg(feature = "mobile")]
impl SigningKey for AuthorizedIdentity<'_> {
    fn identity(&self) -> &CertificateIdentity {
        self.identity.identity()
    }

    fn capabilities(&self) -> &[SigningCapability] {
        self.identity.capabilities()
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        let SigningInput::Message(message) = input else {
            return Err(SigningError::UnsupportedOperation);
        };
        if algorithm != self.identity.algorithm() || message.len() > MAX_CONTENT_BYTES {
            return Err(SigningError::UnsupportedOperation);
        }
        let context = self
            .authorization
            .authorized_context()
            .ok_or(SigningError::BackendFailure)?;
        let leaf = SecCertificate::from_der(&self.identity().certificate_der)
            .map_err(|_| SigningError::BackendFailure)?;
        let public = certificate_key(&leaf).ok_or(SigningError::BackendFailure)?;
        // LAContext is retained by the CF dictionary for this query. iOS applies the
        // item's ACL during lookup/use with this exact context.
        let query = unsafe {
            with(
                private_query(self.identity.fingerprint()),
                &[
                    (kSecReturnRef, CFBoolean::true_value().as_CFType()),
                    (kSecUseAuthenticationContext, context),
                ],
            )
        };
        let private = find(&query)
            .ok()
            .flatten()
            .and_then(|item| item.downcast::<SecKey>())
            .ok_or(SigningError::BackendFailure)?;
        sign_and_verify(&private, &public, algorithm, message)
    }
}

type Query = CFDictionary<CFString, CFType>;

fn metadata_query(fingerprint: Option<&[u8; 32]>) -> Query {
    // Keychain defines the query vocabulary and the class of each value.
    unsafe {
        let mut fields = vec![
            (kSecClass, value(kSecClassGenericPassword)),
            (kSecAttrService, CFString::new(SERVICE).as_CFType()),
        ];
        if let Some(fingerprint) = fingerprint {
            use std::fmt::Write as _;
            let mut account = String::with_capacity(64);
            for byte in fingerprint {
                let _ = write!(account, "{byte:02x}");
            }
            fields.push((kSecAttrAccount, CFString::new(&account).as_CFType()));
        }
        with(Query::from_CFType_pairs(&[]), &fields)
    }
}

fn private_query(fingerprint: &[u8; 32]) -> Query {
    let mut tag = SERVICE.as_bytes().to_vec();
    tag.extend_from_slice(fingerprint);
    // kSecAttrApplicationTag is a Security.framework CFString key absent in the Rust bindings.
    unsafe {
        with(
            Query::from_CFType_pairs(&[]),
            &[
                (kSecClass, value(kSecClassKey)),
                (kSecAttrKeyClass, value(kSecAttrKeyClassPrivate)),
                (
                    kSecAttrApplicationTag,
                    CFData::from_buffer(&tag).as_CFType(),
                ),
            ],
        )
    }
}

extern "C" {
    static kSecAttrApplicationTag: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
}

unsafe fn value(key: CFStringRef) -> CFType {
    // Only call with a Security.framework CFString constant.
    unsafe { CFString::wrap_under_get_rule(key).as_CFType() }
}

unsafe fn with(query: Query, fields: &[(CFStringRef, CFType)]) -> Query {
    // CFDictionaryCreateMutableCopy retains the query's entries.
    let raw = unsafe { CFDictionaryCreateMutableCopy(ptr::null(), 0, query.as_concrete_TypeRef()) };
    let mut query: CFMutableDictionary<CFString, CFType> =
        unsafe { CFMutableDictionary::wrap_under_create_rule(raw) };
    for (key, value) in fields {
        // The keys come from Security.framework CFString constants.
        let key = unsafe { CFString::wrap_under_get_rule(*key) };
        query.set(key, value.clone());
    }
    query.to_immutable()
}

fn find(query: &Query) -> Result<Option<CFType>, KeychainError> {
    let mut result = ptr::null();
    // SecItemCopyMatching transfers ownership of a successful non-null result.
    match unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) } {
        SUCCESS if !result.is_null() => Ok(Some(unsafe { CFType::wrap_under_create_rule(result) })),
        MISSING => Ok(None),
        _ => Err(KeychainError::Unavailable),
    }
}

fn delete(query: &Query) -> Result<(), KeychainError> {
    // Query scopes deletion to the exact Firmica class/service and identity.
    match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
        SUCCESS | MISSING => Ok(()),
        _ => Err(KeychainError::Unavailable),
    }
}

fn encode(certificate: &CertificateIdentity) -> Vec<u8> {
    let mut data = Vec::new();
    for der in
        std::iter::once(&certificate.certificate_der).chain(&certificate.additional_certificates)
    {
        data.extend_from_slice(&(der.len() as u32).to_be_bytes());
        data.extend_from_slice(der);
    }
    data
}

fn decode(mut data: &[u8]) -> Result<StoredSigningIdentity, KeychainError> {
    let mut chain = Vec::new();
    while !data.is_empty() {
        let (len, rest) = data
            .split_first_chunk::<4>()
            .ok_or(KeychainError::InvalidIdentity)?;
        let len = u32::from_be_bytes(*len) as usize;
        if len == 0 || len > MAX_CERTIFICATE_BYTES || chain.len() >= MAX_CERTIFICATES {
            return Err(KeychainError::InvalidIdentity);
        }
        let (der, tail) = rest
            .split_at_checked(len)
            .ok_or(KeychainError::InvalidIdentity)?;
        chain.push(der.to_vec());
        data = tail;
    }
    let mut chain = chain.into_iter();
    let certificate_der = chain.next().ok_or(KeychainError::InvalidIdentity)?;
    let public = SecCertificate::from_der(&certificate_der)
        .ok()
        .and_then(|leaf| certificate_key(&leaf))
        .ok_or(KeychainError::InvalidIdentity)?;
    let algorithm =
        signing_algorithm(&public, &certificate_der).ok_or(KeychainError::InvalidIdentity)?;
    Ok(StoredSigningIdentity {
        fingerprint: Sha256::digest(&certificate_der).into(),
        certificate: CertificateIdentity {
            certificate_der,
            additional_certificates: chain.collect(),
        },
        capability: [SigningCapability {
            algorithm,
            input: InputKind::Message,
        }],
    })
}

#[cfg(any(
    test,
    all(target_abi = "sim", debug_assertions, feature = "ios-simulator-checks")
))]
pub(super) mod tests {
    use super::*;
    use crate::ios::import_pkcs12;
    use secrecy::SecretString;

    #[cfg(test)]
    #[test]
    fn certificate_record_rejects_truncation_and_round_trips() {
        let password = SecretString::from("firmica-test");
        let keys = import_pkcs12(
            include_bytes!("../../tests/fixtures/ios-p256.p12"),
            &password,
        )
        .unwrap();
        let bytes = encode(keys[0].identity());
        let stored = decode(&bytes).unwrap();
        assert!(stored.identity() == keys[0].identity());
        assert_eq!(stored.capabilities(), keys[0].capabilities());
        for length in [0, 3, bytes.len() - 1] {
            assert!(matches!(
                decode(&bytes[..length]),
                Err(KeychainError::InvalidIdentity)
            ));
        }
    }

    pub(in crate::ios) fn keychain_round_trip() {
        let password = SecretString::from("firmica-test");
        let fixture = include_bytes!("../../tests/fixtures/ios-rsa.p12");
        let import = || import_pkcs12(fixture, &password).unwrap().remove(0);
        assert!(Keychain::identities().unwrap().is_empty());
        let identity = Keychain::store(import()).unwrap();
        let reimported = Keychain::store(import()).unwrap();
        let mut saved = Keychain::identities().unwrap();
        assert_eq!(saved.len(), 1);
        let reopened = saved.pop().unwrap();
        assert_eq!(reopened.fingerprint(), reimported.fingerprint());
        assert!(reopened.identity() == identity.identity());

        let query = unsafe {
            with(
                private_query(reopened.fingerprint()),
                &[(kSecReturnAttributes, CFBoolean::true_value().as_CFType())],
            )
        };
        assert!(find(&query).unwrap().is_some());
        Keychain::delete(&reopened).unwrap();
        Keychain::delete(&reopened).unwrap();
        assert!(find(&query).unwrap().is_none());
        assert!(Keychain::identities().unwrap().is_empty());
    }

    #[cfg(test)]
    #[test]
    #[ignore = "requires an installed iOS Simulator app"]
    fn ios_simulator_keychain_round_trip() {
        keychain_round_trip();
    }

    #[cfg(all(test, feature = "mobile"))]
    #[test]
    fn never_looks_up_a_key_with_a_fresh_or_cancelled_authorization() {
        use crate::ios::documents::DeviceAuthorization;

        let password = SecretString::from("firmica-test");
        let keys = import_pkcs12(
            include_bytes!("../../tests/fixtures/ios-rsa.p12"),
            &password,
        )
        .unwrap();
        let identity = decode(&encode(keys[0].identity())).unwrap();
        let context = DeviceAuthorization::new(false).unwrap();
        for _ in 0..2 {
            assert!(context.authorized_context().is_none());
            assert!(matches!(
                identity.with_authorization(&context).sign(
                    identity.algorithm(),
                    SigningInput::Message(b"synthetic document"),
                ),
                Err(SigningError::BackendFailure)
            ));
            context.cancel();
        }
        assert!(!context.authorize());
    }
}
