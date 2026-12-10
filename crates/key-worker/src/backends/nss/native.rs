//! Narrow bindings to Mozilla NSS's public softoken, certificate and signing APIs.

use super::{profile::Profile, runtime};
use crate::{NssCertificate, WorkerError, MAX_CERTIFICATE_BYTES};
use firmica_certificates::ecdsa_fixed_to_der;
use firmica_signing::{
    certificate_fingerprint, CertificateIdentity, DigestAlgorithm as FirmicaDigest, Signature,
    SignatureAlgorithm, SigningCapability, SigningError, SigningInput, SigningKey,
};
use pkcs11_client::{
    Certificate, DigestAlgorithm, KeyKind, NamedCurve, PssParameters, SignInput, SignRequest,
    SignatureAlgorithm as Mechanism,
};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::{
    ffi::{c_char, c_int, c_uint, c_ulong, c_void},
    path::Path,
    ptr::{self, NonNull},
    slice,
};

const CKM_RSA_PKCS: c_ulong = 1;
const CKM_RSA_PKCS_PSS: c_ulong = 0x0000_000D;
const CKM_ECDSA: c_ulong = 0x1041;
const CKM_SHA256: c_ulong = 0x0000_0250;
const CKM_SHA384: c_ulong = 0x0000_0260;
const CKM_SHA512: c_ulong = 0x0000_0270;
const CKG_MGF1_SHA256: c_ulong = 2;
const CKG_MGF1_SHA384: c_ulong = 3;
const CKG_MGF1_SHA512: c_ulong = 4;

#[repr(C)]
struct CkRsaPkcsPssParams {
    hash_alg: c_ulong,
    mgf: c_ulong,
    s_len: c_ulong,
}
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA384_DIGEST_INFO: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];
const SHA512_DIGEST_INFO: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

#[repr(C)]
struct Item {
    kind: c_uint,
    data: *mut u8,
    len: c_uint,
}

// Public layouts from NSS certt.h and NSPR prclist.h. The list's first links
// are the sentinel, and each node's links are its first field.
#[repr(C)]
struct Links {
    next: *mut Links,
    prev: *mut Links,
}

#[repr(C)]
struct Node {
    links: Links,
    cert: *mut c_void,
    app_data: *mut c_void,
}

macro_rules! nss_api {
    ($($name:ident = $symbol:literal ($($arg:ty),*) $(-> $ret:ty)?;)+) => {
        struct Api {
            $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)+
            _runtime: runtime::Runtime,
        }
        impl Api {
            fn from_runtime(runtime: runtime::Runtime) -> Result<Self, WorkerError> {
                Ok(Self {
                    $($name: *unsafe { runtime.library.get(concat!($symbol, "\0").as_bytes()) }
                        .map_err(|_| WorkerError::NssRuntime)?,)+
                    _runtime: runtime,
                })
            }
        }
    };
}

nss_api! {
    version = "NSS_VersionCheck"(*const c_char) -> c_int;
    init = "NSS_NoDB_Init"(*const c_char) -> c_int;
    shutdown = "NSS_Shutdown"() -> c_int;
    open_db = "SECMOD_OpenUserDB"(*const c_char) -> *mut c_void;
    close_db = "SECMOD_CloseUserDB"(*mut c_void) -> c_int;
    free_slot = "PK11_FreeSlot"(*mut c_void);
    need_login = "PK11_NeedLogin"(*mut c_void) -> c_int;
    check_password = "PK11_CheckUserPassword"(*mut c_void, *const c_char) -> c_int;
    list_certs = "PK11_ListCertsInSlot"(*mut c_void) -> *mut Links;
    destroy_list = "CERT_DestroyCertList"(*mut Links);
    cert_der = "CERT_GetCertificateDer"(*const c_void, *mut Item) -> c_int;
    is_ca = "CERT_IsCACert"(*mut c_void, *mut c_uint) -> c_int;
    find_key = "PK11_FindPrivateKeyFromCert"(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    destroy_key = "SECKEY_DestroyPrivateKey"(*mut c_void);
    mechanism = "PK11_DoesMechanism"(*mut c_void, c_ulong) -> c_int;
    signature_len = "PK11_SignatureLen"(*mut c_void) -> c_int;
    sign = "PK11_SignWithMechanism"(*mut c_void, c_ulong, *const Item, *mut Item, *const Item) -> c_int;
}

pub(crate) fn with_db<T>(
    path: &Path,
    operation: impl FnOnce(&Database<'_>) -> Result<T, WorkerError>,
) -> Result<T, WorkerError> {
    let profile = Profile::open(path)?;
    let api = runtime::libraries()
        .find_map(|library| {
            let api = Api::from_runtime(library).ok()?;
            // SAFETY: the version API requires a terminated version string and no NSS context.
            (unsafe { (api.version)(c"3.98".as_ptr()) } != 0).then_some(api)
        })
        .ok_or(WorkerError::NssRuntime)?;

    // NSS_NoDB_Init excludes the module database and the built-in root
    // module. OpenUserDB adds a slot only to the internal software token.
    let spec = profile.spec()?;
    if unsafe { (api.init)(ptr::null()) } != 0 {
        return Err(WorkerError::NssRuntime);
    }
    let slot = NonNull::new(unsafe { (api.open_db)(spec.as_ptr()) });
    let outcome = match slot {
        Some(slot) => {
            let outcome = profile.check().and_then(|()| {
                operation(&Database {
                    api: &api,
                    slot,
                    profile: &profile,
                })
            });
            let closed = unsafe {
                let closed = (api.close_db)(slot.as_ptr());
                (api.free_slot)(slot.as_ptr());
                closed
            };
            if closed == 0 {
                outcome
            } else {
                Err(WorkerError::CleanupFailed)
            }
        }
        None => Err(WorkerError::Unavailable),
    };
    if unsafe { (api.shutdown)() } != 0 {
        return Err(WorkerError::CleanupFailed);
    }
    outcome.and_then(|value| {
        profile.check()?;
        Ok(value)
    })
}

pub(crate) struct Database<'a> {
    api: &'a Api,
    slot: NonNull<c_void>,
    profile: &'a Profile,
}

struct CertList<'a> {
    api: &'a Api,
    head: NonNull<Links>,
}

impl Drop for CertList<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.destroy_list)(self.head.as_ptr()) };
    }
}

impl CertList<'_> {
    fn visit<T>(
        &self,
        mut visit: impl FnMut(NonNull<c_void>, &[u8]) -> Result<Option<T>, WorkerError>,
    ) -> Result<Option<T>, WorkerError> {
        let head = self.head.as_ptr();
        let mut next = unsafe { (*head).next };
        let mut remaining = 4096;
        while next != head {
            if remaining == 0 || next.is_null() {
                return Err(WorkerError::Unavailable);
            }
            remaining -= 1;
            let node = unsafe { &*next.cast::<Node>() };
            next = node.links.next;
            let cert = NonNull::new(node.cert).ok_or(WorkerError::Unavailable)?;
            let mut der = Item {
                kind: 0,
                data: ptr::null_mut(),
                len: 0,
            };
            // CERT_GetCertificateDer borrows DER from the live certificate.
            if unsafe {
                (self.api.is_ca)(cert.as_ptr(), ptr::null_mut()) != 0
                    || (self.api.cert_der)(cert.as_ptr(), &mut der) != 0
            } || der.data.is_null()
                || der.len == 0
                || der.len as usize > MAX_CERTIFICATE_BYTES
            {
                continue;
            }
            let bytes = unsafe { slice::from_raw_parts(der.data, der.len as usize) };
            if let Some(value) = visit(cert, bytes)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }
}

impl Database<'_> {
    fn certificates(&self) -> Result<CertList<'_>, WorkerError> {
        let list = unsafe { (self.api.list_certs)(self.slot.as_ptr()) };
        Ok(CertList {
            api: self.api,
            head: NonNull::new(list).ok_or(WorkerError::Unavailable)?,
        })
    }

    fn key(&self, cert: NonNull<c_void>) -> Option<PrivateKey<'_>> {
        NonNull::new(unsafe {
            (self.api.find_key)(self.slot.as_ptr(), cert.as_ptr(), ptr::null_mut())
        })
        .map(|key| PrivateKey { api: self.api, key })
    }

    pub(crate) fn discover(&self, maximum: usize) -> Result<Vec<NssCertificate>, WorkerError> {
        let locked = unsafe { (self.api.need_login)(self.slot.as_ptr()) != 0 };
        let mut certificates = Vec::new();
        self.certificates()?.visit::<()>(|cert, der| {
            if certificates.len() == maximum {
                return Err(WorkerError::Unavailable);
            }
            if let Ok(parsed) = Certificate::from_der(der.to_vec()) {
                if let Some((algorithm, _)) = profile(&parsed) {
                    let mut locator = [0; 48];
                    locator[..16].copy_from_slice(&self.profile.id());
                    locator[16..].copy_from_slice(&certificate_fingerprint(der));
                    certificates.push(NssCertificate {
                        locator,
                        der: der.to_vec(),
                        algorithm,
                        locked,
                        has_key: !locked && self.key(cert).is_some(),
                    });
                }
            }
            Ok(None)
        })?;
        Ok(certificates)
    }

    pub(crate) fn open(
        &self,
        locator: &[u8; 48],
        password: SecretString,
    ) -> Result<NssKey<'_>, WorkerError> {
        if locator[..16] != self.profile.id() {
            return Err(WorkerError::NssIdentity);
        }
        let list = self.certificates()?;
        let key = list.visit(|cert, der| {
            if locator[16..] != certificate_fingerprint(der) {
                return Ok(None);
            }
            if unsafe { (self.api.need_login)(self.slot.as_ptr()) != 0 } {
                let mut pin = SecretBox::new(Box::new(Vec::with_capacity(
                    password.expose_secret().len() + 1,
                )));
                use secrecy::ExposeSecretMut;
                pin.expose_secret_mut()
                    .extend(password.expose_secret().as_bytes());
                pin.expose_secret_mut().push(0);
                if unsafe {
                    (self.api.check_password)(
                        self.slot.as_ptr(),
                        pin.expose_secret().as_ptr().cast(),
                    )
                } != 0
                {
                    return Err(WorkerError::NssAuthentication);
                }
            }
            let key = self.key(cert).ok_or(WorkerError::NssIdentity)?;
            let cert = Certificate::from_der(der.to_vec()).map_err(|_| WorkerError::NssIdentity)?;
            let (algorithm, mechanism) = profile(&cert).ok_or(WorkerError::NssIdentity)?;
            let native_mechanism = if mechanism == Mechanism::Ecdsa {
                CKM_ECDSA
            } else {
                CKM_RSA_PKCS
            };
            if unsafe { (self.api.mechanism)(self.slot.as_ptr(), native_mechanism) } == 0 {
                return Err(WorkerError::NssIdentity);
            }
            let supports_pss = mechanism == Mechanism::RsaPkcs1
                && unsafe { (self.api.mechanism)(self.slot.as_ptr(), CKM_RSA_PKCS_PSS) } != 0;
            let capabilities = if mechanism == Mechanism::RsaPkcs1 && !supports_pss {
                SigningCapability::for_key_algorithms(
                    SignatureAlgorithm::supported_rsa_pkcs1v15_only(),
                )
            } else {
                SigningCapability::for_key(algorithm)
            };
            Ok(Some(NssKey {
                profile: self.profile,
                identity: CertificateIdentity {
                    certificate_der: der.to_vec(),
                    additional_certificates: Vec::new(),
                },
                cert,
                key,
                mechanism,
                native_mechanism,
                capabilities,
            }))
        });
        drop(password);
        key?.ok_or(WorkerError::NssIdentity)
    }
}

fn profile(certificate: &Certificate) -> Option<(SignatureAlgorithm, Mechanism)> {
    match certificate.key_kind() {
        KeyKind::Rsa { bits } if (2048..=8192).contains(&bits) => {
            Some((SignatureAlgorithm::RsaPkcs1v15Sha256, Mechanism::RsaPkcs1))
        }
        KeyKind::Ec(NamedCurve::P256) => {
            Some((SignatureAlgorithm::EcdsaP256Sha256, Mechanism::Ecdsa))
        }
        KeyKind::Ec(NamedCurve::P384) => {
            Some((SignatureAlgorithm::EcdsaP384Sha384, Mechanism::Ecdsa))
        }
        KeyKind::Ec(NamedCurve::P521) => {
            Some((SignatureAlgorithm::EcdsaP521Sha512, Mechanism::Ecdsa))
        }
        _ => None,
    }
}

struct PrivateKey<'a> {
    api: &'a Api,
    key: NonNull<c_void>,
}

impl Drop for PrivateKey<'_> {
    fn drop(&mut self) {
        unsafe { (self.api.destroy_key)(self.key.as_ptr()) };
    }
}

pub(crate) struct NssKey<'a> {
    profile: &'a Profile,
    identity: CertificateIdentity,
    cert: Certificate,
    key: PrivateKey<'a>,
    mechanism: Mechanism,
    native_mechanism: c_ulong,
    capabilities: Vec<SigningCapability>,
}

impl SigningKey for NssKey<'_> {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind(),
        }) {
            return Err(SigningError::UnsupportedOperation);
        }
        self.profile
            .check()
            .map_err(|_| SigningError::BackendFailure)?;
        let digest = input.digest_for(algorithm)?;
        let mut signing_input = Vec::with_capacity(19 + digest.len());
        let (call_mechanism, mut pss_params) = if algorithm.is_rsa_pss() {
            signing_input.extend_from_slice(&digest);
            let (hash_alg, mgf) = match algorithm.digest() {
                FirmicaDigest::Sha256 => (CKM_SHA256, CKG_MGF1_SHA256),
                FirmicaDigest::Sha384 => (CKM_SHA384, CKG_MGF1_SHA384),
                FirmicaDigest::Sha512 => (CKM_SHA512, CKG_MGF1_SHA512),
            };
            (
                CKM_RSA_PKCS_PSS,
                Some(CkRsaPkcsPssParams {
                    hash_alg,
                    mgf,
                    s_len: algorithm.digest().digest_len() as c_ulong,
                }),
            )
        } else if self.native_mechanism == CKM_RSA_PKCS {
            // CKM_RSA_PKCS adds the PKCS#1 v1.5 padding to this DigestInfo.
            let prefix = match algorithm.digest() {
                FirmicaDigest::Sha256 => &SHA256_DIGEST_INFO,
                FirmicaDigest::Sha384 => &SHA384_DIGEST_INFO,
                FirmicaDigest::Sha512 => &SHA512_DIGEST_INFO,
            };
            signing_input.extend_from_slice(prefix);
            signing_input.extend_from_slice(&digest);
            (CKM_RSA_PKCS, None)
        } else {
            signing_input.extend_from_slice(&digest);
            (self.native_mechanism, None)
        };
        let params_item = pss_params.as_mut().map(|params| Item {
            kind: 0,
            data: ptr::from_mut(params).cast(),
            len: std::mem::size_of::<CkRsaPkcsPssParams>() as c_uint,
        });
        let params_ptr = params_item.as_ref().map_or(ptr::null(), ptr::from_ref);
        let input = Item {
            kind: 0,
            data: signing_input.as_mut_ptr(),
            len: signing_input.len() as c_uint,
        };
        let len = unsafe { (self.key.api.signature_len)(self.key.key.as_ptr()) };
        if !(1..=16384).contains(&len) {
            return Err(SigningError::BackendFailure);
        }
        let mut raw = vec![0; len as usize];
        let mut output = Item {
            kind: 0,
            data: raw.as_mut_ptr(),
            len: len as c_uint,
        };
        if unsafe {
            (self.key.api.sign)(
                self.key.key.as_ptr(),
                call_mechanism,
                params_ptr,
                &mut output,
                &input,
            )
        } != 0
            || output.len != len as c_uint
        {
            return Err(SigningError::BackendFailure);
        }
        let client_digest = match algorithm.digest() {
            FirmicaDigest::Sha256 => DigestAlgorithm::Sha256,
            FirmicaDigest::Sha384 => DigestAlgorithm::Sha384,
            FirmicaDigest::Sha512 => DigestAlgorithm::Sha512,
        };
        let (verify_mechanism, verify_pss) = if algorithm.is_rsa_pss() {
            (
                Mechanism::RsaPss,
                Some(PssParameters {
                    mgf_digest: client_digest,
                    salt_len: algorithm.digest().digest_len(),
                }),
            )
        } else {
            (self.mechanism, None)
        };
        self.cert
            .verify_signature(
                &SignRequest {
                    algorithm: verify_mechanism,
                    digest: client_digest,
                    input: SignInput::Digest(&digest),
                    pss: verify_pss,
                },
                &raw,
            )
            .map_err(|_| SigningError::InvalidSignature)?;

        let value = if let Some(coord_len) = algorithm.ecdsa_coord_len() {
            ecdsa_fixed_to_der(&raw, coord_len)?
        } else {
            raw
        };
        Ok(Signature { algorithm, value })
    }
}
