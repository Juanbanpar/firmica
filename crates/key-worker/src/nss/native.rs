//! Narrow bindings to Mozilla NSS's public softoken, certificate and signing APIs.

use crate::{NssCertificate, WorkerError, MAX_CERTIFICATE_BYTES};
use firmica_signing::{
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use libloading::Library;
use openssl::{bn::BigNum, ecdsa::EcdsaSig, sha::sha256};
use pkcs11_client::{
    Certificate, DigestAlgorithm, KeyKind, NamedCurve, SignInput, SignRequest,
    SignatureAlgorithm as Mechanism,
};
use rustix::fs::{open, openat, FileType, Mode, OFlags};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::{
    ffi::{c_char, c_int, c_uint, c_ulong, c_void, CString},
    fs::File,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    ptr::{self, NonNull},
    slice,
};

const CKM_RSA_PKCS: c_ulong = 1;
const CKM_ECDSA: c_ulong = 0x1041;
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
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
            _library: Library,
        }
        impl Api {
            fn load() -> Result<Self, WorkerError> {
                // Only the system soname is supplied, never a path from the database.
                let library = unsafe { Library::new("libnss3.so") }
                    .map_err(|_| WorkerError::Unavailable)?;
                Ok(Self {
                    $($name: *unsafe { library.get(concat!($symbol, "\0").as_bytes()) }
                        .map_err(|_| WorkerError::Unavailable)?,)+
                    _library: library,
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
    let directory = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| WorkerError::Unavailable)?,
    );
    for name in ["cert9.db", "key4.db"] {
        let file = openat(
            &directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| WorkerError::Unavailable)?;
        let metadata = rustix::fs::fstat(file).map_err(|_| WorkerError::Unavailable)?;
        if FileType::from_raw_mode(metadata.st_mode) != FileType::RegularFile {
            return Err(WorkerError::Unavailable);
        }
    }
    let metadata = directory.metadata().map_err(|_| WorkerError::Unavailable)?;
    let mut id = [0; 16];
    id[..8].copy_from_slice(&metadata.dev().to_be_bytes());
    id[8..].copy_from_slice(&metadata.ino().to_be_bytes());

    // NSS parses this as a module argument. A process-owned descriptor gives
    // it a fixed, injection-free SQL path and binds it to the opened directory.
    let spec = CString::new(format!(
        "configDir='sql:/proc/self/fd/{}' flags=readOnly",
        directory.as_raw_fd()
    ))
    .map_err(|_| WorkerError::Unavailable)?;
    let api = Api::load()?;
    // A fresh worker initializes NSS with no module database or root module.
    // OpenUserDB subsequently opens a slot only in the internal software module.
    if unsafe { (api.version)(c"3.98".as_ptr()) == 0 || (api.init)(ptr::null()) != 0 } {
        return Err(WorkerError::Unavailable);
    }
    let slot = NonNull::new(unsafe { (api.open_db)(spec.as_ptr()) });
    let outcome = match slot {
        Some(slot) => {
            let outcome = operation(&Database {
                api: &api,
                slot,
                id,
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
    outcome
}

pub(crate) struct Database<'a> {
    api: &'a Api,
    slot: NonNull<c_void>,
    id: [u8; 16],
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
                    locator[..16].copy_from_slice(&self.id);
                    locator[16..].copy_from_slice(&sha256(der));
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
        if locator[..16] != self.id {
            return Err(WorkerError::NssIdentity);
        }
        let list = self.certificates()?;
        let key = list.visit(|cert, der| {
            if locator[16..] != sha256(der) {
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
            Ok(Some(NssKey {
                identity: CertificateIdentity {
                    certificate_der: der.to_vec(),
                    additional_certificates: Vec::new(),
                },
                cert,
                key,
                mechanism,
                native_mechanism,
                capabilities: [InputKind::Message, InputKind::Sha256Digest]
                    .map(|input| SigningCapability { algorithm, input }),
                used: false,
            }))
        });
        drop(password);
        key?.ok_or(WorkerError::NssIdentity)
    }
}

fn profile(certificate: &Certificate) -> Option<(SignatureAlgorithm, Mechanism)> {
    match certificate.key_kind() {
        KeyKind::Rsa { bits } if bits >= 2048 => {
            Some((SignatureAlgorithm::RsaPkcs1v15Sha256, Mechanism::RsaPkcs1))
        }
        KeyKind::Ec(NamedCurve::P256) => {
            Some((SignatureAlgorithm::EcdsaP256Sha256, Mechanism::Ecdsa))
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
    identity: CertificateIdentity,
    cert: Certificate,
    key: PrivateKey<'a>,
    mechanism: Mechanism,
    native_mechanism: c_ulong,
    capabilities: [SigningCapability; 2],
    used: bool,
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
        if self.used
            || !self.capabilities.contains(&SigningCapability {
                algorithm,
                input: input.kind(),
            })
        {
            return Err(SigningError::UnsupportedOperation);
        }
        self.used = true;
        let digest = match input {
            SigningInput::Message(bytes) => sha256(bytes),
            SigningInput::Sha256Digest(bytes) => *bytes,
        };
        let mut signing_input = [0; 51];
        let signing_input = if self.native_mechanism == CKM_RSA_PKCS {
            // CKM_RSA_PKCS adds the PKCS#1 v1.5 padding to this SHA-256 DigestInfo.
            signing_input[..19].copy_from_slice(&SHA256_DIGEST_INFO);
            signing_input[19..].copy_from_slice(&digest);
            &mut signing_input[..]
        } else {
            signing_input[..32].copy_from_slice(&digest);
            &mut signing_input[..32]
        };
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
                self.native_mechanism,
                ptr::null(),
                &mut output,
                &input,
            )
        } != 0
            || output.len != len as c_uint
        {
            return Err(SigningError::BackendFailure);
        }
        self.cert
            .verify_signature(
                &SignRequest {
                    algorithm: self.mechanism,
                    digest: DigestAlgorithm::Sha256,
                    input: SignInput::Digest(&digest),
                    pss: None,
                },
                &raw,
            )
            .map_err(|_| SigningError::InvalidSignature)?;

        let value = if self.native_mechanism == CKM_ECDSA {
            if raw.len() != 64 {
                return Err(SigningError::InvalidSignature);
            }
            let (r, s) = raw.split_at(32);
            (|| {
                EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?
                    .to_der()
            })()
            .map_err(|_| SigningError::InvalidSignature)?
        } else {
            raw
        };
        Ok(Signature { algorithm, value })
    }
}
