//! Activity-scoped document and KeyChain access for local Android signing.

use super::request::RequestGate;
use firmica_signing::{
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES},
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use jni::{
    objects::{GlobalRef, JByteArray, JObject, JObjectArray, JString, JValue},
    sys::{jboolean, jint, jlong, JNI_FALSE, JNI_TRUE},
    JNIEnv, JavaVM,
};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 16 * 1024;
const NATIVE_TIMEOUT: Duration = Duration::from_secs(120);

static ACTIVITY: Mutex<Option<Arc<Activity>>> = Mutex::new(None);
static SEQUENCE: AtomicI64 = AtomicI64::new(1);

#[derive(Clone, Copy)]
pub(crate) enum Failure {
    Cancelled,
    Unavailable,
    TooLarge,
    ImportFailed,
    NoManagedIdentities,
    ScreenLockRequired,
}

pub(crate) struct Document {
    pub name: String,
    pub bytes: Vec<u8>,
}

pub(crate) enum Action<'a> {
    Open {
        limit: usize,
    },
    ChooseIdentity,
    Import {
        spanish: bool,
    },
    ManagedIdentities {
        delete: bool,
        spanish: bool,
    },
    AuthorizeManaged {
        spanish: bool,
    },
    Export {
        filename: &'a str,
        mime: &'a str,
        bytes: &'a [u8],
    },
}

pub(crate) enum Reply {
    Document(Document),
    Identity(AndroidKey),
    Imported(AndroidKey),
    Deleted,
    Authorized,
    Exported(Option<String>),
}

type Result<T> = std::result::Result<T, Failure>;
struct NativeRequest {
    gate: RequestGate,
    reply: oneshot::Sender<Result<Reply>>,
}

pub(crate) struct Activity {
    id: jlong,
    vm: JavaVM,
    object: GlobalRef,
    active: AtomicBool,
    pending: Mutex<Option<NativeRequest>>,
}

impl Activity {
    pub(crate) fn current() -> Option<Arc<Self>> {
        ACTIVITY.lock().ok()?.clone()
    }

    pub(crate) fn active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    fn detach(&self) {
        self.active.store(false, Ordering::Release);
        if let Ok(mut pending) = self.pending.lock() {
            if let Some(request) = pending.take() {
                let _ = request.reply.send(Err(Failure::Cancelled));
            }
        }
    }

    fn has_request(&self, request: jlong) -> bool {
        self.active()
            && self.pending.lock().is_ok_and(|pending| {
                pending
                    .as_ref()
                    .is_some_and(|active| active.gate.accepts(request))
            })
    }

    fn complete(&self, request: jlong, result: Result<Reply>) -> bool {
        let Ok(mut pending) = self.pending.lock() else {
            return false;
        };
        if !self.active()
            || !pending
                .as_ref()
                .is_some_and(|active| active.gate.accepts(request))
        {
            return false;
        }
        pending
            .take()
            .is_some_and(|request| request.reply.send(result).is_ok())
    }

    fn reserve(
        &self,
        cancelled: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<(PendingRequest<'_>, oneshot::Receiver<Result<Reply>>)> {
        let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let (reply, receiver) = oneshot::channel();
        let mut pending = self.pending.lock().map_err(|_| Failure::Unavailable)?;
        if !self.active() || pending.is_some() {
            return Err(Failure::Unavailable);
        }
        *pending = Some(NativeRequest {
            gate: RequestGate {
                id,
                deadline,
                cancelled,
            },
            reply,
        });
        Ok((PendingRequest { activity: self, id }, receiver))
    }

    pub(crate) async fn request(&self, action: Action<'_>) -> Result<Reply> {
        let (request, receiver) = self.reserve(
            Arc::new(AtomicBool::new(false)),
            Instant::now() + NATIVE_TIMEOUT,
        )?;
        self.dispatch(request.id, action)?;
        tokio::time::timeout(NATIVE_TIMEOUT, receiver)
            .await
            .map_err(|_| Failure::Cancelled)?
            .map_err(|_| Failure::Cancelled)?
    }

    pub(crate) fn show_export(&self, share: bool, spanish: bool) -> Result<()> {
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| Failure::Unavailable)?;
        let result = env.call_method(
            self.object.as_obj(),
            "showSigningExport",
            "(ZZ)V",
            &[JValue::Bool(share.into()), JValue::Bool(spanish.into())],
        );
        if result.is_err() {
            let _ = env.exception_clear();
            return Err(Failure::Unavailable);
        }
        Ok(())
    }

    pub(crate) fn open_external_pdf(&self, bytes: &[u8], display_name: &str) -> Result<()> {
        if bytes.is_empty() || bytes.len() > MAX_EXPORT_BYTES {
            return Err(Failure::TooLarge);
        }
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| Failure::Unavailable)?;
        let name_jstr = env
            .new_string(display_name)
            .map_err(|_| Failure::Unavailable)?;
        let data_arr = env
            .byte_array_from_slice(bytes)
            .map_err(|_| Failure::Unavailable)?;
        let result = env.call_method(
            self.object.as_obj(),
            "openExternalPdfPreview",
            "(Ljava/lang/String;[B)Z",
            &[JValue::Object(&name_jstr), JValue::Object(&data_arr)],
        );
        match result.and_then(jni::objects::JValueOwned::z) {
            Ok(true) => Ok(()),
            _ => {
                let _ = env.exception_clear();
                Err(Failure::Unavailable)
            }
        }
    }

    fn dispatch(&self, id: jlong, action: Action<'_>) -> Result<()> {
        if matches!(action, Action::Open { limit } if !(1..=MAX_EXPORT_BYTES).contains(&limit)) {
            return Err(Failure::TooLarge);
        }
        if matches!(action, Action::Export { bytes, .. } if bytes.is_empty() || bytes.len() > MAX_EXPORT_BYTES)
        {
            return Err(Failure::TooLarge);
        }
        let mut env = self
            .vm
            .attach_current_thread()
            .map_err(|_| Failure::Unavailable)?;
        let object = self.object.as_obj();
        let result = env.with_local_frame(8, |env| {
            match action {
                Action::Open { limit } => env.call_method(
                    object,
                    "openSigningDocument",
                    "(JI)V",
                    &[JValue::Long(id), JValue::Int(limit as i32)],
                )?,
                Action::ChooseIdentity => {
                    env.call_method(object, "chooseSigningAlias", "(J)V", &[JValue::Long(id)])?
                }
                Action::Import { spanish } => env.call_method(
                    object,
                    "importSigningIdentity",
                    "(JZ)V",
                    &[JValue::Long(id), JValue::Bool(spanish.into())],
                )?,
                Action::ManagedIdentities { delete, spanish } => env.call_method(
                    object,
                    "chooseManagedIdentity",
                    "(JZZ)V",
                    &[
                        JValue::Long(id),
                        JValue::Bool(delete.into()),
                        JValue::Bool(spanish.into()),
                    ],
                )?,
                Action::AuthorizeManaged { spanish } => env.call_method(
                    object,
                    "authorizeManagedSigning",
                    "(JZ)V",
                    &[JValue::Long(id), JValue::Bool(spanish.into())],
                )?,
                Action::Export {
                    filename,
                    mime,
                    bytes,
                } => {
                    let filename = env.new_string(filename)?;
                    let mime = env.new_string(mime)?;
                    let bytes = env.byte_array_from_slice(bytes)?;
                    env.call_method(
                        object,
                        "exportSigningDocument",
                        "(JLjava/lang/String;Ljava/lang/String;[B)V",
                        &[
                            JValue::Long(id),
                            JValue::Object(&filename),
                            JValue::Object(&mime),
                            JValue::Object(&bytes),
                        ],
                    )?
                }
            };
            Ok::<_, jni::errors::Error>(())
        });
        if result.is_err() {
            let _ = env.exception_clear();
            return Err(Failure::Unavailable);
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn is_nfc_available(&self) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return false;
        };
        let res = env
            .call_method(self.object.as_obj(), "isNfcAvailable", "()Z", &[])
            .and_then(|v| v.z());
        match res {
            Ok(v) => v,
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn nfc_hardware_state(&self) -> i32 {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return 0;
        };
        let res = env
            .call_method(self.object.as_obj(), "nfcHardwareState", "()I", &[])
            .and_then(|v| v.i());
        match res {
            Ok(v) => v,
            Err(_) => {
                let _ = env.exception_clear();
                0
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn open_nfc_settings(&self) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            if env
                .call_method(self.object.as_obj(), "openNfcSettings", "()V", &[])
                .is_err()
            {
                let _ = env.exception_clear();
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn app_files_dir(&self) -> Option<std::path::PathBuf> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let res = env.with_local_frame(4, |env| {
            let value = env
                .call_method(
                    self.object.as_obj(),
                    "appFilesDir",
                    "()Ljava/lang/String;",
                    &[],
                )?
                .l()?;
            if value.is_null() {
                return Ok(None);
            }
            let s: String = env.get_string(&JString::from(value))?.into();
            Ok::<_, jni::errors::Error>((!s.is_empty()).then(|| std::path::PathBuf::from(s)))
        });
        match res {
            Ok(path) => path,
            Err(_) => {
                let _ = env.exception_clear();
                None
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn is_device_secure(&self) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return false;
        };
        let res = env
            .call_method(self.object.as_obj(), "isDeviceSecure", "()Z", &[])
            .and_then(|v| v.z());
        match res {
            Ok(v) => v,
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn managed_identity_count(&self) -> usize {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return 0;
        };
        let res = env
            .call_method(self.object.as_obj(), "managedIdentityCount", "()I", &[])
            .and_then(|v| v.i());
        match res {
            Ok(v) => v.max(0) as usize,
            Err(_) => {
                let _ = env.exception_clear();
                0
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn return_to_browser(&self) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            if env
                .call_method(self.object.as_obj(), "returnToBrowser", "()V", &[])
                .is_err()
            {
                let _ = env.exception_clear();
            }
        }
    }

    pub(crate) fn begin_nfc_reader(&self, request: jlong) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return false;
        };
        let res = env
            .call_method(
                self.object.as_obj(),
                "beginNfcReader",
                "(J)Z",
                &[JValue::Long(request)],
            )
            .and_then(|v| v.z());
        match res {
            Ok(v) => v,
            Err(_) => {
                let _ = env.exception_clear();
                false
            }
        }
    }

    pub(crate) fn cancel_nfc_reader(&self, request: jlong) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            if env
                .call_method(
                    self.object.as_obj(),
                    "cancelNfcReader",
                    "(J)V",
                    &[JValue::Long(request)],
                )
                .is_err()
            {
                let _ = env.exception_clear();
            }
        }
    }

    pub(crate) fn transceive_nfc_apdu(&self, session_id: jlong, apdu: &[u8]) -> Option<Vec<u8>> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let res = env.with_local_frame(8, |env| {
            let input = env.byte_array_from_slice(apdu)?;
            let reply = env
                .call_method(
                    self.object.as_obj(),
                    "transceiveNfcApdu",
                    "(J[B)[B",
                    &[JValue::Long(session_id), JValue::Object(&input)],
                )?
                .l()?;
            if reply.is_null() {
                return Ok(None);
            }
            let array = JByteArray::from(reply);
            let bytes = env.convert_byte_array(array)?;
            Ok::<_, jni::errors::Error>(Some(bytes))
        });
        match res {
            Ok(bytes) => bytes,
            Err(_) => {
                let _ = env.exception_clear();
                None
            }
        }
    }

    pub(crate) fn close_nfc_tag(&self, session_id: jlong) {
        if let Ok(mut env) = self.vm.attach_current_thread() {
            if env
                .call_method(
                    self.object.as_obj(),
                    "closeNfcTag",
                    "(J)V",
                    &[JValue::Long(session_id)],
                )
                .is_err()
            {
                let _ = env.exception_clear();
            }
        }
    }
}

struct PendingRequest<'a> {
    activity: &'a Activity,
    id: jlong,
}

impl Drop for PendingRequest<'_> {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.activity.pending.lock() {
            if pending
                .as_ref()
                .is_some_and(|request| request.gate.id == self.id)
            {
                pending.take();
            }
        }
    }
}

pub(crate) struct AndroidKey {
    activity: Arc<Activity>,
    alias: String,
    managed: bool,
    authorized: bool,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    cancelled: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl AndroidKey {
    pub(crate) fn holder(&self) -> String {
        use x509_cert::der::Decode;
        x509_cert::Certificate::from_der(&self.identity.certificate_der)
            .map(|certificate| certificate.tbs_certificate.subject.to_string())
            .ok()
            .filter(|subject| !subject.is_empty())
            .unwrap_or_else(|| self.alias.clone())
    }

    pub(crate) fn managed(&self) -> bool {
        self.managed
    }

    pub(crate) async fn authorize(&mut self, spanish: bool) -> Result<()> {
        if !self.activity.active() {
            return Err(Failure::Cancelled);
        }
        if self.managed {
            match self
                .activity
                .request(Action::AuthorizeManaged { spanish })
                .await?
            {
                Reply::Authorized => self.authorized = true,
                _ => return Err(Failure::Unavailable),
            }
        }
        Ok(())
    }

    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        self.capabilities[0].algorithm
    }

    pub(crate) fn begin_signing(&mut self, cancelled: Arc<AtomicBool>) {
        self.cancelled = cancelled;
        self.deadline = Some(Instant::now() + NATIVE_TIMEOUT);
    }

    fn active(&self) -> bool {
        self.activity.active()
            && !self.cancelled.load(Ordering::Acquire)
            && self.deadline.is_some_and(|end| Instant::now() < end)
    }
}

impl SigningKey for AndroidKey {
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
    ) -> std::result::Result<Signature, SigningError> {
        let SigningInput::Message(message) = input else {
            return Err(SigningError::UnsupportedOperation);
        };
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: InputKind::Message,
        }) {
            return Err(SigningError::UnsupportedOperation);
        }
        if self.managed && !std::mem::take(&mut self.authorized) {
            return Err(SigningError::BackendFailure);
        }
        let Some(deadline) = self.deadline.filter(|_| self.active()) else {
            return Err(SigningError::BackendFailure);
        };
        let (request, _reply) = self
            .activity
            .reserve(self.cancelled.clone(), deadline)
            .map_err(|_| SigningError::BackendFailure)?;
        let mut env = self
            .activity
            .vm
            .attach_current_thread()
            .map_err(|_| SigningError::BackendFailure)?;
        let result = env.with_local_frame(12, |env| {
            let alias = env.new_string(&self.alias)?;
            let kind = env.new_string(match algorithm {
                SignatureAlgorithm::RsaPkcs1v15Sha256 => "SHA256withRSA",
                SignatureAlgorithm::RsaPkcs1v15Sha384 => "SHA384withRSA",
                SignatureAlgorithm::RsaPkcs1v15Sha512 => "SHA512withRSA",
                SignatureAlgorithm::RsaPssSha256 => "SHA256withRSA/PSS",
                SignatureAlgorithm::RsaPssSha384 => "SHA384withRSA/PSS",
                SignatureAlgorithm::RsaPssSha512 => "SHA512withRSA/PSS",
                SignatureAlgorithm::EcdsaP256Sha256 => "SHA256withECDSA",
                SignatureAlgorithm::EcdsaP384Sha384 => "SHA384withECDSA",
                SignatureAlgorithm::EcdsaP521Sha512 => "SHA512withECDSA",
                _ => return Ok(None),
            })?;
            let certificate = env.byte_array_from_slice(&self.identity.certificate_der)?;
            let message = env.byte_array_from_slice(message)?;
            let output = env
                .call_method(
                    self.activity.object.as_obj(),
                    "signWithAndroidKey",
                    "(JZLjava/lang/String;Ljava/lang/String;[B[B)[B",
                    &[
                        JValue::Long(request.id),
                        JValue::Bool(self.managed.into()),
                        JValue::Object(&alias),
                        JValue::Object(&kind),
                        JValue::Object(&certificate),
                        JValue::Object(&message),
                    ],
                )?
                .l()?;
            Ok::<_, jni::errors::Error>(bounded_bytes(env, &output.into(), MAX_SIGNATURE_BYTES))
        });
        let value = match result {
            Ok(Some(value)) if !value.is_empty() && self.active() => value,
            _ => {
                let _ = env.exception_clear();
                return Err(SigningError::BackendFailure);
            }
        };
        Ok(Signature { algorithm, value })
    }
}

fn bounded_bytes(env: &mut JNIEnv<'_>, array: &JByteArray<'_>, maximum: usize) -> Option<Vec<u8>> {
    if array.is_null() || env.get_array_length(array).ok()? as usize > maximum {
        return None;
    }
    env.convert_byte_array(array).ok()
}

fn bounded_string<'a>(env: &mut JNIEnv<'a>, value: &JString<'a>) -> Option<String> {
    if value.is_null()
        || env
            .call_method(value, "length", "()I", &[])
            .ok()?
            .i()
            .ok()?
            > 1024
    {
        return None;
    }
    let string = env.get_string(value).ok()?;
    cesu8::from_java_cesu8(string.to_bytes())
        .ok()
        .map(|value| value.into_owned())
}

#[no_mangle]
pub extern "system" fn Java_dev_dioxus_main_MainActivity_attachSigningActivity(
    env: JNIEnv<'_>,
    object: JObject<'_>,
) -> jlong {
    let (Ok(vm), Ok(object)) = (env.get_java_vm(), env.new_global_ref(object)) else {
        let _ = env.exception_clear();
        return 0;
    };
    let Ok(mut current) = ACTIVITY.lock() else {
        return 0;
    };
    let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    if let Some(old) = current.replace(Arc::new(Activity {
        id,
        vm,
        object,
        active: AtomicBool::new(true),
        pending: Mutex::new(None),
    })) {
        old.detach();
    }
    id
}

#[no_mangle]
pub extern "system" fn Java_dev_dioxus_main_MainActivity_detachSigningActivity(
    _env: JNIEnv<'_>,
    _object: JObject<'_>,
    id: jlong,
) {
    if let Ok(mut current) = ACTIVITY.lock() {
        if current.as_ref().is_some_and(|activity| activity.id == id) {
            if let Some(activity) = current.take() {
                activity.detach();
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_dioxus_main_MainActivity_signingRequestActive(
    _env: JNIEnv<'_>,
    _object: JObject<'_>,
    request: jlong,
) -> jboolean {
    if Activity::current().is_some_and(|activity| activity.has_request(request)) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_dev_dioxus_main_MainActivity_reportSigningResult<'a>(
    mut env: JNIEnv<'a>,
    _object: JObject<'a>,
    request: jlong,
    outcome: jint,
    label: JString<'a>,
    data: JByteArray<'a>,
    chain: JObjectArray<'a>,
) -> jboolean {
    let Some(activity) = Activity::current().filter(|activity| activity.has_request(request))
    else {
        return JNI_FALSE;
    };
    let result = match outcome {
        1 => Err(Failure::Cancelled),
        2 => Err(Failure::TooLarge),
        3 => (|| {
            Some(Reply::Document(Document {
                name: bounded_string(&mut env, &label)?,
                bytes: bounded_bytes(&mut env, &data, MAX_EXPORT_BYTES)?,
            }))
        })()
        .ok_or(Failure::Unavailable),
        4 => Ok(Reply::Exported(bounded_string(&mut env, &label))),
        5..=10 | 16..=21 => {
            let (algorithm, managed, imported) = match outcome {
                5 => (SignatureAlgorithm::RsaPkcs1v15Sha256, false, false),
                6 => (SignatureAlgorithm::EcdsaP256Sha256, false, false),
                7 => (SignatureAlgorithm::RsaPkcs1v15Sha256, true, false),
                8 => (SignatureAlgorithm::EcdsaP256Sha256, true, false),
                9 => (SignatureAlgorithm::RsaPkcs1v15Sha256, true, true),
                10 => (SignatureAlgorithm::EcdsaP256Sha256, true, true),
                16 => (SignatureAlgorithm::EcdsaP384Sha384, false, false),
                17 => (SignatureAlgorithm::EcdsaP384Sha384, true, false),
                18 => (SignatureAlgorithm::EcdsaP384Sha384, true, true),
                19 => (SignatureAlgorithm::EcdsaP521Sha512, false, false),
                20 => (SignatureAlgorithm::EcdsaP521Sha512, true, false),
                _ => (SignatureAlgorithm::EcdsaP521Sha512, true, true),
            };
            decode_identity(
                &mut env,
                &label,
                &chain,
                activity.clone(),
                algorithm,
                managed,
            )
            .map(|key| {
                if imported {
                    Reply::Imported(key)
                } else {
                    Reply::Identity(key)
                }
            })
        }
        11 => Ok(Reply::Deleted),
        12 => Ok(Reply::Authorized),
        13 => Err(Failure::ImportFailed),
        14 => Err(Failure::NoManagedIdentities),
        15 => Err(Failure::ScreenLockRequired),
        _ => Err(Failure::Unavailable),
    };
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
        activity.complete(request, Err(Failure::Unavailable));
        return JNI_FALSE;
    }
    if activity.complete(request, result) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

fn decode_identity<'a>(
    env: &mut JNIEnv<'a>,
    alias: &JString<'a>,
    chain: &JObjectArray<'a>,
    activity: Arc<Activity>,
    algorithm: SignatureAlgorithm,
    managed: bool,
) -> Result<AndroidKey> {
    let alias = bounded_string(env, alias).ok_or(Failure::Unavailable)?;
    if chain.is_null() || alias.is_empty() {
        return Err(Failure::Unavailable);
    }
    let length = env
        .get_array_length(chain)
        .map_err(|_| Failure::Unavailable)?;
    if !(1..=MAX_CERTIFICATES as i32).contains(&length) {
        return Err(Failure::TooLarge);
    }
    let mut certificates = (0..length)
        .map(|index| {
            let array = env.get_object_array_element(chain, index).ok()?;
            let array = JByteArray::from(array);
            let bytes =
                bounded_bytes(env, &array, MAX_CERTIFICATE_BYTES).filter(|bytes| !bytes.is_empty());
            let _ = env.delete_local_ref(array);
            bytes
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(Failure::Unavailable)?
        .into_iter();
    let certificate_der = certificates.next().ok_or(Failure::Unavailable)?;
    Ok(AndroidKey {
        activity,
        alias,
        managed,
        authorized: false,
        identity: CertificateIdentity {
            certificate_der,
            additional_certificates: certificates.collect(),
        },
        capabilities: SigningCapability::message_only_for_key(algorithm),
        cancelled: Arc::new(AtomicBool::new(false)),
        deadline: None,
    })
}
