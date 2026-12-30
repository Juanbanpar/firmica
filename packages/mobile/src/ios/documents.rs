//! UIKit document selection and a single-use LocalAuthentication context.

use std::{
    ffi::{c_char, c_void, CStr, CString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{self, NonNull},
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Mutex,
    },
    time::Duration,
};

use core_foundation::base::{CFType, TCFType};
use firmica_core::verification::MAX_SIGNED_DOCUMENT_BYTES;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

type Reply = Result<Option<Document>, PickerError>;
type Callback = extern "C" fn(u64, i32, *const c_char, *const u8, usize);
static NEXT_REQUEST: AtomicU64 = AtomicU64::new(1);
static REQUEST: Mutex<Option<(u64, oneshot::Sender<Reply>, usize)>> = Mutex::new(None);

/// A bounded snapshot of the selected document.
pub struct Document {
    /// Leaf name supplied by the document provider.
    pub name: String,
    /// Snapshot of the file bytes. The backing buffer is cleared on drop.
    pub bytes: Zeroizing<Vec<u8>>,
}

/// The picker completed without a document or confirmed export.
#[derive(Clone, Copy, Debug)]
pub enum PickerError {
    /// The user dismissed the picker or the operation timed out.
    Cancelled,
    /// iOS could not open the picker or read the selected file.
    Unavailable,
    /// The selected file is bigger than the requested bound.
    TooLarge,
}

/// Select an iOS document and copy at most `limit` bytes while its URL is accessible.
pub async fn open(limit: usize) -> Result<Document, PickerError> {
    if !(1..=MAX_SIGNED_DOCUMENT_BYTES).contains(&limit) {
        return Err(PickerError::Unavailable);
    }
    request(limit, None).await?.ok_or(PickerError::Unavailable)
}

/// Export a complete signature through the iOS document picker.
///
/// The app stages a private copy and removes it when the picker closes.
pub async fn export(extension: &str, bytes: Vec<u8>) -> Result<(), PickerError> {
    let name = export_filename(extension).ok_or(PickerError::Unavailable)?;
    export_staged(name.to_owned(), bytes).await
}

/// Export a signature with a suggested leaf filename through the iOS document picker.
pub async fn export_named(name: &str, bytes: Vec<u8>) -> Result<(), PickerError> {
    export_staged(staged_name(name)?, bytes).await
}

fn staged_name(name: &str) -> Result<CString, PickerError> {
    let trimmed = name.trim();
    let extension = trimmed.rsplit_once('.').map(|(_, extension)| extension);
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains(['/', '\\', '\0'])
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_control)
        || extension.and_then(export_filename).is_none()
    {
        return Err(PickerError::Unavailable);
    }
    CString::new(trimmed).map_err(|_| PickerError::Unavailable)
}

/// Present a preview or the system share sheet for a private copy of a signed file.
pub async fn show_export(name: &str, bytes: Vec<u8>, share: bool) -> Result<(), PickerError> {
    let name = staged_name(name)?;
    let mut staged = tokio::task::spawn_blocking(move || StagedExport::write(&name, &bytes))
        .await
        .map_err(|_| PickerError::Unavailable)??;
    let path = staged.0.as_ref().ok_or(PickerError::Unavailable)?;
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| PickerError::Unavailable)?;
    // UIKit copies the path before dispatch and owns cleanup until presentation closes.
    unsafe { firmica_ios_show_export(path.as_ptr(), share) };
    staged.0.take();
    Ok(())
}

/// Present a read-only iOS QuickLook preview (`UIDocumentInteractionController`) for
/// an in-memory PDF document. Registered with [`ui::register_external_pdf_opener`].
pub fn preview_pdf(bytes: &[u8], display_name: &str) -> Result<(), &'static str> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNED_DOCUMENT_BYTES {
        return Err("invalid-size");
    }
    let stem: String = std::path::Path::new(display_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("document")
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
        .take(40)
        .collect();
    let safe_name = if stem.is_empty() {
        "document.pdf".to_owned()
    } else {
        format!("{stem}.pdf")
    };
    let c_name = CString::new(safe_name).map_err(|_| "invalid-name")?;
    let mut staged = StagedExport::write(&c_name, bytes).map_err(|_| "stage-failed")?;
    let path = staged.0.as_ref().ok_or("stage-failed")?;
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "invalid-path")?;
    // UIKit copies the path before dispatching to the main queue and removes the directory on dismiss.
    unsafe { firmica_ios_show_export(c_path.as_ptr(), false) };
    staged.0.take();
    Ok(())
}

async fn export_staged(name: CString, bytes: Vec<u8>) -> Result<(), PickerError> {
    let staged = tokio::task::spawn_blocking(move || StagedExport::write(&name, &bytes))
        .await
        .map_err(|_| PickerError::Unavailable)??;
    request(0, Some(staged)).await.map(|_| ())
}

fn export_filename(extension: &str) -> Option<&'static CStr> {
    match extension.to_ascii_lowercase().as_str() {
        "csig" => Some(c"signed.csig"),
        "pdf" => Some(c"signed.pdf"),
        "xsig" => Some(c"signed.xsig"),
        "asics" => Some(c"signed.asics"),
        "asice" => Some(c"signed.asice"),
        "jws" => Some(c"signed.jws"),
        "json" => Some(c"signed.json"),
        "cose" => Some(c"signed.cose"),
        "xml" => Some(c"report.xml"),
        "md" => Some(c"report.md"),
        "p7s" => Some(c"signed.p7s"),
        "p7m" => Some(c"signed.p7m"),
        _ => None,
    }
}

struct StagedExport(Option<PathBuf>);

impl StagedExport {
    fn write(name: &CStr, bytes: &[u8]) -> Result<Self, PickerError> {
        // The native function borrows bytes and name during the call and returns a
        // copy of the owned staging path allocated with strdup.
        let path = unsafe { firmica_ios_stage(bytes.as_ptr(), bytes.len(), name.as_ptr()) };
        let path = NonNull::new(path).ok_or(PickerError::Unavailable)?;
        let bytes = unsafe { CStr::from_ptr(path.as_ptr()) }.to_bytes().to_vec();
        unsafe { free(path.as_ptr().cast()) };
        Ok(Self(Some(std::ffi::OsString::from_vec(bytes).into())))
    }
}

impl Drop for StagedExport {
    fn drop(&mut self) {
        if let Some(directory) = self.0.as_deref().and_then(std::path::Path::parent) {
            let _ = std::fs::remove_dir_all(directory);
        }
    }
}

async fn request(limit: usize, staged: Option<StagedExport>) -> Reply {
    let token = NEXT_REQUEST.fetch_add(1, Ordering::Relaxed);
    let (send, receive) = oneshot::channel();
    {
        let mut request = REQUEST.lock().map_err(|_| PickerError::Unavailable)?;
        if request.is_some() {
            return Err(PickerError::Unavailable);
        }
        *request = Some((token, send, limit));
    }
    let _request = PickerRequest(token);
    // iOS copies the path before dispatching to the main thread and takes over cleanup.
    let path = staged
        .as_ref()
        .and_then(|staged| staged.0.as_ref())
        .and_then(|path| std::ffi::CString::new(path.as_os_str().as_bytes()).ok());
    if staged.is_some() && path.is_none() {
        return Err(PickerError::Unavailable);
    }
    unsafe {
        firmica_ios_pick(
            token,
            limit,
            path.as_ref().map_or(ptr::null(), |p| p.as_ptr()),
            complete,
        )
    };
    if let Some(mut staged) = staged {
        staged.0.take();
    }
    tokio::time::timeout(Duration::from_secs(180), receive)
        .await
        .map_err(|_| PickerError::Cancelled)?
        .map_err(|_| PickerError::Unavailable)?
}

struct PickerRequest(u64);

impl Drop for PickerRequest {
    fn drop(&mut self) {
        if let Ok(mut request) = REQUEST.lock() {
            if request
                .as_ref()
                .is_some_and(|(token, _, _)| *token == self.0)
            {
                request.take();
                // Dismissal is dispatched to the main queue and uses the same token.
                unsafe { firmica_ios_cancel_picker(self.0) };
            }
        }
    }
}

extern "C" fn complete(token: u64, status: i32, name: *const c_char, data: *const u8, len: usize) {
    let Some((_, send, limit)) = REQUEST
        .lock()
        .ok()
        .and_then(|mut request| request.take_if(|(current, _, _)| *current == token))
    else {
        return;
    };
    let reply = match status {
        0 if limit == 0 => Ok(None),
        0 if !name.is_null() && len <= limit && (len == 0 || !data.is_null()) => {
            // The delegate owns the strings and bytes for the duration of the callback.
            let name = unsafe { CStr::from_ptr(name) }
                .to_string_lossy()
                .into_owned();
            let bytes = if len == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
            };
            Ok(Some(Document {
                name,
                bytes: Zeroizing::new(bytes),
            }))
        }
        1 => Err(PickerError::Cancelled),
        3 => Err(PickerError::TooLarge),
        _ => Err(PickerError::Unavailable),
    };
    let _ = send.send(reply);
}

/// A fresh iOS LocalAuthentication context for a single reviewed operation.
pub struct DeviceAuthorization {
    context: NonNull<c_void>,
    state: AtomicU8,
}

const FRESH: u8 = 0;
const AUTHORIZING: u8 = 1;
const AUTHORIZED: u8 = 2;
const INVALIDATED: u8 = 3;

// LAContext is owned by this handle. LocalAuthentication supports invalidating
// a context while its asynchronous evaluation is running.
unsafe impl Send for DeviceAuthorization {}
unsafe impl Sync for DeviceAuthorization {}

impl DeviceAuthorization {
    /// Create a context with the reason for the system prompt.
    pub fn new(spanish: bool) -> Option<Self> {
        let context = NonNull::new(unsafe { firmica_ios_authorization(spanish) })?;
        Some(Self {
            context,
            state: AtomicU8::new(FRESH),
        })
    }

    /// Request device-owner authorization. Must run on a blocking worker.
    pub fn authorize(&self) -> bool {
        if self
            .state
            .compare_exchange(FRESH, AUTHORIZING, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        if !unsafe { firmica_ios_authorize(self.context.as_ptr()) } {
            self.cancel();
            return false;
        }
        self.state
            .compare_exchange(AUTHORIZING, AUTHORIZED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Invalidate the context and cancel its pending authentication.
    pub fn cancel(&self) {
        if self.state.swap(INVALIDATED, Ordering::AcqRel) != INVALIDATED {
            unsafe { firmica_ios_invalidate(self.context.as_ptr()) };
        }
    }

    pub(super) fn authorized_context(&self) -> Option<CFType> {
        // LAContext is an Objective-C object retained by Core Foundation collections.
        (self.state.load(Ordering::Acquire) == AUTHORIZED)
            .then(|| unsafe { CFType::wrap_under_get_rule(self.context.as_ptr()) })
    }
}

impl Drop for DeviceAuthorization {
    fn drop(&mut self) {
        unsafe { firmica_ios_release(self.context.as_ptr()) };
    }
}

extern "C" {
    fn firmica_ios_stage(bytes: *const u8, length: usize, filename: *const c_char) -> *mut c_char;
    fn firmica_ios_pick(token: u64, limit: usize, path: *const c_char, callback: Callback);
    fn firmica_ios_cancel_picker(token: u64);
    fn firmica_ios_show_export(path: *const c_char, share: bool);
    fn firmica_ios_authorization(spanish: bool) -> *mut c_void;
    fn firmica_ios_authorize(handle: *mut c_void) -> bool;
    fn firmica_ios_invalidate(handle: *mut c_void);
    fn firmica_ios_release(handle: *mut c_void);
    fn free(ptr: *mut c_void);
}

#[cfg(any(
    test,
    all(target_abi = "sim", debug_assertions, feature = "ios-simulator-checks")
))]
pub(super) mod tests {
    use super::*;
    use crate::ios::import_pkcs12;
    use firmica_core::signing::SigningReview;
    use firmica_signing::format::{ContentMode, Format, PdfOptions, XmlMode};
    use firmica_signing::SigningKey;
    use secrecy::SecretString;

    pub(in crate::ios) fn sign_and_stage(output: &std::path::Path) {
        let content = b"Firmica simulator signing test";
        let password = SecretString::from("firmica-test");
        for (label, pkcs12) in [
            (
                "rsa",
                include_bytes!("../../tests/fixtures/ios-rsa.p12").as_slice(),
            ),
            (
                "p256",
                include_bytes!("../../tests/fixtures/ios-p256.p12").as_slice(),
            ),
        ] {
            let mut key = import_pkcs12(pkcs12, &password).unwrap().remove(0);
            let algorithm = key.capabilities()[0].algorithm;
            let folder = output.join(label);
            std::fs::create_dir_all(&folder).unwrap();
            for (case, name, input, format) in [
                (
                    "attached",
                    "document.txt",
                    content.as_slice(),
                    Format::cades(ContentMode::Attached),
                ),
                (
                    "detached",
                    "document.txt",
                    content.as_slice(),
                    Format::cades(ContentMode::Detached),
                ),
                (
                    "pdf",
                    "document.pdf",
                    include_bytes!("../../../../tests/fixtures/documents/document.pdf").as_slice(),
                    Format::Pades(PdfOptions::default()),
                ),
                (
                    "xml",
                    "document.xml",
                    b"<document>Firmica simulator</document>".as_slice(),
                    Format::xades(XmlMode::Enveloped),
                ),
            ] {
                let extension = format.extension();
                let review = SigningReview::prepare(
                    name.into(),
                    input.to_vec(),
                    key.identity(),
                    key.capabilities(),
                    algorithm,
                    format,
                )
                .unwrap();
                let signed = review.approve().sign(&mut key).unwrap();
                let staged =
                    StagedExport::write(export_filename(extension).unwrap(), &signed).unwrap();
                let path = staged.0.as_ref().unwrap();
                assert_eq!(path.extension().unwrap(), extension);
                assert_eq!(std::fs::read(path).unwrap(), signed);
                std::fs::copy(path, folder.join(format!("{case}.{extension}"))).unwrap();
                let temporary = path.parent().unwrap().to_owned();
                drop(staged);
                assert!(!temporary.exists());
            }
        }
        std::fs::write(output.join("document.txt"), content).unwrap();
    }
    #[cfg(test)]
    #[test]
    #[ignore = "run inside iOS Simulator with FIRMICA_IOS_TEST_OUTPUT set"]
    fn ios_simulator_signing_and_export_staging() {
        let output = PathBuf::from(std::env::var_os("FIRMICA_IOS_TEST_OUTPUT").unwrap());
        sign_and_stage(&output);
    }
}
