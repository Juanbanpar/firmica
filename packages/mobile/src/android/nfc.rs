//! Android `NfcAdapter.enableReaderMode` + `IsoDep` transport adapter for contactless
//! Spanish DNIe 3.0 / 4.0 signing.

use crate::android::signing::Activity;
use firmica_dnie::{ApduTransport, DnieError};
use firmica_signing::{SigningError, SigningKey};
use jni::{
    objects::{JObject, JValue},
    sys::jlong,
    JNIEnv,
};
use mobile::nfc_dnie::{
    discover_dnie_on_transport, with_nfc_signing_key, NfcDnieCertificate, NfcDnieError,
};
use secrecy::SecretString;
use std::{
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::oneshot;

static NFC_SEQ: AtomicI64 = AtomicI64::new(1);
static PENDING_NFC: Mutex<Option<(jlong, oneshot::Sender<Option<jlong>>)>> = Mutex::new(None);

#[no_mangle]
pub extern "system" fn Java_dev_dioxus_main_MainActivity_reportNfcTagStatus(
    _env: JNIEnv<'_>,
    _activity: JObject<'_>,
    request: jlong,
    session_id: jlong,
) {
    if let Ok(mut guard) = PENDING_NFC.lock() {
        if guard.as_ref().is_some_and(|(id, _)| *id == request) {
            if let Some((_, tx)) = guard.take() {
                let _ = tx.send((session_id > 0).then_some(session_id));
            }
        }
    }
}

/// Reported Android NFC hardware/adapter state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NfcHardwareState {
    /// Device lacks NFC hardware.
    Unsupported,
    /// NFC hardware is present but turned off in Android settings.
    Disabled,
    /// NFC hardware is present and enabled.
    Enabled,
}

/// Inspect Android NFC hardware and enabled state.
pub(crate) fn hardware_state() -> NfcHardwareState {
    let Some(activity) = Activity::current() else {
        return NfcHardwareState::Unsupported;
    };
    match activity.nfc_hardware_state() {
        2 => NfcHardwareState::Enabled,
        1 => NfcHardwareState::Disabled,
        _ => NfcHardwareState::Unsupported,
    }
}

/// Open Android's NFC Settings screen so the user can turn NFC on in one tap.
pub(crate) fn open_settings() {
    if let Some(activity) = Activity::current() {
        activity.open_nfc_settings();
    }
}

/// Returns `true` when Android reports an enabled NFC adapter.
#[allow(dead_code)]
pub(crate) fn available() -> bool {
    hardware_state() == NfcHardwareState::Enabled
}

struct AndroidIsoDepTransport {
    activity: Arc<Activity>,
    session_id: jlong,
}

impl Drop for AndroidIsoDepTransport {
    fn drop(&mut self) {
        self.activity.close_nfc_tag(self.session_id);
    }
}

impl ApduTransport for AndroidIsoDepTransport {
    fn atr(&self) -> &[u8] {
        &[]
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        self.activity
            .transceive_nfc_apdu(self.session_id, apdu)
            .ok_or(DnieError::TokenRemoved)
    }
}

async fn wait_for_nfc_tag() -> Result<AndroidIsoDepTransport, NfcDnieError> {
    let activity = Activity::current().ok_or(NfcDnieError::Unavailable)?;
    let request_id = NFC_SEQ.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = oneshot::channel();
    {
        let mut guard = PENDING_NFC.lock().map_err(|_| NfcDnieError::Unavailable)?;
        if let Some((_, prev)) = guard.replace((request_id, tx)) {
            let _ = prev.send(None);
        }
    }
    if !activity.begin_nfc_reader(request_id) {
        if let Ok(mut guard) = PENDING_NFC.lock() {
            if guard.as_ref().is_some_and(|(id, _)| *id == request_id) {
                guard.take();
            }
        }
        return Err(NfcDnieError::Unavailable);
    }
    let session = match tokio::time::timeout(Duration::from_secs(60), rx).await {
        Ok(Ok(Some(session_id))) => session_id,
        Ok(Ok(None)) => {
            activity.cancel_nfc_reader(request_id);
            return Err(NfcDnieError::Cancelled);
        }
        _ => {
            activity.cancel_nfc_reader(request_id);
            return Err(NfcDnieError::Cancelled);
        }
    };
    Ok(AndroidIsoDepTransport {
        activity,
        session_id: session,
    })
}

/// Enable Android NFC ReaderMode, wait for the user to tap their Spanish DNIe, and discover certificates.
pub(crate) async fn discover_dnie(
    can: SecretString,
) -> Result<Vec<NfcDnieCertificate>, NfcDnieError> {
    let transport = wait_for_nfc_tag().await?;
    tokio::task::spawn_blocking(move || discover_dnie_on_transport(transport, &can))
        .await
        .map_err(|_| NfcDnieError::SigningFailed)?
}

/// Wait for an Android NFC tap and execute an approved signature over PACE Secure Messaging.
pub(crate) async fn sign_with_dnie<R, F>(
    cert: NfcDnieCertificate,
    can: SecretString,
    pin: SecretString,
    sign_fn: F,
) -> Result<R, NfcDnieError>
where
    R: Send + 'static,
    F: FnOnce(&mut dyn SigningKey) -> Result<R, SigningError> + Send + 'static,
{
    let transport = wait_for_nfc_tag().await?;
    tokio::task::spawn_blocking(move || with_nfc_signing_key(transport, &cert, can, pin, sign_fn))
        .await
        .map_err(|_| NfcDnieError::SigningFailed)?
}
