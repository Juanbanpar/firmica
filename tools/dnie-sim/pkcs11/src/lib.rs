//! Reusable OASIS PKCS#11 v2.40 `cdylib` simulator for Spanish DNIe 3.0 / 4.0 and
//! customizable eID smart cards.
//!
//! Configure via environment variables before `C_Initialize`:
//! - `DNIE_SIM_CONFIG`: path to a `.toml` or `.json` [`dnie_sim_core::CardConfig`] file.
//! - `DNIE_SIM_PROFILE`: built-in preset name (`dnie30-rsa2048`, `dnie40-rsa3072`,
//!   `dnie40-ecdsa-p256`, `dnie40-ecdsa-p384`, `expired-sign-cert`, `pin-pad-reader`).
//! - `DNIE_SIM_PIN`: override user PIN.
//! - `DNIE_SIM_PIN_PAD`: `"1"` or `"true"` to enable `CKF_PROTECTED_AUTHENTICATION_PATH`.
//! - `DNIE_SIM_ALWAYS_AUTH`: `"0"` or `"false"` to disable `CKA_ALWAYS_AUTHENTICATE`.
//! - `DNIE_SIM_CONTROL_PORT`: optional loopback TCP port for live fault-injection control.

#![deny(missing_docs)]

mod functions;
mod mechanisms;
mod objects;

use cryptoki_sys::{
    CKR_ARGUMENTS_BAD, CKR_OK, CK_FUNCTION_LIST, CK_FUNCTION_LIST_PTR_PTR, CK_OBJECT_HANDLE, CK_RV,
    CK_SESSION_HANDLE,
};
use dnie_sim_core::{CardConfig, KeySlot, Preset, SignMechanism, VirtualCard};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Mutex, OnceLock},
};

/// Active per-session find or signing state.
pub(crate) struct SessionState {
    pub(crate) read_write: bool,
    pub(crate) find_results: Option<Vec<CK_OBJECT_HANDLE>>,
    pub(crate) find_cursor: usize,
    pub(crate) active_sign: Option<ActiveSign>,
}

/// Active signing operation initialized via `C_SignInit`.
pub(crate) struct ActiveSign {
    pub(crate) slot: KeySlot,
    pub(crate) mechanism: SignMechanism,
    pub(crate) buffer: Vec<u8>,
    pub(crate) multipart_started: bool,
}

/// Global PKCS#11 module state protected by a mutex.
pub(crate) struct ModuleState {
    pub(crate) initialized: bool,
    pub(crate) card: Option<VirtualCard>,
    pub(crate) sessions: HashMap<CK_SESSION_HANDLE, SessionState>,
    pub(crate) next_session: CK_SESSION_HANDLE,
    pub(crate) control_started: bool,
}

impl ModuleState {
    fn new() -> Self {
        Self {
            initialized: false,
            card: None,
            sessions: HashMap::new(),
            next_session: 1,
            control_started: false,
        }
    }
}

pub(crate) fn state() -> &'static Mutex<ModuleState> {
    static STATE: OnceLock<Mutex<ModuleState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(ModuleState::new()))
}

pub(crate) fn load_card_from_env() -> Result<VirtualCard, String> {
    let mut cfg = if let Ok(path) = std::env::var("DNIE_SIM_CONFIG") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            CardConfig::load_file(Path::new(trimmed)).map_err(|e| e.to_string())?
        } else {
            CardConfig::default()
        }
    } else if let Ok(preset_str) = std::env::var("DNIE_SIM_PROFILE") {
        let preset: Preset = preset_str
            .parse()
            .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
        CardConfig::from_preset(preset)
    } else {
        CardConfig::default()
    };

    if let Ok(pin) = std::env::var("DNIE_SIM_PIN") {
        if !pin.is_empty() {
            cfg.pin = pin;
        }
    }
    if let Ok(pad) = std::env::var("DNIE_SIM_PIN_PAD") {
        cfg.protected_auth_path = matches!(pad.trim(), "1" | "true" | "TRUE" | "yes");
    }
    if let Ok(aa) = std::env::var("DNIE_SIM_ALWAYS_AUTH") {
        cfg.always_authenticate_sign_key = !matches!(aa.trim(), "0" | "false" | "FALSE" | "no");
    }
    if let Ok(present) = std::env::var("DNIE_SIM_PRESENT") {
        cfg.card_present = !matches!(present.trim(), "0" | "false" | "FALSE" | "no");
    }
    cfg.validate().map_err(|e| e.to_string())?;
    VirtualCard::new(cfg).map_err(|e| e.to_string())
}

/// Primary OASIS PKCS#11 entry point exporting the v2.40 function list.
///
/// # Safety
/// `pp_function_list` must be a valid non-null pointer to receive `&CK_FUNCTION_LIST`.
#[no_mangle]
pub unsafe extern "C" fn C_GetFunctionList(pp_function_list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if pp_function_list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let ptr: *mut CK_FUNCTION_LIST = (&raw const functions::FUNCTION_LIST).cast_mut();
    // SAFETY: Caller passed a valid non-null out-pointer per PKCS#11 §5.4.
    unsafe {
        *pp_function_list = ptr;
    }
    CKR_OK
}
