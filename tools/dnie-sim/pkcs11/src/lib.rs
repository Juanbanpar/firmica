//! Reusable OASIS PKCS#11 v2.40 `cdylib` simulator for Spanish DNIe 3.0 / 4.0 and
//! customizable eID smart cards.
//!
//! Configure via environment variables before `C_Initialize`:
//! - `DNIE_SIM_CONFIG`: path to a `.toml` or `.json` [`dnie_sim_core::CardConfig`] (or multi-slot
//!   `slots = [...]`) file.
//! - `DNIE_SIM_SLOTS`: comma-separated list of presets or `"empty"` for multi-slot simulation
//!   (e.g. `empty,dnie30-rsa2048,dnie40-ecdsa-p256`).
//! - `DNIE_SIM_PROFILE`: built-in preset name (`dnie30-rsa2048`, `dnie40-rsa3072`,
//!   `dnie40-ecdsa-p256`, `dnie40-ecdsa-p384`, `expired-sign-cert`, `pin-pad-reader`,
//!   `dnie40-pace-nfc`).
//! - `DNIE_SIM_PIN`: override user PIN.
//! - `DNIE_SIM_PIN_PAD`: `"1"` or `"true"` to enable `CKF_PROTECTED_AUTHENTICATION_PATH`.
//! - `DNIE_SIM_ALWAYS_AUTH`: `"0"` or `"false"` to disable `CKA_ALWAYS_AUTHENTICATE`.
//! - `DNIE_SIM_ALLOW_SHA1`: `"1"` or `"true"` to opt into legacy `CKM_SHA1_RSA_PKCS`.
//! - `DNIE_SIM_AUTH_DECRYPT`: `"1"` or `"true"` to enable RSA PKCS#1 decryption on `CertAutenticacion`.
//! - `DNIE_SIM_CONTROL_PORT`: optional loopback TCP port for live fault-injection control (slot 0).

#![deny(missing_docs)]

mod functions;
mod mechanisms;
mod objects;

use cryptoki_sys::{
    CKR_ARGUMENTS_BAD, CKR_OK, CK_FUNCTION_LIST, CK_FUNCTION_LIST_PTR_PTR, CK_OBJECT_HANDLE, CK_RV,
    CK_SESSION_HANDLE, CK_SLOT_ID,
};
use dnie_sim_core::{CardConfig, KeySlot, Preset, SignMechanism, TraceSink, VirtualCard};
use std::{
    collections::HashMap,
    path::Path,
    sync::{Mutex, OnceLock},
};

/// One simulated PKCS#11 reader slot holding a [`VirtualCard`] and its last-reported event sequence.
pub(crate) struct SlotEntry {
    pub(crate) card: VirtualCard,
    pub(crate) last_reported_seq: u64,
}

/// Active per-session find, signing, verification, or decryption state.
pub(crate) struct SessionState {
    pub(crate) slot_id: CK_SLOT_ID,
    pub(crate) read_write: bool,
    pub(crate) find_results: Option<Vec<CK_OBJECT_HANDLE>>,
    pub(crate) find_cursor: usize,
    pub(crate) active_sign: Option<ActiveSign>,
    pub(crate) active_verify: Option<ActiveSign>,
    pub(crate) active_decrypt: Option<KeySlot>,
}

/// Active signing or verification operation initialized via `C_SignInit` / `C_VerifyInit`.
pub(crate) struct ActiveSign {
    pub(crate) slot: KeySlot,
    pub(crate) mechanism: SignMechanism,
    pub(crate) buffer: Vec<u8>,
    pub(crate) multipart_started: bool,
}

/// Global PKCS#11 module state protected by a mutex.
pub(crate) struct ModuleState {
    pub(crate) initialized: bool,
    pub(crate) slots: Vec<SlotEntry>,
    pub(crate) sessions: HashMap<CK_SESSION_HANDLE, SessionState>,
    pub(crate) next_session: CK_SESSION_HANDLE,
    pub(crate) control_started: bool,
    pub(crate) trace: TraceSink,
}

impl ModuleState {
    fn new() -> Self {
        Self {
            initialized: false,
            slots: Vec::new(),
            sessions: HashMap::new(),
            next_session: 1,
            control_started: false,
            trace: TraceSink::from_env(),
        }
    }

    pub(crate) fn slot_card(&self, slot_id: CK_SLOT_ID) -> Option<&VirtualCard> {
        self.slots.get(slot_id as usize).map(|s| &s.card)
    }
}

pub(crate) fn state() -> &'static Mutex<ModuleState> {
    static STATE: OnceLock<Mutex<ModuleState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(ModuleState::new()))
}

fn apply_env_overrides(cfg: &mut CardConfig) {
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
    if let Ok(sha1) = std::env::var("DNIE_SIM_ALLOW_SHA1") {
        cfg.allow_legacy_sha1 = matches!(sha1.trim(), "1" | "true" | "TRUE" | "yes");
    }
    if let Ok(dec) = std::env::var("DNIE_SIM_AUTH_DECRYPT") {
        cfg.auth_key_decrypt = matches!(dec.trim(), "1" | "true" | "TRUE" | "yes");
    }
}

pub(crate) fn load_slots_from_env() -> Result<Vec<SlotEntry>, String> {
    let configs = if let Ok(slots_spec) = std::env::var("DNIE_SIM_SLOTS") {
        let trimmed = slots_spec.trim();
        if !trimmed.is_empty() {
            let mut out = Vec::new();
            for (idx, part) in trimmed.split(',').enumerate() {
                let item = part.trim();
                let mut cfg = if item.eq_ignore_ascii_case("empty") {
                    CardConfig {
                        card_present: false,
                        ..Default::default()
                    }
                } else {
                    let preset: Preset = item
                        .parse()
                        .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
                    CardConfig::from_preset(preset)
                };
                if idx > 0 {
                    cfg.serial = format!("{}-{idx}", &cfg.serial[..cfg.serial.len().min(12)]);
                }
                apply_env_overrides(&mut cfg);
                // Preserve explicit `empty` slot even if DNIE_SIM_PRESENT isn't set
                if item.eq_ignore_ascii_case("empty") {
                    cfg.card_present = false;
                }
                cfg.validate().map_err(|e| e.to_string())?;
                out.push(cfg);
            }
            out
        } else {
            vec![load_single_config_from_env()?]
        }
    } else if let Ok(path) = std::env::var("DNIE_SIM_CONFIG") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let mut cfgs =
                CardConfig::load_slots_file(Path::new(trimmed)).map_err(|e| e.to_string())?;
            for cfg in &mut cfgs {
                apply_env_overrides(cfg);
                cfg.validate().map_err(|e| e.to_string())?;
            }
            cfgs
        } else {
            vec![load_single_config_from_env()?]
        }
    } else {
        vec![load_single_config_from_env()?]
    };

    let mut entries = Vec::with_capacity(configs.len());
    for cfg in configs {
        let card = VirtualCard::new(cfg).map_err(|e| e.to_string())?;
        let seq = card.slot_event_seq();
        entries.push(SlotEntry {
            card,
            last_reported_seq: seq,
        });
    }
    Ok(entries)
}

fn load_single_config_from_env() -> Result<CardConfig, String> {
    let mut cfg = if let Ok(preset_str) = std::env::var("DNIE_SIM_PROFILE") {
        let preset: Preset = preset_str
            .parse()
            .map_err(|e: dnie_sim_core::ProfileError| e.to_string())?;
        CardConfig::from_preset(preset)
    } else {
        CardConfig::default()
    };
    apply_env_overrides(&mut cfg);
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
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
