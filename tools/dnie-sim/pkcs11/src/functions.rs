//! OASIS PKCS#11 v2.40 `C_*` function implementations backed by [`dnie_sim_core::VirtualCard`].

use crate::{
    mechanisms::{expected_signature_len, mechanism_info, parse_mechanism, supported_mechanisms},
    objects::{
        get_attribute_bytes, is_private_handle, matches_template, private_handle_to_slot,
        verify_handle_to_slot, ALL_HANDLES,
    },
    state, ActiveSign, C_GetFunctionList, SessionState,
};
use cryptoki_sys::*;
use dnie_sim_core::{CardError, EcdsaEncoding, KeySlot, TraceEvent, TraceSink};
use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    time::Instant,
};

pub(crate) static FUNCTION_LIST: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(c_initialize),
    C_Finalize: Some(c_finalize),
    C_GetInfo: Some(c_get_info),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(c_get_slot_list),
    C_GetSlotInfo: Some(c_get_slot_info),
    C_GetTokenInfo: Some(c_get_token_info),
    C_GetMechanismList: Some(c_get_mechanism_list),
    C_GetMechanismInfo: Some(c_get_mechanism_info),
    C_InitToken: Some(stub_init_token),
    C_InitPIN: Some(c_init_pin),
    C_SetPIN: Some(c_set_pin),
    C_OpenSession: Some(c_open_session),
    C_CloseSession: Some(c_close_session),
    C_CloseAllSessions: Some(c_close_all_sessions),
    C_GetSessionInfo: Some(c_get_session_info),
    C_GetOperationState: Some(stub_get_operation_state),
    C_SetOperationState: Some(stub_set_operation_state),
    C_Login: Some(c_login),
    C_Logout: Some(c_logout),
    C_CreateObject: Some(stub_create_object),
    C_CopyObject: Some(stub_copy_object),
    C_DestroyObject: Some(stub_destroy_object),
    C_GetObjectSize: Some(stub_get_object_size),
    C_GetAttributeValue: Some(c_get_attribute_value),
    C_SetAttributeValue: Some(stub_set_attribute_value),
    C_FindObjectsInit: Some(c_find_objects_init),
    C_FindObjects: Some(c_find_objects),
    C_FindObjectsFinal: Some(c_find_objects_final),
    C_EncryptInit: Some(stub_3),
    C_Encrypt: Some(stub_5),
    C_EncryptUpdate: Some(stub_5),
    C_EncryptFinal: Some(stub_3_out),
    C_DecryptInit: Some(c_decrypt_init),
    C_Decrypt: Some(c_decrypt),
    C_DecryptUpdate: Some(stub_5),
    C_DecryptFinal: Some(stub_3_out),
    C_DigestInit: Some(stub_2),
    C_Digest: Some(stub_5),
    C_DigestUpdate: Some(stub_3_in),
    C_DigestKey: Some(stub_2_h),
    C_DigestFinal: Some(stub_3_out),
    C_SignInit: Some(c_sign_init),
    C_Sign: Some(c_sign),
    C_SignUpdate: Some(c_sign_update),
    C_SignFinal: Some(c_sign_final),
    C_SignRecoverInit: Some(stub_3),
    C_SignRecover: Some(stub_5),
    C_VerifyInit: Some(c_verify_init),
    C_Verify: Some(c_verify),
    C_VerifyUpdate: Some(c_verify_update),
    C_VerifyFinal: Some(c_verify_final),
    C_VerifyRecoverInit: Some(stub_3),
    C_VerifyRecover: Some(stub_5),
    C_DigestEncryptUpdate: Some(stub_5),
    C_DecryptDigestUpdate: Some(stub_5),
    C_SignEncryptUpdate: Some(stub_5),
    C_DecryptVerifyUpdate: Some(stub_5),
    C_GenerateKey: Some(stub_gen_key),
    C_GenerateKeyPair: Some(stub_gen_key_pair),
    C_WrapKey: Some(stub_wrap_key),
    C_UnwrapKey: Some(stub_unwrap_key),
    C_DeriveKey: Some(stub_derive_key),
    C_SeedRandom: Some(stub_3_in),
    C_GenerateRandom: Some(c_generate_random),
    C_GetFunctionStatus: Some(stub_1_fn_not_parallel),
    C_CancelFunction: Some(stub_1_fn_not_parallel),
    C_WaitForSlotEvent: Some(c_wait_for_slot_event),
};

fn ffi_guard(f: impl FnOnce() -> CK_RV) -> CK_RV {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(CKR_GENERAL_ERROR)
}

fn copy_padded(dst: &mut [u8], src: &str) {
    dst.fill(b' ');
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

fn map_card_error(err: CardError) -> CK_RV {
    match err {
        CardError::NotPresent => CKR_DEVICE_REMOVED,
        CardError::PinLocked => CKR_PIN_LOCKED,
        CardError::PinIncorrect { .. } => CKR_PIN_INCORRECT,
        CardError::InvalidPin => CKR_PIN_LEN_RANGE,
        CardError::NotLoggedIn | CardError::ContextAuthRequired => CKR_USER_NOT_LOGGED_IN,
        CardError::UnsupportedMechanism => CKR_MECHANISM_INVALID,
        CardError::HardwareFailure => CKR_GENERAL_ERROR,
    }
}

unsafe extern "C" fn c_initialize(_p_init_args: CK_VOID_PTR) -> CK_RV {
    ffi_guard(|| {
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if st.initialized {
            return CKR_CRYPTOKI_ALREADY_INITIALIZED;
        }
        let slots = match crate::load_slots_from_env() {
            Ok(s) => s,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.control_started {
            if let Some(first) = slots.first() {
                if let Ok(port_str) = std::env::var("DNIE_SIM_CONTROL_PORT") {
                    if let Ok(port) = port_str.trim().parse::<u16>() {
                        if dnie_sim_core::spawn_control_server(port, first.card.clone()).is_ok() {
                            st.control_started = true;
                        }
                    }
                }
            }
        }
        st.slots = slots;
        st.sessions.clear();
        st.trace = TraceSink::from_env();
        st.initialized = true;
        CKR_OK
    })
}

unsafe extern "C" fn c_finalize(p_reserved: CK_VOID_PTR) -> CK_RV {
    ffi_guard(|| {
        if !p_reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        for entry in &st.slots {
            entry.card.logout();
            entry.card.notify_slot_waiters();
        }
        st.sessions.clear();
        st.slots.clear();
        st.initialized = false;
        CKR_OK
    })
}

unsafe extern "C" fn c_get_info(p_info: CK_INFO_PTR) -> CK_RV {
    ffi_guard(|| {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let mut info = CK_INFO {
            cryptokiVersion: CK_VERSION {
                major: 2,
                minor: 40,
            },
            manufacturerID: [b' '; 32],
            flags: 0,
            libraryDescription: [b' '; 32],
            libraryVersion: CK_VERSION { major: 0, minor: 1 },
        };
        copy_padded(&mut info.manufacturerID, "dnie-sim");
        copy_padded(
            &mut info.libraryDescription,
            "Spanish DNIe PKCS#11 Simulator",
        );
        // SAFETY: Non-null caller-supplied `CK_INFO_PTR`.
        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_get_slot_list(
    token_present: CK_BBOOL,
    p_slot_list: CK_SLOT_ID_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let matching: Vec<CK_SLOT_ID> = st
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| token_present == 0 || s.card.is_present())
            .map(|(idx, _)| idx as CK_SLOT_ID)
            .collect();
        let count = matching.len() as CK_ULONG;
        if p_slot_list.is_null() {
            unsafe {
                *pul_count = count;
            }
            return CKR_OK;
        }
        let cap = unsafe { *pul_count };
        unsafe {
            *pul_count = count;
        }
        if cap < count {
            return CKR_BUFFER_TOO_SMALL;
        }
        if !matching.is_empty() {
            let out = unsafe { std::slice::from_raw_parts_mut(p_slot_list, matching.len()) };
            out.copy_from_slice(&matching);
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_get_slot_info(slot_id: CK_SLOT_ID, p_info: CK_SLOT_INFO_PTR) -> CK_RV {
    ffi_guard(|| {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(card) = st.slot_card(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        let present = card.is_present();
        let mut flags = CKF_REMOVABLE_DEVICE;
        if present {
            flags |= CKF_TOKEN_PRESENT;
        }
        let mut info = CK_SLOT_INFO {
            slotDescription: [b' '; 64],
            manufacturerID: [b' '; 32],
            flags,
            hardwareVersion: CK_VERSION { major: 3, minor: 0 },
            firmwareVersion: CK_VERSION { major: 3, minor: 0 },
        };
        let desc = if slot_id == 0 {
            "Virtual Spanish DNIe Smart Card Reader".to_owned()
        } else {
            format!("Virtual Spanish DNIe Smart Card Reader #{slot_id}")
        };
        copy_padded(&mut info.slotDescription, &desc);
        copy_padded(&mut info.manufacturerID, "dnie-sim");
        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_get_token_info(slot_id: CK_SLOT_ID, p_info: CK_TOKEN_INFO_PTR) -> CK_RV {
    ffi_guard(|| {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(card) = st.slot_card(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        let status = card.status();
        if !status.card_present {
            return CKR_TOKEN_NOT_PRESENT;
        }
        let cfg = card.config();
        let mut flags = CKF_TOKEN_INITIALIZED
            | CKF_LOGIN_REQUIRED
            | CKF_USER_PIN_INITIALIZED
            | CKF_WRITE_PROTECTED;
        if status.protected_auth_path {
            flags |= CKF_PROTECTED_AUTHENTICATION_PATH;
        }
        if status.pin_locked {
            flags |= CKF_USER_PIN_LOCKED;
        } else if status.pin_retries_left == 1 {
            flags |= CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_COUNT_LOW;
        } else if status.pin_retries_left < status.max_pin_retries {
            flags |= CKF_USER_PIN_COUNT_LOW;
        }

        let slot_sessions = st
            .sessions
            .values()
            .filter(|s| s.slot_id == slot_id)
            .count() as CK_ULONG;
        let slot_rw_sessions = st
            .sessions
            .values()
            .filter(|s| s.slot_id == slot_id && s.read_write)
            .count() as CK_ULONG;

        let mut info = CK_TOKEN_INFO {
            label: [b' '; 32],
            manufacturerID: [b' '; 32],
            model: [b' '; 16],
            serialNumber: [b' '; 16],
            flags,
            ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
            ulSessionCount: slot_sessions,
            ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
            ulRwSessionCount: slot_rw_sessions,
            ulMaxPinLen: 16,
            ulMinPinLen: 4,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            hardwareVersion: CK_VERSION { major: 3, minor: 0 },
            firmwareVersion: CK_VERSION { major: 3, minor: 0 },
            utcTime: [b'0'; 16],
        };
        copy_padded(&mut info.label, &cfg.label);
        copy_padded(&mut info.manufacturerID, &cfg.manufacturer);
        copy_padded(&mut info.model, &cfg.model);
        copy_padded(&mut info.serialNumber, &cfg.serial);
        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_get_mechanism_list(
    slot_id: CK_SLOT_ID,
    p_mechanism_list: CK_MECHANISM_TYPE_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(card) = st.slot_card(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        if !card.is_present() {
            return CKR_TOKEN_NOT_PRESENT;
        }
        let list = supported_mechanisms(card);
        let count = list.len() as CK_ULONG;
        if p_mechanism_list.is_null() {
            unsafe {
                *pul_count = count;
            }
            return CKR_OK;
        }
        let cap = unsafe { *pul_count };
        unsafe {
            *pul_count = count;
        }
        if cap < count {
            return CKR_BUFFER_TOO_SMALL;
        }
        let out = unsafe { std::slice::from_raw_parts_mut(p_mechanism_list, list.len()) };
        out.copy_from_slice(list);
        CKR_OK
    })
}

unsafe extern "C" fn c_get_mechanism_info(
    slot_id: CK_SLOT_ID,
    mech_type: CK_MECHANISM_TYPE,
    p_info: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(card) = st.slot_card(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        if !supported_mechanisms(card).contains(&mech_type) {
            return CKR_MECHANISM_INVALID;
        }
        let Some(info) = mechanism_info(card, mech_type) else {
            return CKR_MECHANISM_INVALID;
        };
        unsafe {
            *p_info = info;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_open_session(
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
    _p_application: CK_VOID_PTR,
    _notify: CK_NOTIFY,
    ph_session: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if ph_session.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        if flags & CKF_SERIAL_SESSION == 0 {
            return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(card) = st.slot_card(slot_id) else {
            return CKR_SLOT_ID_INVALID;
        };
        if !card.is_present() {
            return CKR_TOKEN_NOT_PRESENT;
        }
        let handle = st.next_session;
        st.next_session = st.next_session.wrapping_add(1).max(1);
        st.sessions.insert(
            handle,
            SessionState {
                slot_id,
                read_write: (flags & CKF_RW_SESSION) != 0,
                find_results: None,
                find_cursor: 0,
                active_sign: None,
                active_verify: None,
                active_decrypt: None,
            },
        );
        unsafe {
            *ph_session = handle;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_close_session(h_session: CK_SESSION_HANDLE) -> CK_RV {
    ffi_guard(|| {
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(removed) = st.sessions.remove(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let any_remaining = st.sessions.values().any(|s| s.slot_id == removed.slot_id);
        if !any_remaining {
            if let Some(card) = st.slot_card(removed.slot_id) {
                card.logout();
            }
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_close_all_sessions(slot_id: CK_SLOT_ID) -> CK_RV {
    ffi_guard(|| {
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        if st.slot_card(slot_id).is_none() {
            return CKR_SLOT_ID_INVALID;
        }
        st.sessions.retain(|_, s| s.slot_id != slot_id);
        if let Some(card) = st.slot_card(slot_id) {
            card.logout();
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_get_session_info(
    h_session: CK_SESSION_HANDLE,
    p_info: CK_SESSION_INFO_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let card = st.slot_card(sess.slot_id);
        let logged_in = card.is_some_and(|c| c.status().user_logged_in);
        let so_logged_in = card.is_some_and(|c| c.is_so_logged_in());
        let state_val = if so_logged_in {
            CKS_RW_SO_FUNCTIONS
        } else {
            match (sess.read_write, logged_in) {
                (false, false) => CKS_RO_PUBLIC_SESSION,
                (false, true) => CKS_RO_USER_FUNCTIONS,
                (true, false) => CKS_RW_PUBLIC_SESSION,
                (true, true) => CKS_RW_USER_FUNCTIONS,
            }
        };
        let mut flags = CKF_SERIAL_SESSION;
        if sess.read_write {
            flags |= CKF_RW_SESSION;
        }
        unsafe {
            *p_info = CK_SESSION_INFO {
                slotID: sess.slot_id,
                state: state_val,
                flags,
                ulDeviceError: 0,
            };
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_login(
    h_session: CK_SESSION_HANDLE,
    user_type: CK_USER_TYPE,
    p_pin: CK_UTF8CHAR_PTR,
    ul_pin_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(sess.slot_id) else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        let pin = if p_pin.is_null() || ul_pin_len == 0 {
            None
        } else {
            Some(unsafe { std::slice::from_raw_parts(p_pin, ul_pin_len as usize) })
        };
        let started = Instant::now();
        let rv = match user_type {
            CKU_USER => {
                if card.status().user_logged_in {
                    CKR_USER_ALREADY_LOGGED_IN
                } else {
                    match card.verify_user_pin(pin) {
                        Ok(()) => CKR_OK,
                        Err(e) => map_card_error(e),
                    }
                }
            }
            CKU_SO => {
                if !sess.read_write {
                    CKR_SESSION_READ_ONLY_EXISTS
                } else if card.is_so_logged_in() {
                    CKR_USER_ALREADY_LOGGED_IN
                } else if let Some(puk) = pin {
                    match card.verify_so_puk(puk) {
                        Ok(()) => CKR_OK,
                        Err(e) => map_card_error(e),
                    }
                } else {
                    CKR_PIN_INCORRECT
                }
            }
            CKU_CONTEXT_SPECIFIC => {
                if !card.status().user_logged_in {
                    CKR_USER_NOT_LOGGED_IN
                } else if sess.active_sign.is_none() {
                    CKR_OPERATION_NOT_INITIALIZED
                } else {
                    match card.verify_context_pin(pin) {
                        Ok(()) => CKR_OK,
                        Err(e) => map_card_error(e),
                    }
                }
            }
            _ => CKR_USER_TYPE_INVALID,
        };
        if st.trace.is_enabled() {
            let role = match user_type {
                CKU_USER => "USER",
                CKU_SO => "SO",
                CKU_CONTEXT_SPECIFIC => "CONTEXT_SPECIFIC",
                _ => "OTHER",
            };
            let detail = format!("slot={} user={role} pin=<redacted>", sess.slot_id);
            st.trace.record(&TraceEvent {
                interface: "pkcs11".to_owned(),
                op: "C_Login".to_owned(),
                detail,
                status: format!("0x{rv:08X}"),
                duration_us: started.elapsed().as_micros() as u64,
            });
        }
        rv
    })
}

unsafe extern "C" fn c_logout(h_session: CK_SESSION_HANDLE) -> CK_RV {
    ffi_guard(|| {
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(sess.slot_id) else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.status().user_logged_in && !card.is_so_logged_in() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        card.logout();
        CKR_OK
    })
}

unsafe extern "C" fn c_init_pin(
    h_session: CK_SESSION_HANDLE,
    p_pin: CK_UTF8CHAR_PTR,
    ul_pin_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_pin_len > 0 && p_pin.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        if !sess.read_write {
            return CKR_SESSION_READ_ONLY;
        }
        let Some(card) = st.slot_card(sess.slot_id) else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.is_so_logged_in() {
            return CKR_USER_NOT_LOGGED_IN;
        }
        let new_pin = if ul_pin_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_pin, ul_pin_len as usize) }
        };
        match card.set_pin_as_so(new_pin) {
            Ok(()) => CKR_OK,
            Err(e) => map_card_error(e),
        }
    })
}

unsafe extern "C" fn c_set_pin(
    h_session: CK_SESSION_HANDLE,
    p_old_pin: CK_UTF8CHAR_PTR,
    ul_old_len: CK_ULONG,
    p_new_pin: CK_UTF8CHAR_PTR,
    ul_new_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if (ul_old_len > 0 && p_old_pin.is_null()) || (ul_new_len > 0 && p_new_pin.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        if !sess.read_write {
            return CKR_SESSION_READ_ONLY;
        }
        let Some(card) = st.slot_card(sess.slot_id) else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        let old_pin = if p_old_pin.is_null() || ul_old_len == 0 {
            None
        } else {
            Some(unsafe { std::slice::from_raw_parts(p_old_pin, ul_old_len as usize) })
        };
        let new_pin = if p_new_pin.is_null() || ul_new_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_new_pin, ul_new_len as usize) }
        };
        match card.change_user_pin(old_pin, new_pin) {
            Ok(()) => CKR_OK,
            Err(e) => map_card_error(e),
        }
    })
}

unsafe extern "C" fn c_find_objects_init(
    h_session: CK_SESSION_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    ul_count: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_count > 0 && p_template.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(slot_id).cloned() else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.is_present() {
            return CKR_DEVICE_REMOVED;
        }
        let logged_in = card.status().user_logged_in;
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        if sess.find_results.is_some() {
            return CKR_OPERATION_ACTIVE;
        }
        let mut matches = Vec::new();
        for &handle in ALL_HANDLES {
            if is_private_handle(handle) && !logged_in {
                continue;
            }
            if unsafe { matches_template(&card, handle, p_template, ul_count as usize) } {
                matches.push(handle);
            }
        }
        sess.find_results = Some(matches);
        sess.find_cursor = 0;
        CKR_OK
    })
}

unsafe extern "C" fn c_find_objects(
    h_session: CK_SESSION_HANDLE,
    ph_object: CK_OBJECT_HANDLE_PTR,
    ul_max_object_count: CK_ULONG,
    pul_object_count: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_object_count.is_null() || (ul_max_object_count > 0 && ph_object.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(ref results) = sess.find_results else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        let remaining = &results[sess.find_cursor..];
        let take = remaining.len().min(ul_max_object_count as usize);
        if take > 0 {
            let out = unsafe { std::slice::from_raw_parts_mut(ph_object, take) };
            out.copy_from_slice(&remaining[..take]);
            sess.find_cursor += take;
        }
        unsafe {
            *pul_object_count = take as CK_ULONG;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_find_objects_final(h_session: CK_SESSION_HANDLE) -> CK_RV {
    ffi_guard(|| {
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        if sess.find_results.is_none() {
            return CKR_OPERATION_NOT_INITIALIZED;
        }
        sess.find_results = None;
        sess.find_cursor = 0;
        CKR_OK
    })
}

unsafe extern "C" fn c_get_attribute_value(
    h_session: CK_SESSION_HANDLE,
    h_object: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    ul_count: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_count > 0 && p_template.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(sess.slot_id) else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.is_present() {
            return CKR_DEVICE_REMOVED;
        }
        if !ALL_HANDLES.contains(&h_object)
            || (is_private_handle(h_object) && !card.status().user_logged_in)
        {
            return CKR_OBJECT_HANDLE_INVALID;
        }
        if ul_count == 0 {
            return CKR_OK;
        }
        let attrs = unsafe { std::slice::from_raw_parts_mut(p_template, ul_count as usize) };
        let mut rv = CKR_OK;
        for attr in attrs {
            match get_attribute_bytes(card, h_object, attr.type_) {
                Some(bytes) => {
                    if attr.pValue.is_null() {
                        attr.ulValueLen = bytes.len() as CK_ULONG;
                    } else if (attr.ulValueLen as usize) < bytes.len() {
                        attr.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                        rv = CKR_BUFFER_TOO_SMALL;
                    } else {
                        unsafe {
                            std::ptr::copy_nonoverlapping(
                                bytes.as_ptr(),
                                attr.pValue.cast::<u8>(),
                                bytes.len(),
                            );
                        }
                        attr.ulValueLen = bytes.len() as CK_ULONG;
                    }
                }
                None => {
                    attr.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    if rv == CKR_OK {
                        rv = CKR_ATTRIBUTE_TYPE_INVALID;
                    }
                }
            }
        }
        rv
    })
}

unsafe extern "C" fn c_sign_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(slot_id).cloned() else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.is_present() {
            return CKR_DEVICE_REMOVED;
        }
        if !card.status().user_logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        let Some(slot) = private_handle_to_slot(h_key) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        let mechanism = match unsafe { parse_mechanism(p_mechanism) } {
            Ok(m) => m,
            Err(rv) => return rv,
        };
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        sess.active_sign = Some(ActiveSign {
            slot,
            mechanism,
            buffer: Vec::new(),
            multipart_started: false,
        });
        CKR_OK
    })
}

unsafe extern "C" fn c_sign(
    h_session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    ul_data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_signature_len.is_null() || (ul_data_len > 0 && p_data.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let (card, slot, mechanism) = {
            let mut st = match state().lock() {
                Ok(g) => g,
                Err(_) => return CKR_GENERAL_ERROR,
            };
            if !st.initialized {
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            }
            let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(card) = st.slot_card(slot_id).cloned() else {
                return CKR_TOKEN_NOT_PRESENT;
            };
            let Some(sess) = st.sessions.get_mut(&h_session) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(ref active) = sess.active_sign else {
                return CKR_OPERATION_NOT_INITIALIZED;
            };
            if active.multipart_started {
                return CKR_OPERATION_ACTIVE;
            }
            let slot = active.slot;
            let mechanism = active.mechanism;

            // Two-pass OASIS PKCS#11 length query: do NOT consume active_sign or context auth!
            if p_signature.is_null() {
                let Some(len) = expected_signature_len(&card, slot) else {
                    return CKR_DEVICE_REMOVED;
                };
                unsafe {
                    *pul_signature_len = len as CK_ULONG;
                }
                return CKR_OK;
            }
            let Some(expected_len) = expected_signature_len(&card, slot) else {
                return CKR_DEVICE_REMOVED;
            };
            if (unsafe { *pul_signature_len } as usize) < expected_len {
                unsafe {
                    *pul_signature_len = expected_len as CK_ULONG;
                }
                return CKR_BUFFER_TOO_SMALL;
            }
            // Terminate operation for the real signing call per PKCS#11 §5.12.
            sess.active_sign = None;
            (card, slot, mechanism)
        };

        let started = Instant::now();
        let data = if ul_data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_data, ul_data_len as usize) }
        };
        let rv = match card.sign(slot, mechanism, data, EcdsaEncoding::RawFixed) {
            Ok(sig) => {
                let cap = unsafe { *pul_signature_len } as usize;
                if cap < sig.len() {
                    unsafe {
                        *pul_signature_len = sig.len() as CK_ULONG;
                    }
                    CKR_BUFFER_TOO_SMALL
                } else {
                    unsafe {
                        std::ptr::copy_nonoverlapping(sig.as_ptr(), p_signature, sig.len());
                        *pul_signature_len = sig.len() as CK_ULONG;
                    }
                    CKR_OK
                }
            }
            Err(e) => map_card_error(e),
        };
        if let Ok(st) = state().lock() {
            if st.trace.is_enabled() {
                st.trace.record(&TraceEvent {
                    interface: "pkcs11".to_owned(),
                    op: "C_Sign".to_owned(),
                    detail: format!("key={slot:?} mech={mechanism:?} input_len={}", data.len()),
                    status: format!("0x{rv:08X}"),
                    duration_us: started.elapsed().as_micros() as u64,
                });
            }
        }
        rv
    })
}

unsafe extern "C" fn c_sign_update(
    h_session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    ul_part_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_part_len > 0 && p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(ref mut active) = sess.active_sign else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        active.multipart_started = true;
        if ul_part_len > 0 {
            let chunk = unsafe { std::slice::from_raw_parts(p_part, ul_part_len as usize) };
            // Bound buffered message to 64 MiB to avoid runaway allocations.
            if active.buffer.len().saturating_add(chunk.len()) > 64 * 1024 * 1024 {
                sess.active_sign = None;
                return CKR_DATA_LEN_RANGE;
            }
            active.buffer.extend_from_slice(chunk);
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_sign_final(
    h_session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    pul_signature_len: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_signature_len.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let (card, slot, mechanism, data) = {
            let mut st = match state().lock() {
                Ok(g) => g,
                Err(_) => return CKR_GENERAL_ERROR,
            };
            if !st.initialized {
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            }
            let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(card) = st.slot_card(slot_id).cloned() else {
                return CKR_TOKEN_NOT_PRESENT;
            };
            let Some(sess) = st.sessions.get_mut(&h_session) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(ref active) = sess.active_sign else {
                return CKR_OPERATION_NOT_INITIALIZED;
            };
            let slot = active.slot;
            if p_signature.is_null() {
                let Some(len) = expected_signature_len(&card, slot) else {
                    return CKR_DEVICE_REMOVED;
                };
                unsafe {
                    *pul_signature_len = len as CK_ULONG;
                }
                return CKR_OK;
            }
            let Some(expected_len) = expected_signature_len(&card, slot) else {
                return CKR_DEVICE_REMOVED;
            };
            if (unsafe { *pul_signature_len } as usize) < expected_len {
                unsafe {
                    *pul_signature_len = expected_len as CK_ULONG;
                }
                return CKR_BUFFER_TOO_SMALL;
            }
            let active = sess.active_sign.take().expect("checked");
            (card, active.slot, active.mechanism, active.buffer)
        };

        match card.sign(slot, mechanism, &data, EcdsaEncoding::RawFixed) {
            Ok(sig) => {
                let cap = unsafe { *pul_signature_len } as usize;
                if cap < sig.len() {
                    unsafe {
                        *pul_signature_len = sig.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(sig.as_ptr(), p_signature, sig.len());
                    *pul_signature_len = sig.len() as CK_ULONG;
                }
                CKR_OK
            }
            Err(e) => map_card_error(e),
        }
    })
}

unsafe extern "C" fn c_generate_random(
    h_session: CK_SESSION_HANDLE,
    p_random_data: CK_BYTE_PTR,
    ul_random_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_random_len > 0 && p_random_data.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        if !st.sessions.contains_key(&h_session) {
            return CKR_SESSION_HANDLE_INVALID;
        }
        if ul_random_len == 0 {
            return CKR_OK;
        }
        let buf = unsafe { std::slice::from_raw_parts_mut(p_random_data, ul_random_len as usize) };
        if openssl::rand::rand_bytes(buf).is_err() {
            return CKR_GENERAL_ERROR;
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_decrypt_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        if p_mechanism.is_null() {
            return CKR_MECHANISM_INVALID;
        }
        let mech = unsafe { (*p_mechanism).mechanism };
        if mech != CKM_RSA_PKCS {
            return CKR_MECHANISM_INVALID;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(slot_id).cloned() else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.is_present() {
            return CKR_DEVICE_REMOVED;
        }
        if !card.status().user_logged_in {
            return CKR_USER_NOT_LOGGED_IN;
        }
        let Some(slot) = private_handle_to_slot(h_key) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        if slot != KeySlot::Authentication || !card.config().auth_key_decrypt {
            return CKR_KEY_FUNCTION_NOT_PERMITTED;
        }
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        sess.active_decrypt = Some(slot);
        CKR_OK
    })
}

unsafe extern "C" fn c_decrypt(
    h_session: CK_SESSION_HANDLE,
    p_encrypted_data: CK_BYTE_PTR,
    ul_encrypted_data_len: CK_ULONG,
    p_data: CK_BYTE_PTR,
    pul_data_len: CK_ULONG_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if pul_data_len.is_null() || (ul_encrypted_data_len > 0 && p_encrypted_data.is_null()) {
            return CKR_ARGUMENTS_BAD;
        }
        let (card, slot) = {
            let mut st = match state().lock() {
                Ok(g) => g,
                Err(_) => return CKR_GENERAL_ERROR,
            };
            if !st.initialized {
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            }
            let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(card) = st.slot_card(slot_id).cloned() else {
                return CKR_TOKEN_NOT_PRESENT;
            };
            let Some(sess) = st.sessions.get_mut(&h_session) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(slot) = sess.active_decrypt else {
                return CKR_OPERATION_NOT_INITIALIZED;
            };
            if p_data.is_null() {
                let Some(max_len) = expected_signature_len(&card, slot) else {
                    return CKR_DEVICE_REMOVED;
                };
                unsafe {
                    *pul_data_len = max_len as CK_ULONG;
                }
                return CKR_OK;
            }
            sess.active_decrypt = None;
            (card, slot)
        };
        let ct = if ul_encrypted_data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_encrypted_data, ul_encrypted_data_len as usize) }
        };
        match card.decrypt_rsa(slot, ct) {
            Ok(plain) => {
                let cap = unsafe { *pul_data_len } as usize;
                if cap < plain.len() {
                    unsafe {
                        *pul_data_len = plain.len() as CK_ULONG;
                    }
                    return CKR_BUFFER_TOO_SMALL;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(plain.as_ptr(), p_data, plain.len());
                    *pul_data_len = plain.len() as CK_ULONG;
                }
                CKR_OK
            }
            Err(e) => map_card_error(e),
        }
    })
}

unsafe extern "C" fn c_verify_init(
    h_session: CK_SESSION_HANDLE,
    p_mechanism: CK_MECHANISM_PTR,
    h_key: CK_OBJECT_HANDLE,
) -> CK_RV {
    ffi_guard(|| {
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(card) = st.slot_card(slot_id).cloned() else {
            return CKR_TOKEN_NOT_PRESENT;
        };
        if !card.is_present() {
            return CKR_DEVICE_REMOVED;
        }
        let Some(slot) = verify_handle_to_slot(h_key) else {
            return CKR_KEY_HANDLE_INVALID;
        };
        let mechanism = match unsafe { parse_mechanism(p_mechanism) } {
            Ok(m) => m,
            Err(rv) => return rv,
        };
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        sess.active_verify = Some(ActiveSign {
            slot,
            mechanism,
            buffer: Vec::new(),
            multipart_started: false,
        });
        CKR_OK
    })
}

unsafe extern "C" fn c_verify(
    h_session: CK_SESSION_HANDLE,
    p_data: CK_BYTE_PTR,
    ul_data_len: CK_ULONG,
    p_signature: CK_BYTE_PTR,
    ul_signature_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if (ul_data_len > 0 && p_data.is_null()) || (ul_signature_len > 0 && p_signature.is_null())
        {
            return CKR_ARGUMENTS_BAD;
        }
        let (card, active) = {
            let mut st = match state().lock() {
                Ok(g) => g,
                Err(_) => return CKR_GENERAL_ERROR,
            };
            if !st.initialized {
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            }
            let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(card) = st.slot_card(slot_id).cloned() else {
                return CKR_TOKEN_NOT_PRESENT;
            };
            let Some(sess) = st.sessions.get_mut(&h_session) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(active) = sess.active_verify.take() else {
                return CKR_OPERATION_NOT_INITIALIZED;
            };
            (card, active)
        };
        let data = if ul_data_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_data, ul_data_len as usize) }
        };
        let sig = if ul_signature_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_signature, ul_signature_len as usize) }
        };
        match card.verify(
            active.slot,
            active.mechanism,
            data,
            sig,
            EcdsaEncoding::RawFixed,
        ) {
            Ok(true) => CKR_OK,
            Ok(false) => CKR_SIGNATURE_INVALID,
            Err(e) => map_card_error(e),
        }
    })
}

unsafe extern "C" fn c_verify_update(
    h_session: CK_SESSION_HANDLE,
    p_part: CK_BYTE_PTR,
    ul_part_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_part_len > 0 && p_part.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let mut st = match state().lock() {
            Ok(g) => g,
            Err(_) => return CKR_GENERAL_ERROR,
        };
        if !st.initialized {
            return CKR_CRYPTOKI_NOT_INITIALIZED;
        }
        let Some(sess) = st.sessions.get_mut(&h_session) else {
            return CKR_SESSION_HANDLE_INVALID;
        };
        let Some(ref mut active) = sess.active_verify else {
            return CKR_OPERATION_NOT_INITIALIZED;
        };
        active.multipart_started = true;
        if ul_part_len > 0 {
            let chunk = unsafe { std::slice::from_raw_parts(p_part, ul_part_len as usize) };
            if active.buffer.len().saturating_add(chunk.len()) > 64 * 1024 * 1024 {
                sess.active_verify = None;
                return CKR_DATA_LEN_RANGE;
            }
            active.buffer.extend_from_slice(chunk);
        }
        CKR_OK
    })
}

unsafe extern "C" fn c_verify_final(
    h_session: CK_SESSION_HANDLE,
    p_signature: CK_BYTE_PTR,
    ul_signature_len: CK_ULONG,
) -> CK_RV {
    ffi_guard(|| {
        if ul_signature_len > 0 && p_signature.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let (card, active) = {
            let mut st = match state().lock() {
                Ok(g) => g,
                Err(_) => return CKR_GENERAL_ERROR,
            };
            if !st.initialized {
                return CKR_CRYPTOKI_NOT_INITIALIZED;
            }
            let Some(slot_id) = st.sessions.get(&h_session).map(|s| s.slot_id) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(card) = st.slot_card(slot_id).cloned() else {
                return CKR_TOKEN_NOT_PRESENT;
            };
            let Some(sess) = st.sessions.get_mut(&h_session) else {
                return CKR_SESSION_HANDLE_INVALID;
            };
            let Some(active) = sess.active_verify.take() else {
                return CKR_OPERATION_NOT_INITIALIZED;
            };
            (card, active)
        };
        let sig = if ul_signature_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(p_signature, ul_signature_len as usize) }
        };
        match card.verify(
            active.slot,
            active.mechanism,
            &active.buffer,
            sig,
            EcdsaEncoding::RawFixed,
        ) {
            Ok(true) => CKR_OK,
            Ok(false) => CKR_SIGNATURE_INVALID,
            Err(e) => map_card_error(e),
        }
    })
}

unsafe extern "C" fn c_wait_for_slot_event(
    flags: CK_FLAGS,
    p_slot: CK_SLOT_ID_PTR,
    p_reserved: CK_VOID_PTR,
) -> CK_RV {
    ffi_guard(|| {
        if p_slot.is_null() || !p_reserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
        let dont_block = (flags & CKF_DONT_BLOCK) != 0;
        loop {
            let (found, watch_first) = {
                let mut st = match state().lock() {
                    Ok(g) => g,
                    Err(_) => return CKR_GENERAL_ERROR,
                };
                if !st.initialized {
                    return CKR_CRYPTOKI_NOT_INITIALIZED;
                }
                let mut changed = None;
                for (idx, entry) in st.slots.iter_mut().enumerate() {
                    let seq = entry.card.slot_event_seq();
                    if seq != entry.last_reported_seq {
                        entry.last_reported_seq = seq;
                        changed = Some(idx as CK_SLOT_ID);
                        break;
                    }
                }
                let first = st
                    .slots
                    .first()
                    .map(|e| (e.card.clone(), e.last_reported_seq));
                (changed, first)
            };
            if let Some(slot_id) = found {
                unsafe {
                    *p_slot = slot_id;
                }
                return CKR_OK;
            }
            if dont_block {
                return CKR_NO_EVENT;
            }
            if let Some((card, seq)) = watch_first {
                let _ = card.wait_for_slot_event(seq, || {
                    state().lock().map(|g| !g.initialized).unwrap_or(true)
                });
            } else {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    })
}

// --- Unsupported PKCS#11 v2.40 stubs (read-only eID token) ---
unsafe extern "C" fn stub_init_token(
    _: CK_SLOT_ID,
    _: CK_UTF8CHAR_PTR,
    _: CK_ULONG,
    _: CK_UTF8CHAR_PTR,
) -> CK_RV {
    CKR_TOKEN_WRITE_PROTECTED
}
unsafe extern "C" fn stub_get_operation_state(
    _: CK_SESSION_HANDLE,
    _: CK_BYTE_PTR,
    _: CK_ULONG_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_set_operation_state(
    _: CK_SESSION_HANDLE,
    _: CK_BYTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE,
    _: CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_create_object(
    _: CK_SESSION_HANDLE,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    CKR_TOKEN_WRITE_PROTECTED
}
unsafe extern "C" fn stub_copy_object(
    _: CK_SESSION_HANDLE,
    _: CK_OBJECT_HANDLE,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    CKR_TOKEN_WRITE_PROTECTED
}
unsafe extern "C" fn stub_destroy_object(_: CK_SESSION_HANDLE, _: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_TOKEN_WRITE_PROTECTED
}
unsafe extern "C" fn stub_get_object_size(
    _: CK_SESSION_HANDLE,
    _: CK_OBJECT_HANDLE,
    _: CK_ULONG_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_set_attribute_value(
    _: CK_SESSION_HANDLE,
    _: CK_OBJECT_HANDLE,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
) -> CK_RV {
    CKR_TOKEN_WRITE_PROTECTED
}
unsafe extern "C" fn stub_2(_: CK_SESSION_HANDLE, _: CK_MECHANISM_PTR) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_2_h(_: CK_SESSION_HANDLE, _: CK_OBJECT_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_3(
    _: CK_SESSION_HANDLE,
    _: CK_MECHANISM_PTR,
    _: CK_OBJECT_HANDLE,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_3_in(_: CK_SESSION_HANDLE, _: CK_BYTE_PTR, _: CK_ULONG) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_3_out(_: CK_SESSION_HANDLE, _: CK_BYTE_PTR, _: CK_ULONG_PTR) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_5(
    _: CK_SESSION_HANDLE,
    _: CK_BYTE_PTR,
    _: CK_ULONG,
    _: CK_BYTE_PTR,
    _: CK_ULONG_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_gen_key(
    _: CK_SESSION_HANDLE,
    _: CK_MECHANISM_PTR,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_gen_key_pair(
    _: CK_SESSION_HANDLE,
    _: CK_MECHANISM_PTR,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE_PTR,
    _: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_wrap_key(
    _: CK_SESSION_HANDLE,
    _: CK_MECHANISM_PTR,
    _: CK_OBJECT_HANDLE,
    _: CK_OBJECT_HANDLE,
    _: CK_BYTE_PTR,
    _: CK_ULONG_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_unwrap_key(
    _: CK_SESSION_HANDLE,
    _: CK_MECHANISM_PTR,
    _: CK_OBJECT_HANDLE,
    _: CK_BYTE_PTR,
    _: CK_ULONG,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_derive_key(
    _: CK_SESSION_HANDLE,
    _: CK_MECHANISM_PTR,
    _: CK_OBJECT_HANDLE,
    _: CK_ATTRIBUTE_PTR,
    _: CK_ULONG,
    _: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    CKR_FUNCTION_NOT_SUPPORTED
}
unsafe extern "C" fn stub_1_fn_not_parallel(_: CK_SESSION_HANDLE) -> CK_RV {
    CKR_FUNCTION_NOT_PARALLEL
}
