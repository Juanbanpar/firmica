//! ISO/IEC 7816-4 APDU state machine implementing `SELECT`, `READ BINARY`, `VERIFY`,
//! `MSE:SET` (`00 22 41 B6`), `PSO:COMPUTE DIGITAL SIGNATURE` (`00 2A 9E 9A`), and
//! `GET RESPONSE` (`00 C0 00 00`) over [`dnie_sim_core::VirtualCard`].

use crate::{
    apdu::{
        sw_bytes_remaining, sw_verify_retries, CommandApdu, ResponseApdu, SW_AUTH_METHOD_BLOCKED,
        SW_CONDITIONS_NOT_SATISFIED, SW_FILE_NOT_FOUND, SW_INS_NOT_SUPPORTED, SW_OK,
        SW_REF_DATA_NOT_FOUND, SW_SECURITY_NOT_SATISFIED, SW_UNKNOWN, SW_WRONG_DATA,
        SW_WRONG_LENGTH, SW_WRONG_P1P2,
    },
    cwa14890::CwaCardState,
    emrtd::{td1_mrz_info, EMRTD_AID},
    pace::PaceCardState,
    pkcs15::{encode_fcp, Pkcs15Filesystem, ISOAPPLET_AID, PKCS15_AID},
};
use dnie_sim_core::{
    apdu_ins_name, format_apdu_for_trace, state::PublicKeyDetails, CardError, DigestKind,
    EcdsaEncoding, KeySlot, SignMechanism, TraceConfig, TraceEvent, TraceSink, VirtualCard,
};
use std::{str::FromStr, time::Instant};

/// Standard contactless/virtual ISO 7816-4 T=1 ATR used by OpenSC `IsoApplet` over `vpcd`.
pub const ISOAPPLET_ATR: &[u8] = &[0x3B, 0x80, 0x80, 0x01, 0x01];

/// Real Spanish DNIe 3.0 historical ATR (`6A 44 4E 49 65` = `jDNIe`) for raw APDU profiling.
pub const DNIE30_RAW_ATR: &[u8] = &[
    0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x44, 0x4E, 0x49, 0x65, 0x10, 0x02, 0x4C, 0x34, 0x01,
    0x13, 0x03, 0x90, 0x00,
];

/// APDU presentation profile served over `vpcd`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ApduProfile {
    /// OpenSC `IsoApplet` AID (`F276A288BCFBA69D34F31001`) + standard ISO 7816-15 PKCS#15.
    /// Works out of the box with stock unpatched `pcscd` + `vpcd` + `opensc-pkcs11.so`.
    #[default]
    IsoAppletPkcs15,
    /// DNIe 3.0 ATR (`3B:7F:96:...6A:44:4E:49:65...`) + `3F00/5015` filesystem + `601F`/`6020`
    /// test CVCs for raw APDU inspection without mandatory Secure Messaging.
    DnieRaw,
    /// Contact Spanish DNIe 3.0 / 4.0 CEN CWA-14890 Secure Messaging responder (synthetic
    /// test-CVCA ISO 9796-2 CVCs, 2-key 3DES-CBC + Retail MAC SM, and DNIe 8-byte-header
    /// zlib-compressed certificates).
    DnieCwa14890,
    /// Contactless DNIe 3.0 / 4.0 NFC mode requiring CAN/MRZ + BSI TR-03110 PACE Secure Messaging
    /// before accessing eMRTD data groups or PKCS#15 signing objects (`EF.CardAccess` `01 1C`
    /// remains readable pre-PACE).
    DnieNfcPace,
}

impl FromStr for ApduProfile {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "isoapplet" | "isoapplet-pkcs15" | "pkcs15" => Ok(Self::IsoAppletPkcs15),
            "dnie-raw" | "dnie" => Ok(Self::DnieRaw),
            "dnie-cwa14890" | "cwa14890" | "cwa" => Ok(Self::DnieCwa14890),
            "dnie-nfc-pace" | "pace" | "nfc" => Ok(Self::DnieNfcPace),
            other => Err(format!(
                "unknown APDU profile '{other}' (expected 'isoapplet-pkcs15', 'dnie-raw', 'dnie-cwa14890', or 'dnie-nfc-pace')"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct SecurityEnvironment {
    key_slot: KeySlot,
    alg_ref: u8,
}

const MAX_CHAINED_APDU_DATA: usize = 8192;

#[derive(Clone, Debug)]
struct ChainedCommand {
    ins: u8,
    p1: u8,
    p2: u8,
    data: Vec<u8>,
}

/// ISO/IEC 7816-4 virtual smart card processor wrapping [`VirtualCard`].
pub struct Iso7816Card {
    card: VirtualCard,
    profile: ApduProfile,
    powered: bool,
    current_df: Vec<u8>,
    selected_ef: Option<Vec<u8>>,
    security_env: Option<SecurityEnvironment>,
    pending_response: Vec<u8>,
    chained_cmd: Option<ChainedCommand>,
    pace: PaceCardState,
    cwa: CwaCardState,
    trace: TraceSink,
}

impl Iso7816Card {
    /// Construct a new ISO 7816-4 virtual card handler around `card`.
    pub fn new(card: VirtualCard, profile: ApduProfile) -> Self {
        let curve = card.config().pace_curve;
        Self {
            card,
            profile,
            powered: false,
            current_df: vec![0x3F, 0x00],
            selected_ef: None,
            security_env: None,
            pending_response: Vec::new(),
            chained_cmd: None,
            pace: PaceCardState::new(curve),
            cwa: CwaCardState::new(),
            trace: TraceSink::new(TraceConfig::Off),
        }
    }

    /// Attach a [`TraceSink`] to log every Command/Response APDU with safe secret redaction.
    pub fn with_trace(mut self, trace: TraceSink) -> Self {
        self.trace = trace;
        self
    }

    /// Access the underlying shared [`VirtualCard`].
    pub fn virtual_card(&self) -> &VirtualCard {
        &self.card
    }

    /// Power off the card and clear volatile session state.
    pub fn power_off(&mut self) {
        self.powered = false;
        self.reset_volatile();
    }

    /// Power on the card.
    pub fn power_on(&mut self) {
        self.powered = true;
        self.reset_volatile();
    }

    /// Warm-reset the card.
    pub fn reset(&mut self) {
        self.reset_volatile();
    }

    fn reset_volatile(&mut self) {
        self.current_df = vec![0x3F, 0x00];
        self.selected_ef = None;
        self.security_env = None;
        self.pending_response.clear();
        self.chained_cmd = None;
        self.pace.reset();
        self.cwa.reset();
        self.card.reset_volatile_state();
    }

    /// Return the ATR bytes for `vpcd` (`0x04` Get ATR), or empty slice when card is absent.
    pub fn atr(&self) -> &'static [u8] {
        if !self.card.is_present() {
            return &[];
        }
        match self.profile {
            ApduProfile::IsoAppletPkcs15 => ISOAPPLET_ATR,
            ApduProfile::DnieRaw | ApduProfile::DnieCwa14890 | ApduProfile::DnieNfcPace => {
                DNIE30_RAW_ATR
            }
        }
    }

    fn filesystem(&self) -> Option<Pkcs15Filesystem> {
        Pkcs15Filesystem::from_card_with_compression(
            &self.card,
            self.profile == ApduProfile::DnieCwa14890,
        )
    }

    /// Process one raw ISO/IEC 7816-4 Command APDU and return the raw Response APDU bytes.
    pub fn process_apdu(&mut self, raw: &[u8]) -> Vec<u8> {
        let started = Instant::now();
        let resp = if !self.card.is_present() {
            ResponseApdu::status(SW_UNKNOWN)
        } else {
            match CommandApdu::parse(raw) {
                Ok(c) => self.dispatch(&c),
                Err(sw) => ResponseApdu::status(sw),
            }
        };
        if self.trace.is_enabled() {
            let op = raw
                .get(1)
                .map(|&ins| apdu_ins_name(ins))
                .unwrap_or("INVALID")
                .to_owned();
            let detail = format_apdu_for_trace(raw, self.trace.redact_secrets());
            let status = format!("{:02X}{:02X}", resp.sw[0], resp.sw[1]);
            self.trace.record(&TraceEvent {
                interface: "apdu".to_owned(),
                op,
                detail,
                status,
                duration_us: started.elapsed().as_micros() as u64,
            });
        }
        resp.to_bytes()
    }

    fn dispatch(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // Clear pending response buffer unless this command is GET RESPONSE (INS = 0xC0).
        if cmd.ins != 0xC0 {
            self.pending_response.clear();
        }

        // DNIe proprietary chip serial read (90 B8 00 00 07)
        if cmd.cla == 0x90 && cmd.ins == 0xB8 && cmd.p1 == 0x00 && cmd.p2 == 0x00 {
            return self.cwa.handle_get_chip_serial();
        }

        // Contact DNIe CEN CWA-14890 mutual authentication and 3DES-CBC/Retail-MAC SM
        if self.profile == ApduProfile::DnieCwa14890 {
            if cmd.is_secure_messaging() {
                let Some(sm) = self.cwa.session_mut() else {
                    return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
                };
                let plain_cmd = match sm.unwrap_command(cmd) {
                    Ok(c) => c,
                    Err(sw) => return ResponseApdu::status(sw),
                };
                let plain_resp = self.dispatch_plaintext(&plain_cmd, true);
                return self
                    .cwa
                    .session_mut()
                    .expect("CWA SM active")
                    .wrap_response(&plain_resp);
            }
            if cmd.ins == 0x22 && cmd.p1 == 0x81 && cmd.p2 == 0xB6 {
                return self.cwa.handle_mse_set_verify(&cmd.data);
            }
            if cmd.ins == 0x2A && cmd.p1 == 0x00 && cmd.p2 == 0xAE {
                return self.cwa.handle_verify_certificate(&cmd.data);
            }
            if cmd.ins == 0x22 && (cmd.p1 == 0xC1 || cmd.p1 == 0x81) && cmd.p2 == 0xA4 {
                return self.cwa.handle_mse_set_at(&cmd.data);
            }
            if cmd.ins == 0x84 && cmd.p1 == 0x00 && cmd.p2 == 0x00 {
                return self.cwa.handle_get_challenge();
            }
            if cmd.ins == 0x82 && cmd.p1 == 0x00 && cmd.p2 == 0x00 {
                return self.cwa.handle_external_authenticate(&cmd.data);
            }
            if cmd.ins == 0x88 && cmd.p1 == 0x00 && cmd.p2 == 0x00 {
                return self.cwa.handle_internal_authenticate(&cmd.data);
            }
        }

        // PACE handshake commands (MSE:Set AT = 00 22 C1 A4, GENERAL AUTHENTICATE = 10/00 86)
        // must be handled before generic command chaining because PACE uses CLA=0x10 on steps 1..3.
        if cmd.ins == 0x22 && cmd.p1 == 0xC1 && cmd.p2 == 0xA4 {
            return self.pace.handle_mse_set_at(&cmd.data);
        }
        if cmd.ins == 0x86 && cmd.p1 == 0x00 && cmd.p2 == 0x00 {
            let cfg = self.card.config();
            let mrz_seed = td1_mrz_info(&cfg).pace_key_seed();
            return self
                .pace
                .handle_general_authenticate(&cfg.can, &mrz_seed, &cmd.data);
        }

        // Transparently unwrap ISO 7816-4 Secure Messaging (CLA = 0x0C) when PACE is active.
        if cmd.is_secure_messaging() {
            let Some(sm) = self.pace.session_mut() else {
                return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
            };
            let plain_cmd = match sm.unwrap_command(cmd) {
                Ok(c) => c,
                Err(sw) => return ResponseApdu::status(sw),
            };
            let plain_resp = self.dispatch_plaintext(&plain_cmd, true);
            return self
                .pace
                .session_mut()
                .expect("SM session active")
                .wrap_response(&plain_resp);
        }

        self.dispatch_plaintext(cmd, false)
    }

    fn requires_pace(&self) -> bool {
        self.profile == ApduProfile::DnieNfcPace || self.card.config().require_pace
    }

    fn is_pre_pace_allowed(&self, cmd: &CommandApdu) -> bool {
        match cmd.ins {
            // Selecting MF (3F00) or EF.CardAccess (011C) is allowed prior to PACE
            0xA4 => {
                (cmd.p1 == 0x00 && (cmd.data.is_empty() || cmd.data == [0x3F, 0x00]))
                    || (matches!(cmd.p1, 0x00 | 0x02 | 0x08 | 0x09)
                        && (cmd.data == [0x01, 0x1C] || cmd.data == [0x3F, 0x00, 0x01, 0x1C]))
            }
            // READ BINARY is allowed pre-PACE strictly when EF.CardAccess (3F00/011C) is selected
            0xB0 => self.selected_ef.as_deref() == Some(&[0x3F, 0x00, 0x01, 0x1C]),
            _ => false,
        }
    }

    fn dispatch_plaintext(&mut self, cmd: &CommandApdu, via_sm: bool) -> ResponseApdu {
        if self.requires_pace() && !via_sm && !self.is_pre_pace_allowed(cmd) {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        }
        if self.profile == ApduProfile::DnieCwa14890
            && !via_sm
            && matches!(cmd.ins, 0x20 | 0x24 | 0x2C | 0x22 | 0x2A)
        {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        }

        // ISO/IEC 7816-4 command chaining (CLA bit 4 = 0x10) for long payloads (e.g. RSA-3072 PSO:CDS).
        if cmd.is_chained() {
            match &mut self.chained_cmd {
                Some(chain) if chain.ins == cmd.ins && chain.p1 == cmd.p1 && chain.p2 == cmd.p2 => {
                    if chain.data.len().saturating_add(cmd.data.len()) > MAX_CHAINED_APDU_DATA {
                        self.chained_cmd = None;
                        return ResponseApdu::status(SW_WRONG_LENGTH);
                    }
                    chain.data.extend_from_slice(&cmd.data);
                }
                _ => {
                    if cmd.data.len() > MAX_CHAINED_APDU_DATA {
                        self.chained_cmd = None;
                        return ResponseApdu::status(SW_WRONG_LENGTH);
                    }
                    self.chained_cmd = Some(ChainedCommand {
                        ins: cmd.ins,
                        p1: cmd.p1,
                        p2: cmd.p2,
                        data: cmd.data.clone(),
                    });
                }
            }
            return ResponseApdu::status(SW_OK);
        }

        let effective_cmd;
        let cmd = if let Some(mut chain) = self.chained_cmd.take() {
            if chain.ins == cmd.ins && chain.p1 == cmd.p1 && chain.p2 == cmd.p2 {
                if chain.data.len().saturating_add(cmd.data.len()) > MAX_CHAINED_APDU_DATA {
                    return ResponseApdu::status(SW_WRONG_LENGTH);
                }
                chain.data.extend_from_slice(&cmd.data);
                effective_cmd = CommandApdu {
                    cla: cmd.cla,
                    ins: cmd.ins,
                    p1: cmd.p1,
                    p2: cmd.p2,
                    data: chain.data,
                    le: cmd.le,
                };
                &effective_cmd
            } else {
                cmd
            }
        } else {
            cmd
        };

        match cmd.ins {
            0xA4 => self.handle_select(cmd),
            0xB0 => self.handle_read_binary(cmd),
            0xCA => self.handle_get_data(cmd),
            0x20 => self.handle_verify(cmd),
            0x24 => self.handle_change_reference_data(cmd),
            0x2C => self.handle_reset_retry_counter(cmd),
            0x22 => self.handle_mse_set(cmd),
            0x2A => self.handle_pso(cmd),
            0xC0 => self.handle_get_response(cmd),
            0x84 => self.handle_get_challenge(cmd),
            0x88 => self.handle_internal_authenticate(cmd),
            _ => ResponseApdu::status(SW_INS_NOT_SUPPORTED),
        }
    }

    fn handle_select(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        let Some(fs) = self.filesystem() else {
            return ResponseApdu::status(SW_UNKNOWN);
        };
        let want_fcp = (cmd.p2 & 0x0C) != 0x0C;

        match cmd.p1 {
            // Select by DF Name (AID)
            0x04 => {
                if cmd.data.as_slice() == ISOAPPLET_AID {
                    self.current_df = vec![0x3F, 0x00];
                    self.selected_ef = None;
                    if want_fcp {
                        // IsoApplet API v1.0 info bytes [major, minor, features]
                        return ResponseApdu::ok(vec![0x01, 0x00, 0x2F]);
                    }
                    return ResponseApdu::status(SW_OK);
                }
                if cmd.data.as_slice() == PKCS15_AID {
                    self.current_df = vec![0x3F, 0x00, 0x50, 0x15];
                    self.selected_ef = None;
                    if want_fcp {
                        return ResponseApdu::ok(encode_fcp([0x50, 0x15], true, 0));
                    }
                    return ResponseApdu::status(SW_OK);
                }
                if cmd.data.as_slice() == EMRTD_AID {
                    self.current_df = vec![0x3F, 0x00];
                    self.selected_ef = None;
                    if want_fcp {
                        return ResponseApdu::ok(encode_fcp([0x3F, 0x00], true, 0));
                    }
                    return ResponseApdu::status(SW_OK);
                }
                ResponseApdu::status(SW_FILE_NOT_FOUND)
            }
            // Select MF / child DF / child EF by 2-byte FID
            0x00..=0x02 => {
                if cmd.data.is_empty() && cmd.p1 == 0x00 {
                    self.current_df = vec![0x3F, 0x00];
                    self.selected_ef = None;
                    return if want_fcp {
                        ResponseApdu::ok(encode_fcp([0x3F, 0x00], true, 0))
                    } else {
                        ResponseApdu::status(SW_OK)
                    };
                }
                if cmd.data.len() != 2 {
                    return ResponseApdu::status(SW_WRONG_LENGTH);
                }
                let fid = [cmd.data[0], cmd.data[1]];
                let candidate = if fid == [0x3F, 0x00] {
                    vec![0x3F, 0x00]
                } else {
                    let mut p = self.current_df.clone();
                    p.extend_from_slice(&fid);
                    p
                };
                self.select_resolved_path(&fs, candidate, fid, want_fcp)
            }
            // Select by path from MF (0x08) or from current DF (0x09)
            0x08 | 0x09 => {
                if cmd.data.len() < 2 || !cmd.data.len().is_multiple_of(2) {
                    return ResponseApdu::status(SW_WRONG_LENGTH);
                }
                let mut candidate = if cmd.p1 == 0x08 {
                    if cmd.data.starts_with(&[0x3F, 0x00]) {
                        Vec::new()
                    } else {
                        vec![0x3F, 0x00]
                    }
                } else {
                    self.current_df.clone()
                };
                candidate.extend_from_slice(&cmd.data);
                let fid = [
                    candidate[candidate.len() - 2],
                    candidate[candidate.len() - 1],
                ];
                self.select_resolved_path(&fs, candidate, fid, want_fcp)
            }
            _ => ResponseApdu::status(SW_WRONG_P1P2),
        }
    }

    fn select_resolved_path(
        &mut self,
        fs: &Pkcs15Filesystem,
        path: Vec<u8>,
        fid: [u8; 2],
        want_fcp: bool,
    ) -> ResponseApdu {
        if fs.is_dir(&path) {
            self.current_df = path;
            self.selected_ef = None;
            return if want_fcp {
                ResponseApdu::ok(encode_fcp(fid, true, 0))
            } else {
                ResponseApdu::status(SW_OK)
            };
        }
        if let Some(content) = fs.get_file(&path) {
            // Update current_df to parent directory when selecting via absolute path
            if path.len() >= 4 {
                let parent = path[..path.len() - 2].to_vec();
                if fs.is_dir(&parent) {
                    self.current_df = parent;
                }
            }
            self.selected_ef = Some(path);
            return if want_fcp {
                ResponseApdu::ok(encode_fcp(fid, false, content.len()))
            } else {
                ResponseApdu::status(SW_OK)
            };
        }
        ResponseApdu::status(SW_FILE_NOT_FOUND)
    }

    fn handle_get_data(&self, cmd: &CommandApdu) -> ResponseApdu {
        // OpenSC card-isoApplet.c `isoApplet_get_info`: GET DATA 00 CA 01 01 03
        // Returns 3 bytes: [major=0x01, minor=0x00, features=0x2F]
        // (ISOAPPLET_VERSION_V1 = 0x0100; EXT_APDU | SECURE_RANDOM | ECC | RSA_PSS | RSA_4096).
        if self.profile == ApduProfile::IsoAppletPkcs15 && cmd.p1 == 0x01 && cmd.p2 == 0x01 {
            return ResponseApdu::ok(vec![0x01, 0x00, 0x2F]);
        }
        ResponseApdu::status(SW_REF_DATA_NOT_FOUND)
    }

    fn handle_read_binary(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        let Some(ref ef_path) = self.selected_ef else {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        };
        let Some(fs) = self.filesystem() else {
            return ResponseApdu::status(SW_UNKNOWN);
        };
        let Some(content) = fs.get_file(ef_path) else {
            return ResponseApdu::status(SW_FILE_NOT_FOUND);
        };
        let offset = (((cmd.p1 & 0x7F) as usize) << 8) | (cmd.p2 as usize);
        if offset > content.len() {
            return ResponseApdu::status(SW_WRONG_P1P2);
        }
        let max_len = cmd.le.unwrap_or(256);
        let available = &content[offset..];
        let take = available.len().min(max_len);
        ResponseApdu::ok(available[..take].to_vec())
    }

    fn handle_verify(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // P2 is the PIN reference (0x01 / 0x81 = User PIN)
        let pin_ref = cmd.p2 & 0x7F;
        if pin_ref != 0x01 && pin_ref != 0x00 {
            return ResponseApdu::status(SW_REF_DATA_NOT_FOUND);
        }
        let st = self.card.status();
        // Empty data queries PIN status / remaining retries per ISO 7816-4 §7.5.6
        if cmd.data.is_empty() {
            if st.pin_locked {
                return ResponseApdu::status(SW_AUTH_METHOD_BLOCKED);
            }
            if st.user_logged_in {
                return ResponseApdu::status(SW_OK);
            }
            return ResponseApdu::status(sw_verify_retries(st.pin_retries_left));
        }

        // Strip trailing 0x00 or 0xFF padding bytes per PKCS#15 `needs-padding`
        let mut pin = cmd.data.as_slice();
        while pin.last().is_some_and(|&b| b == 0x00 || b == 0xFF) {
            pin = &pin[..pin.len() - 1];
        }

        // In ISO 7816-4 / OpenSC, VERIFY satisfies both session login and a fresh
        // single-use userConsent check for the upcoming PSO:CDS command.
        let res = if st.user_logged_in {
            self.card.verify_context_pin(Some(pin))
        } else {
            self.card
                .verify_user_pin(Some(pin))
                .and_then(|()| self.card.verify_context_pin(Some(pin)))
        };
        match res {
            Ok(()) => ResponseApdu::status(SW_OK),
            Err(CardError::PinLocked) => ResponseApdu::status(SW_AUTH_METHOD_BLOCKED),
            Err(CardError::PinIncorrect { retries_left }) => {
                ResponseApdu::status(sw_verify_retries(retries_left))
            }
            Err(_) => ResponseApdu::status(SW_UNKNOWN),
        }
    }

    fn handle_change_reference_data(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // ISO/IEC 7816-4 §7.5.7: P1=0x00 (old || new), P2=0x01 or 0x81 (User PIN)
        let pin_ref = cmd.p2 & 0x7F;
        if cmd.p1 != 0x00 || (pin_ref != 0x01 && pin_ref != 0x00) {
            return ResponseApdu::status(SW_WRONG_P1P2);
        }
        // OpenSC isoApplet pads storedLength=16 bytes for both old and new PINs (total 32 bytes),
        // or splits evenly when both have equal length.
        let (old_raw, new_raw) = if cmd.data.len() == 32 {
            (&cmd.data[..16], &cmd.data[16..])
        } else if cmd.data.len() >= 8 && cmd.data.len().is_multiple_of(2) {
            let half = cmd.data.len() / 2;
            (&cmd.data[..half], &cmd.data[half..])
        } else {
            return ResponseApdu::status(SW_WRONG_LENGTH);
        };
        let old_pin = trim_pin_padding(old_raw);
        let new_pin = trim_pin_padding(new_raw);
        match self.card.change_user_pin(Some(old_pin), new_pin) {
            Ok(()) => ResponseApdu::status(SW_OK),
            Err(CardError::PinLocked) => ResponseApdu::status(SW_AUTH_METHOD_BLOCKED),
            Err(CardError::PinIncorrect { retries_left }) => {
                ResponseApdu::status(sw_verify_retries(retries_left))
            }
            Err(CardError::InvalidPin) => ResponseApdu::status(SW_WRONG_LENGTH),
            Err(_) => ResponseApdu::status(SW_UNKNOWN),
        }
    }

    fn handle_reset_retry_counter(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // ISO/IEC 7816-4 §7.5.10: P1=0x00 (PUK || new PIN), P2=0x01 or 0x81 (User PIN)
        let pin_ref = cmd.p2 & 0x7F;
        if cmd.p1 != 0x00 || (pin_ref != 0x01 && pin_ref != 0x00) {
            return ResponseApdu::status(SW_WRONG_P1P2);
        }
        let (puk_raw, new_raw) = if cmd.data.len() == 32 {
            (&cmd.data[..16], &cmd.data[16..])
        } else if cmd.data.len() >= 12 {
            let puk_len = self.card.config().puk.len();
            if cmd.data.len() > puk_len {
                (&cmd.data[..puk_len], &cmd.data[puk_len..])
            } else {
                return ResponseApdu::status(SW_WRONG_LENGTH);
            }
        } else {
            return ResponseApdu::status(SW_WRONG_LENGTH);
        };
        let puk = trim_pin_padding(puk_raw);
        let Ok(new_pin) = std::str::from_utf8(trim_pin_padding(new_raw)) else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };
        match self.card.unblock_pin(puk, new_pin) {
            Ok(()) => ResponseApdu::status(SW_OK),
            Err(CardError::PinIncorrect { .. }) => ResponseApdu::status(SW_SECURITY_NOT_SATISFIED),
            Err(CardError::InvalidPin) => ResponseApdu::status(SW_WRONG_LENGTH),
            Err(_) => ResponseApdu::status(SW_UNKNOWN),
        }
    }

    fn handle_mse_set(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // MSE:SET for Digital Signature Template: P1=0x41 (SET for computation), P2=0xB6 (DST)
        if cmd.p1 != 0x41 || cmd.p2 != 0xB6 {
            return ResponseApdu::status(SW_WRONG_P1P2);
        }
        let mut key_ref: Option<u8> = None;
        let mut alg_ref: u8 = 0x11; // default RSA PKCS#1 v1.5
        let mut i = 0;
        while i + 2 <= cmd.data.len() {
            let tag = cmd.data[i];
            let len = cmd.data[i + 1] as usize;
            i += 2;
            if i + len > cmd.data.len() {
                return ResponseApdu::status(SW_WRONG_DATA);
            }
            let val = &cmd.data[i..i + len];
            match tag {
                0x80 if len == 1 => alg_ref = val[0],
                0x83 | 0x84 if !val.is_empty() => key_ref = Some(*val.last().unwrap()),
                _ => {}
            }
            i += len;
        }
        let slot = match key_ref {
            Some(0x01) => KeySlot::Authentication,
            Some(0x02) => KeySlot::Signature,
            _ => return ResponseApdu::status(SW_REF_DATA_NOT_FOUND),
        };
        self.security_env = Some(SecurityEnvironment {
            key_slot: slot,
            alg_ref,
        });
        ResponseApdu::status(SW_OK)
    }

    fn handle_pso(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // PSO:COMPUTE DIGITAL SIGNATURE = P1=0x9E, P2=0x9A
        if cmd.p1 != 0x9E || cmd.p2 != 0x9A {
            return ResponseApdu::status(SW_WRONG_P1P2);
        }
        let Some(env) = self.security_env else {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        };
        let pk = match self.card.public_key_details(env.key_slot) {
            Ok(pk) => pk,
            Err(_) => return ResponseApdu::status(SW_UNKNOWN),
        };
        let (mechanism, ecdsa_encoding) = match pk {
            PublicKeyDetails::Rsa { .. } => match env.alg_ref {
                0x12 => {
                    let (digest, salt_len) = match cmd.data.len() {
                        48 => (DigestKind::Sha384, 48),
                        64 => (DigestKind::Sha512, 64),
                        _ => (DigestKind::Sha256, 32),
                    };
                    (
                        SignMechanism::RsaPssRawHash { digest, salt_len },
                        EcdsaEncoding::Asn1Der,
                    )
                }
                0x13 => (
                    SignMechanism::RsaPssRawHash {
                        digest: DigestKind::Sha384,
                        salt_len: 48,
                    },
                    EcdsaEncoding::Asn1Der,
                ),
                0x14 => (
                    SignMechanism::RsaPssRawHash {
                        digest: DigestKind::Sha512,
                        salt_len: 64,
                    },
                    EcdsaEncoding::Asn1Der,
                ),
                // Default ISO 7816-4 / IsoApplet RSA PKCS#1 v1.5 over DigestInfo
                _ => (SignMechanism::RsaPkcsRawDigestInfo, EcdsaEncoding::Asn1Der),
            },
            PublicKeyDetails::Ec { .. } => (SignMechanism::EcdsaRawHash, EcdsaEncoding::Asn1Der),
        };

        let sig = match self
            .card
            .sign(env.key_slot, mechanism, &cmd.data, ecdsa_encoding)
        {
            Ok(s) => s,
            Err(CardError::NotLoggedIn | CardError::ContextAuthRequired) => {
                return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
            }
            Err(CardError::PinLocked) => return ResponseApdu::status(SW_AUTH_METHOD_BLOCKED),
            Err(CardError::UnsupportedMechanism) => return ResponseApdu::status(SW_WRONG_DATA),
            Err(_) => return ResponseApdu::status(SW_UNKNOWN),
        };

        let max_first = cmd.le.unwrap_or(256);
        if sig.len() <= max_first {
            ResponseApdu::ok(sig)
        } else {
            let first = sig[..max_first].to_vec();
            self.pending_response = sig[max_first..].to_vec();
            ResponseApdu {
                data: first,
                sw: sw_bytes_remaining(self.pending_response.len()),
            }
        }
    }

    fn handle_get_response(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        if self.pending_response.is_empty() {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        }
        let want = cmd.le.unwrap_or(256);
        let take = self.pending_response.len().min(want);
        let chunk: Vec<u8> = self.pending_response.drain(..take).collect();
        if self.pending_response.is_empty() {
            ResponseApdu::ok(chunk)
        } else {
            ResponseApdu {
                data: chunk,
                sw: sw_bytes_remaining(self.pending_response.len()),
            }
        }
    }

    fn handle_get_challenge(&self, cmd: &CommandApdu) -> ResponseApdu {
        let len = cmd.le.unwrap_or(8).min(64);
        let mut buf = vec![0u8; len];
        if openssl::rand::rand_bytes(&mut buf).is_err() {
            return ResponseApdu::status(SW_UNKNOWN);
        }
        ResponseApdu::ok(buf)
    }

    fn handle_internal_authenticate(&mut self, cmd: &CommandApdu) -> ResponseApdu {
        // ICAO Doc 9303 Part 11 Active Authentication: 00 88 00 00 08 <RND.IFD> 00
        if cmd.p1 != 0x00 || cmd.p2 != 0x00 {
            return ResponseApdu::status(SW_WRONG_P1P2);
        }
        let Ok(challenge): Result<[u8; 8], _> = cmd.data.as_slice().try_into() else {
            return ResponseApdu::status(SW_WRONG_LENGTH);
        };
        let sig = match self.card.sign_active_auth(&challenge) {
            Ok(s) => s,
            Err(_) => return ResponseApdu::status(SW_UNKNOWN),
        };
        let max_first = cmd.le.unwrap_or(256);
        if sig.len() <= max_first {
            ResponseApdu::ok(sig)
        } else {
            let first = sig[..max_first].to_vec();
            self.pending_response = sig[max_first..].to_vec();
            ResponseApdu {
                data: first,
                sw: sw_bytes_remaining(self.pending_response.len()),
            }
        }
    }
}

fn trim_pin_padding(mut pin: &[u8]) -> &[u8] {
    while pin.last().is_some_and(|&b| b == 0x00 || b == 0xFF) {
        pin = &pin[..pin.len() - 1];
    }
    pin
}
