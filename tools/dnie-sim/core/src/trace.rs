//! Privacy-preserving structured protocol tracing for APDU (`vpcd` / `nfc-bridge`) and
//! PKCS#11 operations.
//!
//! By default, PIN, PUK, and CAN payloads are redacted (`<redacted N bytes>`) so synthetic
//! or user-supplied secrets never appear in logs unless explicitly opted in.

use serde::Serialize;
use std::{
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// Output destination and redaction settings for protocol tracing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum TraceConfig {
    /// Tracing disabled.
    #[default]
    Off,
    /// Human-readable one-line trace printed to stderr.
    Stderr {
        /// Whether to mask PIN/PUK/CAN byte payloads (default `true`).
        redact_secrets: bool,
    },
    /// Line-delimited JSON events appended to a file.
    JsonFile {
        /// Target `.jsonl` file path.
        path: PathBuf,
        /// Whether to mask PIN/PUK/CAN byte payloads (default `true`).
        redact_secrets: bool,
    },
}

impl TraceConfig {
    /// Parse trace settings from `DNIE_SIM_TRACE` (`stderr`, `1`, or `json:/path/to/trace.jsonl`)
    /// and optional `DNIE_SIM_TRACE_SECRETS=1`.
    pub fn from_env() -> Self {
        let Ok(raw) = std::env::var("DNIE_SIM_TRACE") else {
            return Self::Off;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "0" || trimmed.eq_ignore_ascii_case("off") {
            return Self::Off;
        }
        let allow_secrets = std::env::var("DNIE_SIM_TRACE_SECRETS")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));
        let redact_secrets = !allow_secrets;
        if let Some(path) = trimmed.strip_prefix("json:") {
            Self::JsonFile {
                path: PathBuf::from(path.trim()),
                redact_secrets,
            }
        } else {
            Self::Stderr { redact_secrets }
        }
    }
}

/// One structured protocol trace event.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TraceEvent {
    /// Interface name (`"apdu"`, `"pkcs11"`, `"nfc"`).
    pub interface: String,
    /// Operation name (e.g. `"VERIFY"`, `"PSO:CDS"`, `"C_Sign"`).
    pub op: String,
    /// Safe summary / redacted payload.
    pub detail: String,
    /// Status word or PKCS#11 return code (e.g. `"9000"`, `"CKR_OK"`).
    pub status: String,
    /// Execution latency in microseconds.
    pub duration_us: u64,
}

/// Thread-safe protocol trace emitter.
#[derive(Clone)]
pub struct TraceSink {
    config: TraceConfig,
    lock: Arc<Mutex<()>>,
}

impl TraceSink {
    /// Create a trace sink with the given [`TraceConfig`].
    pub fn new(config: TraceConfig) -> Self {
        Self {
            config,
            lock: Arc::new(Mutex::new(())),
        }
    }

    /// Create a trace sink configured from environment variables.
    pub fn from_env() -> Self {
        Self::new(TraceConfig::from_env())
    }

    /// Whether tracing is enabled.
    pub fn is_enabled(&self) -> bool {
        !matches!(self.config, TraceConfig::Off)
    }

    /// Whether secrets should be redacted in trace output.
    pub fn redact_secrets(&self) -> bool {
        match self.config {
            TraceConfig::Off => true,
            TraceConfig::Stderr { redact_secrets }
            | TraceConfig::JsonFile { redact_secrets, .. } => redact_secrets,
        }
    }

    /// Emit one structured [`TraceEvent`].
    pub fn record(&self, event: &TraceEvent) {
        match &self.config {
            TraceConfig::Off => {}
            TraceConfig::Stderr { .. } => {
                let _g = self.lock.lock().unwrap();
                eprintln!(
                    "[dnie-sim:{}:{}us] {} {} -> {}",
                    event.interface, event.duration_us, event.op, event.detail, event.status
                );
            }
            TraceConfig::JsonFile { path, .. } => {
                let _g = self.lock.lock().unwrap();
                if let Ok(line) = serde_json::to_string(event) {
                    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
                        let _ = writeln!(file, "{line}");
                    }
                }
            }
        }
    }
}

/// Decode an ISO/IEC 7816-4 instruction byte into a readable mnemonic.
pub const fn apdu_ins_name(ins: u8) -> &'static str {
    match ins {
        0xA4 => "SELECT",
        0xB0 => "READ_BINARY",
        0xCA => "GET_DATA",
        0x20 => "VERIFY",
        0x24 => "CHANGE_REFERENCE_DATA",
        0x2C => "RESET_RETRY_COUNTER",
        0x22 => "MSE:SET",
        0x2A => "PSO:CDS",
        0x86 => "GENERAL_AUTHENTICATE",
        0xC0 => "GET_RESPONSE",
        0x84 => "GET_CHALLENGE",
        _ => "UNKNOWN_INS",
    }
}

/// Format a raw Command APDU for tracing, automatically redacting sensitive PIN/PUK/PACE payloads
/// when `redact_secrets` is `true`.
pub fn format_apdu_for_trace(raw: &[u8], redact_secrets: bool) -> String {
    if raw.len() < 4 {
        return format!("malformed({} bytes)", raw.len());
    }
    let header = format!(
        "{:02X} {:02X} {:02X} {:02X}",
        raw[0], raw[1], raw[2], raw[3]
    );
    let body = &raw[4..];
    if body.is_empty() {
        return header;
    }
    let sensitive_ins = matches!(raw[1], 0x20 | 0x24 | 0x2C) || ((raw[0] & 0x0C) == 0x0C);
    if redact_secrets && sensitive_ins {
        return format!("{header} <redacted {} bytes>", body.len());
    }
    let preview_len = body.len().min(32);
    let hex: String = body[..preview_len]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    if body.len() > preview_len {
        format!("{header} {hex}..({} bytes)", body.len())
    } else {
        format!("{header} {hex}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_pin_verify_apdu_by_default() {
        let mut apdu = vec![0x00, 0x20, 0x00, 0x81, 0x08];
        apdu.extend_from_slice(b"12345678");
        let redacted = format_apdu_for_trace(&apdu, true);
        assert!(redacted.contains("<redacted 9 bytes>"));
        assert!(!redacted.contains("31323334"));

        let unredacted = format_apdu_for_trace(&apdu, false);
        assert!(unredacted.contains("31323334"));
    }

    #[test]
    fn json_file_sink_writes_valid_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trace.jsonl");
        let sink = TraceSink::new(TraceConfig::JsonFile {
            path: path.clone(),
            redact_secrets: true,
        });
        sink.record(&TraceEvent {
            interface: "apdu".into(),
            op: "VERIFY".into(),
            detail: "00 20 00 81 <redacted 9 bytes>".into(),
            status: "9000".into(),
            duration_us: 42,
        });
        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
        assert_eq!(parsed["op"], "VERIFY");
        assert_eq!(parsed["status"], "9000");
    }
}
