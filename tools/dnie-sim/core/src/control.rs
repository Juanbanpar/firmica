//! Live loopback JSON control protocol for runtime fault injection and card manipulation
//! (insert/remove, PIN lockout/reset, PIN-pad mode, `ALWAYS_AUTHENTICATE`, profile switch).

use crate::{
    profile::Preset,
    state::{CardStatus, FaultMode, KeySlot, RevocationReason, VirtualCard},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, BufReader, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::Duration,
};

/// Maximum control message line length (16 KiB).
const MAX_LINE_BYTES: usize = 16 * 1024;

/// Control command sent over loopback TCP to a running virtual card.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "kebab-case")]
pub enum ControlRequest {
    /// Query current card status.
    Status,
    /// Insert or remove the virtual card from the slot.
    SetPresent {
        /// `true` to insert, `false` to remove.
        present: bool,
    },
    /// Enable or disable PIN-pad (`CKF_PROTECTED_AUTHENTICATION_PATH`) mode.
    SetPinPad {
        /// Whether PIN-pad mode is active.
        enabled: bool,
    },
    /// Enable or disable `CKA_ALWAYS_AUTHENTICATE` / `userConsent` on `CertFirma`.
    SetAlwaysAuthenticate {
        /// Whether context re-authentication is required.
        enabled: bool,
    },
    /// Set fault-injection mode.
    SetFault {
        /// Fault mode to activate.
        fault: FaultMode,
    },
    /// Reset PIN retries to maximum and unlock the PIN.
    ResetPin,
    /// Immediately lock the user PIN (`retries = 0`).
    LockPin,
    /// Hot-swap the virtual card to a different built-in preset.
    SwitchProfile {
        /// Target preset.
        preset: Preset,
    },
    /// Revoke a certificate slot in the live CRL/OCSP responder.
    Revoke {
        /// Target certificate slot (`Authentication` or `Signature`).
        slot: KeySlot,
        /// RFC 5280 CRLReason code.
        reason: RevocationReason,
    },
    /// Clear revocation on a certificate slot in the live CRL/OCSP responder.
    Unrevoke {
        /// Target certificate slot (`Authentication` or `Signature`).
        slot: KeySlot,
    },
}

/// Control response returned by the virtual card server.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ControlResponse {
    /// Whether the command succeeded.
    pub ok: bool,
    /// Current card status after applying the command.
    pub status: CardStatus,
    /// Optional error message when `ok == false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Apply one [`ControlRequest`] directly to `card`.
pub fn apply_control(card: &VirtualCard, req: ControlRequest) -> ControlResponse {
    let mut error = None;
    match req {
        ControlRequest::Status => {}
        ControlRequest::SetPresent { present } => card.set_present(present),
        ControlRequest::SetPinPad { enabled } => card.set_pin_pad(enabled),
        ControlRequest::SetAlwaysAuthenticate { enabled } => card.set_always_authenticate(enabled),
        ControlRequest::SetFault { fault } => card.set_fault(fault),
        ControlRequest::ResetPin => card.reset_pin(),
        ControlRequest::LockPin => card.lock_pin(),
        ControlRequest::SwitchProfile { preset } => {
            if let Err(err) = card.switch_preset(preset) {
                error = Some(err.to_string());
            }
        }
        ControlRequest::Revoke { slot, reason } => card.revoke(slot, reason),
        ControlRequest::Unrevoke { slot } => card.unrevoke(slot),
    }
    ControlResponse {
        ok: error.is_none(),
        status: card.status(),
        error,
    }
}

/// Spawn a background loopback TCP control listener bound strictly to `127.0.0.1`.
/// Returns the bound [`SocketAddr`].
pub fn spawn_control_server(port: u16, card: VirtualCard) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let bound = listener.local_addr()?;
    thread::Builder::new()
        .name("dnie-sim-control".to_owned())
        .spawn(move || {
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else {
                    continue;
                };
                let _ = handle_client(stream, &card);
            }
        })?;
    Ok(bound)
}

fn handle_client(mut stream: TcpStream, card: &VirtualCard) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 || n > MAX_LINE_BYTES {
        return Ok(());
    }
    let resp = match serde_json::from_str::<ControlRequest>(line.trim()) {
        Ok(req) => apply_control(card, req),
        Err(err) => ControlResponse {
            ok: false,
            status: card.status(),
            error: Some(format!("invalid control request: {err}")),
        },
    };
    let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"ok\":false}".to_owned());
    out.push('\n');
    stream.write_all(out.as_bytes())?;
    stream.flush()
}

/// Send one [`ControlRequest`] to a running simulator control server at `addr` (e.g. `"127.0.0.1:35999"`).
pub fn send_control_command(addr: &str, req: &ControlRequest) -> io::Result<ControlResponse> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut payload =
        serde_json::to_string(req).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    payload.push('\n');
    stream.write_all(payload.as_bytes())?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    serde_json::from_str(line.trim()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::CardConfig;

    #[test]
    fn loopback_control_server_toggles_presence_and_faults() {
        let card = VirtualCard::new(CardConfig::default()).unwrap();
        let addr = spawn_control_server(0, card.clone()).unwrap();
        let addr_str = addr.to_string();

        let r1 = send_control_command(&addr_str, &ControlRequest::SetPresent { present: false })
            .unwrap();
        assert!(r1.ok);
        assert!(!r1.status.card_present);
        assert!(!card.is_present());

        let r2 = send_control_command(
            &addr_str,
            &ControlRequest::SetFault {
                fault: FaultMode::CorruptSignature,
            },
        )
        .unwrap();
        assert!(r2.ok);
        assert_eq!(r2.status.fault, FaultMode::CorruptSignature);
    }
}
