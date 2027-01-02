//! Experimental Chromium WebUSB probe layered on top of the pure-Rust
//! [`firmica_ccid`] USB CCID Rev 1.1 framer and response parser.
//!
//! ## Browser Limitation (`kProtectedClasses`)
//!
//! Stock Chromium-based browsers (Chrome, Edge, Brave) enforce a built-in WebUSB blocklist
//! (`kProtectedClasses`) that rejects `USBDevice.claimInterface()` with `SecurityError` on
//! standard USB Smart Card class `0x0B` interfaces. Because of this browser policy, standard
//! CCID readers (including contact/contactless DNIe readers) cannot be claimed over WebUSB in
//! stock Chromium; only vendor-class (`0xFF`) interfaces or ChromeOS Isolated Web Apps using
//! the Web Smart Card API can access CCID hardware directly from the browser.
//!
//! For real-world browser signing with DNIe and PKCS#11 smart cards across Chrome, Firefox,
//! Edge, and Safari, use the **Firmica Desktop / AutoFirma local bridge** (`afirma://` +
//! `wss://127.0.0.1`) or the **Web eID** browser extension.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dioxus::prelude::*;
use firmica_ccid::{CcidCommandStatus, CcidExchangeLevel, CcidFramer, CcidIccStatus, CcidVoltage};
use serde::Deserialize;

/// Structured errors from a Chromium WebUSB CCID reader probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum WebUsbError {
    /// Browser does not expose `navigator.usb` (Firefox, Safari, or non-secure context).
    UnsupportedBrowser,
    /// Chromium blocked `claimInterface()` on USB Smart Card class `0x0B` (`kProtectedClasses`).
    ProtectedClassBlocked,
    /// User dismissed the USB device chooser dialog.
    Cancelled,
    /// Selected USB device has no CCID or vendor-class bulk interface.
    NoCcidInterface,
    /// OS PC/SC daemon or another application holds exclusive access to the USB interface.
    ReaderBusy(String),
    /// CCID framing or USB transfer error.
    Protocol(String),
}

impl WebUsbError {
    /// Honest user-facing guidance in Spanish or English.
    pub(crate) fn user_message(&self, es: bool) -> String {
        match self {
            Self::UnsupportedBrowser => if es {
                "WebUSB no está disponible en este navegador (Firefox/Safari) o sin HTTPS. Usa el puente Firmica Escritorio / AutoFirma o la extensión Web eID arriba."
            } else {
                "WebUSB is not available in this browser (Firefox/Safari) or outside HTTPS. Use the Firmica Desktop / AutoFirma local bridge or the Web eID extension above."
            }
            .to_owned(),
            Self::ProtectedClassBlocked => if es {
                "Chromium bloquea el acceso WebUSB a lectores estándar de tarjeta inteligente (clase USB 0x0B, política kProtectedClasses). Para usar tu DNIe o tarjeta PKCS#11 en el navegador, utiliza el puente local Firmica Escritorio / AutoFirma o la extensión Web eID arriba."
            } else {
                "Stock Chromium blocks WebUSB access to standard USB Smart Card readers (USB class 0x0B, kProtectedClasses policy). To sign with your DNIe or PKCS#11 smart card in the browser, use the Firmica Desktop / AutoFirma local bridge or the Web eID extension above."
            }
            .to_owned(),
            Self::Cancelled => if es {
                "Selección de lector USB cancelada."
            } else {
                "USB reader selection cancelled."
            }
            .to_owned(),
            Self::NoCcidInterface => if es {
                "El dispositivo USB seleccionado no expone una interfaz CCID (0x0B) o bulk compatible."
            } else {
                "The selected USB device does not expose a compatible CCID (0x0B) or bulk interface."
            }
            .to_owned(),
            Self::ReaderBusy(detail) => if es {
                format!("El lector USB está en uso por el servicio PC/SC del sistema ({detail}). Usa Firmica Escritorio o Web eID arriba.")
            } else {
                format!("The USB reader is held by the OS PC/SC service ({detail}). Use Firmica Desktop or Web eID above.")
            },
            Self::Protocol(detail) => if es {
                format!("No se pudo comunicar con el lector CCID: {detail}")
            } else {
                format!("Could not communicate with the CCID reader: {detail}")
            },
        }
    }
}

/// Classify a raw WebUSB JavaScript error string into a typed [`WebUsbError`].
pub(crate) fn classify_webusb_error(raw: &str) -> WebUsbError {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("protected class")
        || lower.contains("protected interface")
        || (lower.contains("securityerror") && lower.contains("claim"))
        || lower.contains("blocklist")
    {
        return WebUsbError::ProtectedClassBlocked;
    }
    if lower.contains("no device selected") || lower.contains("notfounderror") {
        return WebUsbError::Cancelled;
    }
    if lower.contains("unable to claim")
        || lower.contains("access denied")
        || lower.contains("busy")
        || lower.contains("networkerror")
    {
        return WebUsbError::ReaderBusy(raw.to_owned());
    }
    WebUsbError::Protocol(raw.to_owned())
}

#[derive(Deserialize)]
struct JsCcidProbe {
    ok: bool,
    #[serde(default)]
    code: String,
    #[serde(default)]
    product_name: String,
    #[serde(default)]
    manufacturer_name: String,
    #[serde(default)]
    response_b64: String,
    #[serde(default)]
    error: String,
}

/// Information returned after powering on a USB CCID smart card via WebUSB.
#[derive(Clone, Debug)]
pub(crate) struct WebUsbCcidReader {
    pub reader_name: String,
    pub atr_bytes: Vec<u8>,
    pub is_dnie: bool,
}

/// Attempt to probe a USB CCID reader via WebUSB (vendor-class `0xFF` or unlocked environments).
///
/// Always sends `PC_to_RDR_IccPowerOff`, releases the USB interface, and closes the device
/// before returning. Fails with [`WebUsbError::ProtectedClassBlocked`] when stock Chromium
/// enforces `kProtectedClasses` on standard USB Smart Card class `0x0B`.
pub(crate) async fn probe_usb_ccid_reader() -> Result<WebUsbCcidReader, WebUsbError> {
    let mut framer = CcidFramer::new(0, CcidExchangeLevel::ShortApdu);
    let (power_on_seq, power_on_frame) = framer.encode_power_on(CcidVoltage::Auto);
    let (_power_off_seq, power_off_frame) = framer.encode_power_off();

    let script = r#"
const [powerOnB64, powerOffB64] = await dioxus.recv();
if (!navigator || !navigator.usb) {
  return { ok: false, code: 'unsupported', error: 'navigator.usb unavailable' };
}
const b64ToU8 = (s) => {
  const bin = atob(s);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
};
const u8ToB64 = (u8) => {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
};

let device = null;
let claimedIf = null;
let epOutNum = null;
try {
  device = await navigator.usb.requestDevice({
    filters: [{ classCode: 0x0B }, { classCode: 0xFF }],
  });
  await device.open();
  if (device.configuration === null) {
    await device.selectConfiguration(1);
  }
  let targetIf = null;
  for (const iface of device.configuration.interfaces) {
    const alt = iface.alternates.find((a) => a.interfaceClass === 0x0B || a.interfaceClass === 0xFF);
    if (alt) { targetIf = { num: iface.interfaceNumber, alt }; break; }
  }
  if (!targetIf) {
    return { ok: false, code: 'no_ccid', error: 'No CCID or vendor bulk interface found' };
  }
  try {
    await device.claimInterface(targetIf.num);
    claimedIf = targetIf.num;
  } catch (claimErr) {
    const msg = String(claimErr && claimErr.message ? claimErr.message : claimErr);
    const name = String(claimErr && claimErr.name ? claimErr.name : '');
    return { ok: false, code: name === 'SecurityError' ? 'protected' : 'error', error: `${name}: ${msg}` };
  }
  const epOut = targetIf.alt.endpoints.find((e) => e.direction === 'out' && e.type === 'bulk');
  const epIn = targetIf.alt.endpoints.find((e) => e.direction === 'in' && e.type === 'bulk');
  if (!epOut || !epIn) {
    return { ok: false, code: 'no_ccid', error: 'Bulk IN/OUT endpoints not found' };
  }
  epOutNum = epOut.endpointNumber;
  await device.transferOut(epOut.endpointNumber, b64ToU8(powerOnB64));
  let replyBytes = new Uint8Array(0);
  for (let wtx = 0; wtx <= 32; wtx++) {
    const reply = await device.transferIn(epIn.endpointNumber, 272);
    if (!reply.data || reply.data.byteLength < 10) break;
    replyBytes = new Uint8Array(reply.data.buffer, reply.data.byteOffset, reply.data.byteLength);
    // bStatus bits 7..6 == 0x80 means CCID Waiting Time Extension
    if ((replyBytes[7] & 0xC0) !== 0x80) break;
  }
  return {
    ok: true,
    code: 'ok',
    product_name: device.productName || 'USB CCID Reader',
    manufacturer_name: device.manufacturerName || '',
    response_b64: u8ToB64(replyBytes),
    error: '',
  };
} catch (err) {
  const msg = String(err && err.message ? err.message : err);
  const name = String(err && err.name ? err.name : '');
  return { ok: false, code: name || 'error', error: `${name}: ${msg}` };
} finally {
  if (device && device.opened) {
    if (claimedIf !== null && epOutNum !== null) {
      try { await device.transferOut(epOutNum, b64ToU8(powerOffB64)); } catch {}
    }
    if (claimedIf !== null) {
      try { await device.releaseInterface(claimedIf); } catch {}
    }
    try { await device.close(); } catch {}
  }
}
"#;
    let eval = document::eval(script);
    if eval
        .send((B64.encode(&power_on_frame), B64.encode(&power_off_frame)))
        .is_err()
    {
        return Err(WebUsbError::Protocol(
            "failed to invoke WebUSB bridge".to_owned(),
        ));
    }
    let res = eval
        .join::<JsCcidProbe>()
        .await
        .map_err(|_| WebUsbError::Protocol("WebUSB bridge call failed".to_owned()))?;
    if !res.ok {
        return Err(match res.code.as_str() {
            "unsupported" => WebUsbError::UnsupportedBrowser,
            "protected" => WebUsbError::ProtectedClassBlocked,
            "no_ccid" => WebUsbError::NoCcidInterface,
            _ => classify_webusb_error(&res.error),
        });
    }
    let raw_reply = B64
        .decode(res.response_b64.as_bytes())
        .map_err(|_| WebUsbError::Protocol("invalid base64 CCID reply".to_owned()))?;
    let parsed = CcidFramer::decode_response(&raw_reply, 0, power_on_seq)
        .map_err(|e| WebUsbError::Protocol(format!("CCID decode error: {e}")))?;
    if parsed.icc_status == CcidIccStatus::NoIccPresent {
        return Err(WebUsbError::Protocol("no smart card in slot".to_owned()));
    }
    if parsed.cmd_status == CcidCommandStatus::Failed {
        return Err(WebUsbError::Protocol(format!(
            "CCID power-on failed (bError=0x{:02X})",
            parsed.error
        )));
    }
    let is_dnie = firmica_dnie::is_dnie_atr(&parsed.data);
    let reader_name = if res.manufacturer_name.is_empty() {
        res.product_name
    } else {
        format!("{} {}", res.manufacturer_name, res.product_name)
    };
    Ok(WebUsbCcidReader {
        reader_name,
        atr_bytes: parsed.data,
        is_dnie,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_chromium_protected_class_error() {
        assert_eq!(
            classify_webusb_error(
                "SecurityError: Failed to execute 'claimInterface' on 'USBDevice': The requested interface implements a protected class."
            ),
            WebUsbError::ProtectedClassBlocked
        );
        assert_eq!(
            classify_webusb_error("NotFoundError: No device selected."),
            WebUsbError::Cancelled
        );
        assert!(matches!(
            classify_webusb_error("NetworkError: Unable to claim interface."),
            WebUsbError::ReaderBusy(_)
        ));
    }
}
