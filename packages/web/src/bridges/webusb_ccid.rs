//! Experimental zero-install USB CCID smart-card bridge over Chromium `WebUSB`
//! (`navigator.usb`, USB Smart Card Class `0x0B`).
//!
//! Speaks standard USB CCID (`PC_to_RDR_IccPowerOn` = `0x62`) directly from the browser
//! to detect connected readers and Spanish DNIe ATRs (`firmica_dnie::is_dnie_atr`).
//! Requires a Chromium-based browser and non-exclusive OS access (on Linux/macOS/Windows,
//! if the OS PC/SC daemon holds the reader, use the Firmica Desktop local bridge instead).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dioxus::prelude::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct JsCcidProbe {
    ok: bool,
    #[serde(default)]
    product_name: String,
    #[serde(default)]
    manufacturer_name: String,
    #[serde(default)]
    atr_b64: String,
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

/// Prompt the user to select a USB CCID smart-card reader in Chromium and power on the card.
pub(crate) async fn probe_usb_ccid_reader() -> Result<WebUsbCcidReader, String> {
    let script = r#"
if (!navigator || !navigator.usb) {
  return { ok: false, error: 'WebUSB is only available in Chromium-based browsers (Chrome, Edge, Brave) over HTTPS or localhost.' };
}
let device = null;
try {
  device = await navigator.usb.requestDevice({ filters: [{ classCode: 0x0B }] });
  await device.open();
  if (device.configuration === null) {
    await device.selectConfiguration(1);
  }
  let ccidIf = null;
  for (const iface of device.configuration.interfaces) {
    const alt = iface.alternates.find((a) => a.interfaceClass === 0x0B);
    if (alt) { ccidIf = { num: iface.interfaceNumber, alt }; break; }
  }
  if (!ccidIf) {
    await device.close();
    return { ok: false, error: 'Selected USB device does not expose a CCID smart-card interface (class 0x0B).' };
  }
  await device.claimInterface(ccidIf.num);
  const epOut = ccidIf.alt.endpoints.find((e) => e.direction === 'out' && e.type === 'bulk');
  const epIn = ccidIf.alt.endpoints.find((e) => e.direction === 'in' && e.type === 'bulk');
  if (!epOut || !epIn) {
    await device.close();
    return { ok: false, error: 'USB CCID bulk endpoints not found.' };
  }
  // PC_to_RDR_IccPowerOn (0x62): 10-byte CCID header, slot 0, seq 1, auto voltage (0x00)
  const powerOn = new Uint8Array([0x62, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
  await device.transferOut(epOut.endpointNumber, powerOn);
  const reply = await device.transferIn(epIn.endpointNumber, 272);
  let atrB64 = '';
  if (reply.data && reply.data.byteLength > 10 && reply.data.getUint8(0) === 0x80) {
    const len = reply.data.getUint32(1, true);
    const slice = new Uint8Array(reply.data.buffer, reply.data.byteOffset + 10, Math.min(len, reply.data.byteLength - 10));
    atrB64 = btoa(String.fromCharCode(...slice));
  }
  await device.releaseInterface(ccidIf.num);
  await device.close();
  return {
    ok: true,
    product_name: device.productName || 'USB CCID Reader',
    manufacturer_name: device.manufacturerName || '',
    atr_b64: atrB64,
    error: '',
  };
} catch (err) {
  if (device && device.opened) { try { await device.close(); } catch {} }
  return {
    ok: false,
    error: String(err && err.message ? err.message : err),
  };
}
"#;
    let res = document::eval(script)
        .join::<JsCcidProbe>()
        .await
        .map_err(|_| "WebUSB CCID call failed".to_owned())?;
    if !res.ok {
        return Err(res.error);
    }
    let atr_bytes = if res.atr_b64.is_empty() {
        Vec::new()
    } else {
        B64.decode(res.atr_b64.as_bytes()).unwrap_or_default()
    };
    let is_dnie = firmica_dnie::is_dnie_atr(&atr_bytes);
    let reader_name = if res.manufacturer_name.is_empty() {
        res.product_name
    } else {
        format!("{} {}", res.manufacturer_name, res.product_name)
    };
    Ok(WebUsbCcidReader {
        reader_name,
        atr_bytes,
        is_dnie,
    })
}
