//! Browser smart-card & PKCS#11 bridges for European and Spanish eID ecosystems:
//!
//! - [`afirma`]: Spanish e-Gov standard (`afirma://` + `wss://127.0.0.1` Protocol 4.1)
//!   connecting to locally installed Firmica Desktop or AutoFirma (OS store, Firefox NSS,
//!   PKCS#11 smartcards, and direct PC/SC DNIe across every browser).
//! - [`web_eid`]: European administration standard (`web-eid` browser extension + native
//!   PKCS#11 host used in Estonia, Finland, Croatia, Luxembourg, Belgium).
//! - [`webusb_ccid`]: Experimental zero-install Chromium WebUSB CCID (`classCode: 0x0B`)
//!   smartcard reader probe & APDU channel.

pub(crate) mod afirma;
pub(crate) mod web_eid;
pub(crate) mod webusb_ccid;

use dioxus::prelude::*;
use serde::Deserialize;

/// Snapshot of runtime browser capabilities relevant to signing and smartcard bridges.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub(crate) struct BrowserBridgeCapabilities {
    pub secure_context: bool,
    pub web_crypto: bool,
    pub web_usb: bool,
    pub web_eid_detected: bool,
    pub local_storage: bool,
}

/// Probe browser runtime APIs (WebCrypto, WebUSB, Web eID extension, localStorage).
pub(crate) async fn probe_capabilities() -> BrowserBridgeCapabilities {
    let script = r#"
const caps = {
  secure_context: !!window.isSecureContext,
  web_crypto: !!(window.crypto && window.crypto.subtle),
  web_usb: !!(navigator && navigator.usb),
  web_eid_detected: false,
  local_storage: false,
};
try {
  localStorage.setItem('org.firmica.probe', '1');
  localStorage.removeItem('org.firmica.probe');
  caps.local_storage = true;
} catch {}

// Brief non-blocking Web eID extension status probe (window.postMessage).
caps.web_eid_detected = await new Promise((resolve) => {
  let done = false;
  const finish = (v) => { if (!done) { done = true; window.removeEventListener('message', onMsg); resolve(v); } };
  const onMsg = (ev) => {
    if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
    if (ev.data.action === 'web-eid:status-success' || ev.data.action === 'web-eid:status-failure') {
      finish(true);
    }
  };
  window.addEventListener('message', onMsg);
  try { window.postMessage({ action: 'web-eid:status' }, window.location.origin); } catch {}
  setTimeout(() => finish(false), 350);
});
return caps;
"#;
    document::eval(script)
        .join::<BrowserBridgeCapabilities>()
        .await
        .unwrap_or_default()
}
