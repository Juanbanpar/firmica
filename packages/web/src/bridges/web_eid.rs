//! European `Web eID` browser extension bridge (`window.postMessage` protocol).
//!
//! Used by European public administrations (Estonia, Finland, Croatia, Luxembourg,
//! Belgium, etc.) to authenticate and sign with PKCS#11 national eID cards directly
//! from web applications via the open-source Web eID extension + native PKCS#11 host.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dioxus::prelude::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct JsWebEidAuth {
    ok: bool,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    signature_algorithm: String,
    #[serde(default)]
    error: String,
}

/// Result of a Web eID PKCS#11 authentication handshake.
#[derive(Clone, Debug)]
pub(crate) struct WebEidAuthResult {
    pub certificate_der: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub algorithm_label: String,
}

/// Authenticate with a PKCS#11 eID token via the installed `Web eID` browser extension.
pub(crate) async fn authenticate(lang: &str) -> Result<WebEidAuthResult, String> {
    let script = r#"
const [lang] = await dioxus.recv();
const nonceBytes = new Uint8Array(32);
crypto.getRandomValues(nonceBytes);
const challengeNonce = btoa(String.fromCharCode(...nonceBytes));

return await new Promise((resolve) => {
  let settled = false;
  const finish = (res) => {
    if (settled) return;
    settled = true;
    window.removeEventListener('message', onMessage);
    resolve(res);
  };
  const timer = setTimeout(() => finish({
    ok: false,
    error: 'Web eID extension did not respond. Install the open-source Web eID browser extension & native app, or use Firmica Desktop.',
  }), 45000);

  const onMessage = (ev) => {
    if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
    if (ev.data.action === 'web-eid:authenticate-success') {
      clearTimeout(timer);
      const alg = ev.data.algorithm && ev.data.algorithm.cryptoAlgorithm
        ? `${ev.data.algorithm.cryptoAlgorithm}/${ev.data.algorithm.hashFunction || ''}`
        : 'PKCS#11';
      finish({
        ok: true,
        certificate: String(ev.data.unverifiedCertificate || ''),
        signature: String(ev.data.signature || ''),
        signature_algorithm: alg,
        error: '',
      });
    } else if (ev.data.action === 'web-eid:authenticate-failure') {
      clearTimeout(timer);
      finish({
        ok: false,
        error: String((ev.data.error && ev.data.error.message) || ev.data.error || 'Web eID authentication cancelled or failed'),
      });
    }
  };

  window.addEventListener('message', onMessage);
  window.postMessage({
    action: 'web-eid:authenticate',
    challengeNonce,
    options: { lang: lang || 'en' },
  }, window.location.origin);
});
"#;
    let eval = document::eval(script);
    if eval.send((lang,)).is_err() {
        return Err("Could not contact Web eID extension".to_owned());
    }
    let res = eval
        .join::<JsWebEidAuth>()
        .await
        .map_err(|_| "Web eID bridge failed".to_owned())?;
    if !res.ok {
        return Err(res.error);
    }
    let cert = B64
        .decode(res.certificate.trim().as_bytes())
        .map_err(|_| "Invalid Web eID certificate encoding".to_owned())?;
    let sig = B64
        .decode(res.signature.trim().as_bytes())
        .map_err(|_| "Invalid Web eID signature encoding".to_owned())?;
    Ok(WebEidAuthResult {
        certificate_der: cert,
        signature_bytes: sig,
        algorithm_label: res.signature_algorithm,
    })
}
