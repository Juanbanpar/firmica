//! Firmica / AutoFirma local WebSocket 4.1 bridge (`afirma://websocket` + `wss://127.0.0.1`).
//!
//! This is the exact browser-to-native bridge used by Spanish public administrations
//! (AEAT, Sede Electrónica, Cl@ve, Valide) so any browser (Firefox, Chrome, Edge, Safari)
//! can authenticate (`selectcert`) and sign (`sign`) using OS stores, Firefox NSS,
//! PKCS#11 smartcards, and direct PC/SC Spanish DNIe without browser extensions.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use dioxus::prelude::*;
use serde::Deserialize;

#[derive(Deserialize)]
struct JsAfirmaOutcome {
    ok: bool,
    #[serde(default)]
    payload: String,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    error: String,
}

/// Result returned by a local Firmica Desktop / AutoFirma WebSocket operation.
#[derive(Clone, Debug)]
pub(crate) struct AfirmaSignResult {
    pub signature_bytes: Vec<u8>,
    pub certificate_der: Option<Vec<u8>>,
}

/// Request a user-approved certificate from Firmica Desktop / AutoFirma (`afirma://selectcert`)
/// to authenticate or inspect a PKCS#11 / DNIe / OS-store certificate in the web app.
pub(crate) async fn select_certificate() -> Result<Vec<u8>, String> {
    let op_uri = "afirma://selectcert?ver=4&needcert=true";
    let res = run_local_websocket_op(op_uri).await?;
    decode_b64_flexible(&res.payload)
        .or_else(|_| decode_b64_flexible(&res.certificate))
        .map_err(|_| "invalid certificate payload returned by local client".to_owned())
}

/// Send a document to locally installed Firmica Desktop / AutoFirma (`afirma://sign`)
/// for native consent and signing with the user's OS store, PKCS#11 token, or DNIe.
pub(crate) async fn sign_document(
    document_bytes: &[u8],
    format_name: &str,
    algorithm_name: &str,
) -> Result<AfirmaSignResult, String> {
    let dat = URL_SAFE_NO_PAD.encode(document_bytes);
    let op_uri = format!(
        "afirma://sign?ver=4&format={format_name}&algorithm={algorithm_name}&needcert=true&dat={dat}"
    );
    let res = run_local_websocket_op(&op_uri).await?;
    let sig = decode_b64_flexible(&res.payload)
        .map_err(|_| "invalid signature payload returned by local client".to_owned())?;
    let cert = if res.certificate.is_empty() {
        None
    } else {
        decode_b64_flexible(&res.certificate).ok()
    };
    Ok(AfirmaSignResult {
        signature_bytes: sig,
        certificate_der: cert,
    })
}

fn decode_b64_flexible(raw: &str) -> Result<Vec<u8>, ()> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return Err(());
    }
    let padded = match cleaned.len() % 4 {
        2 => format!("{cleaned}=="),
        3 => format!("{cleaned}="),
        _ => cleaned,
    };
    base64::engine::general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map_err(|_| ())
}

async fn run_local_websocket_op(operation_uri: &str) -> Result<JsAfirmaOutcome, String> {
    let script = r#"
const [operationUri] = await dioxus.recv();
const ports = [49152, 49153, 49154];
const randBytes = new Uint8Array(16);
crypto.getRandomValues(randBytes);
const idSession = Array.from(randBytes, (b) => b.toString(16).padStart(2, '0')).join('');

// Trigger native afirma:// handler (Firmica Desktop or AutoFirma) in a hidden iframe.
try {
  const iframe = document.createElement('iframe');
  iframe.style.display = 'none';
  iframe.src = `afirma://websocket?ports=${ports.join(',')}&v=4&idsession=${idSession}`;
  document.body.appendChild(iframe);
  setTimeout(() => iframe.remove(), 2500);
} catch {}

const connectPort = (port) => new Promise((resolve, reject) => {
  try {
    const ws = new WebSocket(`wss://127.0.0.1:${port}/${idSession}`);
    const timer = setTimeout(() => { try { ws.close(); } catch {} reject(new Error('timeout')); }, 2500);
    ws.onopen = () => { clearTimeout(timer); resolve(ws); };
    ws.onerror = () => { clearTimeout(timer); reject(new Error('connect')); };
  } catch (e) {
    reject(e);
  }
});

let ws = null;
for (let attempt = 0; attempt < 8 && !ws; attempt++) {
  for (const port of ports) {
    try { ws = await connectPort(port); break; } catch {}
  }
  if (!ws) await new Promise((r) => setTimeout(r, 700));
}

if (!ws) {
  return {
    ok: false,
    error: 'Could not reach Firmica Desktop / AutoFirma on 127.0.0.1. Make sure Firmica Desktop is installed and browser trust is set up.',
  };
}

const sendRecv = (msg) => new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('Timed out waiting for desktop client response')), 120000);
  ws.onmessage = (ev) => { clearTimeout(timer); resolve(String(ev.data || '')); };
  ws.onerror = () => { clearTimeout(timer); reject(new Error('WebSocket error')); };
  ws.onclose = () => { clearTimeout(timer); reject(new Error('Desktop client closed connection')); };
  ws.send(msg);
});

try {
  const echo = await sendRecv(`echo=-idsession=${idSession}@EOF`);
  if (!echo.startsWith('OK')) {
    ws.close();
    return { ok: false, error: `Unexpected handshake response: ${echo}` };
  }
  const sep = operationUri.includes('?') ? '&' : '?';
  let reply = await sendRecv(`${operationUri}${sep}idsession=${idSession}@EOF`);
  while (reply === 'MEMORY_ERROR' || reply === 'WAIT') {
    await new Promise((r) => setTimeout(r, 1000));
    reply = await sendRecv(`getresult?idsession=${idSession}@EOF`);
  }
  ws.close();
  if (reply.startsWith('SAF_') || reply.startsWith('ERR')) {
    return { ok: false, error: reply };
  }
  const parts = reply.split('|');
  return {
    ok: true,
    payload: parts[0] || '',
    certificate: parts[1] || '',
    error: '',
  };
} catch (err) {
  try { ws.close(); } catch {}
  return { ok: false, error: String(err && err.message ? err.message : err) };
}
"#;
    let eval = document::eval(script);
    if eval.send((operation_uri,)).is_err() {
        return Err("Failed to invoke local bridge script".to_owned());
    }
    let outcome = eval
        .join::<JsAfirmaOutcome>()
        .await
        .map_err(|_| "Local bridge communication failed".to_owned())?;
    if outcome.ok {
        Ok(outcome)
    } else {
        Err(outcome.error)
    }
}
