//! Browser file-picker, Blob download, and unified `AppPreferences` storage helpers.
//!
//! Uses `dioxus::document::eval` so every file stays strictly inside browser memory
//! (zero network uploads) while compiling cleanly on both `wasm32` and host targets.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dioxus::prelude::*;
use firmica_core::preferences::AppPreferences;
use serde::Deserialize;
use ui::{ReportSaveOutcome, SelectedDocument, VerificationReportFile};

const PREFS_STORAGE_KEY: &str = "org.firmica.app-preferences.v2";

#[derive(Deserialize)]
struct JsPickedFile {
    name: String,
    data_b64: String,
}

#[derive(Deserialize)]
struct JsPickResponse {
    status: String,
    #[serde(default)]
    files: Vec<JsPickedFile>,
}

async fn pick_files_js(
    max_bytes: usize,
    multiple: bool,
    accept: &str,
) -> Result<Vec<SelectedDocument>, ()> {
    let script = r#"
const [maxBytes, multiple, accept] = await dioxus.recv();
const input = document.createElement('input');
input.type = 'file';
input.multiple = !!multiple;
if (accept) input.accept = accept;
input.style.display = 'none';
document.body.appendChild(input);

const readAsBase64 = (file) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => {
    const res = String(reader.result || '');
    const comma = res.indexOf(',');
    resolve(comma >= 0 ? res.slice(comma + 1) : '');
  };
  reader.onerror = () => reject(new Error('read failed'));
  reader.readAsDataURL(file);
});

return await new Promise((resolve) => {
  let settled = false;
  const finish = (payload) => {
    if (settled) return;
    settled = true;
    input.remove();
    resolve(payload);
  };
  input.addEventListener('cancel', () => finish({ status: 'cancelled', files: [] }));
  input.addEventListener('change', async () => {
    try {
      const selected = Array.from(input.files || []);
      if (!selected.length) return finish({ status: 'cancelled', files: [] });
      const out = [];
      for (const f of selected.slice(0, 20)) {
        if (f.size > maxBytes) return finish({ status: 'oversized', files: [] });
        const b64 = await readAsBase64(f);
        out.push({ name: f.name || 'document', data_b64: b64 });
      }
      finish({ status: 'ok', files: out });
    } catch {
      finish({ status: 'error', files: [] });
    }
  });
  input.click();
});
"#;
    let eval = document::eval(script);
    if eval.send((max_bytes, multiple, accept)).is_err() {
        return Err(());
    }
    let resp = eval.join::<JsPickResponse>().await.map_err(|_| ())?;
    match resp.status.as_str() {
        "cancelled" => Ok(Vec::new()),
        "ok" => {
            let mut docs = Vec::with_capacity(resp.files.len());
            for item in resp.files {
                let bytes = B64.decode(item.data_b64.as_bytes()).map_err(|_| ())?;
                if bytes.len() > max_bytes {
                    return Err(());
                }
                docs.push(SelectedDocument::new(item.name, bytes));
            }
            Ok(docs)
        }
        _ => Err(()),
    }
}

/// Prompt the user to select a single local file from their device (never uploaded).
pub(crate) async fn pick_single_file(
    max_bytes: usize,
    accept: &str,
) -> Result<Option<SelectedDocument>, ()> {
    let mut files = pick_files_js(max_bytes, false, accept).await?;
    Ok(files.pop())
}

/// Prompt the user to select up to 20 local files for batch verification (never uploaded).
pub(crate) async fn pick_multiple_files(
    max_bytes: usize,
    accept: &str,
) -> Result<Vec<SelectedDocument>, ()> {
    pick_files_js(max_bytes, true, accept).await
}

/// Trigger a client-side browser download for generated signatures or reports.
pub(crate) async fn download_bytes(filename: &str, mime: &str, bytes: &[u8]) -> bool {
    let script = r#"
const [filename, mime, b64] = await dioxus.recv();
try {
  const binary = atob(b64);
  const arr = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) arr[i] = binary.charCodeAt(i);
  const blob = new Blob([arr], { type: mime || 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    a.remove();
  }, 1500);
  return true;
} catch {
  return false;
}
"#;
    let eval = document::eval(script);
    if eval.send((filename, mime, B64.encode(bytes))).is_err() {
        return false;
    }
    eval.join::<bool>().await.unwrap_or(false)
}

/// Save a [`VerificationReportFile`] via browser download.
pub(crate) async fn save_verification_report(file: VerificationReportFile) -> ReportSaveOutcome {
    let mime = match file.extension.as_str() {
        "json" => "application/json",
        "xml" => "application/xml",
        "md" => "text/markdown;charset=utf-8",
        _ => "application/octet-stream",
    };
    if download_bytes(&file.filename, mime, &file.bytes).await {
        ReportSaveOutcome::Saved
    } else {
        ReportSaveOutcome::Failed
    }
}

/// Load persisted [`AppPreferences`] from browser `localStorage`, falling back to defaults.
pub(crate) async fn load_preferences() -> AppPreferences {
    let raw = document::eval(&format!(
        "try {{ return localStorage.getItem('{PREFS_STORAGE_KEY}'); }} catch {{ return null; }}"
    ))
    .join::<Option<String>>()
    .await
    .ok()
    .flatten();
    raw.as_deref()
        .and_then(|json| AppPreferences::from_json_str(json).ok())
        .unwrap_or_default()
}

/// Persist [`AppPreferences`] to browser `localStorage`.
pub(crate) async fn save_preferences(prefs: &AppPreferences) -> bool {
    let Ok(json) = prefs.to_json_pretty() else {
        return false;
    };
    let eval = document::eval(&format!(
        "try {{ localStorage.setItem('{PREFS_STORAGE_KEY}', await dioxus.recv()); return true; }} catch {{ return false; }}"
    ));
    eval.send(json).is_ok() && eval.join::<bool>().await.unwrap_or(false)
}
