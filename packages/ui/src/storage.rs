//! Local WebView `localStorage` helpers shared by sidebar, template, and drawing preferences.

use dioxus::prelude::*;
use serde::{de::DeserializeOwned, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) async fn get_string(key: &str) -> Option<String> {
    document::eval(&format!(
        "try {{ return localStorage.getItem('{key}'); }} catch {{ return null; }}"
    ))
    .join::<Option<String>>()
    .await
    .ok()
    .flatten()
    .filter(|value| !value.is_empty())
}

pub(crate) fn set_string_fire_and_forget(key: &str, value: &str) {
    let eval = document::eval(&format!(
        "try {{ localStorage.setItem('{key}', await dioxus.recv()); }} catch {{}}"
    ));
    let _ = eval.send(value);
}

pub(crate) async fn set_or_remove_string(key: &str, value: Option<&str>) -> bool {
    let eval = match value {
        Some(value) => {
            let eval = document::eval(&format!(
                "try {{ localStorage.setItem('{key}', await dioxus.recv()); return true; }} catch {{ return false; }}"
            ));
            if eval.send(value).is_err() {
                return false;
            }
            eval
        }
        None => document::eval(&format!(
            "try {{ localStorage.removeItem('{key}'); return true; }} catch {{ return false; }}"
        )),
    };
    eval.join::<bool>().await.unwrap_or(false)
}

#[cfg(feature = "local-signing")]
pub(crate) async fn get_json<T: DeserializeOwned>(key: &str) -> Option<T> {
    #[derive(serde::Deserialize)]
    struct Wrapped<T> {
        value: Option<T>,
    }
    let mut eval = document::eval(&format!(
        "try {{ dioxus.send({{ value: JSON.parse(localStorage.getItem('{key}') || 'null') }}); }} catch {{ dioxus.send({{ value: null }}); }} await dioxus.recv();"
    ));
    let stored = eval.recv::<Wrapped<T>>().await;
    let _ = eval.send(true);
    stored.ok().and_then(|wrapped| wrapped.value)
}

#[cfg(feature = "local-signing")]
pub(crate) async fn set_json<T: Serialize + ?Sized>(key: &str, value: &T) -> bool {
    let eval = document::eval(&format!(
        "try {{ localStorage.setItem('{key}', JSON.stringify(await dioxus.recv())); return true; }} catch {{ return false; }}"
    ));
    eval.send(value).is_ok() && eval.join::<bool>().await.unwrap_or(false)
}

#[cfg(feature = "local-signing")]
pub(crate) fn timestamp_id(prefix: &str) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    format!("{prefix}-{millis}")
}
