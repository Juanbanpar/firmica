use crate::{tr, Card};
use dioxus::prelude::*;
use serde::Deserialize;

const READ_PREFERENCES: &str = r#"
const system = navigator.languages || [navigator.language];
try {
    return {
        system,
        language: localStorage.getItem("org.firmica.language"),
        appearance: localStorage.getItem("org.firmica.appearance"),
    };
} catch {
    return { system };
}
"#;

const WRITE_PREFERENCES: &str = r#"
const [language, appearance] = await dioxus.recv();
try {
    localStorage.setItem("org.firmica.language", language);
    localStorage.setItem("org.firmica.appearance", appearance);
    return true;
} catch {
    return false;
}
"#;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Language {
    #[default]
    System,
    English,
    Spanish,
}

impl Language {
    const fn value(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::English => "en",
            Self::Spanish => "es",
        }
    }

    fn from_preference(value: Option<&str>) -> Self {
        match value {
            Some("en") => Self::English,
            Some("es") => Self::Spanish,
            _ => Self::System,
        }
    }

    fn system(languages: &[String]) -> Self {
        languages
            .iter()
            .find_map(|tag| match tag.split('-').next() {
                Some(language) if language.eq_ignore_ascii_case("es") => Some(Self::Spanish),
                Some(language) if language.eq_ignore_ascii_case("en") => Some(Self::English),
                _ => None,
            })
            .unwrap_or(Self::English)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    const fn value(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    fn from_preference(value: Option<&str>) -> Self {
        match value {
            Some("light") => Self::Light,
            Some("dark") => Self::Dark,
            _ => Self::System,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Preferences {
    language: Language,
    appearance: Appearance,
    system_language: Language,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            language: Language::System,
            appearance: Appearance::System,
            system_language: Language::English,
        }
    }
}

impl Preferences {
    fn locale(self) -> Language {
        match self.language {
            Language::System => self.system_language,
            preferred => preferred,
        }
    }
}

#[derive(Deserialize)]
struct StoredPreferences {
    #[serde(default)]
    system: Vec<String>,
    language: Option<String>,
    appearance: Option<String>,
}

impl From<StoredPreferences> for Preferences {
    fn from(stored: StoredPreferences) -> Self {
        Self {
            language: Language::from_preference(stored.language.as_deref()),
            appearance: Appearance::from_preference(stored.appearance.as_deref()),
            system_language: Language::system(&stored.system),
        }
    }
}

#[derive(Clone, Copy)]
struct PreferencesState {
    current: Signal<Preferences>,
    loaded: Signal<bool>,
    saved: Signal<bool>,
}

/// Read the effective language anywhere in the app.
pub fn use_spanish() -> bool {
    use_context::<PreferencesState>().current.read().locale() == Language::Spanish
}

/// Provide application-wide locale and appearance using the platform WebView preferences store.
#[component]
pub fn PreferencesRoot(children: Element) -> Element {
    let mut current = use_signal(Preferences::default);
    let mut loaded = use_signal(|| false);
    let saved = use_signal(|| true);
    use_context_provider(|| PreferencesState {
        current,
        loaded,
        saved,
    });
    use_future(move || async move {
        if let Ok(stored) = document::eval(READ_PREFERENCES)
            .join::<StoredPreferences>()
            .await
        {
            current.set(stored.into());
        }
        loaded.set(true);
    });
    let preferences = current();
    let effective_lang = preferences.locale().value();
    use_effect(move || {
        let lang = current().locale().value();
        let _ = document::eval(&format!("document.documentElement.lang = '{lang}';"));
    });
    rsx! {
        div { class: "app-root", lang: effective_lang, "data-theme": preferences.appearance.value(),
            {children}
        }
    }
}

/// Centralized language and theme settings. Changes apply immediately.
#[component]
pub fn PreferencesPanel() -> Element {
    let mut state = use_context::<PreferencesState>();
    let settings = state.current.read();
    let es = settings.locale() == Language::Spanish;
    let enabled = (state.loaded)();
    let update = EventHandler::new(move |next: Preferences| {
        state.current.set(next);
        let writer = document::eval(WRITE_PREFERENCES);
        if writer
            .send((next.language.value(), next.appearance.value()))
            .is_err()
        {
            state.saved.set(false);
            return;
        }
        spawn(async move {
            let saved = writer.join::<bool>().await.unwrap_or(false);
            if *state.current.peek() == next {
                state.saved.set(saved);
            }
        });
    });
    rsx! {
        Card { class: "preferences-card",
            fieldset { class: "dx-radio-group", disabled: !enabled,
                legend { {tr(es, "Idioma", "Language")} }
                for (value, label) in [
                    (Language::System, tr(es, "Sistema", "System")),
                    (Language::English, "English"),
                    (Language::Spanish, "Español"),
                ] {
                    label { class: "dx-radio-item",
                        input { r#type: "radio", name: "firmica-language", value: value.value(),
                            checked: settings.language == value,
                            onchange: move |_| update.call(Preferences { language: value, ..(state.current)() }),
                        }
                        "{label}"
                    }
                }
            }
            fieldset { class: "dx-radio-group", disabled: !enabled,
                legend { {tr(es, "Apariencia", "Appearance")} }
                for (value, label) in [
                    (Appearance::System, tr(es, "Automática", "Auto")),
                    (Appearance::Light, tr(es, "Clara", "Light")),
                    (Appearance::Dark, tr(es, "Oscura", "Dark")),
                ] {
                    label { class: "dx-radio-item",
                        input { r#type: "radio", name: "firmica-appearance", value: value.value(),
                            checked: settings.appearance == value,
                            onchange: move |_| update.call(Preferences { appearance: value, ..(state.current)() }),
                        }
                        "{label}"
                    }
                }
            }
            if !(state.saved)() {
                p { role: "status", {tr(es, "Los ajustes están activos durante esta sesión.", "These settings apply for this session.")} }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_first_supported_system_language_and_honors_overrides() {
        let stored = StoredPreferences {
            system: vec!["gl-ES".into(), "es-ES".into(), "en".into()],
            language: None,
            appearance: Some("dark".into()),
        };
        let mut preferences = Preferences::from(stored);
        assert!(preferences.locale() == Language::Spanish);
        assert_eq!(preferences.appearance.value(), "dark");
        preferences.language = Language::English;
        assert_eq!(preferences.locale().value(), "en");
        assert_eq!(Language::system(&["fr".into()]).value(), "en");
        assert_eq!(
            Appearance::from_preference(Some("invalid")).value(),
            "system"
        );
    }
}
