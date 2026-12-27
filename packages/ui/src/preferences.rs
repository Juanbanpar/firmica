use crate::{
    i18n::{t, Locale, TextKey},
    Card,
};
use dioxus::prelude::*;
use firmica_core::preferences::LanguagePreference;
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
    language: LanguagePreference,
    appearance: Appearance,
    system_locale: Locale,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            language: LanguagePreference::System,
            appearance: Appearance::System,
            system_locale: Locale::En,
        }
    }
}

impl Preferences {
    const fn locale(self) -> Locale {
        Locale::from_preference(self.language, self.system_locale)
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
            language: stored
                .language
                .as_deref()
                .and_then(LanguagePreference::from_code)
                .unwrap_or(LanguagePreference::System),
            appearance: Appearance::from_preference(stored.appearance.as_deref()),
            system_locale: Locale::from_system_languages(&stored.system),
        }
    }
}

#[derive(Clone, Copy)]
struct PreferencesState {
    current: Signal<Preferences>,
    loaded: Signal<bool>,
    saved: Signal<bool>,
}

impl PreferencesState {
    fn apply(mut self, next: Preferences) {
        self.current.set(next);
        let writer = document::eval(WRITE_PREFERENCES);
        if writer
            .send((next.language.as_str(), next.appearance.value()))
            .is_err()
        {
            self.saved.set(false);
            return;
        }
        spawn(async move {
            let saved = writer.join::<bool>().await.unwrap_or(false);
            if *self.current.peek() == next {
                self.saved.set(saved);
            }
        });
    }
}

/// Reactive handle for reading and changing the active [`LanguagePreference`].
#[derive(Clone, Copy)]
pub struct LanguageControl {
    state: PreferencesState,
}

impl LanguageControl {
    /// Current persisted language preference (`System` or an explicit language override).
    pub fn preference(self) -> LanguagePreference {
        self.state.current.read().language
    }

    /// Effective resolved [`Locale`].
    pub fn locale(self) -> Locale {
        self.state.current.read().locale()
    }

    /// Whether stored preferences have finished loading from the platform WebView store.
    pub fn loaded(self) -> bool {
        (self.state.loaded)()
    }

    /// Update and persist the active language preference immediately.
    pub fn set(self, language: LanguagePreference) {
        let current = *(self.state.current.peek());
        self.state.apply(Preferences {
            language,
            ..current
        });
    }
}

/// Access the reactive language controller anywhere under [`PreferencesRoot`].
pub fn use_language_control() -> LanguageControl {
    LanguageControl {
        state: use_context::<PreferencesState>(),
    }
}

/// Read the active UI [`Locale`] anywhere under [`PreferencesRoot`].
pub fn use_locale() -> Locale {
    use_context::<PreferencesState>().current.read().locale()
}

/// Read the active UI [`Locale`] when inside [`PreferencesRoot`], or `None` outside it.
pub fn try_use_locale() -> Option<Locale> {
    try_use_context::<PreferencesState>().map(|state| state.current.read().locale())
}

/// Read whether legacy bilingual UI text should fall back to Spanish.
///
/// Returns `true` for Spanish (`es`) and co-official languages of Spain (`gl`, `ca`, `eu`),
/// and `false` for English and other EU locales.
pub fn use_spanish() -> bool {
    use_locale().is_spanish_family()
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
    let effective_lang = preferences.locale().code();
    use_effect(move || {
        let lang = current().locale().code();
        let _ = document::eval(&format!("document.documentElement.lang = '{lang}';"));
    });
    rsx! {
        div { class: "app-root", lang: effective_lang, "data-theme": preferences.appearance.value(),
            {children}
        }
    }
}

fn language_option_label(option: LanguagePreference, active_locale: Locale) -> &'static str {
    match option {
        LanguagePreference::System => t(active_locale, TextKey::PreferencesLanguageSystem),
        other => Locale::from_preference(other, active_locale).native_name(),
    }
}

/// Centralized language and theme settings. Changes apply immediately.
#[component]
pub fn PreferencesPanel() -> Element {
    let state = use_context::<PreferencesState>();
    let settings = state.current.read();
    let locale = settings.locale();
    let enabled = (state.loaded)();
    let update = EventHandler::new(move |next: Preferences| {
        state.apply(next);
    });
    rsx! {
        Card { class: "preferences-card",
            fieldset { class: "dx-radio-group", disabled: !enabled,
                legend { {t(locale, TextKey::PreferencesLanguage)} }
                for value in LanguagePreference::ALL {
                    {
                        let label = language_option_label(value, locale);
                        rsx! {
                            label { key: "lang-{value.as_str()}", class: "dx-radio-item",
                                input {
                                    r#type: "radio",
                                    name: "firmica-language",
                                    value: value.as_str(),
                                    checked: settings.language == value,
                                    onchange: move |_| update.call(Preferences { language: value, ..(state.current)() }),
                                }
                                "{label}"
                            }
                        }
                    }
                }
            }
            fieldset { class: "dx-radio-group", disabled: !enabled,
                legend { {t(locale, TextKey::PreferencesAppearance)} }
                for (value, label) in [
                    (Appearance::System, t(locale, TextKey::PreferencesAppearanceSystem)),
                    (Appearance::Light, t(locale, TextKey::PreferencesAppearanceLight)),
                    (Appearance::Dark, t(locale, TextKey::PreferencesAppearanceDark)),
                ] {
                    label { key: "appearance-{value.value()}", class: "dx-radio-item",
                        input {
                            r#type: "radio",
                            name: "firmica-appearance",
                            value: value.value(),
                            checked: settings.appearance == value,
                            onchange: move |_| update.call(Preferences { appearance: value, ..(state.current)() }),
                        }
                        "{label}"
                    }
                }
            }
            if !(state.saved)() {
                p { role: "status", {t(locale, TextKey::PreferencesSessionNotice)} }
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
        assert_eq!(preferences.locale(), Locale::Gl);
        assert!(preferences.locale().is_spanish_family());
        assert_eq!(preferences.appearance.value(), "dark");

        preferences.language = LanguagePreference::En;
        assert_eq!(preferences.locale(), Locale::En);
        assert_eq!(preferences.locale().code(), "en");

        let stored_french = StoredPreferences {
            system: vec!["fr-FR".into()],
            language: None,
            appearance: None,
        };
        assert_eq!(Preferences::from(stored_french).locale(), Locale::Fr);

        let stored_override = StoredPreferences {
            system: vec!["en-US".into()],
            language: Some("eu".into()),
            appearance: Some("invalid".into()),
        };
        let overridden = Preferences::from(stored_override);
        assert_eq!(overridden.locale(), Locale::Eu);
        assert!(overridden.locale().is_spanish_family());
        assert_eq!(overridden.appearance.value(), "system");
    }
}
