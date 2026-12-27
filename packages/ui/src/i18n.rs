//! Structured multi-language localization catalog for Firmica's shared UI.
//!
//! Supports Spanish (`es`), Spain's co-official languages — Galician (`gl`), Catalan (`ca`),
//! and Basque (`eu`) — and major European Union languages — English (`en`), French (`fr`),
//! Portuguese (`pt`), German (`de`), and Italian (`it`).
//!
//! Zero external runtime dependencies: every [`TextKey`] is checked exhaustively at compile
//! time for all nine [`Locale`] variants.

use firmica_core::preferences::LanguagePreference;

/// Active UI locale resolved from user preference or BCP-47 system language tags.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum Locale {
    /// Spanish (`es`).
    Es,
    /// English (`en`).
    #[default]
    En,
    /// Galician (`gl`).
    Gl,
    /// Catalan (`ca`).
    Ca,
    /// Basque (`eu`).
    Eu,
    /// French (`fr`).
    Fr,
    /// Portuguese (`pt`).
    Pt,
    /// German (`de`).
    De,
    /// Italian (`it`).
    It,
}

impl Locale {
    /// Every supported concrete locale in selector display order.
    pub const ALL: [Self; 9] = [
        Self::Es,
        Self::En,
        Self::Gl,
        Self::Ca,
        Self::Eu,
        Self::Fr,
        Self::Pt,
        Self::De,
        Self::It,
    ];

    /// Canonical BCP-47 / ISO 639-1 language code suitable for `<html lang="...">`.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Es => "es",
            Self::En => "en",
            Self::Gl => "gl",
            Self::Ca => "ca",
            Self::Eu => "eu",
            Self::Fr => "fr",
            Self::Pt => "pt",
            Self::De => "de",
            Self::It => "it",
        }
    }

    /// Endonym displayed in language selectors.
    pub const fn native_name(&self) -> &'static str {
        match self {
            Self::Es => "Español",
            Self::En => "English",
            Self::Gl => "Galego",
            Self::Ca => "Català",
            Self::Eu => "Euskara",
            Self::Fr => "Français",
            Self::Pt => "Português",
            Self::De => "Deutsch",
            Self::It => "Italiano",
        }
    }

    /// Whether legacy bilingual `tr(es, ...)` strings should fall back to Spanish.
    ///
    /// Returns `true` for Spanish (`es`) and Spain's co-official languages (`gl`, `ca`, `eu`),
    /// and `false` for English and other EU languages.
    pub const fn is_spanish_family(&self) -> bool {
        matches!(self, Self::Es | Self::Gl | Self::Ca | Self::Eu)
    }

    /// Parse a BCP-47 language tag (such as `"gl-ES"`, `"ca-ES-valencia"`, `"pt-BR"`, or `"de"`).
    pub fn from_bcp47_tag(tag: &str) -> Option<Self> {
        let primary = tag.trim().split(['-', '_']).next()?;
        if primary.eq_ignore_ascii_case("es") {
            Some(Self::Es)
        } else if primary.eq_ignore_ascii_case("en") {
            Some(Self::En)
        } else if primary.eq_ignore_ascii_case("gl") {
            Some(Self::Gl)
        } else if primary.eq_ignore_ascii_case("ca") {
            Some(Self::Ca)
        } else if primary.eq_ignore_ascii_case("eu") {
            Some(Self::Eu)
        } else if primary.eq_ignore_ascii_case("fr") {
            Some(Self::Fr)
        } else if primary.eq_ignore_ascii_case("pt") {
            Some(Self::Pt)
        } else if primary.eq_ignore_ascii_case("de") {
            Some(Self::De)
        } else if primary.eq_ignore_ascii_case("it") {
            Some(Self::It)
        } else {
            None
        }
    }

    /// Resolve the first supported locale from an ordered BCP-47 system language list.
    ///
    /// Falls back to [`Locale::En`] when no language tag matches a supported locale.
    pub fn from_system_languages<S: AsRef<str>>(languages: &[S]) -> Self {
        languages
            .iter()
            .find_map(|tag| Self::from_bcp47_tag(tag.as_ref()))
            .unwrap_or(Self::En)
    }

    /// Resolve a stored [`LanguagePreference`] using `system` when [`LanguagePreference::System`] is chosen.
    pub const fn from_preference(preference: LanguagePreference, system: Self) -> Self {
        match preference {
            LanguagePreference::System => system,
            LanguagePreference::Es => Self::Es,
            LanguagePreference::En => Self::En,
            LanguagePreference::Galician => Self::Gl,
            LanguagePreference::Catalan => Self::Ca,
            LanguagePreference::Basque => Self::Eu,
            LanguagePreference::French => Self::Fr,
            LanguagePreference::Portuguese => Self::Pt,
            LanguagePreference::German => Self::De,
            LanguagePreference::Italian => Self::It,
        }
    }

    /// Convert a concrete locale into its corresponding [`LanguagePreference`].
    pub const fn to_preference(self) -> LanguagePreference {
        match self {
            Self::Es => LanguagePreference::Es,
            Self::En => LanguagePreference::En,
            Self::Gl => LanguagePreference::Galician,
            Self::Ca => LanguagePreference::Catalan,
            Self::Eu => LanguagePreference::Basque,
            Self::Fr => LanguagePreference::French,
            Self::Pt => LanguagePreference::Portuguese,
            Self::De => LanguagePreference::German,
            Self::It => LanguagePreference::Italian,
        }
    }
}

/// Compile-time checked catalog key for localized shared UI strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TextKey {
    // Preferences panel & language controls
    PreferencesLanguage,
    PreferencesLanguageSystem,
    PreferencesAppearance,
    PreferencesAppearanceSystem,
    PreferencesAppearanceLight,
    PreferencesAppearanceDark,
    PreferencesSessionNotice,

    // Signing flow stepper, headings & actions
    SigningStepDocument,
    SigningStepCertificate,
    SigningStepSignature,
    SigningStepReview,
    SigningStepsAria,
    SigningStepProgressWord,
    SigningStepOfWord,
    SigningCurrentSelection,
    ActionContinue,
    ActionBack,
    ActionCancel,
    ActionCancelReview,
    SigningResultHeading,
    SigningResultDocumentSigned,
    SigningResultOpenCopy,
    SigningResultShare,
    SigningResultVerifyFile,
    SigningResultSignAnother,
    SigningResultOpenError,

    // Verification page verdict hero, headings, badges & tabs
    VerifyTitle,
    VerifySubtitle,
    VerifyChooseFile,
    VerifyChooseFiles,
    VerifyChooseAnotherFile,
    VerifyChooseOtherFiles,
    VerifyAddMore,
    VerifyClear,
    VerifyChecking,
    VerifyChoosePromptSingle,
    VerifyChoosePromptMany,
    VerifyVerdictValid,
    VerifyVerdictInvalid,
    VerifyVerdictIndeterminate,
    VerifyVerdictIncomplete,
    VerifyVerdictUnsigned,
    VerifyVerdictUnsupported,
    VerifyHeroIntactPrefix,
    VerifyHeroSignerFallback,
    VerifyHeroIntactTrustedSub,
    VerifyHeroIntactOfflineSub,
    VerifyHeroInvalidTitle,
    VerifyHeroInvalidSub,
    VerifyExportReport,
    VerifyCopySummary,
    VerifySummaryCopied,
    VerifyTrustLtvSection,
    VerifyCheckTrustAction,
    VerifySyncLotlAction,
    VerifyUpgradeLtvAction,
    VerifyEidas2Section,
    VerifyTabEaa,
    VerifyTabQwac,
    VerifyTabLote,
    VerifyTabPdfa,
    VerifyTabX509,

    // Diagnostics page heading & status badges
    DiagnosticsTitle,
    DiagnosticsSubtitle,
    DiagnosticStatusOk,
    DiagnosticStatusWarning,
    DiagnosticStatusUnavailable,
    DiagnosticStatusInfo,

    // Navigation chrome
    NavMain,
}

impl TextKey {
    /// Complete list of all [`TextKey`] variants, used by exhaustive catalog tests.
    pub const ALL: &'static [Self] = &[
        Self::PreferencesLanguage,
        Self::PreferencesLanguageSystem,
        Self::PreferencesAppearance,
        Self::PreferencesAppearanceSystem,
        Self::PreferencesAppearanceLight,
        Self::PreferencesAppearanceDark,
        Self::PreferencesSessionNotice,
        Self::SigningStepDocument,
        Self::SigningStepCertificate,
        Self::SigningStepSignature,
        Self::SigningStepReview,
        Self::SigningStepsAria,
        Self::SigningStepProgressWord,
        Self::SigningStepOfWord,
        Self::SigningCurrentSelection,
        Self::ActionContinue,
        Self::ActionBack,
        Self::ActionCancel,
        Self::ActionCancelReview,
        Self::SigningResultHeading,
        Self::SigningResultDocumentSigned,
        Self::SigningResultOpenCopy,
        Self::SigningResultShare,
        Self::SigningResultVerifyFile,
        Self::SigningResultSignAnother,
        Self::SigningResultOpenError,
        Self::VerifyTitle,
        Self::VerifySubtitle,
        Self::VerifyChooseFile,
        Self::VerifyChooseFiles,
        Self::VerifyChooseAnotherFile,
        Self::VerifyChooseOtherFiles,
        Self::VerifyAddMore,
        Self::VerifyClear,
        Self::VerifyChecking,
        Self::VerifyChoosePromptSingle,
        Self::VerifyChoosePromptMany,
        Self::VerifyVerdictValid,
        Self::VerifyVerdictInvalid,
        Self::VerifyVerdictIndeterminate,
        Self::VerifyVerdictIncomplete,
        Self::VerifyVerdictUnsigned,
        Self::VerifyVerdictUnsupported,
        Self::VerifyHeroIntactPrefix,
        Self::VerifyHeroSignerFallback,
        Self::VerifyHeroIntactTrustedSub,
        Self::VerifyHeroIntactOfflineSub,
        Self::VerifyHeroInvalidTitle,
        Self::VerifyHeroInvalidSub,
        Self::VerifyExportReport,
        Self::VerifyCopySummary,
        Self::VerifySummaryCopied,
        Self::VerifyTrustLtvSection,
        Self::VerifyCheckTrustAction,
        Self::VerifySyncLotlAction,
        Self::VerifyUpgradeLtvAction,
        Self::VerifyEidas2Section,
        Self::VerifyTabEaa,
        Self::VerifyTabQwac,
        Self::VerifyTabLote,
        Self::VerifyTabPdfa,
        Self::VerifyTabX509,
        Self::DiagnosticsTitle,
        Self::DiagnosticsSubtitle,
        Self::DiagnosticStatusOk,
        Self::DiagnosticStatusWarning,
        Self::DiagnosticStatusUnavailable,
        Self::DiagnosticStatusInfo,
        Self::NavMain,
    ];
}

/// Look up the localized string for `key` in `locale`.
pub const fn t(locale: Locale, key: TextKey) -> &'static str {
    match locale {
        Locale::Es => t_es(key),
        Locale::En => t_en(key),
        Locale::Gl => t_gl(key),
        Locale::Ca => t_ca(key),
        Locale::Eu => t_eu(key),
        Locale::Fr => t_fr(key),
        Locale::Pt => t_pt(key),
        Locale::De => t_de(key),
        Locale::It => t_it(key),
    }
}

const fn t_es(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Idioma",
        TextKey::PreferencesLanguageSystem => "Sistema",
        TextKey::PreferencesAppearance => "Apariencia",
        TextKey::PreferencesAppearanceSystem => "Automática",
        TextKey::PreferencesAppearanceLight => "Clara",
        TextKey::PreferencesAppearanceDark => "Oscura",
        TextKey::PreferencesSessionNotice => "Los ajustes están activos durante esta sesión.",
        TextKey::SigningStepDocument => "Documento",
        TextKey::SigningStepCertificate => "Certificado",
        TextKey::SigningStepSignature => "Firma",
        TextKey::SigningStepReview => "Revisar y firmar",
        TextKey::SigningStepsAria => "Pasos de la firma",
        TextKey::SigningStepProgressWord => "Paso",
        TextKey::SigningStepOfWord => "de",
        TextKey::SigningCurrentSelection => "Selección actual",
        TextKey::ActionContinue => "Continuar",
        TextKey::ActionBack => "Atrás",
        TextKey::ActionCancel => "Cancelar",
        TextKey::ActionCancelReview => "Cancelar revisión",
        TextKey::SigningResultHeading => "Resultado",
        TextKey::SigningResultDocumentSigned => "Documento firmado",
        TextKey::SigningResultOpenCopy => "Abrir copia firmada",
        TextKey::SigningResultShare => "Compartir…",
        TextKey::SigningResultVerifyFile => "Verificar archivo",
        TextKey::SigningResultSignAnother => "Firmar otro",
        TextKey::SigningResultOpenError => "No se pudo abrir la copia firmada.",
        TextKey::VerifyTitle => "Verificar firma",
        TextKey::VerifySubtitle => "Comprueba si un documento firmado (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) está intacto y quién lo firmó, sin subir archivos.",
        TextKey::VerifyChooseFile => "Elegir archivo…",
        TextKey::VerifyChooseFiles => "Elegir archivos…",
        TextKey::VerifyChooseAnotherFile => "Elegir otro archivo…",
        TextKey::VerifyChooseOtherFiles => "Elegir otros archivos…",
        TextKey::VerifyAddMore => "Añadir más…",
        TextKey::VerifyClear => "Limpiar",
        TextKey::VerifyChecking => "Comprobando firma…",
        TextKey::VerifyChoosePromptSingle => "Elige un archivo firmado",
        TextKey::VerifyChoosePromptMany => "Elige o arrastra uno o varios archivos firmados",
        TextKey::VerifyVerdictValid => "Válida",
        TextKey::VerifyVerdictInvalid => "No válida",
        TextKey::VerifyVerdictIndeterminate => "Indeterminada",
        TextKey::VerifyVerdictIncomplete => "Incompleta",
        TextKey::VerifyVerdictUnsigned => "Sin firma",
        TextKey::VerifyVerdictUnsupported => "No compatible",
        TextKey::VerifyHeroIntactPrefix => "Firma intacta",
        TextKey::VerifyHeroSignerFallback => "firmante",
        TextKey::VerifyHeroIntactTrustedSub => "El contenido no ha cambiado desde la firma y se ha evaluado la confianza del certificado.",
        TextKey::VerifyHeroIntactOfflineSub => "El archivo no se ha modificado desde que se firmó. Abre «Confianza (CA / TSL)» si necesitas verificar la autoridad emisora.",
        TextKey::VerifyHeroInvalidTitle => "Atención: la firma no es válida o el documento fue modificado",
        TextKey::VerifyHeroInvalidSub => "Revisa los detalles abajo antes de confiar en este documento.",
        TextKey::VerifyExportReport => "Exportar informe de verificación",
        TextKey::VerifyCopySummary => "Copiar resumen",
        TextKey::VerifySummaryCopied => "Resumen copiado",
        TextKey::VerifyTrustLtvSection => "Confianza (CA / TSL) y actualización LTV (opcional)",
        TextKey::VerifyCheckTrustAction => "Comprobar confianza (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sincronizar TSL UE (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Actualizar a LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 e inspección individual (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnóstico",
        TextKey::DiagnosticsSubtitle => "Estado en tiempo real de las capacidades disponibles en este dispositivo.",
        TextKey::DiagnosticStatusOk => "Correcto",
        TextKey::DiagnosticStatusWarning => "Atención",
        TextKey::DiagnosticStatusUnavailable => "No disponible",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Navegación principal",
    }
}

const fn t_en(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Language",
        TextKey::PreferencesLanguageSystem => "System",
        TextKey::PreferencesAppearance => "Appearance",
        TextKey::PreferencesAppearanceSystem => "Auto",
        TextKey::PreferencesAppearanceLight => "Light",
        TextKey::PreferencesAppearanceDark => "Dark",
        TextKey::PreferencesSessionNotice => "These settings apply for this session.",
        TextKey::SigningStepDocument => "Document",
        TextKey::SigningStepCertificate => "Certificate",
        TextKey::SigningStepSignature => "Signature",
        TextKey::SigningStepReview => "Review and sign",
        TextKey::SigningStepsAria => "Signing steps",
        TextKey::SigningStepProgressWord => "Step",
        TextKey::SigningStepOfWord => "of",
        TextKey::SigningCurrentSelection => "Current selection",
        TextKey::ActionContinue => "Continue",
        TextKey::ActionBack => "Back",
        TextKey::ActionCancel => "Cancel",
        TextKey::ActionCancelReview => "Cancel review",
        TextKey::SigningResultHeading => "Result",
        TextKey::SigningResultDocumentSigned => "Document signed",
        TextKey::SigningResultOpenCopy => "Open signed copy",
        TextKey::SigningResultShare => "Share…",
        TextKey::SigningResultVerifyFile => "Verify file",
        TextKey::SigningResultSignAnother => "Sign another",
        TextKey::SigningResultOpenError => "Could not open the signed copy.",
        TextKey::VerifyTitle => "Verify signature",
        TextKey::VerifySubtitle => "Check whether a signed file (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) is intact and who signed it — without uploading files.",
        TextKey::VerifyChooseFile => "Choose file…",
        TextKey::VerifyChooseFiles => "Choose files…",
        TextKey::VerifyChooseAnotherFile => "Choose another file…",
        TextKey::VerifyChooseOtherFiles => "Choose other files…",
        TextKey::VerifyAddMore => "Add more…",
        TextKey::VerifyClear => "Clear",
        TextKey::VerifyChecking => "Checking signature…",
        TextKey::VerifyChoosePromptSingle => "Choose a signed file",
        TextKey::VerifyChoosePromptMany => "Choose or drop one or more signed files",
        TextKey::VerifyVerdictValid => "Valid",
        TextKey::VerifyVerdictInvalid => "Invalid",
        TextKey::VerifyVerdictIndeterminate => "Indeterminate",
        TextKey::VerifyVerdictIncomplete => "Incomplete",
        TextKey::VerifyVerdictUnsigned => "Unsigned",
        TextKey::VerifyVerdictUnsupported => "Unsupported",
        TextKey::VerifyHeroIntactPrefix => "Intact signature",
        TextKey::VerifyHeroSignerFallback => "signer",
        TextKey::VerifyHeroIntactTrustedSub => "The document has not changed since signing and certificate trust has been evaluated.",
        TextKey::VerifyHeroIntactOfflineSub => "The file has not been altered since signing. Open “Trust (CA / TSL)” if you need to verify the issuing authority.",
        TextKey::VerifyHeroInvalidTitle => "Warning: signature is invalid or the document was modified",
        TextKey::VerifyHeroInvalidSub => "Inspect the details below before trusting this document.",
        TextKey::VerifyExportReport => "Export verification report",
        TextKey::VerifyCopySummary => "Copy summary",
        TextKey::VerifySummaryCopied => "Summary copied",
        TextKey::VerifyTrustLtvSection => "Trust (CA / TSL) & LTV upgrade (opt-in)",
        TextKey::VerifyCheckTrustAction => "Verify trust (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sync EU TSL (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Upgrade to LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 & standalone inspection (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnostics",
        TextKey::DiagnosticsSubtitle => "Live status of the capabilities available on this device.",
        TextKey::DiagnosticStatusOk => "OK",
        TextKey::DiagnosticStatusWarning => "Warning",
        TextKey::DiagnosticStatusUnavailable => "Unavailable",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Main navigation",
    }
}

const fn t_gl(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Idioma",
        TextKey::PreferencesLanguageSystem => "Sistema",
        TextKey::PreferencesAppearance => "Aparencia",
        TextKey::PreferencesAppearanceSystem => "Automática",
        TextKey::PreferencesAppearanceLight => "Clara",
        TextKey::PreferencesAppearanceDark => "Escura",
        TextKey::PreferencesSessionNotice => "Os axustes están activos durante esta sesión.",
        TextKey::SigningStepDocument => "Documento",
        TextKey::SigningStepCertificate => "Certificado",
        TextKey::SigningStepSignature => "Sinatura",
        TextKey::SigningStepReview => "Revisar e asinar",
        TextKey::SigningStepsAria => "Pasos da sinatura",
        TextKey::SigningStepProgressWord => "Paso",
        TextKey::SigningStepOfWord => "de",
        TextKey::SigningCurrentSelection => "Selección actual",
        TextKey::ActionContinue => "Continuar",
        TextKey::ActionBack => "Atrás",
        TextKey::ActionCancel => "Cancelar",
        TextKey::ActionCancelReview => "Cancelar revisión",
        TextKey::SigningResultHeading => "Resultado",
        TextKey::SigningResultDocumentSigned => "Documento asinado",
        TextKey::SigningResultOpenCopy => "Abrir copia asinada",
        TextKey::SigningResultShare => "Compartir…",
        TextKey::SigningResultVerifyFile => "Verificar ficheiro",
        TextKey::SigningResultSignAnother => "Asinar outro",
        TextKey::SigningResultOpenError => "Non se puido abrir a copia asinada.",
        TextKey::VerifyTitle => "Verificar sinatura",
        TextKey::VerifySubtitle => "Comproba se un documento asinado (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) está intacto e quen o asinou, sen subir ficheiros.",
        TextKey::VerifyChooseFile => "Escoller ficheiro…",
        TextKey::VerifyChooseFiles => "Escoller ficheiros…",
        TextKey::VerifyChooseAnotherFile => "Escoller outro ficheiro…",
        TextKey::VerifyChooseOtherFiles => "Escoller outros ficheiros…",
        TextKey::VerifyAddMore => "Engadir máis…",
        TextKey::VerifyClear => "Limpar",
        TextKey::VerifyChecking => "Comprobando sinatura…",
        TextKey::VerifyChoosePromptSingle => "Escolle un ficheiro asinado",
        TextKey::VerifyChoosePromptMany => "Escolle ou arrastra un ou varios ficheiros asinados",
        TextKey::VerifyVerdictValid => "Válida",
        TextKey::VerifyVerdictInvalid => "Non válida",
        TextKey::VerifyVerdictIndeterminate => "Indeterminada",
        TextKey::VerifyVerdictIncomplete => "Incompleta",
        TextKey::VerifyVerdictUnsigned => "Sen sinatura",
        TextKey::VerifyVerdictUnsupported => "Non compatible",
        TextKey::VerifyHeroIntactPrefix => "Sinatura intacta",
        TextKey::VerifyHeroSignerFallback => "asinante",
        TextKey::VerifyHeroIntactTrustedSub => "O contido non cambiou desde a sinatura e avaliouse a confianza do certificado.",
        TextKey::VerifyHeroIntactOfflineSub => "O ficheiro non se modificou desde que se asinou. Abre «Confianza (CA / TSL)» se precisas verificar a autoridade emisora.",
        TextKey::VerifyHeroInvalidTitle => "Atención: a sinatura non é válida ou o documento foi modificado",
        TextKey::VerifyHeroInvalidSub => "Revisa os detalles debaixo antes de confiar neste documento.",
        TextKey::VerifyExportReport => "Exportar informe de verificación",
        TextKey::VerifyCopySummary => "Copiar resumo",
        TextKey::VerifySummaryCopied => "Resumo copiado",
        TextKey::VerifyTrustLtvSection => "Confianza (CA / TSL) e actualización LTV (opcional)",
        TextKey::VerifyCheckTrustAction => "Comprobar confianza (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sincronizar TSL UE (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Actualizar a LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 e inspección individual (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnóstico",
        TextKey::DiagnosticsSubtitle => "Estado en tempo real das capacidades dispoñibles neste dispositivo.",
        TextKey::DiagnosticStatusOk => "Correcto",
        TextKey::DiagnosticStatusWarning => "Aviso",
        TextKey::DiagnosticStatusUnavailable => "Non dispoñible",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Navegación principal",
    }
}

const fn t_ca(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Idioma",
        TextKey::PreferencesLanguageSystem => "Sistema",
        TextKey::PreferencesAppearance => "Aparença",
        TextKey::PreferencesAppearanceSystem => "Automàtica",
        TextKey::PreferencesAppearanceLight => "Clara",
        TextKey::PreferencesAppearanceDark => "Fosca",
        TextKey::PreferencesSessionNotice => "Aquests paràmetres s'apliquen durant aquesta sessió.",
        TextKey::SigningStepDocument => "Document",
        TextKey::SigningStepCertificate => "Certificat",
        TextKey::SigningStepSignature => "Signatura",
        TextKey::SigningStepReview => "Revisar i signar",
        TextKey::SigningStepsAria => "Passos de la signatura",
        TextKey::SigningStepProgressWord => "Pas",
        TextKey::SigningStepOfWord => "de",
        TextKey::SigningCurrentSelection => "Selecció actual",
        TextKey::ActionContinue => "Continua",
        TextKey::ActionBack => "Enrere",
        TextKey::ActionCancel => "Cancel·la",
        TextKey::ActionCancelReview => "Cancel·la la revisió",
        TextKey::SigningResultHeading => "Resultat",
        TextKey::SigningResultDocumentSigned => "Document signat",
        TextKey::SigningResultOpenCopy => "Obre la còpia signada",
        TextKey::SigningResultShare => "Comparteix…",
        TextKey::SigningResultVerifyFile => "Verifica el fitxer",
        TextKey::SigningResultSignAnother => "Signa'n un altre",
        TextKey::SigningResultOpenError => "No s'ha pogut obrir la còpia signada.",
        TextKey::VerifyTitle => "Verifica la signatura",
        TextKey::VerifySubtitle => "Comprova si un document signat (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) és íntegre i qui l'ha signat, sense pujar fitxers.",
        TextKey::VerifyChooseFile => "Tria un fitxer…",
        TextKey::VerifyChooseFiles => "Tria fitxers…",
        TextKey::VerifyChooseAnotherFile => "Tria un altre fitxer…",
        TextKey::VerifyChooseOtherFiles => "Tria altres fitxers…",
        TextKey::VerifyAddMore => "Afegeix-ne més…",
        TextKey::VerifyClear => "Neteja",
        TextKey::VerifyChecking => "S'està comprovant la signatura…",
        TextKey::VerifyChoosePromptSingle => "Tria un fitxer signat",
        TextKey::VerifyChoosePromptMany => "Tria o arrossega un o diversos fitxers signats",
        TextKey::VerifyVerdictValid => "Vàlida",
        TextKey::VerifyVerdictInvalid => "No vàlida",
        TextKey::VerifyVerdictIndeterminate => "Indeterminada",
        TextKey::VerifyVerdictIncomplete => "Incompleta",
        TextKey::VerifyVerdictUnsigned => "Sense signatura",
        TextKey::VerifyVerdictUnsupported => "No compatible",
        TextKey::VerifyHeroIntactPrefix => "Signatura íntegra",
        TextKey::VerifyHeroSignerFallback => "signant",
        TextKey::VerifyHeroIntactTrustedSub => "El contingut no ha canviat d'ençà de la signatura i s'ha avaluat la confiança del certificat.",
        TextKey::VerifyHeroIntactOfflineSub => "El fitxer no s'ha modificat d'ençà que es va signar. Obre «Confiança (CA / TSL)» si necessites verificar l'autoritat emissora.",
        TextKey::VerifyHeroInvalidTitle => "Avís: la signatura no és vàlida o el document s'ha modificat",
        TextKey::VerifyHeroInvalidSub => "Revisa els detalls següents abans de confiar en aquest document.",
        TextKey::VerifyExportReport => "Exporta l'informe de verificació",
        TextKey::VerifyCopySummary => "Copia el resum",
        TextKey::VerifySummaryCopied => "Resum copiat",
        TextKey::VerifyTrustLtvSection => "Confiança (CA / TSL) i actualització LTV (opcional)",
        TextKey::VerifyCheckTrustAction => "Comprova la confiança (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sincronitza la TSL UE (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Actualitza a LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 i inspecció individual (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnòstic",
        TextKey::DiagnosticsSubtitle => "Estat en temps real de les capacitats disponibles en aquest dispositiu.",
        TextKey::DiagnosticStatusOk => "Correcte",
        TextKey::DiagnosticStatusWarning => "Avís",
        TextKey::DiagnosticStatusUnavailable => "No disponible",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Navegació principal",
    }
}

const fn t_eu(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Hizkuntza",
        TextKey::PreferencesLanguageSystem => "Sistema",
        TextKey::PreferencesAppearance => "Itxura",
        TextKey::PreferencesAppearanceSystem => "Automatikoa",
        TextKey::PreferencesAppearanceLight => "Argia",
        TextKey::PreferencesAppearanceDark => "Iluna",
        TextKey::PreferencesSessionNotice => "Ezarpen hauek saio honetan soilik aplikatzen dira.",
        TextKey::SigningStepDocument => "Dokumentua",
        TextKey::SigningStepCertificate => "Ziurtagiria",
        TextKey::SigningStepSignature => "Sinadura",
        TextKey::SigningStepReview => "Berrikusi eta sinatu",
        TextKey::SigningStepsAria => "Sinatzeko urratsak",
        TextKey::SigningStepProgressWord => "Urratsa",
        TextKey::SigningStepOfWord => "/",
        TextKey::SigningCurrentSelection => "Uneko hautapena",
        TextKey::ActionContinue => "Jarraitu",
        TextKey::ActionBack => "Atzera",
        TextKey::ActionCancel => "Utzi",
        TextKey::ActionCancelReview => "Utzi berrikuspena",
        TextKey::SigningResultHeading => "Emaitza",
        TextKey::SigningResultDocumentSigned => "Dokumentua sinatuta",
        TextKey::SigningResultOpenCopy => "Ireki sinatutako kopia",
        TextKey::SigningResultShare => "Partekatu…",
        TextKey::SigningResultVerifyFile => "Egiaztatu fitxategia",
        TextKey::SigningResultSignAnother => "Sinatu beste bat",
        TextKey::SigningResultOpenError => "Ezin izan da sinatutako kopia ireki.",
        TextKey::VerifyTitle => "Egiaztatu sinadura",
        TextKey::VerifySubtitle => "Egiaztatu sinatutako fitxategi bat (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) osorik dagoen eta nork sinatu duen, fitxategirik igo gabe.",
        TextKey::VerifyChooseFile => "Aukeratu fitxategia…",
        TextKey::VerifyChooseFiles => "Aukeratu fitxategiak…",
        TextKey::VerifyChooseAnotherFile => "Aukeratu beste fitxategi bat…",
        TextKey::VerifyChooseOtherFiles => "Aukeratu beste fitxategi batzuk…",
        TextKey::VerifyAddMore => "Gehitu gehiago…",
        TextKey::VerifyClear => "Garbitu",
        TextKey::VerifyChecking => "Sinadura egiaztatzen…",
        TextKey::VerifyChoosePromptSingle => "Aukeratu sinatutako fitxategi bat",
        TextKey::VerifyChoosePromptMany => "Aukeratu edo arrastatu sinatutako fitxategi bat edo gehiago",
        TextKey::VerifyVerdictValid => "Baliozkoa",
        TextKey::VerifyVerdictInvalid => "Baliogabea",
        TextKey::VerifyVerdictIndeterminate => "Zehaztugabea",
        TextKey::VerifyVerdictIncomplete => "Osatugabea",
        TextKey::VerifyVerdictUnsigned => "Sinadurarik gabe",
        TextKey::VerifyVerdictUnsupported => "Bateraezina",
        TextKey::VerifyHeroIntactPrefix => "Sinadura osoa",
        TextKey::VerifyHeroSignerFallback => "sinatzailea",
        TextKey::VerifyHeroIntactTrustedSub => "Edukia ez da aldatu sinatu zenetik eta ziurtagiriaren konfiantza ebaluatu da.",
        TextKey::VerifyHeroIntactOfflineSub => "Fitxategia ez da aldatu sinatu zenetik. Ireki «Konfiantza (CA / TSL)» igorlea egiaztatu behar baduzu.",
        TextKey::VerifyHeroInvalidTitle => "Kontuz: sinadura baliogabea da edo dokumentua aldatu egin da",
        TextKey::VerifyHeroInvalidSub => "Berrikusi beheko xehetasunak dokumentu honetaz fidatu aurretik.",
        TextKey::VerifyExportReport => "Esportatu egiaztapen-txostena",
        TextKey::VerifyCopySummary => "Kopiatu laburpena",
        TextKey::VerifySummaryCopied => "Laburpena kopiatuta",
        TextKey::VerifyTrustLtvSection => "Konfiantza (CA / TSL) eta LTV eguneratzea (aukerakoa)",
        TextKey::VerifyCheckTrustAction => "Egiaztatu konfiantza (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sinkronizatu EBko TSL (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Eguneratu LTVra (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 eta ikuskapen banakatua (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnostikoa",
        TextKey::DiagnosticsSubtitle => "Gailu honetan erabilgarri dauden gaitasunen denbora errealeko egoera.",
        TextKey::DiagnosticStatusOk => "Ongi",
        TextKey::DiagnosticStatusWarning => "Abisua",
        TextKey::DiagnosticStatusUnavailable => "Ez dago erabilgarri",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Nabigazio nagusia",
    }
}

const fn t_fr(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Langue",
        TextKey::PreferencesLanguageSystem => "Système",
        TextKey::PreferencesAppearance => "Apparence",
        TextKey::PreferencesAppearanceSystem => "Automatique",
        TextKey::PreferencesAppearanceLight => "Clair",
        TextKey::PreferencesAppearanceDark => "Sombre",
        TextKey::PreferencesSessionNotice => "Ces paramètres s'appliquent pour cette session.",
        TextKey::SigningStepDocument => "Document",
        TextKey::SigningStepCertificate => "Certificat",
        TextKey::SigningStepSignature => "Signature",
        TextKey::SigningStepReview => "Vérifier et signer",
        TextKey::SigningStepsAria => "Étapes de signature",
        TextKey::SigningStepProgressWord => "Étape",
        TextKey::SigningStepOfWord => "sur",
        TextKey::SigningCurrentSelection => "Sélection actuelle",
        TextKey::ActionContinue => "Continuer",
        TextKey::ActionBack => "Retour",
        TextKey::ActionCancel => "Annuler",
        TextKey::ActionCancelReview => "Annuler la vérification",
        TextKey::SigningResultHeading => "Résultat",
        TextKey::SigningResultDocumentSigned => "Document signé",
        TextKey::SigningResultOpenCopy => "Ouvrir la copie signée",
        TextKey::SigningResultShare => "Partager…",
        TextKey::SigningResultVerifyFile => "Vérifier le fichier",
        TextKey::SigningResultSignAnother => "Signer un autre",
        TextKey::SigningResultOpenError => "Impossible d'ouvrir la copie signée.",
        TextKey::VerifyTitle => "Vérifier la signature",
        TextKey::VerifySubtitle => "Vérifiez si un document signé (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) est intact et qui l'a signé, sans envoyer de fichiers.",
        TextKey::VerifyChooseFile => "Choisir un fichier…",
        TextKey::VerifyChooseFiles => "Choisir des fichiers…",
        TextKey::VerifyChooseAnotherFile => "Choisir un autre fichier…",
        TextKey::VerifyChooseOtherFiles => "Choisir d'autres fichiers…",
        TextKey::VerifyAddMore => "Ajouter…",
        TextKey::VerifyClear => "Effacer",
        TextKey::VerifyChecking => "Vérification de la signature…",
        TextKey::VerifyChoosePromptSingle => "Choisissez un fichier signé",
        TextKey::VerifyChoosePromptMany => "Choisissez ou déposez un ou plusieurs fichiers signés",
        TextKey::VerifyVerdictValid => "Valide",
        TextKey::VerifyVerdictInvalid => "Invalide",
        TextKey::VerifyVerdictIndeterminate => "Indéterminée",
        TextKey::VerifyVerdictIncomplete => "Incomplète",
        TextKey::VerifyVerdictUnsigned => "Non signé",
        TextKey::VerifyVerdictUnsupported => "Non pris en charge",
        TextKey::VerifyHeroIntactPrefix => "Signature intacte",
        TextKey::VerifyHeroSignerFallback => "signataire",
        TextKey::VerifyHeroIntactTrustedSub => "Le contenu n'a pas été modifié depuis la signature et la confiance du certificat a été évaluée.",
        TextKey::VerifyHeroIntactOfflineSub => "Le fichier n'a pas été modifié depuis sa signature. Ouvrez « Confiance (CA / TSL) » pour vérifier l'autorité émettrice.",
        TextKey::VerifyHeroInvalidTitle => "Attention : la signature n'est pas valide ou le document a été modifié",
        TextKey::VerifyHeroInvalidSub => "Vérifiez les détails ci-dessous avant de faire confiance à ce document.",
        TextKey::VerifyExportReport => "Exporter le rapport de vérification",
        TextKey::VerifyCopySummary => "Copier le résumé",
        TextKey::VerifySummaryCopied => "Résumé copié",
        TextKey::VerifyTrustLtvSection => "Confiance (CA / TSL) et mise à niveau LTV (facultatif)",
        TextKey::VerifyCheckTrustAction => "Vérifier la confiance (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Synchroniser la TSL UE (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Mettre à niveau vers LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 et inspection individuelle (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnostics",
        TextKey::DiagnosticsSubtitle => "État en temps réel des fonctionnalités disponibles sur cet appareil.",
        TextKey::DiagnosticStatusOk => "OK",
        TextKey::DiagnosticStatusWarning => "Avertissement",
        TextKey::DiagnosticStatusUnavailable => "Indisponible",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Navigation principale",
    }
}

const fn t_pt(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Idioma",
        TextKey::PreferencesLanguageSystem => "Sistema",
        TextKey::PreferencesAppearance => "Aparência",
        TextKey::PreferencesAppearanceSystem => "Automática",
        TextKey::PreferencesAppearanceLight => "Clara",
        TextKey::PreferencesAppearanceDark => "Escura",
        TextKey::PreferencesSessionNotice => "Estas definições aplicam-se apenas a esta sessão.",
        TextKey::SigningStepDocument => "Documento",
        TextKey::SigningStepCertificate => "Certificado",
        TextKey::SigningStepSignature => "Assinatura",
        TextKey::SigningStepReview => "Rever e assinar",
        TextKey::SigningStepsAria => "Passos da assinatura",
        TextKey::SigningStepProgressWord => "Passo",
        TextKey::SigningStepOfWord => "de",
        TextKey::SigningCurrentSelection => "Seleção atual",
        TextKey::ActionContinue => "Continuar",
        TextKey::ActionBack => "Voltar",
        TextKey::ActionCancel => "Cancelar",
        TextKey::ActionCancelReview => "Cancelar revisão",
        TextKey::SigningResultHeading => "Resultado",
        TextKey::SigningResultDocumentSigned => "Documento assinado",
        TextKey::SigningResultOpenCopy => "Abrir cópia assinada",
        TextKey::SigningResultShare => "Partilhar…",
        TextKey::SigningResultVerifyFile => "Verificar ficheiro",
        TextKey::SigningResultSignAnother => "Assinar outro",
        TextKey::SigningResultOpenError => "Não foi possível abrir a cópia assinada.",
        TextKey::VerifyTitle => "Verificar assinatura",
        TextKey::VerifySubtitle => "Verifique se um ficheiro assinado (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) está intacto e quem o assinou, sem enviar ficheiros.",
        TextKey::VerifyChooseFile => "Escolher ficheiro…",
        TextKey::VerifyChooseFiles => "Escolher ficheiros…",
        TextKey::VerifyChooseAnotherFile => "Escolher outro ficheiro…",
        TextKey::VerifyChooseOtherFiles => "Escolher outros ficheiros…",
        TextKey::VerifyAddMore => "Adicionar mais…",
        TextKey::VerifyClear => "Limpar",
        TextKey::VerifyChecking => "A verificar assinatura…",
        TextKey::VerifyChoosePromptSingle => "Escolha um ficheiro assinado",
        TextKey::VerifyChoosePromptMany => "Escolha ou arraste um ou mais ficheiros assinados",
        TextKey::VerifyVerdictValid => "Válida",
        TextKey::VerifyVerdictInvalid => "Inválida",
        TextKey::VerifyVerdictIndeterminate => "Indeterminada",
        TextKey::VerifyVerdictIncomplete => "Incompleta",
        TextKey::VerifyVerdictUnsigned => "Sem assinatura",
        TextKey::VerifyVerdictUnsupported => "Não suportado",
        TextKey::VerifyHeroIntactPrefix => "Assinatura intacta",
        TextKey::VerifyHeroSignerFallback => "signatário",
        TextKey::VerifyHeroIntactTrustedSub => "O conteúdo não foi alterado desde a assinatura e a confiança do certificado foi avaliada.",
        TextKey::VerifyHeroIntactOfflineSub => "O ficheiro não foi alterado desde que foi assinado. Abra «Confiança (CA / TSL)» se precisar de verificar a entidade emissora.",
        TextKey::VerifyHeroInvalidTitle => "Atenção: a assinatura é inválida ou o documento foi modificado",
        TextKey::VerifyHeroInvalidSub => "Verifique os detalhes abaixo antes de confiar neste documento.",
        TextKey::VerifyExportReport => "Exportar relatório de verificação",
        TextKey::VerifyCopySummary => "Copiar resumo",
        TextKey::VerifySummaryCopied => "Resumo copiado",
        TextKey::VerifyTrustLtvSection => "Confiança (CA / TSL) e atualização LTV (opcional)",
        TextKey::VerifyCheckTrustAction => "Verificar confiança (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sincronizar TSL UE (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Atualizar para LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 e inspeção individual (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnóstico",
        TextKey::DiagnosticsSubtitle => "Estado em tempo real das capacidades disponíveis neste dispositivo.",
        TextKey::DiagnosticStatusOk => "OK",
        TextKey::DiagnosticStatusWarning => "Aviso",
        TextKey::DiagnosticStatusUnavailable => "Indisponível",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Navegação principal",
    }
}

const fn t_de(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Sprache",
        TextKey::PreferencesLanguageSystem => "System",
        TextKey::PreferencesAppearance => "Erscheinungsbild",
        TextKey::PreferencesAppearanceSystem => "Automatisch",
        TextKey::PreferencesAppearanceLight => "Hell",
        TextKey::PreferencesAppearanceDark => "Dunkel",
        TextKey::PreferencesSessionNotice => "Diese Einstellungen gelten für diese Sitzung.",
        TextKey::SigningStepDocument => "Dokument",
        TextKey::SigningStepCertificate => "Zertifikat",
        TextKey::SigningStepSignature => "Signatur",
        TextKey::SigningStepReview => "Prüfen und signieren",
        TextKey::SigningStepsAria => "Signaturschritte",
        TextKey::SigningStepProgressWord => "Schritt",
        TextKey::SigningStepOfWord => "von",
        TextKey::SigningCurrentSelection => "Aktuelle Auswahl",
        TextKey::ActionContinue => "Weiter",
        TextKey::ActionBack => "Zurück",
        TextKey::ActionCancel => "Abbrechen",
        TextKey::ActionCancelReview => "Prüfung abbrechen",
        TextKey::SigningResultHeading => "Ergebnis",
        TextKey::SigningResultDocumentSigned => "Dokument signiert",
        TextKey::SigningResultOpenCopy => "Signierte Kopie öffnen",
        TextKey::SigningResultShare => "Teilen…",
        TextKey::SigningResultVerifyFile => "Datei prüfen",
        TextKey::SigningResultSignAnother => "Weiteres signieren",
        TextKey::SigningResultOpenError => "Die signierte Kopie konnte nicht geöffnet werden.",
        TextKey::VerifyTitle => "Signatur prüfen",
        TextKey::VerifySubtitle => "Prüfen Sie, ob eine signierte Datei (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) unverändert ist und wer sie signiert hat — ohne Dateien hochzuladen.",
        TextKey::VerifyChooseFile => "Datei auswählen…",
        TextKey::VerifyChooseFiles => "Dateien auswählen…",
        TextKey::VerifyChooseAnotherFile => "Andere Datei auswählen…",
        TextKey::VerifyChooseOtherFiles => "Andere Dateien auswählen…",
        TextKey::VerifyAddMore => "Weitere hinzufügen…",
        TextKey::VerifyClear => "Zurücksetzen",
        TextKey::VerifyChecking => "Signatur wird geprüft…",
        TextKey::VerifyChoosePromptSingle => "Signierte Datei auswählen",
        TextKey::VerifyChoosePromptMany => "Eine oder mehrere signierte Dateien auswählen oder hierher ziehen",
        TextKey::VerifyVerdictValid => "Gültig",
        TextKey::VerifyVerdictInvalid => "Ungültig",
        TextKey::VerifyVerdictIndeterminate => "Unbestimmt",
        TextKey::VerifyVerdictIncomplete => "Unvollständig",
        TextKey::VerifyVerdictUnsigned => "Nicht signiert",
        TextKey::VerifyVerdictUnsupported => "Nicht unterstützt",
        TextKey::VerifyHeroIntactPrefix => "Signatur intakt",
        TextKey::VerifyHeroSignerFallback => "Unterzeichner",
        TextKey::VerifyHeroIntactTrustedSub => "Der Inhalt wurde seit der Signatur nicht verändert und das Zertifikatsvertrauen wurde geprüft.",
        TextKey::VerifyHeroIntactOfflineSub => "Die Datei wurde seit der Signatur nicht verändert. Öffnen Sie „Vertrauen (CA / TSL)“, um die ausstellende Stelle zu prüfen.",
        TextKey::VerifyHeroInvalidTitle => "Achtung: Die Signatur ist ungültig oder das Dokument wurde verändert",
        TextKey::VerifyHeroInvalidSub => "Prüfen Sie die Details unten, bevor Sie diesem Dokument vertrauen.",
        TextKey::VerifyExportReport => "Prüfbericht exportieren",
        TextKey::VerifyCopySummary => "Zusammenfassung kopieren",
        TextKey::VerifySummaryCopied => "Zusammenfassung kopiert",
        TextKey::VerifyTrustLtvSection => "Vertrauen (CA / TSL) & LTV-Upgrade (optional)",
        TextKey::VerifyCheckTrustAction => "Vertrauen prüfen (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "EU-TSL synchronisieren (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Auf LTV aktualisieren (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 & Einzelprüfung (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnose",
        TextKey::DiagnosticsSubtitle => "Live-Status der auf diesem Gerät verfügbaren Funktionen.",
        TextKey::DiagnosticStatusOk => "OK",
        TextKey::DiagnosticStatusWarning => "Warnung",
        TextKey::DiagnosticStatusUnavailable => "Nicht verfügbar",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Hauptnavigation",
    }
}

const fn t_it(key: TextKey) -> &'static str {
    match key {
        TextKey::PreferencesLanguage => "Lingua",
        TextKey::PreferencesLanguageSystem => "Sistema",
        TextKey::PreferencesAppearance => "Aspetto",
        TextKey::PreferencesAppearanceSystem => "Automatico",
        TextKey::PreferencesAppearanceLight => "Chiaro",
        TextKey::PreferencesAppearanceDark => "Scuro",
        TextKey::PreferencesSessionNotice => "Queste impostazioni si applicano a questa sessione.",
        TextKey::SigningStepDocument => "Documento",
        TextKey::SigningStepCertificate => "Certificato",
        TextKey::SigningStepSignature => "Firma",
        TextKey::SigningStepReview => "Verifica e firma",
        TextKey::SigningStepsAria => "Passaggi della firma",
        TextKey::SigningStepProgressWord => "Passaggio",
        TextKey::SigningStepOfWord => "di",
        TextKey::SigningCurrentSelection => "Selezione attuale",
        TextKey::ActionContinue => "Continua",
        TextKey::ActionBack => "Indietro",
        TextKey::ActionCancel => "Annulla",
        TextKey::ActionCancelReview => "Annulla verifica",
        TextKey::SigningResultHeading => "Risultato",
        TextKey::SigningResultDocumentSigned => "Documento firmato",
        TextKey::SigningResultOpenCopy => "Apri copia firmata",
        TextKey::SigningResultShare => "Condividi…",
        TextKey::SigningResultVerifyFile => "Verifica file",
        TextKey::SigningResultSignAnother => "Firma un altro",
        TextKey::SigningResultOpenError => "Impossibile aprire la copia firmata.",
        TextKey::VerifyTitle => "Verifica firma",
        TextKey::VerifySubtitle => "Controlla se un file firmato (PDF, CAdES, XAdES, ASiC, JAdES, CB-AdES) è integro e chi lo ha firmato, senza caricare file.",
        TextKey::VerifyChooseFile => "Scegli file…",
        TextKey::VerifyChooseFiles => "Scegli i file…",
        TextKey::VerifyChooseAnotherFile => "Scegli un altro file…",
        TextKey::VerifyChooseOtherFiles => "Scegli altri file…",
        TextKey::VerifyAddMore => "Aggiungi altri…",
        TextKey::VerifyClear => "Cancella",
        TextKey::VerifyChecking => "Verifica della firma in corso…",
        TextKey::VerifyChoosePromptSingle => "Scegli un file firmato",
        TextKey::VerifyChoosePromptMany => "Scegli o trascina uno o più file firmati",
        TextKey::VerifyVerdictValid => "Valida",
        TextKey::VerifyVerdictInvalid => "Non valida",
        TextKey::VerifyVerdictIndeterminate => "Indeterminata",
        TextKey::VerifyVerdictIncomplete => "Incompleta",
        TextKey::VerifyVerdictUnsigned => "Non firmato",
        TextKey::VerifyVerdictUnsupported => "Non supportato",
        TextKey::VerifyHeroIntactPrefix => "Firma integra",
        TextKey::VerifyHeroSignerFallback => "firmatario",
        TextKey::VerifyHeroIntactTrustedSub => "Il contenuto non è stato modificato dopo la firma e l'affidabilità del certificato è stata valutata.",
        TextKey::VerifyHeroIntactOfflineSub => "Il file non è stato modificato dopo la firma. Apri «Affidabilità (CA / TSL)» se devi verificare l'autorità emittente.",
        TextKey::VerifyHeroInvalidTitle => "Attenzione: la firma non è valida o il documento è stato modificato",
        TextKey::VerifyHeroInvalidSub => "Controlla i dettagli seguenti prima di fidarti di questo documento.",
        TextKey::VerifyExportReport => "Esporta rapporto di verifica",
        TextKey::VerifyCopySummary => "Copia riepilogo",
        TextKey::VerifySummaryCopied => "Riepilogo copiato",
        TextKey::VerifyTrustLtvSection => "Affidabilità (CA / TSL) e aggiornamento LTV (facoltativo)",
        TextKey::VerifyCheckTrustAction => "Verifica affidabilità (CA / TSL)…",
        TextKey::VerifySyncLotlAction => "Sincronizza TSL UE (LOTL)…",
        TextKey::VerifyUpgradeLtvAction => "Aggiorna a LTV (B-LT / B-LTA)…",
        TextKey::VerifyEidas2Section => "eIDAS 2.0, PDF/A-1..4 e ispezione individuale (EAA, QWAC, LoTE, X.509, TSA)",
        TextKey::VerifyTabEaa => "EAA / PID",
        TextKey::VerifyTabQwac => "1-QWAC / 2-QWAC",
        TextKey::VerifyTabLote => "LoTE / LoLoTE",
        TextKey::VerifyTabPdfa => "PDF/A-1..4",
        TextKey::VerifyTabX509 => "X.509 / TSA",
        TextKey::DiagnosticsTitle => "Diagnostica",
        TextKey::DiagnosticsSubtitle => "Stato in tempo reale delle funzionalità disponibili su questo dispositivo.",
        TextKey::DiagnosticStatusOk => "OK",
        TextKey::DiagnosticStatusWarning => "Avviso",
        TextKey::DiagnosticStatusUnavailable => "Non disponibile",
        TextKey::DiagnosticStatusInfo => "Info",
        TextKey::NavMain => "Navigazione principale",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_bcp47_system_locales_including_regional_subtags() {
        let cases = [
            ("es", Locale::Es),
            ("es-ES", Locale::Es),
            ("es-419", Locale::Es),
            ("en", Locale::En),
            ("en-GB", Locale::En),
            ("gl", Locale::Gl),
            ("gl-ES", Locale::Gl),
            ("ca", Locale::Ca),
            ("ca-ES", Locale::Ca),
            ("ca-ES-valencia", Locale::Ca),
            ("eu", Locale::Eu),
            ("eu-ES", Locale::Eu),
            ("fr", Locale::Fr),
            ("fr-FR", Locale::Fr),
            ("fr-BE", Locale::Fr),
            ("pt", Locale::Pt),
            ("pt-PT", Locale::Pt),
            ("pt-BR", Locale::Pt),
            ("de", Locale::De),
            ("de-DE", Locale::De),
            ("de-AT", Locale::De),
            ("it", Locale::It),
            ("it-IT", Locale::It),
            ("it-CH", Locale::It),
        ];
        for (tag, expected) in cases {
            assert_eq!(
                Locale::from_bcp47_tag(tag),
                Some(expected),
                "unexpected resolution for tag {tag}"
            );
            assert_eq!(
                Locale::from_system_languages(&[tag]),
                expected,
                "unexpected system locale for tag {tag}"
            );
        }
    }

    #[test]
    fn falls_back_gracefully_for_unsupported_tags_and_spanish_family() {
        assert_eq!(Locale::from_bcp47_tag("nl-NL"), None);
        assert_eq!(
            Locale::from_system_languages(&["nl-NL", "sv-SE"]),
            Locale::En
        );
        assert_eq!(
            Locale::from_system_languages(&["nl-NL", "gl-ES", "es-ES"]),
            Locale::Gl
        );
        assert_eq!(Locale::from_system_languages::<&str>(&[]), Locale::En);

        for locale in [Locale::Es, Locale::Gl, Locale::Ca, Locale::Eu] {
            assert!(
                locale.is_spanish_family(),
                "{locale:?} should be Spanish family"
            );
        }
        for locale in [Locale::En, Locale::Fr, Locale::Pt, Locale::De, Locale::It] {
            assert!(
                !locale.is_spanish_family(),
                "{locale:?} should fall back to English for legacy bilingual strings"
            );
        }
    }

    #[test]
    fn locale_codes_native_names_and_preferences_roundtrip() {
        for locale in Locale::ALL {
            assert_eq!(locale.code().len(), 2);
            assert!(!locale.native_name().is_empty());
            let pref = locale.to_preference();
            assert_eq!(pref.as_str(), locale.code());
            assert_eq!(Locale::from_preference(pref, Locale::En), locale);
        }
        assert_eq!(
            Locale::from_preference(LanguagePreference::System, Locale::Gl),
            Locale::Gl
        );
    }

    #[test]
    fn every_text_key_is_non_empty_in_all_nine_locales() {
        for locale in Locale::ALL {
            for &key in TextKey::ALL {
                let text = t(locale, key);
                assert!(
                    !text.trim().is_empty(),
                    "empty translation for locale={locale:?} key={key:?}"
                );
            }
        }
    }
}
