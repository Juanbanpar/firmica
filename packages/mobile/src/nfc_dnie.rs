//! Mobile NFC Spanish DNIe coordinator backed by [`firmica_dnie::nfc`], plus
//! UI certificate display helpers for mobile pickers.

pub use firmica_dnie::nfc::{
    discover_dnie_on_transport, sign_input_on_transport, validate_can, with_nfc_signing_key,
    NfcDnieCertificate, NfcDnieError,
};

/// Human-readable holder display name (`CN` or subject DN, falling back to PKCS#15 label).
pub fn holder_display(cert: &NfcDnieCertificate) -> String {
    firmica_validation::assess_document_signing(&cert.der, firmica_validation::current_time())
        .ok()
        .and_then(|a| {
            a.subject_name()
                .filter(|s| !s.is_empty())
                .or_else(|| (!a.subject().is_empty()).then_some(a.subject()))
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| cert.label.clone())
}

/// Human-readable issuer and validity summary for mobile certificate pickers.
pub fn summary_line(cert: &NfcDnieCertificate, es: bool) -> String {
    let Ok(assessment) =
        firmica_validation::assess_document_signing(&cert.der, firmica_validation::current_time())
    else {
        return cert.label.clone();
    };
    let issuer = assessment
        .issuer_name()
        .filter(|s| !s.is_empty())
        .unwrap_or("DNIe");
    let valid_until = x509_cert::der::DateTime::from_system_time(assessment.not_after())
        .map(|dt| {
            if es {
                format!(
                    "válido hasta {:02}/{:02}/{:04}",
                    dt.day(),
                    dt.month(),
                    dt.year()
                )
            } else {
                format!(
                    "valid until {:04}-{:02}-{:02}",
                    dt.year(),
                    dt.month(),
                    dt.day()
                )
            }
        })
        .unwrap_or_default();
    if valid_until.is_empty() {
        format!("{} · {issuer}", cert.label)
    } else {
        format!("{} · {issuer} · {valid_until}", cert.label)
    }
}
