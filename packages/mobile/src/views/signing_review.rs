use dioxus::prelude::*;
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{ContentMode, Format, PdfOptions, XmlMode},
    SignatureAlgorithm,
};

pub(super) const BUTTON: &str = "rounded border px-4 py-3 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-4";

pub(super) fn tr(es: bool, spanish: &'static str, english: &'static str) -> &'static str {
    if es {
        spanish
    } else {
        english
    }
}

pub(super) fn algorithm_name(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => "RSA PKCS#1 v1.5 / SHA-256",
        SignatureAlgorithm::EcdsaP256Sha256 => "ECDSA P-256 / SHA-256",
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut value, byte| {
            let _ = write!(value, "{byte:02X}");
            value
        })
}

pub(super) fn signing_format(value: &str) -> Format {
    match value {
        "pades" => Format::Pades(PdfOptions::default()),
        "xades" => Format::Xades(XmlMode::Enveloped),
        "detached" => Format::Cades(ContentMode::Detached),
        _ => Format::Cades(ContentMode::Attached),
    }
}

#[derive(Clone, PartialEq)]
pub(super) struct ReviewDetails {
    document: String,
    size: usize,
    hash: String,
    subject: String,
    issuer: String,
    fingerprint: String,
    format: &'static str,
    algorithm: SignatureAlgorithm,
}

impl From<&SigningReview> for ReviewDetails {
    fn from(review: &SigningReview) -> Self {
        Self {
            document: review.document_name().to_owned(),
            size: review.document_size(),
            hash: hex(review.document_hash()),
            subject: review.certificate().subject().to_string(),
            issuer: review.certificate().issuer().to_string(),
            fingerprint: hex(review.certificate().fingerprint()),
            format: review.format().label(),
            algorithm: review.algorithm(),
        }
    }
}

#[component]
pub(super) fn ReviewSummary(review: ReviewDetails, source: &'static str, es: bool) -> Element {
    rsx! {
        dl { class: "grid grid-cols-1 gap-2 sm:grid-cols-[9rem_1fr]",
            dt { {tr(es, "Documento", "Document")} }
            dd { class: "break-all", "{review.document} · {review.size} bytes" }
            dt { "SHA-256" }
            dd { class: "break-all font-mono text-xs", "{review.hash}" }
            dt { {tr(es, "Origen", "Source")} }
            dd { "{source}" }
            dt { {tr(es, "Titular declarado", "Claimed subject")} }
            dd { class: "break-all", "{review.subject}" }
            dt { {tr(es, "Emisor declarado", "Claimed issuer")} }
            dd { class: "break-all", "{review.issuer}" }
            dt { {tr(es, "Huella del certificado", "Certificate fingerprint")} }
            dd { class: "break-all font-mono text-xs", "{review.fingerprint}" }
            dt { {tr(es, "Formato", "Format")} }
            dd { "{review.format}" }
            dt { {tr(es, "Algoritmo", "Algorithm")} }
            dd { {algorithm_name(review.algorithm)} }
        }
        p {
            {tr(es, "La revisión comprueba las restricciones locales. La aplicación no comprueba la cadena de confianza, la revocación ni la cualificación legal.",
                "Review checks local certificate restrictions. The app does not check chain trust, revocation, or legal qualification.")}
        }
    }
}
