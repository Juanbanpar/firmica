use crate::{algorithm_name, format_bytes, tr, BadgeVariant};
use firmica_core::verification::{
    ChainStatus, DocumentSignature, PdfLaterRevisionKind, QualifiedTrustStatus, RevocationSource,
    RevocationStatus, SignatureQualification, ValidationIndication, ValidationSubIndication,
    Verification,
};
use firmica_signing::{
    format::SignatureProductionPlace,
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use std::fmt::Write as _;

/// Borrowed view of one verified document for receipt generation.
pub(super) struct VerifiedDocumentReport<'a> {
    pub filename: &'a str,
    pub size_bytes: usize,
    pub original_name: Option<&'a str>,
    pub verification: &'a Verification,
}

pub(super) fn policy_display(raw: &str, es: bool) -> String {
    let normalized = raw
        .strip_prefix("urn:oid:")
        .or_else(|| raw.strip_prefix("URN:OID:"))
        .unwrap_or(raw);
    match normalized {
        "2.16.724.1.3.1.1.2.1.9" => tr(
            es,
            "Política de Firma AGE v1.9 (2.16.724.1.3.1.1.2.1.9)",
            "Spanish AGE Signature Policy v1.9 (2.16.724.1.3.1.1.2.1.9)",
        )
        .to_owned(),
        "2.16.724.1.3.1.1.2.1.8" => tr(
            es,
            "Política de Firma AGE v1.8 (2.16.724.1.3.1.1.2.1.8)",
            "Spanish AGE Signature Policy v1.8 (2.16.724.1.3.1.1.2.1.8)",
        )
        .to_owned(),
        "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_1.pdf" => {
            tr(
                es,
                "Política de Firma FacturaE v3.1",
                "FacturaE v3.1 Signature Policy",
            )
            .to_owned()
        }
        "http://www.facturae.es/politica_de_firma_formato_facturae/politica_de_firma_formato_facturae_v3_0.pdf" => {
            tr(
                es,
                "Política de Firma FacturaE v3.0",
                "FacturaE v3.0 Signature Policy",
            )
            .to_owned()
        }
        _ => raw.to_owned(),
    }
}

pub(super) fn digest_label(digest: DigestAlgorithm) -> &'static str {
    match digest {
        DigestAlgorithm::Sha1 => "SHA-1",
        DigestAlgorithm::Sha224 => "SHA-224",
        DigestAlgorithm::Sha256 => "SHA-256",
        DigestAlgorithm::Sha384 => "SHA-384",
        DigestAlgorithm::Sha512 => "SHA-512",
        DigestAlgorithm::Sha3_224 => "SHA3-224",
        DigestAlgorithm::Sha3_256 => "SHA3-256",
        DigestAlgorithm::Sha3_384 => "SHA3-384",
        DigestAlgorithm::Sha3_512 => "SHA3-512",
        DigestAlgorithm::Shake256 => "SHAKE256",
        DigestAlgorithm::Ripemd160 => "RIPEMD-160",
    }
}

pub(super) fn format_timestamp_details(ts: &TimestampCheck, es: bool) -> String {
    match ts.status {
        Integrity::Valid => {
            let time = ts.gen_time.as_deref().unwrap_or("");
            let mut meta = Vec::new();
            if let Some(hash) = ts.hash_algorithm {
                meta.push(digest_label(hash).to_owned());
            }
            if let Some(policy) = ts.policy_oid.as_deref() {
                meta.push(format!("OID {policy}"));
            }
            if let Some(tsa) = ts.tsa_subject.as_deref().filter(|s| !s.is_empty()) {
                meta.push(tsa.to_owned());
            }
            meta.push(tr(es, "cadena TSA no verificada", "TSA chain not verified").to_owned());
            format!(
                "{time} · {} ({})",
                tr(es, "íntegro", "intact"),
                meta.join("; ")
            )
        }
        Integrity::Invalid => tr(es, "Sello de tiempo no válido", "Invalid timestamp").to_owned(),
        Integrity::Unsupported => tr(
            es,
            "Presente (formato o algoritmo no compatible)",
            "Present (unsupported format or algorithm)",
        )
        .to_owned(),
    }
}

pub(super) fn format_production_place(place: &SignatureProductionPlace) -> Option<String> {
    let parts: Vec<&str> = [
        place.city.as_deref(),
        place.state_or_province.as_deref(),
        place.postal_code.as_deref(),
        place.country_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .filter(|part| !part.is_empty())
    .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

pub(super) fn pdf_coverage_description(
    later: bool,
    kind: Option<PdfLaterRevisionKind>,
    es: bool,
) -> &'static str {
    if !later {
        return tr(
            es,
            "Cubre la versión actual del PDF.",
            "Covers the current PDF version.",
        );
    }
    match kind {
        Some(PdfLaterRevisionKind::PermittedLtvOrTimestamp) => tr(
            es,
            "Solo se añadieron datos LTV (/DSS) o sellos de tiempo de documento tras esta firma.",
            "Only LTV validation data (/DSS) or document timestamps were added after this signature.",
        ),
        Some(PdfLaterRevisionKind::Cosignature) => tr(
            es,
            "Se añadió una cofirma posterior sin modificar el contenido existente de las páginas.",
            "A later co-signature was added without modifying existing page content.",
        ),
        Some(PdfLaterRevisionKind::SuspiciousContentChange) => tr(
            es,
            "Aviso: se modificó contenido, recursos o anotaciones no firmadas tras esta firma (posible ataque de sombra / shadow attack).",
            "Warning: page content, resources, or non-signature annotations changed after this signature (possible PDF shadow attack).",
        ),
        _ => tr(
            es,
            "Hay contenido añadido tras esta firma.",
            "Content was added after this signature.",
        ),
    }
}

pub(super) fn format_chain_status(chain: &Option<ChainStatus>, es: bool) -> Option<String> {
    let status = chain.as_ref()?;
    Some(match status {
        ChainStatus::Trusted {
            anchor_subject,
            chain_len,
        } => {
            if es {
                format!("Confiable ({chain_len} certificados, ancla: {anchor_subject})")
            } else {
                format!("Trusted ({chain_len} certs, anchor: {anchor_subject})")
            }
        }
        ChainStatus::UntrustedRoot { chain_len } => {
            if es {
                format!("Raíz no confiable ({chain_len} certificados)")
            } else {
                format!("Untrusted root ({chain_len} certs)")
            }
        }
        ChainStatus::IncompleteChain => tr(
            es,
            "Cadena incompleta (falta emisor)",
            "Incomplete chain (missing issuer)",
        )
        .to_owned(),
        ChainStatus::ExpiredOrNotYetValid => tr(
            es,
            "Algún certificado de la cadena está caducado o aún no es válido",
            "A certificate in the chain is expired or not yet valid",
        )
        .to_owned(),
        ChainStatus::ConstraintViolation => tr(
            es,
            "Restricciones de CA incumplidas (BasicConstraints / KeyUsage)",
            "CA constraint violation (BasicConstraints / KeyUsage)",
        )
        .to_owned(),
        ChainStatus::InvalidSignature => {
            tr(es, "Firma de emisor no válida", "Invalid issuer signature").to_owned()
        }
        ChainStatus::UnsupportedAlgorithm => tr(
            es,
            "Algoritmo de cadena no compatible",
            "Unsupported chain algorithm",
        )
        .to_owned(),
        ChainStatus::InvalidCertificate => {
            tr(es, "Certificado malformado", "Malformed certificate").to_owned()
        }
        _ => tr(es, "Estado de cadena desconocido", "Unknown chain status").to_owned(),
    })
}

pub(super) fn format_revocation_status(
    revocation: &Option<RevocationStatus>,
    es: bool,
) -> Option<String> {
    let status = revocation.as_ref()?;
    Some(match status {
        RevocationStatus::Good {
            source,
            next_update,
            ..
        } => {
            let src = match source {
                RevocationSource::Ocsp => "OCSP",
                RevocationSource::Crl => "CRL",
                _ => "Other",
            };
            match next_update.as_deref() {
                Some(nu) if es => format!("No revocado ({src}, válida hasta {nu})"),
                Some(nu) => format!("Good ({src}, nextUpdate {nu})"),
                None if es => format!("No revocado ({src})"),
                None => format!("Good ({src})"),
            }
        }
        RevocationStatus::Revoked {
            source,
            revocation_time,
            reason,
        } => {
            let src = match source {
                RevocationSource::Ocsp => "OCSP",
                RevocationSource::Crl => "CRL",
                _ => "Other",
            };
            match reason.as_deref() {
                Some(r) if es => format!("REVOCADO ({src}, {revocation_time}, motivo: {r})"),
                Some(r) => format!("REVOKED ({src}, {revocation_time}, reason: {r})"),
                None if es => format!("REVOCADO ({src}, {revocation_time})"),
                None => format!("REVOKED ({src}, {revocation_time})"),
            }
        }
        RevocationStatus::Unknown => tr(
            es,
            "Estado desconocido por el respondedor",
            "Responder returned unknown",
        )
        .to_owned(),
        RevocationStatus::Invalid => tr(
            es,
            "Respuesta OCSP/CRL no válida o caducada",
            "Invalid or stale OCSP/CRL response",
        )
        .to_owned(),
        _ => tr(
            es,
            "Estado de revocación desconocido",
            "Unknown revocation status",
        )
        .to_owned(),
    })
}

pub(super) fn format_qualified_trust(qualified: &QualifiedTrustStatus, es: bool) -> Option<String> {
    match qualified {
        QualifiedTrustStatus::NotChecked => None,
        QualifiedTrustStatus::GrantedCaQc { provider_label } => Some(match provider_label {
            Some(label) if es => format!("Prestador cualificado CA/QC concedido ({label})"),
            Some(label) => format!("Granted qualified CA/QC ({label})"),
            None if es => "Prestador cualificado CA/QC concedido".to_owned(),
            None => "Granted qualified CA/QC".to_owned(),
        }),
        QualifiedTrustStatus::GrantedQtst { provider_label } => Some(match provider_label {
            Some(label) if es => format!("Autoridad de sellado cualificada QTST ({label})"),
            Some(label) => format!("Granted qualified QTST ({label})"),
            None if es => "Autoridad de sellado cualificada QTST".to_owned(),
            None => "Granted qualified QTST".to_owned(),
        }),
        QualifiedTrustStatus::NotInTrustedList => Some(
            tr(
                es,
                "No figura como prestador cualificado concedido en la TSL suministrada",
                "Not listed as a granted qualified provider in the supplied TSL",
            )
            .to_owned(),
        ),
        _ => None,
    }
}

pub(super) fn status_label(
    signature: &DocumentSignature,
    es: bool,
) -> (&'static str, BadgeVariant) {
    match (
        signature.check.status,
        signature.later_pdf_revision,
        signature.pdf_later_revision_kind,
    ) {
        (Integrity::Valid, Some(true), Some(PdfLaterRevisionKind::PermittedLtvOrTimestamp)) => (
            tr(
                es,
                "Íntegra (LTV / sello posterior)",
                "Intact (LTV / later timestamp)",
            ),
            BadgeVariant::Success,
        ),
        (Integrity::Valid, Some(true), Some(PdfLaterRevisionKind::Cosignature)) => (
            tr(
                es,
                "Íntegra (cofirmado posteriormente)",
                "Intact (later co-signature)",
            ),
            BadgeVariant::Success,
        ),
        (Integrity::Valid, Some(true), Some(PdfLaterRevisionKind::SuspiciousContentChange)) => (
            tr(
                es,
                "Alerta: cambios de contenido posteriores",
                "Warning: later content changes",
            ),
            BadgeVariant::Destructive,
        ),
        (Integrity::Valid, Some(true), _) => (
            tr(
                es,
                "Íntegra (con cambios posteriores)",
                "Intact (later changes exist)",
            ),
            BadgeVariant::Warning,
        ),
        (Integrity::Valid, _, _) => (
            tr(es, "Firma íntegra", "Signature intact"),
            BadgeVariant::Success,
        ),
        (Integrity::Invalid, _, _) => (
            tr(es, "Firma no válida", "Invalid signature"),
            BadgeVariant::Destructive,
        ),
        (Integrity::Unsupported, _, _) => (
            tr(es, "Firma no compatible", "Unsupported signature"),
            BadgeVariant::Secondary,
        ),
    }
}

pub(super) fn etsi_indication_badge(
    indication: ValidationIndication,
) -> (&'static str, BadgeVariant) {
    let variant = match indication {
        ValidationIndication::TotalPassed => BadgeVariant::Success,
        ValidationIndication::Indeterminate => BadgeVariant::Warning,
        ValidationIndication::TotalFailed => BadgeVariant::Destructive,
    };
    (indication.dss_code(), variant)
}

pub(super) fn etsi_sub_indication_label(sub: ValidationSubIndication) -> &'static str {
    sub.dss_code()
}

pub(super) fn etsi_qualification_badge(
    qualification: SignatureQualification,
) -> Option<(&'static str, BadgeVariant)> {
    let variant = match qualification {
        SignatureQualification::Qes
        | SignatureQualification::Qeseal
        | SignatureQualification::AdesQc
        | SignatureQualification::AdesealQc => BadgeVariant::Success,
        SignatureQualification::Ades | SignatureQualification::Adeseal => BadgeVariant::Secondary,
        SignatureQualification::IndeterminateQes
        | SignatureQualification::IndeterminateQeseal
        | SignatureQualification::IndeterminateAdesQc
        | SignatureQualification::IndeterminateAdesealQc
        | SignatureQualification::IndeterminateAdes
        | SignatureQualification::IndeterminateAdeseal => BadgeVariant::Warning,
        SignatureQualification::NotApplicable => return None,
        _ => BadgeVariant::Secondary,
    };
    Some((qualification.short_code(), variant))
}

pub(super) fn etsi_report_filename(document_name: &str, ext: &str) -> String {
    let stem = document_name
        .rsplit_once('.')
        .map(|(s, _)| s)
        .filter(|s| !s.is_empty())
        .unwrap_or(document_name);
    let sanitized: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base = sanitized.trim_matches('_');
    let base = if base.is_empty() { "document" } else { base };
    format!("{base}-etsi-validation-report.{ext}")
}

pub(super) fn format_verification_summary(
    filename: &str,
    checks: &[DocumentSignature],
    es: bool,
) -> String {
    let mut out = String::new();
    if !filename.is_empty() {
        let _ = writeln!(out, "{}: {filename}", tr(es, "Archivo", "File"));
    }
    for (idx, sig) in checks.iter().enumerate() {
        let (status, _) = status_label(sig, es);
        let role_tag = if sig.check.is_countersignature {
            tr(es, " [Contrafirma]", " [Countersignature]")
        } else if sig.check.is_document_timestamp {
            tr(es, " [Sello de tiempo]", " [Document timestamp]")
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{} #{}: {} ({}){}",
            tr(es, "Firma", "Signature"),
            idx + 1,
            status,
            sig.format.label(),
            role_tag
        );
        if let Some(holder) = sig
            .certificate
            .as_ref()
            .and_then(|c| c.holder_name.as_deref())
            .or(sig.check.subject.as_deref())
        {
            let _ = writeln!(out, "  {}: {holder}", tr(es, "Titular", "Holder"));
        }
        if let Some(issuer) = sig
            .certificate
            .as_ref()
            .and_then(|c| c.issuer_name.as_deref())
            .or(sig.check.issuer.as_deref())
        {
            let _ = writeln!(out, "  {}: {issuer}", tr(es, "Emisor", "Issuer"));
        }
        if let Some(ts) = &sig.check.timestamp {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Sello de tiempo (RFC 3161)", "Timestamp (RFC 3161)"),
                format_timestamp_details(ts, es)
            );
        }
        if let Some(time) = &sig.check.claimed_signing_time {
            let _ = writeln!(
                out,
                "  {}: {time} ({})",
                tr(es, "Fecha declarada", "Claimed signing time"),
                tr(es, "sin sello de tiempo", "untrusted clock")
            );
        }
        if let Some(policy) = &sig.check.policy {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Política", "Policy"),
                policy_display(policy, es)
            );
        }
        if !sig.check.claimed_roles.is_empty() {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Rol declarado", "Claimed role"),
                sig.check.claimed_roles.join(", ")
            );
        }
        if let Some(place) = sig
            .check
            .production_place
            .as_ref()
            .and_then(format_production_place)
        {
            let _ = writeln!(
                out,
                "  {}: {place}",
                tr(es, "Lugar de firma", "Signing location")
            );
        }
        if let Some(algorithm) = sig.check.algorithm {
            let _ = writeln!(
                out,
                "  {}: {}",
                tr(es, "Algoritmo", "Algorithm"),
                algorithm_name(algorithm)
            );
        }
        if let Some(cert) = &sig.certificate {
            let _ = writeln!(out, "  SHA-256: {}", cert.fingerprint_hex);
        }
        if let Some(chain_text) = format_chain_status(&sig.trust.chain, es) {
            let _ = writeln!(
                out,
                "  {}: {chain_text}",
                tr(es, "Cadena de certificados", "Certificate chain")
            );
        }
        if let Some(rev_text) = format_revocation_status(&sig.trust.revocation, es) {
            let _ = writeln!(out, "  {}: {rev_text}", tr(es, "Revocación", "Revocation"));
        }
        if let Some(tsl_text) = format_qualified_trust(&sig.trust.qualified_trust, es) {
            let _ = writeln!(
                out,
                "  {}: {tsl_text}",
                tr(es, "Lista de confianza (TSL)", "Trusted list (TSL)")
            );
        }
    }
    let _ = writeln!(
        out,
        "{}",
        tr(
            es,
            "Nota: comprobación local de integridad únicamente; no verifica cadena de confianza (ni de la TSA), revocación ni cualificación legal.",
            "Note: local cryptographic integrity check only; certificate/TSA trust chain, revocation, and legal qualification are not verified."
        )
    );
    out
}

pub(super) fn report_filename(items: &[VerifiedDocumentReport<'_>], extension: &str) -> String {
    let base = if items.len() == 1 {
        let stem = items[0]
            .filename
            .rsplit_once('.')
            .map(|(head, _)| head)
            .unwrap_or(items[0].filename);
        let sanitized: String = stem
            .chars()
            .filter(|ch| ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.'))
            .take(64)
            .collect();
        if sanitized.is_empty() {
            "firmica-verification".to_owned()
        } else {
            format!("{sanitized}-verification")
        }
    } else {
        "firmica-verification-batch".to_owned()
    };
    format!("{base}.{extension}")
}

pub(super) fn format_markdown_report(items: &[VerifiedDocumentReport<'_>], es: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# {}\n",
        tr(
            es,
            "Informe de verificación local — Firmica",
            "Local Verification Report — Firmica"
        )
    );
    let _ = writeln!(
        out,
        "> {}\n",
        tr(
            es,
            "Comprobación criptográfica local de integridad únicamente: no verifica cadena de confianza (ni de la TSA), revocación ni cualificación legal.",
            "Local cryptographic integrity check only: certificate/TSA trust chains, revocation, and legal qualification are not verified."
        )
    );
    for (doc_idx, item) in items.iter().enumerate() {
        let _ = writeln!(
            out,
            "## {}. {} ({})\n",
            doc_idx + 1,
            item.filename,
            format_bytes(item.size_bytes)
        );
        if let Some(orig) = item.original_name {
            let _ = writeln!(
                out,
                "- **{}**: `{orig}`",
                tr(es, "Documento original", "Original document")
            );
        }
        match item.verification {
            Verification::Unsigned => {
                let _ = writeln!(
                    out,
                    "- **{}**: {}\n",
                    tr(es, "Resultado", "Result"),
                    tr(es, "Sin firma digital", "No digital signatures found")
                );
            }
            Verification::NeedsOriginal => {
                let _ = writeln!(
                    out,
                    "- **{}**: {}\n",
                    tr(es, "Resultado", "Result"),
                    tr(
                        es,
                        "Firma separada (falta documento original)",
                        "Detached signature (original document required)"
                    )
                );
            }
            Verification::Invalid => {
                let _ = writeln!(
                    out,
                    "- **{}**: {}\n",
                    tr(es, "Resultado", "Result"),
                    tr(es, "Archivo o firma dañados", "Invalid file or signature")
                );
            }
            Verification::Unsupported => {
                let _ = writeln!(
                    out,
                    "- **{}**: {}\n",
                    tr(es, "Resultado", "Result"),
                    tr(es, "Formato no compatible", "Unsupported format")
                );
            }
            Verification::Signatures(checks) => {
                for (sig_idx, sig) in checks.iter().enumerate() {
                    let (status, _) = status_label(sig, es);
                    let mut tags = vec![sig.format.label().to_owned()];
                    if sig.check.is_countersignature {
                        tags.push(tr(es, "Contrafirma", "Countersignature").to_owned());
                    }
                    if sig.check.is_document_timestamp {
                        tags.push(tr(es, "Sello de tiempo", "Document timestamp").to_owned());
                    }
                    let _ = writeln!(
                        out,
                        "### {} #{} — {} ({})\n",
                        tr(es, "Firma", "Signature"),
                        sig_idx + 1,
                        status,
                        tags.join(", ")
                    );
                    if let Some(holder) = sig
                        .certificate
                        .as_ref()
                        .and_then(|c| c.holder_name.as_deref())
                        .or(sig.check.subject.as_deref())
                    {
                        let _ = writeln!(out, "- **{}**: {holder}", tr(es, "Titular", "Holder"));
                    }
                    if let Some(issuer) = sig
                        .certificate
                        .as_ref()
                        .and_then(|c| c.issuer_name.as_deref())
                        .or(sig.check.issuer.as_deref())
                    {
                        let _ = writeln!(out, "- **{}**: {issuer}", tr(es, "Emisor", "Issuer"));
                    }
                    if let Some(ts) = &sig.check.timestamp {
                        let _ = writeln!(
                            out,
                            "- **{}**: {}",
                            tr(es, "Sello de tiempo (RFC 3161)", "Timestamp (RFC 3161)"),
                            format_timestamp_details(ts, es)
                        );
                    }
                    if let Some(time) = &sig.check.claimed_signing_time {
                        let _ = writeln!(
                            out,
                            "- **{}**: {time} ({})",
                            tr(es, "Fecha declarada", "Claimed signing time"),
                            tr(es, "reloj local no confiable", "untrusted clock")
                        );
                    }
                    if let Some(policy) = &sig.check.policy {
                        let _ = writeln!(
                            out,
                            "- **{}**: {}",
                            tr(es, "Política de firma", "Signature policy"),
                            policy_display(policy, es)
                        );
                    }
                    if !sig.check.claimed_roles.is_empty() {
                        let _ = writeln!(
                            out,
                            "- **{}**: {}",
                            tr(es, "Rol declarado", "Claimed role"),
                            sig.check.claimed_roles.join(", ")
                        );
                    }
                    if let Some(place) = sig
                        .check
                        .production_place
                        .as_ref()
                        .and_then(format_production_place)
                    {
                        let _ = writeln!(
                            out,
                            "- **{}**: {place}",
                            tr(es, "Lugar de firma", "Signing location")
                        );
                    }
                    if let Some(reason) = &sig.pdf_reason {
                        let _ = writeln!(out, "- **{}**: {reason}", tr(es, "Motivo", "Reason"));
                    }
                    if let Some(location) = &sig.pdf_location {
                        let _ =
                            writeln!(out, "- **{}**: {location}", tr(es, "Ubicación", "Location"));
                    }
                    if let Some(contact) = &sig.pdf_contact_info {
                        let _ = writeln!(out, "- **{}**: {contact}", tr(es, "Contacto", "Contact"));
                    }
                    if let Some(later) = sig.later_pdf_revision {
                        let _ = writeln!(
                            out,
                            "- **{}**: {}",
                            tr(es, "Cobertura PDF", "PDF coverage"),
                            pdf_coverage_description(later, sig.pdf_later_revision_kind, es)
                        );
                    }
                    if let Some(chain_text) = format_chain_status(&sig.trust.chain, es) {
                        let _ = writeln!(
                            out,
                            "- **{}**: {chain_text}",
                            tr(es, "Cadena de certificados", "Certificate chain")
                        );
                    }
                    if let Some(rev_text) = format_revocation_status(&sig.trust.revocation, es) {
                        let _ = writeln!(
                            out,
                            "- **{}**: {rev_text}",
                            tr(es, "Estado de revocación", "Revocation status")
                        );
                    }
                    if let Some(tsl_text) = format_qualified_trust(&sig.trust.qualified_trust, es) {
                        let _ = writeln!(
                            out,
                            "- **{}**: {tsl_text}",
                            tr(es, "Lista de confianza (TSL)", "Trusted list (TSL)")
                        );
                    }
                    if let Some(alg) = sig.check.algorithm {
                        let _ = writeln!(
                            out,
                            "- **{}**: {}",
                            tr(es, "Algoritmo", "Algorithm"),
                            algorithm_name(alg)
                        );
                    }
                    if let Some(cert) = &sig.certificate {
                        let _ = writeln!(
                            out,
                            "- **{}**: {} – {}{}",
                            tr(es, "Validez del certificado", "Certificate validity"),
                            cert.not_before,
                            cert.not_after,
                            if cert.expired_now {
                                tr(es, " (caducado actualmente)", " (currently expired)")
                            } else {
                                ""
                            }
                        );
                        let _ = writeln!(
                            out,
                            "- **{}**: `{}`",
                            tr(es, "Huella SHA-256", "SHA-256 fingerprint"),
                            cert.fingerprint_hex
                        );
                    }
                    out.push('\n');
                }
            }
            _ => {}
        }
    }
    out
}

pub(super) fn format_json_report(items: &[VerifiedDocumentReport<'_>]) -> String {
    let any_trust_checked = items.iter().any(|item| {
        if let Verification::Signatures(checks) = item.verification {
            checks.iter().any(|sig| {
                format_chain_status(&sig.trust.chain, false).is_some()
                    || format_revocation_status(&sig.trust.revocation, false).is_some()
                    || format_qualified_trust(&sig.trust.qualified_trust, false).is_some()
            })
        } else {
            false
        }
    });
    let scope_note = if any_trust_checked {
        "Includes explicit certificate trust, revocation, or TSL evaluation where reported per signature."
    } else {
        "Local cryptographic integrity check only; certificate/TSA trust chains, revocation, and legal qualification were not verified."
    };
    let mut out = String::from("{\n  \"schema_version\": 1,\n");
    let _ = writeln!(out, "  \"scope_note\": {},", json_str(scope_note));
    out.push_str("  \"documents\": [\n");
    for (idx, item) in items.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"filename\": {},", json_str(item.filename));
        let _ = writeln!(out, "      \"size_bytes\": {},", item.size_bytes);
        if let Some(orig) = item.original_name {
            let _ = writeln!(out, "      \"original_filename\": {},", json_str(orig));
        }
        let outcome = match item.verification {
            Verification::Unsigned => "unsigned",
            Verification::NeedsOriginal => "needs_original",
            Verification::Invalid => "invalid",
            Verification::Unsupported => "unsupported",
            Verification::Signatures(_) => "signatures",
            _ => "unsupported",
        };
        let _ = writeln!(out, "      \"outcome\": {},", json_str(outcome));
        out.push_str("      \"signatures\": [");
        if let Verification::Signatures(checks) = item.verification {
            if !checks.is_empty() {
                out.push('\n');
            }
            for (sig_idx, sig) in checks.iter().enumerate() {
                out.push_str("        {\n");
                let _ = writeln!(
                    out,
                    "          \"format\": {},",
                    json_str(sig.format.label())
                );
                let status = match sig.check.status {
                    Integrity::Valid => "valid",
                    Integrity::Invalid => "invalid",
                    Integrity::Unsupported => "unsupported",
                };
                let _ = writeln!(out, "          \"integrity\": {},", json_str(status));
                let _ = writeln!(
                    out,
                    "          \"is_countersignature\": {},",
                    sig.check.is_countersignature
                );
                let _ = writeln!(
                    out,
                    "          \"is_document_timestamp\": {},",
                    sig.check.is_document_timestamp
                );
                write_opt_str(&mut out, "subject", sig.check.subject.as_deref());
                write_opt_str(&mut out, "issuer", sig.check.issuer.as_deref());
                write_opt_str(
                    &mut out,
                    "algorithm",
                    sig.check.algorithm.map(algorithm_name),
                );
                write_opt_str(
                    &mut out,
                    "claimed_signing_time",
                    sig.check.claimed_signing_time.as_deref(),
                );
                write_opt_str(&mut out, "policy", sig.check.policy.as_deref());
                if !sig.check.claimed_roles.is_empty() {
                    let roles: Vec<String> = sig
                        .check
                        .claimed_roles
                        .iter()
                        .map(|r| json_str(r))
                        .collect();
                    let _ = writeln!(out, "          \"claimed_roles\": [{}],", roles.join(", "));
                }
                if let Some(place) = &sig.check.production_place {
                    let fields: Vec<(&str, &str)> = [
                        ("city", place.city.as_deref()),
                        ("state_or_province", place.state_or_province.as_deref()),
                        ("postal_code", place.postal_code.as_deref()),
                        ("country_name", place.country_name.as_deref()),
                    ]
                    .into_iter()
                    .filter_map(|(key, value)| {
                        value
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(|v| (key, v))
                    })
                    .collect();
                    if !fields.is_empty() {
                        out.push_str("          \"production_place\": {\n");
                        for (field_idx, (key, value)) in fields.iter().enumerate() {
                            let trailing = if field_idx + 1 < fields.len() {
                                ","
                            } else {
                                ""
                            };
                            let _ = writeln!(
                                out,
                                "            \"{key}\": {}{trailing}",
                                json_str(value)
                            );
                        }
                        out.push_str("          },\n");
                    }
                }
                write_opt_str(&mut out, "pdf_reason", sig.pdf_reason.as_deref());
                write_opt_str(&mut out, "pdf_location", sig.pdf_location.as_deref());
                write_opt_str(
                    &mut out,
                    "pdf_contact_info",
                    sig.pdf_contact_info.as_deref(),
                );
                if let Some(later) = sig.later_pdf_revision {
                    let _ = writeln!(out, "          \"later_pdf_revision\": {later},");
                }
                if let Some(kind) = sig.pdf_later_revision_kind {
                    let label = match kind {
                        PdfLaterRevisionKind::None => "none",
                        PdfLaterRevisionKind::PermittedLtvOrTimestamp => {
                            "permitted_ltv_or_timestamp"
                        }
                        PdfLaterRevisionKind::Cosignature => "cosignature",
                        PdfLaterRevisionKind::SuspiciousContentChange => {
                            "suspicious_content_change"
                        }
                        _ => "unknown",
                    };
                    let _ = writeln!(
                        out,
                        "          \"pdf_later_revision_kind\": {},",
                        json_str(label)
                    );
                }
                if sig.pdf_has_dss {
                    let _ = writeln!(out, "          \"pdf_has_dss\": true,");
                }
                if let Some(ts) = &sig.check.timestamp {
                    let ts_status = match ts.status {
                        Integrity::Valid => "valid",
                        Integrity::Invalid => "invalid",
                        Integrity::Unsupported => "unsupported",
                    };
                    out.push_str("          \"timestamp\": {\n");
                    let _ = writeln!(out, "            \"integrity\": {},", json_str(ts_status));
                    if let Some(gen_time) = ts.gen_time.as_deref() {
                        let _ = writeln!(out, "            \"gen_time\": {},", json_str(gen_time));
                    }
                    if let Some(hash) = ts.hash_algorithm {
                        let _ = writeln!(
                            out,
                            "            \"hash_algorithm\": {},",
                            json_str(digest_label(hash))
                        );
                    }
                    if let Some(policy_oid) = ts.policy_oid.as_deref() {
                        let _ =
                            writeln!(out, "            \"policy_oid\": {},", json_str(policy_oid));
                    }
                    if let Some(tsa_subject) = ts.tsa_subject.as_deref() {
                        let _ = writeln!(
                            out,
                            "            \"tsa_subject\": {},",
                            json_str(tsa_subject)
                        );
                    }
                    let _ = writeln!(out, "            \"tsa_chain_verified\": false");
                    out.push_str("          },\n");
                }
                if let Some(cert) = &sig.certificate {
                    out.push_str("          \"certificate\": {\n");
                    if let Some(holder) = cert.holder_name.as_deref() {
                        let _ = writeln!(out, "            \"holder_name\": {},", json_str(holder));
                    }
                    if let Some(issuer) = cert.issuer_name.as_deref() {
                        let _ = writeln!(out, "            \"issuer_name\": {},", json_str(issuer));
                    }
                    let _ = writeln!(
                        out,
                        "            \"serial_hex\": {},",
                        json_str(&cert.serial_hex)
                    );
                    let _ = writeln!(
                        out,
                        "            \"fingerprint_sha256\": {},",
                        json_str(&cert.fingerprint_hex)
                    );
                    let _ = writeln!(
                        out,
                        "            \"not_before\": {},",
                        json_str(&cert.not_before)
                    );
                    let _ = writeln!(
                        out,
                        "            \"not_after\": {},",
                        json_str(&cert.not_after)
                    );
                    let _ = writeln!(out, "            \"expired_now\": {},", cert.expired_now);
                    let _ = writeln!(
                        out,
                        "            \"claims_qualified\": {},",
                        cert.claims_qualified
                    );
                    let _ = writeln!(out, "            \"claims_qscd\": {}", cert.claims_qscd);
                    out.push_str("          },\n");
                }
                let chain_verified = matches!(sig.trust.chain, Some(ChainStatus::Trusted { .. }));
                if let Some(chain) = &sig.trust.chain {
                    let chain_code = match chain {
                        ChainStatus::Trusted { .. } => "trusted",
                        ChainStatus::UntrustedRoot { .. } => "untrusted_root",
                        ChainStatus::IncompleteChain => "incomplete_chain",
                        ChainStatus::ExpiredOrNotYetValid => "expired_or_not_yet_valid",
                        ChainStatus::ConstraintViolation => "constraint_violation",
                        ChainStatus::InvalidSignature => "invalid_signature",
                        ChainStatus::UnsupportedAlgorithm => "unsupported_algorithm",
                        ChainStatus::InvalidCertificate => "invalid_certificate",
                        _ => "unknown",
                    };
                    let _ = writeln!(out, "          \"chain_status\": {},", json_str(chain_code));
                }
                if let Some(rev) = &sig.trust.revocation {
                    let rev_code = match rev {
                        RevocationStatus::Good { .. } => "good",
                        RevocationStatus::Revoked { .. } => "revoked",
                        RevocationStatus::Unknown => "unknown",
                        RevocationStatus::Invalid => "invalid",
                        _ => "unknown",
                    };
                    let _ = writeln!(
                        out,
                        "          \"revocation_status\": {},",
                        json_str(rev_code)
                    );
                }
                match &sig.trust.qualified_trust {
                    QualifiedTrustStatus::NotChecked => {}
                    QualifiedTrustStatus::GrantedCaQc { .. } => {
                        let _ = writeln!(out, "          \"qualified_trust\": \"granted_ca_qc\",");
                    }
                    QualifiedTrustStatus::GrantedQtst { .. } => {
                        let _ = writeln!(out, "          \"qualified_trust\": \"granted_qtst\",");
                    }
                    QualifiedTrustStatus::NotInTrustedList => {
                        let _ = writeln!(
                            out,
                            "          \"qualified_trust\": \"not_in_trusted_list\","
                        );
                    }
                    _ => {}
                }
                let _ = writeln!(out, "          \"trust_chain_verified\": {chain_verified}");
                let trailing = if sig_idx + 1 < checks.len() { "," } else { "" };
                let _ = writeln!(out, "        }}{trailing}");
            }
            if !checks.is_empty() {
                out.push_str("      ");
            }
        }
        out.push_str("]\n");
        let trailing = if idx + 1 < items.len() { "," } else { "" };
        let _ = writeln!(out, "    }}{trailing}");
    }
    out.push_str("  ]\n}\n");
    out
}

fn write_opt_str(out: &mut String, key: &str, value: Option<&str>) {
    if let Some(text) = value {
        let _ = writeln!(out, "          \"{key}\": {},", json_str(text));
    }
}

fn json_str(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

const DETACHED_SIGNATURE_SUFFIXES: &[&str] = &[".csig", ".p7s", ".p7m", ".sig", ".pkcs7"];

fn is_detached_signature_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    DETACHED_SIGNATURE_SUFFIXES
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn strip_signature_suffix(name: &str) -> Option<&str> {
    let lower = name.to_ascii_lowercase();
    for suffix in DETACHED_SIGNATURE_SUFFIXES {
        if lower.ends_with(suffix) && name.len() > suffix.len() {
            return Some(&name[..name.len() - suffix.len()]);
        }
    }
    None
}

/// Find a unique matching original document among already-selected/dropped batch entries
/// for a detached signature filename (for example `contrato.pdf.csig` → `contrato.pdf`,
/// or `contrato.csig` → unique `contrato.*`). Never inspects the filesystem.
pub(super) fn find_matching_original_id(
    sig_filename: &str,
    candidates: &[(u64, &str)],
) -> Option<u64> {
    let stripped = strip_signature_suffix(sig_filename)?;
    let stripped_lower = stripped.to_ascii_lowercase();

    // Pass 1: exact case-insensitive match on stripped filename (`doc.pdf.csig` -> `doc.pdf`).
    let exact: Vec<u64> = candidates
        .iter()
        .filter(|(_, name)| !is_detached_signature_name(name))
        .filter(|(_, name)| name.to_ascii_lowercase() == stripped_lower)
        .map(|(id, _)| *id)
        .collect();
    if exact.len() == 1 {
        return Some(exact[0]);
    }
    if exact.len() > 1 {
        return None;
    }

    // Pass 2: unique stem match (`doc.csig` -> unique `doc.*`, e.g. `doc.pdf`).
    if !stripped_lower.contains('.') {
        let stem_matches: Vec<u64> = candidates
            .iter()
            .filter(|(_, name)| !is_detached_signature_name(name))
            .filter(|(_, name)| {
                let lower = name.to_ascii_lowercase();
                let stem = lower
                    .rsplit_once('.')
                    .map(|(head, _)| head)
                    .unwrap_or(&lower);
                stem == stripped_lower
            })
            .map(|(id, _)| *id)
            .collect();
        if stem_matches.len() == 1 {
            return Some(stem_matches[0]);
        }
    }
    None
}

pub(super) fn js_string_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_core::verification::SignatureFormat;
    use firmica_signing::{
        verification::{SignatureCheck, TimestampCheck},
        SignatureAlgorithm,
    };

    fn sample_signature() -> DocumentSignature {
        DocumentSignature {
            format: SignatureFormat::Xades,
            check: SignatureCheck {
                subject: Some("CN=Ana \"Prueba\"".into()),
                issuer: Some("CN=AC Prueba".into()),
                status: Integrity::Valid,
                algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
                claimed_signing_time: Some("2026-12-07T10:00:00Z".into()),
                policy: Some("urn:oid:2.16.724.1.3.1.1.2.1.9".into()),
                claimed_roles: vec!["emisor".into()],
                production_place: Some(SignatureProductionPlace {
                    city: Some("Santiago de Compostela".into()),
                    state_or_province: Some("A Coruña".into()),
                    postal_code: Some("15701".into()),
                    country_name: Some("ES".into()),
                }),
                is_countersignature: false,
                is_document_timestamp: false,
                timestamp: Some(TimestampCheck {
                    status: Integrity::Valid,
                    gen_time: Some("2026-12-07T10:01:00Z".into()),
                    tsa_subject: Some("CN=Firmica Test TSA".into()),
                    tsa_issuer: None,
                    policy_oid: Some("1.2.3.4.5".into()),
                    hash_algorithm: Some(firmica_signing::DigestAlgorithm::Sha384),
                    certificate_der: None,
                }),
                certificate_der: None,
            },
            certificate: None,
            later_pdf_revision: None,
            pdf_later_revision_kind: None,
            pdf_has_dss: false,
            pdf_reason: None,
            pdf_location: None,
            pdf_contact_info: None,
            pdf_certification_level: None,
            pdf_field_lock: None,
            trust: Default::default(),
        }
    }

    #[test]
    fn formats_bilingual_verification_summary_with_policy_roles_and_disclaimer() {
        let sig = sample_signature();
        let summary = format_verification_summary("factura.xsig", &[sig], true);
        assert!(summary.contains("Archivo: factura.xsig"));
        assert!(summary.contains("Firma #1: Firma íntegra (XAdES)"));
        assert!(summary.contains("Política de Firma AGE v1.9"));
        assert!(summary.contains("Rol declarado: emisor"));
        assert!(summary.contains("Lugar de firma: Santiago de Compostela, A Coruña, 15701, ES"));
        assert!(summary.contains("2026-12-07T10:01:00Z"));
        assert!(summary.contains("SHA-384"));
        assert!(summary.contains("OID 1.2.3.4.5"));
        assert!(summary.contains("no verifica cadena de confianza"));
    }

    #[test]
    fn formats_markdown_and_json_batch_receipts() {
        let v1 = Verification::Signatures(vec![sample_signature()]);
        let v2 = Verification::Unsigned;
        let items = [
            VerifiedDocumentReport {
                filename: "factura.xsig",
                size_bytes: 2048,
                original_name: None,
                verification: &v1,
            },
            VerifiedDocumentReport {
                filename: "borrador.pdf",
                size_bytes: 4096,
                original_name: None,
                verification: &v2,
            },
        ];

        let md = format_markdown_report(&items, false);
        assert!(md.contains("# Local Verification Report"));
        assert!(md.contains("## 1. factura.xsig"));
        assert!(md.contains("Spanish AGE Signature Policy v1.9"));
        assert!(md.contains("Signing location**: Santiago de Compostela, A Coruña, 15701, ES"));
        assert!(md.contains("## 2. borrador.pdf"));
        assert!(md.contains("No digital signatures found"));

        let json = format_json_report(&items);
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"filename\": \"factura.xsig\""));
        assert!(json.contains("\"subject\": \"CN=Ana \\\"Prueba\\\"\""));
        assert!(json.contains("\"production_place\": {"));
        assert!(json.contains("\"city\": \"Santiago de Compostela\""));
        assert!(json.contains("\"country_name\": \"ES\""));
        assert!(json.contains("\"gen_time\": \"2026-12-07T10:01:00Z\""));
        assert!(json.contains("\"hash_algorithm\": \"SHA-384\""));
        assert!(json.contains("\"policy_oid\": \"1.2.3.4.5\""));
        assert!(json.contains("\"tsa_chain_verified\": false"));
        assert!(json.contains("\"outcome\": \"unsigned\""));

        assert_eq!(
            report_filename(&items[..1], "md"),
            "factura-verification.md"
        );
        assert_eq!(
            report_filename(&items, "json"),
            "firmica-verification-batch.json"
        );
    }

    #[test]
    fn escapes_js_string_literals_safely() {
        assert_eq!(
            js_string_literal("a\"b\\c\nd\u{2028}"),
            "\"a\\\"b\\\\c\\nd\\u2028\""
        );
    }

    #[test]
    fn pairs_detached_signatures_with_unique_in_batch_originals() {
        // Exact stripped suffix match (`contrato.pdf.csig` -> `contrato.pdf`).
        assert_eq!(
            find_matching_original_id(
                "contrato.pdf.csig",
                &[
                    (1, "contrato.pdf"),
                    (2, "otro.pdf"),
                    (3, "contrato.pdf.p7s")
                ]
            ),
            Some(1)
        );
        // Case-insensitive match.
        assert_eq!(
            find_matching_original_id("Acuerdo.PDF.P7S", &[(10, "acuerdo.pdf")]),
            Some(10)
        );
        // Unique stem match (`pliego.csig` -> `pliego.pdf`).
        assert_eq!(
            find_matching_original_id("pliego.csig", &[(4, "pliego.pdf"), (5, "anexo.pdf")]),
            Some(4)
        );
        // Ambiguous stem match returns None (never guesses).
        assert_eq!(
            find_matching_original_id("pliego.csig", &[(4, "pliego.pdf"), (5, "pliego.docx")]),
            None
        );
        // Never pairs with another detached signature file.
        assert_eq!(
            find_matching_original_id("pliego.csig", &[(6, "pliego.p7s")]),
            None
        );
    }

    #[test]
    fn formats_trust_chain_revocation_and_tsl_fields_in_summary_and_json() {
        let mut sig = sample_signature();
        sig.trust.chain = Some(ChainStatus::Trusted {
            anchor_subject: "CN=AC FNMT".into(),
            chain_len: 2,
        });
        sig.trust.revocation = Some(RevocationStatus::Good {
            source: RevocationSource::Ocsp,
            this_update: Some("2026-12-19T10:00:00Z".into()),
            next_update: Some("2026-12-20T10:00:00Z".into()),
        });
        sig.trust.qualified_trust = QualifiedTrustStatus::GrantedCaQc {
            provider_label: Some("FNMT-RCM".into()),
        };

        let summary =
            format_verification_summary("factura.xsig", std::slice::from_ref(&sig), false);
        assert!(summary.contains("Trusted (2 certs, anchor: CN=AC FNMT)"));
        assert!(summary.contains("Good (OCSP, nextUpdate 2026-12-20T10:00:00Z)"));
        assert!(summary.contains("Granted qualified CA/QC (FNMT-RCM)"));

        let v = Verification::Signatures(vec![sig]);
        let json = format_json_report(&[VerifiedDocumentReport {
            filename: "factura.xsig",
            size_bytes: 100,
            original_name: None,
            verification: &v,
        }]);
        assert!(json.contains("\"chain_status\": \"trusted\""));
        assert!(json.contains("\"revocation_status\": \"good\""));
        assert!(json.contains("\"qualified_trust\": \"granted_ca_qc\""));
        assert!(json.contains("\"trust_chain_verified\": true"));
    }
}
