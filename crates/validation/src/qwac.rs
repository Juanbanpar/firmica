//! ETSI TS 119 411-5 V2.1.1 1-QWAC and 2-QWAC Qualified Website Authentication
//! Certificate validation (`QWAC_1`, `QWAC_2`, `TLS_BY_QWAC_2`, `NOT_QWAC`) and
//! EU DSS 6.5.2 `XmlQWACProcess` XML/JSON reporting.
//!
//! Strictly offline: performs no network or filesystem I/O. Pair with `firmica-net::qwac`
//! for opt-in SSRF-hardened HTTPS TLS chain and `Link: rel="tls-certificate-binding"`
//! discovery.

use crate::{
    assessment::{assess_document_signing, QcType},
    etsi_engine::{EtsiValidationPolicy, ValidationIndication},
    qualification::CertificateQualification,
    time::format_iso8601_time,
    validators::{validate_certificate_etsi, CertificateValidationInput},
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::{asn1::ObjectIdentifier, Decode, Reader, SliceReader, Tag, Tagged};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm,
};
use serde_json::{json, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::{
    ext::pkix::{CertificatePolicies, ExtendedKeyUsage},
    Certificate,
};

/// ETSI EN 319 411-2 `QCP-w` certificate policy OID (`0.4.0.194112.1.4`, 1-QWAC).
pub const OID_POLICY_QCP_WEB: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.194112.1.4");
/// ETSI EN 319 411-2 `QNCP-w` certificate policy OID (`0.4.0.194112.1.5`, 1-QWAC).
pub const OID_POLICY_QNCP_WEB: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.194112.1.5");
/// ETSI TS 119 411-5 `QNCP-w-gen` certificate policy OID (`0.4.0.194112.1.6`, 2-QWAC).
pub const OID_POLICY_QNCP_WEB_GEN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.194112.1.6");
/// RFC 5280 `id-kp-serverAuth` Extended Key Usage OID (`1.3.6.1.5.5.7.3.1`).
pub const OID_EKU_SERVER_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
/// ETSI TS 119 411-5 `id-kp-tls-binding` Extended Key Usage OID (`0.4.0.194115.1.0`, 2-QWAC).
pub const OID_EKU_TLS_BINDING: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.194115.1.0");
/// ETSI EN 319 412-5 `id-etsi-qct-web` QCStatement type OID (`0.4.0.1862.1.6.3`).
pub const OID_QCT_WEB: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.3");

const OID_SAN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_CERT_POLICIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");
const OID_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const SIG_D_OBJECT_ID_BY_URI_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";

/// EU DSS 6.5.2 / ETSI TS 119 411-5 V2.1.1 QWAC classification outcome.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum QwacProfile {
    /// Direct 1-QWAC TLS server certificate qualified under EUTL (`QWAC_1`).
    Qwac1,
    /// Standalone 2-QWAC certificate qualified under EUTL with `id-kp-tls-binding` (`QWAC_2`).
    Qwac2,
    /// Standard TLS server certificate bound to a verified 2-QWAC via a valid
    /// `TLS-Certificate-Binding-v1` Compact JAdES signature (`TLS_BY_QWAC_2`).
    TlsByQwac2,
    /// Certificate / website does not satisfy 1-QWAC or 2-QWAC requirements (`NOT_QWAC`).
    NotQwac,
}

impl QwacProfile {
    /// Canonical EU DSS 6.5.2 readable identifier.
    pub const fn as_dss_id(self) -> &'static str {
        match self {
            Self::Qwac1 => "1-QWAC",
            Self::Qwac2 => "2-QWAC",
            Self::TlsByQwac2 => "TLS certificate supported by 2-QWAC",
            Self::NotQwac => "Not QWAC",
        }
    }
}

/// Offline input for ETSI TS 119 411-5 1-QWAC and 2-QWAC validation.
#[derive(Clone, Debug, Default)]
pub struct QwacValidationInput {
    /// Website URL or DNS hostname (e.g. `"https://bank.example.eu"` or `"bank.example.eu"`).
    /// When `Some`, SAN DNS matching is enforced against this hostname.
    pub website_url: Option<String>,
    /// Presented TLS server certificate chain (leaf certificate first, followed by intermediates).
    pub tls_cert_chain_der: Vec<Vec<u8>>,
    /// Optional 2-QWAC `TLS-Certificate-Binding-v1` Compact JAdES JWS (e.g. discovered via
    /// HTTP `Link: <...>; rel="tls-certificate-binding"`).
    pub tls_binding_jws: Option<String>,
    /// Optional URL from which `tls_binding_jws` was obtained (for reporting).
    pub tls_binding_url: Option<String>,
    /// Optional DER-encoded CRLs for certificate revocation checks.
    pub crls_der: Vec<Vec<u8>>,
    /// Optional DER-encoded OCSP responses for certificate revocation checks.
    pub ocsps_der: Vec<Vec<u8>>,
    /// Optional additional intermediate CA certificates.
    pub extra_certs_der: Vec<Vec<u8>>,
}

/// Summary of the parsed & verified 2-QWAC `TLS-Certificate-Binding-v1` JAdES signature.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct QwacBindingCheck {
    /// Whether the Compact JAdES binding signature verified cryptographically and structurally.
    pub signature_valid: bool,
    /// Whether `validation_time` fell within `[iat, exp]`.
    pub within_validity_window: bool,
    /// Whether the presented TLS leaf certificate digest was covered by `sigD.hashV`.
    pub covers_tls_certificate: bool,
    /// Binding issuance time (`iat`), when parsed.
    pub issued_at: Option<SystemTime>,
    /// Binding expiration time (`exp`), when parsed.
    pub expires_at: Option<SystemTime>,
    /// Subject DN of the 2-QWAC certificate that signed the binding, when parsed.
    pub qwac2_subject: Option<String>,
    /// Diagnostic failure reasons, if any.
    pub errors: Vec<String>,
}

/// Detailed offline ETSI TS 119 411-5 QWAC validation outcome.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct QwacValidationReport {
    /// Final determined QWAC profile (`Qwac1`, `Qwac2`, `TlsByQwac2`, or `NotQwac`).
    pub profile: QwacProfile,
    /// Overall ETSI indication (`TotalPassed` for `Qwac1`/`Qwac2`/`TlsByQwac2`, `TotalFailed`/`Indeterminate` otherwise).
    pub indication: ValidationIndication,
    /// Target hostname extracted from `website_url`, when supplied.
    pub hostname: Option<String>,
    /// Subject DN of the primary evaluated certificate.
    pub certificate_subject: Option<String>,
    /// Certificate qualification result from EUTL / QCStatements.
    pub certificate_qualification: CertificateQualification,
    /// Whether SAN DNS matching succeeded against `hostname` (or `true` when no hostname supplied).
    pub domain_matched: bool,
    /// Details of the 2-QWAC TLS Certificate Binding check, when a binding JWS was evaluated.
    pub binding_check: Option<QwacBindingCheck>,
    /// Validation reference instant.
    pub validation_time: SystemTime,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
    /// Blocking reasons explaining why 1-QWAC / 2-QWAC validation failed.
    pub errors: Vec<String>,
}

/// Validate a website's TLS certificate (and optional 2-QWAC `TLS-Certificate-Binding-v1`
/// Compact JAdES signature) against **ETSI TS 119 411-5 V2.1.1** and `policy`.
///
/// Follows the EU DSS 6.5.2 QWAC decision flow:
/// 1. Evaluates whether `tls_cert_chain_der[0]` itself is a valid **1-QWAC** (`Qwac1`) or
///    standalone **2-QWAC** (`Qwac2`).
/// 2. When `tls_binding_jws` is supplied, validates the Compact JAdES binding signature,
///    `cty == "TLS-Certificate-Binding-v1"`, `[iat, exp]`, `sigD` digest coverage over
///    `tls_cert_chain_der[0]`, and verifies that the binding signer is a valid **2-QWAC**
///    matching `website_url` → yielding [`QwacProfile::TlsByQwac2`].
pub fn validate_qwac(
    input: &QwacValidationInput,
    policy: &EtsiValidationPolicy,
) -> QwacValidationReport {
    let hostname = input.website_url.as_deref().and_then(extract_hostname);
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    if input.tls_cert_chain_der.is_empty() {
        return QwacValidationReport {
            profile: QwacProfile::NotQwac,
            indication: ValidationIndication::TotalFailed,
            hostname,
            certificate_subject: None,
            certificate_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            binding_check: None,
            validation_time: policy.validation_time,
            warnings,
            errors: vec!["no TLS certificate supplied".into()],
        };
    }

    let leaf_der = &input.tls_cert_chain_der[0];
    let Ok(leaf_cert) = Certificate::from_der(leaf_der) else {
        return QwacValidationReport {
            profile: QwacProfile::NotQwac,
            indication: ValidationIndication::TotalFailed,
            hostname,
            certificate_subject: None,
            certificate_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            binding_check: None,
            validation_time: policy.validation_time,
            warnings,
            errors: vec!["malformed X.509 leaf certificate".into()],
        };
    };
    let leaf_subject = Some(leaf_cert.tbs_certificate.subject.to_string());

    let mut intermediates = input.tls_cert_chain_der[1..].to_vec();
    intermediates.extend_from_slice(&input.extra_certs_der);

    // 1. Evaluate the presented certificate directly as 1-QWAC or standalone 2-QWAC.
    let direct_eval = evaluate_qwac_cert(
        leaf_der,
        &leaf_cert,
        &intermediates,
        &input.crls_der,
        &input.ocsps_der,
        hostname.as_deref(),
        policy,
    );

    // If no binding JWS is present, return direct 1-QWAC / standalone 2-QWAC outcome.
    let Some(binding_jws) = input.tls_binding_jws.as_deref() else {
        let profile = if direct_eval.is_valid_qwac1 {
            QwacProfile::Qwac1
        } else if direct_eval.is_valid_qwac2 {
            QwacProfile::Qwac2
        } else {
            QwacProfile::NotQwac
        };
        let indication = if profile != QwacProfile::NotQwac {
            ValidationIndication::TotalPassed
        } else {
            direct_eval.indication
        };
        return QwacValidationReport {
            profile,
            indication,
            hostname,
            certificate_subject: leaf_subject,
            certificate_qualification: direct_eval.qualification,
            domain_matched: direct_eval.domain_matched,
            binding_check: None,
            validation_time: policy.validation_time,
            warnings: direct_eval.warnings,
            errors: if profile != QwacProfile::NotQwac {
                Vec::new()
            } else {
                direct_eval.errors
            },
        };
    };

    // If the TLS cert itself is already a valid 1-QWAC, report Qwac1 while still inspecting binding.
    let binding_eval = evaluate_tls_binding(
        binding_jws,
        leaf_der,
        &leaf_cert,
        &input.crls_der,
        &input.ocsps_der,
        &input.extra_certs_der,
        hostname.as_deref(),
        policy,
    );

    if direct_eval.is_valid_qwac1 {
        return QwacValidationReport {
            profile: QwacProfile::Qwac1,
            indication: ValidationIndication::TotalPassed,
            hostname,
            certificate_subject: leaf_subject,
            certificate_qualification: direct_eval.qualification,
            domain_matched: direct_eval.domain_matched,
            binding_check: Some(binding_eval.check),
            validation_time: policy.validation_time,
            warnings: direct_eval.warnings,
            errors: Vec::new(),
        };
    }

    if binding_eval.is_valid_tls_by_qwac2 {
        return QwacValidationReport {
            profile: QwacProfile::TlsByQwac2,
            indication: ValidationIndication::TotalPassed,
            hostname,
            certificate_subject: leaf_subject,
            certificate_qualification: binding_eval.qwac2_qualification,
            domain_matched: binding_eval.domain_matched,
            binding_check: Some(binding_eval.check),
            validation_time: policy.validation_time,
            warnings,
            errors: Vec::new(),
        };
    }

    warnings.extend(direct_eval.warnings);
    errors.extend(binding_eval.check.errors.clone());
    if errors.is_empty() {
        errors.extend(direct_eval.errors);
    }
    QwacValidationReport {
        profile: QwacProfile::NotQwac,
        indication: ValidationIndication::TotalFailed,
        hostname,
        certificate_subject: leaf_subject,
        certificate_qualification: binding_eval.qwac2_qualification,
        domain_matched: binding_eval.domain_matched && direct_eval.domain_matched,
        binding_check: Some(binding_eval.check),
        validation_time: policy.validation_time,
        warnings,
        errors,
    }
}

struct DirectCertEval {
    is_valid_qwac1: bool,
    is_valid_qwac2: bool,
    indication: ValidationIndication,
    qualification: CertificateQualification,
    domain_matched: bool,
    warnings: Vec<String>,
    errors: Vec<String>,
}

fn evaluate_qwac_cert(
    cert_der: &[u8],
    cert: &Certificate,
    intermediates: &[Vec<u8>],
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    hostname: Option<&str>,
    policy: &EtsiValidationPolicy,
) -> DirectCertEval {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    let cert_report = validate_certificate_etsi(
        &CertificateValidationInput {
            certificate_der: cert_der.to_vec(),
            extra_certificates_der: intermediates.to_vec(),
            crls_der: crls.to_vec(),
            ocsps_der: ocsps.to_vec(),
        },
        policy,
    );

    let policies = extract_cert_policies(cert);
    let ekus = extract_ekus(cert);
    let san_dns = extract_san_dns_names(cert);
    let assessment = assess_document_signing(cert_der, policy.validation_time).ok();

    let has_qcp_w =
        policies.contains(&OID_POLICY_QCP_WEB) || policies.contains(&OID_POLICY_QNCP_WEB);
    let has_qncp_w_gen = policies.contains(&OID_POLICY_QNCP_WEB_GEN);
    let has_server_auth = ekus.is_empty() || ekus.contains(&OID_EKU_SERVER_AUTH);
    let has_tls_binding_eku = ekus.contains(&OID_EKU_TLS_BINDING);
    let has_qc_web = assessment
        .as_ref()
        .is_some_and(|a| a.is_qualified() && a.qc_types().contains(&QcType::Web));

    let qualification = cert_report.qualification_at_validation;

    let qualified_for_wsa = matches!(qualification, CertificateQualification::CertForWsaQualified);

    let domain_matched = match hostname {
        None => true,
        Some(host) => san_dns
            .iter()
            .any(|pattern| dns_name_matches(pattern, host)),
    };

    if cert_report.indication != ValidationIndication::TotalPassed {
        errors.extend(cert_report.errors.clone());
    }
    if !qualified_for_wsa {
        errors.push("certificate is not qualified for website authentication (QCForWSA)".into());
    }
    if !has_qc_web {
        warnings
            .push("certificate does not declare id-etsi-qcs-QcCompliance + id-etsi-qct-web".into());
    }
    if !domain_matched {
        errors.push("certificate SAN does not match requested website hostname".into());
    }

    let base_ok = cert_report.indication == ValidationIndication::TotalPassed
        && qualified_for_wsa
        && domain_matched;

    let is_valid_qwac1 = base_ok && has_qcp_w && has_server_auth && !has_tls_binding_eku;
    let is_valid_qwac2 = base_ok && (has_qncp_w_gen || has_qcp_w) && has_tls_binding_eku;

    if base_ok && !is_valid_qwac1 && !is_valid_qwac2 {
        errors.push(
            "certificate lacks required ETSI TS 119 411-5 policy (QCP-w/QNCP-w/QNCP-w-gen) or EKU"
                .into(),
        );
    }

    DirectCertEval {
        is_valid_qwac1,
        is_valid_qwac2,
        indication: cert_report.indication,
        qualification,
        domain_matched,
        warnings,
        errors,
    }
}

struct BindingEvalResult {
    is_valid_tls_by_qwac2: bool,
    qwac2_qualification: CertificateQualification,
    domain_matched: bool,
    check: QwacBindingCheck,
}

#[allow(clippy::too_many_arguments)]
fn evaluate_tls_binding(
    compact_jws: &str,
    tls_leaf_der: &[u8],
    tls_leaf_cert: &Certificate,
    crls: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    extra_certs: &[Vec<u8>],
    hostname: Option<&str>,
    policy: &EtsiValidationPolicy,
) -> BindingEvalResult {
    let mut check = QwacBindingCheck {
        signature_valid: false,
        within_validity_window: false,
        covers_tls_certificate: false,
        issued_at: None,
        expires_at: None,
        qwac2_subject: None,
        errors: Vec::new(),
    };

    let trimmed = compact_jws.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || !parts[1].is_empty() || parts[2].is_empty() {
        check
            .errors
            .push("TLS certificate binding is not a detached Compact JWS".into());
        return BindingEvalResult {
            is_valid_tls_by_qwac2: false,
            qwac2_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            check,
        };
    }

    let Ok(header_bytes) = B64_URL.decode(parts[0]) else {
        check
            .errors
            .push("invalid Base64URL protected header".into());
        return BindingEvalResult {
            is_valid_tls_by_qwac2: false,
            qwac2_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            check,
        };
    };
    let Ok(header) = serde_json::from_slice::<Value>(&header_bytes) else {
        check
            .errors
            .push("malformed JAdES protected header JSON".into());
        return BindingEvalResult {
            is_valid_tls_by_qwac2: false,
            qwac2_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            check,
        };
    };

    let cty_ok = header
        .get("cty")
        .and_then(Value::as_str)
        .is_some_and(|c| c.eq_ignore_ascii_case("TLS-Certificate-Binding-v1"));
    if !cty_ok {
        check
            .errors
            .push("binding header cty must be TLS-Certificate-Binding-v1".into());
    }

    let iat = header
        .get("iat")
        .and_then(Value::as_u64)
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    let exp = header
        .get("exp")
        .and_then(Value::as_u64)
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    check.issued_at = iat;
    check.expires_at = exp;

    match (iat, exp) {
        (Some(i), Some(e)) => {
            if policy.validation_time >= i && policy.validation_time <= e {
                check.within_validity_window = true;
            } else {
                check
                    .errors
                    .push("TLS certificate binding is expired or not yet valid".into());
            }
        }
        _ => check
            .errors
            .push("TLS certificate binding must declare both iat and exp".into()),
    }

    // Parse x5c
    let mut x5c_certs: Vec<Vec<u8>> = Vec::new();
    if let Some(arr) = header.get("x5c").and_then(Value::as_array) {
        for item in arr {
            if let Some(b64) = item.as_str() {
                if let Ok(der) = B64_STD.decode(b64) {
                    if !der.is_empty() && der.len() <= MAX_CERTIFICATE_BYTES {
                        x5c_certs.push(der);
                    }
                }
            }
        }
    }
    if x5c_certs.is_empty() {
        check
            .errors
            .push("TLS certificate binding lacks 2-QWAC x5c certificate".into());
        return BindingEvalResult {
            is_valid_tls_by_qwac2: false,
            qwac2_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            check,
        };
    }

    let qwac2_der = x5c_certs.remove(0);
    let Ok(qwac2_cert) = Certificate::from_der(&qwac2_der) else {
        check
            .errors
            .push("malformed 2-QWAC certificate in x5c".into());
        return BindingEvalResult {
            is_valid_tls_by_qwac2: false,
            qwac2_qualification: CertificateQualification::NotApplicable,
            domain_matched: false,
            check,
        };
    };
    check.qwac2_subject = Some(qwac2_cert.tbs_certificate.subject.to_string());

    // Verify x5t#S256 if present
    if let Some(x5t) = header.get("x5t#S256").and_then(Value::as_str) {
        let actual = B64_URL.encode(firmica_signing::certificate_fingerprint(&qwac2_der));
        if actual != x5t {
            check
                .errors
                .push("2-QWAC x5t#S256 does not match x5c[0]".into());
        }
    }

    // Verify JWS cryptographic signature
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(parse_jws_alg)
        .map(|a| resolve_jws_alg_for_cert(a, &qwac2_cert));
    let sig_bytes = B64_URL.decode(parts[2]).ok();
    if let (Some(resolved_alg), Some(sig_raw)) = (alg, sig_bytes) {
        let fixed_ecdsa = resolved_alg.ecdsa_coord_len().is_some();
        let signing_input = format!("{}.", parts[0]);
        let sig_check = check_signature(
            &qwac2_cert,
            resolved_alg,
            signing_input.as_bytes(),
            &sig_raw,
            fixed_ecdsa,
        );
        if sig_check.status == Integrity::Valid && cty_ok {
            check.signature_valid = true;
        } else {
            check
                .errors
                .push("TLS certificate binding JAdES signature verification failed".into());
        }
    } else {
        check
            .errors
            .push("unsupported or malformed binding JWS algorithm/signature".into());
    }

    // Verify sigD covers tls_leaf_der (respecting RFC 7797 `b64` default = true per ETSI TS 119 182-1 §5.2.8.3.2).
    let b64_encoded = header.get("b64").and_then(Value::as_bool).unwrap_or(true);
    if let Some(sig_d) = header.get("sigD").and_then(Value::as_object) {
        let mid_ok = sig_d
            .get("mId")
            .and_then(Value::as_str)
            .is_some_and(|m| m == SIG_D_OBJECT_ID_BY_URI_HASH);
        let digest_alg = sig_d
            .get("hashM")
            .and_then(Value::as_str)
            .and_then(parse_jades_hash_m);
        if mid_ok {
            if let Some(d_alg) = digest_alg {
                let actual_digest = if b64_encoded {
                    d_alg.digest(B64_URL.encode(tls_leaf_der).as_bytes())
                } else {
                    d_alg.digest(tls_leaf_der)
                };
                if let Some(hash_v) = sig_d.get("hashV").and_then(Value::as_array) {
                    check.covers_tls_certificate = hash_v.iter().any(|v| {
                        v.as_str()
                            .and_then(|s| B64_URL.decode(s).ok())
                            .is_some_and(|d| d == actual_digest)
                    });
                }
            }
        }
    }
    if !check.covers_tls_certificate {
        check
            .errors
            .push("TLS certificate binding sigD does not cover presented TLS certificate".into());
    }

    // Validate the 2-QWAC signing certificate itself
    let mut qwac2_intermediates = x5c_certs;
    qwac2_intermediates.extend_from_slice(extra_certs);
    let qwac2_eval = evaluate_qwac_cert(
        &qwac2_der,
        &qwac2_cert,
        &qwac2_intermediates,
        crls,
        ocsps,
        hostname,
        policy,
    );
    if !qwac2_eval.is_valid_qwac2 {
        check.errors.extend(qwac2_eval.errors);
    }

    // Confirm TLS leaf certificate SAN also matches requested hostname (when supplied).
    let tls_domain_ok = match hostname {
        None => true,
        Some(host) => extract_san_dns_names(tls_leaf_cert)
            .iter()
            .any(|p| dns_name_matches(p, host)),
    };
    if !tls_domain_ok {
        check
            .errors
            .push("presented TLS certificate SAN does not match requested hostname".into());
    }

    let is_valid = check.signature_valid
        && check.within_validity_window
        && check.covers_tls_certificate
        && qwac2_eval.is_valid_qwac2
        && tls_domain_ok
        && check.errors.is_empty();

    BindingEvalResult {
        is_valid_tls_by_qwac2: is_valid,
        qwac2_qualification: qwac2_eval.qualification,
        domain_matched: qwac2_eval.domain_matched && tls_domain_ok,
        check,
    }
}

/// Export a [`QwacValidationReport`] in EU DSS 6.5.2 `XmlValidationQWACProcess` XML format.
pub fn export_dss_qwac_report_xml(report: &QwacValidationReport) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<ValidationQWACProcess xmlns=\"http://dss.esig.europa.eu/validation/detailed-report\">\n",
    );
    out.push_str(&format!(
        "  <QWACProfile>{}</QWACProfile>\n",
        escape_xml(report.profile.as_dss_id())
    ));
    out.push_str(&format!(
        "  <ValidationTime>{}</ValidationTime>\n",
        format_iso8601_time(report.validation_time)
    ));
    if let Some(ref host) = report.hostname {
        out.push_str(&format!("  <Hostname>{}</Hostname>\n", escape_xml(host)));
    }
    out.push_str(&format!(
        "  <DomainMatched>{}</DomainMatched>\n",
        report.domain_matched
    ));
    out.push_str(&format!(
        "  <Conclusion><Indication>{}</Indication></Conclusion>\n",
        report.indication.dss_code()
    ));
    if let Some(ref binding) = report.binding_check {
        out.push_str("  <TLSCertificateBinding>\n");
        out.push_str(&format!(
            "    <SignatureValid>{}</SignatureValid>\n",
            binding.signature_valid
        ));
        out.push_str(&format!(
            "    <WithinValidityWindow>{}</WithinValidityWindow>\n",
            binding.within_validity_window
        ));
        out.push_str(&format!(
            "    <CoversTLSCertificate>{}</CoversTLSCertificate>\n",
            binding.covers_tls_certificate
        ));
        out.push_str("  </TLSCertificateBinding>\n");
    }
    out.push_str("</ValidationQWACProcess>\n");
    out
}

/// Export a [`QwacValidationReport`] as JSON mirroring EU DSS 6.5.2 `XmlValidationQWACProcess`.
pub fn export_dss_qwac_report_json(report: &QwacValidationReport) -> String {
    let binding_json = report.binding_check.as_ref().map(|b| {
        json!({
            "signatureValid": b.signature_valid,
            "withinValidityWindow": b.within_validity_window,
            "coversTlsCertificate": b.covers_tls_certificate,
            "issuedAt": b.issued_at.map(format_iso8601_time),
            "expiresAt": b.expires_at.map(format_iso8601_time),
            "qwac2Subject": b.qwac2_subject,
            "errors": b.errors,
        })
    });
    serde_json::to_string_pretty(&json!({
        "qwacProfile": report.profile.as_dss_id(),
        "indication": report.indication.dss_code(),
        "hostname": report.hostname,
        "certificateSubject": report.certificate_subject,
        "certificateQualification": format!("{:?}", report.certificate_qualification),
        "domainMatched": report.domain_matched,
        "validationTime": format_iso8601_time(report.validation_time),
        "tlsCertificateBinding": binding_json,
        "warnings": report.warnings,
        "errors": report.errors,
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

/// Extract a normalized lowercase DNS hostname from either a full `https://` URL or a bare host.
pub fn extract_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if host_port.starts_with('[') {
        return None; // IPv6 literals are not DNS names for QWAC SAN matching
    } else {
        host_port.split(':').next()?
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

/// RFC 6125 / RFC 9525 DNS hostname matching supporting exact names and single leftmost-label
/// wildcards (`*.example.com` matches `www.example.com` but not `example.com` or `a.b.example.com`).
pub fn dns_name_matches(san_pattern: &str, hostname: &str) -> bool {
    let pattern = san_pattern
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() || host.is_empty() {
        return false;
    }
    if pattern == host {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        // Require at least two labels after "*." to prevent overly broad "*.com" wildcards.
        if !rest.contains('.') || rest.contains('*') {
            return false;
        }
        if let Some(prefix) = host.strip_suffix(rest) {
            if let Some(leftmost) = prefix.strip_suffix('.') {
                return !leftmost.is_empty() && !leftmost.contains('.');
            }
        }
    }
    false
}

fn extract_cert_policies(cert: &Certificate) -> Vec<ObjectIdentifier> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ext in exts {
        if ext.extn_id == OID_CERT_POLICIES {
            if let Ok(policies) = CertificatePolicies::from_der(ext.extn_value.as_bytes()) {
                for p in policies.0 {
                    out.push(p.policy_identifier);
                }
            }
        }
    }
    out
}

fn extract_ekus(cert: &Certificate) -> Vec<ObjectIdentifier> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ext in exts {
        if ext.extn_id == OID_EKU {
            if let Ok(eku) = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()) {
                out.extend(eku.0);
            }
        }
    }
    out
}

fn extract_san_dns_names(cert: &Certificate) -> Vec<String> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ext in exts {
        if ext.extn_id != OID_SAN {
            continue;
        }
        let Ok(seq) = der::Any::from_der(ext.extn_value.as_bytes()) else {
            continue;
        };
        if seq.tag() != Tag::Sequence {
            continue;
        }
        let Ok(mut reader) = SliceReader::new(seq.value()) else {
            continue;
        };
        while !reader.is_finished() {
            let Ok(gn) = der::Any::decode(&mut reader) else {
                break;
            };
            // GeneralName dNSName ::= [2] IMPLICIT IA5String
            if gn.tag()
                == (Tag::ContextSpecific {
                    number: der::TagNumber::N2,
                    constructed: false,
                })
            {
                if let Ok(name) = std::str::from_utf8(gn.value()) {
                    out.push(name.to_string());
                }
            }
        }
    }
    out
}

fn parse_jws_alg(alg: &str) -> Option<SignatureAlgorithm> {
    match alg {
        "RS256" => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "RS384" => Some(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "RS512" => Some(SignatureAlgorithm::RsaPkcs1v15Sha512),
        "PS256" => Some(SignatureAlgorithm::RsaPssSha256),
        "PS384" => Some(SignatureAlgorithm::RsaPssSha384),
        "PS512" => Some(SignatureAlgorithm::RsaPssSha512),
        "ES256" => Some(SignatureAlgorithm::EcdsaP256Sha256),
        "ES384" => Some(SignatureAlgorithm::EcdsaP384Sha384),
        "ES512" => Some(SignatureAlgorithm::EcdsaP521Sha512),
        "EdDSA" => Some(SignatureAlgorithm::Ed25519),
        "ML-DSA-44" => Some(SignatureAlgorithm::MlDsa44),
        "ML-DSA-65" => Some(SignatureAlgorithm::MlDsa65),
        "ML-DSA-87" => Some(SignatureAlgorithm::MlDsa87),
        _ => None,
    }
}

fn parse_jades_hash_m(name: &str) -> Option<DigestAlgorithm> {
    match name {
        "S256" | "SHA256" | "SHA-256" => Some(DigestAlgorithm::Sha256),
        "S384" | "SHA384" | "SHA-384" => Some(DigestAlgorithm::Sha384),
        "S512" | "SHA512" | "SHA-512" => Some(DigestAlgorithm::Sha512),
        "SHA3-256" => Some(DigestAlgorithm::Sha3_256),
        "SHA3-384" => Some(DigestAlgorithm::Sha3_384),
        "SHA3-512" => Some(DigestAlgorithm::Sha3_512),
        _ => None,
    }
}

fn resolve_jws_alg_for_cert(alg: SignatureAlgorithm, cert: &Certificate) -> SignatureAlgorithm {
    const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
    const OID_BP256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
    const OID_BP384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
    const OID_BP512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");

    let spki = &cert.tbs_certificate.subject_public_key_info;
    if alg == SignatureAlgorithm::Ed25519 && spki.algorithm.oid == OID_ED448 {
        return SignatureAlgorithm::Ed448;
    }
    if let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
    {
        return match (alg, curve) {
            (SignatureAlgorithm::EcdsaP256Sha256, OID_BP256) => {
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
            }
            (SignatureAlgorithm::EcdsaP384Sha384, OID_BP384) => {
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
            }
            (SignatureAlgorithm::EcdsaP521Sha512, OID_BP512) => {
                SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
            }
            _ => alg,
        };
    }
    alg
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}
