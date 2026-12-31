//! Offline eIDAS 2.0 Electronic Attestation of Attributes (**EAA** / **QEAA** / **PuB-EAA**)
//! and Person Identification Data (**PID**) qualification engine and EU DSS 6.5.2 XML/JSON
//! attestation report export.
//!
//! Strictly sans-IO: performs no network or filesystem access. Combines:
//! - X.509 issuer certificate path & revocation validation ([`validate_certificate_etsi`]),
//! - EUTL QTSP trust-service lookup for **QEAA** (`SERVICE_TYPE_EAA_Q` / `CA/QC`),
//! - ETSI TS 119 602 / TS 119 605 **LoTE** lookup for **PuB-EAA** (`EUPubEAAProvidersList`)
//!   and **PID** (`EUPIDProvidersList`) at attestation issuance time,
//! - IETF Token Status List revocation/suspension status (`Valid`, `Invalid`, `Suspended`).

use crate::{
    etsi_engine::{EtsiValidationPolicy, ValidationIndication},
    lote::{match_trusted_entity_at_time, LoTEServiceType, LoTESummary, LoTEType},
    time::format_iso8601_time,
    tsl::TrustedListSummary,
    validators::{validate_certificate_etsi, CertificateValidationInput},
};
use der::asn1::ObjectIdentifier;
use serde_json::{json, Value};
use std::time::SystemTime;

/// ETSI TS 119 612 service type URI for Qualified Electronic Attestation of Attributes (`EAA/Q`).
pub const SERVICE_TYPE_EAA_Q: &str = "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q";
/// ETSI EN 319 412-5 `id-etsi-qct-pid` QCStatement type OID (`0.4.0.194126.1.1`).
pub const OID_QCT_PID: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.194126.1.1");
/// ETSI EN 319 412-5 `id-etsi-qct-wal` QCStatement type OID (`0.4.0.194126.1.2`).
pub const OID_QCT_WAL: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.194126.1.2");

/// Wire format of the validated attestation.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum EaaFormat {
    /// RFC 9901 SD-JWT VC (`dc+sd-jwt` / `vc+sd-jwt`).
    SdJwtVc,
    /// ISO/IEC 18013-5 CBOR mdoc / mDL (`IssuerSigned` + `MobileSecurityObject`).
    Mdoc,
}

impl EaaFormat {
    /// Canonical EU DSS 6.5.2 format label.
    pub const fn as_dss_label(self) -> &'static str {
        match self {
            Self::SdJwtVc => "SD-JWT",
            Self::Mdoc => "MDOC",
        }
    }
}

/// Revocation / suspension state of an EAA or PID from an IETF Token Status List
/// (mirrors EU DSS 6.5.2 `AttestationStatus`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AttestationStatus {
    /// `0x00`: Credential is valid (not revoked or suspended).
    Valid,
    /// `0x01`: Credential is permanently revoked / invalid.
    Invalid,
    /// `0x02`: Credential is temporarily suspended.
    Suspended,
    /// `0x03..=0xFF`: Application-specific status value.
    ApplicationSpecific(u8),
    /// No Token Status List evidence was provided or the status list was expired/untrusted.
    Unknown,
}

impl AttestationStatus {
    /// Canonical EU DSS 6.5.2 `AttestationStatus` string.
    pub const fn as_dss_str(self) -> &'static str {
        match self {
            Self::Valid => "VALID",
            Self::Invalid => "INVALID",
            Self::Suspended => "SUSPENDED",
            Self::ApplicationSpecific(_) => "APPLICATION_SPECIFIC",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// eIDAS 2.0 legal qualification outcome for an attestation (mirrors EU DSS 6.5.2
/// `AttestationQualification`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AttestationQualification {
    /// Qualified Electronic Attestation of Attributes (issued by a granted QTSP on EUTL).
    Qeaa,
    /// Electronic Attestation of Attributes issued by or on behalf of a Public Sector Body
    /// (notified on an EU `EUPubEAAProvidersList` LoTE).
    PubEaa,
    /// Person Identification Data (issued by a provider notified on an EU `EUPIDProvidersList` LoTE).
    Pid,
    /// Non-qualified Electronic Attestation of Attributes (cryptographically valid, not QEAA/PuB-EAA/PID).
    Eaa,
    /// Indeterminate QEAA (issuer matched EUTL QTSP but validation was indeterminate).
    IndeterminateQeaa,
    /// Indeterminate PuB-EAA (issuer matched LoTE PuB-EAA provider but validation was indeterminate).
    IndeterminatePubEaa,
    /// Indeterminate PID (issuer matched LoTE PID provider but validation was indeterminate).
    IndeterminatePid,
    /// Indeterminate non-qualified EAA.
    IndeterminateEaa,
    /// Not a valid EAA (cryptographic, temporal, or revocation check failed).
    NotEaa,
    /// Not applicable / unknown qualification.
    Unknown,
}

impl AttestationQualification {
    /// Canonical EU DSS 6.5.2 `AttestationQualification` code.
    pub const fn as_dss_code(self) -> &'static str {
        match self {
            Self::Qeaa => "QEAA",
            Self::PubEaa => "PUBEAA",
            Self::Pid => "PID",
            Self::Eaa => "EAA",
            Self::IndeterminateQeaa => "INDETERMINATE_QEAA",
            Self::IndeterminatePubEaa => "INDETERMINATE_PUBEAA",
            Self::IndeterminatePid => "INDETERMINATE_PID",
            Self::IndeterminateEaa => "INDETERMINATE_EAA",
            Self::NotEaa => "NOT_EAA",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// Human-readable description aligned with EU DSS 6.5.2.
    pub const fn readable(self) -> &'static str {
        match self {
            Self::Qeaa => "Qualified Electronic Attestation of Attributes",
            Self::PubEaa => "Electronic Attestation of Attributes issued by a Public Sector Body",
            Self::Pid => "Person Identification Data",
            Self::Eaa => "Electronic Attestation of Attributes",
            Self::IndeterminateQeaa => {
                "Indeterminate Qualified Electronic Attestation of Attributes"
            }
            Self::IndeterminatePubEaa => {
                "Indeterminate Public Sector Body Attestation of Attributes"
            }
            Self::IndeterminatePid => "Indeterminate Person Identification Data",
            Self::IndeterminateEaa => "Indeterminate Electronic Attestation of Attributes",
            Self::NotEaa => "Not an Electronic Attestation of Attributes",
            Self::Unknown => "Unknown Attestation Qualification",
        }
    }
}

/// Offline input for eIDAS 2.0 EAA / QEAA / PuB-EAA / PID qualification validation.
#[derive(Clone, Debug)]
pub struct EaaQualificationInput<'a> {
    /// Wire format (`SdJwtVc` or `Mdoc`).
    pub format: EaaFormat,
    /// Credential type identifier (`vct` for SD-JWT VC or `docType` for ISO 18013-5 mdoc).
    pub credential_type: String,
    /// Whether the attestation's cryptographic signature and selective-disclosure / MSO
    /// digests already verified cleanly.
    pub signature_valid: bool,
    /// Optional Holder Key Binding (`kb+jwt` or `DeviceSigned`) check result (`None` if absent).
    pub holder_binding_valid: Option<bool>,
    /// DER-encoded issuer signing certificate.
    pub issuer_cert_der: Vec<u8>,
    /// Optional additional intermediate CA certificates carried with the attestation.
    pub issuer_chain_der: Vec<Vec<u8>>,
    /// Attestation issuance time (used for LoTE/TSL historical service status lookup).
    pub issued_at: Option<SystemTime>,
    /// Optional not-before validity start of the attestation.
    pub not_before: Option<SystemTime>,
    /// Optional expiration time of the attestation.
    pub expires_at: Option<SystemTime>,
    /// Revocation / suspension status decoded from an IETF Token Status List.
    pub attestation_status: AttestationStatus,
    /// Optional DER-encoded CRLs for issuer certificate revocation validation.
    pub crls_der: Vec<Vec<u8>>,
    /// Optional DER-encoded OCSP responses for issuer certificate revocation validation.
    pub ocsps_der: Vec<Vec<u8>>,
    /// Optional EU Member State TSL summaries for QEAA QTSP qualification.
    pub trusted_lists: &'a [TrustedListSummary],
    /// Optional ETSI TS 119 602 LoTE summaries (`EUPubEAAProvidersList`, `EUPIDProvidersList`).
    pub lotes: &'a [LoTESummary],
}

/// Offline eIDAS 2.0 EAA / QEAA / PuB-EAA / PID qualification report.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EaaValidationReport {
    /// Wire format (`SdJwtVc` or `Mdoc`).
    pub format: EaaFormat,
    /// Credential type (`vct` or `docType`).
    pub credential_type: String,
    /// Overall ETSI EN 319 102-1 indication (`TOTAL_PASSED`, `INDETERMINATE`, `TOTAL_FAILED`).
    pub indication: ValidationIndication,
    /// eIDAS 2.0 legal qualification (`QEAA`, `PUBEAA`, `PID`, `EAA`, `NOT_EAA`, etc.).
    pub qualification: AttestationQualification,
    /// Decoded Token Status List status (`VALID`, `INVALID`, `SUSPENDED`, `UNKNOWN`).
    pub attestation_status: AttestationStatus,
    /// Whether the issuer certificate chain passed ETSI certificate validation.
    pub issuer_cert_valid: bool,
    /// Whether `validation_time` fell within the attestation's `[not_before, expires_at]`.
    pub within_validity_window: bool,
    /// Matched EUTL TSP or LoTE Trusted Entity name, if any.
    pub matched_provider_name: Option<String>,
    /// Matched EUTL territory or LoTE territory, if any.
    pub matched_territory: Option<String>,
    /// Matched trust-list or LoTE service type URI, if any.
    pub matched_service_type: Option<String>,
    /// Validation timestamp.
    pub validation_time: SystemTime,
    /// Diagnostic warnings or failure reasons.
    pub errors: Vec<String>,
}

/// Evaluate eIDAS 2.0 qualification (`QEAA`, `PUBEAA`, `PID`, `EAA`, `NOT_EAA`) for an
/// already-parsed SD-JWT VC or ISO/IEC 18013-5 mdoc attestation offline.
pub fn validate_eaa_qualification(
    input: &EaaQualificationInput<'_>,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> EaaValidationReport {
    let mut errors = Vec::new();
    let check_time = input.issued_at.unwrap_or(validation_time);

    if !input.signature_valid {
        errors.push("Attestation cryptographic signature or digest verification failed".into());
    }
    if input.holder_binding_valid == Some(false) {
        errors.push("Holder key binding verification failed".into());
    }

    let within_validity_window = input.not_before.is_none_or(|nb| validation_time >= nb)
        && input.expires_at.is_none_or(|exp| validation_time <= exp);
    if !within_validity_window {
        errors.push("Attestation is outside its declared validity period".into());
    }

    match input.attestation_status {
        AttestationStatus::Invalid => {
            errors.push("Attestation is revoked (status=INVALID in Token Status List)".into());
        }
        AttestationStatus::Suspended => {
            errors.push("Attestation is suspended (status=SUSPENDED in Token Status List)".into());
        }
        AttestationStatus::Valid
        | AttestationStatus::ApplicationSpecific(_)
        | AttestationStatus::Unknown => {}
    }

    // 1. Validate issuer certificate chain against configured policy / anchors.
    let mut cert_policy = policy.clone();
    cert_policy.validation_time = validation_time;
    for lote in input.lotes {
        for anchor in lote.active_trust_anchors_at(check_time) {
            if !cert_policy
                .trust_anchors
                .iter()
                .any(|a| a.certificate_der == anchor.certificate_der)
            {
                cert_policy.trust_anchors.push(anchor);
            }
        }
    }
    let cert_report = validate_certificate_etsi(
        &CertificateValidationInput {
            certificate_der: input.issuer_cert_der.clone(),
            extra_certificates_der: input.issuer_chain_der.clone(),
            crls_der: input.crls_der.clone(),
            ocsps_der: input.ocsps_der.clone(),
        },
        &cert_policy,
    );
    let issuer_cert_valid = cert_report.indication == ValidationIndication::TotalPassed;
    if !issuer_cert_valid {
        errors.push(format!(
            "Issuer certificate validation returned {}",
            cert_report.indication.dss_code()
        ));
    }

    // 2. Match issuer against LoTEs (PID / PuB-EAA) and EUTL TSLs (QEAA) at issuance time.
    let mut matched_kind: Option<AttestationQualification> = None;
    let mut matched_provider_name: Option<String> = None;
    let mut matched_territory: Option<String> = None;
    let mut matched_service_type: Option<String> = None;

    let mut cert_chain_for_match = Vec::with_capacity(1 + input.issuer_chain_der.len());
    cert_chain_for_match.push(input.issuer_cert_der.clone());
    cert_chain_for_match.extend_from_slice(&input.issuer_chain_der);

    // 2a. Check verified LoTEs for PID and PuB-EAA providers at check_time
    if let Some(m) =
        match_trusted_entity_at_time(&cert_chain_for_match, input.lotes, check_time, true)
    {
        if m.active_at_time {
            if m.lote_type == Some(LoTEType::EuPidProviders)
                || m.service_type == LoTEServiceType::PidIssuance
            {
                matched_kind = Some(AttestationQualification::Pid);
                matched_provider_name = Some(m.entity_name);
                matched_territory = m.scheme_territory;
                matched_service_type = Some(m.service_type.as_uri().to_string());
            } else if m.lote_type == Some(LoTEType::EuPubEaaProviders)
                || m.service_type == LoTEServiceType::PubEaaIssuance
            {
                matched_kind = Some(AttestationQualification::PubEaa);
                matched_provider_name = Some(m.entity_name);
                matched_territory = m.scheme_territory;
                matched_service_type = Some(m.service_type.as_uri().to_string());
            }
        }
    }

    // 2b. Check EUTL TSLs for QEAA QTSP (`EAA/Q` granted at check_time)
    if matched_kind.is_none() {
        'tsl_search: for tsl in input.trusted_lists {
            for svc in &tsl.services {
                let Some(interval) = svc.interval_at(check_time) else {
                    continue;
                };
                let is_eaa_qtsp = interval.service_type == SERVICE_TYPE_EAA_Q;
                if !is_eaa_qtsp || !interval.is_granted() {
                    continue;
                }
                let cert_matches = svc.certificates_der.iter().any(|c| {
                    *c == input.issuer_cert_der || input.issuer_chain_der.iter().any(|ic| ic == c)
                });
                if cert_matches {
                    matched_kind = Some(AttestationQualification::Qeaa);
                    matched_provider_name = svc.provider_name.clone().or(svc.service_name.clone());
                    matched_territory = tsl.scheme_territory.clone();
                    matched_service_type = Some(interval.service_type.clone());
                    break 'tsl_search;
                }
            }
        }
    }

    // 3. Determine overall indication & qualification
    let hard_fail = !input.signature_valid
        || input.holder_binding_valid == Some(false)
        || !within_validity_window
        || matches!(
            input.attestation_status,
            AttestationStatus::Invalid | AttestationStatus::Suspended
        );

    let indication = if hard_fail {
        ValidationIndication::TotalFailed
    } else if issuer_cert_valid
        && (input.attestation_status != AttestationStatus::Unknown
            || !policy.require_revocation_check)
    {
        ValidationIndication::TotalPassed
    } else {
        ValidationIndication::Indeterminate
    };

    let qualification = match (indication, matched_kind) {
        (ValidationIndication::TotalFailed, _) => AttestationQualification::NotEaa,
        (ValidationIndication::TotalPassed, Some(q)) => q,
        (ValidationIndication::TotalPassed, None) => AttestationQualification::Eaa,
        (_, Some(AttestationQualification::Qeaa)) => AttestationQualification::IndeterminateQeaa,
        (_, Some(AttestationQualification::PubEaa)) => {
            AttestationQualification::IndeterminatePubEaa
        }
        (_, Some(AttestationQualification::Pid)) => AttestationQualification::IndeterminatePid,
        (_, _) => AttestationQualification::IndeterminateEaa,
    };

    EaaValidationReport {
        format: input.format,
        credential_type: input.credential_type.clone(),
        indication,
        qualification,
        attestation_status: input.attestation_status,
        issuer_cert_valid,
        within_validity_window,
        matched_provider_name,
        matched_territory,
        matched_service_type,
        validation_time,
        errors,
    }
}

/// Export an [`EaaValidationReport`] as an EU DSS 6.5.2-style XML attestation report.
pub fn export_dss_eaa_report_xml(report: &EaaValidationReport) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <SimpleAttestationReport xmlns=\"http://dss.esig.europa.eu/validation/simple-attestation-report\">\n",
    );
    xml.push_str(&format!(
        "  <ValidationTime>{}</ValidationTime>\n",
        format_iso8601_time(report.validation_time)
    ));
    xml.push_str(&format!(
        "  <AttestationFormat>{}</AttestationFormat>\n",
        report.format.as_dss_label()
    ));
    xml.push_str(&format!(
        "  <CredentialType>{}</CredentialType>\n",
        xml_escape(&report.credential_type)
    ));
    xml.push_str(&format!(
        "  <Indication>{}</Indication>\n",
        report.indication.dss_code()
    ));
    xml.push_str(&format!(
        "  <Qualification>{}</Qualification>\n",
        report.qualification.as_dss_code()
    ));
    xml.push_str(&format!(
        "  <AttestationStatus>{}</AttestationStatus>\n",
        report.attestation_status.as_dss_str()
    ));
    if let Some(ref provider) = report.matched_provider_name {
        xml.push_str(&format!(
            "  <TrustedProvider>{}</TrustedProvider>\n",
            xml_escape(provider)
        ));
    }
    if let Some(ref terr) = report.matched_territory {
        xml.push_str(&format!("  <Territory>{}</Territory>\n", xml_escape(terr)));
    }
    if !report.errors.is_empty() {
        xml.push_str("  <Errors>\n");
        for e in &report.errors {
            xml.push_str(&format!("    <Error>{}</Error>\n", xml_escape(e)));
        }
        xml.push_str("  </Errors>\n");
    }
    xml.push_str("</SimpleAttestationReport>\n");
    xml
}

/// Export an [`EaaValidationReport`] as an EU DSS 6.5.2-style JSON attestation report.
pub fn export_dss_eaa_report_json(report: &EaaValidationReport) -> Value {
    json!({
        "validationTime": format_iso8601_time(report.validation_time),
        "attestationFormat": report.format.as_dss_label(),
        "credentialType": report.credential_type,
        "indication": report.indication.dss_code(),
        "qualification": report.qualification.as_dss_code(),
        "qualificationReadable": report.qualification.readable(),
        "attestationStatus": report.attestation_status.as_dss_str(),
        "issuerCertValid": report.issuer_cert_valid,
        "withinValidityWindow": report.within_validity_window,
        "trustedProvider": report.matched_provider_name,
        "territory": report.matched_territory,
        "serviceType": report.matched_service_type,
        "errors": report.errors,
    })
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
