//! ETSI TS 119 172-4 eIDAS certificate and electronic signature qualification.
//!
//! Combines leaf certificate `QCStatements` (`QcCompliance`, `QcSSCD`, `QcType`) with
//! ETSI TS 119 612 Trusted List `ServiceHistory` intervals and `ServiceInformationExtensions`
//! (`AdditionalServiceInformation` and `Qualifications` / `CriteriaList` overrules).
//!
//! Qualification is only claimed when a caller supplies an ETSI TS 119 612 Trusted List
//! containing a granted `CA/QC` trust service covering the certificate's issuance instant.

use crate::{
    assessment::{CertificateAssessment, QcType},
    etsi_engine::ValidationIndication,
    tsl::{
        TrustService, ASI_FOR_ESEALS, ASI_FOR_WSA, QUALIFIER_NOT_QUALIFIED, QUALIFIER_QC_FOR_ESEAL,
        QUALIFIER_QC_FOR_ESIG, QUALIFIER_QC_FOR_WSA, QUALIFIER_QC_NO_QSCD, QUALIFIER_QC_NO_SSCD,
        QUALIFIER_QC_STATEMENT, QUALIFIER_QC_WITH_QSCD, QUALIFIER_QC_WITH_SSCD, SERVICE_TYPE_CA_QC,
    },
};
use std::time::SystemTime;

/// ETSI TS 119 172-4 / EU DSS certificate qualification level.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CertificateQualification {
    /// Qualified certificate for electronic signatures backed by a QSCD (`QC for eSig with QSCD`).
    CertForEsigQualifiedWithQscd,
    /// Qualified certificate for electronic signatures without a QSCD (`QC for eSig`).
    CertForEsigQualified,
    /// Qualified certificate for electronic seals backed by a QSCD (`QC for eSeal with QSCD`).
    CertForEsealQualifiedWithQscd,
    /// Qualified certificate for electronic seals without a QSCD (`QC for eSeal`).
    CertForEsealQualified,
    /// Qualified certificate for website authentication (`QC for WSA`).
    CertForWsaQualified,
    /// Non-qualified certificate for electronic signatures (`Cert for eSig`).
    CertForEsigNonQualified,
    /// Non-qualified certificate for electronic seals (`Cert for eSeal`).
    CertForEsealNonQualified,
    /// Non-qualified certificate for website authentication (`Cert for WSA`).
    CertForWsaNonQualified,
    /// Qualification not applicable or not evaluated (e.g. no Trusted List supplied).
    #[default]
    NotApplicable,
}

impl CertificateQualification {
    /// Human-readable qualification label aligned with EU DSS.
    pub const fn label(self) -> &'static str {
        match self {
            Self::CertForEsigQualifiedWithQscd => "QC for eSig with QSCD",
            Self::CertForEsigQualified => "QC for eSig",
            Self::CertForEsealQualifiedWithQscd => "QC for eSeal with QSCD",
            Self::CertForEsealQualified => "QC for eSeal",
            Self::CertForWsaQualified => "QC for WSA",
            Self::CertForEsigNonQualified => "Cert for eSig",
            Self::CertForEsealNonQualified => "Cert for eSeal",
            Self::CertForWsaNonQualified => "Cert for WSA",
            Self::NotApplicable => "N/A",
        }
    }

    /// Whether this qualification level represents a legally qualified certificate.
    pub const fn is_qualified(self) -> bool {
        matches!(
            self,
            Self::CertForEsigQualifiedWithQscd
                | Self::CertForEsigQualified
                | Self::CertForEsealQualifiedWithQscd
                | Self::CertForEsealQualified
                | Self::CertForWsaQualified
        )
    }

    /// Whether the certificate's private key is determined to reside in a QSCD.
    pub const fn is_qscd(self) -> bool {
        matches!(
            self,
            Self::CertForEsigQualifiedWithQscd | Self::CertForEsealQualifiedWithQscd
        )
    }
}

/// ETSI TS 119 172-4 / EU DSS electronic signature qualification level.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SignatureQualification {
    /// Qualified Electronic Signature (`QESig`).
    Qes,
    /// Qualified Electronic Seal (`QESeal`).
    Qeseal,
    /// Advanced Electronic Signature supported by a Qualified Certificate (`AdESig-QC`).
    AdesQc,
    /// Advanced Electronic Seal supported by a Qualified Certificate (`AdESeal-QC`).
    AdesealQc,
    /// Advanced Electronic Signature (`AdESig`).
    Ades,
    /// Advanced Electronic Seal (`AdESeal`).
    Adeseal,
    /// Indeterminate Qualified Electronic Signature (`Indeterminate QESig`).
    IndeterminateQes,
    /// Indeterminate Qualified Electronic Seal (`Indeterminate QESeal`).
    IndeterminateQeseal,
    /// Indeterminate AdES supported by a Qualified Certificate (`Indeterminate AdESig-QC`).
    IndeterminateAdesQc,
    /// Indeterminate AdESeal supported by a Qualified Certificate (`Indeterminate AdESeal-QC`).
    IndeterminateAdesealQc,
    /// Indeterminate Advanced Electronic Signature (`Indeterminate AdESig`).
    IndeterminateAdes,
    /// Indeterminate Advanced Electronic Seal (`Indeterminate AdESeal`).
    IndeterminateAdeseal,
    /// Qualification not applicable (e.g. validation failed, WSA cert, or no Trusted List).
    #[default]
    NotApplicable,
}

impl SignatureQualification {
    /// EU DSS / ETSI TS 119 172-4 short qualification code (e.g. `"QESig"`, `"AdESig-QC"`).
    pub const fn short_code(self) -> &'static str {
        match self {
            Self::Qes => "QESig",
            Self::Qeseal => "QESeal",
            Self::AdesQc => "AdESig-QC",
            Self::AdesealQc => "AdESeal-QC",
            Self::Ades => "AdESig",
            Self::Adeseal => "AdESeal",
            Self::IndeterminateQes => "Indeterminate QESig",
            Self::IndeterminateQeseal => "Indeterminate QESeal",
            Self::IndeterminateAdesQc => "Indeterminate AdESig-QC",
            Self::IndeterminateAdesealQc => "Indeterminate AdESeal-QC",
            Self::IndeterminateAdes => "Indeterminate AdESig",
            Self::IndeterminateAdeseal => "Indeterminate AdESeal",
            Self::NotApplicable => "N/A",
        }
    }

    /// ETSI TS 119 102-2 / TS 119 172-4 URN identifying the signature quality, when applicable.
    pub const fn urn(self) -> Option<&'static str> {
        match self {
            Self::Qes => Some("urn:etsi:019172:qes"),
            Self::Qeseal => Some("urn:etsi:019172:qeseal"),
            Self::AdesQc => Some("urn:etsi:019172:ades-qc"),
            Self::AdesealQc => Some("urn:etsi:019172:adeseal-qc"),
            Self::Ades => Some("urn:etsi:019172:ades"),
            Self::Adeseal => Some("urn:etsi:019172:adeseal"),
            Self::IndeterminateQes => Some("urn:etsi:019172:indeterminate-qes"),
            Self::IndeterminateQeseal => Some("urn:etsi:019172:indeterminate-qeseal"),
            Self::IndeterminateAdesQc => Some("urn:etsi:019172:indeterminate-ades-qc"),
            Self::IndeterminateAdesealQc => Some("urn:etsi:019172:indeterminate-adeseal-qc"),
            Self::IndeterminateAdes => Some("urn:etsi:019172:indeterminate-ades"),
            Self::IndeterminateAdeseal => Some("urn:etsi:019172:indeterminate-adeseal"),
            Self::NotApplicable => None,
        }
    }
}

/// Evaluate the ETSI TS 119 172-4 [`CertificateQualification`] of `cert` given its matched
/// [`TrustService`] from an ETSI TS 119 612 Trusted List.
///
/// Consults `trust_service.interval_at(issuance_time)` (typically `cert.not_before()`) so
/// historical certificates issued while a `CA/QC` service was granted remain accurately
/// qualified even if the CA was later withdrawn.
pub fn evaluate_certificate_qualification(
    cert: &CertificateAssessment,
    trust_service: Option<&TrustService>,
    issuance_time: SystemTime,
) -> CertificateQualification {
    let Some(svc) = trust_service else {
        return CertificateQualification::NotApplicable;
    };
    let Some(interval) = svc.interval_at(issuance_time) else {
        return CertificateQualification::NotApplicable;
    };

    // Determine initial certificate type from leaf QcType statement.
    let mut cert_type = match cert.qc_types().first().copied() {
        Some(QcType::Esign) => QcType::Esign,
        Some(QcType::Eseal) => QcType::Eseal,
        Some(QcType::Web) => QcType::Web,
        None => {
            // Fall back to TSL AdditionalServiceInformation when QcType is absent.
            if interval
                .additional_service_info
                .iter()
                .any(|u| u == ASI_FOR_ESEALS)
            {
                QcType::Eseal
            } else if interval
                .additional_service_info
                .iter()
                .any(|u| u == ASI_FOR_WSA)
            {
                QcType::Web
            } else {
                // Covers explicit `ASI_FOR_ESIGNATURES` and ETSI TS 119 172-4 §4.2.2 default.
                QcType::Esign
            }
        }
    };

    if interval.service_type != SERVICE_TYPE_CA_QC || !interval.is_granted() {
        return match cert_type {
            QcType::Esign => CertificateQualification::CertForEsigNonQualified,
            QcType::Eseal => CertificateQualification::CertForEsealNonQualified,
            QcType::Web => CertificateQualification::CertForWsaNonQualified,
        };
    }

    let mut is_qualified = cert.is_qualified();
    let mut is_qscd = cert.is_qscd();

    // Apply matching ETSI TS 119 612 §5.5.9 QualificationElement overrules.
    for qe in &interval.qualifications {
        if !qe.criteria.matches_certificate(cert) {
            continue;
        }
        for q in &qe.qualifiers {
            match q.as_str() {
                QUALIFIER_NOT_QUALIFIED => {
                    is_qualified = false;
                    is_qscd = false;
                }
                QUALIFIER_QC_STATEMENT => {
                    is_qualified = true;
                }
                QUALIFIER_QC_WITH_QSCD | QUALIFIER_QC_WITH_SSCD => {
                    is_qualified = true;
                    is_qscd = true;
                }
                QUALIFIER_QC_NO_QSCD | QUALIFIER_QC_NO_SSCD => {
                    is_qscd = false;
                }
                QUALIFIER_QC_FOR_ESIG => {
                    cert_type = QcType::Esign;
                }
                QUALIFIER_QC_FOR_ESEAL => {
                    cert_type = QcType::Eseal;
                }
                QUALIFIER_QC_FOR_WSA => {
                    cert_type = QcType::Web;
                }
                _ => {}
            }
        }
    }

    if !is_qualified {
        return match cert_type {
            QcType::Esign => CertificateQualification::CertForEsigNonQualified,
            QcType::Eseal => CertificateQualification::CertForEsealNonQualified,
            QcType::Web => CertificateQualification::CertForWsaNonQualified,
        };
    }

    match (cert_type, is_qscd) {
        (QcType::Esign, true) => CertificateQualification::CertForEsigQualifiedWithQscd,
        (QcType::Esign, false) => CertificateQualification::CertForEsigQualified,
        (QcType::Eseal, true) => CertificateQualification::CertForEsealQualifiedWithQscd,
        (QcType::Eseal, false) => CertificateQualification::CertForEsealQualified,
        (QcType::Web, _) => CertificateQualification::CertForWsaQualified,
    }
}

/// Derive the ETSI TS 119 172-4 [`SignatureQualification`] from the ETSI EN 319 102-1
/// validation indication and the signing certificate's [`CertificateQualification`].
pub fn evaluate_signature_qualification(
    indication: ValidationIndication,
    cert_qualification: CertificateQualification,
) -> SignatureQualification {
    match indication {
        ValidationIndication::TotalPassed => match cert_qualification {
            CertificateQualification::CertForEsigQualifiedWithQscd => SignatureQualification::Qes,
            CertificateQualification::CertForEsealQualifiedWithQscd => {
                SignatureQualification::Qeseal
            }
            CertificateQualification::CertForEsigQualified => SignatureQualification::AdesQc,
            CertificateQualification::CertForEsealQualified => SignatureQualification::AdesealQc,
            CertificateQualification::CertForEsigNonQualified => SignatureQualification::Ades,
            CertificateQualification::CertForEsealNonQualified => SignatureQualification::Adeseal,
            CertificateQualification::CertForWsaQualified
            | CertificateQualification::CertForWsaNonQualified
            | CertificateQualification::NotApplicable => SignatureQualification::NotApplicable,
        },
        ValidationIndication::Indeterminate => match cert_qualification {
            CertificateQualification::CertForEsigQualifiedWithQscd => {
                SignatureQualification::IndeterminateQes
            }
            CertificateQualification::CertForEsealQualifiedWithQscd => {
                SignatureQualification::IndeterminateQeseal
            }
            CertificateQualification::CertForEsigQualified => {
                SignatureQualification::IndeterminateAdesQc
            }
            CertificateQualification::CertForEsealQualified => {
                SignatureQualification::IndeterminateAdesealQc
            }
            CertificateQualification::CertForEsigNonQualified => {
                SignatureQualification::IndeterminateAdes
            }
            CertificateQualification::CertForEsealNonQualified => {
                SignatureQualification::IndeterminateAdeseal
            }
            CertificateQualification::CertForWsaQualified
            | CertificateQualification::CertForWsaNonQualified
            | CertificateQualification::NotApplicable => SignatureQualification::NotApplicable,
        },
        ValidationIndication::TotalFailed => SignatureQualification::NotApplicable,
    }
}
