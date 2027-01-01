//! Offline RFC 6960 OCSP and RFC 5280 CRL cryptographic verification and OCSP request encoding.
//!
//! Supports direct and multi-hop delegated OCSP responders (including TSL `OCSP/QC`),
//! `id-pkix-ocsp-nocheck`, `producedAt`, `Nonce`, `CertHash` (`1.3.36.8.3.13`),
//! `ArchiveCutoff`, responder revocation checking, indirect/delta/partitioned CRLs,
//! `ExpiredCertsOnCRL`, `cRLNumber`, `AKI`, critical CRL extension enforcement, and
//! distinct `certificateHold` (`RevocationStatus::OnHold`).
//!
//! Performs zero network I/O; combine with `firmica_net::revocation` for
//! explicit-consent online revocation fetching.

use crate::{
    chain::{
        extract_ski_key_id, is_valid_at, oid_to_digest, verify_cert_link,
        verify_certificate_chain_with_pool, verify_x509_signature, ChainStatus, TrustAnchor,
        TrustAnchorPool, ValidationModel,
    },
    time::format_iso8601_time,
};
use der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString},
    Any, AnyRef, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use firmica_signing::{limits::MAX_CERTIFICATE_BYTES, DigestAlgorithm};
use sha1::{Digest as _, Sha1};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use x509_cert::{
    crl::CertificateList,
    ext::pkix::{AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages},
    name::Name,
    serial_number::SerialNumber,
    spki::AlgorithmIdentifierOwned,
    Certificate,
};

const MAX_OCSP_BYTES: usize = 256 * 1024;
const MAX_CRL_BYTES: usize = 8 * 1024 * 1024;
const CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const ID_PKIX_OCSP_NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.2");
const ID_PKIX_OCSP_NOCHECK: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5");
const ID_PKIX_OCSP_ARCHIVE_CUTOFF: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.6");
const ID_ISISMTT_AT_CERT_HASH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.8.3.13");
const ID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");

const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_CRL_NUMBER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.20");
const OID_CRL_REASON: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");
const OID_INVALIDITY_DATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.24");
const OID_DELTA_CRL_INDICATOR: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.27");
const OID_ISSUING_DIST_POINT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.28");
const OID_CERTIFICATE_ISSUER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.29");
const OID_AKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_FRESHEST_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.46");
const OID_EXPIRED_CERTS_ON_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.60");
const OID_AIA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");

const SHA1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

/// Revocation evidence mechanism that produced a [`RevocationStatus`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RevocationSource {
    /// RFC 6960 Online Certificate Status Protocol (`BasicOCSPResponse`).
    Ocsp,
    /// RFC 5280 Certificate Revocation List (`CertificateList`).
    Crl,
}

/// Cryptographically verified revocation check result.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RevocationStatus {
    /// Certificate is not revoked according to a cryptographically verified response/CRL.
    Good {
        /// Whether evidence came from OCSP or a CRL.
        source: RevocationSource,
        /// `thisUpdate` timestamp in ISO-8601 UTC.
        this_update: Option<String>,
        /// `nextUpdate` timestamp in ISO-8601 UTC, when present.
        next_update: Option<String>,
    },
    /// Certificate is permanently revoked according to a cryptographically verified response/CRL.
    Revoked {
        /// Whether evidence came from OCSP or a CRL.
        source: RevocationSource,
        /// Revocation timestamp in ISO-8601 UTC.
        revocation_time: String,
        /// Optional RFC 5280 CRLReason label (e.g. `"keyCompromise"`).
        reason: Option<String>,
    },
    /// Certificate is temporarily suspended (`CRLReason::certificateHold`, code 6).
    OnHold {
        /// Whether evidence came from OCSP or a CRL.
        source: RevocationSource,
        /// Suspension timestamp in ISO-8601 UTC.
        revocation_time: String,
    },
    /// Responder returned `unknown` for the target certificate.
    Unknown,
    /// Response or CRL was malformed, stale, mismatched, or failed signature verification.
    Invalid,
}

/// Extended options for [`verify_ocsp_response_detailed`] and [`verify_crl_detailed`].
#[derive(Clone, Debug, Default)]
pub struct RevocationCheckOptions {
    /// Additional intermediate certificates used to verify multi-hop OCSP responder chains.
    pub extra_certs_der: Vec<Vec<u8>>,
    /// Trusted anchors (including TSL `OCSP/QC` or `CRL/QC` anchors) for responder/indirect CRL trust.
    pub trust_anchors: Vec<TrustAnchor>,
    /// Optional pre-parsed [`TrustAnchorPool`] reused for delegated OCSP responder chains.
    pub trust_anchor_pool: Option<Arc<TrustAnchorPool>>,
    /// Expected RFC 6960 `id-pkix-ocsp-nonce` bytes; mismatch invalidates the OCSP response.
    pub expected_nonce: Option<Vec<u8>>,
    /// When `true`, require Common PKI `id-isismtt-at-certHash` (`1.3.36.8.3.13`) to be present
    /// and match `cert_der`.
    pub require_cert_hash: bool,
    /// Optional OCSP responses used to check delegated responder revocation when `ocsp-nocheck` is absent.
    pub responder_ocsps_der: Vec<Vec<u8>>,
    /// Optional CRLs used to check delegated responder revocation when `ocsp-nocheck` is absent.
    pub responder_crls_der: Vec<Vec<u8>>,
    /// Optional RFC 5280 delta CRLs merged onto a verified base CRL.
    pub delta_crls_der: Vec<Vec<u8>>,
    /// Optional authorized indirect CRL issuer certificates (with `cRLSign`).
    pub trusted_crl_issuers_der: Vec<Vec<u8>>,
}

/// Detailed metadata and status extracted by [`verify_ocsp_response_detailed`] or [`verify_crl_detailed`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevocationDetails {
    /// Final verified revocation status.
    pub status: RevocationStatus,
    /// OCSP `producedAt` or CRL `thisUpdate` instant, when parsed.
    pub produced_at: Option<SystemTime>,
    /// `thisUpdate` instant, when parsed.
    pub this_update: Option<SystemTime>,
    /// `nextUpdate` instant, when present.
    pub next_update: Option<SystemTime>,
    /// OCSP `ArchiveCutoff` (`1.3.6.1.5.5.7.48.1.6`) instant, when present.
    pub archive_cutoff: Option<SystemTime>,
    /// CRL `ExpiredCertsOnCRL` (`2.5.29.60`) instant, when present.
    pub expired_certs_on_crl: Option<SystemTime>,
    /// Raw big-endian `cRLNumber` (`2.5.29.20`) bytes, when present.
    pub crl_number: Option<Vec<u8>>,
    /// True when the CRL carries `DeltaCRLIndicator` (`2.5.29.27`).
    pub is_delta_crl: bool,
    /// True when the CRL carries `IssuingDistributionPoint.indirectCRL = TRUE`.
    pub is_indirect_crl: bool,
    /// True when the OCSP responder certificate carries `id-pkix-ocsp-nocheck`.
    pub responder_has_ocsp_nocheck: bool,
    /// `Some(true)` if Common PKI `CertHash` was present and matched `cert_der`; `Some(false)` if mismatched.
    pub cert_hash_matched: Option<bool>,
    /// `Some(true)` if OCSP `Nonce` was present and matched `expected_nonce`; `Some(false)` if mismatched.
    pub nonce_matched: Option<bool>,
    /// DER bytes of the verified OCSP responder or CRL issuer certificate, when identified.
    pub responder_cert_der: Option<Vec<u8>>,
}

impl RevocationDetails {
    fn invalid() -> Self {
        Self {
            status: RevocationStatus::Invalid,
            produced_at: None,
            this_update: None,
            next_update: None,
            archive_cutoff: None,
            expired_certs_on_crl: None,
            crl_number: None,
            is_delta_crl: false,
            is_indirect_crl: false,
            responder_has_ocsp_nocheck: false,
            cert_hash_matched: None,
            nonce_matched: None,
            responder_cert_der: None,
        }
    }
}

/// Failure to build an RFC 6960 OCSP request.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RevocationError {
    /// Leaf or issuer DER certificate is malformed or exceeds size bounds.
    #[error("invalid certificate DER")]
    InvalidCertificate,
    /// ASN.1 DER encoding failed.
    #[error("failed to encode OCSP request")]
    Encoding,
}

#[derive(Sequence)]
struct CertId {
    hash_algorithm: AlgorithmIdentifierOwned,
    issuer_name_hash: OctetString,
    issuer_key_hash: OctetString,
    serial_number: SerialNumber,
}

#[derive(Sequence)]
struct SingleRequest {
    req_cert: CertId,
}

#[derive(Sequence)]
struct TbsRequest {
    request_list: Vec<SingleRequest>,
}

#[derive(Sequence)]
struct OcspRequest {
    tbs_request: TbsRequest,
}

/// Build a DER-encoded RFC 6960 `OCSPRequest` using the specified [`DigestAlgorithm`]
/// for `CertID`.
pub fn build_ocsp_request(
    cert_der: &[u8],
    issuer_der: &[u8],
    hash_alg: DigestAlgorithm,
) -> Result<Vec<u8>, RevocationError> {
    build_ocsp_request_with_nonce(cert_der, issuer_der, hash_alg, None)
}

/// Build a DER-encoded RFC 6960 `OCSPRequest` with an optional `id-pkix-ocsp-nonce`
/// (`1.3.6.1.5.5.7.48.1.2`) request extension.
pub fn build_ocsp_request_with_nonce(
    cert_der: &[u8],
    issuer_der: &[u8],
    hash_alg: DigestAlgorithm,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, RevocationError> {
    let oid = match hash_alg {
        DigestAlgorithm::Sha1 => SHA1_OID,
        DigestAlgorithm::Sha224 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4"),
        DigestAlgorithm::Sha256 => SHA256_OID,
        DigestAlgorithm::Sha384 => SHA384_OID,
        DigestAlgorithm::Sha512 => SHA512_OID,
        DigestAlgorithm::Sha3_224 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.7"),
        DigestAlgorithm::Sha3_256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8"),
        DigestAlgorithm::Sha3_384 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9"),
        DigestAlgorithm::Sha3_512 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10"),
        DigestAlgorithm::Shake256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.12"),
        DigestAlgorithm::Ripemd160 => ObjectIdentifier::new_unwrap("1.3.36.3.2.1"),
    };
    build_ocsp_request_with_hash(
        cert_der,
        issuer_der,
        oid,
        |bytes| hash_alg.digest(bytes),
        nonce,
    )
}

/// Extract the outer `BasicOCSPResponse.signatureAlgorithm` for cryptographic policy checks.
pub(crate) fn extract_ocsp_signature_algorithm(
    ocsp_der: &[u8],
) -> Option<AlgorithmIdentifierOwned> {
    let basic_der = extract_basic_ocsp_bytes(ocsp_der).ok()?;
    parse_basic_ocsp(&basic_der).ok().map(|b| b.sig_alg)
}

/// Build a DER-encoded RFC 6960 `OCSPRequest` using SHA-1 `CertID` hashes (still required
/// by many RFC 6960 §4.1.1 / Spanish CA OCSP responders).
pub fn build_ocsp_request_sha1(
    cert_der: &[u8],
    issuer_der: &[u8],
) -> Result<Vec<u8>, RevocationError> {
    build_ocsp_request_with_hash(
        cert_der,
        issuer_der,
        SHA1_OID,
        |bytes| Sha1::digest(bytes).to_vec(),
        None,
    )
}

fn build_ocsp_request_with_hash(
    cert_der: &[u8],
    issuer_der: &[u8],
    hash_oid: ObjectIdentifier,
    hash_fn: impl Fn(&[u8]) -> Vec<u8>,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, RevocationError> {
    if cert_der.len() > MAX_CERTIFICATE_BYTES || issuer_der.len() > MAX_CERTIFICATE_BYTES {
        return Err(RevocationError::InvalidCertificate);
    }
    let cert = Certificate::from_der(cert_der).map_err(|_| RevocationError::InvalidCertificate)?;
    let issuer =
        Certificate::from_der(issuer_der).map_err(|_| RevocationError::InvalidCertificate)?;

    let issuer_name_der = issuer
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|_| RevocationError::Encoding)?;
    let issuer_key_bytes = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .ok_or(RevocationError::InvalidCertificate)?;

    let cert_id = CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: hash_oid,
            parameters: Some(Any::null()),
        },
        issuer_name_hash: OctetString::new(hash_fn(&issuer_name_der))
            .map_err(|_| RevocationError::Encoding)?,
        issuer_key_hash: OctetString::new(hash_fn(issuer_key_bytes))
            .map_err(|_| RevocationError::Encoding)?,
        serial_number: cert.tbs_certificate.serial_number,
    };

    if let Some(nonce_bytes) = nonce {
        if nonce_bytes.is_empty() || nonce_bytes.len() > 64 {
            return Err(RevocationError::Encoding);
        }
        // TBSRequest ::= SEQUENCE { requestList SEQUENCE OF Request, requestExtensions [2] EXPLICIT Extensions }
        let req_list = vec![SingleRequest { req_cert: cert_id }]
            .to_der()
            .map_err(|_| RevocationError::Encoding)?;
        let nonce_oct = OctetString::new(nonce_bytes)
            .map_err(|_| RevocationError::Encoding)?
            .to_der()
            .map_err(|_| RevocationError::Encoding)?;
        let extn_value = OctetString::new(nonce_oct)
            .map_err(|_| RevocationError::Encoding)?
            .to_der()
            .map_err(|_| RevocationError::Encoding)?;
        let extn_oid = ID_PKIX_OCSP_NONCE
            .to_der()
            .map_err(|_| RevocationError::Encoding)?;
        let ext_seq = wrap_tlv(0x30, &[extn_oid, extn_value].concat());
        let exts_seq = wrap_tlv(0x30, &ext_seq);
        let tagged_exts = wrap_tlv(0xA2, &exts_seq);
        let tbs_seq = wrap_tlv(0x30, &[req_list, tagged_exts].concat());
        return Ok(wrap_tlv(0x30, &tbs_seq));
    }

    let req = OcspRequest {
        tbs_request: TbsRequest {
            request_list: vec![SingleRequest { req_cert: cert_id }],
        },
    };
    req.to_der().map_err(|_| RevocationError::Encoding)
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xFF {
        out.push(0x81);
        out.push(body.len() as u8);
    } else if body.len() <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

/// Cryptographically verify a DER-encoded RFC 5280 CRL (`CertificateList`) against
/// `issuer_der` and determine the revocation status of `cert_der` at `at_time`.
pub fn verify_crl(
    crl_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
) -> RevocationStatus {
    verify_crl_detailed(
        crl_der,
        cert_der,
        issuer_der,
        at_time,
        &RevocationCheckOptions::default(),
    )
    .status
}

/// Full RFC 5280 CRL verification returning [`RevocationDetails`] and supporting
/// indirect CRLs, delta CRL merging, partitioned CRLs (`IDP`), `ExpiredCertsOnCRL`,
/// `cRLNumber`, `AKI`, and critical extension enforcement.
pub fn verify_crl_detailed(
    crl_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
    options: &RevocationCheckOptions,
) -> RevocationDetails {
    verify_crl_detailed_at_times(crl_der, cert_der, issuer_der, &[at_time], options)
        .into_iter()
        .next()
        .map_or_else(RevocationDetails::invalid, |(_, details)| details)
}

/// Parse and cryptographically verify a base CRL (and its matching serial entry) **once**,
/// then evaluate its validity window and optional delta CRLs across every instant in `times`.
///
/// Avoids redundant multi-MiB DER parses and RSA/ECDSA CRL signature verifications when
/// ETSI EN 319 102-1 probes revocation across multiple control times (validation time,
/// Best Signature Time, and POE instants).
pub(crate) fn verify_crl_detailed_at_times(
    crl_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    times: &[SystemTime],
    options: &RevocationCheckOptions,
) -> Vec<(SystemTime, RevocationDetails)> {
    let invalid_all = || {
        times
            .iter()
            .copied()
            .map(|t| (t, RevocationDetails::invalid()))
            .collect()
    };
    if times.is_empty() {
        return Vec::new();
    }
    if crl_der.is_empty()
        || crl_der.len() > MAX_CRL_BYTES
        || cert_der.len() > MAX_CERTIFICATE_BYTES
        || issuer_der.len() > MAX_CERTIFICATE_BYTES
    {
        return invalid_all();
    }
    let (Ok(crl), Ok(cert), Ok(cert_issuer)) = (
        CertificateList::from_der(crl_der),
        Certificate::from_der(cert_der),
        Certificate::from_der(issuer_der),
    ) else {
        return invalid_all();
    };

    // Parse CRL extensions and fail closed on unrecognized critical extensions.
    let Ok(crl_exts) = parse_crl_extensions(&crl) else {
        return invalid_all();
    };

    // Reject standalone delta CRLs used directly as a base CRL (they only apply via options.delta_crls_der).
    if crl_exts.delta_crl_indicator.is_some() {
        return invalid_all();
    }

    // Partitioned CRL checks (`IssuingDistributionPoint`, RFC 5280 §5.2.5).
    if let Some(idp) = &crl_exts.idp {
        if idp.only_contains_attribute_certs {
            return invalid_all();
        }
        let target_is_ca = cert_is_ca(&cert);
        if idp.only_contains_user_certs && target_is_ca {
            return invalid_all();
        }
        if idp.only_contains_ca_certs && !target_is_ca {
            return invalid_all();
        }
    }
    let is_indirect_crl = crl_exts.idp.as_ref().is_some_and(|i| i.indirect_crl);

    // Resolve CRL signer: direct issuer, or (for indirect CRLs) an authorized CRL issuer.
    let (crl_signer, crl_signer_der) =
        if crl.tbs_cert_list.issuer == cert_issuer.tbs_certificate.subject {
            (cert_issuer.clone(), issuer_der.to_vec())
        } else if is_indirect_crl {
            match find_indirect_crl_signer(&crl, options) {
                Some(pair) => pair,
                None => return invalid_all(),
            }
        } else {
            return invalid_all();
        };

    if !issuer_allows_crl_sign(&crl_signer) {
        return invalid_all();
    }
    // Check AKI keyIdentifier against CRL signer's SKI when both are present.
    if let (Some(crl_aki), Some(signer_ski)) =
        (&crl_exts.aki_key_id, extract_ski_key_id(&crl_signer))
    {
        if crl_aki != &signer_ski {
            return invalid_all();
        }
    }

    let Ok(tbs_der) = crl.tbs_cert_list.to_der() else {
        return invalid_all();
    };
    let Some(sig_bytes) = crl.signature.as_bytes() else {
        return invalid_all();
    };
    if verify_x509_signature(&crl_signer, &crl.signature_algorithm, &tbs_der, sig_bytes).is_err() {
        return invalid_all();
    }

    let this_update = crl.tbs_cert_list.this_update.to_system_time();
    let next_update_time = crl.tbs_cert_list.next_update.map(|t| t.to_system_time());

    // Look up entry in the base CRL ONCE (respecting sticky `certificateIssuer` for indirect CRLs).
    let Ok(base_matched_entry) = find_crl_entry(
        &crl,
        &cert.tbs_certificate.serial_number,
        &cert_issuer.tbs_certificate.subject,
        is_indirect_crl,
    ) else {
        return invalid_all();
    };

    // Pre-verify any applicable RFC 5280 §5.2.4 delta CRLs ONCE across all probe times.
    struct VerifiedDelta {
        this_update: SystemTime,
        next_update: Option<SystemTime>,
        matched_entry: Option<(SystemTime, Option<String>)>,
    }
    let mut verified_deltas: Vec<VerifiedDelta> = Vec::new();
    if let Some(base_num) = &crl_exts.crl_number {
        for delta_der in &options.delta_crls_der {
            if delta_der.is_empty() || delta_der.len() > MAX_CRL_BYTES {
                continue;
            }
            let Ok(delta_crl) = CertificateList::from_der(delta_der) else {
                continue;
            };
            if delta_crl.tbs_cert_list.issuer != crl.tbs_cert_list.issuer {
                continue;
            }
            let Ok(delta_exts) = parse_crl_extensions(&delta_crl) else {
                continue;
            };
            let Some(delta_base_num) = &delta_exts.delta_crl_indicator else {
                continue;
            };
            // RFC 5280 §5.2.4: delta applies if base CRL number >= DeltaCRLIndicator
            // and delta CRL number > base CRL number.
            if cmp_be_uint(base_num, delta_base_num) == std::cmp::Ordering::Less {
                continue;
            }
            if let Some(delta_num) = &delta_exts.crl_number {
                if cmp_be_uint(delta_num, base_num) != std::cmp::Ordering::Greater {
                    continue;
                }
            }
            let Ok(delta_tbs) = delta_crl.tbs_cert_list.to_der() else {
                continue;
            };
            let Some(delta_sig) = delta_crl.signature.as_bytes() else {
                continue;
            };
            if verify_x509_signature(
                &crl_signer,
                &delta_crl.signature_algorithm,
                &delta_tbs,
                delta_sig,
            )
            .is_err()
            {
                continue;
            }
            let delta_indirect = delta_exts.idp.as_ref().is_some_and(|i| i.indirect_crl);
            let Ok(delta_match) = find_crl_entry(
                &delta_crl,
                &cert.tbs_certificate.serial_number,
                &cert_issuer.tbs_certificate.subject,
                delta_indirect,
            ) else {
                continue;
            };
            verified_deltas.push(VerifiedDelta {
                this_update: delta_crl.tbs_cert_list.this_update.to_system_time(),
                next_update: delta_crl
                    .tbs_cert_list
                    .next_update
                    .map(|t| t.to_system_time()),
                matched_entry: delta_match,
            });
        }
    }

    let mut results = Vec::with_capacity(times.len());
    for &at_time in times {
        if at_time + CLOCK_SKEW < this_update {
            results.push((at_time, RevocationDetails::invalid()));
            continue;
        }
        if let Some(next_up) = next_update_time {
            if at_time > next_up + CLOCK_SKEW {
                results.push((at_time, RevocationDetails::invalid()));
                continue;
            }
        }

        let mut matched_entry = base_matched_entry.clone();
        let mut effective_this_update = this_update;
        let mut effective_next_update = next_update_time;

        for delta in &verified_deltas {
            if at_time + CLOCK_SKEW < delta.this_update {
                continue;
            }
            if let Some(dn) = delta.next_update {
                if at_time > dn + CLOCK_SKEW {
                    continue;
                }
            }
            if delta.this_update >= effective_this_update {
                effective_this_update = delta.this_update;
                effective_next_update = delta.next_update.or(effective_next_update);
            }
            if let Some((rev_time, ref reason)) = delta.matched_entry {
                if reason.as_deref() == Some("removeFromCRL") {
                    matched_entry = None;
                } else {
                    matched_entry = Some((rev_time, reason.clone()));
                }
            }
        }

        let status = match matched_entry {
            Some((rev_time, reason)) if reason.as_deref() == Some("certificateHold") => {
                RevocationStatus::OnHold {
                    source: RevocationSource::Crl,
                    revocation_time: format_iso8601_time(rev_time),
                }
            }
            Some((rev_time, reason)) => RevocationStatus::Revoked {
                source: RevocationSource::Crl,
                revocation_time: format_iso8601_time(rev_time),
                reason,
            },
            None => RevocationStatus::Good {
                source: RevocationSource::Crl,
                this_update: Some(format_iso8601_time(effective_this_update)),
                next_update: effective_next_update.map(format_iso8601_time),
            },
        };

        results.push((
            at_time,
            RevocationDetails {
                status,
                produced_at: Some(effective_this_update),
                this_update: Some(effective_this_update),
                next_update: effective_next_update,
                archive_cutoff: None,
                expired_certs_on_crl: crl_exts.expired_certs_on_crl,
                crl_number: crl_exts.crl_number.clone(),
                is_delta_crl: false,
                is_indirect_crl,
                responder_has_ocsp_nocheck: false,
                cert_hash_matched: None,
                nonce_matched: None,
                responder_cert_der: Some(crl_signer_der.clone()),
            },
        ));
    }
    results
}

/// Cryptographically verify a DER-encoded RFC 6960 `OCSPResponse` against `issuer_der`
/// (supporting direct issuer signing and delegated `id-kp-OCSPSigning` responders)
/// and determine the revocation status of `cert_der` at `at_time`.
pub fn verify_ocsp_response(
    ocsp_response_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
) -> RevocationStatus {
    verify_ocsp_response_detailed(
        ocsp_response_der,
        cert_der,
        issuer_der,
        at_time,
        &RevocationCheckOptions::default(),
    )
    .status
}

/// Detailed RFC 6960 OCSP verification supporting multi-hop responder chains, TSL `OCSP/QC`
/// anchors, `producedAt`, `id-pkix-ocsp-nocheck` + responder revocation checking, `Nonce`,
/// `CertHash` (`1.3.36.8.3.13`), `ArchiveCutoff`, and `OnHold` (`certificateHold`).
pub fn verify_ocsp_response_detailed(
    ocsp_response_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
    options: &RevocationCheckOptions,
) -> RevocationDetails {
    verify_ocsp_inner(ocsp_response_der, cert_der, issuer_der, at_time, options, 0)
}

fn verify_ocsp_inner(
    ocsp_response_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
    options: &RevocationCheckOptions,
    recursion_depth: u8,
) -> RevocationDetails {
    if ocsp_response_der.is_empty()
        || ocsp_response_der.len() > MAX_OCSP_BYTES
        || cert_der.len() > MAX_CERTIFICATE_BYTES
        || issuer_der.len() > MAX_CERTIFICATE_BYTES
    {
        return RevocationDetails::invalid();
    }
    let (Ok(cert), Ok(issuer)) = (
        Certificate::from_der(cert_der),
        Certificate::from_der(issuer_der),
    ) else {
        return RevocationDetails::invalid();
    };

    let Ok(basic_der) = extract_basic_ocsp_bytes(ocsp_response_der) else {
        return RevocationDetails::invalid();
    };
    let Ok(basic) = parse_basic_ocsp(&basic_der) else {
        return RevocationDetails::invalid();
    };
    let Ok(resp_data) = parse_response_data(&basic.tbs_raw) else {
        return RevocationDetails::invalid();
    };

    // Check optional OCSP Nonce (`1.3.6.1.5.5.7.48.1.2`) if caller expects one.
    let nonce_matched = if let Some(expected) = &options.expected_nonce {
        let matched = resp_data
            .nonce
            .as_deref()
            .is_some_and(|actual| actual == expected.as_slice());
        if !matched {
            let mut d = RevocationDetails::invalid();
            d.nonce_matched = Some(false);
            return d;
        }
        Some(true)
    } else {
        resp_data.nonce.as_ref().map(|_| true)
    };

    // Resolve signing responder certificate:
    // 1. Direct issuer signing.
    // 2. Delegated `id-kp-OCSPSigning` responder signed directly by `issuer`, or
    //    multi-hop chaining to `issuer` / `options.trust_anchors` (including TSL OCSP/QC).
    let responder_check_time = resp_data.produced_at;
    let (responder_cert, responder_der, is_delegated, responder_issuer_der) =
        if responder_matches_cert(&resp_data.responder_id, &issuer) {
            (issuer.clone(), issuer_der.to_vec(), false, None)
        } else {
            let mut seen_candidates: std::collections::HashSet<Vec<u8>> =
                std::collections::HashSet::new();
            let mut candidate_certs: Vec<(Vec<u8>, Certificate)> = Vec::new();
            let mut all_intermediates: Vec<Vec<u8>> = Vec::new();
            for (raw, c) in &basic.embedded_certs {
                if seen_candidates.insert(raw.clone()) {
                    all_intermediates.push(raw.clone());
                    candidate_certs.push((raw.clone(), c.clone()));
                }
            }
            for raw in &options.extra_certs_der {
                if let Ok(c) = Certificate::from_der(raw) {
                    if seen_candidates.insert(raw.clone()) {
                        all_intermediates.push(raw.clone());
                        candidate_certs.push((raw.clone(), c));
                    }
                }
            }
            all_intermediates.push(issuer_der.to_vec());

            for anchor in &options.trust_anchors {
                if let Ok(c) = Certificate::from_der(&anchor.certificate_der) {
                    if seen_candidates.insert(anchor.certificate_der.clone()) {
                        candidate_certs.push((anchor.certificate_der.clone(), c));
                    }
                }
            }
            // Query pre-parsed TrustAnchorPool in O(1) for ByName or zero-reparse scan for ByKey
            // without cloning thousands of non-matching TSL anchors into `all_intermediates`.
            if let Some(pool) = options.trust_anchor_pool.as_deref() {
                match &resp_data.responder_id {
                    ResponderId::ByName(name) => {
                        if let Ok(name_der) = name.to_der() {
                            for (anchor, cert) in pool.find_by_subject_der(&name_der) {
                                if seen_candidates.insert(anchor.certificate_der.clone()) {
                                    candidate_certs
                                        .push((anchor.certificate_der.clone(), cert.clone()));
                                }
                            }
                        }
                    }
                    ResponderId::ByKey(_) => {
                        for (anchor, cert) in pool.iter_parsed() {
                            if responder_matches_cert(&resp_data.responder_id, cert)
                                && seen_candidates.insert(anchor.certificate_der.clone())
                            {
                                candidate_certs
                                    .push((anchor.certificate_der.clone(), cert.clone()));
                            }
                        }
                    }
                }
            }

            // Lazily build/merge the delegated responder anchor pool only if direct link
            // verification against `issuer` fails.
            let mut responder_pool: Option<TrustAnchorPool> = None;

            let found = candidate_certs.into_iter().find_map(|(raw, cand)| {
                if !responder_matches_cert(&resp_data.responder_id, &cand) {
                    return None;
                }
                if !is_valid_at(&cand, at_time) && !is_valid_at(&cand, responder_check_time) {
                    return None;
                }
                // Direct TSL OCSP/QC pinned anchor may omit EKU in rare legacy profiles,
                // otherwise delegated responders must carry id-kp-OCSPSigning.
                let is_pinned_anchor = options
                    .trust_anchor_pool
                    .as_deref()
                    .is_some_and(|pool| pool.contains_cert_der(&raw))
                    || options
                        .trust_anchors
                        .iter()
                        .any(|a| a.certificate_der == raw);
                if !is_pinned_anchor && !has_ocsp_signing_eku(&cand) {
                    return None;
                }
                if verify_cert_link(&cand, &issuer).is_ok() {
                    return Some((cand, raw, true, Some(issuer_der.to_vec())));
                }
                let pool = responder_pool.get_or_insert_with(|| {
                    let mut p = match options.trust_anchor_pool.as_deref() {
                        Some(existing) => {
                            let mut cloned = existing.clone();
                            if !options.trust_anchors.is_empty() {
                                cloned.extend(options.trust_anchors.iter().cloned());
                            }
                            cloned
                        }
                        None => TrustAnchorPool::from_anchors(&options.trust_anchors),
                    };
                    if let Some(iss_anchor) = TrustAnchor::from_der(issuer_der.to_vec()) {
                        p.extend(std::iter::once(iss_anchor));
                    }
                    p
                });
                let chain = verify_certificate_chain_with_pool(
                    &raw,
                    &all_intermediates,
                    pool,
                    responder_check_time,
                    ValidationModel::Shell,
                );
                if matches!(chain.status, ChainStatus::Trusted { .. }) {
                    return Some((cand, raw, true, chain.issuer_der));
                }
                None
            });
            let Some(matched) = found else {
                return RevocationDetails::invalid();
            };
            matched
        };

    if verify_x509_signature(
        &responder_cert,
        &basic.sig_alg,
        &basic.tbs_raw,
        &basic.sig_bytes,
    )
    .is_err()
    {
        return RevocationDetails::invalid();
    }

    let responder_has_ocsp_nocheck = has_ocsp_nocheck(&responder_cert);

    // If delegated responder lacks `id-pkix-ocsp-nocheck`, check its own revocation when
    // revocation artifacts are supplied (bounded to recursion depth 1).
    if is_delegated
        && !responder_has_ocsp_nocheck
        && recursion_depth == 0
        && (!options.responder_ocsps_der.is_empty() || !options.responder_crls_der.is_empty())
    {
        if let Some(resp_iss_der) = responder_issuer_der.as_deref() {
            let mut revoked_responder = false;
            for r_ocsp in &options.responder_ocsps_der {
                let st = verify_ocsp_inner(
                    r_ocsp,
                    &responder_der,
                    resp_iss_der,
                    responder_check_time,
                    options,
                    1,
                )
                .status;
                if matches!(
                    st,
                    RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. }
                ) {
                    revoked_responder = true;
                    break;
                }
            }
            if !revoked_responder {
                for r_crl in &options.responder_crls_der {
                    let st = verify_crl(r_crl, &responder_der, resp_iss_der, responder_check_time);
                    if matches!(
                        st,
                        RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. }
                    ) {
                        revoked_responder = true;
                        break;
                    }
                }
            }
            if revoked_responder {
                return RevocationDetails::invalid();
            }
        }
    }

    let Ok(issuer_name_der) = issuer.tbs_certificate.subject.to_der() else {
        return RevocationDetails::invalid();
    };
    let Some(issuer_key_bytes) = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
    else {
        return RevocationDetails::invalid();
    };

    for sr in resp_data.single_responses {
        if !cert_id_matches(
            &sr.cert_id,
            &issuer_name_der,
            issuer_key_bytes,
            &cert.tbs_certificate.serial_number,
        ) {
            continue;
        }
        // RFC 6960 §4.2.2.1: producedAt should not precede thisUpdate beyond clock skew.
        if resp_data.produced_at + CLOCK_SKEW < sr.this_update {
            return RevocationDetails::invalid();
        }
        if at_time + CLOCK_SKEW < sr.this_update {
            return RevocationDetails::invalid();
        }
        if let Some(next_up) = sr.next_update {
            if at_time > next_up + CLOCK_SKEW {
                return RevocationDetails::invalid();
            }
        }

        // Common PKI `CertHash` (`1.3.36.8.3.13`) verification if present or required.
        let cert_hash_matched = match &sr.cert_hash {
            Some((hash_oid, expected_hash)) => {
                let matched = oid_to_digest(*hash_oid)
                    .is_some_and(|alg| alg.digest(cert_der) == *expected_hash);
                if !matched {
                    let mut d = RevocationDetails::invalid();
                    d.cert_hash_matched = Some(false);
                    return d;
                }
                Some(true)
            }
            None if options.require_cert_hash => {
                let mut d = RevocationDetails::invalid();
                d.cert_hash_matched = Some(false);
                return d;
            }
            None => None,
        };

        let status = match sr.status {
            ParsedOcspCertStatus::Good => RevocationStatus::Good {
                source: RevocationSource::Ocsp,
                this_update: Some(format_iso8601_time(sr.this_update)),
                next_update: sr.next_update.map(format_iso8601_time),
            },
            ParsedOcspCertStatus::Revoked {
                revocation_time,
                reason,
            } if reason.as_deref() == Some("certificateHold") => RevocationStatus::OnHold {
                source: RevocationSource::Ocsp,
                revocation_time: format_iso8601_time(revocation_time),
            },
            ParsedOcspCertStatus::Revoked {
                revocation_time,
                reason,
            } => RevocationStatus::Revoked {
                source: RevocationSource::Ocsp,
                revocation_time: format_iso8601_time(revocation_time),
                reason,
            },
            ParsedOcspCertStatus::Unknown => RevocationStatus::Unknown,
        };
        return RevocationDetails {
            status,
            produced_at: Some(resp_data.produced_at),
            this_update: Some(sr.this_update),
            next_update: sr.next_update,
            archive_cutoff: sr.archive_cutoff,
            expired_certs_on_crl: None,
            crl_number: None,
            is_delta_crl: false,
            is_indirect_crl: false,
            responder_has_ocsp_nocheck,
            cert_hash_matched,
            nonce_matched,
            responder_cert_der: Some(responder_der),
        };
    }

    let mut unknown = RevocationDetails::invalid();
    unknown.status = RevocationStatus::Unknown;
    unknown.produced_at = Some(resp_data.produced_at);
    unknown.responder_has_ocsp_nocheck = responder_has_ocsp_nocheck;
    unknown.nonce_matched = nonce_matched;
    unknown.responder_cert_der = Some(responder_der);
    unknown
}

// ---------------------------------------------------------------------------
// CRL Extension & Entry Parsing Helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ParsedIdp {
    only_contains_user_certs: bool,
    only_contains_ca_certs: bool,
    indirect_crl: bool,
    only_contains_attribute_certs: bool,
}

#[derive(Default)]
struct ParsedCrlExtensions {
    crl_number: Option<Vec<u8>>,
    delta_crl_indicator: Option<Vec<u8>>,
    aki_key_id: Option<Vec<u8>>,
    idp: Option<ParsedIdp>,
    expired_certs_on_crl: Option<SystemTime>,
}

fn parse_crl_extensions(crl: &CertificateList) -> Result<ParsedCrlExtensions, ()> {
    let mut out = ParsedCrlExtensions::default();
    let Some(exts) = &crl.tbs_cert_list.crl_extensions else {
        return Ok(out);
    };
    for ext in exts {
        if ext.extn_id == OID_CRL_NUMBER {
            let int_any = Any::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
            if int_any.tag() != Tag::Integer {
                return Err(());
            }
            out.crl_number = Some(int_any.value().to_vec());
        } else if ext.extn_id == OID_DELTA_CRL_INDICATOR {
            let int_any = Any::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
            if int_any.tag() != Tag::Integer {
                return Err(());
            }
            out.delta_crl_indicator = Some(int_any.value().to_vec());
        } else if ext.extn_id == OID_AKI {
            let aki =
                AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
            out.aki_key_id = aki.key_identifier.map(|id| id.as_bytes().to_vec());
        } else if ext.extn_id == OID_ISSUING_DIST_POINT {
            out.idp = Some(parse_issuing_dist_point(ext.extn_value.as_bytes())?);
        } else if ext.extn_id == OID_EXPIRED_CERTS_ON_CRL {
            let gt = GeneralizedTime::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
            out.expired_certs_on_crl = Some(gt.to_system_time());
        } else if ext.extn_id == OID_FRESHEST_CRL || ext.extn_id == OID_AIA {
            // Recognized informational CRL extensions.
        } else if ext.critical {
            // RFC 5280 §5.2: fail closed on unrecognized critical CRL extensions.
            return Err(());
        }
    }
    Ok(out)
}

fn parse_issuing_dist_point(der_bytes: &[u8]) -> Result<ParsedIdp, ()> {
    let seq = Any::from_der(der_bytes).map_err(|_| ())?;
    if seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(seq.value()).map_err(|_| ())?;
    let mut idp = ParsedIdp::default();
    while !reader.is_finished() {
        let field = Any::decode(&mut reader).map_err(|_| ())?;
        if let Tag::ContextSpecific {
            number,
            constructed: false,
        } = field.tag()
        {
            let flag = field.value() == [0xFF];
            match number.value() {
                1 => idp.only_contains_user_certs = flag,
                2 => idp.only_contains_ca_certs = flag,
                4 => idp.indirect_crl = flag,
                5 => idp.only_contains_attribute_certs = flag,
                _ => {}
            }
        }
    }
    Ok(idp)
}

fn find_indirect_crl_signer(
    crl: &CertificateList,
    options: &RevocationCheckOptions,
) -> Option<(Certificate, Vec<u8>)> {
    let mut seen: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    for raw in &options.trusted_crl_issuers_der {
        if !seen.insert(raw.as_slice()) {
            continue;
        }
        if let Ok(cert) = Certificate::from_der(raw) {
            if cert.tbs_certificate.subject == crl.tbs_cert_list.issuer
                && issuer_allows_crl_sign(&cert)
            {
                return Some((cert, raw.clone()));
            }
        }
    }
    for anchor in &options.trust_anchors {
        if !seen.insert(anchor.certificate_der.as_slice()) {
            continue;
        }
        if let Ok(cert) = Certificate::from_der(&anchor.certificate_der) {
            if cert.tbs_certificate.subject == crl.tbs_cert_list.issuer
                && issuer_allows_crl_sign(&cert)
            {
                return Some((cert, anchor.certificate_der.clone()));
            }
        }
    }
    if let Some(pool) = options.trust_anchor_pool.as_deref() {
        if let Ok(issuer_der) = crl.tbs_cert_list.issuer.to_der() {
            for (anchor, cert) in pool.find_by_subject_der(&issuer_der) {
                if seen.insert(anchor.certificate_der.as_slice()) && issuer_allows_crl_sign(cert) {
                    return Some((cert.clone(), anchor.certificate_der.clone()));
                }
            }
        }
    }
    None
}

fn find_crl_entry(
    crl: &CertificateList,
    target_serial: &SerialNumber,
    target_issuer_dn: &Name,
    is_indirect_crl: bool,
) -> Result<Option<(SystemTime, Option<String>)>, ()> {
    let Some(entries) = &crl.tbs_cert_list.revoked_certificates else {
        return Ok(None);
    };
    let mut current_entry_issuer = crl.tbs_cert_list.issuer.clone();
    for entry in entries {
        let mut reason = None;
        if let Some(exts) = &entry.crl_entry_extensions {
            for ext in exts {
                if ext.extn_id == OID_CRL_REASON {
                    reason = parse_crl_reason(ext.extn_value.as_bytes());
                } else if ext.extn_id == OID_CERTIFICATE_ISSUER {
                    if let Some(dn) = parse_certificate_issuer_dn(ext.extn_value.as_bytes()) {
                        current_entry_issuer = dn;
                    } else if ext.critical {
                        return Err(());
                    }
                } else if ext.extn_id == OID_INVALIDITY_DATE {
                    // Recognized entry extension.
                } else if ext.critical {
                    // RFC 5280 §5.3: reject unrecognized critical CRL entry extensions.
                    return Err(());
                }
            }
        }
        let issuer_matches = !is_indirect_crl || &current_entry_issuer == target_issuer_dn;
        if issuer_matches && &entry.serial_number == target_serial {
            return Ok(Some((entry.revocation_date.to_system_time(), reason)));
        }
    }
    Ok(None)
}

fn parse_certificate_issuer_dn(der_bytes: &[u8]) -> Option<Name> {
    let seq = Any::from_der(der_bytes).ok()?;
    if seq.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(seq.value()).ok()?;
    while !reader.is_finished() {
        let gn = Any::decode(&mut reader).ok()?;
        if gn.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N4,
                constructed: true,
            })
        {
            return Name::from_der(gn.value()).ok();
        }
    }
    None
}

fn cmp_be_uint(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    fn trim(s: &[u8]) -> &[u8] {
        let idx = s.iter().position(|&b| b != 0).unwrap_or(s.len());
        &s[idx..]
    }
    let a = trim(a);
    let b = trim(b);
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn cert_is_ca(cert: &Certificate) -> bool {
    cert.tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == OID_BASIC_CONSTRAINTS))
        .and_then(|e| BasicConstraints::from_der(e.extn_value.as_bytes()).ok())
        .is_some_and(|bc| bc.ca)
}

fn issuer_allows_crl_sign(issuer: &Certificate) -> bool {
    let Some(exts) = &issuer.tbs_certificate.extensions else {
        return true;
    };
    for ext in exts {
        if ext.extn_id == OID_KEY_USAGE {
            let Ok(ku) = KeyUsage::from_der(ext.extn_value.as_bytes()) else {
                return false;
            };
            return ku.0.contains(KeyUsages::CRLSign);
        }
    }
    true
}

fn has_ocsp_signing_eku(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return false;
    };
    exts.iter()
        .find(|e| e.extn_id == OID_EKU)
        .and_then(|e| ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).ok())
        .is_some_and(|eku| eku.0.contains(&ID_KP_OCSP_SIGNING))
}

fn has_ocsp_nocheck(cert: &Certificate) -> bool {
    cert.tbs_certificate
        .extensions
        .as_ref()
        .is_some_and(|exts| exts.iter().any(|e| e.extn_id == ID_PKIX_OCSP_NOCHECK))
}

// ---------------------------------------------------------------------------
// OCSP ASN.1 Parsing Helpers
// ---------------------------------------------------------------------------

fn extract_basic_ocsp_bytes(der_bytes: &[u8]) -> Result<Vec<u8>, ()> {
    let outer = Any::from_der(der_bytes).map_err(|_| ())?;
    if outer.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(outer.value()).map_err(|_| ())?;
    let status = Any::decode(&mut reader).map_err(|_| ())?;
    if status.tag() != Tag::Enumerated || status.value() != [0] {
        return Err(());
    }
    let tagged = Any::decode(&mut reader).map_err(|_| ())?;
    if tagged.tag()
        != (Tag::ContextSpecific {
            number: der::TagNumber::N0,
            constructed: true,
        })
    {
        return Err(());
    }
    let resp_bytes_seq = Any::from_der(tagged.value()).map_err(|_| ())?;
    if resp_bytes_seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut inner = SliceReader::new(resp_bytes_seq.value()).map_err(|_| ())?;
    let oid = ObjectIdentifier::decode(&mut inner).map_err(|_| ())?;
    if oid != ID_PKIX_OCSP_BASIC {
        return Err(());
    }
    let octets = OctetString::decode(&mut inner).map_err(|_| ())?;
    Ok(octets.as_bytes().to_vec())
}

struct ParsedBasicOcsp {
    tbs_raw: Vec<u8>,
    sig_alg: AlgorithmIdentifierOwned,
    sig_bytes: Vec<u8>,
    embedded_certs: Vec<(Vec<u8>, Certificate)>,
}

fn parse_basic_ocsp(basic_der: &[u8]) -> Result<ParsedBasicOcsp, ()> {
    let outer = Any::from_der(basic_der).map_err(|_| ())?;
    if outer.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(outer.value()).map_err(|_| ())?;
    let tbs_any = Any::decode(&mut reader).map_err(|_| ())?;
    if tbs_any.tag() != Tag::Sequence {
        return Err(());
    }
    let tbs_raw = tbs_any.to_der().map_err(|_| ())?;
    let sig_alg = AlgorithmIdentifierOwned::decode(&mut reader).map_err(|_| ())?;
    let sig_bits = BitString::decode(&mut reader).map_err(|_| ())?;
    let sig_bytes = sig_bits.as_bytes().ok_or(())?.to_vec();

    let mut certs = Vec::new();
    if !reader.is_finished() {
        let tagged = Any::decode(&mut reader).map_err(|_| ())?;
        if tagged.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N0,
                constructed: true,
            })
        {
            let seq = Any::from_der(tagged.value()).map_err(|_| ())?;
            if seq.tag() != Tag::Sequence {
                return Err(());
            }
            let mut cert_reader = SliceReader::new(seq.value()).map_err(|_| ())?;
            while !cert_reader.is_finished() && certs.len() < 16 {
                let cert_any = Any::decode(&mut cert_reader).map_err(|_| ())?;
                let raw = cert_any.to_der().map_err(|_| ())?;
                let c = Certificate::from_der(&raw).map_err(|_| ())?;
                certs.push((raw, c));
            }
        }
    }
    Ok(ParsedBasicOcsp {
        tbs_raw,
        sig_alg,
        sig_bytes,
        embedded_certs: certs,
    })
}

enum ResponderId {
    ByName(Name),
    ByKey(Vec<u8>),
}

enum ParsedOcspCertStatus {
    Good,
    Revoked {
        revocation_time: SystemTime,
        reason: Option<String>,
    },
    Unknown,
}

struct ParsedSingleResponse {
    cert_id: CertId,
    status: ParsedOcspCertStatus,
    this_update: SystemTime,
    next_update: Option<SystemTime>,
    archive_cutoff: Option<SystemTime>,
    cert_hash: Option<(ObjectIdentifier, Vec<u8>)>,
}

struct ParsedResponseData {
    responder_id: ResponderId,
    produced_at: SystemTime,
    single_responses: Vec<ParsedSingleResponse>,
    nonce: Option<Vec<u8>>,
}

fn parse_response_data(tbs_raw: &[u8]) -> Result<ParsedResponseData, ()> {
    let outer = Any::from_der(tbs_raw).map_err(|_| ())?;
    if outer.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(outer.value()).map_err(|_| ())?;

    // Optional version [0] EXPLICIT Version DEFAULT v1
    let mut next = Any::decode(&mut reader).map_err(|_| ())?;
    if next.tag()
        == (Tag::ContextSpecific {
            number: der::TagNumber::N0,
            constructed: true,
        })
    {
        next = Any::decode(&mut reader).map_err(|_| ())?;
    }

    // responderID: [1] EXPLICIT Name | [2] EXPLICIT KeyHash (OCTET STRING)
    let responder_id = match next.tag() {
        Tag::ContextSpecific {
            number,
            constructed: true,
        } if number.value() == 1 => {
            ResponderId::ByName(Name::from_der(next.value()).map_err(|_| ())?)
        }
        Tag::ContextSpecific {
            number,
            constructed: true,
        } if number.value() == 2 => {
            let oct = OctetString::from_der(next.value()).map_err(|_| ())?;
            ResponderId::ByKey(oct.as_bytes().to_vec())
        }
        _ => return Err(()),
    };

    // producedAt GeneralizedTime
    let produced_at = GeneralizedTime::decode(&mut reader)
        .map_err(|_| ())?
        .to_system_time();

    // responses SEQUENCE OF SingleResponse
    let responses_seq = Any::decode(&mut reader).map_err(|_| ())?;
    if responses_seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut sr_reader = SliceReader::new(responses_seq.value()).map_err(|_| ())?;
    let mut single_responses = Vec::new();
    while !sr_reader.is_finished() && single_responses.len() < 64 {
        let sr_any = Any::decode(&mut sr_reader).map_err(|_| ())?;
        if sr_any.tag() != Tag::Sequence {
            return Err(());
        }
        single_responses.push(parse_single_response(sr_any.value())?);
    }

    // Optional responseExtensions [1] EXPLICIT Extensions
    let mut nonce = None;
    if !reader.is_finished() {
        let ext_tagged = Any::decode(&mut reader).map_err(|_| ())?;
        if ext_tagged.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N1,
                constructed: true,
            })
        {
            if let Ok(exts) = parse_der_extensions(ext_tagged.value()) {
                for (oid, _crit, val) in exts {
                    if oid == ID_PKIX_OCSP_NONCE {
                        // RFC 6960 / RFC 8954: extnValue wraps OCTET STRING (or raw bytes in older responders).
                        nonce = OctetString::from_der(&val)
                            .map(|o| o.as_bytes().to_vec())
                            .ok()
                            .or(Some(val));
                    }
                }
            }
        }
    }

    Ok(ParsedResponseData {
        responder_id,
        produced_at,
        single_responses,
        nonce,
    })
}

fn parse_single_response(body: &[u8]) -> Result<ParsedSingleResponse, ()> {
    let mut reader = SliceReader::new(body).map_err(|_| ())?;
    let cert_id = CertId::decode(&mut reader).map_err(|_| ())?;
    let status_any = Any::decode(&mut reader).map_err(|_| ())?;
    let status = match status_any.tag() {
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number.value() == 0 => ParsedOcspCertStatus::Good,
        Tag::ContextSpecific {
            number,
            constructed: true,
        } if number.value() == 1 => {
            let mut rev_reader = SliceReader::new(status_any.value()).map_err(|_| ())?;
            let rev_time = GeneralizedTime::decode(&mut rev_reader)
                .map_err(|_| ())?
                .to_system_time();
            let reason = if !rev_reader.is_finished() {
                let r_any = Any::decode(&mut rev_reader).map_err(|_| ())?;
                if r_any.tag()
                    == (Tag::ContextSpecific {
                        number: der::TagNumber::N0,
                        constructed: true,
                    })
                {
                    parse_crl_reason(r_any.value())
                } else {
                    None
                }
            } else {
                None
            };
            ParsedOcspCertStatus::Revoked {
                revocation_time: rev_time,
                reason,
            }
        }
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number.value() == 2 => ParsedOcspCertStatus::Unknown,
        _ => return Err(()),
    };
    let this_update = GeneralizedTime::decode(&mut reader)
        .map_err(|_| ())?
        .to_system_time();
    let mut next_update = None;
    let mut archive_cutoff = None;
    let mut cert_hash = None;
    while !reader.is_finished() {
        let opt = Any::decode(&mut reader).map_err(|_| ())?;
        match opt.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                next_update = Some(
                    GeneralizedTime::from_der(opt.value())
                        .map_err(|_| ())?
                        .to_system_time(),
                );
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                if let Ok(exts) = parse_der_extensions(opt.value()) {
                    for (oid, _crit, val) in exts {
                        if oid == ID_PKIX_OCSP_ARCHIVE_CUTOFF {
                            if let Ok(gt) = GeneralizedTime::from_der(&val) {
                                archive_cutoff = Some(gt.to_system_time());
                            }
                        } else if oid == ID_ISISMTT_AT_CERT_HASH {
                            cert_hash = parse_cert_hash(&val);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ParsedSingleResponse {
        cert_id,
        status,
        this_update,
        next_update,
        archive_cutoff,
        cert_hash,
    })
}

fn parse_der_extensions(seq_der: &[u8]) -> Result<Vec<(ObjectIdentifier, bool, Vec<u8>)>, ()> {
    let seq = Any::from_der(seq_der).map_err(|_| ())?;
    if seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(seq.value()).map_err(|_| ())?;
    let mut out = Vec::new();
    while !reader.is_finished() && out.len() < 64 {
        let ext = Any::decode(&mut reader).map_err(|_| ())?;
        if ext.tag() != Tag::Sequence {
            return Err(());
        }
        let mut inner = SliceReader::new(ext.value()).map_err(|_| ())?;
        let oid = ObjectIdentifier::decode(&mut inner).map_err(|_| ())?;
        let next = Any::decode(&mut inner).map_err(|_| ())?;
        let (critical, val) = if next.tag() == Tag::Boolean {
            let oct = OctetString::decode(&mut inner).map_err(|_| ())?;
            (next.value() == [0xFF], oct.as_bytes().to_vec())
        } else if next.tag() == Tag::OctetString {
            (false, next.value().to_vec())
        } else {
            return Err(());
        };
        out.push((oid, critical, val));
    }
    Ok(out)
}

/// Parse Common PKI `CertHash ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, certificateHash OCTET STRING }`.
fn parse_cert_hash(der_bytes: &[u8]) -> Option<(ObjectIdentifier, Vec<u8>)> {
    let seq = Any::from_der(der_bytes).ok()?;
    if seq.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(seq.value()).ok()?;
    let alg = AlgorithmIdentifierOwned::decode(&mut reader).ok()?;
    let hash = OctetString::decode(&mut reader).ok()?;
    Some((alg.oid, hash.as_bytes().to_vec()))
}

fn responder_matches_cert(id: &ResponderId, cert: &Certificate) -> bool {
    match id {
        ResponderId::ByName(name) => &cert.tbs_certificate.subject == name,
        ResponderId::ByKey(key_hash) => cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .as_bytes()
            .is_some_and(|key| Sha1::digest(key).as_slice() == key_hash.as_slice()),
    }
}

fn cert_id_matches(
    cert_id: &CertId,
    issuer_name_der: &[u8],
    issuer_key_bytes: &[u8],
    target_serial: &SerialNumber,
) -> bool {
    if &cert_id.serial_number != target_serial {
        return false;
    }
    let Some(alg) = oid_to_digest(cert_id.hash_algorithm.oid) else {
        return false;
    };
    let expected_name_hash = alg.digest(issuer_name_der);
    let expected_key_hash = alg.digest(issuer_key_bytes);
    cert_id.issuer_name_hash.as_bytes() == expected_name_hash.as_slice()
        && cert_id.issuer_key_hash.as_bytes() == expected_key_hash.as_slice()
}

/// Lightweight pre-cache inspection of a DER RFC 6960 `OCSPResponse`.
///
/// Returns `Some(earliest_next_update)` **only** when the outer `responseStatus` is
/// `successful (0)` and a well-formed `BasicOCSPResponse` with at least one non-`Unknown`
/// `SingleResponse` is present (rejecting `tryLater`, `internalError`, `malformedRequest`,
/// transient `unknown` replies, or garbage HTTP 200 payloads so they never poison a cache).
pub fn peek_ocsp_cache_next_update(ocsp_der: &[u8]) -> Option<Option<SystemTime>> {
    if ocsp_der.is_empty() || ocsp_der.len() > MAX_OCSP_BYTES {
        return None;
    }
    let basic_der = extract_basic_ocsp_bytes(ocsp_der).ok()?;
    let basic = parse_basic_ocsp(&basic_der).ok()?;
    let resp_data = parse_response_data(&basic.tbs_raw).ok()?;
    if resp_data.single_responses.is_empty() {
        return None;
    }
    let mut earliest: Option<SystemTime> = None;
    for sr in &resp_data.single_responses {
        if matches!(sr.status, ParsedOcspCertStatus::Unknown) {
            return None;
        }
        if let Some(nu) = sr.next_update {
            earliest = Some(match earliest {
                Some(prev) => prev.min(nu),
                None => nu,
            });
        }
    }
    Some(earliest)
}

/// Lightweight O(1) pre-cache inspection of a DER RFC 5280 `CertificateList` (CRL).
///
/// Validates outer `CertificateList` framing and extracts `tbsCertList.nextUpdate`
/// without decoding the `revokedCertificates` list. Returns `Some(next_update)` on
/// structurally valid CRL DER, or `None` on malformed/garbage payloads.
pub fn peek_crl_cache_next_update(crl_der: &[u8]) -> Option<Option<SystemTime>> {
    peek_crl_outer_header(crl_der).map(|(_, next_update)| next_update)
}

/// Strict O(1) RFC 5280 `CertificateList` outer & `TBSCertList` header parser shared by
/// [`peek_crl_cache_next_update`] and `crypto_policy::check_crl_crypto`.
///
/// Validates `MAX_CRL_BYTES`, strict `BIT STRING` encoding for `signatureValue`,
/// `signature` `AlgorithmIdentifier`, `issuer` `Name`, and `thisUpdate` `Time` (rejecting
/// X.509 certificates, empty `tbsCertList`, and malformed `BIT STRING`s) without decoding
/// `revokedCertificates`.
pub(crate) fn peek_crl_outer_header(
    crl_der: &[u8],
) -> Option<(AlgorithmIdentifierOwned, Option<SystemTime>)> {
    if crl_der.is_empty() || crl_der.len() > MAX_CRL_BYTES {
        return None;
    }
    let mut outer = SliceReader::new(crl_der).ok()?;
    let parsed = outer
        .sequence(|seq| {
            let tbs = AnyRef::decode(seq)?;
            if tbs.tag() != Tag::Sequence {
                return Err(der::Error::new(
                    der::ErrorKind::TagUnexpected {
                        expected: Some(Tag::Sequence),
                        actual: tbs.tag(),
                    },
                    seq.position(),
                ));
            }
            let sig_alg = AlgorithmIdentifierOwned::decode(seq)?;
            let _sig_val = der::asn1::BitStringRef::decode(seq)?;
            if !seq.is_finished() {
                return Err(der::Error::new(
                    der::ErrorKind::TrailingData {
                        decoded: seq.position(),
                        remaining: seq.remaining_len(),
                    },
                    seq.position(),
                ));
            }
            let mut tr = SliceReader::new(tbs.value())?;
            let mut is_v2 = false;
            if tr.peek_tag()? == Tag::Integer {
                // RFC 5280 §5.1.2.1: optional version must be v2(1).
                let ver = AnyRef::decode(&mut tr)?;
                if ver.value() != [1] {
                    return Err(der::Error::new(
                        der::ErrorKind::Value { tag: Tag::Integer },
                        tr.position(),
                    ));
                }
                is_v2 = true;
            }
            // Both v1 and v2 CRLs carry a full RFC 5280 `AlgorithmIdentifier` here.
            let _tbs_sig = AlgorithmIdentifierOwned::decode(&mut tr)?;
            let issuer = AnyRef::decode(&mut tr)?;
            if issuer.tag() != Tag::Sequence {
                return Err(der::Error::new(
                    der::ErrorKind::TagUnexpected {
                        expected: Some(Tag::Sequence),
                        actual: issuer.tag(),
                    },
                    tr.position(),
                ));
            }
            let _this_update = x509_cert::time::Time::decode(&mut tr)?;
            let nu = if let Ok(tag) = tr.peek_tag() {
                if tag == Tag::UtcTime || tag == Tag::GeneralizedTime {
                    Some(x509_cert::time::Time::decode(&mut tr)?.to_system_time())
                } else {
                    None
                }
            } else {
                None
            };
            // O(1) structural tail check: skip optional `revokedCertificates` (SEQUENCE)
            // and v2-only `crlExtensions` ([0] EXPLICIT) without descending, then require EOF.
            if let Ok(Tag::Sequence) = tr.peek_tag() {
                let _revoked = AnyRef::decode(&mut tr)?;
            }
            if is_v2 {
                if let Ok(Tag::ContextSpecific {
                    number: der::TagNumber::N0,
                    constructed: true,
                }) = tr.peek_tag()
                {
                    let _exts = AnyRef::decode(&mut tr)?;
                }
            }
            if !tr.is_finished() {
                return Err(der::Error::new(
                    der::ErrorKind::TrailingData {
                        decoded: tr.position(),
                        remaining: tr.remaining_len(),
                    },
                    tr.position(),
                ));
            }
            Ok((sig_alg, nu))
        })
        .ok()?;
    outer.is_finished().then_some(parsed)
}

fn parse_crl_reason(der_bytes: &[u8]) -> Option<String> {
    let any = Any::from_der(der_bytes).ok()?;
    if any.tag() != Tag::Enumerated || any.value().len() != 1 {
        return None;
    }
    let val = any.value()[0];
    let label = match val {
        0 => "unspecified",
        1 => "keyCompromise",
        2 => "cACompromise",
        3 => "affiliationChanged",
        4 => "superseded",
        5 => "cessationOfOperation",
        6 => "certificateHold",
        8 => "removeFromCRL",
        9 => "privilegeWithdrawn",
        10 => "aACompromise",
        _ => return None,
    };
    Some(label.to_owned())
}
