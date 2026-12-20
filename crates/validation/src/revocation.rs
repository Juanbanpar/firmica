//! Offline RFC 6960 OCSP and RFC 5280 CRL cryptographic verification and OCSP request encoding.
//!
//! Performs zero network I/O; combine with `firmica_net::revocation` for
//! explicit-consent online revocation fetching.

use crate::{
    chain::{is_valid_at, verify_cert_link, verify_x509_signature},
    time::format_iso8601_time,
};
use der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString},
    Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use firmica_signing::{limits::MAX_CERTIFICATE_BYTES, DigestAlgorithm};
use sha1::{Digest as _, Sha1};
use std::time::{Duration, SystemTime};
use x509_cert::{
    crl::CertificateList,
    ext::pkix::{ExtendedKeyUsage, KeyUsage, KeyUsages},
    name::Name,
    serial_number::SerialNumber,
    spki::AlgorithmIdentifierOwned,
    Certificate,
};

const MAX_OCSP_BYTES: usize = 256 * 1024;
const MAX_CRL_BYTES: usize = 8 * 1024 * 1024;
const CLOCK_SKEW: Duration = Duration::from_secs(5 * 60);

const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const ID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
const OID_CRL_REASON: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.21");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const SHA1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

/// Revocation evidence mechanism that produced a [`RevocationStatus`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationSource {
    /// RFC 6960 Online Certificate Status Protocol (`BasicOCSPResponse`).
    Ocsp,
    /// RFC 5280 Certificate Revocation List (`CertificateList`).
    Crl,
}

/// Cryptographically verified revocation check result.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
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
    /// Certificate is revoked according to a cryptographically verified response/CRL.
    Revoked {
        /// Whether evidence came from OCSP or a CRL.
        source: RevocationSource,
        /// Revocation timestamp in ISO-8601 UTC.
        revocation_time: String,
        /// Optional RFC 5280 CRLReason label (e.g. `"keyCompromise"`).
        reason: Option<String>,
    },
    /// Responder returned `unknown` for the target certificate.
    Unknown,
    /// Response or CRL was malformed, stale, mismatched, or failed signature verification.
    Invalid,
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

/// Build a DER-encoded RFC 6960 `OCSPRequest` using the specified SHA-2 [`DigestAlgorithm`]
/// for `CertID`.
pub fn build_ocsp_request(
    cert_der: &[u8],
    issuer_der: &[u8],
    hash_alg: DigestAlgorithm,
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
        DigestAlgorithm::Ripemd160 => ObjectIdentifier::new_unwrap("1.3.36.3.2.1"),
    };
    build_ocsp_request_with_hash(cert_der, issuer_der, oid, |bytes| hash_alg.digest(bytes))
}

/// Extract the outer `BasicOCSPResponse.signatureAlgorithm` for cryptographic policy checks.
pub(crate) fn extract_ocsp_signature_algorithm(
    ocsp_der: &[u8],
) -> Option<AlgorithmIdentifierOwned> {
    parse_basic_ocsp(ocsp_der).ok().map(|b| b.sig_alg)
}

/// Build a DER-encoded RFC 6960 `OCSPRequest` using SHA-1 `CertID` hashes (still required
/// by many RFC 6960 §4.1.1 / Spanish CA OCSP responders).
pub fn build_ocsp_request_sha1(
    cert_der: &[u8],
    issuer_der: &[u8],
) -> Result<Vec<u8>, RevocationError> {
    build_ocsp_request_with_hash(cert_der, issuer_der, SHA1_OID, |bytes| {
        Sha1::digest(bytes).to_vec()
    })
}

fn build_ocsp_request_with_hash(
    cert_der: &[u8],
    issuer_der: &[u8],
    hash_oid: ObjectIdentifier,
    hash_fn: impl Fn(&[u8]) -> Vec<u8>,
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

    let req = OcspRequest {
        tbs_request: TbsRequest {
            request_list: vec![SingleRequest { req_cert: cert_id }],
        },
    };
    req.to_der().map_err(|_| RevocationError::Encoding)
}

/// Cryptographically verify a DER-encoded RFC 5280 CRL (`CertificateList`) against
/// `issuer_der` and determine the revocation status of `cert_der` at `at_time`.
pub fn verify_crl(
    crl_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
) -> RevocationStatus {
    if crl_der.is_empty()
        || crl_der.len() > MAX_CRL_BYTES
        || cert_der.len() > MAX_CERTIFICATE_BYTES
        || issuer_der.len() > MAX_CERTIFICATE_BYTES
    {
        return RevocationStatus::Invalid;
    }
    let (Ok(crl), Ok(cert), Ok(issuer)) = (
        CertificateList::from_der(crl_der),
        Certificate::from_der(cert_der),
        Certificate::from_der(issuer_der),
    ) else {
        return RevocationStatus::Invalid;
    };

    if crl.tbs_cert_list.issuer != issuer.tbs_certificate.subject {
        return RevocationStatus::Invalid;
    }
    if !issuer_allows_crl_sign(&issuer) {
        return RevocationStatus::Invalid;
    }
    let Ok(tbs_der) = crl.tbs_cert_list.to_der() else {
        return RevocationStatus::Invalid;
    };
    let Some(sig_bytes) = crl.signature.as_bytes() else {
        return RevocationStatus::Invalid;
    };
    if verify_x509_signature(&issuer, &crl.signature_algorithm, &tbs_der, sig_bytes).is_err() {
        return RevocationStatus::Invalid;
    }

    let this_update = crl.tbs_cert_list.this_update.to_system_time();
    if at_time + CLOCK_SKEW < this_update {
        return RevocationStatus::Invalid;
    }
    let next_update_time = crl.tbs_cert_list.next_update.map(|t| t.to_system_time());
    if let Some(next_up) = next_update_time {
        if at_time > next_up + CLOCK_SKEW {
            return RevocationStatus::Invalid;
        }
    }

    if let Some(entries) = &crl.tbs_cert_list.revoked_certificates {
        for entry in entries {
            if entry.serial_number == cert.tbs_certificate.serial_number {
                let reason = entry.crl_entry_extensions.as_ref().and_then(|exts| {
                    exts.iter()
                        .find(|e| e.extn_id == OID_CRL_REASON)
                        .and_then(|e| parse_crl_reason(e.extn_value.as_bytes()))
                });
                return RevocationStatus::Revoked {
                    source: RevocationSource::Crl,
                    revocation_time: format_iso8601_time(entry.revocation_date.to_system_time()),
                    reason,
                };
            }
        }
    }

    RevocationStatus::Good {
        source: RevocationSource::Crl,
        this_update: Some(format_iso8601_time(this_update)),
        next_update: next_update_time.map(format_iso8601_time),
    }
}

/// Cryptographically verify a DER-encoded RFC 6960 `OCSPResponse` against `issuer_der`
/// (supporting both direct issuer signing and delegated `id-kp-OCSPSigning` responders)
/// and determine the revocation status of `cert_der` at `at_time`.
pub fn verify_ocsp_response(
    ocsp_response_der: &[u8],
    cert_der: &[u8],
    issuer_der: &[u8],
    at_time: SystemTime,
) -> RevocationStatus {
    if ocsp_response_der.is_empty()
        || ocsp_response_der.len() > MAX_OCSP_BYTES
        || cert_der.len() > MAX_CERTIFICATE_BYTES
        || issuer_der.len() > MAX_CERTIFICATE_BYTES
    {
        return RevocationStatus::Invalid;
    }
    let (Ok(cert), Ok(issuer)) = (
        Certificate::from_der(cert_der),
        Certificate::from_der(issuer_der),
    ) else {
        return RevocationStatus::Invalid;
    };

    let Ok(basic_der) = extract_basic_ocsp_bytes(ocsp_response_der) else {
        return RevocationStatus::Invalid;
    };
    let Ok(basic) = parse_basic_ocsp(&basic_der) else {
        return RevocationStatus::Invalid;
    };
    let Ok((responder_id, single_responses)) = parse_response_data(&basic.tbs_raw) else {
        return RevocationStatus::Invalid;
    };

    // Identify the signing responder certificate: either the issuer itself or a delegated
    // responder certificate embedded in `BasicOCSPResponse.certs` signed by `issuer` with
    // `id-kp-OCSPSigning` EKU.
    let responder_cert = if responder_matches_cert(&responder_id, &issuer) {
        issuer.clone()
    } else if let Some(delegated) = basic
        .embedded_certs
        .iter()
        .find(|cand| {
            responder_matches_cert(&responder_id, cand)
                && is_valid_at(cand, at_time)
                && has_ocsp_signing_eku(cand)
                && verify_cert_link(cand, &issuer).is_ok()
        })
        .cloned()
    {
        delegated
    } else {
        return RevocationStatus::Invalid;
    };

    if verify_x509_signature(
        &responder_cert,
        &basic.sig_alg,
        &basic.tbs_raw,
        &basic.sig_bytes,
    )
    .is_err()
    {
        return RevocationStatus::Invalid;
    }

    let Ok(issuer_name_der) = issuer.tbs_certificate.subject.to_der() else {
        return RevocationStatus::Invalid;
    };
    let Some(issuer_key_bytes) = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
    else {
        return RevocationStatus::Invalid;
    };

    for sr in single_responses {
        if !cert_id_matches(
            &sr.cert_id,
            &issuer_name_der,
            issuer_key_bytes,
            &cert.tbs_certificate.serial_number,
        ) {
            continue;
        }
        if at_time + CLOCK_SKEW < sr.this_update {
            return RevocationStatus::Invalid;
        }
        if let Some(next_up) = sr.next_update {
            if at_time > next_up + CLOCK_SKEW {
                return RevocationStatus::Invalid;
            }
        }
        return match sr.status {
            ParsedOcspCertStatus::Good => RevocationStatus::Good {
                source: RevocationSource::Ocsp,
                this_update: Some(format_iso8601_time(sr.this_update)),
                next_update: sr.next_update.map(format_iso8601_time),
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
    }

    RevocationStatus::Unknown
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
    embedded_certs: Vec<Certificate>,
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
                let c = Certificate::decode(&mut cert_reader).map_err(|_| ())?;
                certs.push(c);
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
}

fn parse_response_data(tbs_raw: &[u8]) -> Result<(ResponderId, Vec<ParsedSingleResponse>), ()> {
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
    let _produced_at = GeneralizedTime::decode(&mut reader).map_err(|_| ())?;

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
    Ok((responder_id, single_responses))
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
    while !reader.is_finished() {
        let opt = Any::decode(&mut reader).map_err(|_| ())?;
        if opt.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N0,
                constructed: true,
            })
        {
            next_update = Some(
                GeneralizedTime::from_der(opt.value())
                    .map_err(|_| ())?
                    .to_system_time(),
            );
        }
    }
    Ok(ParsedSingleResponse {
        cert_id,
        status,
        this_update,
        next_update,
    })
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
    let hash_pair = |oid: ObjectIdentifier| -> Option<(Vec<u8>, Vec<u8>)> {
        if oid == SHA1_OID {
            Some((
                Sha1::digest(issuer_name_der).to_vec(),
                Sha1::digest(issuer_key_bytes).to_vec(),
            ))
        } else if oid == SHA256_OID {
            Some((
                DigestAlgorithm::Sha256.digest(issuer_name_der),
                DigestAlgorithm::Sha256.digest(issuer_key_bytes),
            ))
        } else if oid == SHA384_OID {
            Some((
                DigestAlgorithm::Sha384.digest(issuer_name_der),
                DigestAlgorithm::Sha384.digest(issuer_key_bytes),
            ))
        } else if oid == SHA512_OID {
            Some((
                DigestAlgorithm::Sha512.digest(issuer_name_der),
                DigestAlgorithm::Sha512.digest(issuer_key_bytes),
            ))
        } else {
            None
        }
    };
    let Some((expected_name_hash, expected_key_hash)) = hash_pair(cert_id.hash_algorithm.oid)
    else {
        return false;
    };
    cert_id.issuer_name_hash.as_bytes() == expected_name_hash.as_slice()
        && cert_id.issuer_key_hash.as_bytes() == expected_key_hash.as_slice()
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
