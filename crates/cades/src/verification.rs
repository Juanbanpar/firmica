use crate::{
    CONTENT_TYPE, COUNTERSIGNATURE, DATA, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512,
    MAX_CONTENT_BYTES, MESSAGE_DIGEST, MGF1, RSASSA_PSS, RSA_ENCRYPTION, RSA_SHA256, RSA_SHA384,
    RSA_SHA512, SHA256, SHA384, SHA512, SIGNED_DATA, SIGNER_ATTR, SIGNING_CERTIFICATE_V2,
    SIGNING_TIME, SIG_POLICY_ID,
};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use der::{
    asn1::{
        GeneralizedTime, Ia5StringRef, ObjectIdentifier, OctetString, PrintableStringRef, UtcTime,
        Utf8StringRef,
    },
    Decode, Encode, Reader, Sequence, SliceReader,
};
use firmica_signing::{
    format::{MAX_CLAIMED_ROLES, MAX_CLAIMED_ROLE_BYTES},
    verification::{check_signature, Integrity, SignatureCheck},
    DigestAlgorithm, SignatureAlgorithm,
};
use x509_cert::{
    attr::Attribute, ext::pkix::SubjectKeyIdentifier, spki::AlgorithmIdentifierOwned, time::Time,
    Certificate,
};

/// Result of inspecting a CMS SignedData container.
#[derive(Debug)]
pub enum Verification {
    /// Select the original document to complete verification.
    NeedsOriginal,
    /// Integrity results for all signature records.
    Signatures(Vec<SignatureCheck>),
}

/// Failure to read a supported CMS container.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    /// Malformed DER, or an invalid detached PDF value.
    #[error("invalid CMS signature container")]
    Invalid,
    /// Unsupported content type, size or digest.
    #[error("unsupported CMS signature container")]
    Unsupported,
}

/// Verify attached or detached CMS locally. Detached content must be the exact original bytes.
/// Supports SHA-256/384/512 with RSA PKCS#1 v1.5, RSASSA-PSS, and ECDSA P-256/P-384/P-521.
/// No certificate trust is inferred.
pub fn verify(encoded: &[u8], original: Option<&[u8]>) -> Result<Verification, VerificationError> {
    let data = decode(encoded, false)?;
    let attached;
    let content = match &data.encap_content_info.econtent {
        Some(content) => {
            attached = content
                .decode_as::<der::asn1::OctetStringRef<'_>>()
                .map_err(|_| VerificationError::Invalid)?
                .as_bytes()
                .to_vec();
            attached.as_slice()
        }
        None => {
            let Some(original) = original else {
                return Ok(Verification::NeedsOriginal);
            };
            if original.len() > MAX_CONTENT_BYTES {
                return Err(VerificationError::Unsupported);
            }
            original
        }
    };
    Ok(Verification::Signatures(check(
        &data,
        &|alg| Ok(alg.digest(content)),
        false,
    )))
}

/// Verify detached CMS from a PDF's hexadecimal Contents slot against a precomputed SHA-256 digest.
/// Zero padding after the DER value is permitted. ETSI signatures require a certificate binding.
pub fn verify_pdf_digest(
    contents: &[u8],
    digest: [u8; 32],
    etsi: bool,
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let data = decode(contents, true)?;
    if data.encap_content_info.econtent.is_some() || data.signer_infos.0.len() != 1 {
        return Err(VerificationError::Invalid);
    }
    Ok(check(
        &data,
        &|alg| match alg {
            DigestAlgorithm::Sha256 => Ok(digest.to_vec()),
            _ => Err(Integrity::Unsupported),
        },
        etsi,
    ))
}

/// Verify detached CMS from a PDF's hexadecimal Contents slot against its ByteRange slices.
/// Supports SHA-256, SHA-384, and SHA-512 as declared by the CMS `SignerInfo`.
pub fn verify_pdf_slices(
    contents: &[u8],
    slices: &[&[u8]],
    etsi: bool,
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let data = decode(contents, true)?;
    if data.encap_content_info.econtent.is_some() || data.signer_infos.0.len() != 1 {
        return Err(VerificationError::Invalid);
    }
    Ok(check(&data, &|alg| Ok(alg.digest_slices(slices)), etsi))
}

fn decode(encoded: &[u8], padded: bool) -> Result<SignedData, VerificationError> {
    if encoded.len() > MAX_CONTENT_BYTES + 5 * 1024 * 1024 {
        return Err(VerificationError::Unsupported);
    }
    let mut reader = SliceReader::new(encoded).map_err(|_| VerificationError::Invalid)?;
    let content = ContentInfo::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    let remaining =
        &encoded[usize::try_from(reader.position()).map_err(|_| VerificationError::Invalid)?..];
    if !(remaining.is_empty() || padded && remaining.iter().all(|byte| *byte == 0)) {
        return Err(VerificationError::Invalid);
    }
    if content.content_type != SIGNED_DATA {
        return Err(VerificationError::Unsupported);
    }
    let data: SignedData = content
        .content
        .decode_as()
        .map_err(|_| VerificationError::Invalid)?;
    if data.encap_content_info.econtent_type != DATA || data.signer_infos.0.len() > 32 {
        return Err(VerificationError::Unsupported);
    }
    if data.signer_infos.0.is_empty() {
        return Err(VerificationError::Invalid);
    }
    Ok(data)
}

pub(crate) fn digest_algorithm(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
    match oid {
        SHA256 => Some(DigestAlgorithm::Sha256),
        SHA384 => Some(DigestAlgorithm::Sha384),
        SHA512 => Some(DigestAlgorithm::Sha512),
        _ => None,
    }
}

fn check(
    data: &SignedData,
    content_digest: &dyn Fn(DigestAlgorithm) -> Result<Vec<u8>, Integrity>,
    etsi: bool,
) -> Vec<SignatureCheck> {
    let mut results = Vec::new();
    for signer in data.signer_infos.0.iter() {
        results.push(
            check_signer(data, signer, content_digest, etsi, true).unwrap_or_else(Into::into),
        );
        check_countersignatures(data, signer, etsi, 0, &mut results);
    }
    results
}

fn check_countersignatures(
    data: &SignedData,
    parent: &SignerInfo,
    etsi: bool,
    depth: usize,
    results: &mut Vec<SignatureCheck>,
) {
    const MAX_DEPTH: usize = 8;
    const MAX_RECORDS: usize = 64;
    if depth >= MAX_DEPTH || results.len() >= MAX_RECORDS {
        return;
    }
    let Some(unsigned) = &parent.unsigned_attrs else {
        return;
    };
    for attr in unsigned.iter().filter(|a| a.oid == COUNTERSIGNATURE) {
        for value in attr.values.iter().take(32) {
            if results.len() >= MAX_RECORDS {
                return;
            }
            match value.decode_as::<SignerInfo>() {
                Ok(counter) => {
                    let mut check = check_signer(
                        data,
                        &counter,
                        &|alg| Ok(alg.digest(parent.signature.as_bytes())),
                        etsi,
                        false,
                    )
                    .unwrap_or_else(Into::into);
                    check.is_countersignature = true;
                    results.push(check);
                    check_countersignatures(data, &counter, etsi, depth + 1, results);
                }
                Err(_) => {
                    let mut check = SignatureCheck::from(Integrity::Invalid);
                    check.is_countersignature = true;
                    results.push(check);
                }
            }
        }
    }
}

fn check_signer(
    data: &SignedData,
    signer: &SignerInfo,
    content_digest: &dyn Fn(DigestAlgorithm) -> Result<Vec<u8>, Integrity>,
    etsi: bool,
    expect_content_type: bool,
) -> Result<SignatureCheck, Integrity> {
    let expected_ct = expect_content_type.then_some(DATA);
    let mut check = check_signed_data_signer(data, signer, content_digest, expected_ct, etsi)?;
    check.is_countersignature = !expect_content_type;
    if check.status == Integrity::Valid {
        check.timestamp = crate::timestamp::verify_cades_timestamp(signer);
    }
    Ok(check)
}

pub(crate) fn check_signed_data_signer(
    data: &SignedData,
    signer: &SignerInfo,
    content_digest: &dyn Fn(DigestAlgorithm) -> Result<Vec<u8>, Integrity>,
    expected_content_type: Option<ObjectIdentifier>,
    etsi: bool,
) -> Result<SignatureCheck, Integrity> {
    let digest_alg = digest_algorithm(signer.digest_alg.oid).ok_or(Integrity::Unsupported)?;
    if !data
        .digest_algorithms
        .iter()
        .any(|algorithm| algorithm.oid == signer.digest_alg.oid)
        || signer
            .digest_alg
            .parameters
            .as_ref()
            .is_some_and(|p| !p.is_null())
    {
        return Err(Integrity::Unsupported);
    }
    let rsa_params_ok = signer
        .signature_algorithm
        .parameters
        .as_ref()
        .is_none_or(|p| p.is_null());
    let algorithm = match (digest_alg, signer.signature_algorithm.oid) {
        (DigestAlgorithm::Sha256, RSA_ENCRYPTION | RSA_SHA256) if rsa_params_ok => {
            SignatureAlgorithm::RsaPkcs1v15Sha256
        }
        (DigestAlgorithm::Sha384, RSA_ENCRYPTION | RSA_SHA384) if rsa_params_ok => {
            SignatureAlgorithm::RsaPkcs1v15Sha384
        }
        (DigestAlgorithm::Sha512, RSA_ENCRYPTION | RSA_SHA512) if rsa_params_ok => {
            SignatureAlgorithm::RsaPkcs1v15Sha512
        }
        (_, RSASSA_PSS) => {
            decode_rsassa_pss_algorithm(digest_alg, signer.signature_algorithm.parameters.as_ref())?
        }
        (DigestAlgorithm::Sha256, ECDSA_SHA256)
            if signer.signature_algorithm.parameters.is_none() =>
        {
            SignatureAlgorithm::EcdsaP256Sha256
        }
        (DigestAlgorithm::Sha384, ECDSA_SHA384)
            if signer.signature_algorithm.parameters.is_none() =>
        {
            SignatureAlgorithm::EcdsaP384Sha384
        }
        (DigestAlgorithm::Sha512, ECDSA_SHA512)
            if signer.signature_algorithm.parameters.is_none() =>
        {
            SignatureAlgorithm::EcdsaP521Sha512
        }
        _ => return Err(Integrity::Unsupported),
    };
    let attrs = signer.signed_attrs.as_ref().ok_or(Integrity::Unsupported)?;
    let attribute = |oid| {
        let mut matches = attrs.iter().filter(|a| a.oid == oid);
        match (matches.next(), matches.next()) {
            (None, _) => Ok(None),
            (Some(attr), None) if attr.values.len() == 1 => Ok(attr.values.get(0)),
            _ => Err(Integrity::Invalid),
        }
    };
    let content_type =
        attribute(CONTENT_TYPE)?.and_then(|v| v.decode_as::<ObjectIdentifier>().ok());
    let message_digest = attribute(MESSAGE_DIGEST)?.and_then(|v| v.decode_as::<OctetString>().ok());
    let expected_digest = content_digest(digest_alg)?;
    let content_type_ok = match expected_content_type {
        Some(expected) => content_type == Some(expected),
        // RFC 5652 §11.4: countersignature signedAttrs MUST NOT contain content-type.
        None => attribute(CONTENT_TYPE)?.is_none(),
    };
    if !content_type_ok
        || message_digest.as_ref().map(OctetString::as_bytes) != Some(expected_digest.as_slice())
    {
        return Err(Integrity::Invalid);
    }

    let mut certificates = data
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|cert| {
            let CertificateChoices::Certificate(cert) = cert else {
                return None;
            };
            matches_certificate(&signer.sid, cert).then_some(cert)
        });
    let certificate = certificates.next().ok_or(Integrity::Unsupported)?;
    if certificates.next().is_some() {
        return Err(Integrity::Invalid);
    }
    match attribute(SIGNING_CERTIFICATE_V2)? {
        Some(value) => {
            let binding = value
                .decode_as::<CertificateBinding>()
                .map_err(|_| Integrity::Unsupported)?;
            let first = binding.certs.first().ok_or(Integrity::Invalid)?;
            let cert_digest_alg = match &first.hash_algorithm {
                None => DigestAlgorithm::Sha256,
                Some(alg) if alg.parameters.as_ref().is_none_or(|p| p.is_null()) => {
                    digest_algorithm(alg.oid).ok_or(Integrity::Unsupported)?
                }
                Some(_) => return Err(Integrity::Unsupported),
            };
            let encoded = certificate.to_der().map_err(|_| Integrity::Invalid)?;
            if first.hash.as_bytes() != cert_digest_alg.digest(&encoded).as_slice() {
                return Err(Integrity::Invalid);
            }
        }
        None if etsi => return Err(Integrity::Unsupported),
        None => (),
    }
    let signed = attrs.to_der().map_err(|_| Integrity::Invalid)?;
    let mut check = check_signature(
        certificate,
        algorithm,
        &signed,
        signer.signature.as_bytes(),
        false,
    );
    if check.status == Integrity::Valid {
        check.claimed_signing_time = attribute(SIGNING_TIME)
            .ok()
            .flatten()
            .and_then(|v| {
                v.decode_as::<UtcTime>()
                    .map(Time::UtcTime)
                    .or_else(|_| v.decode_as::<GeneralizedTime>().map(Time::GeneralTime))
                    .ok()
            })
            .and_then(format_cms_time);
        check.policy = attribute(SIG_POLICY_ID)
            .ok()
            .flatten()
            .and_then(|v| v.decode_as::<SignaturePolicyIdRef>().ok())
            .map(|policy| policy.sig_policy_id.to_string());
        check.claimed_roles = attribute(SIGNER_ATTR)
            .ok()
            .flatten()
            .and_then(|v| v.decode_as::<SignerAttributeRef>().ok())
            .map(extract_claimed_roles)
            .unwrap_or_default();
    }
    Ok(check)
}

fn format_cms_time(time: Time) -> Option<String> {
    let dt = match time {
        Time::UtcTime(utc) => utc.to_date_time(),
        Time::GeneralTime(gen) => gen.to_date_time(),
    };
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds()
    ))
}

fn extract_claimed_roles(attr: SignerAttributeRef) -> Vec<String> {
    let mut roles = Vec::new();
    for claimed in attr.claimed_attributes {
        for value in claimed.values.iter() {
            if roles.len() >= MAX_CLAIMED_ROLES {
                return roles;
            }
            let text = value
                .decode_as::<Utf8StringRef<'_>>()
                .map(|s| s.as_str().to_owned())
                .or_else(|_| {
                    value
                        .decode_as::<PrintableStringRef<'_>>()
                        .map(|s| s.as_str().to_owned())
                })
                .or_else(|_| {
                    value
                        .decode_as::<Ia5StringRef<'_>>()
                        .map(|s| s.as_str().to_owned())
                });
            if let Ok(raw) = text {
                let clean: String = raw
                    .trim()
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .take(MAX_CLAIMED_ROLE_BYTES)
                    .collect();
                if !clean.is_empty() && !roles.contains(&clean) {
                    roles.push(clean);
                }
            }
        }
    }
    roles
}

#[derive(Sequence)]
struct SignaturePolicyIdRef {
    sig_policy_id: ObjectIdentifier,
    _sig_policy_hash: der::Any,
    _sig_policy_qualifiers: Option<der::Any>,
}

#[derive(Sequence)]
struct SignerAttributeRef {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    claimed_attributes: Vec<Attribute>,
}

fn matches_certificate(sid: &SignerIdentifier, cert: &Certificate) -> bool {
    let tbs = &cert.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            id.issuer == tbs.issuer && id.serial_number == tbs.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => tbs
            .get::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .is_some_and(|(_, ski)| ski == *id),
    }
}

// RFC 5035 §4: hashAlgorithm defaults to SHA-256 when omitted.
#[derive(Sequence)]
struct CertificateReference {
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    hash: OctetString,
    issuer_serial: Option<der::Any>,
}

#[derive(Sequence)]
struct CertificateBinding {
    certs: Vec<CertificateReference>,
    policies: Option<der::Any>,
}

#[derive(Sequence)]
struct RsaSsaPssParamsRef {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<u32>,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    trailer_field: Option<u8>,
}

fn decode_rsassa_pss_algorithm(
    signer_digest: DigestAlgorithm,
    parameters: Option<&der::Any>,
) -> Result<SignatureAlgorithm, Integrity> {
    let params = parameters
        .ok_or(Integrity::Unsupported)?
        .decode_as::<RsaSsaPssParamsRef>()
        .map_err(|_| Integrity::Unsupported)?;
    let hash_alg = params.hash_algorithm.ok_or(Integrity::Unsupported)?;
    if hash_alg.parameters.as_ref().is_some_and(|p| !p.is_null())
        || digest_algorithm(hash_alg.oid) != Some(signer_digest)
    {
        return Err(Integrity::Unsupported);
    }
    let mgf = params.mask_gen_algorithm.ok_or(Integrity::Unsupported)?;
    if mgf.oid != MGF1 {
        return Err(Integrity::Unsupported);
    }
    let mgf_hash = mgf
        .parameters
        .ok_or(Integrity::Unsupported)?
        .decode_as::<AlgorithmIdentifierOwned>()
        .map_err(|_| Integrity::Unsupported)?;
    if mgf_hash.parameters.as_ref().is_some_and(|p| !p.is_null())
        || digest_algorithm(mgf_hash.oid) != Some(signer_digest)
    {
        return Err(Integrity::Unsupported);
    }
    if params.salt_length != Some(signer_digest.digest_len() as u32) {
        return Err(Integrity::Unsupported);
    }
    if !matches!(params.trailer_field, None | Some(1)) {
        return Err(Integrity::Unsupported);
    }
    Ok(match signer_digest {
        DigestAlgorithm::Sha256 => SignatureAlgorithm::RsaPssSha256,
        DigestAlgorithm::Sha384 => SignatureAlgorithm::RsaPssSha384,
        DigestAlgorithm::Sha512 => SignatureAlgorithm::RsaPssSha512,
    })
}
