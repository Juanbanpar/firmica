use crate::{
    ber::normalize_ber_to_der,
    legacy::{inspect_legacy_signer_attributes, LegacyCadesInfo},
    ltv::CadesValidationData,
    timestamp::{verify_all_cades_timestamps, verify_all_content_timestamps},
    CONTENT_TYPE, COUNTERSIGNATURE, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512, ED25519,
    ID_AA_ETS_COMMITMENT_TYPE, ID_AA_ETS_CONTENT_HINTS, ID_AA_ETS_CONTENT_IDENTIFIER,
    ID_AA_ETS_MIME_TYPE, ID_AA_ETS_SIG_POLICY_STORE, MAX_CONTENT_BYTES, MESSAGE_DIGEST, MGF1,
    RSASSA_PSS, RSA_ENCRYPTION, RSA_SHA256, RSA_SHA384, RSA_SHA512, SHA1, SHA256, SHA384, SHA512,
    SIGNED_DATA, SIGNER_ATTR, SIGNER_ATTR_V2, SIGNER_LOCATION, SIGNING_CERTIFICATE_V1,
    SIGNING_CERTIFICATE_V2, SIGNING_TIME, SIG_POLICY_ID, SPQ_ETS_DOC_SPEC, SPQ_ETS_UNOTICE,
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
    Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use firmica_signing::{
    format::{SignatureProductionPlace, MAX_CLAIMED_ROLES, MAX_CLAIMED_ROLE_BYTES},
    verification::{
        check_ecdsa_with_digest, check_signature, legacy_sha1_digest, Integrity, SignatureCheck,
    },
    DigestAlgorithm, SignatureAlgorithm,
};
use x509_cert::{
    attr::Attribute,
    ext::pkix::{
        name::{GeneralName, GeneralNames},
        SubjectKeyIdentifier,
    },
    serial_number::SerialNumber,
    spki::AlgorithmIdentifierOwned,
    time::Time,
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

/// Certificate-binding attribute requirement for a CMS `SignerInfo`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CertBindingPolicy {
    /// Verify `SigningCertificateV2` or `SigningCertificate` if present; allow omission.
    Optional,
    /// Require `SigningCertificateV2` (ETSI EN 319 122-1 §6.3 CAdES-B-B / PAdES-B-B).
    RequireV2,
    /// Require either `SigningCertificateV2` or `SigningCertificate` v1 (RFC 3161 §2.4.2 / RFC 5816).
    RequireV1OrV2,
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
        Some(content),
        &|alg| Ok(alg.digest(content)),
        false,
    )))
}

/// Stream-verify a **detached** CMS `SignedData` container against an arbitrarily large
/// original document read from `reader` in 64 KiB chunks (O(1) memory, supporting files
/// larger than [`crate::MAX_CONTENT_BYTES`]).
///
/// Computes the required digest(s) in a single streaming pass over `reader`. For attached
/// CMS containers (those with encapsulated content), falls back to standard verification
/// without reading `reader`.
pub fn verify_detached_reader<R: std::io::Read>(
    encoded: &[u8],
    reader: &mut R,
    max_bytes: Option<u64>,
) -> Result<Verification, VerificationError> {
    let data = decode(encoded, false)?;
    if data.encap_content_info.econtent.is_some() {
        return verify(encoded, None);
    }
    let mut algs: Vec<DigestAlgorithm> = Vec::new();
    for signer in data.signer_infos.0.iter() {
        if let Some(alg) = digest_algorithm(signer.digest_alg.oid) {
            if !algs.contains(&alg) {
                algs.push(alg);
            }
        }
    }
    if algs.is_empty() {
        algs.push(DigestAlgorithm::Sha256);
    }
    let streamed = DigestAlgorithm::digest_reader_multi(&algs, reader, max_bytes)
        .map_err(|_| VerificationError::Unsupported)?;
    Ok(Verification::Signatures(check(
        &data,
        None,
        &|alg| {
            streamed
                .get(alg)
                .map(ToOwned::to_owned)
                .ok_or(Integrity::Unsupported)
        },
        false,
    )))
}

/// Detailed ETSI EN 319 122-1 signed/unsigned metadata extracted from one top-level `SignerInfo`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CadesSignatureDetails {
    /// Commitment type OIDs from `id-aa-ets-commitmentType` (`1.2.840.113549.1.9.16.2.16`).
    pub commitment_type_oids: Vec<String>,
    /// Content hints (`contentDescription`, `contentType` OID) from `id-aa-ets-contentHints`.
    pub content_hints: Option<(Option<String>, String)>,
    /// Opaque bytes from `id-aa-ets-contentIdentifier`.
    pub content_identifier: Option<Vec<u8>>,
    /// Content MIME type from `id-aa-ets-mimeType`.
    pub mime_type: Option<String>,
    /// Number of certified attributes (`SignerAttributesV2.certifiedAttributesV2`).
    pub certified_attributes_count: usize,
    /// Number of signed assertions (`SignerAttributesV2.signedAssertions`).
    pub signed_assertions_count: usize,
    /// Explicit notice text from `SPUserNotice`, when present in `id-aa-ets-sigPolicyId`.
    pub policy_user_notice_text: Option<String>,
    /// `SPDocSpecification` OID/URI, when present in `id-aa-ets-sigPolicyId`.
    pub policy_doc_spec: Option<String>,
    /// Whether `id-aa-ets-sigPolicyId` used the zero-hash (`0x00`) convention.
    pub policy_zero_hash: bool,
    /// Present when `id-aa-ets-sigPolicyStore` is embedded: `Some(true)` if the embedded
    /// policy document bytes hash to `sigPolicyId.sigPolicyHash` (or store uses a local URI),
    /// `Some(false)` if the stored policy document bytes do NOT match `sigPolicyHash`.
    pub policy_store_hash_valid: Option<bool>,
    /// All verified `id-aa-ets-contentTimestamp` tokens.
    pub content_timestamps: Vec<firmica_signing::verification::TimestampCheck>,
    /// All verified `id-aa-signatureTimeStampToken` tokens.
    pub signature_timestamps: Vec<firmica_signing::verification::TimestampCheck>,
    /// Legacy ETSI TS 101 733 (`-C`, `-X`, `-XL`, `-A v2`) inspection summary.
    pub legacy: LegacyCadesInfo,
}

/// Extract extended ETSI EN 319 122-1 / TS 101 733 metadata for every top-level `SignerInfo`.
pub fn extract_signature_details(
    encoded: &[u8],
    original: Option<&[u8]>,
) -> Result<Vec<CadesSignatureDetails>, VerificationError> {
    let data = decode(encoded, false)?;
    let attached: Option<Vec<u8>> = data.encap_content_info.econtent.as_ref().and_then(|c| {
        c.decode_as::<der::asn1::OctetStringRef<'_>>()
            .ok()
            .map(|o| o.as_bytes().to_vec())
    });
    let content_ref = attached.as_deref().or(original);
    let mut results = Vec::with_capacity(data.signer_infos.0.len());
    let mut dummy_ltv = CadesValidationData::default();
    for signer in data.signer_infos.0.iter() {
        let mut details = CadesSignatureDetails::default();
        let mut declared_policy_hash: Option<(DigestAlgorithm, Vec<u8>)> = None;
        if let Some(attrs) = &signer.signed_attrs {
            for attr in attrs.iter() {
                if attr.oid == ID_AA_ETS_COMMITMENT_TYPE {
                    for v in attr.values.iter() {
                        if let Ok(ct) = v.decode_as::<CommitmentTypeRef>() {
                            details
                                .commitment_type_oids
                                .push(ct.commitment_type_id.to_string());
                        }
                    }
                } else if attr.oid == ID_AA_ETS_CONTENT_HINTS {
                    if let Some(v) = attr.values.get(0) {
                        if let Ok(ch) = v.decode_as::<ContentHintsRef>() {
                            let desc = ch.content_description.as_ref().and_then(decode_dir_string);
                            details.content_hints = Some((desc, ch.content_type.to_string()));
                        }
                    }
                } else if attr.oid == ID_AA_ETS_CONTENT_IDENTIFIER {
                    if let Some(v) = attr.values.get(0) {
                        if let Ok(oct) = v.decode_as::<OctetString>() {
                            details.content_identifier = Some(oct.as_bytes().to_vec());
                        }
                    }
                } else if attr.oid == ID_AA_ETS_MIME_TYPE {
                    if let Some(v) = attr.values.get(0) {
                        details.mime_type = decode_dir_string(v);
                    }
                } else if attr.oid == SIGNER_ATTR_V2 {
                    if let Some(v) = attr.values.get(0) {
                        if let Ok((_, cert_cnt, assert_cnt)) = decode_signer_attr_v2_counts(v) {
                            details.certified_attributes_count = cert_cnt;
                            details.signed_assertions_count = assert_cnt;
                        }
                    }
                } else if attr.oid == SIG_POLICY_ID {
                    if let Some(v) = attr.values.get(0) {
                        if let Ok(pol) = v.decode_as::<SignaturePolicyIdRef>() {
                            if pol.sig_policy_hash.hash_value.as_bytes() == [0x00] {
                                details.policy_zero_hash = true;
                            } else if let Some(d_alg) =
                                digest_algorithm(pol.sig_policy_hash.hash_algorithm.oid)
                            {
                                declared_policy_hash = Some((
                                    d_alg,
                                    pol.sig_policy_hash.hash_value.as_bytes().to_vec(),
                                ));
                            }
                            if let Some(quals_any) = &pol._sig_policy_qualifiers {
                                extract_policy_qualifiers(quals_any, &mut details);
                            }
                        }
                    }
                }
            }
        }
        if let Some(unsigned) = &signer.unsigned_attrs {
            for attr in unsigned
                .iter()
                .filter(|a| a.oid == ID_AA_ETS_SIG_POLICY_STORE)
            {
                if let Some(v) = attr.values.get(0) {
                    details.policy_store_hash_valid =
                        Some(verify_policy_store(v, declared_policy_hash.as_ref()));
                }
            }
        }
        if let Some(content) = content_ref {
            details.content_timestamps = verify_all_content_timestamps(signer, content);
        }
        details.signature_timestamps = verify_all_cades_timestamps(signer);
        details.legacy = inspect_legacy_signer_attributes(&data, signer, original, &mut dummy_ltv);
        results.push(details);
    }
    Ok(results)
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
        None,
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
    Ok(check(
        &data,
        None,
        &|alg| Ok(alg.digest_slices(slices)),
        etsi,
    ))
}

/// Verify a legacy ISO 32000-1 §12.8.3.2 `adbe.pkcs7.sha1` PDF signature (read-only).
///
/// In `adbe.pkcs7.sha1`, the CMS `SignedData.encapContentInfo.eContent` carries the
/// raw 20-byte SHA-1 digest of the PDF `/ByteRange` slices rather than being detached.
pub fn verify_pdf_pkcs7_sha1(
    contents: &[u8],
    slices: &[&[u8]],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let data = decode(contents, true)?;
    if data.signer_infos.0.len() != 1 {
        return Err(VerificationError::Invalid);
    }
    let Some(econtent) = &data.encap_content_info.econtent else {
        return Err(VerificationError::Invalid);
    };
    let embedded = econtent
        .decode_as::<der::asn1::OctetStringRef<'_>>()
        .map_err(|_| VerificationError::Invalid)?
        .as_bytes()
        .to_vec();
    let expected_sha1 = DigestAlgorithm::Sha1.digest_slices(slices);
    let mut checks = check(
        &data,
        Some(&embedded),
        &|alg| Ok(alg.digest(&embedded)),
        false,
    );
    if embedded != expected_sha1 {
        for sig in &mut checks {
            if sig.status == Integrity::Valid {
                sig.status = Integrity::Invalid;
            }
        }
    }
    Ok(checks)
}

/// Verify a legacy ISO 32000-1 §12.8.3.2 `adbe.x509.rsa_sha1` PDF signature (read-only).
///
/// `/Contents` holds a DER `OCTET STRING` wrapping the raw PKCS#1 v1.5 RSA signature
/// (optionally zero-padded), and `/Cert` holds the signer's DER X.509 certificate.
pub fn verify_pdf_x509_rsa_sha1(
    contents: &[u8],
    cert_der: &[u8],
    slices: &[&[u8]],
) -> Result<SignatureCheck, VerificationError> {
    let cert = Certificate::from_der(cert_der).map_err(|_| VerificationError::Invalid)?;
    let mut reader = SliceReader::new(contents).map_err(|_| VerificationError::Invalid)?;
    let sig_octet = OctetString::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    let remaining =
        &contents[usize::try_from(reader.position()).map_err(|_| VerificationError::Invalid)?..];
    if !remaining.iter().all(|&b| b == 0) {
        return Err(VerificationError::Invalid);
    }
    let mut signed_bytes = Vec::with_capacity(slices.iter().map(|s| s.len()).sum());
    for slice in slices {
        signed_bytes.extend_from_slice(slice);
    }
    let candidates = [
        SignatureAlgorithm::RsaPkcs1v15Sha1,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        SignatureAlgorithm::RsaPkcs1v15Sha384,
        SignatureAlgorithm::RsaPkcs1v15Sha512,
    ];
    let mut last = None;
    for alg in candidates {
        let mut check = check_signature(&cert, alg, &signed_bytes, sig_octet.as_bytes(), false);
        check.certificate_der = Some(cert_der.to_vec());
        if check.status == Integrity::Valid {
            return Ok(check);
        }
        last = Some(check);
    }
    Ok(last.unwrap_or_else(|| Integrity::Invalid.into()))
}

fn decode(encoded: &[u8], padded: bool) -> Result<SignedData, VerificationError> {
    let max_len = MAX_CONTENT_BYTES + 5 * 1024 * 1024;
    if encoded.len() > max_len {
        return Err(VerificationError::Unsupported);
    }
    let normalized;
    let effective = match SliceReader::new(encoded).ok().and_then(|mut r| {
        let _ = ContentInfo::decode(&mut r).ok()?;
        usize::try_from(r.position()).ok()
    }) {
        Some(pos)
            if encoded[pos..].is_empty() || (padded && encoded[pos..].iter().all(|b| *b == 0)) =>
        {
            encoded
        }
        _ => {
            normalized =
                normalize_ber_to_der(encoded, max_len, padded).ok_or(VerificationError::Invalid)?;
            normalized.as_slice()
        }
    };
    let mut reader = SliceReader::new(effective).map_err(|_| VerificationError::Invalid)?;
    let content = ContentInfo::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    let remaining =
        &effective[usize::try_from(reader.position()).map_err(|_| VerificationError::Invalid)?..];
    if !(remaining.is_empty() || padded && remaining.iter().all(|byte| *byte == 0)) {
        return Err(VerificationError::Invalid);
    }
    if content.content_type != SIGNED_DATA {
        return Err(VerificationError::Unsupported);
    }
    let data: SignedData = crate::rfc5652::decode_signed_data_any(&content.content)
        .map_err(|_| VerificationError::Invalid)?;
    if data.signer_infos.0.len() > 32 {
        return Err(VerificationError::Unsupported);
    }
    if data.signer_infos.0.is_empty() {
        return Err(VerificationError::Invalid);
    }
    Ok(data)
}

pub(crate) fn digest_algorithm(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
    crate::oid_to_digest(oid)
}

fn check(
    data: &SignedData,
    raw_content: Option<&[u8]>,
    content_digest: &dyn Fn(DigestAlgorithm) -> Result<Vec<u8>, Integrity>,
    etsi: bool,
) -> Vec<SignatureCheck> {
    let mut results = Vec::new();
    for signer in data.signer_infos.0.iter() {
        results.push(
            check_signer(data, signer, raw_content, content_digest, etsi, true)
                .unwrap_or_else(Into::into),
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
                        Some(parent.signature.as_bytes()),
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
    raw_content: Option<&[u8]>,
    content_digest: &dyn Fn(DigestAlgorithm) -> Result<Vec<u8>, Integrity>,
    etsi: bool,
    expect_content_type: bool,
) -> Result<SignatureCheck, Integrity> {
    let expected_ct = expect_content_type.then_some(data.encap_content_info.econtent_type);
    let binding_policy = if etsi {
        CertBindingPolicy::RequireV2
    } else {
        CertBindingPolicy::Optional
    };
    let mut check = check_signed_data_signer_inner(
        data,
        signer,
        raw_content,
        content_digest,
        expected_ct,
        binding_policy,
    )?;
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
    binding_policy: CertBindingPolicy,
) -> Result<SignatureCheck, Integrity> {
    check_signed_data_signer_inner(
        data,
        signer,
        None,
        content_digest,
        expected_content_type,
        binding_policy,
    )
}

fn check_signed_data_signer_inner(
    data: &SignedData,
    signer: &SignerInfo,
    raw_content: Option<&[u8]>,
    content_digest: &dyn Fn(DigestAlgorithm) -> Result<Vec<u8>, Integrity>,
    expected_content_type: Option<ObjectIdentifier>,
    binding_policy: CertBindingPolicy,
) -> Result<SignatureCheck, Integrity> {
    let digest_alg = digest_algorithm(signer.digest_alg.oid).ok_or(Integrity::Unsupported)?;
    let digest_params_ok = if signer.digest_alg.oid == crate::SHAKE256_LEN {
        signer
            .digest_alg
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<u32>().ok())
            == Some(512)
    } else {
        signer
            .digest_alg
            .parameters
            .as_ref()
            .is_none_or(|p| p.is_null())
    };
    if !data
        .digest_algorithms
        .iter()
        .any(|algorithm| algorithm.oid == signer.digest_alg.oid)
        || !digest_params_ok
    {
        return Err(Integrity::Unsupported);
    }
    let rsa_params_ok = signer
        .signature_algorithm
        .parameters
        .as_ref()
        .is_none_or(|p| p.is_null());
    enum VerifierAlgorithm {
        Standard(SignatureAlgorithm),
        RsaPkcs1(DigestAlgorithm),
        RsaPss {
            hash: DigestAlgorithm,
            mgf1: DigestAlgorithm,
            salt_len: usize,
        },
        Ecdsa {
            digest: DigestAlgorithm,
            fixed: bool,
        },
        Dsa(DigestAlgorithm),
    }
    let sig_oid = signer.signature_algorithm.oid;
    let params_absent = signer.signature_algorithm.parameters.is_none();
    let algorithm = match (digest_alg, sig_oid) {
        (d, RSA_ENCRYPTION) if rsa_params_ok => VerifierAlgorithm::RsaPkcs1(d),
        (DigestAlgorithm::Sha1, crate::RSA_SHA1) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1)
        }
        (DigestAlgorithm::Sha224, crate::RSA_SHA224) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha224)
        }
        (DigestAlgorithm::Sha256, RSA_SHA256) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256)
        }
        (DigestAlgorithm::Sha384, RSA_SHA384) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha384)
        }
        (DigestAlgorithm::Sha512, RSA_SHA512) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha512)
        }
        (DigestAlgorithm::Sha3_256, crate::RSA_SHA3_256) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha3_256)
        }
        (DigestAlgorithm::Sha3_384, crate::RSA_SHA3_384) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha3_384)
        }
        (DigestAlgorithm::Sha3_512, crate::RSA_SHA3_512) if rsa_params_ok => {
            VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha3_512)
        }
        (_, RSASSA_PSS) => {
            let (hash, mgf1, salt_len) = decode_rsassa_pss_params(
                digest_alg,
                signer.signature_algorithm.parameters.as_ref(),
            )?;
            VerifierAlgorithm::RsaPss {
                hash,
                mgf1,
                salt_len,
            }
        }
        (DigestAlgorithm::Sha1, crate::ECDSA_SHA1) if params_absent => VerifierAlgorithm::Ecdsa {
            digest: DigestAlgorithm::Sha1,
            fixed: false,
        },
        (DigestAlgorithm::Sha224, crate::ECDSA_SHA224) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha224,
                fixed: false,
            }
        }
        (DigestAlgorithm::Sha256, ECDSA_SHA256) if params_absent => VerifierAlgorithm::Ecdsa {
            digest: DigestAlgorithm::Sha256,
            fixed: false,
        },
        (DigestAlgorithm::Sha384, ECDSA_SHA384) if params_absent => VerifierAlgorithm::Ecdsa {
            digest: DigestAlgorithm::Sha384,
            fixed: false,
        },
        (DigestAlgorithm::Sha512, ECDSA_SHA512) if params_absent => VerifierAlgorithm::Ecdsa {
            digest: DigestAlgorithm::Sha512,
            fixed: false,
        },
        (DigestAlgorithm::Sha3_256, crate::ECDSA_SHA3_256) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha3_256,
                fixed: false,
            }
        }
        (DigestAlgorithm::Sha3_384, crate::ECDSA_SHA3_384) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha3_384,
                fixed: false,
            }
        }
        (DigestAlgorithm::Sha3_512, crate::ECDSA_SHA3_512) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha3_512,
                fixed: false,
            }
        }
        (DigestAlgorithm::Sha1, crate::PLAIN_ECDSA_SHA1) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha1,
                fixed: true,
            }
        }
        (DigestAlgorithm::Sha224, crate::PLAIN_ECDSA_SHA224) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha224,
                fixed: true,
            }
        }
        (DigestAlgorithm::Sha256, crate::PLAIN_ECDSA_SHA256) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha256,
                fixed: true,
            }
        }
        (DigestAlgorithm::Sha384, crate::PLAIN_ECDSA_SHA384) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha384,
                fixed: true,
            }
        }
        (DigestAlgorithm::Sha512, crate::PLAIN_ECDSA_SHA512) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Sha512,
                fixed: true,
            }
        }
        (DigestAlgorithm::Ripemd160, crate::PLAIN_ECDSA_RIPEMD160) if params_absent => {
            VerifierAlgorithm::Ecdsa {
                digest: DigestAlgorithm::Ripemd160,
                fixed: true,
            }
        }
        (DigestAlgorithm::Sha512, ED25519) if params_absent => {
            VerifierAlgorithm::Standard(SignatureAlgorithm::Ed25519)
        }
        (
            DigestAlgorithm::Shake256 | DigestAlgorithm::Sha512 | DigestAlgorithm::Sha3_512,
            crate::ED448,
        ) if params_absent => VerifierAlgorithm::Standard(SignatureAlgorithm::Ed448),
        (d, crate::DSA_ENCRYPTION) => VerifierAlgorithm::Dsa(d),
        (DigestAlgorithm::Sha1, crate::DSA_SHA1) => VerifierAlgorithm::Dsa(DigestAlgorithm::Sha1),
        (DigestAlgorithm::Sha256, crate::DSA_SHA256) => {
            VerifierAlgorithm::Dsa(DigestAlgorithm::Sha256)
        }
        (
            DigestAlgorithm::Sha256
            | DigestAlgorithm::Sha384
            | DigestAlgorithm::Sha512
            | DigestAlgorithm::Sha3_256
            | DigestAlgorithm::Sha3_384
            | DigestAlgorithm::Sha3_512
            | DigestAlgorithm::Shake256,
            pqc_oid,
        ) if params_absent && firmica_signing::pqc::pqc_algorithm_from_oid(pqc_oid).is_some() => {
            VerifierAlgorithm::Standard(
                firmica_signing::pqc::pqc_algorithm_from_oid(pqc_oid).expect("checked above"),
            )
        }
        _ => return Err(Integrity::Unsupported),
    };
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

    // Legacy RFC 5652 §5.4 SignerInfo without signedAttrs (pure CMS): sign/verify directly over raw content.
    let Some(attrs) = signer.signed_attrs.as_ref() else {
        if binding_policy != CertBindingPolicy::Optional {
            return Err(Integrity::Unsupported);
        }
        let direct_bytes = raw_content.ok_or(Integrity::Unsupported)?;
        let check = match algorithm {
            VerifierAlgorithm::Standard(alg) => check_signature(
                certificate,
                alg,
                direct_bytes,
                signer.signature.as_bytes(),
                false,
            ),
            VerifierAlgorithm::RsaPkcs1(digest) => {
                firmica_signing::verification::check_rsa_pkcs1_with_digest(
                    certificate,
                    digest,
                    direct_bytes,
                    signer.signature.as_bytes(),
                )
            }
            VerifierAlgorithm::RsaPss {
                hash,
                mgf1,
                salt_len,
            } => firmica_signing::verification::check_rsa_pss_with_params(
                certificate,
                hash,
                mgf1,
                salt_len,
                direct_bytes,
                signer.signature.as_bytes(),
            ),
            VerifierAlgorithm::Ecdsa { digest, fixed } => check_ecdsa_with_digest(
                certificate,
                digest,
                direct_bytes,
                signer.signature.as_bytes(),
                fixed,
            ),
            VerifierAlgorithm::Dsa(digest) => firmica_signing::verification::check_dsa_with_digest(
                certificate,
                digest,
                direct_bytes,
                signer.signature.as_bytes(),
            ),
        };
        return Ok(check);
    };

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
    let encoded_cert = certificate.to_der().map_err(|_| Integrity::Invalid)?;
    let has_v2 = match attribute(SIGNING_CERTIFICATE_V2)? {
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
            if first.hash.as_bytes() != cert_digest_alg.digest(&encoded_cert).as_slice() {
                return Err(Integrity::Invalid);
            }
            if let Some(issuer_serial) = &first.issuer_serial {
                verify_issuer_serial(issuer_serial, certificate)?;
            }
            true
        }
        None => false,
    };
    let has_v1 = match attribute(SIGNING_CERTIFICATE_V1)? {
        Some(value) => {
            let binding = value
                .decode_as::<CertificateBindingV1>()
                .map_err(|_| Integrity::Invalid)?;
            let first = binding.certs.first().ok_or(Integrity::Invalid)?;
            if first.hash.as_bytes() != legacy_sha1_digest(&encoded_cert).as_slice() {
                return Err(Integrity::Invalid);
            }
            if let Some(issuer_serial) = &first.issuer_serial {
                verify_issuer_serial(issuer_serial, certificate)?;
            }
            true
        }
        None => false,
    };
    match binding_policy {
        CertBindingPolicy::Optional => {}
        CertBindingPolicy::RequireV2 if !has_v2 => return Err(Integrity::Unsupported),
        CertBindingPolicy::RequireV2 => {}
        CertBindingPolicy::RequireV1OrV2 if !has_v2 && !has_v1 => return Err(Integrity::Invalid),
        CertBindingPolicy::RequireV1OrV2 => {}
    }
    let signed = attrs.to_der().map_err(|_| Integrity::Invalid)?;
    let mut check = match algorithm {
        VerifierAlgorithm::Standard(alg) => check_signature(
            certificate,
            alg,
            &signed,
            signer.signature.as_bytes(),
            false,
        ),
        VerifierAlgorithm::RsaPkcs1(digest) => {
            firmica_signing::verification::check_rsa_pkcs1_with_digest(
                certificate,
                digest,
                &signed,
                signer.signature.as_bytes(),
            )
        }
        VerifierAlgorithm::RsaPss {
            hash,
            mgf1,
            salt_len,
        } => firmica_signing::verification::check_rsa_pss_with_params(
            certificate,
            hash,
            mgf1,
            salt_len,
            &signed,
            signer.signature.as_bytes(),
        ),
        VerifierAlgorithm::Ecdsa { digest, fixed } => check_ecdsa_with_digest(
            certificate,
            digest,
            &signed,
            signer.signature.as_bytes(),
            fixed,
        ),
        VerifierAlgorithm::Dsa(digest) => firmica_signing::verification::check_dsa_with_digest(
            certificate,
            digest,
            &signed,
            signer.signature.as_bytes(),
        ),
    };
    if check.status == Integrity::Valid {
        if let Some(v) = attribute(SIGNING_TIME)? {
            let parsed = v
                .decode_as::<UtcTime>()
                .map(Time::UtcTime)
                .or_else(|_| v.decode_as::<GeneralizedTime>().map(Time::GeneralTime))
                .map_err(|_| Integrity::Invalid)?;
            check.claimed_signing_time = format_cms_time(parsed);
        }
        if let Some(v) = attribute(SIG_POLICY_ID)? {
            let policy = v
                .decode_as::<SignaturePolicyIdRef>()
                .map_err(|_| Integrity::Invalid)?;
            validate_policy_hash(&policy.sig_policy_hash)?;
            check.policy = Some(policy.sig_policy_id.to_string());
        }
        let mut roles = Vec::new();
        if let Some(v) = attribute(SIGNER_ATTR_V2)? {
            let parsed = decode_signer_attr_v2(v)?;
            extend_claimed_roles(&mut roles, parsed);
        }
        if let Some(v) = attribute(SIGNER_ATTR)? {
            let parsed = decode_signer_attr_v1(v)?;
            extend_claimed_roles(&mut roles, parsed);
        }
        check.claimed_roles = roles;
        if let Some(v) = attribute(SIGNER_LOCATION)? {
            check.production_place = decode_signer_location(v)?;
        }
    }
    Ok(check)
}

fn decode_signer_location(value: &der::Any) -> Result<Option<SignatureProductionPlace>, Integrity> {
    if value.tag() != Tag::Sequence {
        return Err(Integrity::Invalid);
    }
    let mut reader = SliceReader::new(value.value()).map_err(|_| Integrity::Invalid)?;
    let mut country_name = None;
    let mut city = None;
    let mut postal_lines: Vec<String> = Vec::new();
    while !reader.is_finished() {
        let field = der::Any::decode(&mut reader).map_err(|_| Integrity::Invalid)?;
        match field.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                let inner = der::Any::from_der(field.value()).map_err(|_| Integrity::Invalid)?;
                country_name = decode_dir_string(&inner);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                let inner = der::Any::from_der(field.value()).map_err(|_| Integrity::Invalid)?;
                city = decode_dir_string(&inner);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 2 => {
                let lines: Vec<der::Any> =
                    der::Decode::from_der(field.value()).map_err(|_| Integrity::Invalid)?;
                if lines.is_empty() || lines.len() > 6 {
                    return Err(Integrity::Invalid);
                }
                for line in lines {
                    if let Some(text) = decode_dir_string(&line) {
                        postal_lines.push(text);
                    }
                }
            }
            _ => return Err(Integrity::Invalid),
        }
    }
    let state_or_province = postal_lines.first().cloned();
    let postal_code = postal_lines.get(1).cloned();
    let place = SignatureProductionPlace {
        city,
        state_or_province,
        postal_code,
        country_name,
    };
    Ok((!place.is_empty() && place.is_valid()).then_some(place))
}

fn decode_dir_string(raw: &der::Any) -> Option<String> {
    let text = raw
        .decode_as::<Utf8StringRef<'_>>()
        .map(|s| s.as_str().to_owned())
        .or_else(|_| {
            raw.decode_as::<PrintableStringRef<'_>>()
                .map(|s| s.as_str().to_owned())
        })
        .or_else(|_| {
            raw.decode_as::<Ia5StringRef<'_>>()
                .map(|s| s.as_str().to_owned())
        })
        .ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()
        && trimmed.len() <= SignatureProductionPlace::MAX_FIELD_CHARS
        && !trimmed.chars().any(char::is_control))
    .then(|| trimmed.to_owned())
}

fn verify_issuer_serial(raw: &der::Any, cert: &Certificate) -> Result<(), Integrity> {
    let parsed = raw
        .decode_as::<IssuerSerialRef>()
        .map_err(|_| Integrity::Invalid)?;
    if parsed.serial_number != cert.tbs_certificate.serial_number {
        return Err(Integrity::Invalid);
    }
    let issuer_matches = parsed.issuer.iter().any(|gn| match gn {
        GeneralName::DirectoryName(name) => *name == cert.tbs_certificate.issuer,
        _ => false,
    });
    if !issuer_matches {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

fn validate_policy_hash(hash: &OtherHashAlgAndValueRef) -> Result<(), Integrity> {
    if hash
        .hash_algorithm
        .parameters
        .as_ref()
        .is_some_and(|p| !p.is_null())
    {
        return Err(Integrity::Unsupported);
    }
    // ETSI EN 319 122-1 §5.2.9: single zero octet (0x00) denotes zero-hash / implied policy hash.
    if hash.hash_value.as_bytes() == [0x00] {
        return Ok(());
    }
    let expected_len = match hash.hash_algorithm.oid {
        SHA1 => 20,
        SHA256 => 32,
        SHA384 => 48,
        SHA512 => 64,
        other => digest_algorithm(other)
            .ok_or(Integrity::Unsupported)?
            .digest_len(),
    };
    if hash.hash_value.as_bytes().len() != expected_len {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

fn decode_signer_attr_v2_counts(
    value: &der::Any,
) -> Result<(Vec<Attribute>, usize, usize), Integrity> {
    if value.tag() != Tag::Sequence {
        return Err(Integrity::Invalid);
    }
    let mut reader = SliceReader::new(value.value()).map_err(|_| Integrity::Invalid)?;
    let mut claimed = Vec::new();
    let mut certified_count = 0usize;
    let mut assertions_count = 0usize;
    let mut saw_any = false;
    while !reader.is_finished() {
        let field = der::Any::decode(&mut reader).map_err(|_| Integrity::Invalid)?;
        saw_any = true;
        match field.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                let attrs: Vec<Attribute> =
                    der::Decode::from_der(field.value()).map_err(|_| Integrity::Invalid)?;
                claimed.extend(attrs);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                let items: Vec<der::Any> =
                    der::Decode::from_der(field.value()).map_err(|_| Integrity::Invalid)?;
                certified_count += items.len();
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 2 => {
                let items: Vec<der::Any> =
                    der::Decode::from_der(field.value()).map_err(|_| Integrity::Invalid)?;
                assertions_count += items.len();
            }
            _ => return Err(Integrity::Invalid),
        }
    }
    if !saw_any {
        return Err(Integrity::Invalid);
    }
    Ok((claimed, certified_count, assertions_count))
}

fn decode_signer_attr_v2(value: &der::Any) -> Result<Vec<Attribute>, Integrity> {
    decode_signer_attr_v2_counts(value).map(|(claimed, _, _)| claimed)
}

#[derive(Sequence)]
struct CommitmentTypeRef {
    commitment_type_id: ObjectIdentifier,
    _commitment_type_qualifier: Option<der::Any>,
}

#[derive(Sequence)]
struct ContentHintsRef {
    content_description: Option<der::Any>,
    content_type: ObjectIdentifier,
}

#[derive(Sequence)]
struct SigPolicyQualifierInfoRef {
    sig_policy_qualifier_id: ObjectIdentifier,
    sig_qualifier: der::Any,
}

#[derive(Sequence)]
struct SpUserNoticeRef {
    _notice_ref: Option<der::Any>,
    explicit_text: Option<der::Any>,
}

fn extract_policy_qualifiers(quals_any: &der::Any, details: &mut CadesSignatureDetails) {
    if quals_any.tag() != Tag::Sequence {
        return;
    }
    let Ok(mut reader) = SliceReader::new(quals_any.value()) else {
        return;
    };
    while !reader.is_finished() {
        let Ok(info) = SigPolicyQualifierInfoRef::decode(&mut reader) else {
            break;
        };
        if info.sig_policy_qualifier_id == SPQ_ETS_UNOTICE {
            if let Ok(notice) = info.sig_qualifier.decode_as::<SpUserNoticeRef>() {
                if let Some(t) = notice.explicit_text.as_ref().and_then(decode_dir_string) {
                    details.policy_user_notice_text = Some(t);
                }
            }
        } else if info.sig_policy_qualifier_id == SPQ_ETS_DOC_SPEC {
            if let Ok(oid) = info.sig_qualifier.decode_as::<ObjectIdentifier>() {
                details.policy_doc_spec = Some(oid.to_string());
            } else if let Some(s) = decode_dir_string(&info.sig_qualifier) {
                details.policy_doc_spec = Some(s);
            }
        }
    }
}

fn verify_policy_store(
    val: &der::Any,
    declared_policy_hash: Option<&(DigestAlgorithm, Vec<u8>)>,
) -> bool {
    if val.tag() != Tag::Sequence {
        return false;
    }
    let Ok(mut r) = SliceReader::new(val.value()) else {
        return false;
    };
    let Ok(_sp_doc_spec) = der::Any::decode(&mut r) else {
        return false;
    };
    let Ok(sp_document) = der::Any::decode(&mut r) else {
        return false;
    };
    if !r.is_finished() {
        return false;
    }
    if let Ok(oct) = sp_document.decode_as::<OctetString>() {
        if let Some((alg, expected_hash)) = declared_policy_hash {
            return alg.digest(oct.as_bytes()).as_slice() == expected_hash.as_slice();
        }
        return !oct.as_bytes().is_empty();
    }
    // Local URI (`IA5String`) cannot be fetched offline; accept syntactically valid URI.
    sp_document.decode_as::<Ia5StringRef<'_>>().is_ok()
}

fn decode_signer_attr_v1(value: &der::Any) -> Result<Vec<Attribute>, Integrity> {
    if value.tag() != Tag::Sequence {
        return Err(Integrity::Invalid);
    }
    let mut reader = SliceReader::new(value.value()).map_err(|_| Integrity::Invalid)?;
    let mut claimed = Vec::new();
    let mut saw_any = false;
    while !reader.is_finished() {
        let item = der::Any::decode(&mut reader).map_err(|_| Integrity::Invalid)?;
        saw_any = true;
        match item.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                let attrs: Vec<Attribute> =
                    der::Decode::from_der(item.value()).map_err(|_| Integrity::Invalid)?;
                claimed.extend(attrs);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {}
            _ => return Err(Integrity::Invalid),
        }
    }
    if !saw_any {
        return Err(Integrity::Invalid);
    }
    Ok(claimed)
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

fn extend_claimed_roles(roles: &mut Vec<String>, claimed_attributes: Vec<Attribute>) {
    for claimed in claimed_attributes {
        for value in claimed.values.iter() {
            if roles.len() >= MAX_CLAIMED_ROLES {
                return;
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
}

#[derive(Sequence)]
struct OtherHashAlgAndValueRef {
    hash_algorithm: AlgorithmIdentifierOwned,
    hash_value: OctetString,
}

#[derive(Sequence)]
struct SignaturePolicyIdRef {
    sig_policy_id: ObjectIdentifier,
    sig_policy_hash: OtherHashAlgAndValueRef,
    _sig_policy_qualifiers: Option<der::Any>,
}

#[derive(Sequence)]
struct IssuerSerialRef {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

#[derive(Sequence)]
struct CertificateReferenceV1 {
    hash: OctetString,
    issuer_serial: Option<der::Any>,
}

#[derive(Sequence)]
struct CertificateBindingV1 {
    certs: Vec<CertificateReferenceV1>,
    _policies: Option<der::Any>,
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

fn decode_rsassa_pss_params(
    signer_digest: DigestAlgorithm,
    parameters: Option<&der::Any>,
) -> Result<(DigestAlgorithm, DigestAlgorithm, usize), Integrity> {
    let params = parameters
        .ok_or(Integrity::Unsupported)?
        .decode_as::<RsaSsaPssParamsRef>()
        .map_err(|_| Integrity::Unsupported)?;
    let hash_alg = match params.hash_algorithm {
        Some(h) => {
            if h.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                return Err(Integrity::Unsupported);
            }
            digest_algorithm(h.oid).ok_or(Integrity::Unsupported)?
        }
        None => DigestAlgorithm::Sha1, // RFC 4055 §3.1 default
    };
    if hash_alg != signer_digest {
        return Err(Integrity::Unsupported);
    }
    let mgf1_alg = match params.mask_gen_algorithm {
        Some(mgf) => {
            if mgf.oid != MGF1 {
                return Err(Integrity::Unsupported);
            }
            let mgf_hash = mgf
                .parameters
                .ok_or(Integrity::Unsupported)?
                .decode_as::<AlgorithmIdentifierOwned>()
                .map_err(|_| Integrity::Unsupported)?;
            if mgf_hash.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                return Err(Integrity::Unsupported);
            }
            digest_algorithm(mgf_hash.oid).ok_or(Integrity::Unsupported)?
        }
        None => DigestAlgorithm::Sha1, // RFC 4055 §3.1 default
    };
    let salt_len = params.salt_length.unwrap_or(20) as usize;
    if !matches!(params.trailer_field, None | Some(1)) {
        return Err(Integrity::Unsupported);
    }
    Ok((hash_alg, mgf1_alg, salt_len))
}
