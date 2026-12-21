//! Offline RFC 3161 `TimeStampToken` parsing and cryptographic verification.
//!
//! Verifies the CMS `SignedData` signature over `TSTInfo` (`id-ct-TSTInfo`) and
//! checks that `TSTInfo.messageImprint` matches the exact digest of the timestamped
//! bytes. Performs no network access, trust-chain validation, or revocation checks.

use crate::{
    ber::normalize_ber_to_der,
    verification::{check_signed_data_signer, digest_algorithm, CertBindingPolicy},
    CadesError, COUNTERSIGNATURE, ID_AA_ETS_CONTENT_TIMESTAMP, ID_AA_SIGNATURE_TIMESTAMP_TOKEN,
    ID_CT_TST_INFO, ID_KP_TIMESTAMPING, SIGNED_DATA,
};
use cms::{
    content_info::ContentInfo,
    signed_data::{SignedData, SignerInfo, SignerInfos, UnsignedAttributes},
};
use der::{
    asn1::{ObjectIdentifier, OctetString, SetOfVec, UintRef},
    Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use x509_cert::{
    attr::Attribute, ext::pkix::ExtendedKeyUsage, spki::AlgorithmIdentifierOwned, Certificate,
};

/// Maximum accepted DER size of an RFC 3161 `TimeStampToken` (256 KiB).
pub const MAX_TIMESTAMP_TOKEN_BYTES: usize = 256 * 1024;

/// Parsed mandatory fields of an RFC 3161 `TSTInfo` structure.
#[derive(Clone, Debug)]
pub(crate) struct ParsedTstInfo {
    pub(crate) policy_oid: String,
    pub(crate) hash_algorithm: DigestAlgorithm,
    pub(crate) hashed_message: Vec<u8>,
    pub(crate) gen_time: String,
    pub(crate) nonce: Option<Vec<u8>>,
}

#[derive(Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
}

#[derive(Sequence)]
struct TimeStampReq {
    version: u8,
    message_imprint: MessageImprint,
    nonce: u64,
    cert_req: bool,
}

/// Build an RFC 3161 §2.4.1 DER `TimeStampReq` for an ETSI EN 319 122-1 §5.2.8
/// `id-aa-ets-contentTimestamp` (`1.2.840.113549.1.9.16.2.20`) over the raw document bytes
/// before signing.
pub fn build_content_timestamp_request(
    digest_alg: DigestAlgorithm,
    content: &[u8],
    nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    build_timestamp_request(digest_alg, content, nonce)
}

/// Build an RFC 3161 §2.4.1 DER `TimeStampReq` over the hash of `data` only
/// (never transmits raw document bytes), with a caller-supplied 64-bit `nonce`
/// and `certReq = true`.
pub fn build_timestamp_request(
    digest_alg: DigestAlgorithm,
    data: &[u8],
    nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    build_timestamp_request_slices(digest_alg, &[data], nonce)
}

/// Build an RFC 3161 §2.4.1 DER `TimeStampReq` over an already-computed `digest`
/// (used for RFC 4998 / RFC 6283 Evidence Record Merkle roots), with a caller-supplied
/// 64-bit `nonce` and `certReq = true`.
pub fn build_timestamp_request_digest(
    digest_alg: DigestAlgorithm,
    digest: &[u8],
    nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    if nonce == 0 || digest.len() != digest_alg.digest_len() {
        return Err(CadesError::InvalidPolicy);
    }
    let oid = crate::digest_to_oid(digest_alg);
    let req = TimeStampReq {
        version: 1,
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid,
                parameters: None,
            },
            hashed_message: OctetString::new(digest)?,
        },
        nonce,
        cert_req: true,
    };
    Ok(req.to_der()?)
}

/// Build an RFC 3161 §2.4.1 DER `TimeStampReq` over the hash of disjoint byte `slices`
/// (such as a PDF `/ByteRange`), avoiding contiguous copies of large files.
pub fn build_timestamp_request_slices(
    digest_alg: DigestAlgorithm,
    slices: &[&[u8]],
    nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    let digest = digest_alg.digest_slices(slices);
    build_timestamp_request_digest(digest_alg, &digest, nonce)
}

/// Parse an RFC 3161 §2.4.2 DER `TimeStampResp`, verify `PKIStatus` (`granted` or
/// `grantedWithMods`), verify the embedded `TimeStampToken` cryptographically against
/// `expected_data`, and check `TSTInfo.nonce == expected_nonce`.
///
/// Returns the verified DER `TimeStampToken` (`ContentInfo`) ready for embedding.
pub fn extract_verified_timestamp_token(
    response_der: &[u8],
    expected_data: &[u8],
    expected_nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    extract_verified_timestamp_token_slices(response_der, &[expected_data], expected_nonce)
}

/// Slice-based variant of [`extract_verified_timestamp_token`] for disjoint byte ranges
/// (such as a PDF `/ByteRange`).
pub fn extract_verified_timestamp_token_slices(
    response_der: &[u8],
    expected_slices: &[&[u8]],
    expected_nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    extract_verified_timestamp_token_inner(
        response_der,
        ExpectedImprint::Slices(expected_slices),
        expected_nonce,
    )
}

/// Digest-based variant of [`extract_verified_timestamp_token`] verifying an RFC 3161
/// `TimeStampResp` directly against an expected `(DigestAlgorithm, digest)` pair
/// (used for RFC 4998 / RFC 6283 Evidence Record Merkle roots).
pub fn extract_verified_timestamp_token_digest(
    response_der: &[u8],
    expected_alg: DigestAlgorithm,
    expected_digest: &[u8],
    expected_nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    extract_verified_timestamp_token_inner(
        response_der,
        ExpectedImprint::Digest(expected_alg, expected_digest),
        expected_nonce,
    )
}

fn extract_verified_timestamp_token_inner(
    response_der: &[u8],
    expected: ExpectedImprint<'_>,
    expected_nonce: u64,
) -> Result<Vec<u8>, CadesError> {
    if response_der.is_empty() || response_der.len() > MAX_TIMESTAMP_TOKEN_BYTES + 4096 {
        return Err(CadesError::InputTooLarge);
    }
    let mut outer = SliceReader::new(response_der)?;
    let (status_code, token_der) = outer.sequence(|reader| {
        let status_code = reader.sequence(|status_reader| {
            let code = u8::decode(status_reader)?;
            while !status_reader.is_finished() {
                let _ = Any::decode(status_reader)?;
            }
            Ok(code)
        })?;
        let token = if !reader.is_finished() {
            Some(Any::decode(reader)?.to_der()?)
        } else {
            None
        };
        Ok((status_code, token))
    })?;
    if !outer.is_finished() {
        return Err(CadesError::InvalidExistingSignature);
    }
    // RFC 3161 §2.4.2: 0 = granted, 1 = grantedWithMods.
    if !matches!(status_code, 0 | 1) {
        return Err(CadesError::InvalidExistingSignature);
    }
    let token_der = token_der.ok_or(CadesError::InvalidExistingSignature)?;
    let (_, tst) = verify_token_with_tst(&token_der, expected, false)
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let expected_nonce_bytes = minimal_u64_be(expected_nonce);
    if tst.nonce.as_deref() != Some(expected_nonce_bytes.as_slice()) {
        return Err(CadesError::InvalidExistingSignature);
    }
    Ok(token_der)
}

/// Extract the exact raw signature bytes of the last `SignerInfo` in a DER CAdES container
/// so a caller can build an RFC 3161 `TimeStampReq` over only those bytes.
pub fn latest_signature_value(cades_der: &[u8]) -> Result<Vec<u8>, CadesError> {
    let content =
        ContentInfo::from_der(cades_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if content.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let sd: SignedData = content
        .content
        .decode_as()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let last = sd
        .signer_infos
        .0
        .as_slice()
        .last()
        .ok_or(CadesError::InvalidExistingSignature)?;
    Ok(last.signature.as_bytes().to_vec())
}

/// Upgrade a DER CAdES `SignedData` to CAdES-T by embedding a cryptographically verified
/// RFC 3161 `TimeStampToken` into the last `SignerInfo`'s `unsignedAttrs`
/// (`id-aa-signatureTimeStampToken`, `1.2.840.113549.1.9.16.2.14`).
pub fn add_timestamp_token(cades_der: &[u8], token_der: &[u8]) -> Result<Vec<u8>, CadesError> {
    let target = latest_signature_value(cades_der)?;
    add_timestamp_token_for_signature(cades_der, &target, token_der)
}

/// Upgrade a DER CAdES `SignedData` to CAdES-T by embedding a cryptographically verified
/// RFC 3161 `TimeStampToken` into the exact `SignerInfo` whose signature value equals
/// `target_signature_value`.
///
/// Preferred over [`add_timestamp_token`] after co-signing, where canonical DER
/// `SET OF SignerInfo` sorting can place the newly added signer before an existing signer.
pub fn add_timestamp_token_for_signature(
    cades_der: &[u8],
    target_signature_value: &[u8],
    token_der: &[u8],
) -> Result<Vec<u8>, CadesError> {
    let content =
        ContentInfo::from_der(cades_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if content.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut sd: SignedData = content
        .content
        .decode_as()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.as_slice().to_vec();
    if !attach_timestamp_recursive(&mut infos, target_signature_value, token_der, 0)? {
        return Err(CadesError::InvalidExistingSignature);
    }
    sd.signer_infos = SignerInfos(SetOfVec::try_from(infos)?);
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&sd)?,
    }
    .to_der()?)
}

fn attach_timestamp_recursive(
    infos: &mut [SignerInfo],
    target_signature_value: &[u8],
    token_der: &[u8],
    depth: usize,
) -> Result<bool, CadesError> {
    if depth >= 8 {
        return Ok(false);
    }
    for info in infos.iter_mut() {
        if info.signature.as_bytes() == target_signature_value {
            if verify_timestamp_token(token_der, &[info.signature.as_bytes()]).status
                != Integrity::Valid
            {
                return Err(CadesError::InvalidExistingSignature);
            }
            let token_any =
                Any::from_der(token_der).map_err(|_| CadesError::InvalidExistingSignature)?;
            let ts_attr = Attribute {
                oid: ID_AA_SIGNATURE_TIMESTAMP_TOKEN,
                values: SetOfVec::try_from(vec![token_any])?,
            };
            let mut unsigned: Vec<Attribute> = info
                .unsigned_attrs
                .take()
                .map(|attrs| attrs.as_slice().to_vec())
                .unwrap_or_default();
            unsigned.push(ts_attr);
            info.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
            return Ok(true);
        }
        if let Some(unsigned) = info.unsigned_attrs.as_mut() {
            let mut attrs_vec: Vec<Attribute> = unsigned.as_slice().to_vec();
            let mut matched = false;
            for attr in attrs_vec.iter_mut().filter(|a| a.oid == COUNTERSIGNATURE) {
                let mut children: Vec<SignerInfo> = Vec::with_capacity(attr.values.len());
                for val in attr.values.iter() {
                    if let Ok(child) = val.decode_as::<SignerInfo>() {
                        children.push(child);
                    }
                }
                if attach_timestamp_recursive(
                    &mut children,
                    target_signature_value,
                    token_der,
                    depth + 1,
                )? {
                    let encoded: Vec<Any> = children
                        .iter()
                        .map(Any::encode_from)
                        .collect::<der::Result<Vec<_>>>()?;
                    attr.values = SetOfVec::try_from(encoded)?;
                    matched = true;
                    break;
                }
            }
            if matched {
                info.unsigned_attrs = Some(UnsignedAttributes::try_from(attrs_vec)?);
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn minimal_u64_be(value: u64) -> Vec<u8> {
    let be = value.to_be_bytes();
    let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    be[first_nonzero..].to_vec()
}

/// Verify a standalone RFC 3161 `TimeStampResp` (`.tsr`) or `TimeStampToken` (`.tst`)
/// offline. When `data` is `Some(bytes)`, also verifies that `TSTInfo.messageImprint`
/// matches `bytes`; when `None`, verifies the CMS TSA signature, `SigningCertificate`
/// binding, and `id-kp-timeStamping` EKU without requiring the covered payload.
pub fn verify_standalone_timestamp_token(
    token_or_resp_der: &[u8],
    data: Option<&[u8]>,
) -> TimestampCheck {
    if token_or_resp_der.is_empty() || token_or_resp_der.len() > MAX_TIMESTAMP_TOKEN_BYTES + 4096 {
        return TimestampCheck::from(Integrity::Unsupported);
    }
    let unwrapped_storage: Vec<u8>;
    let token_der: &[u8] = if let Ok(content) = ContentInfo::from_der(token_or_resp_der) {
        if content.content_type == SIGNED_DATA {
            token_or_resp_der
        } else {
            return TimestampCheck::from(Integrity::Unsupported);
        }
    } else if let Some(inner) = unwrap_timestamp_resp(token_or_resp_der) {
        unwrapped_storage = inner;
        &unwrapped_storage
    } else {
        return TimestampCheck::from(Integrity::Invalid);
    };

    let expected = match data {
        Some(bytes) => ExpectedImprint::Slices(&[bytes]),
        None => ExpectedImprint::Any,
    };
    match verify_token_with_tst(token_der, expected, false) {
        Ok((check, _)) => check,
        Err(status) => TimestampCheck::from(status),
    }
}

fn unwrap_timestamp_resp(response_der: &[u8]) -> Option<Vec<u8>> {
    let mut outer = SliceReader::new(response_der).ok()?;
    let (status_code, token_der) = outer
        .sequence(|reader| {
            let status_code = reader.sequence(|status_reader| {
                let code = u8::decode(status_reader)?;
                while !status_reader.is_finished() {
                    let _ = der::AnyRef::decode(status_reader)?;
                }
                Ok(code)
            })?;
            let token_der = if !reader.is_finished() {
                Some(der::AnyRef::decode(reader)?.to_der()?)
            } else {
                None
            };
            Ok((status_code, token_der))
        })
        .ok()?;
    if status_code != 0 && status_code != 1 {
        return None;
    }
    token_der
}

/// Verify an RFC 3161 `TimeStampToken` (DER-encoded CMS `ContentInfo`) directly against
/// an expected `(DigestAlgorithm, digest)` pair (for RFC 4998 / RFC 6283 Evidence Record
/// Merkle roots).
pub fn verify_timestamp_token_digest(
    token_der: &[u8],
    expected_alg: DigestAlgorithm,
    expected_digest: &[u8],
) -> TimestampCheck {
    match verify_token_with_tst(
        token_der,
        ExpectedImprint::Digest(expected_alg, expected_digest),
        false,
    ) {
        Ok((check, _)) => check,
        Err(status) => TimestampCheck::from(status),
    }
}

/// Verify an RFC 3161 `TimeStampToken` (DER-encoded CMS `ContentInfo`) against
/// the exact byte slices covered by its `TSTInfo.messageImprint`.
///
/// Supports SHA-256, SHA-384, and SHA-512 imprints and RSA/ECDSA TSA signatures.
/// Does not check TSA certificate-chain trust or revocation.
pub fn verify_timestamp_token(token_der: &[u8], slices: &[&[u8]]) -> TimestampCheck {
    verify_token_inner(token_der, slices, false)
}

/// Verify an RFC 3161 `TimeStampToken` stored inside a PDF `/SubFilter /ETSI.RFC3161`
/// hexadecimal `/Contents` slot (trailing zero padding permitted) against its ByteRange slices.
pub fn verify_pdf_timestamp_slices(token_der: &[u8], slices: &[&[u8]]) -> TimestampCheck {
    verify_token_inner(token_der, slices, true)
}

/// Extract the message-imprint [`DigestAlgorithm`] from a DER RFC 3161 `TimeStampToken`.
pub(crate) fn extract_tst_hash_algorithm(token_der: &[u8]) -> Option<DigestAlgorithm> {
    if token_der.is_empty() || token_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return None;
    }
    let content = ContentInfo::from_der(token_der).ok()?;
    if content.content_type != SIGNED_DATA {
        return None;
    }
    let sd: SignedData = content.content.decode_as().ok()?;
    if sd.encap_content_info.econtent_type != ID_CT_TST_INFO {
        return None;
    }
    let tst_bytes = sd
        .encap_content_info
        .econtent
        .as_ref()?
        .decode_as::<der::asn1::OctetStringRef<'_>>()
        .ok()?
        .as_bytes();
    parse_tst_info(tst_bytes).ok().map(|tst| tst.hash_algorithm)
}

/// Inspect a CMS `SignerInfo`'s unsigned attributes for all `id-aa-signatureTimeStampToken`
/// (`1.2.840.113549.1.9.16.2.14`) values and verify each against `signer.signature` bytes.
pub(crate) fn verify_all_cades_timestamps(signer: &SignerInfo) -> Vec<TimestampCheck> {
    let Some(unsigned) = signer.unsigned_attrs.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for attr in unsigned
        .iter()
        .filter(|attr| attr.oid == ID_AA_SIGNATURE_TIMESTAMP_TOKEN)
    {
        for value in attr.values.iter().take(16) {
            let Ok(token_der) = value.to_der() else {
                out.push(TimestampCheck::from(Integrity::Invalid));
                continue;
            };
            out.push(verify_token_inner(
                &token_der,
                &[signer.signature.as_bytes()],
                false,
            ));
        }
    }
    out
}

/// Inspect a CMS `SignerInfo`'s signed attributes for all `id-aa-ets-contentTimestamp`
/// (`1.2.840.113549.1.9.16.2.20`) tokens and verify each against `content`.
pub(crate) fn verify_all_content_timestamps(
    signer: &SignerInfo,
    content: &[u8],
) -> Vec<TimestampCheck> {
    let Some(signed) = signer.signed_attrs.as_ref() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for attr in signed
        .iter()
        .filter(|attr| attr.oid == ID_AA_ETS_CONTENT_TIMESTAMP)
    {
        for value in attr.values.iter().take(16) {
            let Ok(token_der) = value.to_der() else {
                out.push(TimestampCheck::from(Integrity::Invalid));
                continue;
            };
            out.push(verify_token_inner(&token_der, &[content], false));
        }
    }
    out
}

/// Inspect a CMS `SignerInfo`'s unsigned attributes for `id-aa-signatureTimeStampToken`
/// (`1.2.840.113549.1.9.16.2.14`) and verify it against `signer.signature` bytes.
pub(crate) fn verify_cades_timestamp(signer: &SignerInfo) -> Option<TimestampCheck> {
    verify_all_cades_timestamps(signer).into_iter().next()
}

#[derive(Clone, Copy)]
enum ExpectedImprint<'a> {
    Slices(&'a [&'a [u8]]),
    Digest(DigestAlgorithm, &'a [u8]),
    Any,
}

fn verify_token_inner(token_der: &[u8], slices: &[&[u8]], padded: bool) -> TimestampCheck {
    match verify_token_result(token_der, slices, padded) {
        Ok(check) => check,
        Err(status) => TimestampCheck::from(status),
    }
}

fn verify_token_result(
    token_der: &[u8],
    slices: &[&[u8]],
    padded: bool,
) -> Result<TimestampCheck, Integrity> {
    verify_token_with_tst(token_der, ExpectedImprint::Slices(slices), padded)
        .map(|(check, _)| check)
}

fn verify_token_with_tst(
    token_der: &[u8],
    expected_imprint: ExpectedImprint<'_>,
    padded: bool,
) -> Result<(TimestampCheck, ParsedTstInfo), Integrity> {
    if token_der.is_empty() || token_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(Integrity::Unsupported);
    }
    let normalized;
    let effective = match SliceReader::new(token_der).ok().and_then(|mut r| {
        let _ = ContentInfo::decode(&mut r).ok()?;
        usize::try_from(r.position()).ok()
    }) {
        Some(pos)
            if token_der[pos..].is_empty()
                || (padded && token_der[pos..].iter().all(|b| *b == 0)) =>
        {
            token_der
        }
        _ => {
            normalized = normalize_ber_to_der(token_der, MAX_TIMESTAMP_TOKEN_BYTES, padded)
                .ok_or(Integrity::Invalid)?;
            normalized.as_slice()
        }
    };
    let mut reader = SliceReader::new(effective).map_err(|_| Integrity::Invalid)?;
    let content = ContentInfo::decode(&mut reader).map_err(|_| Integrity::Invalid)?;
    let pos = usize::try_from(reader.position()).map_err(|_| Integrity::Invalid)?;
    let remaining = &effective[pos..];
    if !(remaining.is_empty() || padded && remaining.iter().all(|b| *b == 0)) {
        return Err(Integrity::Invalid);
    }
    if content.content_type != SIGNED_DATA {
        return Err(Integrity::Unsupported);
    }
    let signed_data: SignedData = content
        .content
        .decode_as()
        .map_err(|_| Integrity::Invalid)?;
    if signed_data.encap_content_info.econtent_type != ID_CT_TST_INFO {
        return Err(Integrity::Unsupported);
    }
    if signed_data.signer_infos.0.len() != 1 {
        return Err(Integrity::Invalid);
    }
    let tst_info_bytes = signed_data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(Integrity::Invalid)?
        .decode_as::<der::asn1::OctetStringRef<'_>>()
        .map_err(|_| Integrity::Invalid)?
        .as_bytes();
    let signer = signed_data
        .signer_infos
        .0
        .get(0)
        .ok_or(Integrity::Invalid)?;
    // RFC 3161 §2.4.2 & RFC 5816 §2.2.1: TSA SignerInfo MUST carry SigningCertificate or SigningCertificateV2.
    let sig_check = check_signed_data_signer(
        &signed_data,
        signer,
        &|alg| Ok(alg.digest(tst_info_bytes)),
        Some(ID_CT_TST_INFO),
        CertBindingPolicy::RequireV1OrV2,
    )?;
    if sig_check.status != Integrity::Valid {
        return Err(sig_check.status);
    }
    // RFC 3161 §2.3: TSA certificate MUST include ExtendedKeyUsage id-kp-timeStamping (1.3.6.1.5.5.7.3.8).
    let tsa_cert_der = sig_check
        .certificate_der
        .as_deref()
        .ok_or(Integrity::Invalid)?;
    verify_tsa_certificate_eku(tsa_cert_der)?;
    let tst = parse_tst_info(tst_info_bytes)?;
    let matches_imprint = match expected_imprint {
        ExpectedImprint::Slices(slices) => {
            tst.hashed_message.as_slice() == tst.hash_algorithm.digest_slices(slices).as_slice()
        }
        ExpectedImprint::Digest(alg, digest) => {
            tst.hash_algorithm == alg && tst.hashed_message.as_slice() == digest
        }
        ExpectedImprint::Any => true,
    };
    if !matches_imprint {
        return Err(Integrity::Invalid);
    }
    Ok((
        TimestampCheck {
            status: Integrity::Valid,
            gen_time: Some(tst.gen_time.clone()),
            tsa_subject: sig_check.subject,
            tsa_issuer: sig_check.issuer,
            policy_oid: Some(tst.policy_oid.clone()),
            hash_algorithm: Some(tst.hash_algorithm),
            certificate_der: sig_check.certificate_der,
        },
        tst,
    ))
}

fn verify_tsa_certificate_eku(cert_der: &[u8]) -> Result<(), Integrity> {
    let cert = Certificate::from_der(cert_der).map_err(|_| Integrity::Invalid)?;
    let eku = cert
        .tbs_certificate
        .get::<ExtendedKeyUsage>()
        .map_err(|_| Integrity::Invalid)?
        .ok_or(Integrity::Invalid)?
        .1;
    if !eku.0.contains(&ID_KP_TIMESTAMPING) {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

/// Parse an RFC 3161 §2.4.2 `GeneralizedTime` UTC string (`YYYYMMDDHHMMSS[.digits]Z`),
/// allowing optional fractional seconds (permitted by RFC 3161 §2.4.2 unlike RFC 5280).
fn parse_rfc3161_gen_time(raw: &[u8]) -> Result<String, Integrity> {
    let text = std::str::from_utf8(raw).map_err(|_| Integrity::Invalid)?;
    let body = text.strip_suffix('Z').ok_or(Integrity::Invalid)?;
    if body.len() < 14 || !body.is_ascii() {
        return Err(Integrity::Invalid);
    }
    let (base, frac) = match body.split_once('.') {
        Some((b, f)) => {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|c| c.is_ascii_digit()) {
                return Err(Integrity::Invalid);
            }
            (b, Some(f))
        }
        None => (body, None),
    };
    if base.len() != 14 || !base.bytes().all(|c| c.is_ascii_digit()) {
        return Err(Integrity::Invalid);
    }
    let year: u16 = base[0..4].parse().map_err(|_| Integrity::Invalid)?;
    let month: u8 = base[4..6].parse().map_err(|_| Integrity::Invalid)?;
    let day: u8 = base[6..8].parse().map_err(|_| Integrity::Invalid)?;
    let hour: u8 = base[8..10].parse().map_err(|_| Integrity::Invalid)?;
    let minute: u8 = base[10..12].parse().map_err(|_| Integrity::Invalid)?;
    let second: u8 = base[12..14].parse().map_err(|_| Integrity::Invalid)?;
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return Err(Integrity::Invalid);
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap =
                (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
            if leap {
                29
            } else {
                28
            }
        }
        _ => return Err(Integrity::Invalid),
    };
    if day == 0 || day > max_day {
        return Err(Integrity::Invalid);
    }
    Ok(match frac {
        Some(f) => format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{f}Z"),
        None => format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"),
    })
}

pub(crate) fn parse_tst_info(bytes: &[u8]) -> Result<ParsedTstInfo, Integrity> {
    if bytes.is_empty() || bytes.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(Integrity::Unsupported);
    }
    let mut outer = SliceReader::new(bytes).map_err(|_| Integrity::Invalid)?;
    let parsed = outer
        .sequence(|reader| {
            let version = u8::decode(reader)?;
            let policy = ObjectIdentifier::decode(reader)?;
            let imprint = MessageImprint::decode(reader)?;
            let _serial = UintRef::decode(reader)?;
            let gen_time_any = der::Any::decode(reader)?;
            let mut nonce = None;
            // Drain optional trailing fields (accuracy, ordering, nonce, [0] tsa, [1] extensions).
            while !reader.is_finished() {
                let any = der::Any::decode(reader)?;
                if any.tag() == der::Tag::Integer && nonce.is_none() {
                    if let Ok(int) = any.decode_as::<UintRef<'_>>() {
                        nonce = Some(int.as_bytes().to_vec());
                    }
                }
            }
            Ok((version, policy, imprint, gen_time_any, nonce))
        })
        .map_err(|_| Integrity::Invalid)?;
    if !outer.is_finished() {
        return Err(Integrity::Invalid);
    }
    let (version, policy, imprint, gen_time_any, nonce) = parsed;
    if version != 1 {
        return Err(Integrity::Unsupported);
    }
    if gen_time_any.tag() != Tag::GeneralizedTime {
        return Err(Integrity::Invalid);
    }
    let gen_time_str = parse_rfc3161_gen_time(gen_time_any.value())?;
    if imprint
        .hash_algorithm
        .parameters
        .as_ref()
        .is_some_and(|p| !p.is_null())
    {
        return Err(Integrity::Unsupported);
    }
    let hash_algorithm =
        digest_algorithm(imprint.hash_algorithm.oid).ok_or(Integrity::Unsupported)?;
    Ok(ParsedTstInfo {
        policy_oid: policy.to_string(),
        hash_algorithm,
        hashed_message: imprint.hashed_message.as_bytes().to_vec(),
        gen_time: gen_time_str,
        nonce,
    })
}
