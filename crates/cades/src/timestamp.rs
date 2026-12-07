//! Offline RFC 3161 `TimeStampToken` parsing and cryptographic verification.
//!
//! Verifies the CMS `SignedData` signature over `TSTInfo` (`id-ct-TSTInfo`) and
//! checks that `TSTInfo.messageImprint` matches the exact digest of the timestamped
//! bytes. Performs no network access, trust-chain validation, or revocation checks.

use crate::{
    verification::{check_signed_data_signer, digest_algorithm},
    ID_AA_SIGNATURE_TIMESTAMP_TOKEN, ID_CT_TST_INFO, SIGNED_DATA,
};
use cms::{
    content_info::ContentInfo,
    signed_data::{SignedData, SignerInfo},
};
use der::{
    asn1::{GeneralizedTime, ObjectIdentifier, OctetString, UintRef},
    Decode, Encode, Reader, Sequence, SliceReader, Tagged,
};
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use x509_cert::spki::AlgorithmIdentifierOwned;

/// Maximum accepted DER size of an RFC 3161 `TimeStampToken` (256 KiB).
pub const MAX_TIMESTAMP_TOKEN_BYTES: usize = 256 * 1024;

/// Parsed mandatory fields of an RFC 3161 `TSTInfo` structure.
#[derive(Clone, Debug)]
pub(crate) struct ParsedTstInfo {
    pub(crate) policy_oid: String,
    pub(crate) hash_algorithm: DigestAlgorithm,
    pub(crate) hashed_message: Vec<u8>,
    pub(crate) gen_time: String,
    #[allow(dead_code)]
    pub(crate) nonce: Option<Vec<u8>>,
}

#[derive(Sequence)]
struct MessageImprint {
    hash_algorithm: AlgorithmIdentifierOwned,
    hashed_message: OctetString,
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

/// Inspect a CMS `SignerInfo`'s unsigned attributes for `id-aa-signatureTimeStampToken`
/// (`1.2.840.113549.1.9.16.2.14`) and verify it against `signer.signature` bytes.
pub(crate) fn verify_cades_timestamp(signer: &SignerInfo) -> Option<TimestampCheck> {
    let unsigned = signer.unsigned_attrs.as_ref()?;
    let attr = unsigned
        .iter()
        .find(|attr| attr.oid == ID_AA_SIGNATURE_TIMESTAMP_TOKEN)?;
    let value = attr.values.get(0)?;
    let Ok(token_der) = value.to_der() else {
        return Some(TimestampCheck::from(Integrity::Invalid));
    };
    Some(verify_token_inner(
        &token_der,
        &[signer.signature.as_bytes()],
        false,
    ))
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
    if token_der.is_empty() || token_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(Integrity::Unsupported);
    }
    let mut reader = SliceReader::new(token_der).map_err(|_| Integrity::Invalid)?;
    let content = ContentInfo::decode(&mut reader).map_err(|_| Integrity::Invalid)?;
    let pos = usize::try_from(reader.position()).map_err(|_| Integrity::Invalid)?;
    let remaining = &token_der[pos..];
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
    let sig_check = check_signed_data_signer(
        &signed_data,
        signer,
        &|alg| Ok(alg.digest(tst_info_bytes)),
        Some(ID_CT_TST_INFO),
        false,
    )?;
    if sig_check.status != Integrity::Valid {
        return Err(sig_check.status);
    }
    let tst = parse_tst_info(tst_info_bytes)?;
    let expected = tst.hash_algorithm.digest_slices(slices);
    if tst.hashed_message.as_slice() != expected.as_slice() {
        return Err(Integrity::Invalid);
    }
    Ok(TimestampCheck {
        status: Integrity::Valid,
        gen_time: Some(tst.gen_time),
        tsa_subject: sig_check.subject,
        tsa_issuer: sig_check.issuer,
        policy_oid: Some(tst.policy_oid),
        certificate_der: sig_check.certificate_der,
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
            let gen_time = GeneralizedTime::decode(reader)?;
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
            Ok((version, policy, imprint, gen_time, nonce))
        })
        .map_err(|_| Integrity::Invalid)?;
    if !outer.is_finished() {
        return Err(Integrity::Invalid);
    }
    let (version, policy, imprint, gen_time, nonce) = parsed;
    if version != 1 {
        return Err(Integrity::Unsupported);
    }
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
    let dt = gen_time.to_date_time();
    let gen_time_str = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds()
    );
    Ok(ParsedTstInfo {
        policy_oid: policy.to_string(),
        hash_algorithm,
        hashed_message: imprint.hashed_message.as_bytes().to_vec(),
        gen_time: gen_time_str,
        nonce,
    })
}
