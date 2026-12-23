//! ETSI TS 119 152-1 CB-AdES B-B, B-T, B-LT, B-LTA, co-signing (`COSE_Sign`),
//! and counter-signing (`cSig`) creation and LTV upgrade functions.

use crate::{
    cose::{
        as_i128, build_sig_structure_sign, build_sig_structure_sign1, cbor_int, cose_alg_id,
        cose_hash_alg_id, decode_cbor_bounded, encode_cbor, encode_x5chain, map_get_int,
        sign_cose_input, HDR_ALG, HDR_CBADES_SIG_PID, HDR_CBADES_SIG_PL, HDR_CBADES_SIG_T,
        HDR_CBADES_SR_CMS, HDR_CBADES_U_HEADERS, HDR_CONTENT_TYPE, HDR_CRIT, HDR_KID, HDR_X5CHAIN,
        HDR_X5T, TAG_COSE_SIGN, TAG_COSE_SIGN1, TAG_EPOCH_TIME, UHDR_ARC_TST, UHDR_C_SIG,
        UHDR_SIG_TST, UHDR_VAL_DATA,
    },
    error::CbadesError,
};
use ciborium::Value;
use der::Decode;
use firmica_cades::MAX_TIMESTAMP_TOKEN_BYTES;
use firmica_signing::{
    format::{CommitmentType, SignaturePolicy, SignatureProductionPlace},
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES},
    verification::Integrity,
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_cert::Certificate;

/// Options controlling ETSI TS 119 152-1 CB-AdES protected header attributes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CbadesOptions {
    /// Optional COSE `content type` (label 3) media type string (e.g. `"application/cbor"`).
    pub content_type: Option<String>,
    /// Optional COSE `kid` (label 4) key identifier bytes.
    pub kid: Option<Vec<u8>>,
    /// Optional ETSI signature policy (`sigPId`, label 266).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signing production place (`sigPl`, label 263).
    pub production_place: Option<SignatureProductionPlace>,
    /// Optional commitment type indications (`srCms`, label 262).
    pub commitments: Vec<CommitmentType>,
    /// When `true`, omits the payload from the COSE structure (`payload = null`) for detached signing.
    pub detached: bool,
    /// When `true` (default: `false`), places `x5chain` in the protected header instead of unprotected.
    /// Per ETSI TS 119 152-1, `x5t` (SHA-256) is always included in the protected header to bind the
    /// signing certificate cryptographically regardless of where `x5chain` is placed.
    pub x5chain_in_protected: bool,
}

/// Validation data (certificates, CRLs, and OCSP responses) embedded in CB-AdES `valData` (B-LT).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CbadesValidationData {
    /// DER-encoded X.509 certificates (`xVals`).
    pub certificates_der: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs (`rVals.crlVals`).
    pub crls_der: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 OCSP responses (`rVals.ocspVals`).
    pub ocsps_der: Vec<Vec<u8>>,
}

/// Sign `payload` as an ETSI TS 119 152-1 **CB-AdES-B-B** `COSE_Sign1` (CBOR Tag 18).
pub fn sign_sign1(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, CbadesError> {
    if payload.len() > MAX_CONTENT_BYTES {
        return Err(CbadesError::InputTooLarge);
    }
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let (protected_bytes, unprotected_map) =
        build_cbades_headers(algorithm, &leaf_der, &chain_der, options, signing_time)?;
    let sig_structure = build_sig_structure_sign1(&protected_bytes, &[], payload)?;
    let sig_bytes = sign_cose_input(key, algorithm, &sig_structure)?;

    let payload_val = if options.detached {
        Value::Null
    } else {
        Value::Bytes(payload.to_vec())
    };
    let cose = Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(unprotected_map),
            payload_val,
            Value::Bytes(sig_bytes),
        ])),
    );
    encode_cbor(&cose)
}

/// Sign `payload` as an ETSI TS 119 152-1 **CB-AdES-B-T** `COSE_Sign1` by calling
/// `timestamp_fn` with the exact COSE signature bytes and embedding the verified RFC 3161
/// `TimeStampToken` inside `uHeaders[sigTst]`.
pub fn sign_sign1_with_timestamp<F>(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
    timestamp_fn: F,
) -> Result<Vec<u8>, CbadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, CbadesError>,
{
    let base = sign_sign1(key, payload, algorithm, options, signing_time)?;
    let (_, _, _, sig_bytes) = decode_sign1_parts(&base)?;
    let token_der = timestamp_fn(&sig_bytes)?;
    add_signature_timestamp(&base, &token_der)
}

/// Upgrade a CB-AdES-B-B `COSE_Sign1` to **CB-AdES-B-T** by verifying and appending an RFC 3161
/// `TimeStampToken` over the COSE signature bytes into `uHeaders` (`sigTst`, key `1`).
pub fn add_signature_timestamp(
    cbades_bytes: &[u8],
    timestamp_token_der: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    if timestamp_token_der.is_empty() || timestamp_token_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(CbadesError::InvalidTimestamp);
    }
    let (protected_bytes, mut unprotected_map, payload_val, sig_bytes) =
        decode_sign1_parts(cbades_bytes)?;
    let check = firmica_cades::verify_timestamp_token(timestamp_token_der, &[&sig_bytes]);
    if check.status != Integrity::Valid {
        return Err(CbadesError::InvalidTimestamp);
    }
    let tst_container = Value::Map(vec![(
        Value::Text("tstTokens".into()),
        Value::Array(vec![Value::Map(vec![(
            Value::Text("val".into()),
            Value::Bytes(timestamp_token_der.to_vec()),
        )])]),
    )]);
    append_u_header(&mut unprotected_map, UHDR_SIG_TST, tst_container)?;
    encode_sign1_parts(protected_bytes, unprotected_map, payload_val, sig_bytes)
}

/// Upgrade a CB-AdES-B-T `COSE_Sign1` to **CB-AdES-B-LT** by embedding certificates, CRLs,
/// and OCSP responses inside `uHeaders` (`valData`, key `2`).
pub fn add_validation_data(
    cbades_bytes: &[u8],
    data: &CbadesValidationData,
) -> Result<Vec<u8>, CbadesError> {
    if data.certificates_der.is_empty() && data.crls_der.is_empty() && data.ocsps_der.is_empty() {
        return Err(CbadesError::InvalidOptions);
    }
    for c in &data.certificates_der {
        if c.is_empty() || c.len() > MAX_CERTIFICATE_BYTES {
            return Err(CbadesError::InvalidCertificate);
        }
        Certificate::from_der(c).map_err(|_| CbadesError::InvalidCertificate)?;
    }
    let (protected_bytes, mut unprotected_map, payload_val, sig_bytes) =
        decode_sign1_parts(cbades_bytes)?;

    let mut val_map = Vec::new();
    if !data.certificates_der.is_empty() {
        val_map.push((
            Value::Text("xVals".into()),
            Value::Array(
                data.certificates_der
                    .iter()
                    .map(|c| Value::Bytes(c.clone()))
                    .collect(),
            ),
        ));
    }
    if !data.crls_der.is_empty() || !data.ocsps_der.is_empty() {
        let mut r_map = Vec::new();
        if !data.crls_der.is_empty() {
            r_map.push((
                Value::Text("crlVals".into()),
                Value::Array(
                    data.crls_der
                        .iter()
                        .map(|c| Value::Bytes(c.clone()))
                        .collect(),
                ),
            ));
        }
        if !data.ocsps_der.is_empty() {
            r_map.push((
                Value::Text("ocspVals".into()),
                Value::Array(
                    data.ocsps_der
                        .iter()
                        .map(|o| Value::Bytes(o.clone()))
                        .collect(),
                ),
            ));
        }
        val_map.push((Value::Text("rVals".into()), Value::Map(r_map)));
    }

    append_u_header(&mut unprotected_map, UHDR_VAL_DATA, Value::Map(val_map))?;
    encode_sign1_parts(protected_bytes, unprotected_map, payload_val, sig_bytes)
}

/// Compute the deterministic archive-timestamp message imprint input bytes for upgrading
/// a CB-AdES `COSE_Sign1` to **CB-AdES-B-LTA** (or adding a renewal `arcTst`).
///
/// Concatenates the protected header bytes, payload bytes (from `detached_payload` when detached),
/// COSE signature value bytes, and the CBOR encoding of every preceding `uHeaders` entry in order.
pub fn archive_timestamp_input(
    cbades_bytes: &[u8],
    detached_payload: Option<&[u8]>,
) -> Result<Vec<u8>, CbadesError> {
    let (protected_bytes, unprotected_map, payload_val, sig_bytes) =
        decode_sign1_parts(cbades_bytes)?;
    let effective_payload: &[u8] = match (&payload_val, detached_payload) {
        (Value::Bytes(b), None) => b.as_slice(),
        (Value::Null, Some(d)) => d,
        _ => return Err(CbadesError::InvalidOptions),
    };
    let u_entries = extract_u_headers(&unprotected_map)?;
    compute_arc_tst_input(&protected_bytes, effective_payload, &sig_bytes, &u_entries)
}

/// Upgrade a CB-AdES `COSE_Sign1` to **CB-AdES-B-LTA** (or append a renewal archive timestamp)
/// by verifying `archive_tst_der` over [`archive_timestamp_input`] and appending `arcTst`
/// (key `3`) to `uHeaders`.
pub fn add_archive_timestamp(
    cbades_bytes: &[u8],
    detached_payload: Option<&[u8]>,
    archive_tst_der: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    if archive_tst_der.is_empty() || archive_tst_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(CbadesError::InvalidTimestamp);
    }
    let expected_input = archive_timestamp_input(cbades_bytes, detached_payload)?;
    let check = firmica_cades::verify_timestamp_token(archive_tst_der, &[&expected_input]);
    if check.status != Integrity::Valid {
        return Err(CbadesError::InvalidTimestamp);
    }
    let (protected_bytes, mut unprotected_map, payload_val, sig_bytes) =
        decode_sign1_parts(cbades_bytes)?;
    let arc_container = Value::Map(vec![(
        Value::Text("tstTokens".into()),
        Value::Array(vec![Value::Map(vec![(
            Value::Text("val".into()),
            Value::Bytes(archive_tst_der.to_vec()),
        )])]),
    )]);
    append_u_header(&mut unprotected_map, UHDR_ARC_TST, arc_container)?;
    encode_sign1_parts(protected_bytes, unprotected_map, payload_val, sig_bytes)
}

/// Counter-sign a CB-AdES `COSE_Sign1` by signing its raw signature value bytes as an embedded
/// CB-AdES `COSE_Sign1` placed in `uHeaders` (`cSig`, key `6`).
pub fn countersign_sign1(
    existing_cbades: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, CbadesError> {
    let (protected_bytes, mut unprotected_map, payload_val, sig_bytes) =
        decode_sign1_parts(existing_cbades)?;
    let mut csig_opts = options.clone();
    csig_opts.detached = true;
    let csig_bytes = sign_sign1(key, &sig_bytes, algorithm, &csig_opts, signing_time)?;
    append_u_header(&mut unprotected_map, UHDR_C_SIG, Value::Bytes(csig_bytes))?;
    encode_sign1_parts(protected_bytes, unprotected_map, payload_val, sig_bytes)
}

/// Sign `payload` as a multi-signer RFC 9052 **`COSE_Sign`** (CBOR Tag 98) carrying an initial
/// CB-AdES `COSE_Signature` entry. Additional parallel signers can be appended via [`cosign_multi`].
pub fn sign_multi(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, CbadesError> {
    if payload.len() > MAX_CONTENT_BYTES {
        return Err(CbadesError::InputTooLarge);
    }
    let body_protected = encode_cbor(&Value::Map(Vec::new()))?;
    let sig_entry = build_cose_signature_entry(
        &body_protected,
        payload,
        key,
        algorithm,
        options,
        signing_time,
    )?;
    let payload_val = if options.detached {
        Value::Null
    } else {
        Value::Bytes(payload.to_vec())
    };
    let cose_sign = Value::Tag(
        TAG_COSE_SIGN,
        Box::new(Value::Array(vec![
            Value::Bytes(body_protected),
            Value::Map(Vec::new()),
            payload_val,
            Value::Array(vec![sig_entry]),
        ])),
    );
    encode_cbor(&cose_sign)
}

/// Append a parallel CB-AdES signer (`COSE_Signature`) to an existing RFC 9052 `COSE_Sign`
/// (CBOR Tag 98) without invalidating existing signatures.
pub fn cosign_multi(
    existing_cose_sign: &[u8],
    detached_payload: Option<&[u8]>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, CbadesError> {
    let val = decode_cbor_bounded(existing_cose_sign)?;
    let mut arr = match val {
        Value::Tag(TAG_COSE_SIGN, inner) => inner
            .into_array()
            .map_err(|_| CbadesError::InvalidStructure)?,
        _ => return Err(CbadesError::InvalidStructure),
    };
    if arr.len() != 4 {
        return Err(CbadesError::InvalidStructure);
    }
    let body_protected = arr[0]
        .as_bytes()
        .ok_or(CbadesError::InvalidStructure)?
        .clone();
    let effective_payload: &[u8] = match (&arr[2], detached_payload) {
        (Value::Bytes(b), None) => b.as_slice(),
        (Value::Null, Some(d)) => d,
        _ => return Err(CbadesError::InvalidOptions),
    };
    let new_entry = build_cose_signature_entry(
        &body_protected,
        effective_payload,
        key,
        algorithm,
        options,
        signing_time,
    )?;
    let sigs = arr[3].as_array_mut().ok_or(CbadesError::InvalidStructure)?;
    if sigs.len() >= 32 {
        return Err(CbadesError::InputTooLarge);
    }
    sigs.push(new_entry);
    encode_cbor(&Value::Tag(TAG_COSE_SIGN, Box::new(Value::Array(arr))))
}

fn build_cose_signature_entry(
    body_protected: &[u8],
    payload: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<Value, CbadesError> {
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let (sign_protected, sign_unprotected) =
        build_cbades_headers(algorithm, &leaf_der, &chain_der, options, signing_time)?;
    let sig_structure = build_sig_structure_sign(body_protected, &sign_protected, &[], payload)?;
    let sig_bytes = sign_cose_input(key, algorithm, &sig_structure)?;
    Ok(Value::Array(vec![
        Value::Bytes(sign_protected),
        Value::Map(sign_unprotected),
        Value::Bytes(sig_bytes),
    ]))
}

pub(crate) fn compute_arc_tst_input(
    protected_bytes: &[u8],
    payload: &[u8],
    sig_bytes: &[u8],
    preceding_u_headers: &[Value],
) -> Result<Vec<u8>, CbadesError> {
    let mut input =
        Vec::with_capacity(protected_bytes.len() + payload.len() + sig_bytes.len() + 64);
    input.extend_from_slice(protected_bytes);
    input.extend_from_slice(payload);
    input.extend_from_slice(sig_bytes);
    for entry in preceding_u_headers {
        input.extend_from_slice(&encode_cbor(entry)?);
    }
    Ok(input)
}

fn validate_key_certs(key: &dyn SigningKey) -> Result<(Vec<u8>, Vec<Vec<u8>>), CbadesError> {
    let id = key.identity();
    if id.certificate_der.is_empty()
        || id.certificate_der.len() > MAX_CERTIFICATE_BYTES
        || id.additional_certificates.len() >= MAX_CERTIFICATES
    {
        return Err(CbadesError::InvalidCertificate);
    }
    Certificate::from_der(&id.certificate_der).map_err(|_| CbadesError::InvalidCertificate)?;
    for extra in &id.additional_certificates {
        if extra.is_empty() || extra.len() > MAX_CERTIFICATE_BYTES {
            return Err(CbadesError::InvalidCertificate);
        }
        Certificate::from_der(extra).map_err(|_| CbadesError::InvalidCertificate)?;
    }
    Ok((
        id.certificate_der.clone(),
        id.additional_certificates.clone(),
    ))
}

type CborMap = Vec<(Value, Value)>;
type Sign1Parts = (Vec<u8>, CborMap, Value, Vec<u8>);

fn build_cbades_headers(
    algorithm: SignatureAlgorithm,
    leaf_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<(Vec<u8>, CborMap), CbadesError> {
    let alg_id = cose_alg_id(algorithm)?;
    let iat_secs = signing_time
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CbadesError::InvalidTime)?
        .as_secs();

    let mut all_certs = Vec::with_capacity(1 + chain_der.len());
    all_certs.push(leaf_der.to_vec());
    all_certs.extend_from_slice(chain_der);

    let x5t_val = Value::Array(vec![
        cbor_int(cose_hash_alg_id(DigestAlgorithm::Sha256)?),
        Value::Bytes(firmica_signing::certificate_fingerprint(leaf_der).to_vec()),
    ]);

    let mut protected = vec![(cbor_int(HDR_ALG), cbor_int(alg_id))];
    let mut crit = vec![cbor_int(HDR_CBADES_SIG_T)];

    if let Some(ref cty) = options.content_type {
        let trimmed = cty.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(CbadesError::InvalidOptions);
        }
        protected.push((cbor_int(HDR_CONTENT_TYPE), Value::Text(trimmed.into())));
    }
    if let Some(ref kid) = options.kid {
        if kid.is_empty() || kid.len() > 256 {
            return Err(CbadesError::InvalidOptions);
        }
        protected.push((cbor_int(HDR_KID), Value::Bytes(kid.clone())));
    }

    protected.push((cbor_int(HDR_X5T), x5t_val));

    let mut unprotected = Vec::new();
    if options.x5chain_in_protected {
        protected.push((cbor_int(HDR_X5CHAIN), encode_x5chain(&all_certs)));
    } else {
        unprotected.push((cbor_int(HDR_X5CHAIN), encode_x5chain(&all_certs)));
    }

    // `sigT` (label 260): CBOR Tag 1 Unix epoch seconds.
    protected.push((
        cbor_int(HDR_CBADES_SIG_T),
        Value::Tag(TAG_EPOCH_TIME, Box::new(cbor_int(i128::from(iat_secs)))),
    ));

    if !options.commitments.is_empty() {
        let arr: Vec<Value> = options
            .commitments
            .iter()
            .map(|c| {
                Value::Map(vec![(
                    Value::Text("commId".into()),
                    Value::Text(c.identifier.clone()),
                )])
            })
            .collect();
        protected.push((cbor_int(HDR_CBADES_SR_CMS), Value::Array(arr)));
        crit.push(cbor_int(HDR_CBADES_SR_CMS));
    }

    if let Some(ref place) = options.production_place {
        let mut p_map = Vec::new();
        if let Some(ref v) = place.city {
            p_map.push((
                Value::Text("addressLocality".into()),
                Value::Text(v.clone()),
            ));
        }
        if let Some(ref v) = place.state_or_province {
            p_map.push((Value::Text("addressRegion".into()), Value::Text(v.clone())));
        }
        if let Some(ref v) = place.postal_code {
            p_map.push((Value::Text("postalCode".into()), Value::Text(v.clone())));
        }
        if let Some(ref v) = place.country_name {
            p_map.push((Value::Text("addressCountry".into()), Value::Text(v.clone())));
        }
        if !p_map.is_empty() {
            protected.push((cbor_int(HDR_CBADES_SIG_PL), Value::Map(p_map)));
            crit.push(cbor_int(HDR_CBADES_SIG_PL));
        }
    }

    if let Some(ref policy) = options.policy {
        let mut pol_map = vec![(
            Value::Text("id".into()),
            Value::Text(policy.identifier.clone()),
        )];
        if !policy.hash.is_empty() {
            pol_map.push((
                Value::Text("hashVal".into()),
                Value::Bytes(policy.hash.clone()),
            ));
        }
        if let Some(ref uri) = policy.qualifier {
            pol_map.push((Value::Text("spUri".into()), Value::Text(uri.clone())));
        }
        protected.push((cbor_int(HDR_CBADES_SIG_PID), Value::Map(pol_map)));
        crit.push(cbor_int(HDR_CBADES_SIG_PID));
    }

    protected.push((cbor_int(HDR_CRIT), Value::Array(crit)));

    let protected_bytes = encode_cbor(&Value::Map(protected))?;
    Ok((protected_bytes, unprotected))
}

fn decode_sign1_parts(bytes: &[u8]) -> Result<Sign1Parts, CbadesError> {
    let val = decode_cbor_bounded(bytes)?;
    let mut arr = match val {
        Value::Tag(TAG_COSE_SIGN1, inner) => inner
            .into_array()
            .map_err(|_| CbadesError::InvalidStructure)?,
        Value::Array(arr) => arr,
        _ => return Err(CbadesError::InvalidStructure),
    };
    if arr.len() != 4 {
        return Err(CbadesError::InvalidStructure);
    }
    let sig_bytes = arr
        .pop()
        .and_then(|v| v.into_bytes().ok())
        .ok_or(CbadesError::InvalidStructure)?;
    let payload_val = arr.pop().ok_or(CbadesError::InvalidStructure)?;
    let unprotected = arr
        .pop()
        .and_then(|v| v.into_map().ok())
        .ok_or(CbadesError::InvalidStructure)?;
    let protected_bytes = arr
        .pop()
        .and_then(|v| v.into_bytes().ok())
        .ok_or(CbadesError::InvalidStructure)?;
    Ok((protected_bytes, unprotected, payload_val, sig_bytes))
}

fn encode_sign1_parts(
    protected_bytes: Vec<u8>,
    unprotected_map: Vec<(Value, Value)>,
    payload_val: Value,
    sig_bytes: Vec<u8>,
) -> Result<Vec<u8>, CbadesError> {
    let cose = Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(unprotected_map),
            payload_val,
            Value::Bytes(sig_bytes),
        ])),
    );
    encode_cbor(&cose)
}

fn append_u_header(
    unprotected: &mut Vec<(Value, Value)>,
    key: i128,
    value: Value,
) -> Result<(), CbadesError> {
    let entry = Value::Map(vec![(cbor_int(key), value)]);
    if let Some((_, existing)) = unprotected
        .iter_mut()
        .find(|(k, _)| as_i128(k) == Some(HDR_CBADES_U_HEADERS))
    {
        let arr = existing
            .as_array_mut()
            .ok_or(CbadesError::InvalidStructure)?;
        if arr.len() >= 128 {
            return Err(CbadesError::InputTooLarge);
        }
        arr.push(entry);
    } else {
        unprotected.push((cbor_int(HDR_CBADES_U_HEADERS), Value::Array(vec![entry])));
    }
    Ok(())
}

pub(crate) fn extract_u_headers(unprotected: &[(Value, Value)]) -> Result<Vec<Value>, CbadesError> {
    let Some(val) = map_get_int(unprotected, HDR_CBADES_U_HEADERS) else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or(CbadesError::InvalidStructure)?;
    Ok(arr.clone())
}
