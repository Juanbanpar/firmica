//! ETSI TS 119 152-1 CB-AdES B-B, B-T, B-LT, B-LTA, co-signing (`COSE_Sign`),
//! and counter-signing (`cSig`) creation and LTV upgrade functions.

use crate::{
    cose::{
        as_i128, build_sig_structure_sign, build_sig_structure_sign1, cbor_int, cose_alg_id,
        cose_hash_alg_id, decode_cbor_bounded, encode_cbor, encode_x5chain, map_get_int,
        sign_cose_input, CWT_CLAIM_IAT, HDR_ALG, HDR_CBADES_SIG_PID, HDR_CBADES_SIG_PL,
        HDR_CBADES_SR_CMS, HDR_CBADES_U_HEADERS, HDR_CONTENT_TYPE, HDR_CWT_CLAIMS, HDR_KID,
        HDR_X5CHAIN, HDR_X5T, OID_ID, PKI_OB_VAL, R_VALS_CRL_VALS, R_VALS_OCSP_VALS,
        SIG_PL_ADDRESS_COUNTRY, SIG_PL_ADDRESS_LOCALITY, SIG_PL_ADDRESS_REGION, SIG_PL_POSTAL_CODE,
        SIG_P_ID_DIG_ALG_VAL, SIG_P_ID_ID, SIG_P_ID_SIG_P_QUALS, SIG_P_QUAL_SP_URI, SR_CM_COMM_ID,
        TAG_COSE_SIGN, TAG_COSE_SIGN1, TST_CONTAINER_TST_TOKENS, TST_TOKEN_VAL, UHDR_ARC_TST,
        UHDR_C_SIG, UHDR_SIG_TST, UHDR_VAL_DATA, VAL_DATA_R_VALS, VAL_DATA_X_VALS,
        X509_OR_OTHER_X509_CERT,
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
    pub certificates: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs (`rVals.crlVals`).
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 OCSP responses (`rVals.ocspVals`).
    pub ocsps: Vec<Vec<u8>>,
}

impl CbadesValidationData {
    /// Construct validation data from DER-encoded certificates, CRLs, and OCSP responses.
    pub fn new(certificates: Vec<Vec<u8>>, crls: Vec<Vec<u8>>, ocsps: Vec<Vec<u8>>) -> Self {
        Self {
            certificates,
            crls,
            ocsps,
        }
    }
}

/// Sign `payload` as an ETSI TS 119 152-1 **CB-AdES-B-B** `COSE_Sign1` (CBOR Tag 18).
pub fn sign_sign1(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, CbadesError> {
    sign_sign1_inner(
        key,
        payload,
        algorithm,
        options,
        signing_time,
        None::<fn(&[u8]) -> Result<Vec<u8>, CbadesError>>,
    )
}

/// Sign `payload` as an ETSI TS 119 152-1 **CB-AdES-B-T** `COSE_Sign1` by calling
/// `timestamp_fn` with the exact COSE signature bytes and embedding the verified RFC 3161
/// `TimeStampToken` inside `uHeaders[sigTst]` in a single CBOR encode pass.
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
    sign_sign1_inner(
        key,
        payload,
        algorithm,
        options,
        signing_time,
        Some(timestamp_fn),
    )
}

fn sign_sign1_inner<F>(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &CbadesOptions,
    signing_time: SystemTime,
    timestamp_fn: Option<F>,
) -> Result<Vec<u8>, CbadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, CbadesError>,
{
    if payload.len() > MAX_CONTENT_BYTES {
        return Err(CbadesError::InputTooLarge);
    }
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let (protected_bytes, mut unprotected_map) =
        build_cbades_headers(algorithm, &leaf_der, &chain_der, options, signing_time)?;
    let sig_structure = build_sig_structure_sign1(&protected_bytes, &[], payload)?;
    let sig_bytes = sign_cose_input(key, algorithm, &sig_structure)?;

    if let Some(ts_fn) = timestamp_fn {
        let token_der = ts_fn(&sig_bytes)?;
        if token_der.is_empty() || token_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
            return Err(CbadesError::InvalidTimestamp);
        }
        let check = firmica_cades::verify_timestamp_token(&token_der, &[&sig_bytes]);
        if check.status != Integrity::Valid {
            return Err(CbadesError::InvalidTimestamp);
        }
        let tst_container = Value::Map(vec![(
            cbor_int(TST_CONTAINER_TST_TOKENS),
            Value::Array(vec![Value::Map(vec![(
                cbor_int(TST_TOKEN_VAL),
                Value::Bytes(token_der),
            )])]),
        )]);
        append_u_header(&mut unprotected_map, UHDR_SIG_TST, tst_container)?;
    }

    let payload_val = if options.detached {
        Value::Null
    } else {
        Value::Bytes(payload.to_vec())
    };
    encode_sign1_parts(protected_bytes, unprotected_map, payload_val, sig_bytes)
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
        cbor_int(TST_CONTAINER_TST_TOKENS),
        Value::Array(vec![Value::Map(vec![(
            cbor_int(TST_TOKEN_VAL),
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
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(CbadesError::InvalidOptions);
    }
    for c in &data.certificates {
        if c.is_empty() || c.len() > MAX_CERTIFICATE_BYTES {
            return Err(CbadesError::InvalidCertificate);
        }
        Certificate::from_der(c).map_err(|_| CbadesError::InvalidCertificate)?;
    }
    let (protected_bytes, mut unprotected_map, payload_val, sig_bytes) =
        decode_sign1_parts(cbades_bytes)?;

    let mut val_map = Vec::new();
    if !data.certificates.is_empty() {
        val_map.push((
            cbor_int(VAL_DATA_X_VALS),
            Value::Array(
                data.certificates
                    .iter()
                    .map(|c| {
                        Value::Map(vec![(
                            cbor_int(X509_OR_OTHER_X509_CERT),
                            Value::Map(vec![(cbor_int(PKI_OB_VAL), Value::Bytes(c.clone()))]),
                        )])
                    })
                    .collect(),
            ),
        ));
    }
    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        let mut r_map = Vec::new();
        if !data.crls.is_empty() {
            r_map.push((
                cbor_int(R_VALS_CRL_VALS),
                Value::Array(
                    data.crls
                        .iter()
                        .map(|c| Value::Map(vec![(cbor_int(PKI_OB_VAL), Value::Bytes(c.clone()))]))
                        .collect(),
                ),
            ));
        }
        if !data.ocsps.is_empty() {
            r_map.push((
                cbor_int(R_VALS_OCSP_VALS),
                Value::Array(
                    data.ocsps
                        .iter()
                        .map(|o| Value::Map(vec![(cbor_int(PKI_OB_VAL), Value::Bytes(o.clone()))]))
                        .collect(),
                ),
            ));
        }
        val_map.push((cbor_int(VAL_DATA_R_VALS), Value::Map(r_map)));
    }

    append_u_header(&mut unprotected_map, UHDR_VAL_DATA, Value::Map(val_map))?;
    encode_sign1_parts(protected_bytes, unprotected_map, payload_val, sig_bytes)
}

/// Compute the deterministic archive-timestamp message imprint input bytes for upgrading
/// a CB-AdES `COSE_Sign1` to **CB-AdES-B-LTA** (or adding a renewal `arcTst`).
///
/// Serializes the ETSI TS 119 152-1 V1.1.1 CBOR archive-timestamp input array:
/// `["Signature1", body_protected, h'', payload, signature, ...preceding_uHeaders]`
/// (with trailing `h''` when `uHeaders` is empty).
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
    compute_arc_tst_input(
        "Signature1",
        &protected_bytes,
        None,
        effective_payload,
        &sig_bytes,
        &u_entries,
    )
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
        cbor_int(TST_CONTAINER_TST_TOKENS),
        Value::Array(vec![Value::Map(vec![(
            cbor_int(TST_TOKEN_VAL),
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
    context: &str,
    body_protected: &[u8],
    sign_protected: Option<&[u8]>,
    payload: &[u8],
    sig_bytes: &[u8],
    preceding_u_headers: &[Value],
) -> Result<Vec<u8>, CbadesError> {
    let mut arr = Vec::with_capacity(6 + preceding_u_headers.len());
    arr.push(Value::Text(context.into()));
    arr.push(Value::Bytes(body_protected.to_vec()));
    if let Some(sp) = sign_protected {
        arr.push(Value::Bytes(sp.to_vec()));
    }
    // external_aad is empty byte string.
    arr.push(Value::Bytes(Vec::new()));
    arr.push(Value::Bytes(payload.to_vec()));
    arr.push(Value::Bytes(sig_bytes.to_vec()));
    if preceding_u_headers.is_empty() {
        arr.push(Value::Bytes(Vec::new()));
    } else {
        arr.extend(preceding_u_headers.iter().cloned());
    }
    encode_cbor(&Value::Array(arr))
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

    // ETSI TS 119 152-1 V1.1.1 claimed signing time via RFC 9597 CWT Claims (`15: { 6: iat }`).
    protected.push((
        cbor_int(HDR_CWT_CLAIMS),
        Value::Map(vec![(
            cbor_int(CWT_CLAIM_IAT),
            cbor_int(i128::from(iat_secs)),
        )]),
    ));

    if !options.commitments.is_empty() {
        let arr: Vec<Value> = options
            .commitments
            .iter()
            .map(|c| {
                Value::Map(vec![(
                    cbor_int(SR_CM_COMM_ID),
                    Value::Map(vec![(cbor_int(OID_ID), Value::Text(c.identifier.clone()))]),
                )])
            })
            .collect();
        protected.push((cbor_int(HDR_CBADES_SR_CMS), Value::Array(arr)));
    }

    if let Some(ref place) = options.production_place {
        let mut p_map = Vec::new();
        if let Some(ref v) = place.country_name {
            p_map.push((cbor_int(SIG_PL_ADDRESS_COUNTRY), Value::Text(v.clone())));
        }
        if let Some(ref v) = place.city {
            p_map.push((cbor_int(SIG_PL_ADDRESS_LOCALITY), Value::Text(v.clone())));
        }
        if let Some(ref v) = place.state_or_province {
            p_map.push((cbor_int(SIG_PL_ADDRESS_REGION), Value::Text(v.clone())));
        }
        if let Some(ref v) = place.postal_code {
            p_map.push((cbor_int(SIG_PL_POSTAL_CODE), Value::Text(v.clone())));
        }
        if !p_map.is_empty() {
            protected.push((cbor_int(HDR_CBADES_SIG_PL), Value::Map(p_map)));
        }
    }

    if let Some(ref policy) = options.policy {
        let mut pol_map = vec![(
            cbor_int(SIG_P_ID_ID),
            Value::Map(vec![(
                cbor_int(OID_ID),
                Value::Text(policy.identifier.clone()),
            )]),
        )];
        if !policy.hash.is_empty() {
            let digest_alg = match policy.hash_algorithm {
                firmica_signing::format::PolicyDigestAlgorithm::Sha1 => DigestAlgorithm::Sha1,
                firmica_signing::format::PolicyDigestAlgorithm::Sha256 => DigestAlgorithm::Sha256,
                firmica_signing::format::PolicyDigestAlgorithm::Sha384 => DigestAlgorithm::Sha384,
                firmica_signing::format::PolicyDigestAlgorithm::Sha512 => DigestAlgorithm::Sha512,
            };
            let hash_alg_id = cose_hash_alg_id(digest_alg)?;
            pol_map.push((
                cbor_int(SIG_P_ID_DIG_ALG_VAL),
                Value::Array(vec![
                    cbor_int(hash_alg_id),
                    Value::Bytes(policy.hash.clone()),
                ]),
            ));
        }
        if let Some(ref uri) = policy.qualifier {
            pol_map.push((
                cbor_int(SIG_P_ID_SIG_P_QUALS),
                Value::Array(vec![Value::Map(vec![(
                    cbor_int(SIG_P_QUAL_SP_URI),
                    Value::Text(uri.clone()),
                )])]),
            ));
        }
        protected.push((cbor_int(HDR_CBADES_SIG_PID), Value::Map(pol_map)));
    }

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
    // ETSI TS 119 152-1 V1.1.1 §4.5: each `uHeaders` component is a CBOR byte string
    // wrapping a single-entry CBOR map `{ key: value }` (`bstr .cbor { key => value }`).
    let wrapped_bytes = encode_cbor(&Value::Map(vec![(cbor_int(key), value)]))?;
    let entry = Value::Bytes(wrapped_bytes);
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
