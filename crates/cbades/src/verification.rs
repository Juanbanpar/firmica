//! Offline cryptographic verification, LTV inspection, and validation-data extraction
//! for ETSI TS 119 152-1 CB-AdES (`COSE_Sign1` and `COSE_Sign`).

use crate::{
    cose::{
        as_i128, build_sig_structure_sign, build_sig_structure_sign1, decode_cbor_bounded,
        extract_x5chain, map_get_int, map_get_text, parse_cose_alg_id, resolve_cose_alg_for_cert,
        verify_x5t, HDR_ALG, HDR_CBADES_SIG_PID, HDR_CBADES_SIG_PL, HDR_CBADES_SIG_T,
        HDR_CBADES_U_HEADERS, HDR_X5CHAIN, HDR_X5T, TAG_COSE_SIGN, TAG_COSE_SIGN1, TAG_EPOCH_TIME,
        TAG_RFC3339_TDATE, UHDR_ARC_TST, UHDR_C_SIG, UHDR_SIG_TST, UHDR_VAL_DATA,
    },
    encoding::{compute_arc_tst_input, extract_u_headers, CbadesValidationData},
    error::CbadesError,
};
use ciborium::Value;
use der::Decode;
use firmica_signing::{
    format::SignatureProductionPlace,
    verification::{check_signature, Integrity, SignatureCheck, TimestampCheck},
};
use x509_cert::Certificate;

/// Summary of CB-AdES LTV (`uHeaders`) material embedded in a signature.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CbadesLtvSummary {
    /// Whether a verified `sigTst` signature timestamp is present (B-T).
    pub has_signature_timestamp: bool,
    /// Whether `valData` certificates or revocation values are present (B-LT).
    pub has_validation_data: bool,
    /// Number of verified `arcTst` archive timestamps present (B-LTA / renewals).
    pub archive_timestamp_count: usize,
    /// Number of X.509 certificates embedded in `valData.xVals`.
    pub cert_count: usize,
    /// Number of CRLs embedded in `valData.rVals.crlVals`.
    pub crl_count: usize,
    /// Number of OCSP responses embedded in `valData.rVals.ocspVals`.
    pub ocsp_count: usize,
}

/// Detailed verification breakdown for one CB-AdES signature (including timestamps and chain).
#[derive(Clone, Debug)]
pub struct CbadesSignatureDetails {
    /// Core cryptographic check (subject, issuer, status, algorithm, claimed time, primary timestamp).
    pub check: SignatureCheck,
    /// Full certificate chain carried in `x5chain` (leaf first).
    pub certificate_chain_der: Vec<Vec<u8>>,
    /// All verified signature timestamps (`sigTst`).
    pub signature_timestamps: Vec<TimestampCheck>,
    /// All verified archive timestamps (`arcTst`).
    pub archive_timestamps: Vec<TimestampCheck>,
    /// Embedded LTV validation data (`valData`).
    pub validation_data: CbadesValidationData,
}

/// Verify an attached CB-AdES `COSE_Sign1` or `COSE_Sign` signature offline.
pub fn verify(bytes: &[u8]) -> Result<Vec<SignatureCheck>, CbadesError> {
    verify_detached(bytes, None)
}

/// Verify an attached or detached CB-AdES `COSE_Sign1` or `COSE_Sign` signature offline.
pub fn verify_detached(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
) -> Result<Vec<SignatureCheck>, CbadesError> {
    let details = extract_signature_details(bytes, detached_payload)?;
    Ok(details.into_iter().map(|d| d.check).collect())
}

/// Extract full verification details (signature check, timestamps, validation data, and
/// recursive `cSig` counter-signatures) from a CB-AdES `COSE_Sign1` or `COSE_Sign`.
pub fn extract_signature_details(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
) -> Result<Vec<CbadesSignatureDetails>, CbadesError> {
    let val = decode_cbor_bounded(bytes)?;
    match &val {
        Value::Tag(TAG_COSE_SIGN1, inner) => {
            let arr = inner.as_array().ok_or(CbadesError::InvalidStructure)?;
            verify_sign1_array(arr, detached_payload, false, 0)
        }
        Value::Tag(TAG_COSE_SIGN, inner) => {
            let arr = inner.as_array().ok_or(CbadesError::InvalidStructure)?;
            verify_sign_multi_array(arr, detached_payload)
        }
        Value::Array(arr) if arr.len() == 4 => verify_sign1_array(arr, detached_payload, false, 0),
        _ => Err(CbadesError::InvalidStructure),
    }
}

/// Inspect the LTV (`sigTst`, `valData`, `arcTst`) contents of a CB-AdES signature.
pub fn inspect_ltv(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
) -> Result<CbadesLtvSummary, CbadesError> {
    let details = extract_signature_details(bytes, detached_payload)?;
    let mut summary = CbadesLtvSummary::default();
    for d in details {
        if d.check.is_countersignature {
            continue;
        }
        if d.signature_timestamps
            .iter()
            .any(|t| t.status == Integrity::Valid)
        {
            summary.has_signature_timestamp = true;
        }
        summary.archive_timestamp_count += d
            .archive_timestamps
            .iter()
            .filter(|t| t.status == Integrity::Valid)
            .count();
        summary.cert_count += d.validation_data.certificates_der.len();
        summary.crl_count += d.validation_data.crls_der.len();
        summary.ocsp_count += d.validation_data.ocsps_der.len();
    }
    summary.has_validation_data =
        summary.cert_count > 0 || summary.crl_count > 0 || summary.ocsp_count > 0;
    Ok(summary)
}

/// Extract all embedded validation data (`valData` + `x5chain` certs) from a CB-AdES signature.
pub fn extract_validation_data(
    bytes: &[u8],
    detached_payload: Option<&[u8]>,
) -> Result<CbadesValidationData, CbadesError> {
    let details = extract_signature_details(bytes, detached_payload)?;
    let mut merged = CbadesValidationData::default();
    for d in details {
        for c in d.certificate_chain_der {
            if !merged.certificates_der.contains(&c) {
                merged.certificates_der.push(c);
            }
        }
        for c in d.validation_data.certificates_der {
            if !merged.certificates_der.contains(&c) {
                merged.certificates_der.push(c);
            }
        }
        for crl in d.validation_data.crls_der {
            if !merged.crls_der.contains(&crl) {
                merged.crls_der.push(crl);
            }
        }
        for ocsp in d.validation_data.ocsps_der {
            if !merged.ocsps_der.contains(&ocsp) {
                merged.ocsps_der.push(ocsp);
            }
        }
    }
    Ok(merged)
}

fn verify_sign1_array(
    arr: &[Value],
    detached_payload: Option<&[u8]>,
    is_countersignature: bool,
    depth: usize,
) -> Result<Vec<CbadesSignatureDetails>, CbadesError> {
    if depth > 8 || arr.len() != 4 {
        return Err(CbadesError::InvalidStructure);
    }
    let protected_bytes = arr[0].as_bytes().ok_or(CbadesError::InvalidStructure)?;
    let unprotected_map = arr[1].as_map().ok_or(CbadesError::InvalidStructure)?;
    let effective_payload: &[u8] = match (&arr[2], detached_payload) {
        (Value::Bytes(b), None) => b.as_slice(),
        (Value::Null, Some(d)) => d,
        _ => return Err(CbadesError::InvalidOptions),
    };
    let sig_bytes = arr[3].as_bytes().ok_or(CbadesError::InvalidStructure)?;

    let sig_structure = build_sig_structure_sign1(protected_bytes, &[], effective_payload)?;
    let (primary, countersigs) = verify_single_signature(
        protected_bytes,
        unprotected_map,
        effective_payload,
        &sig_structure,
        sig_bytes,
        is_countersignature,
        depth,
    )?;
    let mut out = vec![primary];
    out.extend(countersigs);
    Ok(out)
}

fn verify_sign_multi_array(
    arr: &[Value],
    detached_payload: Option<&[u8]>,
) -> Result<Vec<CbadesSignatureDetails>, CbadesError> {
    if arr.len() != 4 {
        return Err(CbadesError::InvalidStructure);
    }
    let body_protected = arr[0].as_bytes().ok_or(CbadesError::InvalidStructure)?;
    let effective_payload: &[u8] = match (&arr[2], detached_payload) {
        (Value::Bytes(b), None) => b.as_slice(),
        (Value::Null, Some(d)) => d,
        _ => return Err(CbadesError::InvalidOptions),
    };
    let sigs = arr[3].as_array().ok_or(CbadesError::InvalidStructure)?;
    if sigs.is_empty() || sigs.len() > 32 {
        return Err(CbadesError::InvalidStructure);
    }
    let mut out = Vec::new();
    for entry in sigs {
        let parts = entry.as_array().ok_or(CbadesError::InvalidStructure)?;
        if parts.len() != 3 {
            return Err(CbadesError::InvalidStructure);
        }
        let sign_protected = parts[0].as_bytes().ok_or(CbadesError::InvalidStructure)?;
        let sign_unprotected = parts[1].as_map().ok_or(CbadesError::InvalidStructure)?;
        let sig_bytes = parts[2].as_bytes().ok_or(CbadesError::InvalidStructure)?;
        let sig_structure =
            build_sig_structure_sign(body_protected, sign_protected, &[], effective_payload)?;
        let (primary, countersigs) = verify_single_signature(
            sign_protected,
            sign_unprotected,
            effective_payload,
            &sig_structure,
            sig_bytes,
            false,
            0,
        )?;
        out.push(primary);
        out.extend(countersigs);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn verify_single_signature(
    protected_bytes: &[u8],
    unprotected_map: &[(Value, Value)],
    payload: &[u8],
    sig_structure: &[u8],
    sig_bytes: &[u8],
    is_countersignature: bool,
    depth: usize,
) -> Result<(CbadesSignatureDetails, Vec<CbadesSignatureDetails>), CbadesError> {
    let protected_map = if protected_bytes.is_empty() {
        Vec::new()
    } else {
        decode_cbor_bounded(protected_bytes)?
            .into_map()
            .map_err(|_| CbadesError::InvalidStructure)?
    };

    let alg_id = map_get_int(&protected_map, HDR_ALG)
        .or_else(|| map_get_int(unprotected_map, HDR_ALG))
        .and_then(as_i128)
        .ok_or(CbadesError::InvalidStructure)?;
    let base_alg = parse_cose_alg_id(alg_id).ok_or(CbadesError::UnsupportedAlgorithm)?;

    let x5chain_val = map_get_int(&protected_map, HDR_X5CHAIN)
        .or_else(|| map_get_int(unprotected_map, HDR_X5CHAIN))
        .ok_or(CbadesError::InvalidCertificate)?;
    let chain_der = extract_x5chain(x5chain_val)?;
    let leaf_der = &chain_der[0];
    let leaf_cert = Certificate::from_der(leaf_der).map_err(|_| CbadesError::InvalidCertificate)?;

    let x5t_ok = match map_get_int(&protected_map, HDR_X5T) {
        Some(x5t) => verify_x5t(x5t, leaf_der),
        None => true,
    };

    let resolved_alg = resolve_cose_alg_for_cert(base_alg, &leaf_cert);
    let fixed_ecdsa = resolved_alg.ecdsa_coord_len().is_some();
    let mut check = if x5t_ok {
        check_signature(
            &leaf_cert,
            resolved_alg,
            sig_structure,
            sig_bytes,
            fixed_ecdsa,
        )
    } else {
        Integrity::Invalid.into()
    };
    check.is_countersignature = is_countersignature;
    check.claimed_signing_time = extract_sig_t(&protected_map);
    check.policy = extract_policy_id(&protected_map);
    check.production_place = extract_production_place(&protected_map);

    // Inspect ordered `uHeaders` entries (`sigTst`, `valData`, `arcTst`, `cSig`).
    let u_entries = extract_u_headers(unprotected_map)?;
    let mut sig_timestamps = Vec::new();
    let mut arc_timestamps = Vec::new();
    let mut val_data = CbadesValidationData::default();
    let mut countersigs = Vec::new();

    for (idx, entry) in u_entries.iter().enumerate() {
        let Some(map) = entry.as_map() else {
            continue;
        };
        if map.len() != 1 {
            continue;
        }
        let Some(label) = as_i128(&map[0].0) else {
            continue;
        };
        let val = &map[0].1;
        match label {
            UHDR_SIG_TST => {
                for token in extract_tst_tokens(val) {
                    let ts_check = firmica_cades::verify_timestamp_token(&token, &[sig_bytes]);
                    sig_timestamps.push(ts_check);
                }
            }
            UHDR_VAL_DATA => {
                collect_val_data(val, &mut val_data);
            }
            UHDR_ARC_TST => {
                let arc_input =
                    compute_arc_tst_input(protected_bytes, payload, sig_bytes, &u_entries[..idx])?;
                for token in extract_tst_tokens(val) {
                    let ts_check = firmica_cades::verify_timestamp_token(&token, &[&arc_input]);
                    arc_timestamps.push(ts_check);
                }
            }
            UHDR_C_SIG => {
                if let Some(csig_bytes) = val.as_bytes() {
                    if let Ok(csig_val) = decode_cbor_bounded(csig_bytes) {
                        let inner_arr = match &csig_val {
                            Value::Tag(TAG_COSE_SIGN1, inner) => inner.as_array(),
                            Value::Array(a) => Some(a),
                            _ => None,
                        };
                        if let Some(a) = inner_arr {
                            if let Ok(mut parsed) =
                                verify_sign1_array(a, Some(sig_bytes), true, depth + 1)
                            {
                                countersigs.append(&mut parsed);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(primary_ts) = sig_timestamps
        .iter()
        .find(|t| t.status == Integrity::Valid)
        .or_else(|| sig_timestamps.first())
        .or_else(|| arc_timestamps.first())
    {
        check.timestamp = Some(primary_ts.clone());
    }

    // Confirm `uHeaders` presence doesn't collide with malformed non-array types.
    if let Some(raw_u) = map_get_int(unprotected_map, HDR_CBADES_U_HEADERS) {
        if raw_u.as_array().is_none() {
            return Err(CbadesError::InvalidStructure);
        }
    }

    let details = CbadesSignatureDetails {
        check,
        certificate_chain_der: chain_der,
        signature_timestamps: sig_timestamps,
        archive_timestamps: arc_timestamps,
        validation_data: val_data,
    };
    Ok((details, countersigs))
}

fn extract_sig_t(protected_map: &[(Value, Value)]) -> Option<String> {
    let val = map_get_int(protected_map, HDR_CBADES_SIG_T)?;
    match val {
        Value::Tag(TAG_RFC3339_TDATE, inner) => inner.as_text().map(ToOwned::to_owned),
        Value::Tag(TAG_EPOCH_TIME, inner) => as_i128(inner).map(format_unix_secs),
        Value::Integer(i) => Some(format_unix_secs(i128::from(*i))),
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn format_unix_secs(secs: i128) -> String {
    if secs < 0 {
        return secs.to_string();
    }
    let Ok(secs_u64) = u64::try_from(secs) else {
        return secs.to_string();
    };
    let Ok(dt) = der::DateTime::from_unix_duration(std::time::Duration::from_secs(secs_u64)) else {
        return secs.to_string();
    };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds()
    )
}

fn extract_policy_id(protected_map: &[(Value, Value)]) -> Option<String> {
    let map = map_get_int(protected_map, HDR_CBADES_SIG_PID)?.as_map()?;
    map_get_text(map, "id")?.as_text().map(ToOwned::to_owned)
}

fn extract_production_place(protected_map: &[(Value, Value)]) -> Option<SignatureProductionPlace> {
    let map = map_get_int(protected_map, HDR_CBADES_SIG_PL)?.as_map()?;
    let place = SignatureProductionPlace {
        city: map_get_text(map, "addressLocality")
            .and_then(Value::as_text)
            .map(ToOwned::to_owned),
        state_or_province: map_get_text(map, "addressRegion")
            .and_then(Value::as_text)
            .map(ToOwned::to_owned),
        postal_code: map_get_text(map, "postalCode")
            .and_then(Value::as_text)
            .map(ToOwned::to_owned),
        country_name: map_get_text(map, "addressCountry")
            .and_then(Value::as_text)
            .map(ToOwned::to_owned),
    };
    (!place.is_empty()).then_some(place)
}

fn extract_tst_tokens(val: &Value) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some(map) = val.as_map() else {
        return out;
    };
    let Some(tokens) = map_get_text(map, "tstTokens").and_then(Value::as_array) else {
        return out;
    };
    for tok in tokens {
        if let Some(b) = tok.as_bytes() {
            out.push(b.clone());
        } else if let Some(m) = tok.as_map() {
            if let Some(b) = map_get_text(m, "val").and_then(Value::as_bytes) {
                out.push(b.clone());
            }
        }
    }
    out
}

fn collect_val_data(val: &Value, out: &mut CbadesValidationData) {
    let Some(map) = val.as_map() else {
        return;
    };
    if let Some(x_vals) = map_get_text(map, "xVals").and_then(Value::as_array) {
        for item in x_vals {
            if let Some(b) = item.as_bytes() {
                out.certificates_der.push(b.clone());
            }
        }
    }
    if let Some(r_vals) = map_get_text(map, "rVals").and_then(Value::as_map) {
        if let Some(crls) = map_get_text(r_vals, "crlVals").and_then(Value::as_array) {
            for item in crls {
                if let Some(b) = item.as_bytes() {
                    out.crls_der.push(b.clone());
                }
            }
        }
        if let Some(ocsps) = map_get_text(r_vals, "ocspVals").and_then(Value::as_array) {
            for item in ocsps {
                if let Some(b) = item.as_bytes() {
                    out.ocsps_der.push(b.clone());
                }
            }
        }
    }
}
