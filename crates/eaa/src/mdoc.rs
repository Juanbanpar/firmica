//! **ISO/IEC 18013-5 mdoc / mDL** CBOR credential verification (`IssuerSigned` +
//! `MobileSecurityObject` `COSE_Sign1` + Tag-24 `IssuerSignedItem` digests + optional
//! `DeviceSigned` `DeviceAuth` verification) and opt-in issuance.

use crate::{
    sd_jwt::{verify_ec_xy_signature, SdJwtStatusReference},
    EaaError, MAX_EAA_INPUT_BYTES,
};
use ciborium::Value;
use firmica_cbades::cose::{
    as_i128, build_sig_structure_sign1, cbor_int, decode_cbor_bounded, encode_cbor, encode_x5chain,
    map_get_int, map_get_text, sign_raw_cose_sign1, verify_cose_sign1_value, ALG_ES256, ALG_ES384,
    ALG_ES512, HDR_ALG, HDR_X5CHAIN, TAG_COSE_SIGN1, TAG_RFC3339_TDATE,
};
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm, SigningKey};
use std::collections::{BTreeMap, HashSet};

/// CBOR tag 24 (`embedded CBOR data item`, RFC 8949 §3.4.5.1) used by ISO/IEC 18013-5
/// for `MobileSecurityObjectBytes` and `IssuerSignedItemBytes`.
pub const TAG_EMBEDDED_CBOR: u64 = 24;

/// ISO/IEC 18013-5 `ValidityInfo` timestamps from a `MobileSecurityObject`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MdocValidityInfo {
    /// RFC 3339 signing timestamp (`signed`).
    pub signed: String,
    /// RFC 3339 validity start (`validFrom`).
    pub valid_from: String,
    /// RFC 3339 validity end (`validUntil`).
    pub valid_until: String,
    /// Optional expected update timestamp (`expectedUpdate`).
    pub expected_update: Option<String>,
}

/// One verified attribute (`IssuerSignedItem`) from an ISO/IEC 18013-5 mdoc namespace.
#[derive(Clone, Debug, PartialEq)]
pub struct MdocAttribute {
    /// MSO `digestID` matched by this item.
    pub digest_id: u64,
    /// ISO 18013-5 namespace (e.g. `"eu.europa.ec.eudi.pid.1"` or `"org.iso.18013.5.1"`).
    pub namespace: String,
    /// Attribute identifier (e.g. `"family_name"`, `"given_name"`, `"birth_date"`).
    pub element_identifier: String,
    /// Decoded CBOR element value.
    pub element_value: Value,
}

/// Cryptographically verified ISO/IEC 18013-5 mdoc / mDL credential.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedMdoc {
    /// Document type (e.g. `"eu.europa.ec.eudi.pid.1"` or `"org.iso.18013.5.1.mDL"`).
    pub doc_type: String,
    /// MSO version string (typically `"1.0"`).
    pub version: String,
    /// MSO digest algorithm (`SHA-256`, `SHA-384`, or `SHA-512`).
    pub digest_algorithm: DigestAlgorithm,
    /// MSO validity window (`signed`, `validFrom`, `validUntil`).
    pub validity_info: MdocValidityInfo,
    /// Verified issuer signature algorithm on `issuerAuth`.
    pub issuer_algorithm: SignatureAlgorithm,
    /// DER-encoded issuer certificate that verified `issuerAuth`.
    pub issuer_cert_der: Vec<u8>,
    /// Full `x5chain` carried in `issuerAuth`.
    pub issuer_chain_der: Vec<Vec<u8>>,
    /// All presented attributes whose Tag-24 CBOR bytes matched `MSO.valueDigests`.
    pub attributes: Vec<MdocAttribute>,
    /// Optional Token Status List reference from MSO `status.status_list`.
    pub status_reference: Option<SdJwtStatusReference>,
    /// Result of optional `DeviceSigned` verification (`Some(true)` if verified, `None` if absent).
    pub device_signed_verified: Option<bool>,
}

/// Options for opt-in ISO/IEC 18013-5 mdoc issuance ([`issue_mdoc`]).
#[derive(Clone, Debug)]
pub struct MdocIssueOptions {
    /// Document type (e.g. `"eu.europa.ec.eudi.pid.1"`).
    pub doc_type: String,
    /// Digest algorithm for `MSO.valueDigests` (`SHA-256`, `SHA-384`, or `SHA-512`).
    pub digest_algorithm: DigestAlgorithm,
    /// Validity timestamps (`signed`, `validFrom`, `validUntil`).
    pub validity_info: MdocValidityInfo,
    /// Namespace -> list of `(element_identifier, element_value, random_bytes)`.
    pub namespaces: BTreeMap<String, Vec<(String, Value, Vec<u8>)>>,
    /// Optional holder COSE_Key CBOR map embedded in `MSO.deviceKeyInfo.deviceKey`.
    pub device_key_cose: Option<Value>,
    /// Optional Token Status List reference embedded in `MSO.status.status_list`.
    pub status_reference: Option<SdJwtStatusReference>,
}

/// Issue a signed **ISO/IEC 18013-5 mdoc `Document`** CBOR structure with Tag-24
/// `IssuerSignedItem` digests inside a `MobileSecurityObject` signed via `COSE_Sign1`
/// (`issuerAuth` with `x5chain` in the unprotected header per ISO/IEC 18013-5 §9.1.2.4).
pub fn issue_mdoc(
    issuer_key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &MdocIssueOptions,
) -> Result<Vec<u8>, EaaError> {
    let issuer_signed = build_issuer_signed(issuer_key, algorithm, options)?;
    let document = Value::Map(vec![
        (
            Value::Text("docType".into()),
            Value::Text(options.doc_type.clone()),
        ),
        (Value::Text("issuerSigned".into()), issuer_signed),
    ]);
    encode_cbor(&document).map_err(|_| EaaError::InvalidMdoc)
}

/// Issue a bare **ISO/IEC 18013-5 `IssuerSigned`** CBOR map (`{ "nameSpaces", "issuerAuth" }`),
/// matching standalone issuer-signed mdoc attestations (e.g. EU DSS `MdocIssuerSignedDocumentValidator`).
pub fn issue_mdoc_issuer_signed(
    issuer_key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &MdocIssueOptions,
) -> Result<Vec<u8>, EaaError> {
    let issuer_signed = build_issuer_signed(issuer_key, algorithm, options)?;
    encode_cbor(&issuer_signed).map_err(|_| EaaError::InvalidMdoc)
}

/// Issue an **ISO/IEC 18013-5 `DeviceResponse`** CBOR map wrapping a single signed `Document`
/// (`{ "version": "1.0", "documents": [doc], "status": 0 }`).
pub fn issue_mdoc_device_response(
    issuer_key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &MdocIssueOptions,
) -> Result<Vec<u8>, EaaError> {
    let issuer_signed = build_issuer_signed(issuer_key, algorithm, options)?;
    let document = Value::Map(vec![
        (
            Value::Text("docType".into()),
            Value::Text(options.doc_type.clone()),
        ),
        (Value::Text("issuerSigned".into()), issuer_signed),
    ]);
    let device_response = Value::Map(vec![
        (Value::Text("version".into()), Value::Text("1.0".into())),
        (
            Value::Text("documents".into()),
            Value::Array(vec![document]),
        ),
        (Value::Text("status".into()), cbor_int(0)),
    ]);
    encode_cbor(&device_response).map_err(|_| EaaError::InvalidMdoc)
}

fn build_issuer_signed(
    issuer_key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &MdocIssueOptions,
) -> Result<Value, EaaError> {
    let digest_alg_name = match options.digest_algorithm {
        DigestAlgorithm::Sha256 => "SHA-256",
        DigestAlgorithm::Sha384 => "SHA-384",
        DigestAlgorithm::Sha512 => "SHA-512",
        _ => return Err(EaaError::UnsupportedAlgorithm),
    };

    let mut ns_items_map: Vec<(Value, Value)> = Vec::new();
    let mut value_digests_map: Vec<(Value, Value)> = Vec::new();

    for (ns, items) in &options.namespaces {
        let mut encoded_items = Vec::with_capacity(items.len());
        let mut digests = Vec::with_capacity(items.len());
        for (idx, (elem_id, elem_val, random)) in items.iter().enumerate() {
            let digest_id = idx as i128;
            let item_map = Value::Map(vec![
                (Value::Text("digestID".into()), cbor_int(digest_id)),
                (Value::Text("random".into()), Value::Bytes(random.clone())),
                (
                    Value::Text("elementIdentifier".into()),
                    Value::Text(elem_id.clone()),
                ),
                (Value::Text("elementValue".into()), elem_val.clone()),
            ]);
            let item_cbor = encode_cbor(&item_map).map_err(|_| EaaError::InvalidMdoc)?;
            let tagged_item = Value::Tag(TAG_EMBEDDED_CBOR, Box::new(Value::Bytes(item_cbor)));
            let tagged_bytes = encode_cbor(&tagged_item).map_err(|_| EaaError::InvalidMdoc)?;
            let digest = options.digest_algorithm.digest(&tagged_bytes);
            digests.push((cbor_int(digest_id), Value::Bytes(digest)));
            encoded_items.push(tagged_item);
        }
        ns_items_map.push((Value::Text(ns.clone()), Value::Array(encoded_items)));
        value_digests_map.push((Value::Text(ns.clone()), Value::Map(digests)));
    }

    let mut validity_entries = vec![
        (
            Value::Text("signed".into()),
            Value::Tag(
                TAG_RFC3339_TDATE,
                Box::new(Value::Text(options.validity_info.signed.clone())),
            ),
        ),
        (
            Value::Text("validFrom".into()),
            Value::Tag(
                TAG_RFC3339_TDATE,
                Box::new(Value::Text(options.validity_info.valid_from.clone())),
            ),
        ),
        (
            Value::Text("validUntil".into()),
            Value::Tag(
                TAG_RFC3339_TDATE,
                Box::new(Value::Text(options.validity_info.valid_until.clone())),
            ),
        ),
    ];
    if let Some(ref exp_up) = options.validity_info.expected_update {
        validity_entries.push((
            Value::Text("expectedUpdate".into()),
            Value::Tag(TAG_RFC3339_TDATE, Box::new(Value::Text(exp_up.clone()))),
        ));
    }

    let device_key_info = Value::Map(vec![(
        Value::Text("deviceKey".into()),
        options
            .device_key_cose
            .clone()
            .unwrap_or_else(|| Value::Map(Vec::new())),
    )]);

    let mut mso_entries = vec![
        (Value::Text("version".into()), Value::Text("1.0".into())),
        (
            Value::Text("digestAlgorithm".into()),
            Value::Text(digest_alg_name.into()),
        ),
        (
            Value::Text("valueDigests".into()),
            Value::Map(value_digests_map),
        ),
        (Value::Text("deviceKeyInfo".into()), device_key_info),
        (
            Value::Text("docType".into()),
            Value::Text(options.doc_type.clone()),
        ),
        (
            Value::Text("validityInfo".into()),
            Value::Map(validity_entries),
        ),
    ];
    if let Some(ref st) = options.status_reference {
        mso_entries.push((
            Value::Text("status".into()),
            Value::Map(vec![(
                Value::Text("status_list".into()),
                Value::Map(vec![
                    (Value::Text("uri".into()), Value::Text(st.uri.clone())),
                    (Value::Text("idx".into()), cbor_int(st.index as i128)),
                ]),
            )]),
        ));
    }

    let mso_inner = encode_cbor(&Value::Map(mso_entries)).map_err(|_| EaaError::InvalidMdoc)?;
    let mso_tagged = encode_cbor(&Value::Tag(
        TAG_EMBEDDED_CBOR,
        Box::new(Value::Bytes(mso_inner)),
    ))
    .map_err(|_| EaaError::InvalidMdoc)?;

    let id = issuer_key.identity();
    let mut all_certs = vec![id.certificate_der.clone()];
    all_certs.extend_from_slice(&id.additional_certificates);

    let issuer_auth_bytes = sign_raw_cose_sign1(
        issuer_key,
        algorithm,
        Vec::new(),
        vec![(cbor_int(HDR_X5CHAIN), encode_x5chain(&all_certs))],
        &mso_tagged,
        false,
        &[],
    )
    .map_err(|_| EaaError::InvalidSignature)?;
    let issuer_auth_val =
        match decode_cbor_bounded(&issuer_auth_bytes).map_err(|_| EaaError::InvalidMdoc)? {
            // ISO/IEC 18013-5 §9.1.2.4 specifies an untagged COSE_Sign1 array for `issuerAuth`.
            Value::Tag(TAG_COSE_SIGN1, inner) => *inner,
            other => other,
        };

    Ok(Value::Map(vec![
        (Value::Text("nameSpaces".into()), Value::Map(ns_items_map)),
        (Value::Text("issuerAuth".into()), issuer_auth_val),
    ]))
}

/// Verify an **ISO/IEC 18013-5 mdoc** `DeviceResponse`, `Document`, or bare `IssuerSigned`
/// CBOR structure offline.
///
/// Verifies `issuerAuth` (`COSE_Sign1`), unwraps Tag-24 `MobileSecurityObject`, checks
/// `MSO.docType == Document.docType` (when wrapped in a `Document`), verifies every presented
/// `IssuerSignedItem` Tag-24 digest against `MSO.valueDigests` (rejecting duplicates or tampered
/// values), and when `deviceSigned` + `session_transcript_cbor` are supplied, verifies
/// `deviceSignature` against `MSO.deviceKeyInfo.deviceKey`.
pub fn verify_mdoc(
    cbor_bytes: &[u8],
    session_transcript_cbor: Option<&[u8]>,
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<Vec<VerifiedMdoc>, EaaError> {
    if cbor_bytes.is_empty() || cbor_bytes.len() > MAX_EAA_INPUT_BYTES {
        return Err(EaaError::InputTooLarge);
    }
    let root = decode_cbor_bounded(cbor_bytes).map_err(|_| EaaError::InvalidMdoc)?;
    let root_map = root.as_map().ok_or(EaaError::InvalidMdoc)?;

    // Support DeviceResponse `{ "version", "documents": [...] }`, single `Document`,
    // and bare `IssuerSigned` `{ "nameSpaces", "issuerAuth" }`.
    if let Some(docs) = map_get_text(root_map, "documents").and_then(Value::as_array) {
        if docs.is_empty() || docs.len() > 16 {
            return Err(EaaError::InvalidMdoc);
        }
        let mut out = Vec::with_capacity(docs.len());
        for doc in docs {
            out.push(verify_single_document(
                doc,
                session_transcript_cbor,
                fallback_issuer_cert_der,
            )?);
        }
        Ok(out)
    } else if map_get_text(root_map, "issuerAuth").is_some()
        && map_get_text(root_map, "issuerSigned").is_none()
    {
        Ok(vec![verify_issuer_signed(
            root_map,
            None,
            None,
            session_transcript_cbor,
            fallback_issuer_cert_der,
        )?])
    } else {
        Ok(vec![verify_single_document(
            &root,
            session_transcript_cbor,
            fallback_issuer_cert_der,
        )?])
    }
}

fn verify_single_document(
    doc_val: &Value,
    session_transcript_cbor: Option<&[u8]>,
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<VerifiedMdoc, EaaError> {
    let doc_map = doc_val.as_map().ok_or(EaaError::InvalidMdoc)?;
    let doc_type = map_get_text(doc_map, "docType")
        .and_then(Value::as_text)
        .ok_or(EaaError::InvalidMdoc)?;
    let issuer_signed = map_get_text(doc_map, "issuerSigned")
        .and_then(Value::as_map)
        .ok_or(EaaError::InvalidMdoc)?;
    let dev_signed = map_get_text(doc_map, "deviceSigned").and_then(Value::as_map);
    verify_issuer_signed(
        issuer_signed,
        Some(doc_type),
        dev_signed.map(Vec::as_slice),
        session_transcript_cbor,
        fallback_issuer_cert_der,
    )
}

fn verify_issuer_signed(
    issuer_signed: &[(Value, Value)],
    expected_doc_type: Option<&str>,
    dev_signed: Option<&[(Value, Value)]>,
    session_transcript_cbor: Option<&[u8]>,
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<VerifiedMdoc, EaaError> {
    let issuer_auth_val = map_get_text(issuer_signed, "issuerAuth").ok_or(EaaError::InvalidMdoc)?;

    // 1. Verify `issuerAuth` COSE_Sign1 signature
    let verified_auth =
        verify_cose_sign1_value(issuer_auth_val, None, &[], fallback_issuer_cert_der)
            .map_err(|_| EaaError::InvalidSignature)?;
    let mso_payload = verified_auth.payload.ok_or(EaaError::InvalidMdoc)?;

    // 2. Unwrap Tag 24 `MobileSecurityObjectBytes` -> `MobileSecurityObject` map
    let mso_outer = decode_cbor_bounded(&mso_payload).map_err(|_| EaaError::InvalidMdoc)?;
    let mso_val = match mso_outer {
        Value::Tag(TAG_EMBEDDED_CBOR, inner) => {
            let b = inner.as_bytes().ok_or(EaaError::InvalidMdoc)?;
            decode_cbor_bounded(b).map_err(|_| EaaError::InvalidMdoc)?
        }
        other @ Value::Map(_) => other,
        _ => return Err(EaaError::InvalidMdoc),
    };
    let mso_map = mso_val.as_map().ok_or(EaaError::InvalidMdoc)?;

    let version = map_get_text(mso_map, "version")
        .and_then(Value::as_text)
        .unwrap_or("1.0")
        .to_string();
    let mso_doc_type = map_get_text(mso_map, "docType")
        .and_then(Value::as_text)
        .ok_or(EaaError::InvalidMdoc)?;
    if let Some(expected) = expected_doc_type {
        if mso_doc_type != expected {
            return Err(EaaError::InvalidMdoc);
        }
    }
    let doc_type = mso_doc_type.to_string();

    let digest_alg_str = map_get_text(mso_map, "digestAlgorithm")
        .and_then(Value::as_text)
        .ok_or(EaaError::InvalidMdoc)?;
    let digest_algorithm = match digest_alg_str {
        "SHA-256" => DigestAlgorithm::Sha256,
        "SHA-384" => DigestAlgorithm::Sha384,
        "SHA-512" => DigestAlgorithm::Sha512,
        _ => return Err(EaaError::UnsupportedAlgorithm),
    };

    let validity_map = map_get_text(mso_map, "validityInfo")
        .and_then(Value::as_map)
        .ok_or(EaaError::InvalidMdoc)?;
    let validity_info = MdocValidityInfo {
        signed: extract_tdate(map_get_text(validity_map, "signed")).ok_or(EaaError::InvalidMdoc)?,
        valid_from: extract_tdate(map_get_text(validity_map, "validFrom"))
            .ok_or(EaaError::InvalidMdoc)?,
        valid_until: extract_tdate(map_get_text(validity_map, "validUntil"))
            .ok_or(EaaError::InvalidMdoc)?,
        expected_update: extract_tdate(map_get_text(validity_map, "expectedUpdate")),
    };

    let value_digests = map_get_text(mso_map, "valueDigests")
        .and_then(Value::as_map)
        .ok_or(EaaError::InvalidMdoc)?;

    let status_reference = map_get_text(mso_map, "status")
        .and_then(Value::as_map)
        .and_then(|s| map_get_text(s, "status_list"))
        .and_then(Value::as_map)
        .and_then(|sl| {
            let uri = map_get_text(sl, "uri")?.as_text()?.to_string();
            let idx = usize::try_from(as_i128(map_get_text(sl, "idx")?)?).ok()?;
            Some(SdJwtStatusReference { uri, index: idx })
        });

    // 3. Verify every presented IssuerSignedItem digest against MSO.valueDigests
    let mut attributes = Vec::new();
    if let Some(namespaces) = map_get_text(issuer_signed, "nameSpaces").and_then(Value::as_map) {
        for (ns_key, items_val) in namespaces {
            let ns = ns_key.as_text().ok_or(EaaError::InvalidMdoc)?;
            let expected_ns_digests = map_get_text(value_digests, ns)
                .and_then(Value::as_map)
                .ok_or(EaaError::InvalidMdoc)?;
            let items = items_val.as_array().ok_or(EaaError::InvalidMdoc)?;
            let mut seen_ids = HashSet::new();
            for item_val in items {
                let (tagged_bytes, inner_bytes) = match item_val {
                    Value::Tag(TAG_EMBEDDED_CBOR, inner) => {
                        let b = inner.as_bytes().ok_or(EaaError::InvalidMdoc)?;
                        let tb = encode_cbor(item_val).map_err(|_| EaaError::InvalidMdoc)?;
                        (tb, b.as_slice())
                    }
                    _ => return Err(EaaError::InvalidMdoc),
                };
                let item_decoded =
                    decode_cbor_bounded(inner_bytes).map_err(|_| EaaError::InvalidMdoc)?;
                let item_map = item_decoded.as_map().ok_or(EaaError::InvalidMdoc)?;
                let digest_id_i128 = map_get_text(item_map, "digestID")
                    .and_then(as_i128)
                    .ok_or(EaaError::InvalidMdoc)?;
                let digest_id = u64::try_from(digest_id_i128).map_err(|_| EaaError::InvalidMdoc)?;
                if !seen_ids.insert(digest_id) {
                    return Err(EaaError::InvalidMdoc);
                }
                let expected_digest = map_get_int(expected_ns_digests, digest_id_i128)
                    .and_then(Value::as_bytes)
                    .ok_or(EaaError::InvalidMdoc)?;
                let actual_digest = digest_algorithm.digest(&tagged_bytes);
                if actual_digest != expected_digest.as_slice() {
                    return Err(EaaError::InvalidMdoc);
                }
                let element_identifier = map_get_text(item_map, "elementIdentifier")
                    .and_then(Value::as_text)
                    .ok_or(EaaError::InvalidMdoc)?
                    .to_string();
                let element_value = map_get_text(item_map, "elementValue")
                    .ok_or(EaaError::InvalidMdoc)?
                    .clone();
                attributes.push(MdocAttribute {
                    digest_id,
                    namespace: ns.to_string(),
                    element_identifier,
                    element_value,
                });
            }
        }
    }

    // 4. Optional `DeviceSigned` verification via MSO.deviceKeyInfo.deviceKey
    let device_signed_verified = if let Some(dev_signed) = dev_signed {
        let transcript_bytes = session_transcript_cbor.ok_or(EaaError::InvalidKeyBinding)?;
        let device_key_cose = map_get_text(mso_map, "deviceKeyInfo")
            .and_then(Value::as_map)
            .and_then(|dki| map_get_text(dki, "deviceKey"))
            .and_then(Value::as_map)
            .ok_or(EaaError::InvalidKeyBinding)?;
        verify_device_signed(dev_signed, &doc_type, transcript_bytes, device_key_cose)?;
        Some(true)
    } else {
        None
    };

    Ok(VerifiedMdoc {
        doc_type,
        version,
        digest_algorithm,
        validity_info,
        issuer_algorithm: verified_auth.algorithm,
        issuer_cert_der: verified_auth.leaf_certificate_der,
        issuer_chain_der: verified_auth.certificate_chain_der,
        attributes,
        status_reference,
        device_signed_verified,
    })
}

fn verify_device_signed(
    dev_signed: &[(Value, Value)],
    doc_type: &str,
    session_transcript_cbor: &[u8],
    device_key_cose: &[(Value, Value)],
) -> Result<(), EaaError> {
    let dev_namespaces =
        map_get_text(dev_signed, "nameSpaces").ok_or(EaaError::InvalidKeyBinding)?;
    let dev_auth = map_get_text(dev_signed, "deviceAuth")
        .and_then(Value::as_map)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let dev_sig_val =
        map_get_text(dev_auth, "deviceSignature").ok_or(EaaError::InvalidKeyBinding)?;

    let arr = match dev_sig_val {
        Value::Tag(TAG_COSE_SIGN1, inner) => inner.as_array().ok_or(EaaError::InvalidKeyBinding)?,
        Value::Array(arr) => arr,
        _ => return Err(EaaError::InvalidKeyBinding),
    };
    if arr.len() != 4 {
        return Err(EaaError::InvalidKeyBinding);
    }
    let protected_bytes = arr[0].as_bytes().ok_or(EaaError::InvalidKeyBinding)?;
    let sig_bytes = arr[3].as_bytes().ok_or(EaaError::InvalidKeyBinding)?;
    let protected_map = decode_cbor_bounded(protected_bytes)
        .map_err(|_| EaaError::InvalidKeyBinding)?
        .into_map()
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    let alg_id = map_get_int(&protected_map, HDR_ALG)
        .and_then(as_i128)
        .ok_or(EaaError::InvalidKeyBinding)?;

    let transcript_val =
        decode_cbor_bounded(session_transcript_cbor).map_err(|_| EaaError::InvalidKeyBinding)?;
    let dev_auth_struct = Value::Array(vec![
        Value::Text("DeviceAuthentication".into()),
        transcript_val,
        Value::Text(doc_type.into()),
        dev_namespaces.clone(),
    ]);
    let dev_auth_inner = encode_cbor(&dev_auth_struct).map_err(|_| EaaError::InvalidKeyBinding)?;
    let dev_auth_bytes = encode_cbor(&Value::Tag(
        TAG_EMBEDDED_CBOR,
        Box::new(Value::Bytes(dev_auth_inner)),
    ))
    .map_err(|_| EaaError::InvalidKeyBinding)?;

    let sig_structure = build_sig_structure_sign1(protected_bytes, &[], &dev_auth_bytes)
        .map_err(|_| EaaError::InvalidKeyBinding)?;

    // Parse EC2 COSE_Key (kty=2, crv=-1: 1=P-256, 2=P-384, 3=P-521; x=-2, y=-3)
    if map_get_int(device_key_cose, 1).and_then(as_i128) != Some(2) {
        return Err(EaaError::UnsupportedAlgorithm);
    }
    let crv_id = map_get_int(device_key_cose, -1)
        .and_then(as_i128)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let x = map_get_int(device_key_cose, -2)
        .and_then(Value::as_bytes)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let y = map_get_int(device_key_cose, -3)
        .and_then(Value::as_bytes)
        .ok_or(EaaError::InvalidKeyBinding)?;

    let (crv_name, alg_name) = match (crv_id, alg_id) {
        (1, ALG_ES256) => ("P-256", "ES256"),
        (2, ALG_ES384) => ("P-384", "ES384"),
        (3, ALG_ES512) => ("P-521", "ES512"),
        _ => return Err(EaaError::UnsupportedAlgorithm),
    };
    verify_ec_xy_signature(crv_name, alg_name, x, y, &sig_structure, sig_bytes)
}

fn extract_tdate(val: Option<&Value>) -> Option<String> {
    match val? {
        Value::Tag(TAG_RFC3339_TDATE, inner) => inner.as_text().map(ToOwned::to_owned),
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}
