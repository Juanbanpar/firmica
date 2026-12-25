//! ETSI TS 119 602 JSON binding (`specs-lote-json`) parser.

use super::model::{
    LoTEDigitalIdentity, LoTEEntityService, LoTEError, LoTEFormat, LoTEOtherPointer,
    LoTEServiceHistoryEntry, LoTEServiceStatus, LoTEServiceType, LoTESummary, LoTETrustedEntity,
    LoTEType, MAX_LOTE_BYTES,
};
use crate::time::parse_iso8601_time;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::limits::MAX_CERTIFICATE_BYTES;
use serde_json::{Map, Value};

/// Parse an unsigned (or already-unwrapped) ETSI TS 119 602 JSON LoTE/LoLoTE payload.
///
/// Sets [`LoTESummary::signature_verified`] to `false`. For cryptographic JAdES/JWS
/// signature verification against scheme-operator trust anchors, use
/// [`super::parse_verified_lote`].
pub fn parse_lote_json(json_bytes: &[u8]) -> Result<LoTESummary, LoTEError> {
    if json_bytes.is_empty() || json_bytes.len() > MAX_LOTE_BYTES {
        return Err(LoTEError::InputTooLarge);
    }
    let root: Value = serde_json::from_slice(json_bytes).map_err(|_| LoTEError::Invalid)?;
    let obj = root.as_object().ok_or(LoTEError::Invalid)?;

    // Support both direct root `{ "ListAndSchemeInformation": ... }` and wrapped `{ "ListOfTrustedEntities": { ... } }`.
    let body = get_key(
        obj,
        &["ListOfTrustedEntities", "listOfTrustedEntities", "LoTE"],
    )
    .and_then(Value::as_object)
    .unwrap_or(obj);

    let scheme_info = get_key(
        body,
        &["ListAndSchemeInformation", "listAndSchemeInformation"],
    )
    .and_then(Value::as_object)
    .ok_or(LoTEError::Invalid)?;

    let version_identifier = get_key(
        scheme_info,
        &["LoTEVersionIdentifier", "loteVersionIdentifier", "Version"],
    )
    .and_then(|v| match v {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    });

    let sequence_number = get_key(
        scheme_info,
        &["LoTESequenceNumber", "loteSequenceNumber", "SequenceNumber"],
    )
    .and_then(|v| match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    });

    let lote_type = get_key(scheme_info, &["LoTEType", "loteType", "Type"])
        .and_then(Value::as_str)
        .map(LoTEType::from_uri);

    let scheme_territory = get_key(scheme_info, &["SchemeTerritory", "schemeTerritory"])
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());

    let scheme_operator_name = get_key(scheme_info, &["SchemeOperatorName", "schemeOperatorName"])
        .and_then(extract_multilang_preferred);

    let scheme_name =
        get_key(scheme_info, &["SchemeName", "schemeName"]).and_then(extract_multilang_preferred);

    let issue_date_raw = get_key(scheme_info, &["ListIssueDateTime", "listIssueDateTime"])
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());
    let issue_time = issue_date_raw.as_deref().and_then(parse_iso8601_time);

    let next_update_raw =
        get_key(scheme_info, &["NextUpdate", "nextUpdate"]).and_then(|v| match v {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Object(m) => get_key(m, &["dateTime", "DateTime"])
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string()),
            _ => None,
        });
    let next_update_time = next_update_raw.as_deref().and_then(parse_iso8601_time);

    let scheme_information_uris = extract_uri_list(get_key(
        scheme_info,
        &["SchemeInformationURI", "schemeInformationURI"],
    ));

    // PointersToOtherLoTE may appear inside ListAndSchemeInformation OR at top-level body.
    let pointers_val = get_key(
        scheme_info,
        &[
            "PointersToOtherLoTE",
            "PointersToOtherLoTEs",
            "pointersToOtherLoTE",
            "pointersToOtherLoTEs",
        ],
    )
    .or_else(|| {
        get_key(
            body,
            &[
                "PointersToOtherLoTE",
                "PointersToOtherLoTEs",
                "pointersToOtherLoTE",
                "pointersToOtherLoTEs",
            ],
        )
    });
    let other_pointers = parse_pointers(pointers_val);

    let trusted_entities = parse_trusted_entities(
        get_key(body, &["TrustedEntitiesList", "trustedEntitiesList"]),
        scheme_territory.as_deref(),
    );

    Ok(LoTESummary {
        format: LoTEFormat::Json,
        version_identifier,
        sequence_number,
        lote_type,
        scheme_territory,
        scheme_operator_name,
        scheme_name,
        issue_date_raw,
        issue_time,
        next_update_raw,
        next_update_time,
        scheme_information_uris,
        trusted_entities,
        other_pointers,
        signature_verified: false,
        signer_certificate_der: None,
    })
}

fn get_key<'a>(map: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a Value> {
    keys.iter().find_map(|k| map.get(*k))
}

fn extract_multilang_preferred(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Array(items) => {
            let mut fallback = None;
            for item in items {
                if let Some(obj) = item.as_object() {
                    let lang = get_key(obj, &["lang", "language", "xml:lang"])
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let text = get_key(obj, &["value", "Name", "name", "uri", "URI"])
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(text) = text {
                        if lang.eq_ignore_ascii_case("en") {
                            return Some(text.to_string());
                        }
                        if fallback.is_none() {
                            fallback = Some(text.to_string());
                        }
                    }
                } else if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                    if fallback.is_none() {
                        fallback = Some(s.to_string());
                    }
                }
            }
            fallback
        }
        Value::Object(map) => {
            if let Some(en) = map.get("en").and_then(Value::as_str) {
                return Some(en.trim().to_string());
            }
            map.values()
                .find_map(Value::as_str)
                .map(|s| s.trim().to_string())
        }
        _ => None,
    }
}

fn extract_multilang_all(val: Option<&Value>) -> Vec<String> {
    let Some(val) = val else {
        return Vec::new();
    };
    match val {
        Value::String(s) => vec![s.trim().to_string()],
        Value::Array(items) => items
            .iter()
            .filter_map(|item| {
                if let Some(s) = item.as_str() {
                    let t = s.trim();
                    (!t.is_empty()).then(|| t.to_string())
                } else if let Some(obj) = item.as_object() {
                    get_key(obj, &["value", "Name", "name", "uri", "URI"])
                        .and_then(Value::as_str)
                        .map(|s| s.trim().to_string())
                } else {
                    None
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_uri_list(val: Option<&Value>) -> Vec<String> {
    extract_multilang_all(val)
}

fn parse_pointers(val: Option<&Value>) -> Vec<LoTEOtherPointer> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(location) = get_key(
            obj,
            &["LoTELocation", "loteLocation", "Location", "location"],
        )
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty()) else {
            continue;
        };
        let mut signing_certificates_der = Vec::new();
        if let Some(sdi) = get_key(
            obj,
            &[
                "ServiceDigitalIdentities",
                "serviceDigitalIdentities",
                "LoTESigningCertificates",
                "loteSigningCertificates",
            ],
        ) {
            for id in parse_digital_identities(Some(sdi)) {
                if let LoTEDigitalIdentity::X509Certificate(der) = id {
                    signing_certificates_der.push(der);
                }
            }
        }

        let qualifiers = get_key(
            obj,
            &["LoTEQualifiers", "loteQualifiers", "AdditionalInformation"],
        )
        .and_then(Value::as_object);
        let lookup = |keys: &[&str]| {
            get_key(obj, keys).or_else(|| qualifiers.and_then(|q| get_key(q, keys)))
        };

        let scheme_territory = lookup(&["SchemeTerritory", "schemeTerritory"])
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string());
        let lote_type = lookup(&["LoTEType", "loteType", "Type"])
            .and_then(Value::as_str)
            .map(LoTEType::from_uri);
        let mime_type = lookup(&["MimeType", "mimeType"])
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string());
        let scheme_operator_names =
            extract_multilang_all(lookup(&["SchemeOperatorName", "schemeOperatorName"]));

        out.push(LoTEOtherPointer {
            location: location.to_string(),
            scheme_territory,
            lote_type,
            mime_type,
            scheme_operator_names,
            signing_certificates_der,
        });
    }
    out
}

fn parse_trusted_entities(
    val: Option<&Value>,
    default_territory: Option<&str>,
) -> Vec<LoTETrustedEntity> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let info = get_key(
            obj,
            &["TrustedEntityInformation", "trustedEntityInformation"],
        )
        .and_then(Value::as_object);
        let name = info
            .and_then(|i| get_key(i, &["TEName", "teName", "Name", "name"]))
            .and_then(extract_multilang_preferred)
            .unwrap_or_default();
        let trade_names =
            extract_multilang_all(info.and_then(|i| get_key(i, &["TETradeName", "teTradeName"])));
        let information_uris = extract_uri_list(
            info.and_then(|i| get_key(i, &["TEInformationURI", "teInformationURI"])),
        );
        let territory = info
            .and_then(|i| get_key(i, &["Territory", "territory"]))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .or_else(|| default_territory.map(str::to_string));

        let services_val = get_key(
            obj,
            &["TrustedEntityServices", "trustedEntityServices", "Services"],
        );
        let services = parse_services(services_val);
        out.push(LoTETrustedEntity {
            name,
            trade_names,
            territory,
            information_uris,
            services,
        });
    }
    out
}

fn parse_services(val: Option<&Value>) -> Vec<LoTEEntityService> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let info = get_key(obj, &["ServiceInformation", "serviceInformation"])
            .and_then(Value::as_object)
            .unwrap_or(obj);
        let name =
            get_key(info, &["ServiceName", "serviceName"]).and_then(extract_multilang_preferred);
        let service_type = get_key(
            info,
            &[
                "ServiceTypeIdentifier",
                "serviceTypeIdentifier",
                "ServiceType",
            ],
        )
        .and_then(Value::as_str)
        .map(LoTEServiceType::from_uri)
        .unwrap_or_else(|| LoTEServiceType::Other(String::new()));
        let status = get_key(info, &["ServiceStatus", "serviceStatus"])
            .and_then(Value::as_str)
            .map(LoTEServiceStatus::from_uri)
            .unwrap_or_else(|| LoTEServiceStatus::Unknown(String::new()));
        let status_starting_time = get_key(info, &["StatusStartingTime", "statusStartingTime"])
            .and_then(Value::as_str)
            .and_then(parse_iso8601_time);
        let digital_identities = parse_digital_identities(get_key(
            info,
            &[
                "ServiceDigitalIdentity",
                "serviceDigitalIdentity",
                "ServiceDigitalIdentities",
                "serviceDigitalIdentities",
            ],
        ));
        let history = parse_service_history(get_key(obj, &["ServiceHistory", "serviceHistory"]));
        out.push(LoTEEntityService {
            name,
            service_type,
            status,
            status_starting_time,
            digital_identities,
            history,
        });
    }
    out
}

fn parse_service_history(val: Option<&Value>) -> Vec<LoTEServiceHistoryEntry> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let service_type = get_key(obj, &["ServiceTypeIdentifier", "serviceTypeIdentifier"])
            .and_then(Value::as_str)
            .map(LoTEServiceType::from_uri)
            .unwrap_or_else(|| LoTEServiceType::Other(String::new()));
        let status = get_key(obj, &["ServiceStatus", "serviceStatus"])
            .and_then(Value::as_str)
            .map(LoTEServiceStatus::from_uri)
            .unwrap_or_else(|| LoTEServiceStatus::Unknown(String::new()));
        let start_time = get_key(obj, &["StatusStartingTime", "statusStartingTime"])
            .and_then(Value::as_str)
            .and_then(parse_iso8601_time);
        out.push(LoTEServiceHistoryEntry {
            service_type,
            status,
            start_time,
        });
    }
    out
}

fn parse_digital_identities(val: Option<&Value>) -> Vec<LoTEDigitalIdentity> {
    let Some(val) = val else {
        return Vec::new();
    };
    let mut out = Vec::new();
    collect_digital_identities(val, &mut out, 0);
    out
}

fn collect_digital_identities(val: &Value, out: &mut Vec<LoTEDigitalIdentity>, depth: usize) {
    if depth > 8 {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_digital_identities(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            if let Some(certs) = get_key(
                map,
                &[
                    "X509Certificates",
                    "x509Certificates",
                    "X509Certificate",
                    "x509Certificate",
                ],
            ) {
                match certs {
                    Value::String(b64) => push_b64_cert(b64, out),
                    Value::Array(arr) => {
                        for item in arr {
                            if let Some(b64) = item.as_str() {
                                push_b64_cert(b64, out);
                            } else if let Some(inner) = item
                                .as_object()
                                .and_then(|o| get_key(o, &["val", "value", "X509Certificate"]))
                                .and_then(Value::as_str)
                            {
                                push_b64_cert(inner, out);
                            }
                        }
                    }
                    Value::Object(o) => {
                        if let Some(b64) = get_key(o, &["val", "value"]).and_then(Value::as_str) {
                            push_b64_cert(b64, out);
                        }
                    }
                    _ => {}
                }
            }
            if let Some(subject) = get_key(
                map,
                &[
                    "X509SubjectNames",
                    "x509SubjectNames",
                    "X509SubjectName",
                    "x509SubjectName",
                ],
            ) {
                for s in extract_multilang_all(Some(subject)) {
                    out.push(LoTEDigitalIdentity::X509SubjectName(s));
                }
            }
            if let Some(skis) = get_key(map, &["X509SKIs", "x509SKIs", "X509SKI", "x509SKI"]) {
                for s in extract_multilang_all(Some(skis)) {
                    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
                    if let Ok(raw) = B64.decode(&clean) {
                        if !raw.is_empty() && raw.len() <= 256 {
                            out.push(LoTEDigitalIdentity::X509Ski(raw));
                        }
                    }
                }
            }
            if let Some(jwks) = get_key(map, &["PublicKeyValues", "publicKeyValues", "JWK", "jwk"])
            {
                match jwks {
                    Value::Array(arr) => {
                        for j in arr {
                            out.push(LoTEDigitalIdentity::Jwk(j.clone()));
                        }
                    }
                    other @ Value::Object(_) => out.push(LoTEDigitalIdentity::Jwk(other.clone())),
                    _ => {}
                }
            }
            if let Some(uris) = get_key(map, &["URIs", "uris", "URI", "uri"]) {
                for u in extract_multilang_all(Some(uris)) {
                    out.push(LoTEDigitalIdentity::Uri(u));
                }
            }
            // Recurse into wrapper containers like `DigitalId` / `ServiceDigitalIdentity`.
            for key in [
                "DigitalId",
                "digitalId",
                "ServiceDigitalIdentity",
                "serviceDigitalIdentity",
            ] {
                if let Some(nested) = map.get(key) {
                    collect_digital_identities(nested, out, depth + 1);
                }
            }
        }
        Value::String(b64) => push_b64_cert(b64, out),
        _ => {}
    }
}

fn push_b64_cert(b64: &str, out: &mut Vec<LoTEDigitalIdentity>) {
    let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(der) = B64.decode(&clean) {
        if !der.is_empty() && der.len() <= MAX_CERTIFICATE_BYTES {
            out.push(LoTEDigitalIdentity::X509Certificate(der));
        }
    }
}
