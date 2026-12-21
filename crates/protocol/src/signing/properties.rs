use super::{decode, rubric::decode_rubric_image, RequestError};
use crate::envelope::MAX_PROPERTIES_BASE64_BYTES;
use firmica_signing::format::{
    is_valid_claimed_role, is_valid_oid, is_valid_pdf_metadata, is_valid_policy_text,
    supports_appearance_text, Appearance, AppearanceFont, AppearanceFontStyle, AppearanceStyle,
    CadesOptions, ContentMode, CountersignTarget, Format, PageTarget, PdfOptions,
    PolicyDigestAlgorithm, SignOperation, SignaturePlacement, SignaturePolicy, SignatureTemplate,
    XadesOptions, XmlMode, MAX_APPEARANCE_FONT_SIZE, MAX_APPEARANCE_PLACEMENTS, MAX_CLAIMED_ROLES,
    MIN_APPEARANCE_FONT_SIZE,
};
use std::collections::BTreeMap;

const PROPERTY_WHITESPACE: [char; 3] = [' ', '\t', '\x0c'];

pub(super) fn properties(encoded: Option<&str>) -> Result<BTreeMap<String, String>, RequestError> {
    let mut properties = BTreeMap::new();
    let Some(encoded) = encoded else {
        return Ok(properties);
    };
    if encoded.len() > MAX_PROPERTIES_BASE64_BYTES {
        return Err(RequestError::Invalid);
    }
    let bytes = decode(encoded)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| RequestError::Invalid)?;
    let mut raw_lines = split_physical_lines(text).into_iter();
    while let Some(first) = raw_lines.next() {
        let trimmed = first.trim_start_matches(PROPERTY_WHITESPACE);
        if trimmed.is_empty() || trimmed.starts_with(['#', '!']) {
            continue;
        }
        let mut logical = String::from(trimmed);
        while ends_with_continuation(&logical) {
            logical.pop();
            let Some(next) = raw_lines.next() else {
                return Err(RequestError::Invalid);
            };
            logical.push_str(next.trim_start_matches(PROPERTY_WHITESPACE));
        }
        let (raw_key, raw_value) = split_key_value(&logical);
        let key = unescape_property(raw_key)?;
        let value = unescape_property(raw_value)?;
        let value_limit = if key == "signatureRubricImage" {
            usize::MAX
        } else if key == "filter" || key == "filters" || key.starts_with("filters.") {
            16 * 1024
        } else {
            4096
        };
        if key.is_empty()
            || key.chars().any(char::is_control)
            || value.len() > value_limit
            || value
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(RequestError::Invalid);
        }
        if properties.insert(key, value).is_some() {
            return Err(RequestError::Invalid);
        }
    }
    Ok(properties)
}

fn split_physical_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            i += if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn ends_with_continuation(line: &str) -> bool {
    let trailing_backslashes = line.bytes().rev().take_while(|&b| b == b'\\').count();
    trailing_backslashes % 2 == 1
}

fn split_key_value(line: &str) -> (&str, &str) {
    let mut escaped = false;
    let mut separator = line.len();
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if matches!(ch, '=' | ':') || PROPERTY_WHITESPACE.contains(&ch) {
            separator = index;
            break;
        }
    }
    let (key, rest) = line.split_at(separator);
    let rest = rest.trim_start_matches(PROPERTY_WHITESPACE);
    let value = rest
        .strip_prefix(['=', ':'])
        .unwrap_or(rest)
        .trim_start_matches(PROPERTY_WHITESPACE);
    (key, value)
}

fn unescape_property(raw: &str) -> Result<String, RequestError> {
    if !raw.contains('\\') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(escaped) = chars.next() else {
            return Err(RequestError::Invalid);
        };
        match escaped {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'f' => out.push('\x0c'),
            '\\' => out.push('\\'),
            '=' => out.push('='),
            ':' => out.push(':'),
            ' ' => out.push(' '),
            '#' => out.push('#'),
            '!' => out.push('!'),
            ',' => out.push(','),
            ';' => out.push(';'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            '/' => out.push('/'),
            'u' => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    let Some(digit) = chars.next() else {
                        return Err(RequestError::Invalid);
                    };
                    if !digit.is_ascii_hexdigit() {
                        return Err(RequestError::Invalid);
                    }
                    hex.push(digit);
                }
                let code = u32::from_str_radix(&hex, 16).map_err(|_| RequestError::Invalid)?;
                let decoded = char::from_u32(code).ok_or(RequestError::Invalid)?;
                out.push(decoded);
            }
            // Java Properties.load() treats unrecognized backslash escapes as literal characters
            // (e.g. `\.`, `\-`, `\(`, `\)`, `\*` in regex/RFC 2254 filters).
            other => out.push(other),
        }
    }
    Ok(out)
}

fn take_pdf_metadata(
    properties: &mut BTreeMap<String, String>,
    key: &str,
) -> Result<Option<String>, RequestError> {
    let Some(value) = properties.remove(key) else {
        return Ok(None);
    };
    if !is_valid_pdf_metadata(&value) {
        return Err(RequestError::Unsupported);
    }
    Ok(Some(value))
}

pub(super) fn consume_select_cert_advisory(
    properties: &mut BTreeMap<String, String>,
) -> Result<(), RequestError> {
    consume_common_advisory(properties)?;
    if let Some(value) = properties.remove("expPolicy") {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(RequestError::Invalid);
        }
    }
    Ok(())
}

fn consume_common_advisory(properties: &mut BTreeMap<String, String>) -> Result<(), RequestError> {
    for key in [
        "headless",
        "showExpiredCertificates",
        "disableOpeningExternalStores",
    ] {
        if let Some(value) = properties.remove(key) {
            if !is_bool_str(&value) {
                return Err(RequestError::Invalid);
            }
        }
    }
    Ok(())
}

fn consume_sign_advisory(
    properties: &mut BTreeMap<String, String>,
    is_pades: bool,
) -> Result<(), RequestError> {
    consume_common_advisory(properties)?;
    for key in [
        "checkSignatures",
        "includeOnlySignningCertificate",
        "includeOnlySigningCertificate",
    ] {
        if let Some(value) = properties.remove(key) {
            if !is_bool_str(&value) {
                return Err(RequestError::Invalid);
            }
        }
    }
    if let Some(value) = properties.remove("signingCertificateV2") {
        if value.eq_ignore_ascii_case("true") {
            // Firmica always emits SigningCertificateV2.
        } else if value.eq_ignore_ascii_case("false") {
            return Err(RequestError::Unsupported);
        } else {
            return Err(RequestError::Invalid);
        }
    }
    if let Some(value) = properties.remove("profile") {
        let normalized = value.trim().to_ascii_lowercase();
        if !matches!(
            normalized.as_str(),
            "b-b" | "baseline-b" | "6.2.1" | "b-epes" | "epes"
        ) {
            return Err(RequestError::Unsupported);
        }
    }
    if is_pades {
        if let Some(value) = properties.remove("signatureSubFilter") {
            if !value.trim().eq_ignore_ascii_case("ETSI.CAdES.detached") {
                return Err(RequestError::Unsupported);
            }
        }
    }
    Ok(())
}

fn take_policy(
    properties: &mut BTreeMap<String, String>,
    require_oid: bool,
) -> Result<Option<SignaturePolicy>, RequestError> {
    let exp = properties.remove("expPolicy");
    let identifier = properties.remove("policyIdentifier");
    let hash_b64 = properties.remove("policyIdentifierHash");
    let hash_alg = properties.remove("policyIdentifierHashAlgorithm");
    let qualifier = properties.remove("policyQualifier");
    let description = properties.remove("policyDescription");

    let has_explicit = identifier.is_some()
        || hash_b64.is_some()
        || hash_alg.is_some()
        || qualifier.is_some()
        || description.is_some();

    let policy = match (exp, has_explicit) {
        (Some(_), true) => return Err(RequestError::Invalid),
        (Some(raw_exp), false) => {
            let trimmed = raw_exp.trim();
            if trimmed.is_empty()
                || trimmed.len() > 64
                || !trimmed.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(RequestError::Invalid);
            }
            match trimmed.to_ascii_lowercase().as_str() {
                "firmaage" | "firmaage19" => Some(SignaturePolicy::age_19()),
                "firmaage18" => Some(SignaturePolicy::age_18()),
                "facturae" | "facturae31" => Some(SignaturePolicy::facturae_31()),
                "facturae30" => Some(SignaturePolicy::facturae_30()),
                _ => return Err(RequestError::Unsupported),
            }
        }
        (None, false) => None,
        (None, true) => {
            let id = identifier.ok_or(RequestError::Invalid)?;
            let id = id.trim().to_owned();
            if !is_valid_policy_text(&id) {
                return Err(RequestError::Invalid);
            }
            // Policy hash must be supplied explicitly; Firmica never fetches policy URIs.
            let hash_b64 = hash_b64.ok_or(RequestError::Unsupported)?;
            let hash_alg = hash_alg.ok_or(RequestError::Unsupported)?;
            let hash_algorithm = parse_policy_digest_algorithm(&hash_alg)?;
            let hash = decode(hash_b64.trim())?;
            if hash.len() != hash_algorithm.digest_len() {
                return Err(RequestError::Invalid);
            }
            let qualifier = match qualifier {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    if !is_http_url(&trimmed) {
                        return Err(RequestError::Invalid);
                    }
                    Some(trimmed)
                }
                None => None,
            };
            let description = match description {
                Some(raw) => {
                    let trimmed = raw.trim().to_owned();
                    if !is_valid_policy_text(&trimmed) {
                        return Err(RequestError::Invalid);
                    }
                    Some(trimmed)
                }
                None => None,
            };
            let valid_id = if let Some(oid) = id
                .strip_prefix("urn:oid:")
                .or_else(|| id.strip_prefix("URN:OID:"))
            {
                is_valid_oid(oid)
            } else {
                is_valid_oid(&id) || is_http_url(&id)
            };
            if !valid_id {
                return Err(RequestError::Invalid);
            }
            Some(SignaturePolicy {
                identifier: id,
                hash,
                hash_algorithm,
                qualifier,
                description,
            })
        }
    };

    if let Some(ref policy) = policy {
        if !policy.is_valid() {
            return Err(RequestError::Invalid);
        }
        if require_oid && policy.oid().is_none() {
            return Err(RequestError::Unsupported);
        }
    }
    Ok(policy)
}

fn is_http_url(value: &str) -> bool {
    is_valid_policy_text(value)
        && value.is_ascii()
        && !value.bytes().any(|b| b.is_ascii_whitespace())
        && (value.starts_with("https://") || value.starts_with("http://"))
        && value.len() > "http://a".len()
}

fn parse_policy_digest_algorithm(raw: &str) -> Result<PolicyDigestAlgorithm, RequestError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sha1" | "sha-1" | "1.3.14.3.2.26" | "http://www.w3.org/2000/09/xmldsig#sha1" => {
            Ok(PolicyDigestAlgorithm::Sha1)
        }
        "sha256"
        | "sha-256"
        | "2.16.840.1.101.3.4.2.1"
        | "http://www.w3.org/2001/04/xmlenc#sha256" => Ok(PolicyDigestAlgorithm::Sha256),
        "sha384"
        | "sha-384"
        | "2.16.840.1.101.3.4.2.2"
        | "http://www.w3.org/2001/04/xmldsig-more#sha384" => Ok(PolicyDigestAlgorithm::Sha384),
        "sha512"
        | "sha-512"
        | "2.16.840.1.101.3.4.2.3"
        | "http://www.w3.org/2001/04/xmlenc#sha512" => Ok(PolicyDigestAlgorithm::Sha512),
        _ => Err(RequestError::Unsupported),
    }
}

fn take_claimed_roles(
    properties: &mut BTreeMap<String, String>,
) -> Result<Vec<String>, RequestError> {
    let Some(raw) = properties.remove("signerClaimedRoles") else {
        return Ok(Vec::new());
    };
    let mut roles = Vec::new();
    for part in raw.split('|') {
        let trimmed = part.trim();
        if !is_valid_claimed_role(trimmed) {
            return Err(RequestError::Invalid);
        }
        roles.push(trimmed.to_owned());
        if roles.len() > MAX_CLAIMED_ROLES {
            return Err(RequestError::Invalid);
        }
    }
    if roles.is_empty() {
        return Err(RequestError::Invalid);
    }
    Ok(roles)
}

fn is_bool_str(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("false")
}

/// Deterministic `format=AUTO` resolution matching AutoFirma's `SIGN_FORMAT_AUTO`
/// mapping: PDF -> PAdES, FacturaE 3.0–3.2.2 XML (on `sign`) -> FacturaE,
/// other UTF-8 XML -> XAdES Enveloped, everything else -> CAdES.
fn detect_auto_format(document: &[u8], operation: SignOperation) -> &'static str {
    if document.starts_with(b"%PDF-") {
        return "pades";
    }
    let body = document
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(document);
    let trimmed = body.trim_ascii_start();
    if trimmed.starts_with(b"<") {
        if let Ok(text) = std::str::from_utf8(trimmed) {
            if operation == SignOperation::Sign && looks_like_facturae_xml(text) {
                return "facturae";
            }
            return "xades enveloped";
        }
    }
    "cades"
}

fn looks_like_facturae_xml(xml: &str) -> bool {
    const FACTURAE_NAMESPACES: [&str; 5] = [
        "http://www.facturae.es/Facturae/2007/v3.0/Facturae",
        "http://www.facturae.es/Facturae/2007/v3.1/Facturae",
        "http://www.facturae.es/Facturae/2009/v3.2/Facturae",
        "http://www.facturae.es/Facturae/2014/v3.2.1/Facturae",
        "http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml",
    ];
    // Skip leading XML declaration, comments, and whitespace to inspect the root start tag.
    let mut rest = xml.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                return false;
            };
            rest = after[end + 2..].trim_start();
        } else if let Some(after) = rest.strip_prefix("<!--") {
            let Some(end) = after.find("-->") else {
                return false;
            };
            rest = after[end + 3..].trim_start();
        } else {
            break;
        }
    }
    let Some(after_lt) = rest.strip_prefix('<') else {
        return false;
    };
    let Some(gt) = after_lt.find('>') else {
        return false;
    };
    let open_tag = &after_lt[..gt];
    let qname = open_tag
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or_default();
    let local = qname.rsplit(':').next().unwrap_or_default();
    local == "Facturae" && FACTURAE_NAMESPACES.iter().any(|ns| open_tag.contains(ns))
}

pub(super) fn validate_deferred_format(
    name: &str,
    properties: &BTreeMap<String, String>,
    operation: SignOperation,
) -> Result<(), RequestError> {
    if name.trim().eq_ignore_ascii_case("auto") {
        // Defer exact format resolution until the local file is picked, but still
        // fail closed now if the properties are invalid for every AUTO candidate.
        let candidates: [&[u8]; 4] = [
            b"%PDF-1.4",
            b"<fe:Facturae xmlns:fe=\"http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml\"/>",
            b"<root/>",
            b"binary",
        ];
        let mut first_err = RequestError::Unsupported;
        for sample in candidates {
            match decode_format("auto", properties.clone(), sample, operation) {
                Ok(_) => return Ok(()),
                Err(RequestError::Invalid) => first_err = RequestError::Invalid,
                Err(RequestError::Unsupported) => {}
            }
        }
        return Err(first_err);
    }
    decode_format(name, properties.clone(), &[], operation).map(|_| ())
}

pub(super) fn decode_format(
    name: &str,
    mut properties: BTreeMap<String, String>,
    document: &[u8],
    operation: SignOperation,
) -> Result<Format, RequestError> {
    let normalized = name.trim().to_ascii_lowercase();
    let effective = if normalized == "auto" {
        detect_auto_format(document, operation)
    } else {
        normalized.as_str()
    };
    let is_pades = matches!(effective, "pades" | "adobe pdf" | "adobe pdf signed");
    let is_facturae = matches!(
        effective,
        "facturae"
            | "facturae30"
            | "facturae 3.0"
            | "facturae31"
            | "facturae 3.1"
            | "facturae32"
            | "facturae 3.2"
            | "facturae321"
            | "facturae 3.2.1"
            | "facturae322"
            | "facturae 3.2.2"
    );
    let is_xades_like = is_facturae
        || matches!(
            effective,
            "xades"
                | "xades enveloped"
                | "xades enveloping"
                | "xades detached"
                | "xades internally detached"
        );
    let countersign_target = match operation {
        SignOperation::Sign => CountersignTarget::Leafs,
        SignOperation::Cosign => {
            if is_facturae {
                return Err(RequestError::Unsupported);
            }
            CountersignTarget::Leafs
        }
        SignOperation::Countersign => {
            if is_pades || is_facturae {
                return Err(RequestError::Unsupported);
            }
            match properties.remove("target") {
                None => CountersignTarget::Leafs,
                Some(target) => match target.trim().to_ascii_lowercase().as_str() {
                    "leafs" => CountersignTarget::Leafs,
                    "tree" => CountersignTarget::Tree,
                    _ => return Err(RequestError::Unsupported),
                },
            }
        }
    };
    consume_sign_advisory(&mut properties, is_pades)?;
    let policy = take_policy(&mut properties, !is_xades_like)?;
    let claimed_roles = take_claimed_roles(&mut properties)?;
    let format = match effective {
        "cades" => {
            let mode = match properties.remove("mode") {
                None => match operation {
                    SignOperation::Cosign => ContentMode::Attached,
                    SignOperation::Sign | SignOperation::Countersign => ContentMode::Detached,
                },
                Some(mode) if mode.eq_ignore_ascii_case("explicit") => {
                    if operation == SignOperation::Cosign {
                        return Err(RequestError::Unsupported);
                    }
                    ContentMode::Detached
                }
                Some(mode) if mode.eq_ignore_ascii_case("implicit") => ContentMode::Attached,
                _ => return Err(RequestError::Unsupported),
            };
            Format::Cades(CadesOptions {
                mode,
                operation,
                countersign_target,
                policy,
                claimed_roles,
                production_place: None,
            })
        }
        "cades detached" | "cades explicit" => {
            if operation == SignOperation::Cosign {
                return Err(RequestError::Unsupported);
            }
            if properties
                .remove("mode")
                .is_some_and(|mode| !mode.eq_ignore_ascii_case("explicit"))
            {
                return Err(RequestError::Unsupported);
            }
            Format::Cades(CadesOptions {
                mode: ContentMode::Detached,
                operation,
                countersign_target,
                policy,
                claimed_roles,
                production_place: None,
            })
        }
        "cades attached" | "cades implicit" => {
            if properties
                .remove("mode")
                .is_some_and(|mode| !mode.eq_ignore_ascii_case("implicit"))
            {
                return Err(RequestError::Unsupported);
            }
            Format::Cades(CadesOptions {
                mode: ContentMode::Attached,
                operation,
                countersign_target,
                policy,
                claimed_roles,
                production_place: None,
            })
        }
        "pades" | "adobe pdf" | "adobe pdf signed" => {
            if properties
                .remove("mode")
                .is_some_and(|mode| !mode.eq_ignore_ascii_case("implicit"))
            {
                return Err(RequestError::Unsupported);
            }
            if let Some(level) = properties.remove("certificationLevel") {
                match level.trim() {
                    "0" => {}
                    "1" | "2" | "3" => return Err(RequestError::Unsupported),
                    _ => return Err(RequestError::Invalid),
                }
            }
            let rotation = match properties.remove("signatureRotation") {
                Some(raw) => match raw.trim() {
                    "0" => 0,
                    "90" => 90,
                    "180" => 180,
                    "270" => 270,
                    _ => return Err(RequestError::Invalid),
                },
                None => 0,
            };
            let reason = take_pdf_metadata(&mut properties, "signatureReason")?;
            let location = take_pdf_metadata(&mut properties, "signatureProductionCity")?;
            let contact_info = take_pdf_metadata(&mut properties, "contactInfo")?;
            let signature_field = take_pdf_metadata(&mut properties, "signatureField")?;
            let allow_certified = match properties.remove("allowSigningCertifiedPdfs") {
                Some(raw) if raw.trim().eq_ignore_ascii_case("true") => Some(true),
                Some(raw) if raw.trim().eq_ignore_ascii_case("false") => Some(false),
                Some(_) => return Err(RequestError::Invalid),
                None => None,
            };
            let raw_page = properties.remove("signaturePage");
            let raw_pages = properties.remove("signaturePages");
            if raw_page.is_some() && raw_pages.is_some() {
                return Err(RequestError::Invalid);
            }
            const COORD_KEYS: [&str; 4] = [
                "signaturePositionOnPageLowerLeftX",
                "signaturePositionOnPageLowerLeftY",
                "signaturePositionOnPageUpperRightX",
                "signaturePositionOnPageUpperRightY",
            ];
            let has_any_coord = COORD_KEYS.iter().any(|k| properties.contains_key(*k));
            let has_explicit_placement = raw_page.is_some() || raw_pages.is_some() || has_any_coord;
            if signature_field.is_some() && has_explicit_placement {
                return Err(RequestError::Invalid);
            }
            let has_field_visual = signature_field.is_some()
                && (rotation != 0
                    || properties.contains_key("layer2Text")
                    || properties.contains_key("signatureRubricImage")
                    || properties.contains_key("layer2FontFamily")
                    || properties.contains_key("layer2FontStyle")
                    || properties.contains_key("layer2FontSize")
                    || properties.contains_key("layer2FontColor"));

            if rotation != 0 && !has_explicit_placement && !has_field_visual {
                return Err(RequestError::Invalid);
            }

            let (appearance, deferred_pages) = if has_explicit_placement || has_field_visual {
                let (page, deferred_pages, rectangle) = if has_explicit_placement {
                    let (page, deferred_pages) = if let Some(raw) = raw_page {
                        parse_signature_page(&raw)?
                    } else if let Some(raw) = raw_pages {
                        (1, parse_signature_pages(&raw)?)
                    } else {
                        (1, Vec::new())
                    };
                    let mut rectangle = [0.; 4];
                    for (coordinate, name) in rectangle.iter_mut().zip(COORD_KEYS) {
                        *coordinate = properties
                            .remove(name)
                            .ok_or(RequestError::Unsupported)?
                            .parse::<f32>()
                            .map_err(|_| RequestError::Invalid)?;
                        if !coordinate.is_finite() {
                            return Err(RequestError::Invalid);
                        }
                    }
                    if rectangle[0] >= rectangle[2] || rectangle[1] >= rectangle[3] {
                        return Err(RequestError::Unsupported);
                    }
                    (page, deferred_pages, rectangle)
                } else {
                    // Placeholder rect resolved to the existing signatureField's widget rect in preflight.
                    (1, Vec::new(), [0., 0., 0., 0.])
                };

                let font_family = match properties.remove("layer2FontFamily") {
                    Some(raw) => parse_font_family(&raw)?,
                    None => AppearanceFont::default(),
                };
                let font_style = match properties.remove("layer2FontStyle") {
                    Some(raw) => parse_font_style(&raw)?,
                    None => AppearanceFontStyle::default(),
                };
                let font_size = match properties.remove("layer2FontSize") {
                    Some(raw) => Some(parse_font_size(&raw)?),
                    None => None,
                };
                let font_color = match properties.remove("layer2FontColor") {
                    Some(raw) => Some(parse_font_color(&raw)?),
                    None => None,
                };
                let style = AppearanceStyle {
                    font_family,
                    font_style,
                    font_size,
                    font_color,
                    rotation,
                    ..AppearanceStyle::default()
                };
                let rubric_image = properties
                    .remove("signatureRubricImage")
                    .map(|raw| decode_rubric_image(&raw))
                    .transpose()?;
                let (text, template) = match properties.remove("layer2Text") {
                    Some(raw_text) => {
                        let text = raw_text.replace("\r\n", "\n");
                        if text.trim().is_empty() || !supports_appearance_text(&text) {
                            return Err(RequestError::Unsupported);
                        }
                        if text.contains("$$") {
                            (
                                String::new(),
                                Some(SignatureTemplate {
                                    body: text,
                                    spanish: true,
                                }),
                            )
                        } else {
                            (text, None)
                        }
                    }
                    None if rubric_image.is_some() => (String::new(), None),
                    None => (
                        String::new(),
                        Some(SignatureTemplate {
                            body: SignatureTemplate::default_body(true).to_owned(),
                            spanish: true,
                        }),
                    ),
                };
                (
                    Some(Appearance {
                        placements: vec![SignaturePlacement { page, rectangle }],
                        text,
                        template,
                        drawing: Vec::new(),
                        rubric_image,
                        embedded_font: None,
                        style,
                    }),
                    deferred_pages,
                )
            } else {
                (None, Vec::new())
            };
            Format::Pades(PdfOptions {
                appearance,
                deferred_pages,
                reason,
                location,
                contact_info,
                policy,
                claimed_roles,
                signature_field,
                append_page: false,
                allow_certified,
                certification_level: None,
                field_lock: None,
                ..PdfOptions::default()
            })
        }
        "facturae" | "facturae30" | "facturae 3.0" | "facturae31" | "facturae 3.1"
        | "facturae32" | "facturae 3.2" | "facturae321" | "facturae 3.2.1" | "facturae322"
        | "facturae 3.2.2" => {
            if properties
                .remove("mode")
                .is_some_and(|m| !m.eq_ignore_ascii_case("implicit"))
            {
                return Err(RequestError::Unsupported);
            }
            consume_utf8_encoding(&mut properties)?;
            let facturae_roles = match properties.remove("role") {
                Some(raw) => {
                    let normalized_role = match raw.trim().to_ascii_lowercase().as_str() {
                        "emisor" | "supplier" => "emisor",
                        "receptor" | "customer" => "receptor",
                        "tercero" | "third party" => "tercero",
                        _ => return Err(RequestError::Unsupported),
                    };
                    if !claimed_roles.is_empty() {
                        return Err(RequestError::Invalid);
                    }
                    vec![normalized_role.to_owned()]
                }
                None if claimed_roles.is_empty() => vec!["emisor".to_owned()],
                None => claimed_roles,
            };
            let default_policy = if matches!(effective, "facturae30" | "facturae 3.0") {
                SignaturePolicy::facturae_30
            } else {
                SignaturePolicy::facturae_31
            };
            let production_place = take_production_place(&mut properties)?;
            Format::Xades(XadesOptions {
                mode: XmlMode::Enveloped,
                operation,
                countersign_target: CountersignTarget::Leafs,
                policy: Some(policy.unwrap_or_else(default_policy)),
                claimed_roles: facturae_roles,
                production_place,
                facturae: true,
            })
        }
        "xades"
        | "xades enveloped"
        | "xades enveloping"
        | "xades detached"
        | "xades internally detached" => {
            consume_utf8_encoding(&mut properties)?;
            let explicit_mode = match effective {
                "xades enveloped" => Some(XmlMode::Enveloped),
                "xades enveloping" => Some(XmlMode::Enveloping),
                "xades detached" | "xades internally detached" => Some(XmlMode::Detached),
                _ => None,
            };
            let property_mode = match properties.remove("format") {
                None => None,
                Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                    "xades enveloped" => Some(XmlMode::Enveloped),
                    "xades enveloping" => Some(XmlMode::Enveloping),
                    "xades detached" | "xades internally detached" => Some(XmlMode::Detached),
                    _ => return Err(RequestError::Unsupported),
                },
            };
            let mode = match (explicit_mode, property_mode) {
                (Some(a), Some(b)) if a != b && normalized != "auto" => {
                    return Err(RequestError::Unsupported);
                }
                (_, Some(prop)) => prop,
                (Some(explicit), None) => explicit,
                (None, None) => match operation {
                    SignOperation::Cosign => XmlMode::Enveloped,
                    SignOperation::Sign | SignOperation::Countersign => XmlMode::Enveloping,
                },
            };
            if operation == SignOperation::Cosign && mode != XmlMode::Enveloped {
                return Err(RequestError::Unsupported);
            }
            // Explicit XML mode can request caller-provided digests upstream.
            if properties
                .remove("mode")
                .is_some_and(|m| !m.eq_ignore_ascii_case("implicit"))
            {
                return Err(RequestError::Unsupported);
            }
            let production_place = take_production_place(&mut properties)?;
            Format::Xades(XadesOptions {
                mode,
                operation,
                countersign_target,
                policy,
                claimed_roles,
                production_place,
                facturae: false,
            })
        }
        _ => return Err(RequestError::Unsupported),
    };
    if !properties.is_empty() {
        return Err(RequestError::Unsupported);
    }
    Ok(format)
}

fn take_production_place(
    properties: &mut BTreeMap<String, String>,
) -> Result<Option<firmica_signing::format::SignatureProductionPlace>, RequestError> {
    let take_field = |props: &mut BTreeMap<String, String>, key: &str| {
        props
            .remove(key)
            .map(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Ok(None)
                } else if trimmed.chars().count()
                    > firmica_signing::format::SignatureProductionPlace::MAX_FIELD_CHARS
                    || trimmed.chars().any(char::is_control)
                {
                    Err(RequestError::Invalid)
                } else {
                    Ok(Some(trimmed.to_owned()))
                }
            })
            .transpose()
            .map(Option::flatten)
    };
    let place = firmica_signing::format::SignatureProductionPlace {
        city: take_field(properties, "signatureProductionCity")?,
        state_or_province: take_field(properties, "signatureProductionProvince")?,
        postal_code: take_field(properties, "signatureProductionPostalCode")?,
        country_name: take_field(properties, "signatureProductionCountry")?,
    };
    Ok((!place.is_empty()).then_some(place))
}

fn parse_signature_page(raw: &str) -> Result<(u32, Vec<PageTarget>), RequestError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("append") {
        return Ok((1, vec![PageTarget::Append]));
    }
    let parsed = trimmed.parse::<i64>().map_err(|_| RequestError::Invalid)?;
    if parsed == -666 {
        Ok((1, vec![PageTarget::FromEnd(1)]))
    } else if parsed <= -1 && parsed >= -i64::from(u32::MAX) {
        Ok((1, vec![PageTarget::FromEnd((-parsed) as u32)]))
    } else if parsed >= 1 && parsed <= i64::from(u32::MAX) {
        Ok((parsed as u32, Vec::new()))
    } else {
        Err(RequestError::Unsupported)
    }
}

fn parse_signature_pages(raw: &str) -> Result<Vec<PageTarget>, RequestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RequestError::Invalid);
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(vec![PageTarget::All]);
    }
    if trimmed.eq_ignore_ascii_case("append") {
        return Ok(vec![PageTarget::Append]);
    }
    let mut targets = Vec::new();
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty() || targets.len() >= 64 {
            return Err(RequestError::Invalid);
        }
        if token.starts_with('-') {
            let offset = token.parse::<i64>().map_err(|_| RequestError::Invalid)?;
            if offset == -666 {
                targets.push(PageTarget::FromEnd(1));
            } else if offset <= -1 && offset >= -i64::from(u32::MAX) {
                targets.push(PageTarget::FromEnd((-offset) as u32));
            } else {
                return Err(RequestError::Unsupported);
            }
        } else if let Some((left, right)) = token.split_once('-') {
            let start = left
                .trim()
                .parse::<u32>()
                .map_err(|_| RequestError::Invalid)?;
            let end = right
                .trim()
                .parse::<u32>()
                .map_err(|_| RequestError::Invalid)?;
            if start == 0 || start > end {
                return Err(RequestError::Invalid);
            }
            if end - start >= MAX_APPEARANCE_PLACEMENTS as u32 {
                return Err(RequestError::Unsupported);
            }
            targets.push(PageTarget::Range(start, end));
        } else {
            let page = token.parse::<u32>().map_err(|_| RequestError::Invalid)?;
            if page == 0 {
                return Err(RequestError::Unsupported);
            }
            targets.push(PageTarget::Page(page));
        }
    }
    if targets.is_empty() {
        return Err(RequestError::Invalid);
    }
    Ok(targets)
}

fn parse_font_family(raw: &str) -> Result<AppearanceFont, RequestError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "courier" => Ok(AppearanceFont::Courier),
        "1" | "helvetica" => Ok(AppearanceFont::Helvetica),
        "2" | "times" | "times-roman" => Ok(AppearanceFont::Times),
        _ => Err(RequestError::Unsupported),
    }
}

fn parse_font_style(raw: &str) -> Result<AppearanceFontStyle, RequestError> {
    match raw.trim() {
        "0" => Ok(AppearanceFontStyle::Normal),
        "1" => Ok(AppearanceFontStyle::Bold),
        "2" => Ok(AppearanceFontStyle::Italic),
        "3" => Ok(AppearanceFontStyle::BoldItalic),
        _ => Err(RequestError::Unsupported),
    }
}

fn parse_font_size(raw: &str) -> Result<u8, RequestError> {
    let parsed = raw
        .trim()
        .parse::<i64>()
        .map_err(|_| RequestError::Invalid)?;
    if parsed >= i64::from(MIN_APPEARANCE_FONT_SIZE)
        && parsed <= i64::from(MAX_APPEARANCE_FONT_SIZE)
    {
        Ok(parsed as u8)
    } else {
        Err(RequestError::Unsupported)
    }
}

fn parse_font_color(raw: &str) -> Result<[u8; 3], RequestError> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed.strip_prefix('#') {
        if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RequestError::Invalid);
        }
        let r = u8::from_str_radix(&hex[0..2], 16).map_err(|_| RequestError::Invalid)?;
        let g = u8::from_str_radix(&hex[2..4], 16).map_err(|_| RequestError::Invalid)?;
        let b = u8::from_str_radix(&hex[4..6], 16).map_err(|_| RequestError::Invalid)?;
        return Ok([r, g, b]);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "black" => Ok([0, 0, 0]),
        "white" => Ok([255, 255, 255]),
        "light_gray" | "lightgray" => Ok([192, 192, 192]),
        "gray" => Ok([128, 128, 128]),
        "dark_gray" | "darkgray" => Ok([64, 64, 64]),
        "red" => Ok([255, 0, 0]),
        "pink" => Ok([255, 175, 175]),
        "orange" => Ok([255, 200, 0]),
        "yellow" => Ok([255, 255, 0]),
        "green" => Ok([0, 255, 0]),
        "magenta" => Ok([255, 0, 255]),
        "cyan" => Ok([0, 255, 255]),
        "blue" => Ok([0, 0, 255]),
        _ => Err(RequestError::Unsupported),
    }
}

fn consume_utf8_encoding(properties: &mut BTreeMap<String, String>) -> Result<(), RequestError> {
    if let Some(raw) = properties.remove("encoding") {
        let normalized = raw.trim().to_ascii_lowercase();
        if !matches!(normalized.as_str(), "utf-8" | "utf8") {
            return Err(RequestError::Unsupported);
        }
    }
    Ok(())
}
