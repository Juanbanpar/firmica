use crate::{XadesError, XmlMode, DS, MAX_CONTENT_BYTES, XADES};
use std::{collections::HashSet, ops::Range};

const PREFIX: &str = "Firmica-";
const MAX_EXISTING_COSIGN_SIGNATURES: usize = 31;

/// Parsed structure of an already-signed enveloped XML ready for co-signing.
pub(super) struct CosignContext {
    pub(super) sig_ranges: Vec<Range<usize>>,
    pub(super) existing_ids: HashSet<String>,
    pub(super) signed_info_count: usize,
    pub(super) signed_props_count: usize,
}

/// Preflight without using a private key or resolving references.
///
/// Enveloped input must be UTF-8 XML 1.0 with no DTD, existing XML signature,
/// xml:base, reserved Firmica IDs, duplicate Id/ID/id/xml:id, over 100,000 nodes
/// or nesting beyond 128 elements. Other modes treat input as opaque bytes.
pub fn preflight(content: &[u8], mode: XmlMode) -> Result<(), XadesError> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    if mode == XmlMode::Enveloped {
        parse(content)?;
    }
    Ok(())
}

/// Preflight an already-signed XML document for enveloped XAdES co-signing.
///
/// Requires `XmlMode::Enveloped`, valid UTF-8 XML 1.0 within size/node/depth bounds,
/// no DTD or `xml:base`, unique IDs, and 1..=31 non-nested `<ds:Signature>` elements.
pub fn preflight_cosign(content: &[u8], mode: XmlMode) -> Result<(), XadesError> {
    if mode != XmlMode::Enveloped {
        return Err(XadesError::InvalidXml);
    }
    if content.len() > MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
    parse_cosign(text)?;
    Ok(())
}

pub(super) fn parse(content: &[u8]) -> Result<roxmltree::Document<'_>, XadesError> {
    let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
    // roxmltree disables DTD parsing by default. Reject before the C14N parser
    // sees input, including external subsets and internal entity declarations.
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let mut ids = HashSet::new();
    for node in doc.descendants() {
        if node.ancestors().take(130).count() > 129 {
            return Err(XadesError::InputTooLarge);
        }
        if node.has_tag_name((DS, "Signature")) {
            return Err(XadesError::InvalidXml);
        }
        for attr in node.attributes() {
            if attr.namespace() == Some("http://www.w3.org/XML/1998/namespace")
                && attr.name() == "base"
            {
                return Err(XadesError::InvalidXml);
            }
            if matches!(attr.name(), "Id" | "ID" | "id")
                && (attr.value().starts_with(PREFIX) || !ids.insert(attr.value()))
            {
                return Err(XadesError::InvalidXml);
            }
        }
    }
    Ok(doc)
}

pub(super) fn parse_cosign(
    text: &str,
) -> Result<(roxmltree::Document<'_>, CosignContext), XadesError> {
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let mut existing_ids = HashSet::new();
    let mut sig_ranges = Vec::new();
    let mut signed_info_count = 0usize;
    let mut signed_props_count = 0usize;
    for node in doc.descendants() {
        if node.ancestors().take(130).count() > 129 {
            return Err(XadesError::InputTooLarge);
        }
        if node.has_tag_name((DS, "Signature")) {
            sig_ranges.push(node.range());
        } else if node.has_tag_name((DS, "SignedInfo")) {
            signed_info_count += 1;
        } else if node.has_tag_name((XADES, "SignedProperties")) {
            signed_props_count += 1;
        }
        for attr in node.attributes() {
            if attr.namespace() == Some("http://www.w3.org/XML/1998/namespace")
                && attr.name() == "base"
            {
                return Err(XadesError::InvalidXml);
            }
            if matches!(attr.name(), "Id" | "ID" | "id")
                && !existing_ids.insert(attr.value().to_owned())
            {
                return Err(XadesError::InvalidXml);
            }
        }
    }
    if sig_ranges.is_empty() || sig_ranges.len() > MAX_EXISTING_COSIGN_SIGNATURES {
        return Err(XadesError::InvalidXml);
    }
    sig_ranges.sort_by_key(|range| range.start);
    for pair in sig_ranges.windows(2) {
        if pair[0].end > pair[1].start {
            return Err(XadesError::InvalidXml);
        }
    }
    Ok((
        doc,
        CosignContext {
            sig_ranges,
            existing_ids,
            signed_info_count,
            signed_props_count,
        },
    ))
}
