use crate::{XadesError, XmlMode, DS, MAX_CONTENT_BYTES};
use std::collections::HashSet;

const PREFIX: &str = "Firmica-";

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
