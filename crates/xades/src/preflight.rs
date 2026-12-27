use crate::{CountersignTarget, XadesError, XmlMode, DS, MAX_CONTENT_BYTES, XADES};
use roxmltree::Node;
use std::{collections::HashSet, ops::Range};

const PREFIX: &str = "Firmica-";
const MAX_EXISTING_COSIGN_SIGNATURES: usize = 31;
const MAX_COUNTERSIGN_TARGETS: usize = 16;
const MAX_COUNTERSIGN_DEPTH: usize = 8;

/// Official Spanish FacturaE XML namespaces (3.0, 3.1, 3.2, 3.2.1, and 3.2.2).
const FACTURAE_NAMESPACES: [&str; 5] = [
    "http://www.facturae.es/Facturae/2007/v3.0/Facturae",
    "http://www.facturae.es/Facturae/2007/v3.1/Facturae",
    "http://www.facturae.es/Facturae/2009/v3.2/Facturae",
    "http://www.facturae.es/Facturae/2014/v3.2.1/Facturae",
    "http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml",
];

/// Parsed structure of an already-signed enveloped XML ready for co-signing.
pub(super) struct CosignContext {
    pub(super) sig_ranges: Vec<Range<usize>>,
    pub(super) existing_ids: HashSet<String>,
    pub(super) signed_info_count: usize,
    pub(super) signed_props_count: usize,
}

/// Target `<ds:SignatureValue>` `Id` values collected for XAdES countersigning.
pub(super) struct CountersignPlan {
    pub(super) target_sig_value_ids: Vec<String>,
    pub(super) existing_ids: HashSet<String>,
}

/// Check whether `content` is a well-formed XML document whose root element is a
/// Spanish FacturaE 3.0–3.2.2 `<Facturae>` element.
pub fn is_facturae_xml(content: &[u8]) -> bool {
    if content.len() > MAX_CONTENT_BYTES {
        return false;
    }
    let Ok(text) = std::str::from_utf8(content) else {
        return false;
    };
    let Ok(doc) = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    ) else {
        return false;
    };
    is_facturae_root(&doc)
}

pub(super) fn is_facturae_root(doc: &roxmltree::Document<'_>) -> bool {
    let root = doc.root_element();
    root.tag_name().name() == "Facturae"
        && root
            .tag_name()
            .namespace()
            .is_some_and(|ns| FACTURAE_NAMESPACES.contains(&ns))
}

/// Preflight an unsigned Spanish FacturaE 3.0–3.2.2 XML invoice before signing.
///
/// Enforces all enveloped XAdES XML safety checks and additionally requires a
/// `<Facturae>` root element in one of the official FacturaE 3.0–3.2.2 namespaces.
pub fn preflight_facturae(content: &[u8]) -> Result<(), XadesError> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let doc = parse(content)?;
    if !is_facturae_root(&doc) {
        return Err(XadesError::InvalidXml);
    }
    Ok(())
}

/// Preflight an already-signed XAdES XML document for countersigning.
///
/// Requires valid UTF-8 XML within bounds, no DTD or `xml:base`, unique IDs,
/// valid `<xades:CounterSignature>` nesting (max depth 8), and 1..=16 countersign
/// targets whose `<ds:SignatureValue>` carries an `Id` attribute.
pub fn preflight_countersign(content: &[u8], target: CountersignTarget) -> Result<(), XadesError> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
    plan_countersign(text, target)?;
    Ok(())
}

/// Return the immediate parent `<ds:Signature>` when `signature` is a valid
/// `<xades:CounterSignature>` child inside its ancestor's `<xades:UnsignedSignatureProperties>`.
pub(super) fn countersign_parent<'a, 'i>(signature: Node<'a, 'i>) -> Option<Node<'a, 'i>> {
    let cs = signature
        .parent_element()
        .filter(|n| n.has_tag_name((XADES, "CounterSignature")))?;
    let usp = cs
        .parent_element()
        .filter(|n| n.has_tag_name((XADES, "UnsignedSignatureProperties")))?;
    let up = usp
        .parent_element()
        .filter(|n| n.has_tag_name((XADES, "UnsignedProperties")))?;
    let qp = up
        .parent_element()
        .filter(|n| n.has_tag_name((XADES, "QualifyingProperties")))?;
    let obj = qp
        .parent_element()
        .filter(|n| n.has_tag_name((DS, "Object")))?;
    obj.parent_element()
        .filter(|n| n.has_tag_name((DS, "Signature")))
}

pub(super) fn plan_countersign(
    text: &str,
    target: CountersignTarget,
) -> Result<CountersignPlan, XadesError> {
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let mut existing_ids = HashSet::new();
    let mut signatures = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().take(130).count() > 129 {
            return Err(XadesError::InputTooLarge);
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
        if node.has_tag_name((DS, "Signature")) {
            signatures.push(node);
        }
    }
    if signatures.is_empty() {
        return Err(XadesError::InvalidXml);
    }
    let mut parents = HashSet::new();
    for &sig in &signatures {
        let mut depth = 0usize;
        let mut ancestor_sig = sig
            .ancestors()
            .skip(1)
            .find(|n| n.has_tag_name((DS, "Signature")));
        if ancestor_sig.is_some() {
            let Some(direct_parent) = countersign_parent(sig) else {
                return Err(XadesError::InvalidXml);
            };
            parents.insert(direct_parent.id());
            let mut cur = sig;
            while let Some(parent) = countersign_parent(cur) {
                depth += 1;
                if depth >= MAX_COUNTERSIGN_DEPTH {
                    return Err(XadesError::InputTooLarge);
                }
                cur = parent;
            }
            ancestor_sig = cur
                .ancestors()
                .skip(1)
                .find(|n| n.has_tag_name((DS, "Signature")));
            if ancestor_sig.is_some() {
                return Err(XadesError::InvalidXml);
            }
        }
    }
    let mut target_sig_value_ids = Vec::new();
    for &sig in &signatures {
        let is_leaf = !parents.contains(&sig.id());
        if target == CountersignTarget::Leafs && !is_leaf {
            continue;
        }
        let sig_val = sig
            .children()
            .find(|n| n.has_tag_name((DS, "SignatureValue")))
            .ok_or(XadesError::InvalidXml)?;
        let sig_val_id = sig_val
            .attribute("Id")
            .or_else(|| sig_val.attribute("ID"))
            .or_else(|| sig_val.attribute("id"))
            .filter(|v| !v.is_empty())
            .ok_or(XadesError::InvalidXml)?;
        // Ensure a QualifyingProperties container exists to host UnsignedProperties.
        let has_qp = sig.children().any(|obj| {
            obj.has_tag_name((DS, "Object"))
                && obj
                    .children()
                    .any(|qp| qp.has_tag_name((XADES, "QualifyingProperties")))
        });
        if !has_qp {
            return Err(XadesError::InvalidXml);
        }
        target_sig_value_ids.push(sig_val_id.to_owned());
        if target_sig_value_ids.len() > MAX_COUNTERSIGN_TARGETS {
            return Err(XadesError::InputTooLarge);
        }
    }
    if target_sig_value_ids.is_empty() {
        return Err(XadesError::InvalidXml);
    }
    Ok(CountersignPlan {
        target_sig_value_ids,
        existing_ids,
    })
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
            ..Default::default()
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
            ..Default::default()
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
