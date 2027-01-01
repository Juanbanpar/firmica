use crate::{
    XadesError, C14N_10, C14N_10_COMMENTS, C14N_11, C14N_11_COMMENTS, EC_NS, EXC, EXC_COMMENTS,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize, canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use firmica_signing::DigestAlgorithm;
use roxmltree::Node;

/// Canonicalization algorithm together with optional Exclusive C14N `InclusiveNamespaces` prefixes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct C14nSpec {
    pub(crate) mode: C14nMode,
    pub(crate) inclusive_prefixes: Vec<String>,
}

impl C14nSpec {
    pub(crate) fn new(mode: C14nMode) -> Self {
        Self {
            mode,
            inclusive_prefixes: Vec::new(),
        }
    }

    pub(crate) fn with_prefixes(mode: C14nMode, inclusive_prefixes: Vec<String>) -> Self {
        Self {
            mode,
            inclusive_prefixes,
        }
    }
}

pub(crate) fn parse_c14n_mode(uri: &str) -> Option<C14nMode> {
    match uri {
        C14N_10 => Some(C14nMode::Inclusive),
        C14N_10_COMMENTS => Some(C14nMode::InclusiveWithComments),
        C14N_11 => Some(C14nMode::Inclusive11),
        C14N_11_COMMENTS => Some(C14nMode::Inclusive11WithComments),
        EXC => Some(C14nMode::Exclusive),
        EXC_COMMENTS => Some(C14nMode::ExclusiveWithComments),
        _ => None,
    }
}

/// Parse a `<ds:CanonicalizationMethod>` or C14N `<ds:Transform>` element,
/// including any optional `<ec:InclusiveNamespaces PrefixList="..."/>` child.
pub(crate) fn parse_c14n_node(node: Node<'_, '_>) -> Option<C14nSpec> {
    let mode = parse_c14n_mode(node.attribute("Algorithm")?)?;
    let mut inclusive_prefixes = Vec::new();
    let mut saw_inc = false;
    for child in node.children().filter(Node::is_element) {
        if child.has_tag_name((EC_NS, "InclusiveNamespaces"))
            && matches!(mode, C14nMode::Exclusive | C14nMode::ExclusiveWithComments)
            && !saw_inc
            && !child.children().any(|n| n.is_element())
        {
            saw_inc = true;
            if let Some(list) = child.attribute("PrefixList") {
                for tok in list.split_whitespace().take(64) {
                    inclusive_prefixes.push(tok.to_owned());
                }
            }
        } else {
            return None;
        }
    }
    Some(C14nSpec {
        mode,
        inclusive_prefixes,
    })
}

pub(crate) fn document_with_mode(text: &str, mode: C14nMode) -> Result<Vec<u8>, XadesError> {
    document_with_spec(text, &C14nSpec::new(mode))
}

pub(crate) fn document_with_spec(text: &str, spec: &C14nSpec) -> Result<Vec<u8>, XadesError> {
    canonicalize(text, spec.mode, None, &spec.inclusive_prefixes).map_err(|_| XadesError::Encoding)
}

pub(crate) fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> String {
    B64.encode(algorithm.digest(data))
}

/// Pre-parsed `uppsala::Document` reused across multiple C14N operations on the same
/// XML document, avoiding repeated full DOM parses during multi-signature verification.
pub(crate) struct ParsedXml<'a> {
    doc: bergshamra_xml::uppsala::Document<'a>,
}

impl<'a> ParsedXml<'a> {
    pub(crate) fn parse(xml: &'a str) -> Result<Self, XadesError> {
        let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
        Ok(Self { doc })
    }

    pub(crate) fn subtree_at_with_spec(
        &self,
        ns: &str,
        name: &str,
        index: usize,
        spec: &C14nSpec,
    ) -> Result<Vec<u8>, XadesError> {
        let elements = XmlDocument::find_elements(&self.doc, ns, name);
        let &target = elements.get(index).ok_or(XadesError::Encoding)?;
        let nodes = subtree_node_set(target, &self.doc, spec.mode);
        canonicalize_doc(&self.doc, spec.mode, Some(&nodes), &spec.inclusive_prefixes)
            .map_err(|_| XadesError::Encoding)
    }

    pub(crate) fn subtree_by_id_with_spec(
        &self,
        target_id: &str,
        spec: &C14nSpec,
    ) -> Result<Vec<u8>, XadesError> {
        let mut found = None;
        for node_id in self.doc.descendants(self.doc.root()) {
            if let Some(elem) = self.doc.element(node_id) {
                if elem.attributes.iter().any(|attr| {
                    matches!(attr.name.local_name.as_ref(), "Id" | "ID" | "id")
                        && attr.value.as_ref() == target_id
                }) && found.replace(node_id).is_some()
                {
                    return Err(XadesError::InvalidXml);
                }
            }
        }
        let target = found.ok_or(XadesError::InvalidXml)?;
        let nodes = subtree_node_set(target, &self.doc, spec.mode);
        canonicalize_doc(&self.doc, spec.mode, Some(&nodes), &spec.inclusive_prefixes)
            .map_err(|_| XadesError::Encoding)
    }
}

pub(crate) fn subtree_with_spec(
    xml: &str,
    ns: &str,
    name: &str,
    spec: &C14nSpec,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    if elements.len() != 1 {
        return Err(XadesError::Encoding);
    }
    let nodes = subtree_node_set(elements[0], &doc, spec.mode);
    canonicalize_doc(&doc, spec.mode, Some(&nodes), &spec.inclusive_prefixes)
        .map_err(|_| XadesError::Encoding)
}

pub(crate) fn subtree_at_with_mode(
    xml: &str,
    ns: &str,
    name: &str,
    index: usize,
    mode: C14nMode,
) -> Result<Vec<u8>, XadesError> {
    subtree_at_with_spec(xml, ns, name, index, &C14nSpec::new(mode))
}

pub(crate) fn subtree_at_with_spec(
    xml: &str,
    ns: &str,
    name: &str,
    index: usize,
    spec: &C14nSpec,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    let &target = elements.get(index).ok_or(XadesError::Encoding)?;
    let nodes = subtree_node_set(target, &doc, spec.mode);
    canonicalize_doc(&doc, spec.mode, Some(&nodes), &spec.inclusive_prefixes)
        .map_err(|_| XadesError::Encoding)
}

/// Canonicalize a single XML element located by its `Id` / `ID` / `id` attribute.
pub(crate) fn subtree_by_id_with_spec(
    xml: &str,
    target_id: &str,
    spec: &C14nSpec,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let mut found = None;
    for node_id in doc.descendants(doc.root()) {
        if let Some(elem) = doc.element(node_id) {
            if elem.attributes.iter().any(|attr| {
                matches!(attr.name.local_name.as_ref(), "Id" | "ID" | "id")
                    && attr.value.as_ref() == target_id
            }) && found.replace(node_id).is_some()
            {
                return Err(XadesError::InvalidXml);
            }
        }
    }
    let target = found.ok_or(XadesError::InvalidXml)?;
    let nodes = subtree_node_set(target, &doc, spec.mode);
    canonicalize_doc(&doc, spec.mode, Some(&nodes), &spec.inclusive_prefixes)
        .map_err(|_| XadesError::Encoding)
}

/// Bounded XPath Filter 2.0 step (`intersect`, `union`, `subtract`) over a safe element selector.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum XPathFilterOp {
    Intersect,
    Union,
    Subtract,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum BoundedSelector {
    /// Select every element matching `(namespace_uri, local_name)`.
    Element { ns: Option<String>, local: String },
    /// Select the single element matching `Id` / `ID` / `id == value`.
    ById(String),
}

/// Evaluate a bounded sequence of XPath Filter 2.0 operations over `xml` and canonicalize.
pub(crate) fn xpath_filter2_c14n(
    xml: &str,
    steps: &[(XPathFilterOp, BoundedSelector)],
    spec: &C14nSpec,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let mut current = if spec.mode.with_comments() {
        NodeSet::all(&doc)
    } else {
        NodeSet::all_without_comments(&doc)
    };
    for (op, selector) in steps {
        let mut step_set = NodeSet::new();
        let mut matched_roots = Vec::new();
        for node_id in doc.descendants(doc.root()) {
            let Some(elem) = doc.element(node_id) else {
                continue;
            };
            let matches = match selector {
                BoundedSelector::Element { ns, local } => {
                    elem.name.local_name.as_ref() == local.as_str()
                        && match ns.as_deref() {
                            Some(expected_ns) => {
                                elem.name.namespace_uri.as_deref() == Some(expected_ns)
                            }
                            None => true,
                        }
                }
                BoundedSelector::ById(id_val) => elem.attributes.iter().any(|attr| {
                    matches!(attr.name.local_name.as_ref(), "Id" | "ID" | "id")
                        && attr.value.as_ref() == id_val.as_str()
                }),
            };
            if matches {
                matched_roots.push(node_id);
                if matched_roots.len() > 256 {
                    return Err(XadesError::InputTooLarge);
                }
            }
        }
        for root_id in matched_roots {
            let sub = subtree_node_set(root_id, &doc, spec.mode);
            step_set = step_set.union(&sub);
        }
        current = match op {
            XPathFilterOp::Intersect => current.intersection(&step_set),
            XPathFilterOp::Union => current.union(&step_set),
            XPathFilterOp::Subtract => current.subtract(&step_set),
        };
    }
    canonicalize_doc(&doc, spec.mode, Some(&current), &spec.inclusive_prefixes)
        .map_err(|_| XadesError::Encoding)
}

fn subtree_node_set(
    root_id: bergshamra_xml::uppsala::NodeId,
    doc: &bergshamra_xml::uppsala::Document<'_>,
    mode: C14nMode,
) -> NodeSet {
    if mode.with_comments() {
        NodeSet::tree_with_comments(root_id, doc)
    } else {
        NodeSet::tree_without_comments(root_id, doc)
    }
}
