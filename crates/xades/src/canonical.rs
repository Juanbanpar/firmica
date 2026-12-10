use crate::{XadesError, C14N_10, C14N_11, EXC};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize, canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use firmica_signing::DigestAlgorithm;

pub(super) fn parse_c14n_mode(uri: &str) -> Option<C14nMode> {
    match uri {
        C14N_10 => Some(C14nMode::Inclusive),
        C14N_11 => Some(C14nMode::Inclusive11),
        EXC => Some(C14nMode::Exclusive),
        _ => None,
    }
}

pub(super) fn document_with_mode(text: &str, mode: C14nMode) -> Result<Vec<u8>, XadesError> {
    canonicalize::<&str>(text, mode, None, &[]).map_err(|_| XadesError::Encoding)
}

pub(super) fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> String {
    B64.encode(algorithm.digest(data))
}

pub(super) fn subtree_with_mode(
    xml: &str,
    ns: &str,
    name: &str,
    mode: C14nMode,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    if elements.len() != 1 {
        return Err(XadesError::Encoding);
    }
    let nodes = NodeSet::tree_without_comments(elements[0], &doc);
    canonicalize_doc::<&str>(&doc, mode, Some(&nodes), &[]).map_err(|_| XadesError::Encoding)
}

pub(super) fn subtree_at_with_mode(
    xml: &str,
    ns: &str,
    name: &str,
    index: usize,
    mode: C14nMode,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    let &target = elements.get(index).ok_or(XadesError::Encoding)?;
    let nodes = NodeSet::tree_without_comments(target, &doc);
    canonicalize_doc::<&str>(&doc, mode, Some(&nodes), &[]).map_err(|_| XadesError::Encoding)
}
