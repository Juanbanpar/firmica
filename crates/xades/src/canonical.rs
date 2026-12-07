use crate::XadesError;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize, canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use firmica_signing::DigestAlgorithm;

pub(super) fn document(text: &str) -> Result<Vec<u8>, XadesError> {
    canonicalize::<&str>(text, C14nMode::Exclusive, None, &[]).map_err(|_| XadesError::Encoding)
}

pub(super) fn digest(algorithm: DigestAlgorithm, data: &[u8]) -> String {
    B64.encode(algorithm.digest(data))
}

pub(super) fn subtree(xml: &str, ns: &str, name: &str) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    if elements.len() != 1 {
        return Err(XadesError::Encoding);
    }
    let nodes = NodeSet::tree_without_comments(elements[0], &doc);
    canonicalize_doc::<&str>(&doc, C14nMode::Exclusive, Some(&nodes), &[])
        .map_err(|_| XadesError::Encoding)
}

pub(super) fn subtree_at(
    xml: &str,
    ns: &str,
    name: &str,
    index: usize,
) -> Result<Vec<u8>, XadesError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| XadesError::Encoding)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    let &target = elements.get(index).ok_or(XadesError::Encoding)?;
    let nodes = NodeSet::tree_without_comments(target, &doc);
    canonicalize_doc::<&str>(&doc, C14nMode::Exclusive, Some(&nodes), &[])
        .map_err(|_| XadesError::Encoding)
}
