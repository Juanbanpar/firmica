use crate::{
    canonical, BASE64, DS, ECDSA_SHA256, ECDSA_SHA384, ENVELOPED, EXC, MAX_SIGNATURE_BYTES,
    RSA_SHA256, RSA_SHA384, RSA_SHA512, SHA256, SHA384, SHA512, XADES, XADES_TYPE,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::Decode;
use firmica_signing::{
    verification::{check_signature, Integrity, SignatureCheck},
    DigestAlgorithm, SignatureAlgorithm,
};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;
use x509_cert::Certificate;

/// Failure to read an XML signature document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    /// Malformed UTF-8 XML or an ambiguous ID.
    #[error("invalid XML signature document")]
    Invalid,
    /// Size, structure or signature profile is outside the supported bounds.
    #[error("unsupported XML signature document")]
    Unsupported,
}

/// Check a single XAdES signature using Firmica's local-reference profile.
/// Supports SHA-256, exclusive canonicalization, an enveloped document or a
/// base64 object, and the SigningCertificateV2 digest. Returns None for unsigned
/// XML. Never resolves a file or remote URI and never treats embedded identity as trusted.
pub fn verify(bytes: &[u8]) -> Result<Option<SignatureCheck>, VerificationError> {
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let xml = std::str::from_utf8(bytes).map_err(|_| VerificationError::Invalid)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| VerificationError::Invalid)?;
    let mut ids = BTreeMap::new();
    let mut signatures = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().take(130).count() > 129 {
            return Err(VerificationError::Unsupported);
        }
        for attr in node.attributes() {
            if attr.namespace() == Some("http://www.w3.org/XML/1998/namespace")
                && attr.name() == "base"
            {
                return Err(VerificationError::Unsupported);
            }
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(VerificationError::Invalid);
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            signatures.push(node);
        }
    }
    let signature = match signatures.as_slice() {
        [] => return Ok(None),
        [node] => *node,
        _ => return Err(VerificationError::Unsupported),
    };
    Ok(Some(check(xml, signature, &ids).unwrap_or_else(Into::into)))
}

fn check<'a, 'i>(
    xml: &str,
    signature: Node<'a, 'i>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
) -> Result<SignatureCheck, Integrity> {
    let info = child(signature, DS, "SignedInfo")?;
    let c14n = child(info, DS, "CanonicalizationMethod")?;
    if c14n.attribute("Algorithm") != Some(EXC) || c14n.children().any(|n| n.is_element()) {
        return Err(Integrity::Unsupported);
    }
    let method = child(info, DS, "SignatureMethod")?;
    if method.children().any(|n| n.is_element()) {
        return Err(Integrity::Unsupported);
    }
    let algorithm = match method.attribute("Algorithm") {
        Some(RSA_SHA256) => SignatureAlgorithm::RsaPkcs1v15Sha256,
        Some(RSA_SHA384) => SignatureAlgorithm::RsaPkcs1v15Sha384,
        Some(RSA_SHA512) => SignatureAlgorithm::RsaPkcs1v15Sha512,
        Some(ECDSA_SHA256) => SignatureAlgorithm::EcdsaP256Sha256,
        Some(ECDSA_SHA384) => SignatureAlgorithm::EcdsaP384Sha384,
        _ => return Err(Integrity::Unsupported),
    };
    let references: Vec<_> = info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")))
        .collect();
    let [first, second] = references.as_slice() else {
        return Err(Integrity::Unsupported);
    };
    let (props_ref, document_ref) = match (first.attribute("Type"), second.attribute("Type")) {
        (Some(XADES_TYPE), None) => (*first, *second),
        (None, Some(XADES_TYPE)) => (*second, *first),
        _ => return Err(Integrity::Unsupported),
    };
    let uri = |node: Node<'a, 'i>| node.attribute("URI").ok_or(Integrity::Unsupported);
    let resolve = |value: &str| {
        value
            .strip_prefix('#')
            .and_then(|id| ids.get(id).copied())
            .ok_or(Integrity::Unsupported)
    };
    let properties = resolve(uri(props_ref)?)?;
    let qualifying = properties.parent_element().ok_or(Integrity::Invalid)?;
    if !properties.has_tag_name((XADES, "SignedProperties"))
        || !qualifying.has_tag_name((XADES, "QualifyingProperties"))
        || resolve(qualifying.attribute("Target").ok_or(Integrity::Invalid)?)? != signature
        || !qualifying.parent_element().is_some_and(|node| {
            node.has_tag_name((DS, "Object")) && node.parent_element() == Some(signature)
        })
        || transforms(props_ref)? != [EXC]
    {
        return Err(Integrity::Unsupported);
    }
    let props =
        canonical::subtree(xml, XADES, "SignedProperties").map_err(|_| Integrity::Unsupported)?;
    verify_digest(props_ref, &props)?;

    let content = match uri(document_ref)? {
        "" if transforms(document_ref)? == [ENVELOPED, EXC]
            && signature.parent_element().is_some() =>
        {
            let at = signature.range();
            let outside = format!("{}{}", &xml[..at.start], &xml[at.end..]);
            canonical::document(&outside).map_err(|_| Integrity::Invalid)?
        }
        value if transforms(document_ref)? == [BASE64] => {
            let target = resolve(value)?;
            let holder = signature.parent_element();
            if !target.has_tag_name((DS, "Object"))
                || !(target.parent_element() == Some(signature)
                    || target.parent_element() == holder
                        && holder == Some(signature.document().root_element()))
            {
                return Err(Integrity::Unsupported);
            }
            decode_text(target)?
        }
        _ => return Err(Integrity::Unsupported),
    };
    verify_digest(document_ref, &content)?;
    let signed = child(properties, XADES, "SignedSignatureProperties")?;
    let signing_certs = child(signed, XADES, "SigningCertificateV2")?;
    let binding = child(child(signing_certs, XADES, "Cert")?, XADES, "CertDigest")?;
    let key_info = child(signature, DS, "KeyInfo")?;
    let data = child(key_info, DS, "X509Data")?;
    let mut matching = None;
    for element in data
        .children()
        .filter(|node| node.has_tag_name((DS, "X509Certificate")))
    {
        let der = decode_text(element)?;
        if der.len() > firmica_signing::limits::MAX_CERTIFICATE_BYTES {
            return Err(Integrity::Unsupported);
        }
        match verify_digest(binding, &der) {
            Ok(()) if matching.is_none() => matching = Some(der),
            Ok(()) => return Err(Integrity::Invalid),
            Err(Integrity::Invalid) => (),
            Err(status) => return Err(status),
        }
    }
    let der = matching.ok_or(Integrity::Invalid)?;
    let certificate = Certificate::from_der(&der).map_err(|_| Integrity::Invalid)?;
    let value = decode_text(child(signature, DS, "SignatureValue")?)?;
    let info = canonical::subtree(xml, DS, "SignedInfo").map_err(|_| Integrity::Unsupported)?;
    Ok(check_signature(
        &certificate,
        algorithm,
        &info,
        &value,
        true,
    ))
}

fn child<'a, 'i>(node: Node<'a, 'i>, ns: &str, name: &str) -> Result<Node<'a, 'i>, Integrity> {
    let mut children = node
        .children()
        .filter(|child| child.has_tag_name((ns, name)));
    match (children.next(), children.next()) {
        (Some(child), None) => Ok(child),
        _ => Err(Integrity::Invalid),
    }
}

fn transforms<'a>(node: Node<'a, '_>) -> Result<Vec<&'a str>, Integrity> {
    child(node, DS, "Transforms")?
        .children()
        .filter(Node::is_element)
        .map(|child| {
            if !child.has_tag_name((DS, "Transform")) || child.children().any(|n| n.is_element()) {
                return Err(Integrity::Unsupported);
            }
            child.attribute("Algorithm").ok_or(Integrity::Unsupported)
        })
        .collect()
}

fn decode_text(node: Node<'_, '_>) -> Result<Vec<u8>, Integrity> {
    if node.children().any(|n| n.is_element()) {
        return Err(Integrity::Invalid);
    }
    let joined: Vec<_> = node
        .children()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .flat_map(str::bytes)
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    B64.decode(joined).map_err(|_| Integrity::Invalid)
}

fn verify_digest(node: Node<'_, '_>, bytes: &[u8]) -> Result<(), Integrity> {
    let method = child(node, DS, "DigestMethod")?;
    if method.children().any(|n| n.is_element()) {
        return Err(Integrity::Unsupported);
    }
    let digest_alg = match method.attribute("Algorithm") {
        Some(SHA256) => DigestAlgorithm::Sha256,
        Some(SHA384) => DigestAlgorithm::Sha384,
        Some(SHA512) => DigestAlgorithm::Sha512,
        _ => return Err(Integrity::Unsupported),
    };
    let claimed = decode_text(child(node, DS, "DigestValue")?)?;
    if claimed != digest_alg.digest(bytes).as_slice() {
        return Err(Integrity::Invalid);
    }
    Ok(())
}
