use crate::{
    manifest::{
        decode_zip_uri, digest_method_uri, encode_zip_uri, escape_xml_attr, parse_digest_method_uri,
    },
    AsicError, AsicPayload, AsicSigningOptions, ASIC_NS,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use der::{asn1::UintRef, DateTime, Decode, Encode, Sequence};
use firmica_signing::{
    format::{is_valid_claimed_role, PolicyDigestAlgorithm, MAX_CLAIMED_ROLES},
    verification::{check_signature, legacy_sha1_digest, Integrity, SignatureCheck},
    DigestAlgorithm, SignatureAlgorithm, SigningCapability, SigningError, SigningKey,
};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;
use x509_cert::Certificate;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const XADES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const RSA_SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-256";
const RSA_SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-384";
const RSA_SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-512";
const RSA_PSS_SHA256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
const RSA_PSS_SHA384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
const RSA_PSS_SHA512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";
const RSA_PSS_SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1";
const RSA_PSS_SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1";
const RSA_PSS_SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1";
const ECDSA_SHA1: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
const ECDSA_SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#ecdsa-sha3-256";
const ECDSA_SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#ecdsa-sha3-384";
const ECDSA_SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#ecdsa-sha3-512";
const EDDSA_ED25519: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
const EDDSA_ED448: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
const DSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#dsa-sha1";
const DSA_SHA256: &str = "http://www.w3.org/2009/xmldsig11#dsa-sha256";

const MAX_XML_SIGNATURES: usize = 32;

/// Build an ETSI EN 319 162-1 `<asic:XAdESSignatures>` XML document containing one
/// detached XAdES-B-B / B-EPES signature covering all `payloads` by relative ZIP URI.
pub(crate) fn build_xades_signatures(
    key: &mut dyn SigningKey,
    payloads: &[AsicPayload<'_>],
    options: &AsicSigningOptions,
) -> Result<Vec<u8>, AsicError> {
    if payloads.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    let algorithm = options.algorithm;
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;

    let identity = key.identity();
    if !identity.within_limits() {
        return Err(AsicError::InputTooLarge);
    }
    let mut certificates = String::new();
    let mut seen: Vec<&[u8]> = Vec::new();
    for cert in std::iter::once(&identity.certificate_der).chain(&identity.additional_certificates)
    {
        let parsed = Certificate::from_der(cert).map_err(|_| AsicError::InvalidContainer)?;
        if parsed.to_der().map_err(|_| AsicError::InvalidContainer)? != *cert {
            return Err(AsicError::InvalidContainer);
        }
        if seen.contains(&cert.as_slice()) {
            continue;
        }
        seen.push(cert.as_slice());
        certificates.push_str(&format!(
            "<ds:X509Certificate>{}</ds:X509Certificate>",
            B64.encode(cert)
        ));
    }

    let dt = DateTime::from_system_time(options.signing_time)
        .map_err(|_| AsicError::InvalidContainer)?;
    let signing_time = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minutes(),
        dt.seconds()
    );

    let digest_alg = algorithm.digest();
    let digest_uri = digest_method_uri(digest_alg);
    let cert_hash = B64.encode(digest_alg.digest(&identity.certificate_der));

    let policy_xml = if let Some(policy) = &options.policy {
        if !policy.is_valid() {
            return Err(AsicError::InvalidContainer);
        }
        let pol_hash_uri = match policy.hash_algorithm {
            PolicyDigestAlgorithm::Sha1 => SHA1_URI,
            PolicyDigestAlgorithm::Sha256 => digest_method_uri(DigestAlgorithm::Sha256),
            PolicyDigestAlgorithm::Sha384 => digest_method_uri(DigestAlgorithm::Sha384),
            PolicyDigestAlgorithm::Sha512 => digest_method_uri(DigestAlgorithm::Sha512),
        };
        let qualifier = policy
            .qualifier
            .as_deref()
            .map(|q| {
                format!(
                    "<xades:SigPolicyQualifiers><xades:SigPolicyQualifier><xades:SPURI>{}</xades:SPURI></xades:SigPolicyQualifier></xades:SigPolicyQualifiers>",
                    escape_xml_attr(q)
                )
            })
            .unwrap_or_default();
        format!(
            "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyId><xades:SigPolicyId><xades:Identifier>{}</xades:Identifier></xades:SigPolicyId><xades:SigPolicyHash><ds:DigestMethod Algorithm=\"{pol_hash_uri}\"/><ds:DigestValue>{}</ds:DigestValue></xades:SigPolicyHash>{qualifier}</xades:SignaturePolicyId></xades:SignaturePolicyIdentifier>",
            escape_xml_attr(&policy.identifier),
            B64.encode(&policy.hash)
        )
    } else {
        String::new()
    };

    let roles_xml = if options.claimed_roles.is_empty() {
        String::new()
    } else {
        if options.claimed_roles.len() > MAX_CLAIMED_ROLES
            || options
                .claimed_roles
                .iter()
                .any(|role| !is_valid_claimed_role(role))
        {
            return Err(AsicError::InvalidContainer);
        }
        let items: String = options
            .claimed_roles
            .iter()
            .map(|role| {
                format!(
                    "<xades:ClaimedRole>{}</xades:ClaimedRole>",
                    escape_xml_attr(role)
                )
            })
            .collect();
        format!("<xades:SignerRoleV2><xades:ClaimedRoles>{items}</xades:ClaimedRoles></xades:SignerRoleV2>")
    };

    let data_object_formats: String = payloads
        .iter()
        .enumerate()
        .map(|(idx, payload)| {
            let mime = payload.mime_type.unwrap_or("application/octet-stream");
            format!(
                "<xades:DataObjectFormat ObjectReference=\"#Firmica-Ref-{idx}\"><xades:MimeType>{}</xades:MimeType></xades:DataObjectFormat>",
                escape_xml_attr(mime)
            )
        })
        .collect();

    let signed_properties = format!(
        "<xades:SignedProperties Id=\"Firmica-Properties\"><xades:SignedSignatureProperties><xades:SigningTime>{signing_time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{cert_hash}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2>{policy_xml}{roles_xml}</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>{data_object_formats}</xades:SignedDataObjectProperties></xades:SignedProperties>"
    );

    let payload_refs: String = payloads
        .iter()
        .enumerate()
        .map(|(idx, payload)| {
            let hash = B64.encode(digest_alg.digest(payload.bytes));
            format!(
                "<ds:Reference Id=\"Firmica-Ref-{idx}\" URI=\"{}\"><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>",
                escape_xml_attr(&encode_zip_uri(payload.name))
            )
        })
        .collect();

    let method = signature_method_uri(algorithm);
    let build = |props_hash: &str, sig_value: &str| -> String {
        let signed_info = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{payload_refs}<ds:Reference Type=\"{XADES_TYPE}\" URI=\"#Firmica-Properties\"><ds:Transforms><ds:Transform Algorithm=\"{EXC}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{props_hash}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><asic:XAdESSignatures xmlns:asic=\"{ASIC_NS}\"><ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{signed_info}<ds:SignatureValue Id=\"Firmica-SignatureValue\">{sig_value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{signed_properties}</xades:QualifyingProperties></ds:Object></ds:Signature></asic:XAdESSignatures>"
        )
    };

    let skeleton = build("", "");
    let props_c14n = subtree_c14n(&skeleton, XADES, "SignedProperties", 0, C14nMode::Exclusive)?;
    let props_hash = B64.encode(digest_alg.digest(&props_c14n));
    let template = build(&props_hash, "");
    let signed_info_c14n = subtree_c14n(&template, DS, "SignedInfo", 0, C14nMode::Exclusive)?;

    let signature = input_kind.sign_message(key, algorithm, &signed_info_c14n)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > 64 * 1024
    {
        return Err(SigningError::InvalidSignature.into());
    }
    let encoded_sig = B64.encode(xml_signature_bytes(algorithm, &signature.value)?);
    Ok(build(&props_hash, &encoded_sig).into_bytes())
}

/// Verify an `<asic:XAdESSignatures>` XML entry against the payload files in `entries`.
pub(crate) fn verify_xades_signatures(
    xml_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<(SignatureCheck, Vec<String>)>, AsicError> {
    let xml = std::str::from_utf8(xml_bytes).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let root = doc.root_element();
    if !root.has_tag_name((ASIC_NS, "XAdESSignatures")) {
        return Err(AsicError::InvalidContainer);
    }

    let mut ids = BTreeMap::new();
    let mut signatures = Vec::new();
    let mut signed_infos = Vec::new();
    let mut signed_props = Vec::new();
    let mut sig_values = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(AsicError::InvalidContainer);
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            // Only top-level direct children of <asic:XAdESSignatures> are verified here.
            if node.parent_element() == Some(root) {
                signatures.push(node);
            }
        } else if node.has_tag_name((DS, "SignedInfo")) {
            signed_infos.push(node.id());
        } else if node.has_tag_name((XADES, "SignedProperties")) {
            signed_props.push(node.id());
        } else if node.has_tag_name((DS, "SignatureValue")) {
            sig_values.push(node.id());
        }
    }
    if signatures.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    if signatures.len() > MAX_XML_SIGNATURES {
        return Err(AsicError::UnsupportedContainer);
    }

    let mut results = Vec::with_capacity(signatures.len());
    for sig in signatures {
        let outcome = verify_single_signature(
            xml,
            sig,
            &ids,
            &signed_infos,
            &signed_props,
            &sig_values,
            entries,
        )
        .unwrap_or_else(|status| (SignatureCheck::from(status), Vec::new()));
        results.push(outcome);
    }
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
fn verify_single_signature<'a, 'i>(
    xml: &str,
    signature: Node<'a, 'i>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
    signed_infos: &[roxmltree::NodeId],
    signed_props: &[roxmltree::NodeId],
    sig_values: &[roxmltree::NodeId],
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<(SignatureCheck, Vec<String>), Integrity> {
    let info = single_child(signature, DS, "SignedInfo")?;
    let c14n_node = single_child(info, DS, "CanonicalizationMethod")?;
    let signed_info_c14n = c14n_node
        .attribute("Algorithm")
        .and_then(parse_c14n_mode)
        .ok_or(Integrity::Unsupported)?;
    let method_node = single_child(info, DS, "SignatureMethod")?;
    if method_node.children().any(|n| n.is_element()) {
        return Err(Integrity::Unsupported);
    }
    let algorithm = match method_node.attribute("Algorithm") {
        Some(RSA_SHA1) => SignatureAlgorithm::RsaPkcs1v15Sha1,
        Some(RSA_SHA256) => SignatureAlgorithm::RsaPkcs1v15Sha256,
        Some(RSA_SHA384) => SignatureAlgorithm::RsaPkcs1v15Sha384,
        Some(RSA_SHA512) => SignatureAlgorithm::RsaPkcs1v15Sha512,
        Some(RSA_SHA3_256) => SignatureAlgorithm::RsaPkcs1v15Sha3_256,
        Some(RSA_SHA3_384) => SignatureAlgorithm::RsaPkcs1v15Sha3_384,
        Some(RSA_SHA3_512) => SignatureAlgorithm::RsaPkcs1v15Sha3_512,
        Some(RSA_PSS_SHA256) => SignatureAlgorithm::RsaPssSha256,
        Some(RSA_PSS_SHA384) => SignatureAlgorithm::RsaPssSha384,
        Some(RSA_PSS_SHA512) => SignatureAlgorithm::RsaPssSha512,
        Some(RSA_PSS_SHA3_256) => SignatureAlgorithm::RsaPssSha3_256,
        Some(RSA_PSS_SHA3_384) => SignatureAlgorithm::RsaPssSha3_384,
        Some(RSA_PSS_SHA3_512) => SignatureAlgorithm::RsaPssSha3_512,
        Some(ECDSA_SHA1) => SignatureAlgorithm::EcdsaP256Sha1,
        Some(ECDSA_SHA256) => SignatureAlgorithm::EcdsaP256Sha256,
        Some(ECDSA_SHA384) => SignatureAlgorithm::EcdsaP384Sha384,
        Some(ECDSA_SHA512) => SignatureAlgorithm::EcdsaP521Sha512,
        Some(ECDSA_SHA3_256) => SignatureAlgorithm::EcdsaP256Sha3_256,
        Some(ECDSA_SHA3_384) => SignatureAlgorithm::EcdsaP384Sha3_384,
        Some(ECDSA_SHA3_512) => SignatureAlgorithm::EcdsaP521Sha3_512,
        Some(EDDSA_ED25519) => SignatureAlgorithm::Ed25519,
        Some(EDDSA_ED448) => SignatureAlgorithm::Ed448,
        Some(DSA_SHA1) => SignatureAlgorithm::DsaSha1,
        Some(DSA_SHA256) => SignatureAlgorithm::DsaSha256,
        _ => return Err(Integrity::Unsupported),
    };

    let mut props_ref = None;
    let mut covered_files = Vec::new();
    for reference in info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")))
    {
        if reference.attribute("Type") == Some(XADES_TYPE) {
            if props_ref.replace(reference).is_some() {
                return Err(Integrity::Unsupported);
            }
            continue;
        }
        let raw_uri = reference.attribute("URI").ok_or(Integrity::Unsupported)?;
        let decoded = decode_zip_uri(raw_uri).map_err(|_| Integrity::Invalid)?;
        if decoded == "mimetype" || decoded.starts_with("META-INF/") {
            return Err(Integrity::Invalid);
        }
        if covered_files.contains(&decoded) {
            return Err(Integrity::Invalid);
        }
        // Container payload references must not carry arbitrary transforms.
        if reference
            .children()
            .any(|n| n.has_tag_name((DS, "Transforms")))
        {
            return Err(Integrity::Unsupported);
        }
        let entry_bytes = entries.get(&decoded).ok_or(Integrity::Invalid)?;
        verify_reference_digest(reference, entry_bytes)?;
        covered_files.push(decoded);
    }

    let props_ref = props_ref.ok_or(Integrity::Unsupported)?;
    if covered_files.is_empty() {
        return Err(Integrity::Invalid);
    }
    let props_id = props_ref
        .attribute("URI")
        .and_then(|u| u.strip_prefix('#'))
        .ok_or(Integrity::Unsupported)?;
    let properties = *ids.get(props_id).ok_or(Integrity::Invalid)?;
    if !properties.has_tag_name((XADES, "SignedProperties")) {
        return Err(Integrity::Invalid);
    }
    let props_c14n = optional_single_c14n_transform(props_ref)?;
    let props_idx = signed_props
        .iter()
        .position(|&id| id == properties.id())
        .ok_or(Integrity::Unsupported)?;
    let props_bytes = subtree_c14n(xml, XADES, "SignedProperties", props_idx, props_c14n)
        .map_err(|_| Integrity::Invalid)?;
    verify_reference_digest(props_ref, &props_bytes)?;

    let key_info = single_child(signature, DS, "KeyInfo")?;
    let mut cert_ders = Vec::new();
    for x509_data in key_info
        .children()
        .filter(|n| n.has_tag_name((DS, "X509Data")))
    {
        for cert_node in x509_data
            .children()
            .filter(|n| n.has_tag_name((DS, "X509Certificate")))
        {
            let b64 = clean_text(cert_node)?;
            let der = B64.decode(b64).map_err(|_| Integrity::Invalid)?;
            cert_ders.push(der);
        }
    }
    if cert_ders.is_empty() {
        return Err(Integrity::Unsupported);
    }

    let signed_sig_props = single_child(properties, XADES, "SignedSignatureProperties")?;
    let leaf_der = match_signing_certificate(signed_sig_props, &cert_ders)?;
    let leaf_cert = Certificate::from_der(leaf_der).map_err(|_| Integrity::Invalid)?;

    let info_idx = signed_infos
        .iter()
        .position(|&id| id == info.id())
        .ok_or(Integrity::Unsupported)?;
    let signed_info_bytes = subtree_c14n(xml, DS, "SignedInfo", info_idx, signed_info_c14n)
        .map_err(|_| Integrity::Invalid)?;
    let sig_val_node = single_child(signature, DS, "SignatureValue")?;
    let sig_val_b64 = clean_text(sig_val_node)?;
    let sig_bytes = B64.decode(sig_val_b64).map_err(|_| Integrity::Invalid)?;

    let mut check = check_signature(&leaf_cert, algorithm, &signed_info_bytes, &sig_bytes, true);
    if check.status == Integrity::Valid {
        if let Ok(time_node) = single_child(signed_sig_props, XADES, "SigningTime") {
            check.claimed_signing_time = time_node.text().map(|s| s.trim().to_owned());
        }
        if let Ok(pol) = single_child(signed_sig_props, XADES, "SignaturePolicyIdentifier") {
            if let Ok(pol_id) = single_child(pol, XADES, "SignaturePolicyId") {
                if let Ok(sig_pol) = single_child(pol_id, XADES, "SigPolicyId") {
                    if let Ok(ident) = single_child(sig_pol, XADES, "Identifier") {
                        check.policy = ident.text().map(|s| s.trim().to_owned());
                    }
                }
            }
        }
        for container in ["SignerRoleV2", "SignerRole"] {
            if let Ok(role_node) = single_child(signed_sig_props, XADES, container) {
                if let Ok(claimed) = single_child(role_node, XADES, "ClaimedRoles") {
                    for role in claimed
                        .children()
                        .filter(|n| n.has_tag_name((XADES, "ClaimedRole")))
                    {
                        if let Some(text) = role.text().map(str::trim).filter(|s| !s.is_empty()) {
                            if !check.claimed_roles.iter().any(|r| r == text) {
                                check.claimed_roles.push(text.to_owned());
                            }
                        }
                    }
                }
            }
        }
        // Check optional <xades:SignatureTimeStamp> against canonicalized <ds:SignatureValue>.
        if let Some((ts_der, c14n_mode)) = extract_signature_timestamp(signature) {
            if let Some(val_idx) = sig_values.iter().position(|&id| id == sig_val_node.id()) {
                if let Ok(val_c14n) = subtree_c14n(xml, DS, "SignatureValue", val_idx, c14n_mode) {
                    check.timestamp =
                        Some(firmica_cades::verify_timestamp_token(&ts_der, &[&val_c14n]));
                }
            }
        }
    }
    Ok((check, covered_files))
}

fn match_signing_certificate<'a>(
    signed_sig_props: Node<'_, '_>,
    cert_ders: &'a [Vec<u8>],
) -> Result<&'a [u8], Integrity> {
    let cert_container = single_child(signed_sig_props, XADES, "SigningCertificateV2")
        .or_else(|_| single_child(signed_sig_props, XADES, "SigningCertificate"))?;
    let first_cert = cert_container
        .children()
        .find(|n| n.has_tag_name((XADES, "Cert")))
        .ok_or(Integrity::Invalid)?;
    let cert_digest = single_child(first_cert, XADES, "CertDigest")?;
    let method = single_child(cert_digest, DS, "DigestMethod")?
        .attribute("Algorithm")
        .ok_or(Integrity::Invalid)?;
    let expected = B64
        .decode(clean_text(single_child(cert_digest, DS, "DigestValue")?)?)
        .map_err(|_| Integrity::Invalid)?;
    for der in cert_ders {
        let actual: Vec<u8> = if method == SHA1_URI {
            legacy_sha1_digest(der).to_vec()
        } else if let Some(alg) = parse_digest_method_uri(method) {
            alg.digest(der)
        } else {
            return Err(Integrity::Unsupported);
        };
        if actual == expected {
            return Ok(der.as_slice());
        }
    }
    Err(Integrity::Invalid)
}

fn extract_signature_timestamp(signature: Node<'_, '_>) -> Option<(Vec<u8>, C14nMode)> {
    let ts = signature
        .descendants()
        .find(|n| n.has_tag_name((XADES, "SignatureTimeStamp")))?;
    let c14n_mode = match ts
        .children()
        .find(|c| c.has_tag_name((DS, "CanonicalizationMethod")))
    {
        Some(cm) => cm.attribute("Algorithm").and_then(parse_c14n_mode)?,
        None => C14nMode::Inclusive,
    };
    let enc = ts
        .children()
        .find(|n| n.has_tag_name((XADES, "EncapsulatedTimeStamp")))?;
    let b64 = clean_text(enc).ok()?;
    Some((B64.decode(b64).ok()?, c14n_mode))
}

fn verify_reference_digest(reference: Node<'_, '_>, data: &[u8]) -> Result<(), Integrity> {
    let method = single_child(reference, DS, "DigestMethod")?
        .attribute("Algorithm")
        .ok_or(Integrity::Unsupported)?;
    let alg = parse_digest_method_uri(method).ok_or(Integrity::Unsupported)?;
    let expected = B64
        .decode(clean_text(single_child(reference, DS, "DigestValue")?)?)
        .map_err(|_| Integrity::Invalid)?;
    if alg.digest(data) != expected {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

fn optional_single_c14n_transform(reference: Node<'_, '_>) -> Result<C14nMode, Integrity> {
    let Ok(transforms) = single_child(reference, DS, "Transforms") else {
        return Ok(C14nMode::Inclusive);
    };
    let list: Vec<Node<'_, '_>> = transforms.children().filter(Node::is_element).collect();
    if list.len() != 1 || !list[0].has_tag_name((DS, "Transform")) {
        return Err(Integrity::Unsupported);
    }
    list[0]
        .attribute("Algorithm")
        .and_then(parse_c14n_mode)
        .ok_or(Integrity::Unsupported)
}

fn parse_c14n_mode(uri: &str) -> Option<C14nMode> {
    match uri {
        C14N_10 => Some(C14nMode::Inclusive),
        C14N_11 => Some(C14nMode::Inclusive11),
        EXC => Some(C14nMode::Exclusive),
        _ => None,
    }
}

fn single_child<'a, 'i>(
    node: Node<'a, 'i>,
    ns: &str,
    name: &str,
) -> Result<Node<'a, 'i>, Integrity> {
    let mut iter = node.children().filter(|n| n.has_tag_name((ns, name)));
    match (iter.next(), iter.next()) {
        (Some(child), None) => Ok(child),
        _ => Err(Integrity::Invalid),
    }
}

fn clean_text(node: Node<'_, '_>) -> Result<String, Integrity> {
    let text = node.text().ok_or(Integrity::Invalid)?;
    Ok(text.chars().filter(|c| !c.is_whitespace()).collect())
}

fn subtree_c14n(
    xml: &str,
    ns: &str,
    name: &str,
    index: usize,
    mode: C14nMode,
) -> Result<Vec<u8>, AsicError> {
    let doc = bergshamra_xml::uppsala::parse(xml).map_err(|_| AsicError::InvalidContainer)?;
    let elements = XmlDocument::find_elements(&doc, ns, name);
    let &target = elements.get(index).ok_or(AsicError::InvalidContainer)?;
    let nodes = NodeSet::tree_without_comments(target, &doc);
    canonicalize_doc::<&str>(&doc, mode, Some(&nodes), &[]).map_err(|_| AsicError::InvalidContainer)
}

fn signature_method_uri(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha1 => RSA_SHA1,
        SignatureAlgorithm::RsaPkcs1v15Sha256 => RSA_SHA256,
        SignatureAlgorithm::RsaPkcs1v15Sha384 => RSA_SHA384,
        SignatureAlgorithm::RsaPkcs1v15Sha512 => RSA_SHA512,
        SignatureAlgorithm::RsaPkcs1v15Sha3_256 => RSA_SHA3_256,
        SignatureAlgorithm::RsaPkcs1v15Sha3_384 => RSA_SHA3_384,
        SignatureAlgorithm::RsaPkcs1v15Sha3_512 => RSA_SHA3_512,
        SignatureAlgorithm::RsaPssSha256 => RSA_PSS_SHA256,
        SignatureAlgorithm::RsaPssSha384 => RSA_PSS_SHA384,
        SignatureAlgorithm::RsaPssSha512 => RSA_PSS_SHA512,
        SignatureAlgorithm::RsaPssSha3_256 => RSA_PSS_SHA3_256,
        SignatureAlgorithm::RsaPssSha3_384 => RSA_PSS_SHA3_384,
        SignatureAlgorithm::RsaPssSha3_512 => RSA_PSS_SHA3_512,
        SignatureAlgorithm::EcdsaP256Sha1 => ECDSA_SHA1,
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => {
            ECDSA_SHA256
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => {
            ECDSA_SHA384
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            ECDSA_SHA512
        }
        SignatureAlgorithm::EcdsaP256Sha3_256 => ECDSA_SHA3_256,
        SignatureAlgorithm::EcdsaP384Sha3_384 => ECDSA_SHA3_384,
        SignatureAlgorithm::EcdsaP521Sha3_512 => ECDSA_SHA3_512,
        SignatureAlgorithm::Ed25519 => EDDSA_ED25519,
        SignatureAlgorithm::Ed448 => EDDSA_ED448,
        SignatureAlgorithm::DsaSha1 => DSA_SHA1,
        SignatureAlgorithm::DsaSha256 => DSA_SHA256,
    }
}

#[derive(Sequence)]
struct EcSignature<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

fn xml_signature_bytes(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Vec<u8>, AsicError> {
    let Some(coord_len) = algorithm.ecdsa_coord_len() else {
        return Ok(bytes.to_vec());
    };
    let sig = EcSignature::from_der(bytes).map_err(|_| SigningError::InvalidSignature)?;
    let mut raw = vec![0; coord_len * 2];
    let (left, right) = raw.split_at_mut(coord_len);
    for (integer, half) in [sig.r, sig.s].into_iter().zip([left, right]) {
        let b = integer.as_bytes();
        if b.len() > coord_len || b.iter().all(|byte| *byte == 0) {
            return Err(SigningError::InvalidSignature.into());
        }
        half[coord_len - b.len()..].copy_from_slice(b);
    }
    Ok(raw)
}
