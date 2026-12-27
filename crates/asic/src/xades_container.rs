//! ASiC `<asic:XAdESSignatures>` creation, co-signature appending, and unified verification
//! delegated to `firmica-xades`.

use crate::{
    manifest::{decode_zip_uri, digest_method_uri, encode_zip_uri, escape_xml_attr},
    AsicError, AsicPayload, AsicSigningOptions, ASIC_NS,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use der::{asn1::UintRef, DateTime, Decode, Encode, Sequence};
use firmica_signing::{
    format::{is_valid_claimed_role, PolicyDigestAlgorithm, MAX_CLAIMED_ROLES},
    verification::{Integrity, SignatureCheck},
    DigestAlgorithm, SignatureAlgorithm, SigningCapability, SigningError, SigningKey,
};
use firmica_xades::XadesExternalDocument;
use roxmltree::{Document, Node};
use std::collections::{BTreeMap, HashSet};
use x509_cert::Certificate;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const XADES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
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
const ECDSA_SHA3_256: &str = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256";
const ECDSA_SHA3_384: &str = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384";
const ECDSA_SHA3_512: &str = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512";
const EDDSA_ED25519: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
const EDDSA_ED448: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
const DSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#dsa-sha1";
const DSA_SHA256: &str = "http://www.w3.org/2009/xmldsig11#dsa-sha256";
const ML_DSA_44: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
const ML_DSA_65: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
const ML_DSA_87: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
const SLH_DSA_SHA2_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";
const SLH_DSA_SHA2_128F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f";
const SLH_DSA_SHA2_192S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s";
const SLH_DSA_SHA2_192F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f";
const SLH_DSA_SHA2_256S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s";
const SLH_DSA_SHA2_256F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f";
const SLH_DSA_SHAKE_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s";
const SLH_DSA_SHAKE_128F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f";
const SLH_DSA_SHAKE_192S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s";
const SLH_DSA_SHAKE_192F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f";
const SLH_DSA_SHAKE_256S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s";
const SLH_DSA_SHAKE_256F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f";

const MAX_XML_SIGNATURES: usize = 32;

/// Build an ETSI EN 319 162-1 `<asic:XAdESSignatures>` XML document containing one
/// detached XAdES-B-B / B-EPES signature covering all `payloads` by relative ZIP URI.
pub(crate) fn build_xades_signatures(
    key: &mut dyn SigningKey,
    payloads: &[AsicPayload<'_>],
    options: &AsicSigningOptions,
) -> Result<Vec<u8>, AsicError> {
    let empty_ids = HashSet::new();
    let sig_xml = build_single_xades_signature(key, payloads, options, &empty_ids, None)?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><asic:XAdESSignatures xmlns:asic=\"{ASIC_NS}\">{sig_xml}</asic:XAdESSignatures>"
    )
    .into_bytes())
}

/// Append a parallel `<ds:Signature>` with collision-free IDs inside an existing
/// `<asic:XAdESSignatures>` XML document (used by ASiC-S and ASiC-E co-signing).
pub(crate) fn append_xades_signature(
    existing_xml: &[u8],
    key: &mut dyn SigningKey,
    payloads: &[AsicPayload<'_>],
    options: &AsicSigningOptions,
) -> Result<Vec<u8>, AsicError> {
    let text = std::str::from_utf8(existing_xml).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let root = doc.root_element();
    if !root.has_tag_name((ASIC_NS, "XAdESSignatures")) {
        return Err(AsicError::InvalidContainer);
    }

    let mut existing_ids = HashSet::new();
    let mut existing_sig_count = 0usize;
    for node in doc.descendants().filter(Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") {
                existing_ids.insert(attr.value().to_owned());
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            existing_sig_count += 1;
        }
    }
    if existing_sig_count >= MAX_XML_SIGNATURES {
        return Err(AsicError::InputTooLarge);
    }

    let close_pos = text.rfind("</").ok_or(AsicError::InvalidContainer)?;
    let sig_xml = build_single_xades_signature(
        key,
        payloads,
        options,
        &existing_ids,
        Some(existing_sig_count + 1),
    )?;
    let mut out = String::with_capacity(text.len() + sig_xml.len());
    out.push_str(&text[..close_pos]);
    out.push_str(&sig_xml);
    out.push_str(&text[close_pos..]);
    Ok(out.into_bytes())
}

fn build_single_xades_signature(
    key: &mut dyn SigningKey,
    payloads: &[AsicPayload<'_>],
    options: &AsicSigningOptions,
    existing_ids: &HashSet<String>,
    ordinal_hint: Option<usize>,
) -> Result<String, AsicError> {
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

    let (sig_id, sig_val_id, props_id, ref_prefix) = if let Some(mut ord) = ordinal_hint {
        loop {
            let s = format!("Firmica-Signature-{ord}");
            let sv = format!("Firmica-SignatureValue-{ord}");
            let sp = format!("Firmica-Properties-{ord}");
            let rp = format!("Firmica-Ref-{ord}-");
            let conflict = existing_ids.contains(&s)
                || existing_ids.contains(&sv)
                || existing_ids.contains(&sp)
                || (0..payloads.len()).any(|i| existing_ids.contains(&format!("{rp}{i}")));
            if !conflict {
                break (s, sv, sp, rp);
            }
            ord += 1;
        }
    } else {
        (
            "Firmica-Signature".to_owned(),
            "Firmica-SignatureValue".to_owned(),
            "Firmica-Properties".to_owned(),
            "Firmica-Ref-".to_owned(),
        )
    };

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
                "<xades:DataObjectFormat ObjectReference=\"#{ref_prefix}{idx}\"><xades:MimeType>{}</xades:MimeType></xades:DataObjectFormat>",
                escape_xml_attr(mime)
            )
        })
        .collect();

    let signed_properties = format!(
        "<xades:SignedProperties Id=\"{props_id}\"><xades:SignedSignatureProperties><xades:SigningTime>{signing_time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{cert_hash}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2>{policy_xml}{roles_xml}</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>{data_object_formats}</xades:SignedDataObjectProperties></xades:SignedProperties>"
    );

    let payload_refs: String = payloads
        .iter()
        .enumerate()
        .map(|(idx, payload)| {
            let hash = B64.encode(digest_alg.digest(payload.bytes));
            format!(
                "<ds:Reference Id=\"{ref_prefix}{idx}\" URI=\"{}\"><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>",
                escape_xml_attr(&encode_zip_uri(payload.name))
            )
        })
        .collect();

    let method = signature_method_uri(algorithm);
    let build = |props_hash: &str, sig_value: &str| -> String {
        let signed_info = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{payload_refs}<ds:Reference Type=\"{XADES_TYPE}\" URI=\"#{props_id}\"><ds:Transforms><ds:Transform Algorithm=\"{EXC}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{props_hash}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
        );
        format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"{sig_id}\">{signed_info}<ds:SignatureValue Id=\"{sig_val_id}\">{sig_value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"#{sig_id}\">{signed_properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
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
    Ok(build(&props_hash, &encoded_sig))
}

/// Verify an `<asic:XAdESSignatures>` XML entry against the payload files in `entries`
/// by delegating full XMLDSig/XAdES cryptographic & structural verification (including
/// RFC 9231 RSA-PSS, decoupled ECDSA, `#WithComments`, `InclusiveNamespaces`, signed
/// `<ds:KeyInfo>`, `SignatureProductionPlace`, `QualifyingProperties/@Target`,
/// `IssuerSerialV2`, and recursive `<xades:CounterSignature>`) to `firmica-xades`.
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
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let root = doc.root_element();
    if !root.has_tag_name((ASIC_NS, "XAdESSignatures")) {
        return Err(AsicError::InvalidContainer);
    }

    // Collect per-signature ASiC covered ZIP payload lists and enforce ASiC URI rules
    // in exact document order (matching `firmica_xades::verify_detached_with_timestamps`).
    let mut sig_covered_lists: Vec<Result<Vec<String>, Integrity>> = Vec::new();
    let mut external_uri_bindings: Vec<(String, &[u8])> = Vec::new();
    let mut seen_uris: HashSet<String> = HashSet::new();

    for sig in doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "Signature")))
    {
        let is_nested = sig
            .ancestors()
            .skip(1)
            .any(|a| a.has_tag_name((DS, "Signature")));
        if is_nested {
            // Countersignature covers its parent signature's <ds:SignatureValue>, not container payloads.
            sig_covered_lists.push(Ok(Vec::new()));
            continue;
        }
        let mut covered = Vec::new();
        let mut bad_status = None;
        if let Some(info) = sig.children().find(|n| n.has_tag_name((DS, "SignedInfo"))) {
            for reference in info
                .children()
                .filter(|n| n.has_tag_name((DS, "Reference")))
            {
                if reference.attribute("Type") == Some(XADES_TYPE) {
                    continue;
                }
                let Some(raw_uri) = reference.attribute("URI") else {
                    bad_status = Some(Integrity::Unsupported);
                    break;
                };
                // Skip same-document fragment references (e.g. signed <ds:KeyInfo> or <ds:Manifest>).
                if raw_uri.starts_with('#') {
                    continue;
                }
                let Ok(decoded) = decode_zip_uri(raw_uri) else {
                    bad_status = Some(Integrity::Invalid);
                    break;
                };
                if decoded == "mimetype" || decoded.starts_with("META-INF/") {
                    bad_status = Some(Integrity::Invalid);
                    break;
                }
                if covered.contains(&decoded) {
                    bad_status = Some(Integrity::Invalid);
                    break;
                }
                if reference
                    .children()
                    .any(|n| n.has_tag_name((DS, "Transforms")))
                {
                    bad_status = Some(Integrity::Unsupported);
                    break;
                }
                if let Some(entry_bytes) = entries.get(&decoded) {
                    if seen_uris.insert(raw_uri.to_owned()) {
                        external_uri_bindings.push((raw_uri.to_owned(), entry_bytes.as_slice()));
                    }
                    covered.push(decoded);
                } else {
                    bad_status = Some(Integrity::Invalid);
                    break;
                }
            }
        }
        if let Some(err) = bad_status {
            sig_covered_lists.push(Err(err));
        } else if covered.is_empty() {
            sig_covered_lists.push(Err(Integrity::Invalid));
        } else {
            sig_covered_lists.push(Ok(covered));
        }
    }

    if sig_covered_lists.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    if sig_covered_lists.len() > MAX_XML_SIGNATURES {
        return Err(AsicError::UnsupportedContainer);
    }

    let external_docs: Vec<XadesExternalDocument<'_>> = external_uri_bindings
        .iter()
        .map(|(uri, bytes)| XadesExternalDocument {
            uri: uri.as_str(),
            bytes,
            mime_type: None,
        })
        .collect();

    let xades_checks = firmica_xades::verify_detached_with_timestamps(xml_bytes, &external_docs)
        .map_err(|e| match e {
            firmica_xades::VerificationError::Invalid => AsicError::InvalidContainer,
            firmica_xades::VerificationError::Unsupported => AsicError::UnsupportedContainer,
        })?;

    if xades_checks.len() != sig_covered_lists.len() {
        return Err(AsicError::InvalidContainer);
    }

    let mut results = Vec::with_capacity(xades_checks.len());
    for ((mut check, raw_ts), covered_res) in xades_checks.into_iter().zip(sig_covered_lists) {
        if let Some(ts) = raw_ts {
            check.timestamp = Some(firmica_cades::verify_timestamp_token(
                &ts.token_der,
                &[&ts.target_bytes],
            ));
        }
        match covered_res {
            Ok(covered) => results.push((check, covered)),
            Err(status) => {
                let mut failed = SignatureCheck::from(status);
                failed.is_countersignature = check.is_countersignature;
                results.push((failed, Vec::new()));
            }
        }
    }
    Ok(results)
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
        SignatureAlgorithm::MlDsa44 => ML_DSA_44,
        SignatureAlgorithm::MlDsa65 => ML_DSA_65,
        SignatureAlgorithm::MlDsa87 => ML_DSA_87,
        SignatureAlgorithm::SlhDsaSha2_128s => SLH_DSA_SHA2_128S,
        SignatureAlgorithm::SlhDsaSha2_128f => SLH_DSA_SHA2_128F,
        SignatureAlgorithm::SlhDsaSha2_192s => SLH_DSA_SHA2_192S,
        SignatureAlgorithm::SlhDsaSha2_192f => SLH_DSA_SHA2_192F,
        SignatureAlgorithm::SlhDsaSha2_256s => SLH_DSA_SHA2_256S,
        SignatureAlgorithm::SlhDsaSha2_256f => SLH_DSA_SHA2_256F,
        SignatureAlgorithm::SlhDsaShake128s => SLH_DSA_SHAKE_128S,
        SignatureAlgorithm::SlhDsaShake128f => SLH_DSA_SHAKE_128F,
        SignatureAlgorithm::SlhDsaShake192s => SLH_DSA_SHAKE_192S,
        SignatureAlgorithm::SlhDsaShake192f => SLH_DSA_SHAKE_192F,
        SignatureAlgorithm::SlhDsaShake256s => SLH_DSA_SHAKE_256S,
        SignatureAlgorithm::SlhDsaShake256f => SLH_DSA_SHAKE_256F,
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
