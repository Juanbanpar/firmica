use crate::{
    canonical::{self, digest, subtree_at_with_mode, subtree_with_mode},
    markup::{
        countersigned_reference, key_info_reference, reference, signed_properties, transform,
        xpath_filter2_subtract_signatures_transform, EnvelopeSplit,
    },
    preflight::{self, plan_countersign},
    XadesError, XadesOptions, XmlMode, BASE64, C14N_10, DS, DSIG11, ECDSA_SHA256, ECDSA_SHA384,
    ECDSA_SHA512, EDDSA_ED25519, ENVELOPED, EXC, MAX_SIGNATURE_BYTES, RSA_PSS_SHA256,
    RSA_PSS_SHA384, RSA_PSS_SHA512, RSA_SHA256, RSA_SHA384, RSA_SHA512, XADES,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use der::{
    asn1::{ObjectIdentifier, UintRef},
    Decode, Encode, Sequence,
};
use firmica_signing::{SignatureAlgorithm, SigningCapability, SigningError, SigningKey};
use std::{collections::HashSet, ops::Range, time::SystemTime};

/// Sign one document with an existing provider; never exports private keys.
///
/// All parsing, certificate checks, reference digests and SignedInfo encoding
/// complete before the one private-key call. Uses only fixed same-document
/// references and known transforms. The provider verifies its signature against
/// the selected certificate; ECDSA DER is converted to XMLDSig's fixed r||s form.
/// Caller enforces consent and certificate restrictions, then completes provider
/// cleanup before publishing. Claimed time does not establish trusted time.
pub fn sign(
    key: &mut dyn SigningKey,
    content: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    let options = options.into();
    let mode = options.mode;
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let envelope = if mode == XmlMode::Enveloped {
        if content.len() > crate::MAX_CONTENT_BYTES {
            return Err(XadesError::InputTooLarge);
        }
        if options.facturae {
            preflight::preflight_facturae(content)?;
        }
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        Some(EnvelopeSplit::parse(text)?)
    } else {
        if options.facturae {
            return Err(XadesError::InvalidPolicy);
        }
        preflight::preflight(content, mode)?;
        None
    };
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let key_value = if options.facturae {
        build_key_value_xml(&identity_cert_der)?
    } else {
        String::new()
    };
    let digest_alg = algorithm.digest();
    let properties = signed_properties(
        &identity_cert_der,
        digest_alg,
        &options,
        signing_time,
        "Firmica-Properties",
        "Firmica-Reference",
    )?;
    let (c14n_uri, c14n_mode) = if options.facturae {
        // Spanish FacturaE 3.0/3.1 (FACe / AutoFirma) expects Inclusive C14N 1.0 (W3C XMLDSig §6.5.1).
        (C14N_10, C14nMode::Inclusive)
    } else {
        (EXC, C14nMode::Exclusive)
    };
    let (uri, transforms, content_hash) = if mode == XmlMode::Enveloped {
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        let canonical = canonical::document_with_mode(text, c14n_mode)?;
        let env_transform = if options.facturae {
            // Single-signature FacturaE uses standard enveloped-signature transform.
            transform(ENVELOPED)
        } else {
            // Co-signable enveloped XAdES uses W3C XPath Filter 2.0 subtract per XMLDSig §6.6.4
            // so sibling signatures can be appended without invalidating prior signatures.
            xpath_filter2_subtract_signatures_transform()
        };
        (
            "",
            format!("{}{}", env_transform, transform(c14n_uri)),
            digest(digest_alg, &canonical),
        )
    } else {
        (
            "#Firmica-Content",
            transform(BASE64),
            digest(digest_alg, content),
        )
    };
    let method = signature_method_uri(algorithm);
    let data = if mode == XmlMode::Enveloped {
        String::new()
    } else {
        format!("<ds:Object Id=\"Firmica-Content\" MimeType=\"application/octet-stream\" Encoding=\"{BASE64}\">{}</ds:Object>",B64.encode(content))
    };
    let key_info_id_attr = if options.facturae {
        " Id=\"Firmica-KeyInfo\""
    } else {
        ""
    };
    let build = |property_hash: &str, key_info_hash: Option<&str>, value: &str| -> String {
        let key_info_ref = key_info_hash
            .map(|h| key_info_reference("#Firmica-KeyInfo", c14n_uri, digest_alg, h))
            .unwrap_or_default();
        let info = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{c14n_uri}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{}{}{key_info_ref}</ds:SignedInfo>",
            reference(uri, &transforms, digest_alg, &content_hash, false, "Firmica-Reference"),
            reference("#Firmica-Properties", &transform(c14n_uri), digest_alg, property_hash, true, "Firmica-Reference")
        );
        let sig = format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue Id=\"Firmica-SignatureValue\">{value}</ds:SignatureValue><ds:KeyInfo{key_info_id_attr}><ds:X509Data>{certificates}</ds:X509Data>{key_value}</ds:KeyInfo>{}<ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>",
            if mode == XmlMode::Enveloping { data.as_str() } else { "" }
        );
        match mode {
            XmlMode::Enveloped => envelope
                .as_ref()
                .expect("parsed enveloped XML")
                .insert(&sig),
            XmlMode::Enveloping => sig,
            XmlMode::Detached => format!("<AFIRMA xmlns:ds=\"{DS}\">{data}{sig}</AFIRMA>"),
        }
    };
    let skeleton = build("", None, "");
    let properties_hash = digest(
        digest_alg,
        &subtree_with_mode(&skeleton, XADES, "SignedProperties", c14n_mode)?,
    );
    let key_info_hash = if options.facturae {
        Some(digest(
            digest_alg,
            &subtree_with_mode(&skeleton, DS, "KeyInfo", c14n_mode)?,
        ))
    } else {
        None
    };
    let template = build(&properties_hash, key_info_hash.as_deref(), "");
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info = subtree_with_mode(&template, DS, "SignedInfo", c14n_mode)?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > 64 * 1024
    {
        return Err(SigningError::InvalidSignature.into());
    }
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&properties_hash, key_info_hash.as_deref(), &value).into_bytes())
}

/// Append a parallel enveloped XAdES co-signature (`afirma://cosign`) to an already-signed XML
/// document, signing the exact canonical unsigned XML content with fresh, collision-free IDs.
pub fn cosign(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    let options = options.into();
    if options.mode != XmlMode::Enveloped || options.facturae {
        return Err(XadesError::InvalidXml);
    }
    if existing_xml.len() > crate::MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let text = std::str::from_utf8(existing_xml).map_err(|_| XadesError::InvalidXml)?;
    let (envelope, ctx) = EnvelopeSplit::parse_cosign(text)?;
    let (sig_id, sig_val_id, props_id, ref_id) =
        allocate_cosign_ids(&ctx.existing_ids, ctx.sig_ranges.len());
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let properties = signed_properties(
        &identity_cert_der,
        digest_alg,
        &options,
        signing_time,
        &props_id,
        &ref_id,
    )?;
    let unsigned_xml = strip_ranges(text, &ctx.sig_ranges);
    let canonical_doc = canonical::document_with_mode(&unsigned_xml, C14nMode::Exclusive)?;
    let content_hash = digest(digest_alg, &canonical_doc);
    let transforms = format!(
        "{}{}",
        xpath_filter2_subtract_signatures_transform(),
        transform(EXC)
    );
    let method = signature_method_uri(algorithm);
    let props_uri = format!("#{props_id}");
    let target_uri = format!("#{sig_id}");

    let build = |property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
            reference("", &transforms, digest_alg, &content_hash, false, &ref_id),
            reference(&props_uri, &transform(EXC), digest_alg, property_hash, true, &ref_id)
        );
        let sig = format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"{sig_id}\">{info}<ds:SignatureValue Id=\"{sig_val_id}\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"{target_uri}\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        );
        envelope.insert(&sig)
    };
    let properties_hash = digest(
        digest_alg,
        &subtree_at_with_mode(
            &build("", ""),
            XADES,
            "SignedProperties",
            ctx.signed_props_count,
            C14nMode::Exclusive,
        )?,
    );
    let template = build(&properties_hash, "");
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info = subtree_at_with_mode(
        &template,
        DS,
        "SignedInfo",
        ctx.signed_info_count,
        C14nMode::Exclusive,
    )?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > 64 * 1024
    {
        return Err(SigningError::InvalidSignature.into());
    }
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&properties_hash, &value).into_bytes())
}

/// Add ETSI EN 319 132-1 `<xades:CounterSignature>` elements over either leaf signatures
/// ([`crate::CountersignTarget::Leafs`]) or every signature node in the signature tree
/// ([`crate::CountersignTarget::Tree`]).
///
/// Each countersignature covers the canonicalized `<ds:SignatureValue>` of its target
/// signature without modifying any signed subtree.
pub fn countersign(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    let options = options.into();
    if options.facturae {
        return Err(XadesError::InvalidPolicy);
    }
    if existing_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let initial = std::str::from_utf8(existing_xml).map_err(|_| XadesError::InvalidXml)?;
    let mut plan = plan_countersign(initial, options.countersign_target)?;
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let method = signature_method_uri(algorithm);
    let counter_props_opts = XadesOptions {
        mode: XmlMode::Enveloped,
        facturae: false,
        ..options
    };

    let mut current = initial.to_owned();
    let mut next_index = plan.target_sig_value_ids.len().saturating_add(1).max(2);
    for target_sig_val_id in &plan.target_sig_value_ids {
        let (target_sig_val_idx, insert_at, wrap_unsigned_props, wrap_unsigned_sig_props) =
            locate_countersign_insertion(&current, target_sig_val_id)?;
        let target_c14n = subtree_at_with_mode(
            &current,
            DS,
            "SignatureValue",
            target_sig_val_idx,
            C14nMode::Exclusive,
        )?;
        let target_hash = digest(digest_alg, &target_c14n);
        let (sig_id, sig_val_id, props_id, ref_id) =
            allocate_unique_ids(&mut plan.existing_ids, "CounterSig", &mut next_index);
        let properties = signed_properties(
            &identity_cert_der,
            digest_alg,
            &counter_props_opts,
            signing_time,
            &props_id,
            &ref_id,
        )?;
        let target_uri = format!("#{target_sig_val_id}");
        let props_uri = format!("#{props_id}");
        let sig_target_uri = format!("#{sig_id}");

        let build = |property_hash: &str, value: &str| -> String {
            let info = format!(
                "<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
                countersigned_reference(&target_uri, digest_alg, &target_hash, &ref_id),
                reference(&props_uri, &transform(EXC), digest_alg, property_hash, true, &ref_id),
            );
            let inner = format!(
                "<xades:CounterSignature xmlns:xades=\"{XADES}\"><ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"{sig_id}\">{info}<ds:SignatureValue Id=\"{sig_val_id}\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"{sig_target_uri}\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature></xades:CounterSignature>"
            );
            let fragment = if wrap_unsigned_props {
                format!("<xades:UnsignedProperties xmlns:xades=\"{XADES}\"><xades:UnsignedSignatureProperties>{inner}</xades:UnsignedSignatureProperties></xades:UnsignedProperties>")
            } else if wrap_unsigned_sig_props {
                format!("<xades:UnsignedSignatureProperties xmlns:xades=\"{XADES}\">{inner}</xades:UnsignedSignatureProperties>")
            } else {
                inner
            };
            let mut out = String::with_capacity(current.len() + fragment.len());
            out.push_str(&current[..insert_at]);
            out.push_str(&fragment);
            out.push_str(&current[insert_at..]);
            out
        };

        let skeleton = build("", "");
        let (props_idx, signed_info_idx) = locate_new_indices(&skeleton, &props_id, &sig_id)?;
        let properties_hash = digest(
            digest_alg,
            &subtree_at_with_mode(
                &skeleton,
                XADES,
                "SignedProperties",
                props_idx,
                C14nMode::Exclusive,
            )?,
        );
        let template = build(&properties_hash, "");
        if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
            return Err(XadesError::InputTooLarge);
        }
        let signed_info = subtree_at_with_mode(
            &template,
            DS,
            "SignedInfo",
            signed_info_idx,
            C14nMode::Exclusive,
        )?;
        let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
        if signature.algorithm != algorithm
            || signature.value.is_empty()
            || signature.value.len() > 64 * 1024
        {
            return Err(SigningError::InvalidSignature.into());
        }
        let value = B64.encode(xml_signature(algorithm, &signature.value)?);
        current = build(&properties_hash, &value);
    }
    Ok(current.into_bytes())
}

fn locate_countersign_insertion(
    xml: &str,
    target_sig_val_id: &str,
) -> Result<(usize, usize, bool, bool), XadesError> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let mut sig_val_idx = None;
    let mut target_sig = None;
    for (idx, node) in doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "SignatureValue")))
        .enumerate()
    {
        let id = node
            .attribute("Id")
            .or_else(|| node.attribute("ID"))
            .or_else(|| node.attribute("id"));
        if id == Some(target_sig_val_id) {
            sig_val_idx = Some(idx);
            target_sig = node
                .parent_element()
                .filter(|p| p.has_tag_name((DS, "Signature")));
            break;
        }
    }
    let (Some(sig_val_idx), Some(sig)) = (sig_val_idx, target_sig) else {
        return Err(XadesError::InvalidXml);
    };
    let qp = sig
        .children()
        .filter(|n| n.has_tag_name((DS, "Object")))
        .find_map(|obj| {
            obj.children()
                .find(|n| n.has_tag_name((XADES, "QualifyingProperties")))
        })
        .ok_or(XadesError::InvalidXml)?;
    let close_offset = |node: roxmltree::Node<'_, '_>| -> Result<usize, XadesError> {
        let range = node.range();
        let rel = xml[range.clone()]
            .rfind("</")
            .ok_or(XadesError::InvalidXml)?;
        Ok(range.start + rel)
    };
    if let Some(up) = qp
        .children()
        .find(|n| n.has_tag_name((XADES, "UnsignedProperties")))
    {
        if let Some(usp) = up
            .children()
            .find(|n| n.has_tag_name((XADES, "UnsignedSignatureProperties")))
        {
            Ok((sig_val_idx, close_offset(usp)?, false, false))
        } else {
            Ok((sig_val_idx, close_offset(up)?, false, true))
        }
    } else {
        Ok((sig_val_idx, close_offset(qp)?, true, false))
    }
}

fn locate_new_indices(
    xml: &str,
    props_id: &str,
    sig_id: &str,
) -> Result<(usize, usize), XadesError> {
    let doc = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let props_idx = doc
        .descendants()
        .filter(|n| n.has_tag_name((XADES, "SignedProperties")))
        .position(|n| n.attribute("Id") == Some(props_id))
        .ok_or(XadesError::InvalidXml)?;
    let signed_info_idx = doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "SignedInfo")))
        .position(|n| {
            n.parent_element().is_some_and(|p| {
                p.has_tag_name((DS, "Signature")) && p.attribute("Id") == Some(sig_id)
            })
        })
        .ok_or(XadesError::InvalidXml)?;
    Ok((props_idx, signed_info_idx))
}

#[derive(Sequence)]
struct RsaPublicKeyRef<'a> {
    modulus: UintRef<'a>,
    exponent: UintRef<'a>,
}

fn build_key_value_xml(certificate_der: &[u8]) -> Result<String, XadesError> {
    const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");

    let cert = x509_cert::Certificate::from_der(certificate_der)
        .map_err(|_| XadesError::InvalidCertificate)?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(XadesError::InvalidCertificate)?;
    if spki.algorithm.oid == RSA_OID || spki.algorithm.oid == RSA_PSS_OID {
        let rsa =
            RsaPublicKeyRef::from_der(key_bytes).map_err(|_| XadesError::InvalidCertificate)?;
        Ok(format!(
            "<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>{}</ds:Modulus><ds:Exponent>{}</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>",
            B64.encode(rsa.modulus.as_bytes()),
            B64.encode(rsa.exponent.as_bytes()),
        ))
    } else if spki.algorithm.oid == EC_OID {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
            .ok_or(XadesError::InvalidCertificate)?;
        Ok(format!(
            "<ds:KeyValue><dsig11:ECKeyValue xmlns:dsig11=\"{DSIG11}\"><dsig11:NamedCurve URI=\"urn:oid:{curve}\"/><dsig11:PublicKey>{}</dsig11:PublicKey></dsig11:ECKeyValue></ds:KeyValue>",
            B64.encode(key_bytes),
        ))
    } else {
        Err(XadesError::InvalidCertificate)
    }
}

/// Compute the exclusive-C14N bytes of the last top-level `<ds:Signature>`'s
/// `<ds:SignatureValue>` element, suitable as the RFC 3161 `TimeStampReq` imprint target.
pub fn latest_signature_value_c14n(signed_xml: &[u8]) -> Result<Vec<u8>, XadesError> {
    if signed_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let top_sig = doc
        .descendants()
        .rfind(|n| {
            n.has_tag_name((DS, "Signature"))
                && !n
                    .ancestors()
                    .skip(1)
                    .any(|a| a.has_tag_name((DS, "Signature")))
        })
        .ok_or(XadesError::InvalidXml)?;
    let target_val = top_sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignatureValue")))
        .ok_or(XadesError::InvalidXml)?;
    let val_idx = doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "SignatureValue")))
        .position(|n| n.id() == target_val.id())
        .ok_or(XadesError::InvalidXml)?;
    subtree_at_with_mode(text, DS, "SignatureValue", val_idx, C14nMode::Exclusive)
}

/// Upgrade a signed XAdES XML document to **XAdES-T** by embedding a DER-encoded
/// RFC 3161 `TimeStampToken` inside `<xades:UnsignedProperties>` of the last top-level
/// `<ds:Signature>` without altering any signed subtree.
pub fn add_timestamp_token(signed_xml: &[u8], token_der: &[u8]) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() || token_der.len() > 256 * 1024 {
        return Err(XadesError::InputTooLarge);
    }
    if signed_xml.len() + token_der.len() * 2 + 512 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    let top_sig = doc
        .descendants()
        .rfind(|n| {
            n.has_tag_name((DS, "Signature"))
                && !n
                    .ancestors()
                    .skip(1)
                    .any(|a| a.has_tag_name((DS, "Signature")))
        })
        .ok_or(XadesError::InvalidXml)?;
    let qualifying = top_sig
        .children()
        .filter(|n| n.has_tag_name((DS, "Object")))
        .find_map(|obj| {
            obj.children()
                .find(|n| n.has_tag_name((XADES, "QualifyingProperties")))
        })
        .ok_or(XadesError::InvalidXml)?;
    let close_offset = |node: roxmltree::Node<'_, '_>| -> Result<usize, XadesError> {
        let range = node.range();
        let rel = text[range.clone()]
            .rfind("</")
            .ok_or(XadesError::InvalidXml)?;
        Ok(range.start + rel)
    };
    let ts_xml = format!(
        "<xades:SignatureTimeStamp xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>",
        B64.encode(token_der)
    );
    let (insert_at, fragment) = if let Some(up) = qualifying
        .children()
        .find(|n| n.has_tag_name((XADES, "UnsignedProperties")))
    {
        if let Some(usp) = up
            .children()
            .find(|n| n.has_tag_name((XADES, "UnsignedSignatureProperties")))
        {
            (close_offset(usp)?, ts_xml)
        } else {
            (
                close_offset(up)?,
                format!(
                    "<xades:UnsignedSignatureProperties xmlns:xades=\"{XADES}\">{ts_xml}</xades:UnsignedSignatureProperties>"
                ),
            )
        }
    } else {
        (
            close_offset(qualifying)?,
            format!(
                "<xades:UnsignedProperties xmlns:xades=\"{XADES}\"><xades:UnsignedSignatureProperties>{ts_xml}</xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
            ),
        )
    };
    let mut out = String::with_capacity(text.len() + fragment.len());
    out.push_str(&text[..insert_at]);
    out.push_str(&fragment);
    out.push_str(&text[insert_at..]);
    roxmltree::Document::parse_with_options(
        &out,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
    .map_err(|_| XadesError::InvalidXml)?;
    Ok(out.into_bytes())
}

fn collect_certificates(key: &dyn SigningKey) -> Result<(String, Vec<u8>), XadesError> {
    let identity = key.identity();
    if !identity.within_limits() {
        return Err(XadesError::InputTooLarge);
    }
    let mut certificates = String::new();
    let mut seen: Vec<&[u8]> = Vec::new();
    for cert in std::iter::once(&identity.certificate_der).chain(&identity.additional_certificates)
    {
        let parsed =
            x509_cert::Certificate::from_der(cert).map_err(|_| XadesError::InvalidCertificate)?;
        if parsed
            .to_der()
            .map_err(|_| XadesError::InvalidCertificate)?
            != *cert
        {
            return Err(XadesError::InvalidCertificate);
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
    Ok((certificates, identity.certificate_der.clone()))
}

fn signature_method_uri(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha1 => crate::RSA_SHA1,
        SignatureAlgorithm::RsaPkcs1v15Sha256 => RSA_SHA256,
        SignatureAlgorithm::RsaPkcs1v15Sha384 => RSA_SHA384,
        SignatureAlgorithm::RsaPkcs1v15Sha512 => RSA_SHA512,
        SignatureAlgorithm::RsaPkcs1v15Sha3_256 => crate::RSA_SHA3_256,
        SignatureAlgorithm::RsaPkcs1v15Sha3_384 => crate::RSA_SHA3_384,
        SignatureAlgorithm::RsaPkcs1v15Sha3_512 => crate::RSA_SHA3_512,
        SignatureAlgorithm::RsaPssSha256 => RSA_PSS_SHA256,
        SignatureAlgorithm::RsaPssSha384 => RSA_PSS_SHA384,
        SignatureAlgorithm::RsaPssSha512 => RSA_PSS_SHA512,
        SignatureAlgorithm::RsaPssSha3_256 => crate::RSA_PSS_SHA3_256,
        SignatureAlgorithm::RsaPssSha3_384 => crate::RSA_PSS_SHA3_384,
        SignatureAlgorithm::RsaPssSha3_512 => crate::RSA_PSS_SHA3_512,
        SignatureAlgorithm::EcdsaP256Sha1 => crate::ECDSA_SHA1,
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => {
            ECDSA_SHA256
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => {
            ECDSA_SHA384
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            ECDSA_SHA512
        }
        SignatureAlgorithm::EcdsaP256Sha3_256 => crate::ECDSA_SHA3_256,
        SignatureAlgorithm::EcdsaP384Sha3_384 => crate::ECDSA_SHA3_384,
        SignatureAlgorithm::EcdsaP521Sha3_512 => crate::ECDSA_SHA3_512,
        SignatureAlgorithm::Ed25519 => EDDSA_ED25519,
        SignatureAlgorithm::Ed448 => crate::EDDSA_ED448,
        SignatureAlgorithm::DsaSha1 => crate::DSA_SHA1,
        SignatureAlgorithm::DsaSha256 => crate::DSA_SHA256,
    }
}

fn allocate_cosign_ids(
    existing: &HashSet<String>,
    existing_sig_count: usize,
) -> (String, String, String, String) {
    let mut index = existing_sig_count.saturating_add(1).max(2);
    loop {
        let sig_id = format!("Firmica-Signature-{index}");
        let sig_val_id = format!("Firmica-SignatureValue-{index}");
        let props_id = format!("Firmica-Properties-{index}");
        let ref_id = format!("Firmica-Reference-{index}");
        if !existing.contains(&sig_id)
            && !existing.contains(&sig_val_id)
            && !existing.contains(&props_id)
            && !existing.contains(&ref_id)
        {
            return (sig_id, sig_val_id, props_id, ref_id);
        }
        index += 1;
    }
}

fn allocate_unique_ids(
    existing: &mut HashSet<String>,
    tag: &str,
    next_index: &mut usize,
) -> (String, String, String, String) {
    loop {
        let index = *next_index;
        *next_index += 1;
        let sig_id = format!("Firmica-{tag}-{index}");
        let sig_val_id = format!("Firmica-{tag}Value-{index}");
        let props_id = format!("Firmica-{tag}Properties-{index}");
        let ref_id = format!("Firmica-{tag}Reference-{index}");
        if !existing.contains(&sig_id)
            && !existing.contains(&sig_val_id)
            && !existing.contains(&props_id)
            && !existing.contains(&ref_id)
        {
            existing.insert(sig_id.clone());
            existing.insert(sig_val_id.clone());
            existing.insert(props_id.clone());
            existing.insert(ref_id.clone());
            return (sig_id, sig_val_id, props_id, ref_id);
        }
    }
}

fn strip_ranges(xml: &str, sorted_ranges: &[Range<usize>]) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0;
    for range in sorted_ranges {
        out.push_str(&xml[cursor..range.start]);
        cursor = range.end;
    }
    out.push_str(&xml[cursor..]);
    out
}

#[derive(Sequence)]
struct EcSignature<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

fn xml_signature(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Vec<u8>, XadesError> {
    let Some(coord_len) = algorithm.ecdsa_coord_len() else {
        return Ok(bytes.to_vec());
    };
    let sig = EcSignature::from_der(bytes).map_err(|_| SigningError::InvalidSignature)?;
    let mut raw = vec![0; coord_len * 2];
    let (left, right) = raw.split_at_mut(coord_len);
    for (integer, half) in [sig.r, sig.s].into_iter().zip([left, right]) {
        let b = integer.as_bytes();
        if b.len() > coord_len || b.iter().all(|b| *b == 0) {
            return Err(SigningError::InvalidSignature.into());
        }
        half[coord_len - b.len()..].copy_from_slice(b);
    }
    Ok(raw)
}
