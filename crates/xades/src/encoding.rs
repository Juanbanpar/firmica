use crate::{
    canonical::{
        self, digest, subtree_at_with_mode, subtree_by_id_with_spec, subtree_with_spec, C14nSpec,
    },
    ltv::{find_signature_node, insert_into_unsigned_sig_props_for_id, parse_xml},
    markup::{
        c14n_method_xml, c14n_transform_xml, countersigned_reference, escape_xml,
        key_info_reference, manifest_reference, reference, signed_properties,
        signed_properties_extended, transform, xpath_filter2_subtract_signatures_transform,
        EnvelopeSplit,
    },
    preflight::{self, plan_countersign},
    XadesError, XadesOptions, XmlMode, BASE64, C14N_10, C14N_10_COMMENTS, DS, DSIG11, ECDSA_SHA256,
    ECDSA_SHA384, ECDSA_SHA512, EDDSA_ED25519, ENVELOPED, EXC, EXC_COMMENTS, MAX_SIGNATURE_BYTES,
    RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RSA_SHA256, RSA_SHA384, RSA_SHA512, XADES,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use der::{
    asn1::{ObjectIdentifier, UintRef},
    Decode, Encode, Sequence,
};
use firmica_signing::{
    format::{CommitmentType, SpDocSpecification, SpUserNotice},
    SignatureAlgorithm, SigningCapability, SigningError, SigningKey,
};
use std::{collections::HashSet, ops::Range, time::SystemTime};

/// One external document referenced by URI in an externally detached XAdES signature or `<ds:Manifest>`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct XadesExternalDocument<'a> {
    /// Relative or logical URI written into `<ds:Reference URI="..."/>`.
    pub uri: &'a str,
    /// Exact document bytes hashed for `<ds:DigestValue>`.
    pub bytes: &'a [u8],
    /// Optional MIME type written into `<xades:DataObjectFormat>`.
    pub mime_type: Option<&'a str>,
}

/// Configurable `<xades:DataObjectFormat>` metadata (ETSI EN 319 132-1 §5.2.4).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XadesDataObjectFormat {
    /// Optional `<xades:Description>`.
    pub description: Option<String>,
    /// Optional `<xades:ObjectIdentifier><xades:Identifier>`.
    pub object_identifier: Option<String>,
    /// Optional `<xades:MimeType>`.
    pub mime_type: Option<String>,
    /// Optional `<xades:Encoding>`.
    pub encoding: Option<String>,
}

/// Extended ETSI EN 319 132-1 §5.2 XAdES signed properties and C14N knobs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XadesExtendedOptions {
    /// Optional `<xades:StreetAddress>` in `SignatureProductionPlaceV2`.
    pub street_address: Option<String>,
    /// Optional `<xades:CommitmentTypeIndication>` entries.
    pub commitments: Vec<CommitmentType>,
    /// Optional pre-obtained RFC 3161 DER tokens for `<xades:AllDataObjectsTimeStamp>`.
    pub all_data_objects_timestamps: Vec<Vec<u8>>,
    /// Optional pre-obtained RFC 3161 DER tokens for `<xades:IndividualDataObjectsTimeStamp>`
    /// paired with the included `<ds:Reference>` `#id` URIs.
    pub individual_data_objects_timestamps: Vec<(Vec<String>, Vec<u8>)>,
    /// Optional DER-encoded X.509 Attribute Certificates for `<xades:CertifiedRolesV2>`.
    pub certified_roles_der: Vec<Vec<u8>>,
    /// Optional well-formed XML assertion fragments for `<xades:SignedAssertions>`.
    pub signed_assertions_xml: Vec<String>,
    /// Optional custom `<xades:DataObjectFormat>` metadata.
    pub data_object_format: Option<XadesDataObjectFormat>,
    /// When `true`, emits `<xades:SignaturePolicyImplied/>` instead of `<xades:SignaturePolicyId>`.
    pub policy_implied: bool,
    /// Optional `<xades:SPUserNotice>` qualifier appended to `<xades:SigPolicyQualifiers>`.
    pub policy_user_notice: Option<SpUserNotice>,
    /// Optional `<xades141:SPDocSpecification>` qualifier appended to `<xades:SigPolicyQualifiers>`.
    pub policy_doc_spec: Option<SpDocSpecification>,
    /// When `true`, emits `<xades:IssuerSerialV2>` inside `<xades:SigningCertificateV2>`.
    pub include_issuer_serial_v2: bool,
    /// When `true`, uses `#WithComments` canonicalization variant.
    pub c14n_with_comments: bool,
    /// Optional `<ec:InclusiveNamespaces PrefixList="..."/>` prefixes for Exclusive C14N.
    pub inclusive_prefixes: Vec<String>,
}

/// Sign one document with an existing provider; never exports private keys.
pub fn sign(
    key: &mut dyn SigningKey,
    content: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    sign_with_extended_options(
        key,
        content,
        algorithm,
        options,
        &XadesExtendedOptions::default(),
        signing_time,
    )
}

/// Sign one document with full ETSI EN 319 132-1 §5.2 extended signed properties and C14N options.
pub fn sign_with_extended_options(
    key: &mut dyn SigningKey,
    content: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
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
    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        "Firmica-Properties",
        &["Firmica-Reference"],
    )?;
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);
    let (uri, transforms, content_hash) = if mode == XmlMode::Enveloped {
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        let canonical = canonical::document_with_spec(text, &c14n_spec)?;
        let env_transform = if options.facturae {
            transform(ENVELOPED)
        } else {
            xpath_filter2_subtract_signatures_transform()
        };
        (
            "",
            format!(
                "{}{}",
                env_transform,
                c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes)
            ),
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
        format!(
            "<ds:Object Id=\"Firmica-Content\" MimeType=\"application/octet-stream\" Encoding=\"{BASE64}\">{}</ds:Object>",
            B64.encode(content)
        )
    };
    let key_info_id_attr = if options.facturae {
        " Id=\"Firmica-KeyInfo\""
    } else {
        ""
    };
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let props_transform = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let build = |property_hash: &str, key_info_hash: Option<&str>, value: &str| -> String {
        let key_info_ref = key_info_hash
            .map(|h| key_info_reference("#Firmica-KeyInfo", c14n_uri, digest_alg, h))
            .unwrap_or_default();
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{}{}{key_info_ref}</ds:SignedInfo>",
            reference(uri, &transforms, digest_alg, &content_hash, false, "Firmica-Reference"),
            reference("#Firmica-Properties", &props_transform, digest_alg, property_hash, true, "Firmica-Reference")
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
        &subtree_with_spec(&skeleton, XADES, "SignedProperties", &c14n_spec)?,
    );
    let key_info_hash = if options.facturae {
        Some(digest(
            digest_alg,
            &subtree_with_spec(&skeleton, DS, "KeyInfo", &c14n_spec)?,
        ))
    } else {
        None
    };
    let template = build(&properties_hash, key_info_hash.as_deref(), "");
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info = subtree_with_spec(&template, DS, "SignedInfo", &c14n_spec)?;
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

/// Compute the ETSI EN 319 132-1 §5.2.8.1 `<xades:AllDataObjectsTimeStamp>` imprint input
/// over canonicalized enveloped XML content (or raw detached bytes).
pub fn all_data_objects_timestamp_input(
    content: &[u8],
    mode: XmlMode,
    c14n_with_comments: bool,
) -> Result<Vec<u8>, XadesError> {
    if content.len() > crate::MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    if mode == XmlMode::Enveloped {
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        let _ = preflight::parse(content)?;
        let c14n_mode = if c14n_with_comments {
            C14nMode::ExclusiveWithComments
        } else {
            C14nMode::Exclusive
        };
        canonical::document_with_spec(text, &C14nSpec::new(c14n_mode))
    } else {
        Ok(content.to_vec())
    }
}

/// Sign one or more **externally detached** documents as a standalone XAdES `<ds:Signature>`
/// referencing each document by relative/logical URI (ETSI EN 319 132-1 §4.3).
///
/// The signed XML contains no embedded copy of the document bytes; verification requires
/// supplying the exact matching [`XadesExternalDocument`] slice to [`crate::verify_detached`].
pub fn sign_externally_detached(
    key: &mut dyn SigningKey,
    documents: &[XadesExternalDocument<'_>],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    if documents.is_empty() || documents.len() > 32 {
        return Err(XadesError::InvalidPolicy);
    }
    let options = options.into();
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);

    let mut total_bytes = 0usize;
    let mut ref_ids_owned = Vec::with_capacity(documents.len());
    let mut doc_refs_xml = String::new();
    for (idx, doc) in documents.iter().enumerate() {
        let uri = doc.uri.trim();
        if uri.is_empty()
            || uri.starts_with('#')
            || uri.len() > 512
            || uri.chars().any(char::is_control)
        {
            return Err(XadesError::InvalidPolicy);
        }
        total_bytes = total_bytes.saturating_add(doc.bytes.len());
        if total_bytes > crate::MAX_CONTENT_BYTES {
            return Err(XadesError::InputTooLarge);
        }
        let ref_id = format!("Firmica-Reference-{}", idx + 1);
        let hash = digest(digest_alg, doc.bytes);
        doc_refs_xml.push_str(&reference(
            &escape_xml(uri),
            "",
            digest_alg,
            &hash,
            false,
            &ref_id,
        ));
        ref_ids_owned.push(ref_id);
    }
    let ref_ids: Vec<&str> = ref_ids_owned.iter().map(String::as_str).collect();
    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        "Firmica-Properties",
        &ref_ids,
    )?;
    let method = signature_method_uri(algorithm);
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let props_transform = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);

    let build = |property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{doc_refs_xml}{}</ds:SignedInfo>",
            reference("#Firmica-Properties", &props_transform, digest_alg, property_hash, true, "Firmica-Properties-Ref")
        );
        format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue Id=\"Firmica-SignatureValue\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        )
    };
    let skeleton = build("", "");
    let properties_hash = digest(
        digest_alg,
        &subtree_with_spec(&skeleton, XADES, "SignedProperties", &c14n_spec)?,
    );
    let template = build(&properties_hash, "");
    let signed_info = subtree_with_spec(&template, DS, "SignedInfo", &c14n_spec)?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&properties_hash, &value).into_bytes())
}

/// Sign a specific `#id` XML element inside `xml_doc` as a standard **internally detached**
/// XAdES signature (referencing `#target_element_id` via C14N and appending `<ds:Signature>`
/// as a sibling inside the root element).
pub fn sign_internally_detached_xml(
    key: &mut dyn SigningKey,
    xml_doc: &[u8],
    target_element_id: &str,
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    if xml_doc.len() > crate::MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let target_id = target_element_id.trim();
    if target_id.is_empty() || target_id.len() > 128 || target_id.chars().any(char::is_control) {
        return Err(XadesError::InvalidPolicy);
    }
    let options = options.into();
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let text = std::str::from_utf8(xml_doc).map_err(|_| XadesError::InvalidXml)?;
    let envelope = EnvelopeSplit::parse(text)?;
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);

    let target_c14n = subtree_by_id_with_spec(text, target_id, &c14n_spec)?;
    let content_hash = digest(digest_alg, &target_c14n);
    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        "Firmica-Properties",
        &["Firmica-Reference"],
    )?;
    let method = signature_method_uri(algorithm);
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let c14n_tf = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let uri = format!("#{}", escape_xml(target_id));

    let build = |property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
            reference(&uri, &c14n_tf, digest_alg, &content_hash, false, "Firmica-Reference"),
            reference("#Firmica-Properties", &c14n_tf, digest_alg, property_hash, true, "Firmica-Reference"),
        );
        let sig = format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue Id=\"Firmica-SignatureValue\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        );
        envelope.insert(&sig)
    };
    let skeleton = build("", "");
    let properties_hash = digest(
        digest_alg,
        &subtree_with_spec(&skeleton, XADES, "SignedProperties", &c14n_spec)?,
    );
    let template = build(&properties_hash, "");
    let signed_info = subtree_with_spec(&template, DS, "SignedInfo", &c14n_spec)?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&properties_hash, &value).into_bytes())
}

/// Sign a well-formed XML document as an **XML Enveloping** XAdES signature, embedding the
/// XML element directly inside `<ds:Object Id="Firmica-Content">` and signing it via C14N
/// (without Base64 encoding).
pub fn sign_xml_enveloping(
    key: &mut dyn SigningKey,
    xml_doc: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    if xml_doc.len() > crate::MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let options = options.into();
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let parsed = preflight::parse(xml_doc)?;
    let text = std::str::from_utf8(xml_doc).map_err(|_| XadesError::InvalidXml)?;
    let root_xml = &text[parsed.root_element().range()];
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);

    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        "Firmica-Properties",
        &["Firmica-Reference"],
    )?;
    let method = signature_method_uri(algorithm);
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let c14n_tf = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let data_obj = format!("<ds:Object Id=\"Firmica-Content\">{root_xml}</ds:Object>");

    let build = |content_hash: &str, property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
            reference("#Firmica-Content", &c14n_tf, digest_alg, content_hash, false, "Firmica-Reference"),
            reference("#Firmica-Properties", &c14n_tf, digest_alg, property_hash, true, "Firmica-Reference"),
        );
        format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue Id=\"Firmica-SignatureValue\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo>{data_obj}<ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        )
    };
    let skeleton = build("", "", "");
    let content_hash = digest(
        digest_alg,
        &subtree_by_id_with_spec(&skeleton, "Firmica-Content", &c14n_spec)?,
    );
    let properties_hash = digest(
        digest_alg,
        &subtree_with_spec(&skeleton, XADES, "SignedProperties", &c14n_spec)?,
    );
    let template = build(&content_hash, &properties_hash, "");
    let signed_info = subtree_with_spec(&template, DS, "SignedInfo", &c14n_spec)?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&content_hash, &properties_hash, &value).into_bytes())
}

/// Sign one or more external documents via a W3C XMLDSig `<ds:Manifest>` inside `<ds:Object>`
/// referenced with `Type="http://www.w3.org/2000/09/xmldsig#Manifest"`.
pub fn sign_manifest(
    key: &mut dyn SigningKey,
    items: &[XadesExternalDocument<'_>],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    if items.is_empty() || items.len() > 32 {
        return Err(XadesError::InvalidPolicy);
    }
    let options = options.into();
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);

    let mut manifest_refs = String::new();
    let mut total_bytes = 0usize;
    for (idx, item) in items.iter().enumerate() {
        let uri = item.uri.trim();
        if uri.is_empty() || uri.len() > 512 || uri.chars().any(char::is_control) {
            return Err(XadesError::InvalidPolicy);
        }
        total_bytes = total_bytes.saturating_add(item.bytes.len());
        if total_bytes > crate::MAX_CONTENT_BYTES {
            return Err(XadesError::InputTooLarge);
        }
        let hash = digest(digest_alg, item.bytes);
        manifest_refs.push_str(&reference(
            &escape_xml(uri),
            "",
            digest_alg,
            &hash,
            false,
            &format!("Firmica-Manifest-Ref-{}", idx + 1),
        ));
    }
    let manifest_obj = format!(
        "<ds:Object><ds:Manifest Id=\"Firmica-Manifest\">{manifest_refs}</ds:Manifest></ds:Object>"
    );
    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        "Firmica-Properties",
        &["Firmica-Manifest-Reference"],
    )?;
    let method = signature_method_uri(algorithm);
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let c14n_tf = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);

    let build = |manifest_hash: &str, property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
            manifest_reference("#Firmica-Manifest", &c14n_tf, digest_alg, manifest_hash, "Firmica-Manifest-Reference"),
            reference("#Firmica-Properties", &c14n_tf, digest_alg, property_hash, true, "Firmica-Manifest-Reference"),
        );
        format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue Id=\"Firmica-SignatureValue\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo>{manifest_obj}<ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        )
    };
    let skeleton = build("", "", "");
    let manifest_hash = digest(
        digest_alg,
        &subtree_by_id_with_spec(&skeleton, "Firmica-Manifest", &c14n_spec)?,
    );
    let properties_hash = digest(
        digest_alg,
        &subtree_with_spec(&skeleton, XADES, "SignedProperties", &c14n_spec)?,
    );
    let template = build(&manifest_hash, &properties_hash, "");
    let signed_info = subtree_with_spec(&template, DS, "SignedInfo", &c14n_spec)?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&manifest_hash, &properties_hash, &value).into_bytes())
}

fn select_c14n(options: &XadesOptions, ext: &XadesExtendedOptions) -> (&'static str, C14nSpec) {
    if options.facturae {
        if ext.c14n_with_comments {
            (
                C14N_10_COMMENTS,
                C14nSpec::new(C14nMode::InclusiveWithComments),
            )
        } else {
            (C14N_10, C14nSpec::new(C14nMode::Inclusive))
        }
    } else if ext.c14n_with_comments {
        (
            EXC_COMMENTS,
            C14nSpec::with_prefixes(
                C14nMode::ExclusiveWithComments,
                ext.inclusive_prefixes.clone(),
            ),
        )
    } else {
        (
            EXC,
            C14nSpec::with_prefixes(C14nMode::Exclusive, ext.inclusive_prefixes.clone()),
        )
    }
}

/// Append a parallel XAdES co-signature (`afirma://cosign`) to an already-signed XML
/// document (Enveloped, FacturaE, or Internally Detached with `#id` references), signing
/// the exact canonical unsigned XML content with fresh, collision-free IDs.
pub fn cosign(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    let options = options.into();
    if options.mode != XmlMode::Enveloped {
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

/// Append a parallel co-signature inside an already-signed Internally Detached XAdES XML
/// document (either AutoFirma `<AFIRMA>` base64 `<ds:Object>` or standard XML `#id` element).
pub fn cosign_internally_detached(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    if existing_xml.len() > crate::MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let options = options.into();
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let text = std::str::from_utf8(existing_xml).map_err(|_| XadesError::InvalidXml)?;
    let (envelope, ctx) = EnvelopeSplit::parse_cosign(text)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    // Locate the first signature's non-SignedProperties `#id` reference and whether it uses base64.
    let first_sig = doc
        .descendants()
        .find(|n| n.has_tag_name((DS, "Signature")))
        .ok_or(XadesError::InvalidXml)?;
    let signed_info = first_sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignedInfo")))
        .ok_or(XadesError::InvalidXml)?;
    let data_ref = signed_info
        .children()
        .find(|n| {
            n.has_tag_name((DS, "Reference"))
                && n.attribute("Type") != Some(crate::XADES_TYPE)
                && n.attribute("URI").is_some_and(|u| u.starts_with('#'))
        })
        .ok_or(XadesError::InvalidXml)?;
    let target_uri = data_ref.attribute("URI").ok_or(XadesError::InvalidXml)?;
    let target_id = target_uri.strip_prefix('#').ok_or(XadesError::InvalidXml)?;
    let uses_base64 = data_ref
        .descendants()
        .any(|n| n.has_tag_name((DS, "Transform")) && n.attribute("Algorithm") == Some(BASE64));

    let (sig_id, sig_val_id, props_id, ref_id) =
        allocate_cosign_ids(&ctx.existing_ids, ctx.sig_ranges.len());
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);

    let content_bytes = if uses_base64 {
        let obj_node = doc
            .descendants()
            .find(|n| {
                n.is_element()
                    && (n.attribute("Id") == Some(target_id)
                        || n.attribute("ID") == Some(target_id)
                        || n.attribute("id") == Some(target_id))
            })
            .ok_or(XadesError::InvalidXml)?;
        let raw_b64: Vec<u8> = obj_node
            .text()
            .unwrap_or_default()
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        B64.decode(raw_b64).map_err(|_| XadesError::InvalidXml)?
    } else {
        subtree_by_id_with_spec(text, target_id, &c14n_spec)?
    };
    let content_hash = digest(digest_alg, &content_bytes);
    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        &props_id,
        &[&ref_id],
    )?;
    let method = signature_method_uri(algorithm);
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let c14n_tf = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let data_tf = if uses_base64 {
        transform(BASE64)
    } else {
        c14n_tf.clone()
    };
    let props_uri = format!("#{props_id}");
    let target_sig_uri = format!("#{sig_id}");

    let build = |property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
            reference(target_uri, &data_tf, digest_alg, &content_hash, false, &ref_id),
            reference(&props_uri, &c14n_tf, digest_alg, property_hash, true, &ref_id),
        );
        let sig = format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"{sig_id}\">{info}<ds:SignatureValue Id=\"{sig_val_id}\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo><ds:Object><xades:QualifyingProperties Target=\"{target_sig_uri}\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        );
        envelope.insert(&sig)
    };
    let skeleton = build("", "");
    let properties_hash = digest(
        digest_alg,
        &canonical::subtree_at_with_spec(
            &skeleton,
            XADES,
            "SignedProperties",
            ctx.signed_props_count,
            &c14n_spec,
        )?,
    );
    let template = build(&properties_hash, "");
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info_bytes = canonical::subtree_at_with_spec(
        &template,
        DS,
        "SignedInfo",
        ctx.signed_info_count,
        &c14n_spec,
    )?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info_bytes)?;
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&properties_hash, &value).into_bytes())
}

/// Co-sign an Enveloping XAdES document by wrapping the existing `<ds:Signature>` (or
/// extending an existing `<Signatures>` wrapper) with a parallel sibling enveloping
/// `<ds:Signature>` covering the exact same embedded `<ds:Object>` payload.
pub fn cosign_enveloping(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    if existing_xml.len() > crate::MAX_CONTENT_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let options = options.into();
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let text = std::str::from_utf8(existing_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let mut existing_ids = HashSet::new();
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") {
                existing_ids.insert(attr.value().to_owned());
            }
        }
    }
    let first_sig = doc
        .descendants()
        .find(|n| n.has_tag_name((DS, "Signature")))
        .ok_or(XadesError::InvalidXml)?;
    let signed_info = first_sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignedInfo")))
        .ok_or(XadesError::InvalidXml)?;
    let data_ref = signed_info
        .children()
        .find(|n| {
            n.has_tag_name((DS, "Reference"))
                && n.attribute("Type") != Some(crate::XADES_TYPE)
                && n.attribute("URI").is_some_and(|u| u.starts_with('#'))
        })
        .ok_or(XadesError::InvalidXml)?;
    let orig_obj_id = data_ref
        .attribute("URI")
        .and_then(|u| u.strip_prefix('#'))
        .ok_or(XadesError::InvalidXml)?;
    let uses_base64 = data_ref
        .descendants()
        .any(|n| n.has_tag_name((DS, "Transform")) && n.attribute("Algorithm") == Some(BASE64));
    let orig_obj = first_sig
        .children()
        .find(|n| {
            n.has_tag_name((DS, "Object"))
                && (n.attribute("Id") == Some(orig_obj_id)
                    || n.attribute("ID") == Some(orig_obj_id)
                    || n.attribute("id") == Some(orig_obj_id))
        })
        .ok_or(XadesError::InvalidXml)?;

    let mut next_idx = doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "Signature")))
        .count()
        + 1;
    let (sig_id, sig_val_id, props_id, ref_id) =
        allocate_unique_ids(&mut existing_ids, "Cosign", &mut next_idx);
    let mut obj_idx = next_idx;
    let new_obj_id = loop {
        let candidate = format!("Firmica-Object-{obj_idx}");
        obj_idx += 1;
        if existing_ids.insert(candidate.clone()) {
            break candidate;
        }
    };
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let (c14n_uri, c14n_spec) = select_c14n(&options, ext);

    let obj_inner = {
        let raw = &text[orig_obj.range()];
        let open_end = raw.find('>').ok_or(XadesError::InvalidXml)? + 1;
        let close_start = raw.rfind("</").ok_or(XadesError::InvalidXml)?;
        &raw[open_end..close_start]
    };
    let new_obj_xml = format!("<ds:Object Id=\"{new_obj_id}\">{obj_inner}</ds:Object>");
    let content_bytes = if uses_base64 {
        let raw_b64: Vec<u8> = obj_inner
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        B64.decode(raw_b64).map_err(|_| XadesError::InvalidXml)?
    } else {
        // Compute C14N over the new object element in the context of the new signature.
        Vec::new()
    };

    let properties = signed_properties_extended(
        &identity_cert_der,
        digest_alg,
        &options,
        ext,
        signing_time,
        &props_id,
        &[&ref_id],
    )?;
    let method = signature_method_uri(algorithm);
    let c14n_method = c14n_method_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let c14n_tf = c14n_transform_xml(c14n_uri, &c14n_spec.inclusive_prefixes);
    let data_tf = if uses_base64 {
        transform(BASE64)
    } else {
        c14n_tf.clone()
    };
    let obj_uri = format!("#{new_obj_id}");
    let props_uri = format!("#{props_id}");
    let target_sig_uri = format!("#{sig_id}");

    let root = doc.root_element();
    let existing_sig_count = doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "Signature")))
        .count();
    let existing_props_count = doc
        .descendants()
        .filter(|n| n.has_tag_name((XADES, "SignedProperties")))
        .count();
    let wrap_in_signatures = root.has_tag_name((DS, "Signature"));
    let close_pos = if !wrap_in_signatures {
        text.rfind("</").ok_or(XadesError::InvalidXml)?
    } else {
        0
    };

    let build = |data_hash: &str, property_hash: &str, value: &str| -> String {
        let info = format!(
            "<ds:SignedInfo>{c14n_method}<ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>",
            reference(&obj_uri, &data_tf, digest_alg, data_hash, false, &ref_id),
            reference(&props_uri, &c14n_tf, digest_alg, property_hash, true, &ref_id),
        );
        let sig = format!(
            "<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"{sig_id}\">{info}<ds:SignatureValue Id=\"{sig_val_id}\">{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo>{new_obj_xml}<ds:Object><xades:QualifyingProperties Target=\"{target_sig_uri}\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>"
        );
        if wrap_in_signatures {
            let trimmed = text.trim_start();
            let body = if trimmed.starts_with("<?xml") {
                trimmed
                    .find("?>")
                    .map(|p| trimmed[p + 2..].trim_start())
                    .unwrap_or(trimmed)
            } else {
                trimmed
            };
            format!("<Signatures>{body}{sig}</Signatures>")
        } else {
            let mut out = String::with_capacity(text.len() + sig.len());
            out.push_str(&text[..close_pos]);
            out.push_str(&sig);
            out.push_str(&text[close_pos..]);
            out
        }
    };
    let skeleton = build("", "", "");
    let content_hash = if uses_base64 {
        digest(digest_alg, &content_bytes)
    } else {
        digest(
            digest_alg,
            &subtree_by_id_with_spec(&skeleton, &new_obj_id, &c14n_spec)?,
        )
    };
    let properties_hash = digest(
        digest_alg,
        &canonical::subtree_at_with_spec(
            &skeleton,
            XADES,
            "SignedProperties",
            existing_props_count,
            &c14n_spec,
        )?,
    );
    let template = build(&content_hash, &properties_hash, "");
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info_bytes = canonical::subtree_at_with_spec(
        &template,
        DS,
        "SignedInfo",
        existing_sig_count,
        &c14n_spec,
    )?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info_bytes)?;
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&content_hash, &properties_hash, &value).into_bytes())
}

/// Add ETSI EN 319 132-1 `<xades:CounterSignature>` elements over either leaf signatures
/// ([`crate::CountersignTarget::Leafs`]) or every signature node in the signature tree
/// ([`crate::CountersignTarget::Tree`]).
pub fn countersign(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    countersign_with_ids(key, existing_xml, algorithm, options, signing_time).map(|(xml, _)| xml)
}

/// Variant of [`countersign`] that also returns the `Id` attributes of all newly inserted
/// `<ds:Signature>` countersignatures (useful for subsequent per-signature B-T/B-LT upgrades).
pub fn countersign_with_ids(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    signing_time: SystemTime,
) -> Result<(Vec<u8>, Vec<String>), XadesError> {
    let options = options.into();
    if options.facturae {
        return Err(XadesError::InvalidPolicy);
    }
    if existing_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let initial = std::str::from_utf8(existing_xml).map_err(|_| XadesError::InvalidXml)?;
    let plan = plan_countersign(initial, options.countersign_target)?;
    countersign_targets(
        key,
        initial,
        &plan.target_sig_value_ids,
        plan.existing_ids,
        algorithm,
        options,
        &XadesExtendedOptions::default(),
        signing_time,
    )
}

/// Add a single ETSI EN 319 132-1 `<xades:CounterSignature>` targeting the exact
/// `<ds:Signature Id="target_sig_id"/>` and return `(updated_xml, new_countersig_id)`.
pub fn countersign_signature_id(
    key: &mut dyn SigningKey,
    existing_xml: &[u8],
    target_sig_id: &str,
    algorithm: SignatureAlgorithm,
    options: impl Into<XadesOptions>,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<(Vec<u8>, String), XadesError> {
    let options = options.into();
    if options.facturae {
        return Err(XadesError::InvalidPolicy);
    }
    if existing_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let initial = std::str::from_utf8(existing_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(initial).map_err(|_| XadesError::InvalidXml)?;
    let mut existing_ids = HashSet::new();
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") {
                existing_ids.insert(attr.value().to_owned());
            }
        }
    }
    let target_sig =
        find_signature_node(&doc, Some(target_sig_id)).ok_or(XadesError::InvalidXml)?;
    let sig_val = target_sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignatureValue")))
        .ok_or(XadesError::InvalidXml)?;
    let sig_val_id = sig_val
        .attribute("Id")
        .or_else(|| sig_val.attribute("ID"))
        .or_else(|| sig_val.attribute("id"))
        .filter(|v| !v.is_empty())
        .ok_or(XadesError::InvalidXml)?
        .to_owned();
    let (bytes, new_ids) = countersign_targets(
        key,
        initial,
        &[sig_val_id],
        existing_ids,
        algorithm,
        options,
        ext,
        signing_time,
    )?;
    let new_id = new_ids.into_iter().next().ok_or(XadesError::Encoding)?;
    Ok((bytes, new_id))
}

#[allow(clippy::too_many_arguments)]
fn countersign_targets(
    key: &mut dyn SigningKey,
    initial: &str,
    target_sig_value_ids: &[String],
    mut existing_ids: HashSet<String>,
    algorithm: SignatureAlgorithm,
    options: XadesOptions,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<(Vec<u8>, Vec<String>), XadesError> {
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let (certificates, identity_cert_der) = collect_certificates(key)?;
    let digest_alg = algorithm.digest();
    let method = signature_method_uri(algorithm);
    let counter_props_opts = XadesOptions {
        mode: XmlMode::Enveloped,
        facturae: false,
        ..options
    };

    let mut current = initial.to_owned();
    let mut next_index = target_sig_value_ids.len().saturating_add(1).max(2);
    let mut created_sig_ids = Vec::with_capacity(target_sig_value_ids.len());
    for target_sig_val_id in target_sig_value_ids {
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
            allocate_unique_ids(&mut existing_ids, "CounterSig", &mut next_index);
        let properties = signed_properties_extended(
            &identity_cert_der,
            digest_alg,
            &counter_props_opts,
            ext,
            signing_time,
            &props_id,
            &[&ref_id],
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
        created_sig_ids.push(sig_id);
    }
    Ok((current.into_bytes(), created_sig_ids))
}

fn locate_countersign_insertion(
    xml: &str,
    target_sig_val_id: &str,
) -> Result<(usize, usize, bool, bool), XadesError> {
    let doc = parse_xml(xml).map_err(|_| XadesError::InvalidXml)?;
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
    let doc = parse_xml(xml).map_err(|_| XadesError::InvalidXml)?;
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
    signature_value_c14n_for_id(signed_xml, None)
}

/// Per-signature variant of [`latest_signature_value_c14n`] targeting `<ds:Signature Id="..."/>`
/// (including countersignatures), or the last top-level signature when `target_sig_id` is `None`.
pub fn signature_value_c14n_for_id(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
) -> Result<Vec<u8>, XadesError> {
    if signed_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let sig = find_signature_node(&doc, target_sig_id).ok_or(XadesError::InvalidXml)?;
    let target_val = sig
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
    add_timestamp_token_for_id(signed_xml, None, token_der)
}

/// Per-signature variant of [`add_timestamp_token`] targeting `<ds:Signature Id="..."/>`
/// (including countersignatures).
pub fn add_timestamp_token_for_id(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() || token_der.len() > 256 * 1024 {
        return Err(XadesError::InputTooLarge);
    }
    let ts_xml = format!(
        "<xades:SignatureTimeStamp xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades:SignatureTimeStamp>",
        B64.encode(token_der)
    );
    insert_into_unsigned_sig_props_for_id(signed_xml, target_sig_id, &ts_xml)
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
        SignatureAlgorithm::MlDsa44 => crate::ML_DSA_44,
        SignatureAlgorithm::MlDsa65 => crate::ML_DSA_65,
        SignatureAlgorithm::MlDsa87 => crate::ML_DSA_87,
        SignatureAlgorithm::SlhDsaSha2_128s => crate::SLH_DSA_SHA2_128S,
        SignatureAlgorithm::SlhDsaSha2_128f => crate::SLH_DSA_SHA2_128F,
        SignatureAlgorithm::SlhDsaSha2_192s => crate::SLH_DSA_SHA2_192S,
        SignatureAlgorithm::SlhDsaSha2_192f => crate::SLH_DSA_SHA2_192F,
        SignatureAlgorithm::SlhDsaSha2_256s => crate::SLH_DSA_SHA2_256S,
        SignatureAlgorithm::SlhDsaSha2_256f => crate::SLH_DSA_SHA2_256F,
        SignatureAlgorithm::SlhDsaShake128s => crate::SLH_DSA_SHAKE_128S,
        SignatureAlgorithm::SlhDsaShake128f => crate::SLH_DSA_SHAKE_128F,
        SignatureAlgorithm::SlhDsaShake192s => crate::SLH_DSA_SHAKE_192S,
        SignatureAlgorithm::SlhDsaShake192f => crate::SLH_DSA_SHAKE_192F,
        SignatureAlgorithm::SlhDsaShake256s => crate::SLH_DSA_SHAKE_256S,
        SignatureAlgorithm::SlhDsaShake256f => crate::SLH_DSA_SHAKE_256F,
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
