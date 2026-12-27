use crate::{
    canonical::digest,
    encoding::{XadesDataObjectFormat, XadesExtendedOptions},
    preflight::{parse, parse_cosign, CosignContext},
    XadesError, XadesOptions, XmlMode, DS, DS_MANIFEST_TYPE, EC_NS, EXC, SHA1, SHA256, SHA384,
    SHA512, XADES141, XADES_TYPE,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{Decode, Encode, Sequence};
use firmica_signing::{
    format::{
        is_valid_claimed_role, is_valid_oid, CommitmentType, PolicyDigestAlgorithm,
        SignaturePolicy, SignatureProductionPlace, SpDocSpecification, SpUserNotice,
        MAX_CLAIMED_ROLES,
    },
    DigestAlgorithm,
};
use std::time::SystemTime;
use x509_cert::{
    ext::pkix::name::{GeneralName, GeneralNames},
    serial_number::SerialNumber,
    Certificate,
};

pub(super) fn digest_uri(algorithm: DigestAlgorithm) -> &'static str {
    crate::digest_to_uri(algorithm)
}

fn policy_digest_uri(algorithm: PolicyDigestAlgorithm) -> &'static str {
    match algorithm {
        PolicyDigestAlgorithm::Sha1 => SHA1,
        PolicyDigestAlgorithm::Sha256 => SHA256,
        PolicyDigestAlgorithm::Sha384 => SHA384,
        PolicyDigestAlgorithm::Sha512 => SHA512,
    }
}

pub(crate) fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(super) struct EnvelopeSplit<'a> {
    prefix: &'a str,
    close_open_tag: bool,
    closing_tag: Option<&'a str>,
    suffix: &'a str,
}

impl<'a> EnvelopeSplit<'a> {
    pub(super) fn parse(xml: &'a str) -> Result<Self, XadesError> {
        let doc = parse(xml.as_bytes())?;
        Self::from_doc(xml, &doc)
    }

    pub(super) fn parse_cosign(xml: &'a str) -> Result<(Self, CosignContext), XadesError> {
        let (doc, ctx) = parse_cosign(xml)?;
        let split = Self::from_doc(xml, &doc)?;
        Ok((split, ctx))
    }

    pub(super) fn from_doc(
        xml: &'a str,
        doc: &roxmltree::Document<'_>,
    ) -> Result<Self, XadesError> {
        let root = doc.root_element();
        let range = root.range();
        let end = &xml[range.clone()];
        if end.ends_with("/>") {
            let tag = root.tag_name().name();
            let name_end = end[1..]
                .find(|c: char| c.is_whitespace() || c == '/' || c == '>')
                .ok_or(XadesError::InvalidXml)?
                + 1;
            let qualified = &end[1..name_end];
            if qualified.rsplit(':').next() != Some(tag) {
                return Err(XadesError::InvalidXml);
            }
            Ok(Self {
                prefix: &xml[..range.end - 2],
                close_open_tag: true,
                closing_tag: Some(qualified),
                suffix: &xml[range.end..],
            })
        } else {
            let close = end.rfind("</").ok_or(XadesError::InvalidXml)? + range.start;
            Ok(Self {
                prefix: &xml[..close],
                close_open_tag: false,
                closing_tag: None,
                suffix: &xml[close..],
            })
        }
    }

    pub(super) fn insert(&self, signature: &str) -> String {
        let mut out =
            String::with_capacity(self.prefix.len() + signature.len() + self.suffix.len() + 50);
        out.push_str(self.prefix);
        if self.close_open_tag {
            out.push('>');
        }
        out.push_str(signature);
        if let Some(qualified) = self.closing_tag {
            out.push_str("</");
            out.push_str(qualified);
            out.push('>');
        }
        out.push_str(self.suffix);
        out
    }
}

pub(super) fn signed_properties(
    certificate: &[u8],
    digest_alg: DigestAlgorithm,
    options: &XadesOptions,
    signing_time: SystemTime,
    props_id: &str,
    ref_id: &str,
) -> Result<String, XadesError> {
    signed_properties_extended(
        certificate,
        digest_alg,
        options,
        &XadesExtendedOptions::default(),
        signing_time,
        props_id,
        &[ref_id],
    )
}

#[derive(Sequence)]
struct IssuerSerialAsn1 {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

fn encode_issuer_serial_v2(certificate_der: &[u8]) -> Result<String, XadesError> {
    let cert =
        Certificate::from_der(certificate_der).map_err(|_| XadesError::InvalidCertificate)?;
    let is = IssuerSerialAsn1 {
        issuer: vec![GeneralName::DirectoryName(
            cert.tbs_certificate.issuer.clone(),
        )],
        serial_number: cert.tbs_certificate.serial_number.clone(),
    };
    let der = is.to_der().map_err(|_| XadesError::Encoding)?;
    Ok(format!(
        "<xades:IssuerSerialV2>{}</xades:IssuerSerialV2>",
        B64.encode(der)
    ))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn signed_properties_extended(
    certificate: &[u8],
    digest_alg: DigestAlgorithm,
    options: &XadesOptions,
    ext: &XadesExtendedOptions,
    signing_time: SystemTime,
    props_id: &str,
    ref_ids: &[&str],
) -> Result<String, XadesError> {
    if options.facturae && options.mode != XmlMode::Enveloped {
        return Err(XadesError::InvalidPolicy);
    }
    let time =
        der::DateTime::from_system_time(signing_time).map_err(|_| XadesError::InvalidTime)?;
    let digest_method = digest_uri(digest_alg);
    let issuer_serial_xml = if ext.include_issuer_serial_v2 {
        encode_issuer_serial_v2(certificate)?
    } else {
        String::new()
    };
    let policy_xml = if ext.policy_implied {
        "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyImplied/></xades:SignaturePolicyIdentifier>".to_owned()
    } else if let Some(policy) = &options.policy {
        render_policy(
            policy,
            ext.policy_user_notice.as_ref(),
            ext.policy_doc_spec.as_ref(),
        )?
    } else {
        String::new()
    };
    let place_xml = match (&options.production_place, &ext.street_address) {
        (Some(place), street) => {
            render_production_place(place, street.as_deref(), !options.facturae)?
        }
        (None, Some(street)) => {
            let empty = SignatureProductionPlace::default();
            render_production_place(&empty, Some(street.as_str()), !options.facturae)?
        }
        (None, None) => String::new(),
    };
    let roles_xml = render_signer_roles(
        &options.claimed_roles,
        &ext.certified_roles_der,
        &ext.signed_assertions_xml,
        !options.facturae,
    )?;

    let mut data_obj_props = String::new();
    for &ref_id in ref_ids {
        data_obj_props.push_str(&render_data_object_format(
            ref_id,
            options,
            ext.data_object_format.as_ref(),
        )?);
    }
    if ext.commitments.len() > 8 {
        return Err(XadesError::InvalidPolicy);
    }
    for commitment in &ext.commitments {
        data_obj_props.push_str(&render_commitment(commitment)?);
    }
    if ext.all_data_objects_timestamps.len() > 8 {
        return Err(XadesError::InputTooLarge);
    }
    for tst_der in &ext.all_data_objects_timestamps {
        if tst_der.is_empty() || tst_der.len() > 256 * 1024 {
            return Err(XadesError::InputTooLarge);
        }
        data_obj_props.push_str(&format!(
            "<xades:AllDataObjectsTimeStamp><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades:AllDataObjectsTimeStamp>",
            B64.encode(tst_der)
        ));
    }
    if ext.individual_data_objects_timestamps.len() > 8 {
        return Err(XadesError::InputTooLarge);
    }
    for (uris, tst_der) in &ext.individual_data_objects_timestamps {
        if uris.is_empty() || uris.len() > 32 || tst_der.is_empty() || tst_der.len() > 256 * 1024 {
            return Err(XadesError::InvalidPolicy);
        }
        let mut includes = String::new();
        for u in uris {
            let trimmed = u.trim();
            if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                return Err(XadesError::InvalidPolicy);
            }
            includes.push_str(&format!(
                "<xades:Include URI=\"{}\" referencedData=\"true\"/>",
                escape_xml(trimmed)
            ));
        }
        data_obj_props.push_str(&format!(
            "<xades:IndividualDataObjectsTimeStamp>{includes}<ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades:IndividualDataObjectsTimeStamp>",
            B64.encode(tst_der)
        ));
    }

    Ok(format!(
        "<xades:SignedProperties Id=\"{props_id}\"><xades:SignedSignatureProperties><xades:SigningTime>{time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest>{issuer_serial_xml}</xades:Cert></xades:SigningCertificateV2>{policy_xml}{place_xml}{roles_xml}</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>{data_obj_props}</xades:SignedDataObjectProperties></xades:SignedProperties>",
        digest(digest_alg, certificate),
    ))
}

fn render_data_object_format(
    ref_id: &str,
    options: &XadesOptions,
    custom: Option<&XadesDataObjectFormat>,
) -> Result<String, XadesError> {
    if let Some(dof) = custom {
        let mut inner = String::new();
        if let Some(desc) = dof
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if desc.len() > 512 || desc.chars().any(char::is_control) {
                return Err(XadesError::InvalidPolicy);
            }
            inner.push_str(&format!(
                "<xades:Description>{}</xades:Description>",
                escape_xml(desc)
            ));
        }
        if let Some(oid) = dof
            .object_identifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if oid.len() > 256 || oid.chars().any(char::is_control) {
                return Err(XadesError::InvalidPolicy);
            }
            let qual = if oid.starts_with("urn:oid:") {
                " Qualifier=\"OIDAsURN\""
            } else {
                ""
            };
            inner.push_str(&format!(
                "<xades:ObjectIdentifier><xades:Identifier{qual}>{}</xades:Identifier></xades:ObjectIdentifier>",
                escape_xml(oid)
            ));
        }
        if let Some(mime) = dof
            .mime_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if mime.len() > 128 || mime.chars().any(char::is_control) {
                return Err(XadesError::InvalidPolicy);
            }
            inner.push_str(&format!(
                "<xades:MimeType>{}</xades:MimeType>",
                escape_xml(mime)
            ));
        }
        if let Some(enc) = dof
            .encoding
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if enc.len() > 256 || enc.chars().any(char::is_control) {
                return Err(XadesError::InvalidPolicy);
            }
            inner.push_str(&format!(
                "<xades:Encoding>{}</xades:Encoding>",
                escape_xml(enc)
            ));
        }
        if inner.is_empty() {
            return Err(XadesError::InvalidPolicy);
        }
        return Ok(format!(
            "<xades:DataObjectFormat ObjectReference=\"#{ref_id}\">{inner}</xades:DataObjectFormat>"
        ));
    }
    if options.facturae {
        Ok(format!("<xades:DataObjectFormat ObjectReference=\"#{ref_id}\"><xades:Description>facturae</xades:Description><xades:ObjectIdentifier><xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:1.2.840.10003.5.109.10</xades:Identifier></xades:ObjectIdentifier><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat>"))
    } else if options.mode == XmlMode::Enveloped {
        Ok(format!("<xades:DataObjectFormat ObjectReference=\"#{ref_id}\"><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat>"))
    } else {
        Ok(format!("<xades:DataObjectFormat ObjectReference=\"#{ref_id}\"><xades:MimeType>application/octet-stream</xades:MimeType></xades:DataObjectFormat>"))
    }
}

fn render_commitment(commitment: &CommitmentType) -> Result<String, XadesError> {
    if !commitment.is_valid() {
        return Err(XadesError::InvalidPolicy);
    }
    let id = commitment.identifier.trim();
    let (qual, text) = if let Some(oid) = commitment.oid() {
        (" Qualifier=\"OIDAsURN\"", format!("urn:oid:{oid}"))
    } else {
        ("", id.to_owned())
    };
    let desc = commitment
        .description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("<xades:Description>{}</xades:Description>", escape_xml(s)))
        .unwrap_or_default();
    Ok(format!(
        "<xades:CommitmentTypeIndication><xades:CommitmentTypeId><xades:Identifier{qual}>{}</xades:Identifier>{desc}</xades:CommitmentTypeId><xades:AllSignedDataObjects/></xades:CommitmentTypeIndication>",
        escape_xml(&text)
    ))
}

fn render_policy(
    policy: &SignaturePolicy,
    user_notice: Option<&SpUserNotice>,
    doc_spec: Option<&SpDocSpecification>,
) -> Result<String, XadesError> {
    if !policy.is_valid() {
        return Err(XadesError::InvalidPolicy);
    }
    let trimmed = policy.identifier.trim();
    let (qualifier_attr, identifier_text) = if let Some(oid) = trimmed
        .strip_prefix("urn:oid:")
        .or_else(|| trimmed.strip_prefix("URN:OID:"))
    {
        if !is_valid_oid(oid) {
            return Err(XadesError::InvalidPolicy);
        }
        (" Qualifier=\"OIDAsURN\"", format!("urn:oid:{oid}"))
    } else if is_valid_oid(trimmed) {
        (" Qualifier=\"OIDAsURN\"", format!("urn:oid:{trimmed}"))
    } else {
        ("", trimmed.to_owned())
    };
    let description_xml = match policy.description.as_deref() {
        Some(desc) => format!(
            "<xades:Description>{}</xades:Description>",
            escape_xml(desc.trim())
        ),
        None => String::new(),
    };
    let mut quals = String::new();
    if let Some(uri) = policy.qualifier.as_deref() {
        quals.push_str(&format!(
            "<xades:SigPolicyQualifier><xades:SPURI>{}</xades:SPURI></xades:SigPolicyQualifier>",
            escape_xml(uri.trim())
        ));
    }
    if let Some(notice) = user_notice {
        if !notice.is_valid() {
            return Err(XadesError::InvalidPolicy);
        }
        let mut n_inner = String::new();
        if let Some(org) = &notice.organization {
            let mut nums = String::new();
            for num in &notice.notice_numbers {
                nums.push_str(&format!("<xades:int>{num}</xades:int>"));
            }
            n_inner.push_str(&format!(
                "<xades:NoticeRef><xades:Organization>{}</xades:Organization><xades:NoticeNumbers>{nums}</xades:NoticeNumbers></xades:NoticeRef>",
                escape_xml(org.trim())
            ));
        }
        if let Some(explicit) = &notice.explicit_text {
            n_inner.push_str(&format!(
                "<xades:ExplicitText>{}</xades:ExplicitText>",
                escape_xml(explicit.trim())
            ));
        }
        quals.push_str(&format!(
            "<xades:SigPolicyQualifier><xades:SPUserNotice>{n_inner}</xades:SPUserNotice></xades:SigPolicyQualifier>"
        ));
    }
    if let Some(spec) = doc_spec {
        if !spec.is_valid() {
            return Err(XadesError::InvalidPolicy);
        }
        let desc = spec
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("<xades:Description>{}</xades:Description>", escape_xml(s)))
            .unwrap_or_default();
        quals.push_str(&format!(
            "<xades:SigPolicyQualifier><xades141:SPDocSpecification xmlns:xades141=\"{XADES141}\"><xades:Identifier>{}</xades:Identifier>{desc}</xades141:SPDocSpecification></xades:SigPolicyQualifier>",
            escape_xml(spec.identifier.trim())
        ));
    }
    let qualifiers_xml = if quals.is_empty() {
        String::new()
    } else {
        format!("<xades:SigPolicyQualifiers>{quals}</xades:SigPolicyQualifiers>")
    };
    Ok(format!(
        "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyId><xades:SigPolicyId><xades:Identifier{qualifier_attr}>{}</xades:Identifier>{description_xml}</xades:SigPolicyId><xades:SigPolicyHash><ds:DigestMethod Algorithm=\"{}\"/><ds:DigestValue>{}</ds:DigestValue></xades:SigPolicyHash>{qualifiers_xml}</xades:SignaturePolicyId></xades:SignaturePolicyIdentifier>",
        escape_xml(&identifier_text),
        policy_digest_uri(policy.hash_algorithm),
        B64.encode(&policy.hash),
    ))
}

fn render_production_place(
    place: &SignatureProductionPlace,
    street_address: Option<&str>,
    baseline_v2: bool,
) -> Result<String, XadesError> {
    let clean_street = street_address.map(str::trim).filter(|s| !s.is_empty());
    if place.is_empty() && clean_street.is_none() {
        return Ok(String::new());
    }
    if !place.is_valid() {
        return Err(XadesError::InvalidPolicy);
    }
    let mut inner = String::new();
    if let Some(city) = place
        .city
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        inner.push_str(&format!("<xades:City>{}</xades:City>", escape_xml(city)));
    }
    if baseline_v2 {
        if let Some(street) = clean_street {
            if street.chars().count() > SignatureProductionPlace::MAX_FIELD_CHARS
                || street.chars().any(char::is_control)
            {
                return Err(XadesError::InvalidPolicy);
            }
            inner.push_str(&format!(
                "<xades:StreetAddress>{}</xades:StreetAddress>",
                escape_xml(street)
            ));
        }
    }
    for (tag, value) in [
        ("StateOrProvince", place.state_or_province.as_deref()),
        ("PostalCode", place.postal_code.as_deref()),
        ("CountryName", place.country_name.as_deref()),
    ] {
        if let Some(text) = value.map(str::trim).filter(|v| !v.is_empty()) {
            inner.push_str(&format!("<xades:{tag}>{}</xades:{tag}>", escape_xml(text)));
        }
    }
    if baseline_v2 {
        Ok(format!(
            "<xades:SignatureProductionPlaceV2>{inner}</xades:SignatureProductionPlaceV2>"
        ))
    } else {
        Ok(format!(
            "<xades:SignatureProductionPlace>{inner}</xades:SignatureProductionPlace>"
        ))
    }
}

fn render_signer_roles(
    roles: &[String],
    certified_der: &[Vec<u8>],
    assertions_xml: &[String],
    baseline_v2: bool,
) -> Result<String, XadesError> {
    if roles.is_empty() && certified_der.is_empty() && assertions_xml.is_empty() {
        return Ok(String::new());
    }
    if roles.len() > MAX_CLAIMED_ROLES || roles.iter().any(|r| !is_valid_claimed_role(r)) {
        return Err(XadesError::InvalidPolicy);
    }
    if certified_der.len() > 8 || assertions_xml.len() > 8 {
        return Err(XadesError::InputTooLarge);
    }
    let mut inner = String::new();
    if !roles.is_empty() {
        let mut items = String::new();
        for role in roles {
            items.push_str("<xades:ClaimedRole>");
            items.push_str(&escape_xml(role.trim()));
            items.push_str("</xades:ClaimedRole>");
        }
        inner.push_str(&format!("<xades:ClaimedRoles>{items}</xades:ClaimedRoles>"));
    }
    if !certified_der.is_empty() {
        let mut items = String::new();
        for raw in certified_der {
            if raw.is_empty() || raw.len() > 64 * 1024 {
                return Err(XadesError::InputTooLarge);
            }
            if baseline_v2 {
                items.push_str(&format!(
                    "<xades:CertifiedRoleV2><xades:X509AttributeCertificate>{}</xades:X509AttributeCertificate></xades:CertifiedRoleV2>",
                    B64.encode(raw)
                ));
            } else {
                items.push_str(&format!(
                    "<xades:CertifiedRole>{}</xades:CertifiedRole>",
                    B64.encode(raw)
                ));
            }
        }
        if baseline_v2 {
            inner.push_str(&format!(
                "<xades:CertifiedRolesV2>{items}</xades:CertifiedRolesV2>"
            ));
        } else {
            inner.push_str(&format!(
                "<xades:CertifiedRoles>{items}</xades:CertifiedRoles>"
            ));
        }
    }
    if !assertions_xml.is_empty() && baseline_v2 {
        let mut items = String::new();
        for raw in assertions_xml {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 64 * 1024 {
                return Err(XadesError::InputTooLarge);
            }
            // Validate well-formed XML fragment before embedding.
            roxmltree::Document::parse_with_options(
                trimmed,
                roxmltree::ParsingOptions {
                    allow_dtd: false,
                    nodes_limit: 2048,
                    ..Default::default()
                },
            )
            .map_err(|_| XadesError::InvalidXml)?;
            items.push_str(&format!(
                "<xades:SignedAssertion>{trimmed}</xades:SignedAssertion>"
            ));
        }
        inner.push_str(&format!(
            "<xades:SignedAssertions>{items}</xades:SignedAssertions>"
        ));
    }
    if baseline_v2 {
        Ok(format!("<xades:SignerRoleV2>{inner}</xades:SignerRoleV2>"))
    } else {
        Ok(format!("<xades:SignerRole>{inner}</xades:SignerRole>"))
    }
}

pub(super) fn reference(
    uri: &str,
    transforms: &str,
    digest_alg: DigestAlgorithm,
    hash: &str,
    properties: bool,
    ref_id: &str,
) -> String {
    let kind = if properties {
        format!(" Type=\"{XADES_TYPE}\"")
    } else {
        format!(" Id=\"{ref_id}\"")
    };
    let digest_method = digest_uri(digest_alg);
    let transforms_xml = if transforms.is_empty() {
        String::new()
    } else {
        format!("<ds:Transforms>{transforms}</ds:Transforms>")
    };
    format!("<ds:Reference URI=\"{uri}\"{kind}>{transforms_xml}<ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn manifest_reference(
    uri: &str,
    transforms: &str,
    digest_alg: DigestAlgorithm,
    hash: &str,
    ref_id: &str,
) -> String {
    let digest_method = digest_uri(digest_alg);
    let transforms_xml = if transforms.is_empty() {
        String::new()
    } else {
        format!("<ds:Transforms>{transforms}</ds:Transforms>")
    };
    format!("<ds:Reference Id=\"{ref_id}\" Type=\"{DS_MANIFEST_TYPE}\" URI=\"{uri}\">{transforms_xml}<ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn key_info_reference(
    uri: &str,
    c14n_uri: &str,
    digest_alg: DigestAlgorithm,
    hash: &str,
) -> String {
    let digest_method = digest_uri(digest_alg);
    let transforms = transform(c14n_uri);
    format!("<ds:Reference URI=\"{uri}\"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn xpath_filter2_subtract_signatures_transform() -> String {
    format!(
        "<ds:Transform Algorithm=\"{}\"><dsig-xpath:XPath xmlns:dsig-xpath=\"{}\" xmlns:ds=\"{}\" Filter=\"subtract\">/descendant::ds:Signature</dsig-xpath:XPath></ds:Transform>",
        crate::XPATH_FILTER2,
        crate::XPATH_FILTER2,
        DS,
    )
}

pub(super) fn countersigned_reference(
    uri: &str,
    digest_alg: DigestAlgorithm,
    hash: &str,
    ref_id: &str,
) -> String {
    let digest_method = digest_uri(digest_alg);
    let transforms = transform(EXC);
    let kind = crate::XADES_COUNTERSIGNED_TYPE;
    format!("<ds:Reference Id=\"{ref_id}\" Type=\"{kind}\" URI=\"{uri}\"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn transform(uri: &str) -> String {
    format!("<ds:Transform Algorithm=\"{uri}\"/>")
}

pub(super) fn c14n_method_xml(uri: &str, inclusive_prefixes: &[String]) -> String {
    if inclusive_prefixes.is_empty() {
        format!("<ds:CanonicalizationMethod Algorithm=\"{uri}\"/>")
    } else {
        let list = inclusive_prefixes.join(" ");
        format!(
            "<ds:CanonicalizationMethod Algorithm=\"{uri}\"><ec:InclusiveNamespaces xmlns:ec=\"{EC_NS}\" PrefixList=\"{}\"/></ds:CanonicalizationMethod>",
            escape_xml(&list)
        )
    }
}

pub(super) fn c14n_transform_xml(uri: &str, inclusive_prefixes: &[String]) -> String {
    if inclusive_prefixes.is_empty() {
        transform(uri)
    } else {
        let list = inclusive_prefixes.join(" ");
        format!(
            "<ds:Transform Algorithm=\"{uri}\"><ec:InclusiveNamespaces xmlns:ec=\"{EC_NS}\" PrefixList=\"{}\"/></ds:Transform>",
            escape_xml(&list)
        )
    }
}
