use crate::{
    canonical::digest,
    preflight::{parse, parse_cosign, CosignContext},
    XadesError, XadesOptions, XmlMode, SHA1, SHA256, SHA384, SHA512, XADES_TYPE,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::{
    format::{
        is_valid_claimed_role, is_valid_oid, PolicyDigestAlgorithm, SignaturePolicy,
        SignatureProductionPlace, MAX_CLAIMED_ROLES,
    },
    DigestAlgorithm,
};
use std::time::SystemTime;

pub(super) fn digest_uri(algorithm: DigestAlgorithm) -> &'static str {
    match algorithm {
        DigestAlgorithm::Sha256 => SHA256,
        DigestAlgorithm::Sha384 => SHA384,
        DigestAlgorithm::Sha512 => SHA512,
    }
}

fn policy_digest_uri(algorithm: PolicyDigestAlgorithm) -> &'static str {
    match algorithm {
        PolicyDigestAlgorithm::Sha1 => SHA1,
        PolicyDigestAlgorithm::Sha256 => SHA256,
        PolicyDigestAlgorithm::Sha384 => SHA384,
        PolicyDigestAlgorithm::Sha512 => SHA512,
    }
}

fn escape_xml(input: &str) -> String {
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

    fn from_doc(xml: &'a str, doc: &roxmltree::Document<'_>) -> Result<Self, XadesError> {
        let root = doc.root_element();
        let range = root.range();
        let end = &xml[range.clone()];
        if end.ends_with("/>") {
            let tag = root.tag_name().name();
            // Recover the original qualified name; namespace prefixes must be preserved.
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
    if options.facturae && options.mode != XmlMode::Enveloped {
        return Err(XadesError::InvalidPolicy);
    }
    let time =
        der::DateTime::from_system_time(signing_time).map_err(|_| XadesError::InvalidTime)?;
    let digest_method = digest_uri(digest_alg);
    let policy_xml = match &options.policy {
        Some(policy) => render_policy(policy)?,
        None => String::new(),
    };
    let place_xml = match &options.production_place {
        Some(place) => render_production_place(place, !options.facturae)?,
        None => String::new(),
    };
    let roles_xml = render_claimed_roles(&options.claimed_roles, !options.facturae)?;
    let data_object_format = if options.facturae {
        format!("<xades:DataObjectFormat ObjectReference=\"#{ref_id}\"><xades:Description>facturae</xades:Description><xades:ObjectIdentifier><xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:1.2.840.10003.5.109.10</xades:Identifier></xades:ObjectIdentifier><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat>")
    } else if options.mode == XmlMode::Enveloped {
        format!("<xades:DataObjectFormat ObjectReference=\"#{ref_id}\"><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat>")
    } else {
        format!("<xades:DataObjectFormat ObjectReference=\"#{ref_id}\"><xades:MimeType>application/octet-stream</xades:MimeType></xades:DataObjectFormat>")
    };
    Ok(format!(
        "<xades:SignedProperties Id=\"{props_id}\"><xades:SignedSignatureProperties><xades:SigningTime>{time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2>{policy_xml}{place_xml}{roles_xml}</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>{data_object_format}</xades:SignedDataObjectProperties></xades:SignedProperties>",
        digest(digest_alg, certificate),
    ))
}

fn render_policy(policy: &SignaturePolicy) -> Result<String, XadesError> {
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
    let qualifiers_xml = match policy.qualifier.as_deref() {
        Some(uri) => format!(
            "<xades:SigPolicyQualifiers><xades:SigPolicyQualifier><xades:SPURI>{}</xades:SPURI></xades:SigPolicyQualifier></xades:SigPolicyQualifiers>",
            escape_xml(uri.trim())
        ),
        None => String::new(),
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
    baseline_v2: bool,
) -> Result<String, XadesError> {
    if place.is_empty() {
        return Ok(String::new());
    }
    if !place.is_valid() {
        return Err(XadesError::InvalidPolicy);
    }
    let mut inner = String::new();
    for (tag, value) in [
        ("City", place.city.as_deref()),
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

fn render_claimed_roles(roles: &[String], baseline_v2: bool) -> Result<String, XadesError> {
    if roles.is_empty() {
        return Ok(String::new());
    }
    if roles.len() > MAX_CLAIMED_ROLES || roles.iter().any(|r| !is_valid_claimed_role(r)) {
        return Err(XadesError::InvalidPolicy);
    }
    let mut items = String::new();
    for role in roles {
        items.push_str("<xades:ClaimedRole>");
        items.push_str(&escape_xml(role.trim()));
        items.push_str("</xades:ClaimedRole>");
    }
    if baseline_v2 {
        Ok(format!(
            "<xades:SignerRoleV2><xades:ClaimedRoles>{items}</xades:ClaimedRoles></xades:SignerRoleV2>"
        ))
    } else {
        Ok(format!(
            "<xades:SignerRole><xades:ClaimedRoles>{items}</xades:ClaimedRoles></xades:SignerRole>"
        ))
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
    format!("<ds:Reference URI=\"{uri}\"{kind}><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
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
        crate::DS,
    )
}

pub(super) fn countersigned_reference(
    uri: &str,
    digest_alg: DigestAlgorithm,
    hash: &str,
    ref_id: &str,
) -> String {
    let digest_method = digest_uri(digest_alg);
    let transforms = transform(crate::EXC);
    let kind = crate::XADES_COUNTERSIGNED_TYPE;
    format!("<ds:Reference Id=\"{ref_id}\" Type=\"{kind}\" URI=\"{uri}\"><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn transform(uri: &str) -> String {
    format!("<ds:Transform Algorithm=\"{uri}\"/>")
}
