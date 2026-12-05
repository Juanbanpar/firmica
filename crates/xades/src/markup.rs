use crate::{
    canonical::digest, preflight::parse, XadesError, XmlMode, SHA256, SHA384, SHA512, XADES_TYPE,
};
use firmica_signing::DigestAlgorithm;
use std::time::SystemTime;

pub(super) fn digest_uri(algorithm: DigestAlgorithm) -> &'static str {
    match algorithm {
        DigestAlgorithm::Sha256 => SHA256,
        DigestAlgorithm::Sha384 => SHA384,
        DigestAlgorithm::Sha512 => SHA512,
    }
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
    mode: XmlMode,
    signing_time: SystemTime,
) -> Result<String, XadesError> {
    let time =
        der::DateTime::from_system_time(signing_time).map_err(|_| XadesError::InvalidTime)?;
    let digest_method = digest_uri(digest_alg);
    Ok(format!("<xades:SignedProperties Id=\"Firmica-Properties\"><xades:SignedSignatureProperties><xades:SigningTime>{time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties><xades:SignedDataObjectProperties><xades:DataObjectFormat ObjectReference=\"#Firmica-Reference\"><xades:MimeType>{}</xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties></xades:SignedProperties>", digest(digest_alg, certificate), if mode==XmlMode::Enveloped {"text/xml"} else {"application/octet-stream"}))
}

pub(super) fn reference(
    uri: &str,
    transforms: &str,
    digest_alg: DigestAlgorithm,
    hash: &str,
    properties: bool,
) -> String {
    let kind = if properties {
        format!(" Type=\"{XADES_TYPE}\"")
    } else {
        " Id=\"Firmica-Reference\"".to_owned()
    };
    let digest_method = digest_uri(digest_alg);
    format!("<ds:Reference URI=\"{uri}\"{kind}><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm=\"{digest_method}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn transform(uri: &str) -> String {
    format!("<ds:Transform Algorithm=\"{uri}\"/>")
}
