use crate::{canonical::digest, preflight::parse, XadesError, XmlMode};
use std::time::SystemTime;

const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

pub(super) fn signed_properties(
    certificate: &[u8],
    mode: XmlMode,
    signing_time: SystemTime,
) -> Result<String, XadesError> {
    let time =
        der::DateTime::from_system_time(signing_time).map_err(|_| XadesError::InvalidTime)?;
    Ok(format!("<xades:SignedProperties Id=\"Firmica-Properties\"><xades:SignedSignatureProperties><xades:SigningTime>{time}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{SHA256}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties><xades:SignedDataObjectProperties><xades:DataObjectFormat ObjectReference=\"#Firmica-Reference\"><xades:MimeType>{}</xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties></xades:SignedProperties>", digest(certificate), if mode==XmlMode::Enveloped {"text/xml"} else {"application/octet-stream"}))
}

pub(super) fn envelop(xml: &str, signature: &str) -> Result<String, XadesError> {
    let doc = parse(xml.as_bytes())?;
    let root = doc.root_element();
    let range = root.range();
    let end = &xml[range.clone()];
    let mut out = String::with_capacity(xml.len() + signature.len() + 50);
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
        out.push_str(&xml[..range.end - 2]);
        out.push('>');
        out.push_str(signature);
        out.push_str("</");
        out.push_str(qualified);
        out.push('>');
        out.push_str(&xml[range.end..]);
    } else {
        let close = end.rfind("</").ok_or(XadesError::InvalidXml)? + range.start;
        out.push_str(&xml[..close]);
        out.push_str(signature);
        out.push_str(&xml[close..]);
    }
    Ok(out)
}

pub(super) fn reference(uri: &str, transforms: &str, hash: &str, properties: bool) -> String {
    let kind = if properties {
        " Type=\"http://uri.etsi.org/01903#SignedProperties\""
    } else {
        " Id=\"Firmica-Reference\""
    };
    format!("<ds:Reference URI=\"{uri}\"{kind}><ds:Transforms>{transforms}</ds:Transforms><ds:DigestMethod Algorithm=\"{SHA256}\"/><ds:DigestValue>{hash}</ds:DigestValue></ds:Reference>")
}

pub(super) fn transform(uri: &str) -> String {
    format!("<ds:Transform Algorithm=\"{uri}\"/>")
}
