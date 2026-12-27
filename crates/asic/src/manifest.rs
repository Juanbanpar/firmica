use crate::{zip_io::validate_entry_name, AsicError, AsicPayload, ASIC_NS};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::DigestAlgorithm;
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA224_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#sha224";
const SHA256_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const SHA3_224_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-224";
const SHA3_256_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256";
const SHA3_384_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-384";
const SHA3_512_URI: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-512";
const RIPEMD160_URI: &str = "http://www.w3.org/2001/04/xmlenc#ripemd160";

/// RFC 3986 path segment character set kept unencoded in ASiC ZIP URIs.
const URI_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/');

/// Parsed `<asic:ASiCManifest>` entry linking one signature or timestamp file to its covered data objects.
pub(crate) struct ParsedManifest {
    pub(crate) sig_uri: String,
    pub(crate) sig_mime_type: Option<String>,
    pub(crate) covered_files: Vec<String>,
}

/// Percent-encode a validated ZIP entry path for XML `URI="..."` attributes.
pub(crate) fn encode_zip_uri(path: &str) -> String {
    utf8_percent_encode(path, URI_ENCODE_SET).to_string()
}

/// Percent-decode and strictly validate a relative ZIP entry URI.
pub(crate) fn decode_zip_uri(uri: &str) -> Result<String, AsicError> {
    if uri.is_empty()
        || uri.starts_with('#')
        || uri.contains("://")
        || uri.contains('?')
        || uri.contains('#')
    {
        return Err(AsicError::InvalidContainer);
    }
    let decoded = percent_decode_str(uri)
        .decode_utf8()
        .map_err(|_| AsicError::InvalidContainer)?
        .into_owned();
    validate_entry_name(&decoded, false, false).map_err(|_| AsicError::InvalidContainer)?;
    Ok(decoded)
}

pub(crate) fn digest_method_uri(digest: DigestAlgorithm) -> &'static str {
    match digest {
        DigestAlgorithm::Sha1 => SHA1_URI,
        DigestAlgorithm::Sha224 => SHA224_URI,
        DigestAlgorithm::Sha256 => SHA256_URI,
        DigestAlgorithm::Sha384 => SHA384_URI,
        DigestAlgorithm::Sha512 => SHA512_URI,
        DigestAlgorithm::Sha3_224 => SHA3_224_URI,
        DigestAlgorithm::Sha3_256 => SHA3_256_URI,
        DigestAlgorithm::Sha3_384 => SHA3_384_URI,
        DigestAlgorithm::Sha3_512 => SHA3_512_URI,
        DigestAlgorithm::Shake256 => SHA512_URI,
        DigestAlgorithm::Ripemd160 => RIPEMD160_URI,
    }
}

pub(crate) fn parse_digest_method_uri(uri: &str) -> Option<DigestAlgorithm> {
    match uri {
        SHA1_URI => Some(DigestAlgorithm::Sha1),
        SHA224_URI => Some(DigestAlgorithm::Sha224),
        SHA256_URI => Some(DigestAlgorithm::Sha256),
        SHA384_URI => Some(DigestAlgorithm::Sha384),
        SHA512_URI => Some(DigestAlgorithm::Sha512),
        SHA3_224_URI => Some(DigestAlgorithm::Sha3_224),
        SHA3_256_URI => Some(DigestAlgorithm::Sha3_256),
        SHA3_384_URI => Some(DigestAlgorithm::Sha3_384),
        SHA3_512_URI => Some(DigestAlgorithm::Sha3_512),
        RIPEMD160_URI => Some(DigestAlgorithm::Ripemd160),
        _ => None,
    }
}

/// Build an OASIS OpenDocument 1.2 `META-INF/manifest.xml` required by
/// ETSI EN 319 162-1 §4.3.2 for ASiC-E with XAdES containers.
pub(crate) fn build_odf_manifest(payloads: &[AsicPayload<'_>]) -> Vec<u8> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\" manifest:version=\"1.2\">\
         <manifest:file-entry manifest:full-path=\"/\" manifest:media-type=\"application/vnd.etsi.asic-e+zip\"/>",
    );
    for payload in payloads {
        let mime = payload.mime_type.unwrap_or("application/octet-stream");
        xml.push_str("<manifest:file-entry manifest:full-path=\"");
        xml.push_str(&escape_xml_attr(payload.name));
        xml.push_str("\" manifest:media-type=\"");
        xml.push_str(&escape_xml_attr(mime));
        xml.push_str("\"/>");
    }
    xml.push_str("</manifest:manifest>");
    xml.into_bytes()
}

pub(crate) fn escape_xml_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Build an ETSI EN 319 162-1 §A.4 `<asic:ASiCManifest>` XML document for CAdES ASiC-E.
pub(crate) fn build_asic_manifest(
    sig_uri: &str,
    payloads: &[AsicPayload<'_>],
    digest: DigestAlgorithm,
) -> Vec<u8> {
    build_asic_manifest_with_sig_mime(sig_uri, "application/pkcs7-signature", payloads, digest)
}

/// Build an ETSI EN 319 162-1 §A.4 `<asic:ASiCManifest>` XML document for a standalone
/// ASiC-E timestamp token (`META-INF/timestampNNN.tst`).
pub(crate) fn build_timestamp_manifest(
    tst_uri: &str,
    payloads: &[AsicPayload<'_>],
    digest: DigestAlgorithm,
) -> Vec<u8> {
    build_asic_manifest_with_sig_mime(
        tst_uri,
        "application/vnd.etsi.timestamp-token",
        payloads,
        digest,
    )
}

fn build_asic_manifest_with_sig_mime(
    sig_uri: &str,
    sig_mime_type: &str,
    payloads: &[AsicPayload<'_>],
    digest: DigestAlgorithm,
) -> Vec<u8> {
    let digest_uri = digest_method_uri(digest);
    let mut xml = String::with_capacity(512 + payloads.len() * 192);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(&format!(
        "<asic:ASiCManifest xmlns:asic=\"{ASIC_NS}\" xmlns:ds=\"{DS}\">"
    ));
    xml.push_str(&format!(
        "<asic:SigReference URI=\"{}\" MimeType=\"{}\"/>",
        escape_xml_attr(&encode_zip_uri(sig_uri)),
        escape_xml_attr(sig_mime_type)
    ));
    for payload in payloads {
        let mime = payload.mime_type.unwrap_or("application/octet-stream");
        let hash = B64.encode(digest.digest(payload.bytes));
        xml.push_str(&format!(
            "<asic:DataObjectReference URI=\"{}\" MimeType=\"{}\"><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{hash}</ds:DigestValue></asic:DataObjectReference>",
            escape_xml_attr(&encode_zip_uri(payload.name)),
            escape_xml_attr(mime),
        ));
    }
    xml.push_str("</asic:ASiCManifest>");
    xml.into_bytes()
}

/// Parse and verify every `<asic:DataObjectReference>` in an `<asic:ASiCManifest>` XML
/// against the exact bytes stored in `entries`.
pub(crate) fn parse_and_verify_manifest(
    manifest_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<ParsedManifest, AsicError> {
    let xml = std::str::from_utf8(manifest_bytes).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 10_000,
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let root = doc.root_element();
    if !root.has_tag_name((ASIC_NS, "ASiCManifest")) {
        return Err(AsicError::InvalidContainer);
    }

    let mut sig_uri = None;
    let mut sig_mime_type = None;
    let mut covered_files = Vec::new();

    for child in root.children().filter(Node::is_element) {
        if child.has_tag_name((ASIC_NS, "SigReference")) {
            let raw_uri = child.attribute("URI").ok_or(AsicError::InvalidContainer)?;
            let decoded = decode_zip_uri(raw_uri)?;
            if !decoded.starts_with("META-INF/") || sig_uri.replace(decoded).is_some() {
                return Err(AsicError::InvalidContainer);
            }
            sig_mime_type = child.attribute("MimeType").map(str::to_owned);
        } else if child.has_tag_name((ASIC_NS, "DataObjectReference")) {
            let raw_uri = child.attribute("URI").ok_or(AsicError::InvalidContainer)?;
            let decoded = decode_zip_uri(raw_uri)?;
            if decoded == "mimetype" || decoded.starts_with("META-INF/") {
                return Err(AsicError::InvalidContainer);
            }
            if covered_files.contains(&decoded) {
                return Err(AsicError::InvalidContainer);
            }
            let digest_method = child
                .children()
                .find(|n| n.has_tag_name((DS, "DigestMethod")))
                .and_then(|n| n.attribute("Algorithm"))
                .ok_or(AsicError::InvalidContainer)?;
            let digest_alg =
                parse_digest_method_uri(digest_method).ok_or(AsicError::UnsupportedContainer)?;
            let digest_value = child
                .children()
                .find(|n| n.has_tag_name((DS, "DigestValue")))
                .and_then(|n| n.text())
                .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
                .ok_or(AsicError::InvalidContainer)?;
            let expected = B64
                .decode(digest_value)
                .map_err(|_| AsicError::InvalidContainer)?;
            let Some(entry_bytes) = entries.get(&decoded) else {
                return Err(AsicError::InvalidContainer);
            };
            if expected.as_slice() != digest_alg.digest(entry_bytes).as_slice() {
                return Err(AsicError::InvalidContainer);
            }
            covered_files.push(decoded);
        }
    }

    let sig_uri = sig_uri.ok_or(AsicError::InvalidContainer)?;
    if covered_files.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok(ParsedManifest {
        sig_uri,
        sig_mime_type,
        covered_files,
    })
}

/// One entry referenced inside an ETSI EN 319 162-1 §5.4 `META-INF/ASiCArchiveManifest.xml`.
pub(crate) struct ArchiveEntryRef<'a> {
    pub(crate) uri: &'a str,
    pub(crate) mime_type: &'a str,
    pub(crate) bytes: &'a [u8],
    pub(crate) rootfile: bool,
}

/// Build an ETSI EN 319 162-1 §5.4 `META-INF/ASiCArchiveManifest.xml` referencing a
/// detached RFC 3161 timestamp (`META-INF/timestamp*.tst`) and all container objects.
pub(crate) fn build_archive_manifest(
    tst_uri: &str,
    entries: &[ArchiveEntryRef<'_>],
    digest: DigestAlgorithm,
) -> Vec<u8> {
    let digest_uri = digest_method_uri(digest);
    let mut xml = String::with_capacity(512 + entries.len() * 192);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(&format!(
        "<asic:ASiCManifest xmlns:asic=\"{ASIC_NS}\" xmlns:ds=\"{DS}\">"
    ));
    xml.push_str(&format!(
        "<asic:SigReference URI=\"{}\" MimeType=\"application/vnd.etsi.timestamp-token\"/>",
        escape_xml_attr(&encode_zip_uri(tst_uri))
    ));
    for item in entries {
        let hash = B64.encode(digest.digest(item.bytes));
        let root_attr = if item.rootfile {
            " Rootfile=\"true\""
        } else {
            ""
        };
        xml.push_str(&format!(
            "<asic:DataObjectReference URI=\"{}\" MimeType=\"{}\"{root_attr}><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{hash}</ds:DigestValue></asic:DataObjectReference>",
            escape_xml_attr(&encode_zip_uri(item.uri)),
            escape_xml_attr(item.mime_type),
        ));
    }
    xml.push_str("</asic:ASiCManifest>");
    xml.into_bytes()
}

/// Parse and verify every `<asic:DataObjectReference>` in an `ASiCArchiveManifest*.xml`
/// (which covers both payload files and `META-INF/*` artifacts) and return its
/// `<asic:SigReference>` timestamp URI.
pub(crate) fn parse_and_verify_archive_manifest(
    manifest_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<String, AsicError> {
    let xml = std::str::from_utf8(manifest_bytes).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 10_000,
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let root = doc.root_element();
    if !root.has_tag_name((ASIC_NS, "ASiCManifest")) {
        return Err(AsicError::InvalidContainer);
    }

    let mut sig_uri = None;
    let mut ref_count = 0usize;

    for child in root.children().filter(Node::is_element) {
        if child.has_tag_name((ASIC_NS, "SigReference")) {
            let raw_uri = child.attribute("URI").ok_or(AsicError::InvalidContainer)?;
            let decoded = decode_zip_uri(raw_uri)?;
            if !decoded.starts_with("META-INF/") || sig_uri.replace(decoded).is_some() {
                return Err(AsicError::InvalidContainer);
            }
        } else if child.has_tag_name((ASIC_NS, "DataObjectReference")) {
            let raw_uri = child.attribute("URI").ok_or(AsicError::InvalidContainer)?;
            let decoded = decode_zip_uri(raw_uri)?;
            if decoded == "mimetype" {
                return Err(AsicError::InvalidContainer);
            }
            let digest_method = child
                .children()
                .find(|n| n.has_tag_name((DS, "DigestMethod")))
                .and_then(|n| n.attribute("Algorithm"))
                .ok_or(AsicError::InvalidContainer)?;
            let digest_alg =
                parse_digest_method_uri(digest_method).ok_or(AsicError::UnsupportedContainer)?;
            let digest_value = child
                .children()
                .find(|n| n.has_tag_name((DS, "DigestValue")))
                .and_then(|n| n.text())
                .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
                .ok_or(AsicError::InvalidContainer)?;
            let expected = B64
                .decode(digest_value)
                .map_err(|_| AsicError::InvalidContainer)?;
            let Some(entry_bytes) = entries.get(&decoded) else {
                return Err(AsicError::InvalidContainer);
            };
            if expected.as_slice() != digest_alg.digest(entry_bytes).as_slice() {
                return Err(AsicError::InvalidContainer);
            }
            ref_count += 1;
        }
    }

    let sig_uri = sig_uri.ok_or(AsicError::InvalidContainer)?;
    if ref_count == 0 {
        return Err(AsicError::InvalidContainer);
    }
    Ok(sig_uri)
}
