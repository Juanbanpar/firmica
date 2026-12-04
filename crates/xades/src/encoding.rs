use crate::{
    canonical::{self, digest, subtree},
    markup::{envelop, reference, signed_properties, transform},
    preflight, XadesError, XmlMode, DS, MAX_SIGNATURE_BYTES,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{asn1::UintRef, Decode, Encode, Sequence};
use firmica_signing::{SignatureAlgorithm, SigningCapability, SigningError, SigningKey};
use std::time::SystemTime;

const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";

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
    mode: XmlMode,
    signing_time: SystemTime,
) -> Result<Vec<u8>, XadesError> {
    preflight(content, mode)?;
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
    let properties = signed_properties(&identity.certificate_der, mode, signing_time)?;
    let (uri, transforms, content_hash) = if mode == XmlMode::Enveloped {
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        let canonical = canonical::document(text)?;
        (
            "",
            format!(
                "{}{}",
                transform("http://www.w3.org/2000/09/xmldsig#enveloped-signature"),
                transform(EXC)
            ),
            digest(&canonical),
        )
    } else {
        ("#Firmica-Content", transform(BASE64), digest(content))
    };
    let method = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => {
            "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
        }
        SignatureAlgorithm::EcdsaP256Sha256 => {
            "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
        }
    };
    let data = if mode == XmlMode::Enveloped {
        String::new()
    } else {
        format!("<ds:Object Id=\"Firmica-Content\" MimeType=\"application/octet-stream\" Encoding=\"{BASE64}\">{}</ds:Object>",B64.encode(content))
    };
    let build = |property_hash: &str, value: &str| -> Result<String, XadesError> {
        let info = format!("<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>", reference(uri,&transforms,&content_hash,false),reference("#Firmica-Properties",&transform(EXC),property_hash,true));
        let sig = format!("<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo>{}<ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>",if mode==XmlMode::Enveloping {data.as_str()} else {""});
        match mode {
            XmlMode::Enveloped => envelop(
                std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?,
                &sig,
            ),
            XmlMode::Enveloping => Ok(sig),
            XmlMode::Detached => Ok(format!("<AFIRMA xmlns:ds=\"{DS}\">{data}{sig}</AFIRMA>")),
        }
    };
    let properties_hash = digest(&subtree(&build("", "")?, XADES, "SignedProperties")?);
    let template = build(&properties_hash, "")?;
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info = subtree(&template, DS, "SignedInfo")?;
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let signature = input_kind.sign_message(key, algorithm, &signed_info)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > 64 * 1024
    {
        return Err(SigningError::InvalidSignature.into());
    }
    let value = B64.encode(xml_signature(algorithm, &signature.value)?);
    Ok(build(&properties_hash, &value)?.into_bytes())
}

#[derive(Sequence)]
struct EcSignature<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

fn xml_signature(algorithm: SignatureAlgorithm, bytes: &[u8]) -> Result<Vec<u8>, XadesError> {
    if algorithm == SignatureAlgorithm::RsaPkcs1v15Sha256 {
        return Ok(bytes.to_vec());
    }
    let sig = EcSignature::from_der(bytes).map_err(|_| SigningError::InvalidSignature)?;
    let mut raw = vec![0; 64];
    for (integer, half) in [sig.r, sig.s].into_iter().zip(raw.as_chunks_mut::<32>().0) {
        let b = integer.as_bytes();
        if b.len() > 32 || b.iter().all(|b| *b == 0) {
            return Err(SigningError::InvalidSignature.into());
        }
        half[32 - b.len()..].copy_from_slice(b);
    }
    Ok(raw)
}
