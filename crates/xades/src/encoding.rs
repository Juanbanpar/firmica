use crate::{
    canonical::{self, digest, subtree},
    markup::{reference, signed_properties, transform, EnvelopeSplit},
    preflight, XadesError, XadesOptions, XmlMode, BASE64, DS, ECDSA_SHA256, ECDSA_SHA384,
    ENVELOPED, EXC, MAX_SIGNATURE_BYTES, RSA_SHA256, RSA_SHA384, RSA_SHA512, XADES,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{asn1::UintRef, Decode, Encode, Sequence};
use firmica_signing::{SignatureAlgorithm, SigningCapability, SigningError, SigningKey};
use std::time::SystemTime;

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
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        Some(EnvelopeSplit::parse(text)?)
    } else {
        preflight(content, mode)?;
        None
    };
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
    let digest_alg = algorithm.digest();
    let properties = signed_properties(
        &identity.certificate_der,
        digest_alg,
        &options,
        signing_time,
    )?;
    let (uri, transforms, content_hash) = if mode == XmlMode::Enveloped {
        let text = std::str::from_utf8(content).map_err(|_| XadesError::InvalidXml)?;
        let canonical = canonical::document(text)?;
        (
            "",
            format!("{}{}", transform(ENVELOPED), transform(EXC)),
            digest(digest_alg, &canonical),
        )
    } else {
        (
            "#Firmica-Content",
            transform(BASE64),
            digest(digest_alg, content),
        )
    };
    let method = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => RSA_SHA256,
        SignatureAlgorithm::RsaPkcs1v15Sha384 => RSA_SHA384,
        SignatureAlgorithm::RsaPkcs1v15Sha512 => RSA_SHA512,
        SignatureAlgorithm::EcdsaP256Sha256 => ECDSA_SHA256,
        SignatureAlgorithm::EcdsaP384Sha384 => ECDSA_SHA384,
    };
    let data = if mode == XmlMode::Enveloped {
        String::new()
    } else {
        format!("<ds:Object Id=\"Firmica-Content\" MimeType=\"application/octet-stream\" Encoding=\"{BASE64}\">{}</ds:Object>",B64.encode(content))
    };
    let build = |property_hash: &str, value: &str| -> String {
        let info = format!("<ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><ds:SignatureMethod Algorithm=\"{method}\"/>{}{}</ds:SignedInfo>", reference(uri,&transforms,digest_alg,&content_hash,false),reference("#Firmica-Properties",&transform(EXC),digest_alg,property_hash,true));
        let sig = format!("<ds:Signature xmlns:ds=\"{DS}\" xmlns:xades=\"{XADES}\" Id=\"Firmica-Signature\">{info}<ds:SignatureValue>{value}</ds:SignatureValue><ds:KeyInfo><ds:X509Data>{certificates}</ds:X509Data></ds:KeyInfo>{}<ds:Object><xades:QualifyingProperties Target=\"#Firmica-Signature\">{properties}</xades:QualifyingProperties></ds:Object></ds:Signature>",if mode==XmlMode::Enveloping {data.as_str()} else {""});
        match mode {
            XmlMode::Enveloped => envelope
                .as_ref()
                .expect("parsed enveloped XML")
                .insert(&sig),
            XmlMode::Enveloping => sig,
            XmlMode::Detached => format!("<AFIRMA xmlns:ds=\"{DS}\">{data}{sig}</AFIRMA>"),
        }
    };
    let properties_hash = digest(
        digest_alg,
        &subtree(&build("", ""), XADES, "SignedProperties")?,
    );
    let template = build(&properties_hash, "");
    if template.len() + 128 * 1024 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let signed_info = subtree(&template, DS, "SignedInfo")?;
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
