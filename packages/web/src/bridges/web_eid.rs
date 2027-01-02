//! European `Web eID` browser extension bridge (`window.postMessage` protocol).
//!
//! Used by European public administrations (Estonia, Finland, Croatia, Luxembourg,
//! Belgium, and Spanish PKCS#11 / DNIe smart cards via the open-source Web eID native app)
//! to authenticate (`web-eid:authenticate`), retrieve signing certificates
//! (`web-eid:get-signing-certificate`), and sign document digests (`web-eid:sign`)
//! directly from Chrome, Firefox, Edge, and Safari.
//!
//! Document assembly uses Firmica's [`firmica_core::signing::SigningReview`] consent contract: the reviewed
//! document bytes, certificate identity, format, and PDF visual placement are prepared
//! locally in WASM, the exact resulting TBS digest is sent to `web-eid:sign` only after
//! explicit user review, and the finalized signed document is cryptographically
//! self-verified before being published.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dioxus::prelude::*;
use firmica_core::signing::{ExternalSignError, PreparedExternalSignature};
use firmica_signing::{
    format::Format, CertificateIdentity, DigestAlgorithm, SignatureAlgorithm, SigningCapability,
};
use serde::Deserialize;

const OID_P256: &[u8] = &[0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23];
const OID_BP256R1: &[u8] = &[
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07,
];
const OID_BP384R1: &[u8] = &[
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B,
];
const OID_BP512R1: &[u8] = &[
    0x06, 0x09, 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D,
];

/// Algorithm descriptor returned by `web-eid:get-signing-certificate` and `web-eid:sign`.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub(crate) struct WebEidSignatureAlgorithm {
    #[serde(rename = "cryptoAlgorithm", default)]
    pub crypto_algorithm: String,
    #[serde(rename = "hashFunction", default)]
    pub hash_function: String,
    #[serde(rename = "paddingScheme", default)]
    pub padding_scheme: String,
}

#[derive(Deserialize)]
struct JsWebEidAuth {
    ok: bool,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    signature_algorithm: String,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct JsWebEidCert {
    ok: bool,
    #[serde(default)]
    certificate: String,
    #[serde(default)]
    supported_algorithms: Vec<WebEidSignatureAlgorithm>,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
struct JsWebEidSign {
    ok: bool,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    signature_algorithm: Option<WebEidSignatureAlgorithm>,
    #[serde(default)]
    error: String,
}

/// Result of a Web eID PKCS#11 authentication handshake.
#[derive(Clone, Debug)]
pub(crate) struct WebEidAuthResult {
    pub certificate_der: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub algorithm_label: String,
}

/// Signing certificate and advertised card algorithms returned by `web-eid:get-signing-certificate`.
#[derive(Clone, Debug)]
pub(crate) struct WebEidSigningCertificate {
    pub certificate_der: Vec<u8>,
    pub certificate_b64: String,
    pub capabilities: Vec<SigningCapability>,
    pub preferred_algorithm: SignatureAlgorithm,
}

/// Result of a Web eID `web-eid:sign` digest signature operation.
#[derive(Clone, Debug)]
pub(crate) struct WebEidSignResult {
    /// Signature bytes normalized to Firmica's [`SignatureAlgorithm::encoding`] (DER for ECDSA,
    /// big-endian for RSA).
    pub signature_bytes: Vec<u8>,
    /// Algorithm confirmed by the Web eID native app (when reported) or requested algorithm.
    pub algorithm: Option<SignatureAlgorithm>,
}

/// Reviewed document prepared with a unique sentinel signature, awaiting `web-eid:sign`.
pub(crate) struct WebEidPreparedDocument {
    pub algorithm: SignatureAlgorithm,
    pub digest: Vec<u8>,
    inner: PreparedExternalSignature,
}

/// Authenticate with a PKCS#11 eID token via the installed `Web eID` browser extension.
pub(crate) async fn authenticate(lang: &str) -> Result<WebEidAuthResult, String> {
    let script = r#"
const [lang] = await dioxus.recv();
const nonceBytes = new Uint8Array(32);
crypto.getRandomValues(nonceBytes);
const challengeNonce = btoa(String.fromCharCode(...nonceBytes));

return await new Promise((resolve) => {
  let settled = false;
  const finish = (res) => {
    if (settled) return;
    settled = true;
    window.removeEventListener('message', onMessage);
    resolve(res);
  };
  const timer = setTimeout(() => finish({
    ok: false,
    error: 'Web eID extension did not respond. Install the open-source Web eID browser extension & native app, or use Firmica Desktop.',
  }), 45000);

  const onMessage = (ev) => {
    if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
    if (ev.data.action === 'web-eid:authenticate-success') {
      clearTimeout(timer);
      const alg = ev.data.algorithm && ev.data.algorithm.cryptoAlgorithm
        ? `${ev.data.algorithm.cryptoAlgorithm}/${ev.data.algorithm.hashFunction || ''}`
        : 'PKCS#11';
      finish({
        ok: true,
        certificate: String(ev.data.unverifiedCertificate || ''),
        signature: String(ev.data.signature || ''),
        signature_algorithm: alg,
        error: '',
      });
    } else if (ev.data.action === 'web-eid:authenticate-failure') {
      clearTimeout(timer);
      finish({
        ok: false,
        error: String((ev.data.error && ev.data.error.message) || ev.data.error || 'Web eID authentication cancelled or failed'),
      });
    }
  };

  window.addEventListener('message', onMessage);
  window.postMessage({
    action: 'web-eid:authenticate',
    challengeNonce,
    options: { lang: lang || 'en' },
  }, window.location.origin);
});
"#;
    let eval = document::eval(script);
    if eval.send((lang,)).is_err() {
        return Err("Could not contact Web eID extension".to_owned());
    }
    let res = eval
        .join::<JsWebEidAuth>()
        .await
        .map_err(|_| "Web eID bridge failed".to_owned())?;
    if !res.ok {
        return Err(res.error);
    }
    let cert = B64
        .decode(res.certificate.trim().as_bytes())
        .map_err(|_| "Invalid Web eID certificate encoding".to_owned())?;
    let sig = B64
        .decode(res.signature.trim().as_bytes())
        .map_err(|_| "Invalid Web eID signature encoding".to_owned())?;
    Ok(WebEidAuthResult {
        certificate_der: cert,
        signature_bytes: sig,
        algorithm_label: res.signature_algorithm,
    })
}

/// Request the user's signing certificate and supported algorithms via `web-eid:get-signing-certificate`.
pub(crate) async fn get_signing_certificate(
    lang: &str,
) -> Result<WebEidSigningCertificate, String> {
    let script = r#"
const [lang] = await dioxus.recv();
return await new Promise((resolve) => {
  let settled = false;
  const finish = (res) => {
    if (settled) return;
    settled = true;
    window.removeEventListener('message', onMessage);
    resolve(res);
  };
  const timer = setTimeout(() => finish({
    ok: false,
    error: 'Web eID extension did not respond. Install the open-source Web eID browser extension & native app, or use Firmica Desktop.',
  }), 60000);

  const onMessage = (ev) => {
    if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
    if (ev.data.action === 'web-eid:get-signing-certificate-success') {
      clearTimeout(timer);
      finish({
        ok: true,
        certificate: String(ev.data.certificate || ''),
        supported_algorithms: Array.isArray(ev.data.supportedSignatureAlgorithms)
          ? ev.data.supportedSignatureAlgorithms
          : [],
        error: '',
      });
    } else if (ev.data.action === 'web-eid:get-signing-certificate-failure') {
      clearTimeout(timer);
      finish({
        ok: false,
        error: String((ev.data.error && ev.data.error.message) || ev.data.error || 'Web eID certificate selection cancelled or failed'),
      });
    }
  };

  window.addEventListener('message', onMessage);
  window.postMessage({
    action: 'web-eid:get-signing-certificate',
    options: { lang: lang || 'en' },
  }, window.location.origin);
});
"#;
    let eval = document::eval(script);
    if eval.send((lang,)).is_err() {
        return Err("Could not contact Web eID extension".to_owned());
    }
    let res = eval
        .join::<JsWebEidCert>()
        .await
        .map_err(|_| "Web eID bridge failed".to_owned())?;
    if !res.ok {
        return Err(res.error);
    }
    build_signing_certificate(&res.certificate, &res.supported_algorithms)
}

/// Request a PKCS#11 signature over a precomputed document digest via `web-eid:sign`.
pub(crate) async fn sign_hash(
    cert: &WebEidSigningCertificate,
    algorithm: SignatureAlgorithm,
    digest: &[u8],
    lang: &str,
) -> Result<WebEidSignResult, String> {
    let hash_function = hash_function_name(algorithm.digest())
        .ok_or_else(|| "Unsupported Web eID hash algorithm".to_owned())?;
    let hash_b64 = B64.encode(digest);

    let script = r#"
const [certificate, hash, hashFunction, lang] = await dioxus.recv();
return await new Promise((resolve) => {
  let settled = false;
  const finish = (res) => {
    if (settled) return;
    settled = true;
    window.removeEventListener('message', onMessage);
    resolve(res);
  };
  const timer = setTimeout(() => finish({
    ok: false,
    error: 'Timed out waiting for Web eID PIN confirmation.',
  }), 120000);

  const onMessage = (ev) => {
    if (ev.source !== window || !ev.data || typeof ev.data !== 'object') return;
    if (ev.data.action === 'web-eid:sign-success') {
      clearTimeout(timer);
      finish({
        ok: true,
        signature: String(ev.data.signature || ''),
        signature_algorithm: ev.data.signatureAlgorithm || null,
        error: '',
      });
    } else if (ev.data.action === 'web-eid:sign-failure') {
      clearTimeout(timer);
      finish({
        ok: false,
        error: String((ev.data.error && ev.data.error.message) || ev.data.error || 'Web eID signing cancelled or failed'),
      });
    }
  };

  window.addEventListener('message', onMessage);
  window.postMessage({
    action: 'web-eid:sign',
    certificate,
    hash,
    hashFunction,
    options: { lang: lang || 'en' },
  }, window.location.origin);
});
"#;
    let eval = document::eval(script);
    if eval
        .send((&cert.certificate_b64, hash_b64, hash_function, lang))
        .is_err()
    {
        return Err("Could not contact Web eID extension".to_owned());
    }
    let res = eval
        .join::<JsWebEidSign>()
        .await
        .map_err(|_| "Web eID signing bridge failed".to_owned())?;
    if !res.ok {
        return Err(res.error);
    }
    let raw_sig = B64
        .decode(res.signature.trim().as_bytes())
        .map_err(|_| "Invalid Web eID signature encoding".to_owned())?;
    let reported_alg = res
        .signature_algorithm
        .as_ref()
        .and_then(|a| map_web_eid_algorithm(a, &cert.certificate_der));
    let normalized = normalize_web_eid_signature(&raw_sig, algorithm)?;
    Ok(WebEidSignResult {
        signature_bytes: normalized,
        algorithm: reported_alg,
    })
}

/// Build a [`WebEidSigningCertificate`] from base64 DER and Web eID's advertised algorithms.
pub(crate) fn build_signing_certificate(
    cert_b64: &str,
    supported: &[WebEidSignatureAlgorithm],
) -> Result<WebEidSigningCertificate, String> {
    let trimmed = cert_b64.trim();
    let cert_der = B64
        .decode(trimmed.as_bytes())
        .map_err(|_| "Invalid Web eID certificate encoding".to_owned())?;
    let mut algs: Vec<SignatureAlgorithm> = supported
        .iter()
        .filter_map(|a| map_web_eid_algorithm(a, &cert_der))
        .collect();
    // Deduplicate while preserving preference order.
    let mut unique = Vec::new();
    for alg in algs.drain(..) {
        if !unique.contains(&alg) {
            unique.push(alg);
        }
    }
    if unique.is_empty() {
        // Fallback to certificate key type when an older Web eID host omits supportedSignatureAlgorithms.
        if let Some(inferred) = infer_default_algorithm(&cert_der) {
            unique.push(inferred);
        }
    }
    let preferred_algorithm = pick_preferred_algorithm(&unique)
        .ok_or_else(|| "Web eID certificate uses an unsupported signing algorithm".to_owned())?;
    let capabilities = SigningCapability::for_key_algorithms(&unique);
    Ok(WebEidSigningCertificate {
        certificate_der: cert_der,
        certificate_b64: trimmed.to_owned(),
        capabilities,
        preferred_algorithm,
    })
}

/// Map a Firmica [`DigestAlgorithm`] to the Web eID `hashFunction` string.
pub(crate) const fn hash_function_name(digest: DigestAlgorithm) -> Option<&'static str> {
    match digest {
        DigestAlgorithm::Sha256 => Some("SHA-256"),
        DigestAlgorithm::Sha384 => Some("SHA-384"),
        DigestAlgorithm::Sha512 => Some("SHA-512"),
        DigestAlgorithm::Sha3_256 => Some("SHA3-256"),
        DigestAlgorithm::Sha3_384 => Some("SHA3-384"),
        DigestAlgorithm::Sha3_512 => Some("SHA3-512"),
        _ => None,
    }
}

/// Map a Web eID `{ cryptoAlgorithm, hashFunction, paddingScheme }` entry + leaf certificate DER
/// into a Firmica [`SignatureAlgorithm`].
pub(crate) fn map_web_eid_algorithm(
    alg: &WebEidSignatureAlgorithm,
    cert_der: &[u8],
) -> Option<SignatureAlgorithm> {
    let crypto = alg.crypto_algorithm.trim().to_ascii_uppercase();
    let hash = alg.hash_function.trim().to_ascii_uppercase();
    let padding = alg.padding_scheme.trim().to_ascii_uppercase();

    match crypto.as_str() {
        "RSA" => match (padding.as_str(), hash.as_str()) {
            ("PKCS1.5" | "PKCS1" | "PKCS1V15", "SHA-256") => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
            }
            ("PKCS1.5" | "PKCS1" | "PKCS1V15", "SHA-384") => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha384)
            }
            ("PKCS1.5" | "PKCS1" | "PKCS1V15", "SHA-512") => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha512)
            }
            ("PKCS1.5" | "PKCS1" | "PKCS1V15", "SHA3-256") => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha3_256)
            }
            ("PKCS1.5" | "PKCS1" | "PKCS1V15", "SHA3-384") => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha3_384)
            }
            ("PKCS1.5" | "PKCS1" | "PKCS1V15", "SHA3-512") => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha3_512)
            }
            ("PSS", "SHA-256") => Some(SignatureAlgorithm::RsaPssSha256),
            ("PSS", "SHA-384") => Some(SignatureAlgorithm::RsaPssSha384),
            ("PSS", "SHA-512") => Some(SignatureAlgorithm::RsaPssSha512),
            ("PSS", "SHA3-256") => Some(SignatureAlgorithm::RsaPssSha3_256),
            ("PSS", "SHA3-384") => Some(SignatureAlgorithm::RsaPssSha3_384),
            ("PSS", "SHA3-512") => Some(SignatureAlgorithm::RsaPssSha3_512),
            _ => None,
        },
        "ECC" | "ECDSA" => {
            if !padding.is_empty() && padding != "NONE" {
                return None;
            }
            match (detect_ec_curve(cert_der)?, hash.as_str()) {
                (EcCurve::P256, "SHA-256") => Some(SignatureAlgorithm::EcdsaP256Sha256),
                (EcCurve::P256, "SHA3-256") => Some(SignatureAlgorithm::EcdsaP256Sha3_256),
                (EcCurve::P384, "SHA-384") => Some(SignatureAlgorithm::EcdsaP384Sha384),
                (EcCurve::P384, "SHA3-384") => Some(SignatureAlgorithm::EcdsaP384Sha3_384),
                (EcCurve::P521, "SHA-512") => Some(SignatureAlgorithm::EcdsaP521Sha512),
                (EcCurve::P521, "SHA3-512") => Some(SignatureAlgorithm::EcdsaP521Sha3_512),
                (EcCurve::Bp256, "SHA-256") => Some(SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256),
                (EcCurve::Bp384, "SHA-384") => Some(SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384),
                (EcCurve::Bp512, "SHA-512") => Some(SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512),
                _ => None,
            }
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EcCurve {
    P256,
    P384,
    P521,
    Bp256,
    Bp384,
    Bp512,
}

fn detect_ec_curve(cert_der: &[u8]) -> Option<EcCurve> {
    if contains_subslice(cert_der, OID_P256) {
        Some(EcCurve::P256)
    } else if contains_subslice(cert_der, OID_P384) {
        Some(EcCurve::P384)
    } else if contains_subslice(cert_der, OID_P521) {
        Some(EcCurve::P521)
    } else if contains_subslice(cert_der, OID_BP256R1) {
        Some(EcCurve::Bp256)
    } else if contains_subslice(cert_der, OID_BP384R1) {
        Some(EcCurve::Bp384)
    } else if contains_subslice(cert_der, OID_BP512R1) {
        Some(EcCurve::Bp512)
    } else {
        None
    }
}

fn infer_default_algorithm(cert_der: &[u8]) -> Option<SignatureAlgorithm> {
    let assessment =
        firmica_validation::assess_document_signing(cert_der, firmica_validation::current_time())
            .ok()?;
    if assessment.rsa_modulus_bits().is_some() {
        return Some(SignatureAlgorithm::RsaPkcs1v15Sha256);
    }
    match detect_ec_curve(cert_der)? {
        EcCurve::P256 => Some(SignatureAlgorithm::EcdsaP256Sha256),
        EcCurve::P384 => Some(SignatureAlgorithm::EcdsaP384Sha384),
        EcCurve::P521 => Some(SignatureAlgorithm::EcdsaP521Sha512),
        EcCurve::Bp256 => Some(SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256),
        EcCurve::Bp384 => Some(SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384),
        EcCurve::Bp512 => Some(SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512),
    }
}

fn pick_preferred_algorithm(algs: &[SignatureAlgorithm]) -> Option<SignatureAlgorithm> {
    // Prefer standard SHA-2 algorithms matching Web eID's default padding selection.
    const ORDER: &[SignatureAlgorithm] = &[
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::EcdsaP521Sha512,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        SignatureAlgorithm::RsaPssSha256,
        SignatureAlgorithm::RsaPkcs1v15Sha384,
        SignatureAlgorithm::RsaPssSha384,
        SignatureAlgorithm::RsaPkcs1v15Sha512,
        SignatureAlgorithm::RsaPssSha512,
        SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
        SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
        SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512,
    ];
    for candidate in ORDER {
        if algs.contains(candidate) {
            return Some(*candidate);
        }
    }
    algs.first().copied()
}

/// Normalize Web eID's raw signature bytes into Firmica's expected encoding (DER for ECDSA).
pub(crate) fn normalize_web_eid_signature(
    raw: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<Vec<u8>, String> {
    firmica_signing::ecdsa_encoding::normalize_ecdsa_signature_to_der(algorithm, raw)
        .map_err(|_| "Unexpected signature length returned by Web eID".to_owned())
}

#[cfg(test)]
fn der_ecdsa_to_fixed(der: &[u8], coord_len: usize) -> Result<Vec<u8>, String> {
    firmica_signing::ecdsa_encoding::ecdsa_der_to_fixed(der, coord_len)
        .map_err(|_| "Invalid ECDSA DER signature".to_owned())
}

/// Prepare a reviewed document via [`PreparedExternalSignature`] and capture the exact
/// digest to be signed by `web-eid:sign`.
///
/// Enforces all certificate restrictions, PDF appearance rendering, XML preflight, and format
/// checks BEFORE the user is prompted for PIN2.
pub(crate) fn prepare_web_eid_document(
    doc_name: String,
    doc_bytes: Vec<u8>,
    cert: &WebEidSigningCertificate,
    algorithm: SignatureAlgorithm,
    format: Format,
) -> Result<WebEidPreparedDocument, String> {
    if matches!(format, Format::Asic(_)) {
        return Err(
            "ASiC container signing via Web eID is not yet supported in the browser; use PAdES, CAdES, XAdES, JAdES, CB-AdES, or the Firmica Desktop bridge."
                .to_owned(),
        );
    }
    if !cert.capabilities.iter().any(|c| c.algorithm == algorithm) {
        return Err("Selected algorithm is not supported by the Web eID certificate.".to_owned());
    }
    let identity = CertificateIdentity {
        certificate_der: cert.certificate_der.clone(),
        additional_certificates: Vec::new(),
    };
    let prepared =
        PreparedExternalSignature::prepare(doc_name, doc_bytes, &identity, algorithm, format)
            .map_err(|err| match err {
                ExternalSignError::Approval(_) => {
                    "The certificate or document does not meet signing requirements (for example, expired certificate or encrypted PDF)."
                        .to_owned()
                }
                _ => "Could not prepare document structure for Web eID signing.".to_owned(),
            })?;
    let digest = prepared.digest_bytes().to_vec();
    Ok(WebEidPreparedDocument {
        algorithm,
        digest,
        inner: prepared,
    })
}

/// Splice the real Web eID signature into the prepared document and cryptographically
/// self-verify the assembled output before publishing.
pub(crate) fn finalize_web_eid_document(
    prepared: WebEidPreparedDocument,
    sign_result: &WebEidSignResult,
) -> Result<Vec<u8>, String> {
    if let Some(reported) = sign_result.algorithm {
        if reported != prepared.algorithm {
            return Err(
                "Web eID returned a different signature algorithm than reviewed; aborted."
                    .to_owned(),
            );
        }
    }
    prepared
        .inner
        .finalize(&sign_result.signature_bytes)
        .map_err(|err| match err {
            ExternalSignError::VerificationFailed => {
                "The signature returned by Web eID failed cryptographic verification against the selected certificate."
                    .to_owned()
            }
            _ => "Could not finalize Web eID signature into prepared document.".to_owned(),
        })
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_signing::{
        format::{ContentMode, JadesSerialization, PdfOptions, XmlMode},
        pkcs12::parse_pkcs12,
        SigningInput, SigningKey,
    };

    const RSA_P12: &[u8] = include_bytes!("../../../mobile/tests/fixtures/ios-rsa.p12");
    const P256_P12: &[u8] = include_bytes!("../../../mobile/tests/fixtures/ios-p256.p12");
    const SAMPLE_PDF: &[u8] = include_bytes!("../../../../tests/fixtures/documents/document.pdf");

    #[test]
    fn maps_web_eid_algorithms_and_normalizes_ecdsa() {
        let rsa_entries = parse_pkcs12(RSA_P12, "firmica-test").unwrap();
        let rsa_der = &rsa_entries[0].key.identity().certificate_der;

        let alg_rsa = WebEidSignatureAlgorithm {
            crypto_algorithm: "RSA".to_owned(),
            hash_function: "SHA-256".to_owned(),
            padding_scheme: "PKCS1.5".to_owned(),
        };
        assert_eq!(
            map_web_eid_algorithm(&alg_rsa, rsa_der),
            Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
        );
        let alg_pss = WebEidSignatureAlgorithm {
            crypto_algorithm: "RSA".to_owned(),
            hash_function: "SHA-384".to_owned(),
            padding_scheme: "PSS".to_owned(),
        };
        assert_eq!(
            map_web_eid_algorithm(&alg_pss, rsa_der),
            Some(SignatureAlgorithm::RsaPssSha384)
        );

        let ec_entries = parse_pkcs12(P256_P12, "firmica-test").unwrap();
        let ec_der = &ec_entries[0].key.identity().certificate_der;
        let alg_ec = WebEidSignatureAlgorithm {
            crypto_algorithm: "ECC".to_owned(),
            hash_function: "SHA-256".to_owned(),
            padding_scheme: "NONE".to_owned(),
        };
        assert_eq!(
            map_web_eid_algorithm(&alg_ec, ec_der),
            Some(SignatureAlgorithm::EcdsaP256Sha256)
        );

        // Raw r||s with high bit set on r and leading zero on s converts to valid DER and back
        let mut raw = vec![0u8; 64];
        raw[0] = 0x8F;
        raw[31] = 0x01;
        raw[32] = 0x00;
        raw[33] = 0x7F;
        raw[63] = 0x02;
        let der = normalize_web_eid_signature(&raw, SignatureAlgorithm::EcdsaP256Sha256).unwrap();
        assert!(firmica_signing::ecdsa_encoding::is_ecdsa_der_sequence(&der));
        assert_eq!(der_ecdsa_to_fixed(&der, 32).unwrap(), raw);
        // Already-DER passthrough
        assert_eq!(
            normalize_web_eid_signature(&der, SignatureAlgorithm::EcdsaP256Sha256).unwrap(),
            der
        );
    }

    #[test]
    fn web_eid_prepare_sign_and_finalize_round_trip_rsa_and_ecdsa_across_formats() {
        let mut rsa_entry = parse_pkcs12(RSA_P12, "firmica-test").unwrap().remove(0);
        let rsa_cert = build_signing_certificate(
            &B64.encode(&rsa_entry.key.identity().certificate_der),
            &[WebEidSignatureAlgorithm {
                crypto_algorithm: "RSA".to_owned(),
                hash_function: "SHA-256".to_owned(),
                padding_scheme: "PKCS1.5".to_owned(),
            }],
        )
        .unwrap();

        let mut ec_entry = parse_pkcs12(P256_P12, "firmica-test").unwrap().remove(0);
        let ec_cert = build_signing_certificate(
            &B64.encode(&ec_entry.key.identity().certificate_der),
            &[WebEidSignatureAlgorithm {
                crypto_algorithm: "ECC".to_owned(),
                hash_function: "SHA-256".to_owned(),
                padding_scheme: "NONE".to_owned(),
            }],
        )
        .unwrap();

        let xml_doc = b"<invoice><id>2026-001</id></invoice>".to_vec();
        let bin_doc = b"Firmica Web eID end-to-end document bytes".to_vec();

        // 1. RSA: CAdES attached & detached, PAdES, XAdES enveloped, JAdES flattened, CB-AdES
        for (name, bytes, fmt) in [
            (
                "doc.bin".to_owned(),
                bin_doc.clone(),
                Format::cades(ContentMode::Attached),
            ),
            (
                "doc-detached.bin".to_owned(),
                bin_doc.clone(),
                Format::cades(ContentMode::Detached),
            ),
            (
                "document.pdf".to_owned(),
                SAMPLE_PDF.to_vec(),
                Format::Pades(PdfOptions::default()),
            ),
            (
                "invoice.xml".to_owned(),
                xml_doc.clone(),
                Format::xades(XmlMode::Enveloped),
            ),
            (
                "doc.json".to_owned(),
                bin_doc.clone(),
                Format::jades(JadesSerialization::FlattenedJson),
            ),
            (
                "doc.cose".to_owned(),
                bin_doc.clone(),
                Format::cbades(false),
            ),
        ] {
            let prepared = prepare_web_eid_document(
                name,
                bytes,
                &rsa_cert,
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                fmt,
            )
            .unwrap();
            let digest_arr: [u8; 32] = prepared.digest.clone().try_into().unwrap();
            let sig = rsa_entry
                .key
                .sign(
                    SignatureAlgorithm::RsaPkcs1v15Sha256,
                    SigningInput::Sha256Digest(&digest_arr),
                )
                .unwrap();
            let signed = finalize_web_eid_document(
                prepared,
                &WebEidSignResult {
                    signature_bytes: sig.value,
                    algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
                },
            )
            .unwrap();
            assert!(!signed.is_empty());
        }

        // 2. ECDSA P-256 (variable DER length!): CAdES attached, PAdES, XAdES enveloped, JAdES, CB-AdES
        for (name, bytes, fmt) in [
            (
                "doc.bin".to_owned(),
                bin_doc.clone(),
                Format::cades(ContentMode::Attached),
            ),
            (
                "document.pdf".to_owned(),
                SAMPLE_PDF.to_vec(),
                Format::Pades(PdfOptions::default()),
            ),
            (
                "invoice.xml".to_owned(),
                xml_doc.clone(),
                Format::xades(XmlMode::Enveloped),
            ),
            (
                "doc.json".to_owned(),
                bin_doc.clone(),
                Format::jades(JadesSerialization::FlattenedJson),
            ),
            (
                "doc.cose".to_owned(),
                bin_doc.clone(),
                Format::cbades(false),
            ),
        ] {
            let prepared = prepare_web_eid_document(
                name,
                bytes,
                &ec_cert,
                SignatureAlgorithm::EcdsaP256Sha256,
                fmt,
            )
            .unwrap();
            let digest_arr: [u8; 32] = prepared.digest.clone().try_into().unwrap();
            let sig = ec_entry
                .key
                .sign(
                    SignatureAlgorithm::EcdsaP256Sha256,
                    SigningInput::Sha256Digest(&digest_arr),
                )
                .unwrap();
            // Simulate Web eID returning raw r||s bytes, normalized back to DER
            let raw_rs = der_ecdsa_to_fixed(&sig.value, 32).unwrap();
            let normalized =
                normalize_web_eid_signature(&raw_rs, SignatureAlgorithm::EcdsaP256Sha256).unwrap();
            let signed = finalize_web_eid_document(
                prepared,
                &WebEidSignResult {
                    signature_bytes: normalized,
                    algorithm: Some(SignatureAlgorithm::EcdsaP256Sha256),
                },
            )
            .unwrap();
            assert!(!signed.is_empty());
        }

        // 3. Tampered signature fails closed during self-verification
        let prepared = prepare_web_eid_document(
            "doc.bin".to_owned(),
            bin_doc,
            &rsa_cert,
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            Format::cades(ContentMode::Attached),
        )
        .unwrap();
        let bad_sig = vec![0x01u8; 256];
        assert!(finalize_web_eid_document(
            prepared,
            &WebEidSignResult {
                signature_bytes: bad_sig,
                algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
            }
        )
        .is_err());
    }
}
