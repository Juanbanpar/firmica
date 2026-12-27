//! European `Web eID` browser extension bridge (`window.postMessage` protocol).
//!
//! Used by European public administrations (Estonia, Finland, Croatia, Luxembourg,
//! Belgium, and Spanish PKCS#11 / DNIe smart cards via the open-source Web eID native app)
//! to authenticate (`web-eid:authenticate`), retrieve signing certificates
//! (`web-eid:get-signing-certificate`), and sign document digests (`web-eid:sign`)
//! directly from Chrome, Firefox, Edge, and Safari.
//!
//! Document assembly uses Firmica's [`SigningReview`] consent contract: the reviewed
//! document bytes, certificate identity, format, and PDF visual placement are prepared
//! locally in WASM, the exact resulting TBS digest is sent to `web-eid:sign` only after
//! explicit user review, and the finalized signed document is cryptographically
//! self-verified before being published.

use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL},
    Engine,
};
use dioxus::prelude::*;
use firmica_core::{
    signing::SigningReview,
    verification::{verify, Verification},
};
use firmica_signing::{
    format::Format, verification::Integrity, CertificateIdentity, DigestAlgorithm, Signature,
    SignatureAlgorithm, SigningCapability, SigningError, SigningInput, SigningKey,
};
use firmica_validation::assess_document_signing;
use serde::Deserialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    certificate_der: Vec<u8>,
    format: Format,
    original_document: Vec<u8>,
    template_bytes: Vec<u8>,
    sentinel: Vec<u8>,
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
    let assessment = assess_document_signing(cert_der, now_time()).ok()?;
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
    let Some(coord_len) = algorithm.ecdsa_coord_len() else {
        if raw.is_empty() {
            return Err("Empty signature returned by Web eID".to_owned());
        }
        return Ok(raw.to_vec());
    };
    if raw.len() == coord_len * 2 {
        return ecdsa_raw_to_der(raw, coord_len);
    }
    // Some PKCS#11 drivers already return ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }.
    if is_der_ecdsa_seq(raw) {
        return Ok(raw.to_vec());
    }
    Err("Unexpected ECDSA signature length returned by Web eID".to_owned())
}

/// Convert fixed-width `r || s` (`2 * coord_len` bytes) into DER `SEQUENCE { INTEGER r, INTEGER s }`.
pub(crate) fn ecdsa_raw_to_der(raw: &[u8], coord_len: usize) -> Result<Vec<u8>, String> {
    if raw.len() != coord_len * 2 || coord_len == 0 {
        return Err("Invalid ECDSA r||s length".to_owned());
    }
    let r = encode_der_uint(&raw[..coord_len]);
    let s = encode_der_uint(&raw[coord_len..]);
    let mut body = Vec::with_capacity(r.len() + s.len());
    body.extend_from_slice(&r);
    body.extend_from_slice(&s);
    Ok(encode_der_tlv(0x30, &body))
}

fn encode_der_uint(be: &[u8]) -> Vec<u8> {
    let stripped = match be.iter().position(|&b| b != 0) {
        Some(idx) => &be[idx..],
        None => &[0x00],
    };
    let mut val = Vec::with_capacity(stripped.len() + 1);
    if stripped[0] & 0x80 != 0 {
        val.push(0x00);
    }
    val.extend_from_slice(stripped);
    encode_der_tlv(0x02, &val)
}

fn is_der_ecdsa_seq(bytes: &[u8]) -> bool {
    let Ok((tag, len, hdr)) = parse_der_header(bytes) else {
        return false;
    };
    if tag != 0x30 || hdr + len != bytes.len() {
        return false;
    }
    let body = &bytes[hdr..];
    let Ok((t1, l1, h1)) = parse_der_header(body) else {
        return false;
    };
    if t1 != 0x02 || h1 + l1 > body.len() {
        return false;
    }
    let rest = &body[h1 + l1..];
    let Ok((t2, l2, h2)) = parse_der_header(rest) else {
        return false;
    };
    t2 == 0x02 && h2 + l2 == rest.len()
}

fn der_ecdsa_to_fixed(der: &[u8], coord_len: usize) -> Result<Vec<u8>, String> {
    let (tag, len, hdr) = parse_der_header(der).map_err(|()| "Invalid ECDSA DER".to_owned())?;
    if tag != 0x30 || hdr + len != der.len() {
        return Err("Invalid ECDSA DER sequence".to_owned());
    }
    let body = &der[hdr..];
    let (t1, l1, h1) = parse_der_header(body).map_err(|()| "Invalid ECDSA r".to_owned())?;
    if t1 != 0x02 || h1 + l1 > body.len() {
        return Err("Invalid ECDSA r integer".to_owned());
    }
    let r_raw = &body[h1..h1 + l1];
    let rest = &body[h1 + l1..];
    let (t2, l2, h2) = parse_der_header(rest).map_err(|()| "Invalid ECDSA s".to_owned())?;
    if t2 != 0x02 || h2 + l2 != rest.len() {
        return Err("Invalid ECDSA s integer".to_owned());
    }
    let s_raw = &rest[h2..h2 + l2];

    let mut out = vec![0u8; coord_len * 2];
    copy_der_int_into(r_raw, &mut out[..coord_len])?;
    copy_der_int_into(s_raw, &mut out[coord_len..])?;
    Ok(out)
}

fn copy_der_int_into(int_bytes: &[u8], dst: &mut [u8]) -> Result<(), String> {
    let trimmed = int_bytes.strip_prefix(&[0x00]).unwrap_or(int_bytes);
    if trimmed.len() > dst.len() {
        return Err("ECDSA integer exceeds curve coordinate width".to_owned());
    }
    let offset = dst.len() - trimmed.len();
    dst[offset..].copy_from_slice(trimmed);
    Ok(())
}

/// Prepare a reviewed document via [`SigningReview`] and capture the exact digest to be signed
/// by `web-eid:sign`.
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
    let sentinel = make_sentinel_signature(&cert.certificate_der, algorithm)?;
    let identity = CertificateIdentity {
        certificate_der: cert.certificate_der.clone(),
        additional_certificates: Vec::new(),
    };
    let review = SigningReview::prepare(
        doc_name,
        doc_bytes.clone(),
        &identity,
        &cert.capabilities,
        algorithm,
        format.clone(),
    )
    .map_err(|_| {
        "The certificate or document does not meet signing requirements (for example, expired certificate or encrypted PDF)."
            .to_owned()
    })?;

    let mut key = PlaceholderCaptureKey {
        identity,
        capabilities: cert.capabilities.clone(),
        sentinel: sentinel.clone(),
        captured_digest: None,
    };
    let template_bytes = review
        .approve()
        .sign(&mut key)
        .map_err(|_| "Could not prepare document structure for Web eID signing.".to_owned())?;
    let digest = key
        .captured_digest
        .ok_or_else(|| "Internal signing pipeline did not emit a digest.".to_owned())?;

    Ok(WebEidPreparedDocument {
        algorithm,
        digest,
        certificate_der: cert.certificate_der.clone(),
        format,
        original_document: doc_bytes,
        template_bytes,
        sentinel,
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

    let assembled = match &prepared.format {
        Format::Cades(_) => patch_der_octet_string(
            &prepared.template_bytes,
            &prepared.sentinel,
            &sign_result.signature_bytes,
        )?,
        Format::Pades(_) => patch_pades_contents_signature(
            &prepared.template_bytes,
            &prepared.sentinel,
            &sign_result.signature_bytes,
        )?,
        Format::Xades(_) => {
            let old_val = format_xml_or_jws_sig(&prepared.sentinel, prepared.algorithm)?;
            let new_val = format_xml_or_jws_sig(&sign_result.signature_bytes, prepared.algorithm)?;
            replace_unique_bytes(
                &prepared.template_bytes,
                B64.encode(old_val).as_bytes(),
                B64.encode(new_val).as_bytes(),
            )?
        }
        Format::Jades(_) => {
            let old_val = format_xml_or_jws_sig(&prepared.sentinel, prepared.algorithm)?;
            let new_val = format_xml_or_jws_sig(&sign_result.signature_bytes, prepared.algorithm)?;
            replace_unique_bytes(
                &prepared.template_bytes,
                B64URL.encode(old_val).as_bytes(),
                B64URL.encode(new_val).as_bytes(),
            )?
        }
        Format::Cbades(_) => {
            let old_val = format_xml_or_jws_sig(&prepared.sentinel, prepared.algorithm)?;
            let new_val = format_xml_or_jws_sig(&sign_result.signature_bytes, prepared.algorithm)?;
            replace_unique_bytes(&prepared.template_bytes, &old_val, &new_val)?
        }
        _ => return Err("Unsupported signature format for Web eID finalization.".to_owned()),
    };

    // Mandatory cryptographic self-verification before publishing any signed output:
    // every signature in the document must be valid, and at least one valid signature
    // must match the exact selected certificate DER.
    let detached_orig =
        is_detached_format(&prepared.format).then_some(prepared.original_document.as_slice());
    match verify(&assembled, detached_orig) {
        Verification::Signatures(signatures)
            if !signatures.is_empty()
                && signatures.iter().all(|s| s.check.status == Integrity::Valid)
                && signatures.iter().any(|s| {
                    s.check.certificate_der.as_deref() == Some(prepared.certificate_der.as_slice())
                }) =>
        {
            Ok(assembled)
        }
        _ => Err(
            "The signature returned by Web eID failed cryptographic verification against the selected certificate."
                .to_owned(),
        ),
    }
}

fn is_detached_format(format: &Format) -> bool {
    match format {
        Format::Cades(opts) => opts.mode == firmica_signing::format::ContentMode::Detached,
        Format::Xades(opts) => opts.mode == firmica_signing::format::XmlMode::Detached,
        Format::Cbades(opts) => opts.detached,
        _ => false,
    }
}

fn format_xml_or_jws_sig(sig: &[u8], algorithm: SignatureAlgorithm) -> Result<Vec<u8>, String> {
    if let Some(coord_len) = algorithm.ecdsa_coord_len() {
        der_ecdsa_to_fixed(sig, coord_len)
    } else {
        Ok(sig.to_vec())
    }
}

fn make_sentinel_signature(
    cert_der: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<Vec<u8>, String> {
    if let Some(coord_len) = algorithm.ecdsa_coord_len() {
        // Construct a valid DER ECDSA signature whose r and s have exact high-bit-zero
        // `coord_len` bytes with a unique non-repeating marker pattern.
        let mut r = vec![0x00u8; coord_len];
        let mut s = vec![0x00u8; coord_len];
        for (i, b) in r.iter_mut().enumerate() {
            *b = (0x41u8).wrapping_add((i as u8).wrapping_mul(17));
        }
        r[0] = 0x5A; // positive without 0x00 prefix
        for (i, b) in s.iter_mut().enumerate() {
            *b = (0x23u8).wrapping_add((i as u8).wrapping_mul(29));
        }
        s[0] = 0x3C;
        let mut raw = Vec::with_capacity(coord_len * 2);
        raw.extend_from_slice(&r);
        raw.extend_from_slice(&s);
        return ecdsa_raw_to_der(&raw, coord_len);
    }
    let assessment = assess_document_signing(cert_der, now_time())
        .map_err(|_| "Could not inspect certificate key size".to_owned())?;
    let mod_bytes = (assessment
        .rsa_modulus_bits()
        .ok_or_else(|| "Certificate RSA modulus size unavailable".to_owned())?
        / 8) as usize;
    let mut out = vec![0u8; mod_bytes];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (0xA5u8).wrapping_add((i as u8).wrapping_mul(31));
    }
    Ok(out)
}

struct PlaceholderCaptureKey {
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    sentinel: Vec<u8>,
    captured_digest: Option<Vec<u8>>,
}

impl SigningKey for PlaceholderCaptureKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind(),
        }) {
            return Err(SigningError::UnsupportedOperation);
        }
        if self.captured_digest.is_some() {
            return Err(SigningError::UnsupportedOperation);
        }
        let digest = input.digest_for(algorithm)?;
        self.captured_digest = Some(digest);
        Ok(Signature {
            algorithm,
            value: self.sentinel.clone(),
        })
    }
}

fn replace_unique_bytes(
    haystack: &[u8],
    needle: &[u8],
    replacement: &[u8],
) -> Result<Vec<u8>, String> {
    if needle.is_empty() {
        return Err("Empty signature placeholder".to_owned());
    }
    let mut matches = haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, w)| (w == needle).then_some(i));
    let Some(pos) = matches.next() else {
        return Err("Signature placeholder not found in prepared document".to_owned());
    };
    if matches.next().is_some() {
        return Err("Ambiguous signature placeholder in prepared document".to_owned());
    }
    let mut out = Vec::with_capacity(haystack.len() - needle.len() + replacement.len());
    out.extend_from_slice(&haystack[..pos]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&haystack[pos + needle.len()..]);
    Ok(out)
}

/// Locate the unique CMS DER `/Contents <HEX...>` block in a prepared PAdES PDF,
/// replace the signature `OCTET STRING` inside that CMS DER (updating ancestor DER lengths),
/// and zero-pad back to the exact original `/Contents` hex capacity so `/ByteRange` is untouched.
fn patch_pades_contents_signature(
    pdf: &[u8],
    sentinel: &[u8],
    real_sig: &[u8],
) -> Result<Vec<u8>, String> {
    let sentinel_upper = to_hex(sentinel, true);
    let sentinel_lower = to_hex(sentinel, false);
    let (pos, uppercase) = if let Some(p) = find_unique_subslice(pdf, sentinel_upper.as_bytes())? {
        (p, true)
    } else if let Some(p) = find_unique_subslice(pdf, sentinel_lower.as_bytes())? {
        (p, false)
    } else {
        return Err("Signature placeholder not found in prepared PDF".to_owned());
    };

    // Fast path when lengths match (always true for RSA signatures).
    if sentinel.len() == real_sig.len() {
        let rep_hex = to_hex(real_sig, uppercase);
        let mut out = pdf.to_vec();
        out[pos..pos + rep_hex.len()].copy_from_slice(rep_hex.as_bytes());
        return Ok(out);
    }

    // Variable-length path (ECDSA DER signatures where DER length differs by 1-2 bytes):
    // Find enclosing `<...>` hex literal for `/Contents`, decode CMS DER, patch lengths,
    // and re-pad with trailing `0` hex digits to preserve the exact `/ByteRange` offsets.
    let open = pdf[..pos]
        .iter()
        .rposition(|&b| b == b'<')
        .ok_or_else(|| "Malformed PDF /Contents opening delimiter".to_owned())?;
    let close = pdf[pos..]
        .iter()
        .position(|&b| b == b'>')
        .map(|off| pos + off)
        .ok_or_else(|| "Malformed PDF /Contents closing delimiter".to_owned())?;
    let hex_slice = &pdf[open + 1..close];
    let cms_padded = decode_hex(hex_slice)?;
    let (_, cms_len, cms_hdr) = parse_der_header(&cms_padded)
        .map_err(|()| "Malformed CMS inside PDF /Contents".to_owned())?;
    let cms_total = cms_hdr + cms_len;
    if cms_total > cms_padded.len() {
        return Err("Truncated CMS inside PDF /Contents".to_owned());
    }
    let patched_cms = patch_der_octet_string(&cms_padded[..cms_total], sentinel, real_sig)?;
    let patched_hex = to_hex(&patched_cms, uppercase);
    if patched_hex.len() > hex_slice.len() {
        return Err("Patched signature exceeds PDF /Contents reservation".to_owned());
    }
    let mut out = pdf.to_vec();
    out[open + 1..open + 1 + patched_hex.len()].copy_from_slice(patched_hex.as_bytes());
    out[open + 1 + patched_hex.len()..close].fill(b'0');
    Ok(out)
}

/// Replace the unique `OCTET STRING` (`0x04`) whose value equals `sentinel` inside a DER tree
/// with `replacement`, re-encoding all enclosing TLV lengths cleanly.
pub(crate) fn patch_der_octet_string(
    der: &[u8],
    sentinel: &[u8],
    replacement: &[u8],
) -> Result<Vec<u8>, String> {
    let (out, count) = patch_der_node(der, sentinel, replacement)?;
    match count {
        1 => Ok(out),
        0 => Err("Signature OCTET STRING placeholder not found in CMS DER".to_owned()),
        _ => Err("Ambiguous signature placeholder in CMS DER".to_owned()),
    }
}

fn patch_der_node(
    node: &[u8],
    sentinel: &[u8],
    replacement: &[u8],
) -> Result<(Vec<u8>, usize), String> {
    let (tag, len, hdr) = parse_der_header(node).map_err(|()| "Malformed DER TLV".to_owned())?;
    if hdr + len != node.len() {
        return Err("Malformed DER TLV length".to_owned());
    }
    let val = &node[hdr..];
    if tag == 0x04 && val == sentinel {
        return Ok((encode_der_tlv(0x04, replacement), 1));
    }
    // Recurse into constructed ASN.1 elements (bit 5 = 0x20).
    if tag & 0x20 == 0 {
        return Ok((node.to_vec(), 0));
    }
    let mut new_children = Vec::with_capacity(val.len());
    let mut cursor = 0usize;
    let mut total_hits = 0usize;
    while cursor < val.len() {
        let (_, clen, chdr) =
            parse_der_header(&val[cursor..]).map_err(|()| "Malformed nested DER TLV".to_owned())?;
        let end = cursor + chdr + clen;
        if end > val.len() {
            return Err("Nested DER TLV exceeds parent length".to_owned());
        }
        let (patched_child, hits) = patch_der_node(&val[cursor..end], sentinel, replacement)?;
        total_hits += hits;
        new_children.extend_from_slice(&patched_child);
        cursor = end;
    }
    if total_hits == 0 {
        Ok((node.to_vec(), 0))
    } else {
        Ok((encode_der_tlv(tag, &new_children), total_hits))
    }
}

fn encode_der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 5);
    out.push(tag);
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xFF {
        out.push(0x81);
        out.push(val.len() as u8);
    } else if val.len() <= 0xFFFF {
        out.push(0x82);
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    } else if val.len() <= 0xFF_FFFF {
        out.push(0x83);
        let b = (val.len() as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(val.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(val);
    out
}

fn parse_der_header(input: &[u8]) -> Result<(u8, usize, usize), ()> {
    let tag = *input.first().ok_or(())?;
    let first = *input.get(1).ok_or(())?;
    if first < 0x80 {
        Ok((tag, first as usize, 2))
    } else {
        let num_bytes = (first & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        Ok((tag, len, 2 + num_bytes))
    }
}

fn find_unique_subslice(haystack: &[u8], needle: &[u8]) -> Result<Option<usize>, String> {
    if needle.is_empty() {
        return Ok(None);
    }
    let mut iter = haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, w)| (w == needle).then_some(i));
    let first = iter.next();
    if iter.next().is_some() {
        return Err("Ambiguous signature placeholder".to_owned());
    }
    Ok(first)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn to_hex(bytes: &[u8], uppercase: bool) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        if uppercase {
            out.push_str(&format!("{b:02X}"));
        } else {
            out.push_str(&format!("{b:02x}"));
        }
    }
    out
}

fn decode_hex(hex: &[u8]) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("Odd hex length in PDF /Contents".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).map_err(|_| "Non-ASCII PDF /Contents".to_owned())?;
        let byte = u8::from_str_radix(s, 16)
            .map_err(|_| "Invalid hex byte in PDF /Contents".to_owned())?;
        out.push(byte);
    }
    Ok(out)
}

fn now_time() -> SystemTime {
    #[cfg(target_arch = "wasm32")]
    {
        let ms = js_sys::Date::now().max(0.0) as u64;
        UNIX_EPOCH + Duration::from_millis(ms)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (Duration::ZERO, UNIX_EPOCH);
        SystemTime::now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_signing::{
        format::{ContentMode, JadesSerialization, PdfOptions, XmlMode},
        pkcs12::parse_pkcs12,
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
        assert!(is_der_ecdsa_seq(&der));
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
