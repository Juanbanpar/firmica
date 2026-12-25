//! ETSI TS 119 411-5 V2.1.1 Annex B 2-QWAC `TLS-Certificate-Binding-v1` Compact JAdES
//! creation and offline cryptographic parsing/verification.

use crate::{
    encoding::{sign_jws_input, validate_key_certs},
    error::JadesError,
    header::{
        jades_digest_name, jws_alg, parse_jades_digest_name, parse_jws_alg,
        SIG_D_OBJECT_ID_BY_URI_HASH,
    },
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::{asn1::ObjectIdentifier, Decode};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use serde_json::{Map, Value};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::Certificate;

/// ETSI TS 119 411-5 V2.1.1 Annex B JWS `cty` header value for 2-QWAC TLS bindings.
pub const QWAC2_TLS_BINDING_CTY: &str = "TLS-Certificate-Binding-v1";

/// Maximum accepted Compact JWS byte length for a 2-QWAC TLS Certificate Binding (256 KiB).
pub const MAX_TLS_BINDING_BYTES: usize = 256 * 1024;

/// Maximum number of TLS certificates bound inside one 2-QWAC `sigD` header.
pub const MAX_BOUND_TLS_CERTS: usize = 16;

/// Parsed and cryptographically verified 2-QWAC `TLS-Certificate-Binding-v1` JAdES signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TlsCertificateBinding {
    /// JWS signature algorithm resolved against the 2-QWAC leaf certificate.
    pub algorithm: SignatureAlgorithm,
    /// DER-encoded 2-QWAC signing certificate (`x5c[0]`).
    pub qwac2_certificate_der: Vec<u8>,
    /// Additional DER-encoded intermediate certificates carried in `x5c[1..]`.
    pub additional_certificates_der: Vec<Vec<u8>>,
    /// Claimed issuance timestamp (`iat`).
    pub issued_at: SystemTime,
    /// Binding expiration timestamp (`exp`, required by ETSI TS 119 411-5).
    pub expires_at: SystemTime,
    /// Optional JWS `kid` header.
    pub kid: Option<String>,
    /// Hash algorithm (`sigD.hashM`) covering each bound TLS certificate.
    pub digest_algorithm: DigestAlgorithm,
    /// Raw digest values (`sigD.hashV`) of the bound TLS server certificate(s).
    pub bound_certificate_digests: Vec<Vec<u8>>,
    /// Corresponding `sigD.pars` identifiers (one per bound TLS certificate).
    pub bound_certificate_uris: Vec<String>,
    /// Whether `sigD.hashV` digests were computed over Base64URL-encoded certificate bytes
    /// (`b64: true`/omitted per ETSI TS 119 182-1 §5.2.8.3.2 & ETSI TS 119 411-5) rather than
    /// raw DER bytes (`b64: false`).
    pub b64_encoded: bool,
}

impl TlsCertificateBinding {
    /// Returns `true` when `tls_cert_der` matches one of the digests covered by `sigD.hashV`.
    pub fn covers_certificate(&self, tls_cert_der: &[u8]) -> bool {
        let actual = if self.b64_encoded {
            let b64 = B64_URL.encode(tls_cert_der);
            self.digest_algorithm.digest(b64.as_bytes())
        } else {
            self.digest_algorithm.digest(tls_cert_der)
        };
        self.bound_certificate_digests
            .iter()
            .any(|expected| expected == &actual)
    }

    /// Returns `true` when `at_time` is within `[issued_at, expires_at]` (inclusive).
    pub fn is_valid_at(&self, at_time: SystemTime) -> bool {
        at_time >= self.issued_at && at_time <= self.expires_at
    }
}

/// Create an **ETSI TS 119 411-5 V2.1.1 Annex B** Compact JAdES `TLS-Certificate-Binding-v1`
/// signature binding one or more DER-encoded TLS server certificates to the caller's 2-QWAC
/// signing key (`key`).
///
/// The emitted Compact JWS has an empty detached payload (`<protected>..<signature>`),
/// `cty: "TLS-Certificate-Binding-v1"`, `x5c`, `x5t#S256`, `iat`, `exp`, and `sigD`
/// (`ObjectIdByURIHash` over each TLS certificate DER using `digest_algorithm`).
pub fn sign_tls_certificate_binding(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    tls_certificates_der: &[&[u8]],
    digest_algorithm: DigestAlgorithm,
    issued_at: SystemTime,
    expires_at: SystemTime,
    kid: Option<&str>,
) -> Result<String, JadesError> {
    if tls_certificates_der.is_empty() || tls_certificates_der.len() > MAX_BOUND_TLS_CERTS {
        return Err(JadesError::InvalidOptions);
    }
    if expires_at <= issued_at {
        return Err(JadesError::InvalidTime);
    }
    for cert in tls_certificates_der {
        if cert.is_empty() || cert.len() > MAX_CERTIFICATE_BYTES {
            return Err(JadesError::InvalidCertificate);
        }
        Certificate::from_der(cert).map_err(|_| JadesError::InvalidCertificate)?;
    }

    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let iat = issued_at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| JadesError::InvalidTime)?
        .as_secs();
    let exp = expires_at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| JadesError::InvalidTime)?
        .as_secs();

    let hash_m = jades_digest_name(digest_algorithm)?;
    let mut pars = Vec::with_capacity(tls_certificates_der.len());
    let mut hash_v = Vec::with_capacity(tls_certificates_der.len());
    for (idx, cert_der) in tls_certificates_der.iter().enumerate() {
        pars.push(Value::String(format!("tls-cert-{idx}")));
        // ETSI TS 119 182-1 §5.2.8.3.2: with default `b64: true` (omitted), `ObjectIdByURIHash`
        // hashes the Base64URL encoding of each detached document.
        let b64_doc = B64_URL.encode(cert_der);
        let d = digest_algorithm.digest(b64_doc.as_bytes());
        hash_v.push(Value::String(B64_URL.encode(d)));
    }
    let mut sig_d = Map::new();
    sig_d.insert(
        "mId".into(),
        Value::String(SIG_D_OBJECT_ID_BY_URI_HASH.into()),
    );
    sig_d.insert("pars".into(), Value::Array(pars));
    sig_d.insert("hashM".into(), Value::String(hash_m.into()));
    sig_d.insert("hashV".into(), Value::Array(hash_v));

    let mut x5c = Vec::with_capacity(1 + chain_der.len());
    x5c.push(Value::String(B64_STD.encode(&leaf_der)));
    for extra in &chain_der {
        x5c.push(Value::String(B64_STD.encode(extra)));
    }

    let mut header = Map::new();
    header.insert("alg".into(), Value::String(jws_alg(algorithm)?.into()));
    header.insert("cty".into(), Value::String(QWAC2_TLS_BINDING_CTY.into()));
    header.insert("x5c".into(), Value::Array(x5c));
    header.insert(
        "x5t#S256".into(),
        Value::String(B64_URL.encode(firmica_signing::certificate_fingerprint(&leaf_der))),
    );
    if let Some(k) = kid {
        let trimmed = k.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        header.insert("kid".into(), Value::String(trimmed.into()));
    }
    header.insert("iat".into(), Value::Number(iat.into()));
    header.insert("exp".into(), Value::Number(exp.into()));
    header.insert("sigD".into(), Value::Object(sig_d));
    header.insert(
        "crit".into(),
        Value::Array(vec![
            Value::String("iat".into()),
            Value::String("exp".into()),
            Value::String("sigD".into()),
        ]),
    );

    let header_json = serde_json::to_vec(&header).map_err(|_| JadesError::InvalidOptions)?;
    let protected_b64 = B64_URL.encode(header_json);
    let signing_input = format!("{protected_b64}.");
    let sig_b64 = sign_jws_input(key, algorithm, signing_input.as_bytes())?;
    Ok(format!("{protected_b64}..{sig_b64}"))
}

/// Parse and cryptographically verify an **ETSI TS 119 411-5 V2.1.1 Annex B** Compact JAdES
/// `TLS-Certificate-Binding-v1` signature.
///
/// Verifies Compact JWS detached framing, `cty == "TLS-Certificate-Binding-v1"`, `x5c` +
/// `x5t#S256`, required `iat` and `exp`, `sigD` (`ObjectIdByURIHash`), and public-key
/// signature integrity. Does **not** evaluate 2-QWAC certificate chain trust, revocation,
/// or website domain matching (call `firmica_validation::validate_qwac` for full assessment).
pub fn verify_tls_certificate_binding(
    compact_jws: &str,
) -> Result<TlsCertificateBinding, JadesError> {
    let trimmed = compact_jws.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TLS_BINDING_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || !parts[1].is_empty() || parts[2].is_empty() {
        return Err(JadesError::InvalidOptions);
    }
    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|_| JadesError::InvalidOptions)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| JadesError::InvalidOptions)?;
    let obj = header.as_object().ok_or(JadesError::InvalidOptions)?;

    let cty = obj
        .get("cty")
        .and_then(Value::as_str)
        .ok_or(JadesError::InvalidOptions)?;
    if !cty.eq_ignore_ascii_case(QWAC2_TLS_BINDING_CTY) {
        return Err(JadesError::InvalidOptions);
    }

    let alg_str = obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(JadesError::InvalidOptions)?;
    let base_alg = parse_jws_alg(alg_str).ok_or(JadesError::InvalidOptions)?;

    let x5c_arr = obj
        .get("x5c")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= 16)
        .ok_or(JadesError::InvalidCertificate)?;
    let mut certs = Vec::with_capacity(x5c_arr.len());
    for item in x5c_arr {
        let b64 = item.as_str().ok_or(JadesError::InvalidCertificate)?;
        let der = B64_STD
            .decode(b64)
            .map_err(|_| JadesError::InvalidCertificate)?;
        if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
            return Err(JadesError::InvalidCertificate);
        }
        certs.push(der);
    }
    let leaf_der = certs.remove(0);
    let leaf_cert = Certificate::from_der(&leaf_der).map_err(|_| JadesError::InvalidCertificate)?;

    if let Some(x5t) = obj.get("x5t#S256").and_then(Value::as_str) {
        let actual = B64_URL.encode(firmica_signing::certificate_fingerprint(&leaf_der));
        if actual != x5t {
            return Err(JadesError::InvalidSignatureEncoding);
        }
    }

    let iat_secs = obj
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or(JadesError::InvalidTime)?;
    let exp_secs = obj
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or(JadesError::InvalidTime)?;
    let issued_at = UNIX_EPOCH + Duration::from_secs(iat_secs);
    let expires_at = UNIX_EPOCH + Duration::from_secs(exp_secs);

    let sig_d = obj
        .get("sigD")
        .and_then(Value::as_object)
        .ok_or(JadesError::InvalidOptions)?;
    let m_id = sig_d
        .get("mId")
        .and_then(Value::as_str)
        .ok_or(JadesError::InvalidOptions)?;
    if m_id != SIG_D_OBJECT_ID_BY_URI_HASH {
        return Err(JadesError::InvalidOptions);
    }
    let hash_m = sig_d
        .get("hashM")
        .and_then(Value::as_str)
        .ok_or(JadesError::InvalidOptions)?;
    let digest_algorithm = parse_jades_digest_name(hash_m).ok_or(JadesError::InvalidOptions)?;

    let hash_v_arr = sig_d
        .get("hashV")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.len() <= MAX_BOUND_TLS_CERTS)
        .ok_or(JadesError::InvalidOptions)?;
    let mut bound_certificate_digests = Vec::with_capacity(hash_v_arr.len());
    for item in hash_v_arr {
        let b64 = item.as_str().ok_or(JadesError::InvalidOptions)?;
        let digest = B64_URL
            .decode(b64)
            .map_err(|_| JadesError::InvalidOptions)?;
        if digest.len() != digest_algorithm.digest_len() {
            return Err(JadesError::InvalidOptions);
        }
        bound_certificate_digests.push(digest);
    }
    let bound_certificate_uris: Vec<String> = sig_d
        .get("pars")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    if !bound_certificate_uris.is_empty()
        && bound_certificate_uris.len() != bound_certificate_digests.len()
    {
        return Err(JadesError::InvalidOptions);
    }

    let sig_bytes = B64_URL
        .decode(parts[2])
        .map_err(|_| JadesError::InvalidSignatureEncoding)?;
    let resolved_alg = resolve_alg_for_cert(base_alg, &leaf_cert);
    let fixed_ecdsa = resolved_alg.ecdsa_coord_len().is_some();
    let signing_input = format!("{}.", parts[0]);
    let check = check_signature(
        &leaf_cert,
        resolved_alg,
        signing_input.as_bytes(),
        &sig_bytes,
        fixed_ecdsa,
    );
    if check.status != Integrity::Valid {
        return Err(JadesError::InvalidSignatureEncoding);
    }

    let kid = obj
        .get("kid")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let b64_encoded = obj.get("b64").and_then(Value::as_bool).unwrap_or(true);

    Ok(TlsCertificateBinding {
        algorithm: resolved_alg,
        qwac2_certificate_der: leaf_der,
        additional_certificates_der: certs,
        issued_at,
        expires_at,
        kid,
        digest_algorithm,
        bound_certificate_digests,
        bound_certificate_uris,
        b64_encoded,
    })
}

fn resolve_alg_for_cert(alg: SignatureAlgorithm, cert: &Certificate) -> SignatureAlgorithm {
    const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
    const OID_BP256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
    const OID_BP384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
    const OID_BP512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");

    let spki = &cert.tbs_certificate.subject_public_key_info;
    if alg == SignatureAlgorithm::Ed25519 && spki.algorithm.oid == OID_ED448 {
        return SignatureAlgorithm::Ed448;
    }
    if let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
    {
        return match (alg, curve) {
            (SignatureAlgorithm::EcdsaP256Sha256, OID_BP256) => {
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
            }
            (SignatureAlgorithm::EcdsaP384Sha384, OID_BP384) => {
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
            }
            (SignatureAlgorithm::EcdsaP521Sha512, OID_BP512) => {
                SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
            }
            _ => alg,
        };
    }
    alg
}
