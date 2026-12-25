//! ETSI TS 119 182-1 JAdES protected and unprotected (`etsiU`) header types.

use crate::error::JadesError;
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use firmica_signing::{
    format::{
        CommitmentType, PolicyDigestAlgorithm, SignaturePolicy, SignatureProductionPlace,
        SpDocSpecification, SpUserNotice,
    },
    DigestAlgorithm, SignatureAlgorithm,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::SystemTime;

/// Standard RFC 7515 JWS header names that MUST NOT appear in `crit` (RFC 7515 §4.1.11).
pub(crate) const RFC7515_STANDARD_HEADERS: &[&str] = &[
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// Supported JAdES protected extension header names allowed in `crit` (ETSI TS 119 182-1 §5.2).
pub(crate) const SUPPORTED_CRIT_HEADERS: &[&str] = &[
    "iat", "sigT", "sigPId", "sigPl", "sigD", "b64", "adoTst", "srCms", "srA", "x5t#o", "sigX5ts",
    "svt",
];

/// ETSI TS 119 182-1 §5.2.8.3.1 `sigD` mechanism URI (`ObjectIdByURI`).
pub const SIG_D_OBJECT_ID_BY_URI: &str = "http://uri.etsi.org/19182/ObjectIdByURI";

/// ETSI TS 119 182-1 §5.2.8.3.2 `sigD` mechanism URI (`ObjectIdByURIHash`).
pub const SIG_D_OBJECT_ID_BY_URI_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";

/// ETSI TS 119 182-1 §5.2.8.3.3 `sigD` mechanism URI (`HttpHeaders`).
pub const SIG_D_HTTP_HEADERS: &str = "http://uri.etsi.org/19182/HttpHeaders";

/// JWS serialization format selector for detached and extended signing helpers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum JadesSerializationKind {
    /// RFC 7515 §7.1 Compact Serialization (`<protected>.<payload>.<signature>`).
    Compact,
    /// RFC 7515 §7.2.2 Flattened JSON Serialization.
    #[default]
    FlattenedJson,
    /// RFC 7515 §7.2.1 General JSON Serialization (`signatures` array).
    GeneralJson,
}

/// One detached document signed via JAdES `sigD` (`ObjectIdByURI` or `ObjectIdByURIHash`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JadesDetachedDocument<'a> {
    /// Document identifier or URI placed into `sigD.pars`.
    pub uri: &'a str,
    /// Exact detached document bytes.
    pub bytes: &'a [u8],
    /// Optional MIME content type placed into `sigD.ctys`.
    pub content_type: Option<&'a str>,
}

/// One HTTP header signed via JAdES `sigD` (`HttpHeaders`, ETSI TS 119 182-1 §5.2.8.3.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JadesHttpHeader<'a> {
    /// HTTP header name (normalized to lowercase in `sigD.pars` and the signing input).
    pub name: &'a str,
    /// HTTP header value (leading/trailing whitespace trimmed).
    pub value: &'a str,
}

/// Optional metadata embedded into a JAdES-B-B / JAdES-B-T protected header.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesOptions {
    /// Optional JWS `cty` content type (e.g. `"application/json"`).
    pub content_type: Option<String>,
    /// Optional ETSI signature policy (`sigPId`).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signing production place (`sigPl`).
    pub production_place: Option<SignatureProductionPlace>,
}

/// ETSI TS 119 182-1 §5.2.6 `srA` (`SignerAttributes`) values.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesSignerAttributes {
    /// Claimed signer attributes (UTF-8 strings or JSON values serialized into `srA.claimed`).
    pub claimed: Vec<String>,
    /// Certified attributes as DER-encoded X.509 Attribute Certificates (`srA.certified[].x509AttrCert.val`).
    pub certified_der: Vec<Vec<u8>>,
    /// Signed assertions as Base64-encoded assertion tokens (`srA.signedAssertions[].val`).
    pub signed_assertions: Vec<Vec<u8>>,
}

/// Extended ETSI TS 119 182-1 §5.2 JAdES protected header claims.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesExtendedOptions {
    /// Optional RFC 7515 `typ` header (e.g. `"jose"` or `"jose+json"`).
    pub typ: Option<String>,
    /// Optional RFC 7515 `kid` key identifier.
    pub kid: Option<String>,
    /// When set, emits `x5t#o` (`OtherCertificateDigest`) using this digest algorithm.
    pub x5t_o_digest: Option<DigestAlgorithm>,
    /// When set, emits `sigX5ts` (array of certificate chain digests) using this digest algorithm.
    pub sig_x5ts_digest: Option<DigestAlgorithm>,
    /// When `true`, omits `x5c` from the protected header (relying on `kid` / `x5t#S256` / `x5t#o`).
    pub omit_x5c: bool,
    /// Optional `sigPl.streetAddress` (ETSI TS 119 182-1 §5.2.5).
    pub street_address: Option<String>,
    /// Optional `sigPl.postOfficeBoxNumber` (ETSI TS 119 182-1 §5.2.5).
    pub post_office_box_number: Option<String>,
    /// Optional `srCms` (`CommitmentTypeIndication`, ETSI TS 119 182-1 §5.2.3).
    pub commitments: Vec<CommitmentType>,
    /// Optional `srA` (`SignerAttributes`, ETSI TS 119 182-1 §5.2.6).
    pub signer_attributes: Option<JadesSignerAttributes>,
    /// Optional pre-obtained DER RFC 3161 tokens for `adoTst` (`AllDataObjectsTimeStamp`, §5.2.4).
    pub all_data_objects_timestamps: Vec<Vec<u8>>,
    /// Optional `sigPId.spDSpec` (`SPDocSpecification`).
    pub policy_doc_spec: Option<SpDocSpecification>,
    /// Optional `sigPId.spUserNotice` (`SPUserNotice`).
    pub policy_user_notice: Option<SpUserNotice>,
}

/// Map a Firmica [`SignatureAlgorithm`] to its RFC 7518 / RFC 8037 JWS `alg` identifier.
pub(crate) fn jws_alg(algorithm: SignatureAlgorithm) -> Result<&'static str, JadesError> {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Ok("RS256"),
        SignatureAlgorithm::RsaPkcs1v15Sha384 => Ok("RS384"),
        SignatureAlgorithm::RsaPkcs1v15Sha512 => Ok("RS512"),
        SignatureAlgorithm::RsaPssSha256 => Ok("PS256"),
        SignatureAlgorithm::RsaPssSha384 => Ok("PS384"),
        SignatureAlgorithm::RsaPssSha512 => Ok("PS512"),
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => {
            Ok("ES256")
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => {
            Ok("ES384")
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            Ok("ES512")
        }
        SignatureAlgorithm::Ed25519 | SignatureAlgorithm::Ed448 => Ok("EdDSA"),
        SignatureAlgorithm::MlDsa44 => Ok("ML-DSA-44"),
        SignatureAlgorithm::MlDsa65 => Ok("ML-DSA-65"),
        SignatureAlgorithm::MlDsa87 => Ok("ML-DSA-87"),
        SignatureAlgorithm::SlhDsaSha2_128s => Ok("SLH-DSA-SHA2-128s"),
        SignatureAlgorithm::SlhDsaSha2_128f => Ok("SLH-DSA-SHA2-128f"),
        SignatureAlgorithm::SlhDsaSha2_192s => Ok("SLH-DSA-SHA2-192s"),
        SignatureAlgorithm::SlhDsaSha2_192f => Ok("SLH-DSA-SHA2-192f"),
        SignatureAlgorithm::SlhDsaSha2_256s => Ok("SLH-DSA-SHA2-256s"),
        SignatureAlgorithm::SlhDsaSha2_256f => Ok("SLH-DSA-SHA2-256f"),
        SignatureAlgorithm::SlhDsaShake128s => Ok("SLH-DSA-SHAKE-128s"),
        SignatureAlgorithm::SlhDsaShake128f => Ok("SLH-DSA-SHAKE-128f"),
        SignatureAlgorithm::SlhDsaShake192s => Ok("SLH-DSA-SHAKE-192s"),
        SignatureAlgorithm::SlhDsaShake192f => Ok("SLH-DSA-SHAKE-192f"),
        SignatureAlgorithm::SlhDsaShake256s => Ok("SLH-DSA-SHAKE-256s"),
        SignatureAlgorithm::SlhDsaShake256f => Ok("SLH-DSA-SHAKE-256f"),
        SignatureAlgorithm::RsaPkcs1v15Sha1
        | SignatureAlgorithm::RsaPkcs1v15Sha3_256
        | SignatureAlgorithm::RsaPkcs1v15Sha3_384
        | SignatureAlgorithm::RsaPkcs1v15Sha3_512
        | SignatureAlgorithm::RsaPssSha3_256
        | SignatureAlgorithm::RsaPssSha3_384
        | SignatureAlgorithm::RsaPssSha3_512
        | SignatureAlgorithm::EcdsaP256Sha1
        | SignatureAlgorithm::EcdsaP256Sha3_256
        | SignatureAlgorithm::EcdsaP384Sha3_384
        | SignatureAlgorithm::EcdsaP521Sha3_512
        | SignatureAlgorithm::DsaSha1
        | SignatureAlgorithm::DsaSha256 => Err(JadesError::Signing(
            firmica_signing::SigningError::UnsupportedOperation,
        )),
    }
}

/// Parse an RFC 7518 / RFC 8037 JWS `alg` identifier.
pub(crate) fn parse_jws_alg(alg: &str) -> Option<SignatureAlgorithm> {
    match alg {
        "RS256" => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "RS384" => Some(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "RS512" => Some(SignatureAlgorithm::RsaPkcs1v15Sha512),
        "PS256" => Some(SignatureAlgorithm::RsaPssSha256),
        "PS384" => Some(SignatureAlgorithm::RsaPssSha384),
        "PS512" => Some(SignatureAlgorithm::RsaPssSha512),
        "ES256" => Some(SignatureAlgorithm::EcdsaP256Sha256),
        "ES384" => Some(SignatureAlgorithm::EcdsaP384Sha384),
        "ES512" => Some(SignatureAlgorithm::EcdsaP521Sha512),
        "EdDSA" => Some(SignatureAlgorithm::Ed25519),
        "ML-DSA-44" => Some(SignatureAlgorithm::MlDsa44),
        "ML-DSA-65" => Some(SignatureAlgorithm::MlDsa65),
        "ML-DSA-87" => Some(SignatureAlgorithm::MlDsa87),
        "SLH-DSA-SHA2-128s" => Some(SignatureAlgorithm::SlhDsaSha2_128s),
        "SLH-DSA-SHA2-128f" => Some(SignatureAlgorithm::SlhDsaSha2_128f),
        "SLH-DSA-SHA2-192s" => Some(SignatureAlgorithm::SlhDsaSha2_192s),
        "SLH-DSA-SHA2-192f" => Some(SignatureAlgorithm::SlhDsaSha2_192f),
        "SLH-DSA-SHA2-256s" => Some(SignatureAlgorithm::SlhDsaSha2_256s),
        "SLH-DSA-SHA2-256f" => Some(SignatureAlgorithm::SlhDsaSha2_256f),
        "SLH-DSA-SHAKE-128s" => Some(SignatureAlgorithm::SlhDsaShake128s),
        "SLH-DSA-SHAKE-128f" => Some(SignatureAlgorithm::SlhDsaShake128f),
        "SLH-DSA-SHAKE-192s" => Some(SignatureAlgorithm::SlhDsaShake192s),
        "SLH-DSA-SHAKE-192f" => Some(SignatureAlgorithm::SlhDsaShake192f),
        "SLH-DSA-SHAKE-256s" => Some(SignatureAlgorithm::SlhDsaShake256s),
        "SLH-DSA-SHAKE-256f" => Some(SignatureAlgorithm::SlhDsaShake256f),
        _ => None,
    }
}

pub(crate) fn jades_digest_name(alg: DigestAlgorithm) -> Result<&'static str, JadesError> {
    match alg {
        DigestAlgorithm::Sha1 => Ok("S1"),
        DigestAlgorithm::Sha224 => Ok("S224"),
        DigestAlgorithm::Sha256 => Ok("S256"),
        DigestAlgorithm::Sha384 => Ok("S384"),
        DigestAlgorithm::Sha512 => Ok("S512"),
        DigestAlgorithm::Sha3_224 => Ok("SHA3-224"),
        DigestAlgorithm::Sha3_256 => Ok("SHA3-256"),
        DigestAlgorithm::Sha3_384 => Ok("SHA3-384"),
        DigestAlgorithm::Sha3_512 => Ok("SHA3-512"),
        DigestAlgorithm::Shake256 | DigestAlgorithm::Ripemd160 => Err(JadesError::InvalidOptions),
    }
}

pub(crate) fn parse_jades_digest_name(name: &str) -> Option<DigestAlgorithm> {
    match name {
        "S1" | "SHA1" | "SHA-1" => Some(DigestAlgorithm::Sha1),
        "S224" | "SHA224" | "SHA-224" => Some(DigestAlgorithm::Sha224),
        "S256" | "SHA256" | "SHA-256" => Some(DigestAlgorithm::Sha256),
        "S384" | "SHA384" | "SHA-384" => Some(DigestAlgorithm::Sha384),
        "S512" | "SHA512" | "SHA-512" => Some(DigestAlgorithm::Sha512),
        "SHA3-224" => Some(DigestAlgorithm::Sha3_224),
        "SHA3-256" => Some(DigestAlgorithm::Sha3_256),
        "SHA3-384" => Some(DigestAlgorithm::Sha3_384),
        "SHA3-512" => Some(DigestAlgorithm::Sha3_512),
        _ => None,
    }
}

/// Build the Base64URL-encoded JAdES protected header JSON with full ETSI TS 119 182-1 §5.2 support.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_protected_header_b64_extended(
    algorithm: SignatureAlgorithm,
    leaf_cert_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    sig_d: Option<Map<String, Value>>,
    unencoded_payload: bool,
) -> Result<String, JadesError> {
    let iat_secs = signing_time
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| JadesError::InvalidTime)?
        .as_secs();

    let mut header = Map::new();
    header.insert("alg".into(), Value::String(jws_alg(algorithm)?.into()));

    if let Some(typ) = ext.typ.as_deref() {
        let trimmed = typ.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        header.insert("typ".into(), Value::String(trimmed.into()));
    }
    if let Some(cty) = options.content_type.as_deref() {
        let trimmed = cty.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        header.insert("cty".into(), Value::String(trimmed.into()));
    }
    if let Some(kid) = ext.kid.as_deref() {
        let trimmed = kid.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        header.insert("kid".into(), Value::String(trimmed.into()));
    }

    let mut crit = vec![Value::String("iat".into())];

    if let Some(alg_o) = ext.x5t_o_digest {
        let mut x5t_o = Map::new();
        x5t_o.insert(
            "digAlg".into(),
            Value::String(jades_digest_name(alg_o)?.into()),
        );
        x5t_o.insert(
            "digVal".into(),
            Value::String(B64_URL.encode(alg_o.digest(leaf_cert_der))),
        );
        header.insert("x5t#o".into(), Value::Object(x5t_o));
        crit.push(Value::String("x5t#o".into()));
    } else {
        let x5t_s256 = B64_URL.encode(DigestAlgorithm::Sha256.digest(leaf_cert_der));
        header.insert("x5t#S256".into(), Value::String(x5t_s256));
    }

    if let Some(alg_chain) = ext.sig_x5ts_digest {
        let dname = jades_digest_name(alg_chain)?;
        let mut arr = Vec::with_capacity(1 + chain_der.len());
        arr.push(serde_json::json!({
            "digAlg": dname,
            "digVal": B64_URL.encode(alg_chain.digest(leaf_cert_der))
        }));
        for c in chain_der {
            arr.push(serde_json::json!({
                "digAlg": dname,
                "digVal": B64_URL.encode(alg_chain.digest(c))
            }));
        }
        header.insert("sigX5ts".into(), Value::Array(arr));
        crit.push(Value::String("sigX5ts".into()));
    }

    if !ext.omit_x5c {
        let mut x5c = Vec::with_capacity(1 + chain_der.len());
        x5c.push(Value::String(B64_STD.encode(leaf_cert_der)));
        for extra in chain_der {
            x5c.push(Value::String(B64_STD.encode(extra)));
        }
        header.insert("x5c".into(), Value::Array(x5c));
    }

    header.insert("iat".into(), Value::Number(iat_secs.into()));

    if unencoded_payload {
        header.insert("b64".into(), Value::Bool(false));
        crit.push(Value::String("b64".into()));
    }

    if let Some(sig_d_obj) = sig_d {
        header.insert("sigD".into(), Value::Object(sig_d_obj));
        crit.push(Value::String("sigD".into()));
    }

    if let Some(policy) = &options.policy {
        let id = policy.identifier.trim();
        if id.is_empty()
            || id.len() > 256
            || id.chars().any(char::is_control)
            || policy.hash.len() != policy.hash_algorithm.digest_len()
        {
            return Err(JadesError::InvalidOptions);
        }
        let dig_alg = match policy.hash_algorithm {
            PolicyDigestAlgorithm::Sha1 => "S1",
            PolicyDigestAlgorithm::Sha256 => "S256",
            PolicyDigestAlgorithm::Sha384 => "S384",
            PolicyDigestAlgorithm::Sha512 => "S512",
        };
        let mut hash_av = Map::new();
        hash_av.insert("digAlg".into(), Value::String(dig_alg.into()));
        hash_av.insert("digVal".into(), Value::String(B64_URL.encode(&policy.hash)));

        let mut sig_pid = Map::new();
        sig_pid.insert("id".into(), Value::String(id.into()));
        sig_pid.insert("hashAV".into(), Value::Object(hash_av));
        if let Some(spuri) = policy.qualifier.as_deref() {
            let trimmed = spuri.trim();
            if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            sig_pid.insert("spuri".into(), Value::String(trimmed.into()));
        }
        if let Some(spec) = &ext.policy_doc_spec {
            let spec_id = spec.identifier.trim();
            if spec_id.is_empty() || spec_id.len() > 512 || spec_id.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            let mut sp_dspec = Map::new();
            sp_dspec.insert("id".into(), Value::String(spec_id.into()));
            insert_opt_clean(&mut sp_dspec, "desc", spec.description.as_deref())?;
            sig_pid.insert("spDSpec".into(), Value::Object(sp_dspec));
        }
        if let Some(notice) = &ext.policy_user_notice {
            let mut sp_notice = Map::new();
            if notice.organization.is_some() || !notice.notice_numbers.is_empty() {
                let mut nref = Map::new();
                insert_opt_clean(&mut nref, "org", notice.organization.as_deref())?;
                if !notice.notice_numbers.is_empty() {
                    nref.insert(
                        "noticeNumbers".into(),
                        Value::Array(
                            notice
                                .notice_numbers
                                .iter()
                                .map(|n| Value::Number((*n).into()))
                                .collect(),
                        ),
                    );
                }
                sp_notice.insert("noticeRef".into(), Value::Object(nref));
            }
            insert_opt_clean(&mut sp_notice, "explText", notice.explicit_text.as_deref())?;
            if !sp_notice.is_empty() {
                sig_pid.insert("spUserNotice".into(), Value::Object(sp_notice));
            }
        }
        header.insert("sigPId".into(), Value::Object(sig_pid));
        crit.push(Value::String("sigPId".into()));
    }

    {
        let mut sig_pl = Map::new();
        if let Some(place) = &options.production_place {
            insert_opt_clean(&mut sig_pl, "addressLocality", place.city.as_deref())?;
            insert_opt_clean(
                &mut sig_pl,
                "addressRegion",
                place.state_or_province.as_deref(),
            )?;
            insert_opt_clean(&mut sig_pl, "postalCode", place.postal_code.as_deref())?;
            insert_opt_clean(&mut sig_pl, "addressCountry", place.country_name.as_deref())?;
        }
        insert_opt_clean(&mut sig_pl, "streetAddress", ext.street_address.as_deref())?;
        insert_opt_clean(
            &mut sig_pl,
            "postOfficeBoxNumber",
            ext.post_office_box_number.as_deref(),
        )?;
        if !sig_pl.is_empty() {
            header.insert("sigPl".into(), Value::Object(sig_pl));
            crit.push(Value::String("sigPl".into()));
        }
    }

    if !ext.commitments.is_empty() {
        if ext.commitments.len() > 16 {
            return Err(JadesError::InvalidOptions);
        }
        let mut sr_cms = Vec::with_capacity(ext.commitments.len());
        for c in &ext.commitments {
            let id = c.identifier.trim();
            if id.is_empty() || id.len() > 256 || id.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            let normalized = if id.contains(':') {
                id.to_owned()
            } else {
                format!("urn:oid:{id}")
            };
            let mut comm_id = Map::new();
            comm_id.insert("id".into(), Value::String(normalized));
            insert_opt_clean(&mut comm_id, "desc", c.description.as_deref())?;
            sr_cms.push(serde_json::json!({ "commId": Value::Object(comm_id) }));
        }
        header.insert("srCms".into(), Value::Array(sr_cms));
        crit.push(Value::String("srCms".into()));
    }

    if let Some(sra) = &ext.signer_attributes {
        let mut sr_a = Map::new();
        if !sra.claimed.is_empty() {
            let mut claimed = Vec::with_capacity(sra.claimed.len());
            for role in &sra.claimed {
                let r = role.trim();
                if r.is_empty() || r.len() > 256 || r.chars().any(char::is_control) {
                    return Err(JadesError::InvalidOptions);
                }
                claimed.push(serde_json::json!({ "claimedRole": r }));
            }
            sr_a.insert("claimed".into(), Value::Array(claimed));
        }
        if !sra.certified_der.is_empty() {
            let certified: Vec<Value> = sra
                .certified_der
                .iter()
                .map(|der| serde_json::json!({ "x509AttrCert": { "val": B64_STD.encode(der) } }))
                .collect();
            sr_a.insert("certified".into(), Value::Array(certified));
        }
        if !sra.signed_assertions.is_empty() {
            let assertions: Vec<Value> = sra
                .signed_assertions
                .iter()
                .map(|raw| serde_json::json!({ "val": B64_STD.encode(raw) }))
                .collect();
            sr_a.insert("signedAssertions".into(), Value::Array(assertions));
        }
        if !sr_a.is_empty() {
            header.insert("srA".into(), Value::Object(sr_a));
            crit.push(Value::String("srA".into()));
        }
    }

    if !ext.all_data_objects_timestamps.is_empty() {
        if ext.all_data_objects_timestamps.len() > 8 {
            return Err(JadesError::InvalidOptions);
        }
        let tokens: Vec<Value> = ext
            .all_data_objects_timestamps
            .iter()
            .map(|t| serde_json::json!({ "val": B64_STD.encode(t) }))
            .collect();
        header.insert("adoTst".into(), serde_json::json!({ "tstTokens": tokens }));
        crit.push(Value::String("adoTst".into()));
    }

    header.insert("crit".into(), Value::Array(crit));

    let json = serde_json::to_vec(&Value::Object(header)).map_err(|_| JadesError::Encoding)?;
    Ok(B64_URL.encode(json))
}

/// Build the Base64URL-encoded JAdES-B-B protected header JSON, optionally embedding
/// an ETSI TS 119 182-1 §5.2.8 `sigD` object and RFC 7797 `b64: false`.
pub(crate) fn build_protected_header_b64_with_sig_d(
    algorithm: SignatureAlgorithm,
    leaf_cert_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &JadesOptions,
    signing_time: SystemTime,
    sig_d: Option<Map<String, Value>>,
    unencoded_payload: bool,
) -> Result<String, JadesError> {
    build_protected_header_b64_extended(
        algorithm,
        leaf_cert_der,
        chain_der,
        options,
        &JadesExtendedOptions::default(),
        signing_time,
        sig_d,
        unencoded_payload,
    )
}

/// Build the Base64URL-encoded JAdES-B-B protected header JSON.
pub(crate) fn build_protected_header_b64(
    algorithm: SignatureAlgorithm,
    leaf_cert_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    build_protected_header_b64_with_sig_d(
        algorithm,
        leaf_cert_der,
        chain_der,
        options,
        signing_time,
        None,
        false,
    )
}

/// Build the ETSI TS 119 182-1 §5.2.8.3.3 `HttpHeaders` signing payload and header name list.
pub(crate) fn build_http_headers_payload(
    headers: &[JadesHttpHeader<'_>],
) -> Result<(Vec<String>, Vec<u8>), JadesError> {
    if headers.is_empty() || headers.len() > 64 {
        return Err(JadesError::InvalidOptions);
    }
    let mut merged: Vec<(String, String)> = Vec::new();
    for h in headers {
        let name = h.name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 128
            || name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(JadesError::InvalidOptions);
        }
        let value = h.value.trim();
        if value.len() > 4096 || value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return Err(JadesError::InvalidOptions);
        }
        if let Some((_, existing)) = merged.iter_mut().find(|(n, _)| *n == name) {
            if name == "digest" {
                return Err(JadesError::InvalidOptions);
            }
            existing.push_str(", ");
            existing.push_str(value);
        } else {
            merged.push((name, value.to_owned()));
        }
    }

    let mut pars = Vec::with_capacity(merged.len());
    let mut payload = Vec::new();
    for (idx, (name, val)) in merged.into_iter().enumerate() {
        if idx > 0 {
            payload.push(b'\n');
        }
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(b": ");
        payload.extend_from_slice(val.as_bytes());
        pars.push(name);
    }
    Ok((pars, payload))
}

pub(crate) struct ObjectIdByUriPayload {
    pub(crate) pars: Vec<String>,
    pub(crate) ctys: Option<Vec<String>>,
    pub(crate) payload: Vec<u8>,
}

/// Concatenate detached documents for ETSI TS 119 182-1 §5.2.8.3.1 `ObjectIdByURI`.
pub(crate) fn build_object_id_by_uri_payload(
    documents: &[JadesDetachedDocument<'_>],
    b64_encode: bool,
) -> Result<ObjectIdByUriPayload, JadesError> {
    if documents.is_empty() || documents.len() > 64 {
        return Err(JadesError::InvalidOptions);
    }
    let mut pars = Vec::with_capacity(documents.len());
    let mut has_any_cty = false;
    let mut total_bytes = 0usize;
    let mut payload = Vec::new();

    for doc in documents {
        let uri = doc.uri.trim();
        if uri.is_empty() || uri.len() > 512 || uri.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        total_bytes = total_bytes.saturating_add(doc.bytes.len());
        if total_bytes > firmica_signing::limits::MAX_CONTENT_BYTES {
            return Err(JadesError::InputTooLarge);
        }
        if doc.content_type.is_some() {
            has_any_cty = true;
        }
        pars.push(uri.to_owned());
        if b64_encode {
            payload.extend_from_slice(B64_URL.encode(doc.bytes).as_bytes());
        } else {
            payload.extend_from_slice(doc.bytes);
        }
    }

    let ctys = if has_any_cty {
        let mut list = Vec::with_capacity(documents.len());
        for doc in documents {
            let ct = doc
                .content_type
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("application/octet-stream");
            if ct.len() > 128 || ct.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            list.push(ct.to_owned());
        }
        Some(list)
    } else {
        None
    };

    Ok(ObjectIdByUriPayload {
        pars,
        ctys,
        payload,
    })
}

fn insert_opt_clean(
    map: &mut Map<String, Value>,
    key: &str,
    value: Option<&str>,
) -> Result<(), JadesError> {
    if let Some(raw) = value {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        map.insert(key.into(), Value::String(trimmed.into()));
    }
    Ok(())
}

/// Encode an `etsiU` component object as a Base64URL-encoded JSON string per
/// ETSI TS 119 182-1 §5.1.12 (uniform string representation enables deterministic
/// JAdES-B-LTA `arcTst` hashing without JSON canonicalization ambiguity).
pub(crate) fn encode_etsi_u_component(value: &Value) -> Result<Value, JadesError> {
    let json = serde_json::to_vec(value).map_err(|_| JadesError::Encoding)?;
    Ok(Value::String(B64_URL.encode(json)))
}

/// Build an ETSI TS 119 182-1 §5.3.1 `sigTst` Base64URL-encoded string entry for `header.etsiU`.
pub(crate) fn build_sig_tst_entry(token_der: &[u8]) -> Result<Value, JadesError> {
    encode_etsi_u_component(&serde_json::json!({
        "sigTst": {
            "tstTokens": [
                {
                    "val": B64_STD.encode(token_der)
                }
            ]
        }
    }))
}

/// JWS Flattened JSON Serialization envelope (RFC 7515 §7.2.2).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct FlattenedJws {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    pub protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<Map<String, Value>>,
    pub signature: String,
}

/// One signature entry inside a JWS General JSON Serialization `"signatures"` array (RFC 7515 §7.2.1).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct GeneralJwsSignature {
    pub protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<Map<String, Value>>,
    pub signature: String,
}

/// JWS General JSON Serialization envelope (RFC 7515 §7.2.1).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct GeneralJws {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    pub signatures: Vec<GeneralJwsSignature>,
}

/// Parsed JWS JSON envelope supporting both Flattened (§7.2.2) and General (§7.2.1) serializations.
#[derive(Clone, Debug)]
pub(crate) enum JwsJsonEnvelope {
    Flattened(FlattenedJws),
    General(GeneralJws),
}

pub(crate) struct JwsSignatureRef<'a> {
    pub protected: &'a str,
    pub signature: &'a str,
    pub header: Option<&'a Map<String, Value>>,
}

impl JwsJsonEnvelope {
    pub(crate) fn parse_str(text: &str) -> Result<Self, JadesError> {
        let root: Value =
            serde_json::from_str(text).map_err(|_| JadesError::InvalidExistingSignature)?;
        let obj = root
            .as_object()
            .ok_or(JadesError::InvalidExistingSignature)?;
        if obj.contains_key("signatures") {
            let general: GeneralJws =
                serde_json::from_value(root).map_err(|_| JadesError::InvalidExistingSignature)?;
            if general.signatures.is_empty() || general.signatures.len() > 32 {
                return Err(JadesError::InvalidExistingSignature);
            }
            Ok(Self::General(general))
        } else {
            let flat: FlattenedJws =
                serde_json::from_value(root).map_err(|_| JadesError::InvalidExistingSignature)?;
            Ok(Self::Flattened(flat))
        }
    }

    pub(crate) fn payload(&self) -> &str {
        match self {
            Self::Flattened(f) => &f.payload,
            Self::General(g) => &g.payload,
        }
    }

    pub(crate) fn signature_parts_at(
        &self,
        sig_index: Option<usize>,
    ) -> Result<JwsSignatureRef<'_>, JadesError> {
        match self {
            Self::Flattened(f) => {
                if let Some(idx) = sig_index {
                    if idx != 0 {
                        return Err(JadesError::InvalidExistingSignature);
                    }
                }
                Ok(JwsSignatureRef {
                    protected: &f.protected,
                    signature: &f.signature,
                    header: f.header.as_ref(),
                })
            }
            Self::General(g) => {
                let target = match sig_index {
                    Some(idx) => g.signatures.get(idx),
                    None => g.signatures.last(),
                }
                .ok_or(JadesError::InvalidExistingSignature)?;
                Ok(JwsSignatureRef {
                    protected: &target.protected,
                    signature: &target.signature,
                    header: target.header.as_ref(),
                })
            }
        }
    }

    pub(crate) fn header_mut_at(
        &mut self,
        sig_index: Option<usize>,
    ) -> Result<&mut Option<Map<String, Value>>, JadesError> {
        match self {
            Self::Flattened(f) => {
                if let Some(idx) = sig_index {
                    if idx != 0 {
                        return Err(JadesError::InvalidExistingSignature);
                    }
                }
                Ok(&mut f.header)
            }
            Self::General(g) => {
                let target = match sig_index {
                    Some(idx) => g.signatures.get_mut(idx),
                    None => g.signatures.last_mut(),
                }
                .ok_or(JadesError::InvalidExistingSignature)?;
                Ok(&mut target.header)
            }
        }
    }

    pub(crate) fn to_json_string(&self) -> Result<String, JadesError> {
        match self {
            Self::Flattened(f) => serde_json::to_string(f).map_err(|_| JadesError::Encoding),
            Self::General(g) => serde_json::to_string(g).map_err(|_| JadesError::Encoding),
        }
    }

    pub(crate) fn to_json_vec(&self) -> Result<Vec<u8>, JadesError> {
        match self {
            Self::Flattened(f) => serde_json::to_vec(f).map_err(|_| JadesError::Encoding),
            Self::General(g) => serde_json::to_vec(g).map_err(|_| JadesError::Encoding),
        }
    }
}
