//! CSC API v2.0.0.2 request/response data types, OID mappings, and SCAL2
//! Signature Activation Data (SAD) binding structures.

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    time::{Duration, SystemTime},
};

/// Static errors from CSC API v2 URL validation, OAuth2, or remote signing calls.
/// Never includes OAuth tokens, SADs, PINs, OTPs, or document digests.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CscError {
    /// Endpoint URL failed `https://`, syntax, credential, or public-host validation.
    #[error("CSC endpoint URL must be a valid public HTTPS URL")]
    InvalidUrl,
    /// DNS resolution returned a non-public IP address.
    #[error("CSC host resolved to a non-public address")]
    NonPublicAddress,
    /// Request timed out.
    #[error("CSC request timed out")]
    Timeout,
    /// TCP/TLS connection failed.
    #[error("CSC connection failed")]
    Connection,
    /// Remote server returned 401/403 authorization error.
    #[error("CSC server rejected authorization or SAD")]
    Unauthorized,
    /// Remote server returned an unexpected HTTP status code (e.g. 302, 400, 500).
    #[error("CSC server returned unexpected HTTP status {0}")]
    HttpStatus(u16),
    /// Remote server returned malformed or oversized JSON response.
    #[error("CSC server returned an invalid or oversized response")]
    InvalidResponse,
    /// Requested digest or signature algorithm is not mapped to a CSC v2 OID.
    #[error("algorithm is not supported by CSC API v2")]
    UnsupportedAlgorithm,
    /// SCAL2 digest binding mismatch or expired SAD before invoking `signatures/signHash`.
    #[error("SCAL2 signature activation data does not match the signing digest or has expired")]
    ActivationMismatch,
}

/// CSC v2 `/csc/v2/info` server capability discovery response.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscInfoResponse {
    /// Supported CSC API specification version (e.g. `"2.0.0.2"`).
    #[serde(default)]
    pub specs: String,
    /// RSSP / QTSP display name.
    #[serde(default)]
    pub name: String,
    /// ISO 3166-1 alpha-2 region code.
    #[serde(default)]
    pub region: String,
    /// Supported authentication methods (e.g. `["oauth2code"]`).
    #[serde(default, rename = "authType")]
    pub auth_type: Vec<String>,
    /// OAuth 2.0 base authorization server URL, if advertised.
    #[serde(default)]
    pub oauth2: Option<String>,
    /// Advertised CSC API v2 methods (e.g. `["credentials/list", "signatures/signHash"]`).
    #[serde(default)]
    pub methods: Vec<String>,
}

/// Request body for `/csc/v2/credentials/list`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CscCredentialsListRequest {
    /// Optional user identifier when required by the RSSP.
    #[serde(rename = "userID", skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Request full credential info alongside IDs (`"chain"` / `"single"` / `"none"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates: Option<String>,
    /// Only return credentials with valid certificates (`true` recommended).
    #[serde(rename = "onlyValid", skip_serializing_if = "Option::is_none")]
    pub only_valid: Option<bool>,
}

/// Response body from `/csc/v2/credentials/list`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscCredentialsListResponse {
    /// Available remote credential identifiers.
    #[serde(default, rename = "credentialIDs")]
    pub credential_ids: Vec<String>,
    /// Optional inline credential metadata returned when requested.
    #[serde(default, rename = "credentialInfos")]
    pub credential_infos: Vec<CscCredentialInfoResponse>,
}

/// Request body for `/csc/v2/credentials/info`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CscCredentialInfoRequest {
    /// Target remote credential identifier.
    #[serde(rename = "credentialID")]
    pub credential_id: String,
    /// Certificate retrieval mode: `"none"`, `"single"`, or `"chain"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificates: Option<String>,
    /// Include parsed certificate metadata (`issuerDN`, `subjectDN`, validity).
    #[serde(rename = "certInfo", skip_serializing_if = "Option::is_none")]
    pub cert_info: Option<bool>,
    /// Include authorization mode metadata (`PIN`/`OTP`/`oauth2code`).
    #[serde(rename = "authInfo", skip_serializing_if = "Option::is_none")]
    pub auth_info: Option<bool>,
}

/// Key metadata inside `/csc/v2/credentials/info`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscKeyInfo {
    /// Key status (`"enabled"` or `"disabled"`).
    #[serde(default)]
    pub status: String,
    /// Supported signature algorithm OIDs.
    #[serde(default)]
    pub algo: Vec<String>,
    /// Key length in bits.
    #[serde(default)]
    pub len: Option<u32>,
    /// Named curve OID for EC keys.
    #[serde(default)]
    pub curve: Option<String>,
}

/// Certificate metadata inside `/csc/v2/credentials/info`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscCertInfo {
    /// Certificate status (`"valid"`, `"expired"`, `"revoked"`, `"suspended"`).
    #[serde(default)]
    pub status: Option<String>,
    /// Base64-encoded DER X.509 certificates (leaf first, followed by chain).
    #[serde(default)]
    pub certificates: Vec<String>,
    /// Issuer DN string.
    #[serde(default, rename = "issuerDN")]
    pub issuer_dn: Option<String>,
    /// Subject DN string.
    #[serde(default, rename = "subjectDN")]
    pub subject_dn: Option<String>,
    /// Validity start (`YYYYMMDDHHMMSSZ`).
    #[serde(default, rename = "validFrom")]
    pub valid_from: Option<String>,
    /// Validity end (`YYYYMMDDHHMMSSZ`).
    #[serde(default, rename = "validTo")]
    pub valid_to: Option<String>,
}

impl CscCertInfo {
    /// Decode the leaf and additional DER X.509 certificates from base64.
    pub fn decode_certificates_der(&self) -> Result<(Vec<u8>, Vec<Vec<u8>>), CscError> {
        let mut decoded = Vec::with_capacity(self.certificates.len());
        for b64 in &self.certificates {
            let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            let der = B64_STD
                .decode(clean)
                .map_err(|_| CscError::InvalidResponse)?;
            if der.is_empty() {
                return Err(CscError::InvalidResponse);
            }
            decoded.push(der);
        }
        let mut iter = decoded.into_iter();
        let leaf = iter.next().ok_or(CscError::InvalidResponse)?;
        Ok((leaf, iter.collect()))
    }
}

/// Authorization requirements advertised by `/csc/v2/credentials/info`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscAuthInfo {
    /// `"explicit"`, `"oauth2code"`, or `"implicit"`.
    #[serde(default)]
    pub mode: String,
    /// Optional expression such as `"PIN AND OTP"`.
    #[serde(default)]
    pub expression: Option<String>,
}

/// Response body from `/csc/v2/credentials/info`.
#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscCredentialInfoResponse {
    /// Credential identifier (populated in `credentials/list` inline responses).
    #[serde(default, rename = "credentialID")]
    pub credential_id: Option<String>,
    /// Human-readable description of the credential.
    #[serde(default)]
    pub description: Option<String>,
    /// Key properties and allowed algorithm OIDs.
    #[serde(default)]
    pub key: CscKeyInfo,
    /// X.509 certificate chain and status.
    #[serde(default)]
    pub cert: CscCertInfo,
    /// Signature Activation Level: `"1"` (SCAL1) or `"2"` (SCAL2 — hash-bound SAD).
    #[serde(default, rename = "SCAL")]
    pub scal: Option<String>,
    /// Maximum number of hashes signed in a single request.
    #[serde(default)]
    pub multisign: Option<u32>,
    /// Authorization method metadata.
    #[serde(default)]
    pub auth: Option<CscAuthInfo>,
}

/// Request parameters for `/csc/v2/credentials/authorize` (explicit PIN/OTP SAD flow).
/// `Debug` redacts PIN and OTP.
pub struct CscAuthorizeRequest {
    /// Target credential identifier.
    pub credential_id: String,
    /// Number of signatures authorized.
    pub num_signatures: u32,
    /// Exact raw digests to bind into the SCAL2 SAD.
    pub hashes: Vec<Vec<u8>>,
    /// Digest algorithm OID (e.g. `"2.16.840.1.101.3.4.2.1"` for SHA-256).
    pub hash_algorithm_oid: String,
    /// Optional user PIN (never logged).
    pub pin: Option<SecretString>,
    /// Optional one-time password (never logged).
    pub otp: Option<SecretString>,
    /// Optional human-readable description shown to the signer.
    pub description: Option<String>,
}

impl fmt::Debug for CscAuthorizeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscAuthorizeRequest")
            .field("credential_id", &self.credential_id)
            .field("num_signatures", &self.num_signatures)
            .field("hash_count", &self.hashes.len())
            .field("hash_algorithm_oid", &self.hash_algorithm_oid)
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("otp", &self.otp.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Response from `/csc/v2/credentials/authorize` containing the redacted SAD.
pub struct CscAuthorizeResponse {
    /// Signature Activation Data token (never logged).
    pub sad: SecretString,
    /// Lifetime in seconds before the SAD expires.
    pub expires_in: u64,
}

impl fmt::Debug for CscAuthorizeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscAuthorizeResponse")
            .field("sad", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// **SCAL2** Signature Activation Data (SAD) bound to exact authorized document/TBS digests
/// and a strict expiration instant.
pub struct CscSignatureActivation {
    /// Target remote credential ID.
    pub credential_id: String,
    /// Secret SAD token obtained via OAuth2 RAR or `/csc/v2/credentials/authorize`.
    pub sad: SecretString,
    /// Digest algorithm OID authorized for this SAD.
    pub hash_algorithm_oid: String,
    /// Exact raw digests authorized by the user (SCAL2 sole-control binding).
    pub authorized_hashes: Vec<Vec<u8>>,
    /// Absolute expiry instant of the SAD.
    pub expires_at: SystemTime,
}

impl CscSignatureActivation {
    /// Construct a new SCAL2 activation record expiring `expires_in_secs` from `now`.
    pub fn new(
        credential_id: impl Into<String>,
        sad: SecretString,
        hash_algorithm_oid: impl Into<String>,
        authorized_hashes: Vec<Vec<u8>>,
        now: SystemTime,
        expires_in_secs: u64,
    ) -> Self {
        Self {
            credential_id: credential_id.into(),
            sad,
            hash_algorithm_oid: hash_algorithm_oid.into(),
            authorized_hashes,
            expires_at: now + Duration::from_secs(expires_in_secs),
        }
    }

    /// Verify that this SAD is unexpired at `now` and strictly authorizes `(hash_oid, digest)`.
    pub fn verify_scal2_binding(
        &self,
        hash_oid: &str,
        digest: &[u8],
        now: SystemTime,
    ) -> Result<(), CscError> {
        if now > self.expires_at {
            return Err(CscError::ActivationMismatch);
        }
        if self.hash_algorithm_oid != hash_oid {
            return Err(CscError::ActivationMismatch);
        }
        if !self
            .authorized_hashes
            .iter()
            .any(|h| h.as_slice() == digest)
        {
            return Err(CscError::ActivationMismatch);
        }
        Ok(())
    }

    /// Expose the secret SAD string solely at the HTTP request boundary.
    pub fn expose_sad(&self) -> &str {
        self.sad.expose_secret()
    }
}

impl fmt::Debug for CscSignatureActivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscSignatureActivation")
            .field("credential_id", &self.credential_id)
            .field("sad", &"[REDACTED]")
            .field("hash_algorithm_oid", &self.hash_algorithm_oid)
            .field("authorized_hash_count", &self.authorized_hashes.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Request for `/csc/v2/signatures/signHash`. `Debug` redacts SAD.
pub struct CscSignHashRequest {
    /// Target remote credential ID.
    pub credential_id: String,
    /// Secret SAD token (redacted in `Debug`).
    pub sad: SecretString,
    /// Raw hashes to sign.
    pub hashes: Vec<Vec<u8>>,
    /// Hash algorithm OID.
    pub hash_algorithm_oid: String,
    /// Signature algorithm OID (e.g. `"1.2.840.10045.4.3.2"` for ECDSA-SHA256).
    pub sign_algo_oid: String,
    /// Optional base64 DER-encoded algorithm parameters (e.g. RSASSA-PSS-params).
    pub sign_algo_params: Option<String>,
}

impl fmt::Debug for CscSignHashRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscSignHashRequest")
            .field("credential_id", &self.credential_id)
            .field("sad", &"[REDACTED]")
            .field("hash_count", &self.hashes.len())
            .field("hash_algorithm_oid", &self.hash_algorithm_oid)
            .field("sign_algo_oid", &self.sign_algo_oid)
            .finish()
    }
}

/// Response from `/csc/v2/signatures/signHash`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CscSignHashResponse {
    /// Raw signature byte strings decoded from base64.
    pub signatures: Vec<Vec<u8>>,
}

/// One document entry for `/csc/v2/signatures/signDoc`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CscSignDocItem {
    /// Base64-encoded document bytes.
    pub document: String,
    /// Requested signature format (`"P"` PAdES, `"C"` CAdES, `"X"` XAdES, `"J"` JAdES).
    pub signature_format: String,
    /// Requested conformance level (`"AdES-B-B"`, `"AdES-B-T"`, `"AdES-B-LT"`, `"AdES-B-LTA"`).
    pub conformance_level: String,
    /// Requested signature algorithm OID.
    #[serde(rename = "signAlgo")]
    pub sign_algo: String,
}

/// Request for `/csc/v2/signatures/signDoc`. `Debug` redacts SAD.
pub struct CscSignDocRequest {
    /// Target remote credential ID.
    pub credential_id: String,
    /// Secret SAD token.
    pub sad: SecretString,
    /// Documents to sign on the RSSP.
    pub document_digests_or_docs: Vec<CscSignDocItem>,
}

impl fmt::Debug for CscSignDocRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscSignDocRequest")
            .field("credential_id", &self.credential_id)
            .field("sad", &"[REDACTED]")
            .field("doc_count", &self.document_digests_or_docs.len())
            .finish()
    }
}

/// Response from `/csc/v2/signatures/signDoc`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CscSignDocResponse {
    /// Signed document payloads decoded from base64.
    pub document_with_signature: Vec<Vec<u8>>,
}

/// Request for `/csc/v2/signatures/timestamp` (remote QTSA over CSC v2).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CscTimestampRequest {
    /// Base64-encoded imprint hash.
    pub hash: String,
    /// Hash algorithm OID (e.g. `"2.16.840.1.101.3.4.2.1"` for SHA-256).
    #[serde(rename = "hashAlgo")]
    pub hash_algo: String,
    /// Optional nonce decimal string.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Response from `/csc/v2/signatures/timestamp`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CscTimestampResponse {
    /// DER-encoded RFC 3161 `TimeStampToken` decoded from base64.
    pub timestamp_token_der: Vec<u8>,
}

/// Map a [`DigestAlgorithm`] to its canonical CSC API v2.0.0.2 OID string.
pub fn digest_algorithm_to_csc_oid(alg: DigestAlgorithm) -> Result<&'static str, CscError> {
    match alg {
        DigestAlgorithm::Sha256 => Ok("2.16.840.1.101.3.4.2.1"),
        DigestAlgorithm::Sha384 => Ok("2.16.840.1.101.3.4.2.2"),
        DigestAlgorithm::Sha512 => Ok("2.16.840.1.101.3.4.2.3"),
        DigestAlgorithm::Sha3_256 => Ok("2.16.840.1.101.3.4.2.8"),
        DigestAlgorithm::Sha3_384 => Ok("2.16.840.1.101.3.4.2.9"),
        DigestAlgorithm::Sha3_512 => Ok("2.16.840.1.101.3.4.2.10"),
        _ => Err(CscError::UnsupportedAlgorithm),
    }
}

/// Map a [`SignatureAlgorithm`] to its canonical CSC API v2.0.0.2 `signAlgo` OID string.
pub fn signature_algorithm_to_csc_oid(alg: SignatureAlgorithm) -> Result<&'static str, CscError> {
    match alg {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Ok("1.2.840.113549.1.1.11"),
        SignatureAlgorithm::RsaPkcs1v15Sha384 => Ok("1.2.840.113549.1.1.12"),
        SignatureAlgorithm::RsaPkcs1v15Sha512 => Ok("1.2.840.113549.1.1.13"),
        SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512 => Ok("1.2.840.113549.1.1.10"),
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => {
            Ok("1.2.840.10045.4.3.2")
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => {
            Ok("1.2.840.10045.4.3.3")
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            Ok("1.2.840.10045.4.3.4")
        }
        SignatureAlgorithm::Ed25519 => Ok("1.3.101.112"),
        SignatureAlgorithm::Ed448 => Ok("1.3.101.113"),
        SignatureAlgorithm::MlDsa44 => Ok("2.16.840.1.101.3.4.3.17"),
        SignatureAlgorithm::MlDsa65 => Ok("2.16.840.1.101.3.4.3.18"),
        SignatureAlgorithm::MlDsa87 => Ok("2.16.840.1.101.3.4.3.19"),
        _ => Err(CscError::UnsupportedAlgorithm),
    }
}
