use crate::{format::SignatureProductionPlace, DigestAlgorithm, SignatureAlgorithm};
use der::{asn1::ObjectIdentifier, Decode, Encode, Reader, SliceReader, Tag, Tagged};
use rsa::{
    pkcs1::DecodeRsaPublicKey, pkcs1v15, pss, traits::PublicKeyParts, PublicKey as RsaPublicKey,
};
use sha1::Digest as _;
use signature::{hazmat::PrehashVerifier, Verifier};
use x509_cert::{spki::AlgorithmIdentifierOwned, Certificate};

const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
#[cfg(feature = "legacy-crypto")]
const DSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const BRAINPOOL_P256R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
const BRAINPOOL_P384R1_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
const BRAINPOOL_P512R1_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ED448_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const MGF1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");

const SHA1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA224_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4");
const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const SHA3_224_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.7");
const SHA3_256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
const SHA3_384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9");
const SHA3_512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10");

/// Compute a legacy SHA-1 digest exclusively for verifying existing v1
/// `SigningCertificate` (RFC 2634 / RFC 3161 §2.4.2 / XAdES 1.3.2) certificate bindings
/// or PDF `/VRI` SHA-1 keys.
pub fn legacy_sha1_digest(data: &[u8]) -> [u8; 20] {
    sha1::Sha1::digest(data).into()
}

/// Offline cryptographic check of an embedded RFC 3161 `TimeStampToken`.
///
/// Verifies the TSA CMS signature over `TSTInfo` and that `TSTInfo.messageImprint`
/// matches the timestamped signature or document bytes. Does not verify TSA
/// certificate-chain trust, revocation, or legal qualification.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TimestampCheck {
    /// Cryptographic integrity of the token and its message-imprint binding.
    pub status: Integrity,
    /// Generation time (`TSTInfo.genTime`) in ISO-8601 UTC, when verified.
    pub gen_time: Option<String>,
    /// Subject claimed by the TSA certificate whose public key verified the token.
    pub tsa_subject: Option<String>,
    /// Issuer claimed by that TSA certificate.
    pub tsa_issuer: Option<String>,
    /// Policy OID declared in `TSTInfo.policy`, when verified.
    pub policy_oid: Option<String>,
    /// Digest algorithm used in `TSTInfo.messageImprint`, when verified.
    pub hash_algorithm: Option<DigestAlgorithm>,
    /// DER-encoded TSA signing certificate, when verified.
    pub certificate_der: Option<Vec<u8>>,
}

impl From<Integrity> for TimestampCheck {
    fn from(status: Integrity) -> Self {
        Self {
            status,
            gen_time: None,
            tsa_subject: None,
            tsa_issuer: None,
            policy_oid: None,
            hash_algorithm: None,
            certificate_der: None,
        }
    }
}

/// A cryptographic check of one signature, independent of certificate trust.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SignatureCheck {
    /// Subject claimed by the certificate whose public key verified the signature.
    pub subject: Option<String>,
    /// Issuer claimed by that certificate.
    pub issuer: Option<String>,
    /// Result of checking signed bytes and the signature value.
    pub status: Integrity,
    /// Signature algorithm used by this signature, when recognized.
    pub algorithm: Option<SignatureAlgorithm>,
    /// Unauthenticated signing time claimed by the signer (not a trusted timestamp).
    pub claimed_signing_time: Option<String>,
    /// Signature policy identifier (OID or URI) declared in signed attributes, if present.
    pub policy: Option<String>,
    /// Claimed signer roles declared in signed attributes, if present.
    pub claimed_roles: Vec<String>,
    /// Claimed signing production place (`<xades:SignatureProductionPlace>`), if present.
    pub production_place: Option<SignatureProductionPlace>,
    /// True when this record is an RFC 5652 or XAdES countersignature over another signature.
    pub is_countersignature: bool,
    /// True when this record is a PDF `/SubFilter /ETSI.RFC3161` document timestamp.
    pub is_document_timestamp: bool,
    /// Embedded RFC 3161 signature or document timestamp check, when present.
    pub timestamp: Option<TimestampCheck>,
    /// DER-encoded signing certificate matched to this signature, when verified.
    pub certificate_der: Option<Vec<u8>>,
}

/// The outcome of checking a signature's cryptographic integrity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Integrity {
    /// The signed bytes and public-key signature match.
    Valid,
    /// The signed bytes, signature or required bindings are inconsistent.
    Invalid,
    /// The signature uses an unsupported construction or lacks a usable certificate.
    Unsupported,
}

impl From<Integrity> for SignatureCheck {
    fn from(status: Integrity) -> Self {
        Self {
            subject: None,
            issuer: None,
            status,
            algorithm: None,
            claimed_signing_time: None,
            policy: None,
            claimed_roles: Vec::new(),
            production_place: None,
            is_countersignature: false,
            is_document_timestamp: false,
            timestamp: None,
            certificate_der: None,
        }
    }
}

/// Check the signature against the embedded certificate's public key.
/// This performs no certificate-chain, revocation or timestamp checks.
pub fn check_signature(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    message: &[u8],
    value: &[u8],
    fixed_ecdsa: bool,
) -> SignatureCheck {
    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let Some(key) = spki.subject_public_key.as_bytes() else {
        return Integrity::Invalid.into();
    };

    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha1
        | SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPkcs1v15Sha512
        | SignatureAlgorithm::RsaPkcs1v15Sha3_256
        | SignatureAlgorithm::RsaPkcs1v15Sha3_384
        | SignatureAlgorithm::RsaPkcs1v15Sha3_512 => {
            check_rsa_pkcs1_with_digest(certificate, algorithm.digest(), message, value)
        }
        SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512
        | SignatureAlgorithm::RsaPssSha3_256
        | SignatureAlgorithm::RsaPssSha3_384
        | SignatureAlgorithm::RsaPssSha3_512 => {
            let d = algorithm.digest();
            check_rsa_pss_with_params(certificate, d, d, d.digest_len(), message, value)
        }
        SignatureAlgorithm::EcdsaP256Sha1
        | SignatureAlgorithm::EcdsaP256Sha256
        | SignatureAlgorithm::EcdsaP384Sha384
        | SignatureAlgorithm::EcdsaP521Sha512
        | SignatureAlgorithm::EcdsaP256Sha3_256
        | SignatureAlgorithm::EcdsaP384Sha3_384
        | SignatureAlgorithm::EcdsaP521Sha3_512
        | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
        | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
        | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            // Confirm certificate curve matches the requested algorithm.
            let expected_curve = match algorithm {
                SignatureAlgorithm::EcdsaP256Sha1
                | SignatureAlgorithm::EcdsaP256Sha256
                | SignatureAlgorithm::EcdsaP256Sha3_256 => P256_OID,
                SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaP384Sha3_384 => {
                    P384_OID
                }
                SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaP521Sha3_512 => {
                    P521_OID
                }
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => BRAINPOOL_P256R1_OID,
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => BRAINPOOL_P384R1_OID,
                SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => BRAINPOOL_P512R1_OID,
                _ => return Integrity::Unsupported.into(),
            };
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|v| v.decode_as::<ObjectIdentifier>().ok());
            if spki.algorithm.oid != EC_OID || curve != Some(expected_curve) {
                return Integrity::Unsupported.into();
            }
            check_ecdsa_with_digest(certificate, algorithm.digest(), message, value, fixed_ecdsa)
        }
        SignatureAlgorithm::Ed25519 => {
            if spki.algorithm.oid != ED25519_OID || spki.algorithm.parameters.is_some() {
                return Integrity::Unsupported.into();
            }
            if !verify_ed25519(key, message, value) {
                return Integrity::Invalid.into();
            }
            valid_check(tbs, Some(SignatureAlgorithm::Ed25519), certificate)
        }
        SignatureAlgorithm::Ed448 => {
            if spki.algorithm.oid != ED448_OID || spki.algorithm.parameters.is_some() {
                return Integrity::Unsupported.into();
            }
            #[cfg(feature = "ed448")]
            {
                if !verify_ed448(key, message, value) {
                    return Integrity::Invalid.into();
                }
                valid_check(tbs, Some(SignatureAlgorithm::Ed448), certificate)
            }
            #[cfg(not(feature = "ed448"))]
            {
                Integrity::Unsupported.into()
            }
        }
        SignatureAlgorithm::DsaSha1 | SignatureAlgorithm::DsaSha256 => {
            check_dsa_with_digest(certificate, algorithm.digest(), message, value)
        }
        pqc if pqc.is_pqc() => {
            let Some(expected_oid) = crate::pqc::pqc_oid(pqc) else {
                return Integrity::Unsupported.into();
            };
            if spki.algorithm.oid != expected_oid || spki.algorithm.parameters.is_some() {
                return Integrity::Unsupported.into();
            }
            #[cfg(feature = "pqc")]
            {
                if !crate::pqc::verify_pqc_raw(pqc, key, message, value) {
                    return Integrity::Invalid.into();
                }
                valid_check(tbs, Some(pqc), certificate)
            }
            #[cfg(not(feature = "pqc"))]
            {
                Integrity::Unsupported.into()
            }
        }
        _ => Integrity::Unsupported.into(),
    }
}

/// Check an RSA PKCS#1 v1.5 signature against `certificate`'s public key using any
/// supported [`DigestAlgorithm`] and any RSA modulus in `1024..=8192` bits.
///
/// Allows historical `<2048`-bit RSA keys and legacy digests (`SHA-1`, `SHA-224`,
/// `RIPEMD-160`) to be cryptographically verified so `CryptoValidationPolicy` can
/// enforce ETSI TS 119 312 sunset dates accurately.
pub fn check_rsa_pkcs1_with_digest(
    certificate: &Certificate,
    digest: DigestAlgorithm,
    message: &[u8],
    value: &[u8],
) -> SignatureCheck {
    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    if spki.algorithm.oid != RSA_OID {
        return Integrity::Unsupported.into();
    }
    let Some(key_bytes) = spki.subject_public_key.as_bytes() else {
        return Integrity::Invalid.into();
    };
    let matched_alg = match digest {
        DigestAlgorithm::Sha1 => Some(SignatureAlgorithm::RsaPkcs1v15Sha1),
        DigestAlgorithm::Sha256 => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        DigestAlgorithm::Sha384 => Some(SignatureAlgorithm::RsaPkcs1v15Sha384),
        DigestAlgorithm::Sha512 => Some(SignatureAlgorithm::RsaPkcs1v15Sha512),
        DigestAlgorithm::Sha3_256 => Some(SignatureAlgorithm::RsaPkcs1v15Sha3_256),
        DigestAlgorithm::Sha3_384 => Some(SignatureAlgorithm::RsaPkcs1v15Sha3_384),
        DigestAlgorithm::Sha3_512 => Some(SignatureAlgorithm::RsaPkcs1v15Sha3_512),
        DigestAlgorithm::Sha224
        | DigestAlgorithm::Sha3_224
        | DigestAlgorithm::Shake256
        | DigestAlgorithm::Ripemd160 => None,
    };

    // Pure-Rust `rsa` verification: handles 1024..=8192-bit keys, SHA-1, SHA-2, SHA-3, RIPEMD-160.
    let Ok(rsa_pub) = RsaPublicKey::from_pkcs1_der(key_bytes) else {
        return Integrity::Invalid.into();
    };
    let bits = rsa_pub.size() * 8;
    if !(1024..=8192).contains(&bits) {
        return Integrity::Unsupported.into();
    }
    let Ok(sig) = pkcs1v15::Signature::try_from(value) else {
        return Integrity::Invalid.into();
    };
    let ok = match digest {
        DigestAlgorithm::Sha1 => pkcs1v15::VerifyingKey::<sha1::Sha1>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha224 => pkcs1v15::VerifyingKey::<sha2::Sha224>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha256 => pkcs1v15::VerifyingKey::<sha2::Sha256>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha384 => pkcs1v15::VerifyingKey::<sha2::Sha384>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha512 => pkcs1v15::VerifyingKey::<sha2::Sha512>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha3_224 => pkcs1v15::VerifyingKey::<sha3::Sha3_224>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha3_256 => pkcs1v15::VerifyingKey::<sha3::Sha3_256>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha3_384 => pkcs1v15::VerifyingKey::<sha3::Sha3_384>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Sha3_512 => pkcs1v15::VerifyingKey::<sha3::Sha3_512>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Ripemd160 => pkcs1v15::VerifyingKey::<ripemd::Ripemd160>::new(rsa_pub)
            .verify(message, &sig)
            .is_ok(),
        DigestAlgorithm::Shake256 => return Integrity::Unsupported.into(),
    };
    if !ok {
        return Integrity::Invalid.into();
    }
    valid_check(tbs, matched_alg, certificate)
}

/// Check an RSASSA-PSS signature against `certificate`'s public key with explicit
/// `hash_alg`, `mgf1_alg`, and `salt_len` parameters (RFC 4055 / RFC 8017 §9.1.2).
///
/// Supports arbitrary valid `salt_len` (including RFC 4055's default 20 bytes),
/// distinct `mgf1_alg != hash_alg`, SHA-1/SHA-2/SHA-3 digests, and RSA `1024..=8192` bits.
pub fn check_rsa_pss_with_params(
    certificate: &Certificate,
    hash_alg: DigestAlgorithm,
    mgf1_alg: DigestAlgorithm,
    salt_len: usize,
    message: &[u8],
    value: &[u8],
) -> SignatureCheck {
    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let is_rsa_key = spki.algorithm.oid == RSA_OID || spki.algorithm.oid == RSA_PSS_OID;
    if !is_rsa_key {
        return Integrity::Unsupported.into();
    }
    let Some(key_bytes) = spki.subject_public_key.as_bytes() else {
        return Integrity::Invalid.into();
    };
    if spki.algorithm.oid == RSA_PSS_OID {
        if let Some(params) = spki.algorithm.parameters.as_ref() {
            if !pss_spki_params_permit(params, hash_alg, mgf1_alg, salt_len) {
                return Integrity::Invalid.into();
            }
        }
    }

    let matched_alg = if hash_alg == mgf1_alg && salt_len == hash_alg.digest_len() {
        match hash_alg {
            DigestAlgorithm::Sha256 => Some(SignatureAlgorithm::RsaPssSha256),
            DigestAlgorithm::Sha384 => Some(SignatureAlgorithm::RsaPssSha384),
            DigestAlgorithm::Sha512 => Some(SignatureAlgorithm::RsaPssSha512),
            DigestAlgorithm::Sha3_256 => Some(SignatureAlgorithm::RsaPssSha3_256),
            DigestAlgorithm::Sha3_384 => Some(SignatureAlgorithm::RsaPssSha3_384),
            DigestAlgorithm::Sha3_512 => Some(SignatureAlgorithm::RsaPssSha3_512),
            _ => None,
        }
    } else {
        None
    };

    let Ok(rsa_pub) = RsaPublicKey::from_pkcs1_der(key_bytes) else {
        return Integrity::Invalid.into();
    };
    let bits = rsa_pub.size() * 8;
    if !(1024..=8192).contains(&bits) {
        return Integrity::Unsupported.into();
    }

    let ok = if hash_alg == mgf1_alg {
        let Ok(sig) = pss::Signature::try_from(value) else {
            return Integrity::Invalid.into();
        };
        match hash_alg {
            DigestAlgorithm::Sha1 => {
                pss::VerifyingKey::<sha1::Sha1>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha224 => {
                pss::VerifyingKey::<sha2::Sha224>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha256 => {
                pss::VerifyingKey::<sha2::Sha256>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha384 => {
                pss::VerifyingKey::<sha2::Sha384>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha512 => {
                pss::VerifyingKey::<sha2::Sha512>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha3_224 => {
                pss::VerifyingKey::<sha3::Sha3_224>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha3_256 => {
                pss::VerifyingKey::<sha3::Sha3_256>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha3_384 => {
                pss::VerifyingKey::<sha3::Sha3_384>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Sha3_512 => {
                pss::VerifyingKey::<sha3::Sha3_512>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Ripemd160 => {
                pss::VerifyingKey::<ripemd::Ripemd160>::new_with_salt_len(rsa_pub, salt_len)
                    .verify(message, &sig)
                    .is_ok()
            }
            DigestAlgorithm::Shake256 => return Integrity::Unsupported.into(),
        }
    } else {
        verify_rsa_pss_distinct_mgf1(&rsa_pub, hash_alg, mgf1_alg, salt_len, message, value)
    };
    if !ok {
        return Integrity::Invalid.into();
    }
    valid_check(tbs, matched_alg, certificate)
}

/// RFC 8017 §8.1.2 / §9.1.2 RSASSA-PSS verification when `mgf1_alg != hash_alg`.
fn verify_rsa_pss_distinct_mgf1(
    rsa_pub: &RsaPublicKey,
    hash_alg: DigestAlgorithm,
    mgf1_alg: DigestAlgorithm,
    salt_len: usize,
    message: &[u8],
    sig: &[u8],
) -> bool {
    use crypto_bigint::{
        modular::{BoxedMontyForm, BoxedMontyParams},
        BoxedUint, Odd,
    };

    let k = rsa_pub.size();
    if sig.len() != k {
        return false;
    }
    let n_bytes = rsa_pub.n().to_be_bytes();
    let e_bytes = rsa_pub.e().to_be_bytes();
    let bit_prec = ((n_bytes.len() * 8) as u32).next_multiple_of(64);
    let Ok(n_uint) = BoxedUint::from_be_slice(&n_bytes, bit_prec) else {
        return false;
    };
    let Ok(s_uint) = BoxedUint::from_be_slice(sig, bit_prec) else {
        return false;
    };
    if s_uint >= n_uint {
        return false;
    }
    let Ok(e_uint) = BoxedUint::from_be_slice(&e_bytes, bit_prec) else {
        return false;
    };
    let Some(odd_n) = Odd::new(n_uint).into_option() else {
        return false;
    };
    let params = BoxedMontyParams::new(odd_n);
    let m_uint = BoxedMontyForm::new(s_uint, &params).pow(&e_uint).retrieve();
    let m_be = m_uint.to_be_bytes();
    let mod_bits = rsa_pub.n().bit_width() as usize;
    let em_bits = mod_bits.saturating_sub(1);
    let em_len = em_bits.div_ceil(8);
    if m_be.len() < em_len {
        return false;
    }
    let em = &m_be[m_be.len() - em_len..];

    let h_len = hash_alg.digest_len();
    if em_len < h_len + salt_len + 2 || em[em_len - 1] != 0xbc {
        return false;
    }
    let db_len = em_len - h_len - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + h_len];

    let top_zero_bits = 8 * em_len - em_bits;
    if top_zero_bits > 0 && (masked_db[0] >> (8 - top_zero_bits)) != 0 {
        return false;
    }

    let db_mask = mgf1(mgf1_alg, h, db_len);
    let mut db: Vec<u8> = masked_db
        .iter()
        .zip(db_mask.iter())
        .map(|(a, b)| a ^ b)
        .collect();
    if top_zero_bits > 0 {
        db[0] &= 0xffu8 >> top_zero_bits;
    }

    let ps_len = em_len - h_len - salt_len - 2;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 0x01 {
        return false;
    }
    let salt = &db[ps_len + 1..];
    let m_hash = hash_alg.digest(message);
    let zeros = [0u8; 8];
    let h_prime = hash_alg.digest_slices(&[&zeros, &m_hash, salt]);
    h_prime.as_slice() == h
}

fn mgf1(alg: DigestAlgorithm, seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len + alg.digest_len());
    let mut counter: u32 = 0;
    while out.len() < out_len {
        let c = counter.to_be_bytes();
        out.extend_from_slice(&alg.digest_slices(&[seed, &c]));
        counter = counter.wrapping_add(1);
    }
    out.truncate(out_len);
    out
}

/// Check an ECDSA signature against `certificate`'s public key using any supported
/// curve (`P-256`, `P-384`, `P-521`, `brainpoolP256r1`, `brainpoolP384r1`,
/// `brainpoolP512r1`) and any supported [`DigestAlgorithm`], in either ASN.1 DER
/// (`fixed_ecdsa = false`) or fixed `r || s` / BSI TR-03111 `PLAIN-ECDSA`
/// (`fixed_ecdsa = true`) encoding.
pub fn check_ecdsa_with_digest(
    certificate: &Certificate,
    digest: DigestAlgorithm,
    message: &[u8],
    value: &[u8],
    fixed_ecdsa: bool,
) -> SignatureCheck {
    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let Some(key) = spki.subject_public_key.as_bytes() else {
        return Integrity::Invalid.into();
    };
    if spki.algorithm.oid != EC_OID {
        return Integrity::Unsupported.into();
    }
    let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|v| v.decode_as::<ObjectIdentifier>().ok())
    else {
        return Integrity::Unsupported.into();
    };

    let matched_alg = match (curve, digest) {
        (c, DigestAlgorithm::Sha1) if c == P256_OID => Some(SignatureAlgorithm::EcdsaP256Sha1),
        (c, DigestAlgorithm::Sha256) if c == P256_OID => Some(SignatureAlgorithm::EcdsaP256Sha256),
        (c, DigestAlgorithm::Sha3_256) if c == P256_OID => {
            Some(SignatureAlgorithm::EcdsaP256Sha3_256)
        }
        (c, DigestAlgorithm::Sha384) if c == P384_OID => Some(SignatureAlgorithm::EcdsaP384Sha384),
        (c, DigestAlgorithm::Sha3_384) if c == P384_OID => {
            Some(SignatureAlgorithm::EcdsaP384Sha3_384)
        }
        (c, DigestAlgorithm::Sha512) if c == P521_OID => Some(SignatureAlgorithm::EcdsaP521Sha512),
        (c, DigestAlgorithm::Sha3_512) if c == P521_OID => {
            Some(SignatureAlgorithm::EcdsaP521Sha3_512)
        }
        (c, DigestAlgorithm::Sha256) if c == BRAINPOOL_P256R1_OID => {
            Some(SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256)
        }
        (c, DigestAlgorithm::Sha384) if c == BRAINPOOL_P384R1_OID => {
            Some(SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384)
        }
        (c, DigestAlgorithm::Sha512) if c == BRAINPOOL_P512R1_OID => {
            Some(SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512)
        }
        _ => None,
    };

    let prehash = digest.digest(message);
    let ok = if curve == P256_OID {
        verify_p256_prehash(key, &prehash, value, fixed_ecdsa)
    } else if curve == P384_OID {
        verify_p384_prehash(key, &prehash, value, fixed_ecdsa)
    } else if curve == P521_OID {
        verify_p521_prehash(key, &prehash, value, fixed_ecdsa)
    } else if curve == BRAINPOOL_P256R1_OID {
        #[cfg(feature = "brainpool")]
        {
            verify_bp256_prehash(key, &prehash, value, fixed_ecdsa)
        }
        #[cfg(not(feature = "brainpool"))]
        {
            return Integrity::Unsupported.into();
        }
    } else if curve == BRAINPOOL_P384R1_OID {
        #[cfg(feature = "brainpool")]
        {
            verify_bp384_prehash(key, &prehash, value, fixed_ecdsa)
        }
        #[cfg(not(feature = "brainpool"))]
        {
            return Integrity::Unsupported.into();
        }
    } else if curve == BRAINPOOL_P512R1_OID {
        #[cfg(feature = "brainpool")]
        {
            crate::brainpool512::verify_prehash(key, &prehash, value, fixed_ecdsa)
        }
        #[cfg(not(feature = "brainpool"))]
        {
            return Integrity::Unsupported.into();
        }
    } else {
        return Integrity::Unsupported.into();
    };
    if !ok {
        return Integrity::Invalid.into();
    }
    valid_check(tbs, matched_alg, certificate)
}

/// Check a FIPS 186-4 DSA signature against `certificate`'s public key.
#[cfg(feature = "legacy-crypto")]
pub fn check_dsa_with_digest(
    certificate: &Certificate,
    digest: DigestAlgorithm,
    message: &[u8],
    value: &[u8],
) -> SignatureCheck {
    use dsa::pkcs8::DecodePublicKey;

    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    if spki.algorithm.oid != DSA_OID {
        return Integrity::Unsupported.into();
    }
    let Ok(spki_der) = spki.to_der() else {
        return Integrity::Invalid.into();
    };
    let Ok(vk) = dsa::VerifyingKey::from_public_key_der(&spki_der) else {
        return Integrity::Invalid.into();
    };
    let Ok(sig) = dsa::Signature::try_from(value) else {
        return Integrity::Invalid.into();
    };
    let prehash = digest.digest(message);
    if vk.verify_prehash(&prehash, &sig).is_err() {
        return Integrity::Invalid.into();
    }
    let matched_alg = match digest {
        DigestAlgorithm::Sha1 => Some(SignatureAlgorithm::DsaSha1),
        DigestAlgorithm::Sha256 => Some(SignatureAlgorithm::DsaSha256),
        _ => None,
    };
    valid_check(tbs, matched_alg, certificate)
}

/// Check a FIPS 186-4 DSA signature against `certificate`'s public key (requires `legacy-crypto`).
#[cfg(not(feature = "legacy-crypto"))]
pub fn check_dsa_with_digest(
    _certificate: &Certificate,
    _digest: DigestAlgorithm,
    _message: &[u8],
    _value: &[u8],
) -> SignatureCheck {
    Integrity::Unsupported.into()
}

fn verify_ed25519(key_bytes: &[u8], message: &[u8], value: &[u8]) -> bool {
    let Ok(arr): Result<&[u8; 32], _> = key_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(arr) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::try_from(value) else {
        return false;
    };
    vk.verify_strict(message, &sig).is_ok()
}

#[cfg(feature = "ed448")]
fn verify_ed448(key_bytes: &[u8], message: &[u8], value: &[u8]) -> bool {
    let Ok(arr): Result<&[u8; 57], _> = key_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = ed448_goldilocks_plus::VerifyingKey::from_bytes(arr) else {
        return false;
    };
    let Ok(sig) = ed448_goldilocks_plus::Signature::try_from(value) else {
        return false;
    };
    vk.verify_raw(&sig, message).is_ok()
}

fn verify_p256_prehash(key_bytes: &[u8], prehash: &[u8], value: &[u8], fixed_ecdsa: bool) -> bool {
    use p256::ecdsa::{Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_sec1_bytes(key_bytes) else {
        return false;
    };
    let sig = if fixed_ecdsa {
        Signature::from_slice(value)
    } else {
        Signature::from_der(value)
    };
    sig.is_ok_and(|s| vk.verify_prehash(prehash, &s).is_ok())
}

fn verify_p384_prehash(key_bytes: &[u8], prehash: &[u8], value: &[u8], fixed_ecdsa: bool) -> bool {
    use p384::ecdsa::{Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_sec1_bytes(key_bytes) else {
        return false;
    };
    let sig = if fixed_ecdsa {
        Signature::from_slice(value)
    } else {
        Signature::from_der(value)
    };
    sig.is_ok_and(|s| vk.verify_prehash(prehash, &s).is_ok())
}

fn verify_p521_prehash(key_bytes: &[u8], prehash: &[u8], value: &[u8], fixed_ecdsa: bool) -> bool {
    use p521::ecdsa::{Signature, VerifyingKey};
    let Ok(vk) = VerifyingKey::from_sec1_bytes(key_bytes) else {
        return false;
    };
    let sig = if fixed_ecdsa {
        Signature::from_slice(value)
    } else {
        Signature::from_der(value)
    };
    sig.is_ok_and(|s| vk.verify_prehash(prehash, &s).is_ok())
}

#[cfg(feature = "brainpool")]
fn verify_bp256_prehash(key_bytes: &[u8], prehash: &[u8], value: &[u8], fixed_ecdsa: bool) -> bool {
    use bp256::r1::{ecdsa::Signature, BrainpoolP256r1};
    let Ok(vk) = ecdsa::VerifyingKey::<BrainpoolP256r1>::from_sec1_bytes(key_bytes) else {
        return false;
    };
    let sig = if fixed_ecdsa {
        Signature::from_slice(value)
    } else {
        Signature::from_der(value)
    };
    sig.is_ok_and(|s| vk.verify_prehash(prehash, &s).is_ok())
}

#[cfg(feature = "brainpool")]
fn verify_bp384_prehash(key_bytes: &[u8], prehash: &[u8], value: &[u8], fixed_ecdsa: bool) -> bool {
    use bp384::r1::{ecdsa::Signature, BrainpoolP384r1};
    let Ok(vk) = ecdsa::VerifyingKey::<BrainpoolP384r1>::from_sec1_bytes(key_bytes) else {
        return false;
    };
    let sig = if fixed_ecdsa {
        Signature::from_slice(value)
    } else {
        Signature::from_der(value)
    };
    sig.is_ok_and(|s| vk.verify_prehash(prehash, &s).is_ok())
}

fn digest_to_oid(alg: DigestAlgorithm) -> Option<ObjectIdentifier> {
    match alg {
        DigestAlgorithm::Sha1 => Some(SHA1_OID),
        DigestAlgorithm::Sha224 => Some(SHA224_OID),
        DigestAlgorithm::Sha256 => Some(SHA256_OID),
        DigestAlgorithm::Sha384 => Some(SHA384_OID),
        DigestAlgorithm::Sha512 => Some(SHA512_OID),
        DigestAlgorithm::Sha3_224 => Some(SHA3_224_OID),
        DigestAlgorithm::Sha3_256 => Some(SHA3_256_OID),
        DigestAlgorithm::Sha3_384 => Some(SHA3_384_OID),
        DigestAlgorithm::Sha3_512 => Some(SHA3_512_OID),
        DigestAlgorithm::Shake256 | DigestAlgorithm::Ripemd160 => None,
    }
}

/// Verify RFC 4055 §3.1/§3.3 `RSASSA-PSS-params` present on an `id-RSASSA-PSS` SPKI.
fn pss_spki_params_permit(
    params: &der::Any,
    hash_alg: DigestAlgorithm,
    mgf1_alg: DigestAlgorithm,
    salt_len: usize,
) -> bool {
    let (Some(expected_hash), Some(expected_mgf1)) =
        (digest_to_oid(hash_alg), digest_to_oid(mgf1_alg))
    else {
        return false;
    };
    if params.tag() != Tag::Sequence {
        return false;
    }
    let Ok(mut reader) = SliceReader::new(params.value()) else {
        return false;
    };
    let mut hash_oid: ObjectIdentifier = SHA1_OID; // RFC 4055 §3.1 default
    let mut mgf1_hash_oid: ObjectIdentifier = SHA1_OID;
    let mut min_salt_len: usize = 20;
    let mut trailer: u8 = 1;
    while !reader.is_finished() {
        let Ok(field) = der::Any::decode(&mut reader) else {
            return false;
        };
        match field.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                let Ok(alg) = AlgorithmIdentifierOwned::from_der(field.value()) else {
                    return false;
                };
                if alg.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                    return false;
                }
                hash_oid = alg.oid;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                let Ok(mgf) = AlgorithmIdentifierOwned::from_der(field.value()) else {
                    return false;
                };
                if mgf.oid != MGF1_OID {
                    return false;
                }
                let Some(mgf_param) = mgf.parameters.as_ref() else {
                    return false;
                };
                let Ok(inner) = mgf_param.decode_as::<AlgorithmIdentifierOwned>() else {
                    return false;
                };
                if inner.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                    return false;
                }
                mgf1_hash_oid = inner.oid;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 2 => {
                let Ok(val) = u32::from_der(field.value()) else {
                    return false;
                };
                min_salt_len = val as usize;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 3 => {
                let Ok(val) = u8::from_der(field.value()) else {
                    return false;
                };
                trailer = val;
            }
            _ => return false,
        }
    }
    hash_oid == expected_hash
        && mgf1_hash_oid == expected_mgf1
        && salt_len >= min_salt_len
        && trailer == 1
}

fn valid_check(
    tbs: &x509_cert::TbsCertificate,
    algorithm: Option<SignatureAlgorithm>,
    certificate: &Certificate,
) -> SignatureCheck {
    SignatureCheck {
        subject: Some(tbs.subject.to_string()),
        issuer: Some(tbs.issuer.to_string()),
        status: Integrity::Valid,
        algorithm,
        claimed_signing_time: None,
        policy: None,
        claimed_roles: Vec::new(),
        production_place: None,
        is_countersignature: false,
        is_document_timestamp: false,
        timestamp: None,
        certificate_der: certificate.to_der().ok(),
    }
}
