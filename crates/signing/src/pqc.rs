//! Pure-Rust Post-Quantum Cryptography (PQC) primitives for NIST FIPS 204 (ML-DSA)
//! and NIST FIPS 205 (SLH-DSA), following RFC 9881, RFC 9882, RFC 9909, and RFC 9964.

use crate::SignatureAlgorithm;
use der::asn1::ObjectIdentifier;

/// NIST CSOR OID for ML-DSA-44 (`2.16.840.1.101.3.4.3.17`, RFC 9881).
pub const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
/// NIST CSOR OID for ML-DSA-65 (`2.16.840.1.101.3.4.3.18`, RFC 9881).
pub const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// NIST CSOR OID for ML-DSA-87 (`2.16.840.1.101.3.4.3.19`, RFC 9881).
pub const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// NIST CSOR OID for SLH-DSA-SHA2-128s (`2.16.840.1.101.3.4.3.20`, RFC 9909).
pub const OID_SLH_DSA_SHA2_128S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.20");
/// NIST CSOR OID for SLH-DSA-SHA2-128f (`2.16.840.1.101.3.4.3.21`, RFC 9909).
pub const OID_SLH_DSA_SHA2_128F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.21");
/// NIST CSOR OID for SLH-DSA-SHA2-192s (`2.16.840.1.101.3.4.3.22`, RFC 9909).
pub const OID_SLH_DSA_SHA2_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.22");
/// NIST CSOR OID for SLH-DSA-SHA2-192f (`2.16.840.1.101.3.4.3.23`, RFC 9909).
pub const OID_SLH_DSA_SHA2_192F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.23");
/// NIST CSOR OID for SLH-DSA-SHA2-256s (`2.16.840.1.101.3.4.3.24`, RFC 9909).
pub const OID_SLH_DSA_SHA2_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.24");
/// NIST CSOR OID for SLH-DSA-SHA2-256f (`2.16.840.1.101.3.4.3.25`, RFC 9909).
pub const OID_SLH_DSA_SHA2_256F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.25");
/// NIST CSOR OID for SLH-DSA-SHAKE-128s (`2.16.840.1.101.3.4.3.26`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_128S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.26");
/// NIST CSOR OID for SLH-DSA-SHAKE-128f (`2.16.840.1.101.3.4.3.27`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_128F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.27");
/// NIST CSOR OID for SLH-DSA-SHAKE-192s (`2.16.840.1.101.3.4.3.28`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_192S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.28");
/// NIST CSOR OID for SLH-DSA-SHAKE-192f (`2.16.840.1.101.3.4.3.29`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_192F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.29");
/// NIST CSOR OID for SLH-DSA-SHAKE-256s (`2.16.840.1.101.3.4.3.30`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_256S: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.30");
/// NIST CSOR OID for SLH-DSA-SHAKE-256f (`2.16.840.1.101.3.4.3.31`, RFC 9909).
pub const OID_SLH_DSA_SHAKE_256F: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.31");

/// Map a post-quantum [`SignatureAlgorithm`] to its NIST CSOR X.509/CMS OID.
pub fn pqc_oid(algorithm: SignatureAlgorithm) -> Option<ObjectIdentifier> {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => Some(OID_ML_DSA_44),
        SignatureAlgorithm::MlDsa65 => Some(OID_ML_DSA_65),
        SignatureAlgorithm::MlDsa87 => Some(OID_ML_DSA_87),
        SignatureAlgorithm::SlhDsaSha2_128s => Some(OID_SLH_DSA_SHA2_128S),
        SignatureAlgorithm::SlhDsaSha2_128f => Some(OID_SLH_DSA_SHA2_128F),
        SignatureAlgorithm::SlhDsaSha2_192s => Some(OID_SLH_DSA_SHA2_192S),
        SignatureAlgorithm::SlhDsaSha2_192f => Some(OID_SLH_DSA_SHA2_192F),
        SignatureAlgorithm::SlhDsaSha2_256s => Some(OID_SLH_DSA_SHA2_256S),
        SignatureAlgorithm::SlhDsaSha2_256f => Some(OID_SLH_DSA_SHA2_256F),
        SignatureAlgorithm::SlhDsaShake128s => Some(OID_SLH_DSA_SHAKE_128S),
        SignatureAlgorithm::SlhDsaShake128f => Some(OID_SLH_DSA_SHAKE_128F),
        SignatureAlgorithm::SlhDsaShake192s => Some(OID_SLH_DSA_SHAKE_192S),
        SignatureAlgorithm::SlhDsaShake192f => Some(OID_SLH_DSA_SHAKE_192F),
        SignatureAlgorithm::SlhDsaShake256s => Some(OID_SLH_DSA_SHAKE_256S),
        SignatureAlgorithm::SlhDsaShake256f => Some(OID_SLH_DSA_SHAKE_256F),
        _ => None,
    }
}

/// Map a NIST CSOR X.509/CMS OID to its post-quantum [`SignatureAlgorithm`].
pub fn pqc_algorithm_from_oid(oid: ObjectIdentifier) -> Option<SignatureAlgorithm> {
    match oid {
        OID_ML_DSA_44 => Some(SignatureAlgorithm::MlDsa44),
        OID_ML_DSA_65 => Some(SignatureAlgorithm::MlDsa65),
        OID_ML_DSA_87 => Some(SignatureAlgorithm::MlDsa87),
        OID_SLH_DSA_SHA2_128S => Some(SignatureAlgorithm::SlhDsaSha2_128s),
        OID_SLH_DSA_SHA2_128F => Some(SignatureAlgorithm::SlhDsaSha2_128f),
        OID_SLH_DSA_SHA2_192S => Some(SignatureAlgorithm::SlhDsaSha2_192s),
        OID_SLH_DSA_SHA2_192F => Some(SignatureAlgorithm::SlhDsaSha2_192f),
        OID_SLH_DSA_SHA2_256S => Some(SignatureAlgorithm::SlhDsaSha2_256s),
        OID_SLH_DSA_SHA2_256F => Some(SignatureAlgorithm::SlhDsaSha2_256f),
        OID_SLH_DSA_SHAKE_128S => Some(SignatureAlgorithm::SlhDsaShake128s),
        OID_SLH_DSA_SHAKE_128F => Some(SignatureAlgorithm::SlhDsaShake128f),
        OID_SLH_DSA_SHAKE_192S => Some(SignatureAlgorithm::SlhDsaShake192s),
        OID_SLH_DSA_SHAKE_192F => Some(SignatureAlgorithm::SlhDsaShake192f),
        OID_SLH_DSA_SHAKE_256S => Some(SignatureAlgorithm::SlhDsaShake256s),
        OID_SLH_DSA_SHAKE_256F => Some(SignatureAlgorithm::SlhDsaShake256f),
        _ => None,
    }
}

/// Verify a pure ML-DSA (FIPS 204) or pure SLH-DSA (FIPS 205) signature directly over raw
/// `message` bytes (empty context string per RFC 9881 / RFC 9882 / RFC 9909 / RFC 9964).
#[cfg(all(feature = "verify-core", feature = "pqc"))]
pub(crate) fn verify_pqc_raw(
    algorithm: SignatureAlgorithm,
    public_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> bool {
    use signature::Verifier;

    fn verify_mldsa<P: ml_dsa::MlDsaParams>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let Ok(evk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk) else {
            return false;
        };
        let vk = ml_dsa::VerifyingKey::<P>::decode(&evk);
        let Ok(sig) = ml_dsa::Signature::<P>::try_from(sig) else {
            return false;
        };
        vk.verify(msg, &sig).is_ok()
    }

    fn verify_slhdsa<P: slh_dsa::ParameterSet>(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(pk) else {
            return false;
        };
        let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else {
            return false;
        };
        vk.verify(msg, &sig).is_ok()
    }

    match algorithm {
        SignatureAlgorithm::MlDsa44 => {
            verify_mldsa::<ml_dsa::MlDsa44>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::MlDsa65 => {
            verify_mldsa::<ml_dsa::MlDsa65>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::MlDsa87 => {
            verify_mldsa::<ml_dsa::MlDsa87>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaSha2_128s => {
            verify_slhdsa::<slh_dsa::Sha2_128s>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaSha2_128f => {
            verify_slhdsa::<slh_dsa::Sha2_128f>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaSha2_192s => {
            verify_slhdsa::<slh_dsa::Sha2_192s>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaSha2_192f => {
            verify_slhdsa::<slh_dsa::Sha2_192f>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaSha2_256s => {
            verify_slhdsa::<slh_dsa::Sha2_256s>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaSha2_256f => {
            verify_slhdsa::<slh_dsa::Sha2_256f>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaShake128s => {
            verify_slhdsa::<slh_dsa::Shake128s>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaShake128f => {
            verify_slhdsa::<slh_dsa::Shake128f>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaShake192s => {
            verify_slhdsa::<slh_dsa::Shake192s>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaShake192f => {
            verify_slhdsa::<slh_dsa::Shake192f>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaShake256s => {
            verify_slhdsa::<slh_dsa::Shake256s>(public_key_bytes, message, signature_bytes)
        }
        SignatureAlgorithm::SlhDsaShake256f => {
            verify_slhdsa::<slh_dsa::Shake256f>(public_key_bytes, message, signature_bytes)
        }
        _ => false,
    }
}

/// Boxed post-quantum software signing key material for [`crate::software_key::SoftwareKey`].
#[cfg(all(feature = "software-key-core", feature = "pqc"))]
pub(crate) enum PqcKeyMaterial {
    MlDsa44(Box<ml_dsa::SigningKey<ml_dsa::MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<ml_dsa::MlDsa87>>),
    SlhDsaSha2_128s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
    SlhDsaSha2_128f(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128f>>),
    SlhDsaSha2_192s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_192s>>),
    SlhDsaSha2_192f(Box<slh_dsa::SigningKey<slh_dsa::Sha2_192f>>),
    SlhDsaSha2_256s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256s>>),
    SlhDsaSha2_256f(Box<slh_dsa::SigningKey<slh_dsa::Sha2_256f>>),
    SlhDsaShake128s(Box<slh_dsa::SigningKey<slh_dsa::Shake128s>>),
    SlhDsaShake128f(Box<slh_dsa::SigningKey<slh_dsa::Shake128f>>),
    SlhDsaShake192s(Box<slh_dsa::SigningKey<slh_dsa::Shake192s>>),
    SlhDsaShake192f(Box<slh_dsa::SigningKey<slh_dsa::Shake192f>>),
    SlhDsaShake256s(Box<slh_dsa::SigningKey<slh_dsa::Shake256s>>),
    SlhDsaShake256f(Box<slh_dsa::SigningKey<slh_dsa::Shake256f>>),
}

#[cfg(all(feature = "software-key-core", feature = "pqc"))]
impl PqcKeyMaterial {
    /// Load a FIPS 204 ML-DSA or FIPS 205 SLH-DSA PKCS#8 private key and confirm it matches
    /// the leaf certificate's SPKI OID and raw public key bytes.
    pub(crate) fn from_pkcs8(
        algorithm: SignatureAlgorithm,
        pkcs8_der: &[u8],
        cert_spki_oid: ObjectIdentifier,
        cert_pubkey_bytes: &[u8],
    ) -> Result<Self, crate::software_key::SoftwareKeyError> {
        use crate::software_key::SoftwareKeyError;
        use pkcs8::DecodePrivateKey;

        let expected_oid = pqc_oid(algorithm).ok_or(SoftwareKeyError::UnsupportedKey)?;
        if cert_spki_oid != expected_oid {
            return Err(SoftwareKeyError::KeyMismatch);
        }

        fn load_mldsa<P: ml_dsa::MlDsaParams>(
            der: &[u8],
            cert_pk: &[u8],
        ) -> Result<Box<ml_dsa::SigningKey<P>>, SoftwareKeyError>
        where
            ml_dsa::SigningKey<P>: DecodePrivateKey,
        {
            use signature::Keypair;
            let sk = ml_dsa::SigningKey::<P>::from_pkcs8_der(der)
                .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            if sk.verifying_key().encode().as_slice() != cert_pk {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            Ok(Box::new(sk))
        }

        fn load_slhdsa<P: slh_dsa::ParameterSet>(
            der: &[u8],
            cert_pk: &[u8],
        ) -> Result<Box<slh_dsa::SigningKey<P>>, SoftwareKeyError>
        where
            slh_dsa::SigningKey<P>: DecodePrivateKey,
        {
            let sk = slh_dsa::SigningKey::<P>::from_pkcs8_der(der)
                .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            if sk.as_ref().to_bytes().as_slice() != cert_pk {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            Ok(Box::new(sk))
        }

        match algorithm {
            SignatureAlgorithm::MlDsa44 => Ok(Self::MlDsa44(load_mldsa::<ml_dsa::MlDsa44>(
                pkcs8_der,
                cert_pubkey_bytes,
            )?)),
            SignatureAlgorithm::MlDsa65 => Ok(Self::MlDsa65(load_mldsa::<ml_dsa::MlDsa65>(
                pkcs8_der,
                cert_pubkey_bytes,
            )?)),
            SignatureAlgorithm::MlDsa87 => Ok(Self::MlDsa87(load_mldsa::<ml_dsa::MlDsa87>(
                pkcs8_der,
                cert_pubkey_bytes,
            )?)),
            SignatureAlgorithm::SlhDsaSha2_128s => {
                Ok(Self::SlhDsaSha2_128s(load_slhdsa::<slh_dsa::Sha2_128s>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaSha2_128f => {
                Ok(Self::SlhDsaSha2_128f(load_slhdsa::<slh_dsa::Sha2_128f>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaSha2_192s => {
                Ok(Self::SlhDsaSha2_192s(load_slhdsa::<slh_dsa::Sha2_192s>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaSha2_192f => {
                Ok(Self::SlhDsaSha2_192f(load_slhdsa::<slh_dsa::Sha2_192f>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaSha2_256s => {
                Ok(Self::SlhDsaSha2_256s(load_slhdsa::<slh_dsa::Sha2_256s>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaSha2_256f => {
                Ok(Self::SlhDsaSha2_256f(load_slhdsa::<slh_dsa::Sha2_256f>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaShake128s => {
                Ok(Self::SlhDsaShake128s(load_slhdsa::<slh_dsa::Shake128s>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaShake128f => {
                Ok(Self::SlhDsaShake128f(load_slhdsa::<slh_dsa::Shake128f>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaShake192s => {
                Ok(Self::SlhDsaShake192s(load_slhdsa::<slh_dsa::Shake192s>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaShake192f => {
                Ok(Self::SlhDsaShake192f(load_slhdsa::<slh_dsa::Shake192f>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaShake256s => {
                Ok(Self::SlhDsaShake256s(load_slhdsa::<slh_dsa::Shake256s>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            SignatureAlgorithm::SlhDsaShake256f => {
                Ok(Self::SlhDsaShake256f(load_slhdsa::<slh_dsa::Shake256f>(
                    pkcs8_der,
                    cert_pubkey_bytes,
                )?))
            }
            _ => Err(SoftwareKeyError::UnsupportedKey),
        }
    }

    pub(crate) fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            Self::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
            Self::SlhDsaSha2_128s(_) => SignatureAlgorithm::SlhDsaSha2_128s,
            Self::SlhDsaSha2_128f(_) => SignatureAlgorithm::SlhDsaSha2_128f,
            Self::SlhDsaSha2_192s(_) => SignatureAlgorithm::SlhDsaSha2_192s,
            Self::SlhDsaSha2_192f(_) => SignatureAlgorithm::SlhDsaSha2_192f,
            Self::SlhDsaSha2_256s(_) => SignatureAlgorithm::SlhDsaSha2_256s,
            Self::SlhDsaSha2_256f(_) => SignatureAlgorithm::SlhDsaSha2_256f,
            Self::SlhDsaShake128s(_) => SignatureAlgorithm::SlhDsaShake128s,
            Self::SlhDsaShake128f(_) => SignatureAlgorithm::SlhDsaShake128f,
            Self::SlhDsaShake192s(_) => SignatureAlgorithm::SlhDsaShake192s,
            Self::SlhDsaShake192f(_) => SignatureAlgorithm::SlhDsaShake192f,
            Self::SlhDsaShake256s(_) => SignatureAlgorithm::SlhDsaShake256s,
            Self::SlhDsaShake256f(_) => SignatureAlgorithm::SlhDsaShake256f,
        }
    }

    /// Sign `message` directly with pure ML-DSA or SLH-DSA (empty context string).
    pub(crate) fn sign_message(&self, message: &[u8]) -> Vec<u8> {
        use signature::Signer;

        match self {
            Self::MlDsa44(k) => k.sign(message).encode().to_vec(),
            Self::MlDsa65(k) => k.sign(message).encode().to_vec(),
            Self::MlDsa87(k) => k.sign(message).encode().to_vec(),
            Self::SlhDsaSha2_128s(k) => k.sign(message).to_vec(),
            Self::SlhDsaSha2_128f(k) => k.sign(message).to_vec(),
            Self::SlhDsaSha2_192s(k) => k.sign(message).to_vec(),
            Self::SlhDsaSha2_192f(k) => k.sign(message).to_vec(),
            Self::SlhDsaSha2_256s(k) => k.sign(message).to_vec(),
            Self::SlhDsaSha2_256f(k) => k.sign(message).to_vec(),
            Self::SlhDsaShake128s(k) => k.sign(message).to_vec(),
            Self::SlhDsaShake128f(k) => k.sign(message).to_vec(),
            Self::SlhDsaShake192s(k) => k.sign(message).to_vec(),
            Self::SlhDsaShake192f(k) => k.sign(message).to_vec(),
            Self::SlhDsaShake256s(k) => k.sign(message).to_vec(),
            Self::SlhDsaShake256f(k) => k.sign(message).to_vec(),
        }
    }
}
