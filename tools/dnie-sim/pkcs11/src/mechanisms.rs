//! PKCS#11 mechanism mapping (`CK_MECHANISM` -> [`dnie_sim_core::SignMechanism`]) and
//! `C_GetMechanismList` / `C_GetMechanismInfo` metadata.

use cryptoki_sys::{
    CKF_DECRYPT, CKF_SIGN, CKF_VERIFY, CKG_MGF1_SHA256, CKG_MGF1_SHA384, CKG_MGF1_SHA512,
    CKM_ECDSA, CKM_ECDSA_SHA256, CKM_ECDSA_SHA384, CKM_ECDSA_SHA512, CKM_RSA_PKCS,
    CKM_RSA_PKCS_PSS, CKM_SHA1_RSA_PKCS, CKM_SHA256, CKM_SHA256_RSA_PKCS, CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384, CKM_SHA384_RSA_PKCS, CKM_SHA384_RSA_PKCS_PSS, CKM_SHA512, CKM_SHA512_RSA_PKCS,
    CKM_SHA512_RSA_PKCS_PSS, CKR_MECHANISM_INVALID, CKR_MECHANISM_PARAM_INVALID, CK_MECHANISM,
    CK_MECHANISM_INFO, CK_MECHANISM_TYPE, CK_RSA_PKCS_PSS_PARAMS, CK_RV,
};
use dnie_sim_core::{state::PublicKeyDetails, DigestKind, KeySlot, SignMechanism, VirtualCard};

/// Mechanisms advertised for RSA-backed DNIe cards.
pub(crate) const RSA_MECHANISMS: &[CK_MECHANISM_TYPE] = &[
    CKM_RSA_PKCS,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS,
];

/// Mechanisms advertised for RSA-backed DNIe cards with opt-in legacy SHA-1 enabled.
pub(crate) const RSA_MECHANISMS_WITH_SHA1: &[CK_MECHANISM_TYPE] = &[
    CKM_RSA_PKCS,
    CKM_SHA1_RSA_PKCS,
    CKM_SHA256_RSA_PKCS,
    CKM_SHA384_RSA_PKCS,
    CKM_SHA512_RSA_PKCS,
    CKM_RSA_PKCS_PSS,
    CKM_SHA256_RSA_PKCS_PSS,
    CKM_SHA384_RSA_PKCS_PSS,
    CKM_SHA512_RSA_PKCS_PSS,
];

/// Mechanisms advertised for ECDSA-backed DNIe 4.0 cards.
pub(crate) const EC_MECHANISMS: &[CK_MECHANISM_TYPE] = &[
    CKM_ECDSA,
    CKM_ECDSA_SHA256,
    CKM_ECDSA_SHA384,
    CKM_ECDSA_SHA512,
];

pub(crate) fn supported_mechanisms(card: &VirtualCard) -> &'static [CK_MECHANISM_TYPE] {
    match card.public_key_details(KeySlot::Signature) {
        Ok(PublicKeyDetails::Ec { .. }) => EC_MECHANISMS,
        _ if card.config().allow_legacy_sha1 => RSA_MECHANISMS_WITH_SHA1,
        _ => RSA_MECHANISMS,
    }
}

pub(crate) fn mechanism_info(
    card: &VirtualCard,
    mech: CK_MECHANISM_TYPE,
) -> Option<CK_MECHANISM_INFO> {
    if RSA_MECHANISMS_WITH_SHA1.contains(&mech) {
        let mut flags = CKF_SIGN | CKF_VERIFY;
        if mech == CKM_RSA_PKCS && card.config().auth_key_decrypt {
            flags |= CKF_DECRYPT;
        }
        Some(CK_MECHANISM_INFO {
            ulMinKeySize: 2048,
            ulMaxKeySize: 4096,
            flags,
        })
    } else if EC_MECHANISMS.contains(&mech) {
        Some(CK_MECHANISM_INFO {
            ulMinKeySize: 256,
            ulMaxKeySize: 384,
            flags: CKF_SIGN | CKF_VERIFY,
        })
    } else {
        None
    }
}

/// Convert a raw PKCS#11 `CK_MECHANISM` pointer into [`SignMechanism`].
///
/// # Safety
/// `mech` must be a valid non-null pointer to `CK_MECHANISM`; if `pParameter` is non-null,
/// it must be readable for `ulParameterLen` bytes.
pub(crate) unsafe fn parse_mechanism(mech: *const CK_MECHANISM) -> Result<SignMechanism, CK_RV> {
    if mech.is_null() {
        return Err(CKR_MECHANISM_INVALID);
    }
    // SAFETY: Caller verified non-null `CK_MECHANISM`.
    let m = unsafe { &*mech };
    match m.mechanism {
        CKM_RSA_PKCS => Ok(SignMechanism::RsaPkcsRawDigestInfo),
        CKM_SHA1_RSA_PKCS => Ok(SignMechanism::RsaPkcsSha1),
        CKM_SHA256_RSA_PKCS => Ok(SignMechanism::RsaPkcsSha256),
        CKM_SHA384_RSA_PKCS => Ok(SignMechanism::RsaPkcsSha384),
        CKM_SHA512_RSA_PKCS => Ok(SignMechanism::RsaPkcsSha512),
        CKM_RSA_PKCS_PSS => {
            let (digest, salt_len) = unsafe { parse_pss_params(m, None)? };
            Ok(SignMechanism::RsaPssRawHash { digest, salt_len })
        }
        CKM_SHA256_RSA_PKCS_PSS => {
            let (digest, salt_len) = unsafe { parse_pss_params(m, Some(DigestKind::Sha256))? };
            Ok(SignMechanism::RsaPssMessage { digest, salt_len })
        }
        CKM_SHA384_RSA_PKCS_PSS => {
            let (digest, salt_len) = unsafe { parse_pss_params(m, Some(DigestKind::Sha384))? };
            Ok(SignMechanism::RsaPssMessage { digest, salt_len })
        }
        CKM_SHA512_RSA_PKCS_PSS => {
            let (digest, salt_len) = unsafe { parse_pss_params(m, Some(DigestKind::Sha512))? };
            Ok(SignMechanism::RsaPssMessage { digest, salt_len })
        }
        CKM_ECDSA => Ok(SignMechanism::EcdsaRawHash),
        CKM_ECDSA_SHA256 => Ok(SignMechanism::EcdsaSha256),
        CKM_ECDSA_SHA384 => Ok(SignMechanism::EcdsaSha384),
        CKM_ECDSA_SHA512 => Ok(SignMechanism::EcdsaSha512),
        _ => Err(CKR_MECHANISM_INVALID),
    }
}

unsafe fn parse_pss_params(
    m: &CK_MECHANISM,
    expected_digest: Option<DigestKind>,
) -> Result<(DigestKind, usize), CK_RV> {
    let expected_len = std::mem::size_of::<CK_RSA_PKCS_PSS_PARAMS>();
    if m.pParameter.is_null() || (m.ulParameterLen as usize) != expected_len {
        return Err(CKR_MECHANISM_PARAM_INVALID);
    }
    // SAFETY: Pointer is non-null and `ulParameterLen` matches `CK_RSA_PKCS_PSS_PARAMS`.
    let params = unsafe { std::ptr::read_unaligned(m.pParameter.cast::<CK_RSA_PKCS_PSS_PARAMS>()) };
    let digest = match (params.hashAlg, params.mgf) {
        (CKM_SHA256, CKG_MGF1_SHA256) => DigestKind::Sha256,
        (CKM_SHA384, CKG_MGF1_SHA384) => DigestKind::Sha384,
        (CKM_SHA512, CKG_MGF1_SHA512) => DigestKind::Sha512,
        _ => return Err(CKR_MECHANISM_PARAM_INVALID),
    };
    if let Some(exp) = expected_digest {
        if exp != digest {
            return Err(CKR_MECHANISM_PARAM_INVALID);
        }
    }
    Ok((digest, params.sLen as usize))
}

/// Predict the exact output signature byte length without invoking the private key
/// (used for OASIS PKCS#11 two-pass `pSignature == NULL` size queries).
pub(crate) fn expected_signature_len(card: &VirtualCard, slot: KeySlot) -> Option<usize> {
    match card.public_key_details(slot).ok()? {
        PublicKeyDetails::Rsa { bits, .. } => Some((bits as usize) / 8),
        PublicKeyDetails::Ec { bits, .. } => {
            let coord = if bits > 256 { 48 } else { 32 };
            Some(coord * 2)
        }
    }
}
