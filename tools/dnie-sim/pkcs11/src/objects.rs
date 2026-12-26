//! PKCS#11 object table and attribute resolution for simulated DNIe certificates,
//! public keys, and private keys.

use cryptoki_sys::{
    CKA_ALWAYS_AUTHENTICATE, CKA_ALWAYS_SENSITIVE, CKA_CERTIFICATE_CATEGORY, CKA_CERTIFICATE_TYPE,
    CKA_CLASS, CKA_DECRYPT, CKA_DERIVE, CKA_EC_PARAMS, CKA_EC_POINT, CKA_ENCRYPT, CKA_EXTRACTABLE,
    CKA_ID, CKA_ISSUER, CKA_KEY_TYPE, CKA_LABEL, CKA_LOCAL, CKA_MODIFIABLE, CKA_MODULUS,
    CKA_MODULUS_BITS, CKA_NEVER_EXTRACTABLE, CKA_PRIVATE, CKA_PUBLIC_EXPONENT, CKA_SENSITIVE,
    CKA_SERIAL_NUMBER, CKA_SIGN, CKA_SIGN_RECOVER, CKA_SUBJECT, CKA_TOKEN, CKA_UNWRAP, CKA_VALUE,
    CKA_VERIFY, CKA_VERIFY_RECOVER, CKA_WRAP, CKC_X_509, CKK_EC, CKK_RSA, CKO_CERTIFICATE,
    CKO_PRIVATE_KEY, CKO_PUBLIC_KEY, CK_ATTRIBUTE, CK_ATTRIBUTE_TYPE, CK_BBOOL, CK_FALSE,
    CK_OBJECT_HANDLE, CK_TRUE, CK_ULONG,
};
use dnie_sim_core::{state::PublicKeyDetails, KeySlot, VirtualCard};
use openssl::x509::X509;

pub(crate) const HANDLE_CERT_AUTH: CK_OBJECT_HANDLE = 1;
pub(crate) const HANDLE_CERT_SIGN: CK_OBJECT_HANDLE = 2;
pub(crate) const HANDLE_CERT_CA: CK_OBJECT_HANDLE = 3;
pub(crate) const HANDLE_PUB_AUTH: CK_OBJECT_HANDLE = 4;
pub(crate) const HANDLE_PUB_SIGN: CK_OBJECT_HANDLE = 5;
pub(crate) const HANDLE_PRIV_AUTH: CK_OBJECT_HANDLE = 6;
pub(crate) const HANDLE_PRIV_SIGN: CK_OBJECT_HANDLE = 7;

pub(crate) const ALL_HANDLES: &[CK_OBJECT_HANDLE] = &[
    HANDLE_CERT_AUTH,
    HANDLE_CERT_SIGN,
    HANDLE_CERT_CA,
    HANDLE_PUB_AUTH,
    HANDLE_PUB_SIGN,
    HANDLE_PRIV_AUTH,
    HANDLE_PRIV_SIGN,
];

pub(crate) fn is_private_handle(handle: CK_OBJECT_HANDLE) -> bool {
    matches!(handle, HANDLE_PRIV_AUTH | HANDLE_PRIV_SIGN)
}

pub(crate) fn private_handle_to_slot(handle: CK_OBJECT_HANDLE) -> Option<KeySlot> {
    match handle {
        HANDLE_PRIV_AUTH => Some(KeySlot::Authentication),
        HANDLE_PRIV_SIGN => Some(KeySlot::Signature),
        _ => None,
    }
}

pub(crate) fn verify_handle_to_slot(handle: CK_OBJECT_HANDLE) -> Option<KeySlot> {
    match handle {
        HANDLE_PUB_AUTH | HANDLE_PRIV_AUTH => Some(KeySlot::Authentication),
        HANDLE_PUB_SIGN | HANDLE_PRIV_SIGN => Some(KeySlot::Signature),
        _ => None,
    }
}

/// Read the raw PKCS#11 byte value of one attribute on `handle`, or `None` if absent.
pub(crate) fn get_attribute_bytes(
    card: &VirtualCard,
    handle: CK_OBJECT_HANDLE,
    attr_type: CK_ATTRIBUTE_TYPE,
) -> Option<Vec<u8>> {
    let certs = card.certificates_der().ok()?;
    let (sub_ca_der, auth_der, sign_der) =
        (certs.sub_ca_der, certs.auth_cert_der, certs.sign_cert_der);

    let bool_bytes = |b: bool| -> Vec<u8> { vec![if b { CK_TRUE } else { CK_FALSE }] };
    let ulong_bytes = |v: CK_ULONG| -> Vec<u8> { v.to_ne_bytes().to_vec() };

    match handle {
        HANDLE_CERT_AUTH | HANDLE_CERT_SIGN | HANDLE_CERT_CA => {
            let (id, label, der, category): (&[u8], &[u8], &[u8], CK_ULONG) = match handle {
                HANDLE_CERT_AUTH => (&[0x01], b"CertAutenticacion", &auth_der, 1),
                HANDLE_CERT_SIGN => (&[0x02], b"CertFirma", &sign_der, 1),
                _ => (&[0x03], b"AC DNIE 001 TEST", &sub_ca_der, 2),
            };
            match attr_type {
                CKA_CLASS => Some(ulong_bytes(CKO_CERTIFICATE)),
                CKA_CERTIFICATE_TYPE => Some(ulong_bytes(CKC_X_509)),
                CKA_CERTIFICATE_CATEGORY => Some(ulong_bytes(category)),
                CKA_TOKEN => Some(bool_bytes(true)),
                CKA_PRIVATE => Some(bool_bytes(false)),
                CKA_MODIFIABLE => Some(bool_bytes(false)),
                CKA_ID => Some(id.to_vec()),
                CKA_LABEL => Some(label.to_vec()),
                CKA_VALUE => Some(der.to_vec()),
                CKA_SUBJECT => x509_subject_der(der),
                CKA_ISSUER => x509_issuer_der(der),
                CKA_SERIAL_NUMBER => x509_serial_der(der),
                _ => None,
            }
        }
        HANDLE_PUB_AUTH | HANDLE_PUB_SIGN => {
            let (slot, id, label): (KeySlot, &[u8], &[u8]) = if handle == HANDLE_PUB_AUTH {
                (KeySlot::Authentication, &[0x01], b"KpubAutenticacion")
            } else {
                (KeySlot::Signature, &[0x02], b"KpubFirmaDigital")
            };
            let pk = card.public_key_details(slot).ok()?;
            match attr_type {
                CKA_CLASS => Some(ulong_bytes(CKO_PUBLIC_KEY)),
                CKA_TOKEN => Some(bool_bytes(true)),
                CKA_PRIVATE => Some(bool_bytes(false)),
                CKA_MODIFIABLE => Some(bool_bytes(false)),
                CKA_LOCAL => Some(bool_bytes(true)),
                CKA_VERIFY => Some(bool_bytes(true)),
                CKA_ENCRYPT | CKA_VERIFY_RECOVER | CKA_WRAP | CKA_DERIVE => Some(bool_bytes(false)),
                CKA_ID => Some(id.to_vec()),
                CKA_LABEL => Some(label.to_vec()),
                CKA_KEY_TYPE => Some(ulong_bytes(match pk {
                    PublicKeyDetails::Rsa { .. } => CKK_RSA,
                    PublicKeyDetails::Ec { .. } => CKK_EC,
                })),
                CKA_MODULUS_BITS => match pk {
                    PublicKeyDetails::Rsa { bits, .. } => Some(ulong_bytes(bits as CK_ULONG)),
                    _ => None,
                },
                CKA_MODULUS => match pk {
                    PublicKeyDetails::Rsa { modulus, .. } => Some(modulus),
                    _ => None,
                },
                CKA_PUBLIC_EXPONENT => match pk {
                    PublicKeyDetails::Rsa {
                        public_exponent, ..
                    } => Some(public_exponent),
                    _ => None,
                },
                CKA_EC_PARAMS => match pk {
                    PublicKeyDetails::Ec { ec_params_der, .. } => Some(ec_params_der),
                    _ => None,
                },
                CKA_EC_POINT => match pk {
                    PublicKeyDetails::Ec {
                        ec_point_der_octet, ..
                    } => Some(ec_point_der_octet),
                    _ => None,
                },
                _ => None,
            }
        }
        HANDLE_PRIV_AUTH | HANDLE_PRIV_SIGN => {
            let (slot, id, label): (KeySlot, &[u8], &[u8]) = if handle == HANDLE_PRIV_AUTH {
                (KeySlot::Authentication, &[0x01], b"KprivAutenticacion")
            } else {
                (KeySlot::Signature, &[0x02], b"KprivFirmaDigital")
            };
            let pk = card.public_key_details(slot).ok()?;
            let always_auth = card.slot_requires_context_auth(slot);
            let cert_der = if slot == KeySlot::Authentication {
                &auth_der
            } else {
                &sign_der
            };
            match attr_type {
                CKA_CLASS => Some(ulong_bytes(CKO_PRIVATE_KEY)),
                CKA_TOKEN => Some(bool_bytes(true)),
                CKA_PRIVATE => Some(bool_bytes(true)),
                CKA_MODIFIABLE => Some(bool_bytes(false)),
                CKA_SENSITIVE => Some(bool_bytes(true)),
                CKA_ALWAYS_SENSITIVE => Some(bool_bytes(true)),
                CKA_EXTRACTABLE => Some(bool_bytes(false)),
                CKA_NEVER_EXTRACTABLE => Some(bool_bytes(true)),
                CKA_LOCAL => Some(bool_bytes(true)),
                CKA_SIGN => Some(bool_bytes(true)),
                CKA_DECRYPT => Some(bool_bytes(
                    slot == KeySlot::Authentication && card.config().auth_key_decrypt,
                )),
                CKA_SIGN_RECOVER | CKA_UNWRAP | CKA_DERIVE => Some(bool_bytes(false)),
                CKA_ALWAYS_AUTHENTICATE => Some(bool_bytes(always_auth)),
                CKA_ID => Some(id.to_vec()),
                CKA_LABEL => Some(label.to_vec()),
                CKA_SUBJECT => x509_subject_der(cert_der),
                CKA_KEY_TYPE => Some(ulong_bytes(match pk {
                    PublicKeyDetails::Rsa { .. } => CKK_RSA,
                    PublicKeyDetails::Ec { .. } => CKK_EC,
                })),
                CKA_MODULUS_BITS => match pk {
                    PublicKeyDetails::Rsa { bits, .. } => Some(ulong_bytes(bits as CK_ULONG)),
                    _ => None,
                },
                CKA_MODULUS => match pk {
                    PublicKeyDetails::Rsa { modulus, .. } => Some(modulus),
                    _ => None,
                },
                CKA_PUBLIC_EXPONENT => match pk {
                    PublicKeyDetails::Rsa {
                        public_exponent, ..
                    } => Some(public_exponent),
                    _ => None,
                },
                CKA_EC_PARAMS => match pk {
                    PublicKeyDetails::Ec { ec_params_der, .. } => Some(ec_params_der),
                    _ => None,
                },
                _ => None,
            }
        }
        _ => None,
    }
}

/// Test whether `handle` matches every attribute in a `C_FindObjectsInit` template.
///
/// # Safety
/// `template` must be valid for `count` readable `CK_ATTRIBUTE` entries if `count > 0`.
pub(crate) unsafe fn matches_template(
    card: &VirtualCard,
    handle: CK_OBJECT_HANDLE,
    template: *const CK_ATTRIBUTE,
    count: usize,
) -> bool {
    if count == 0 {
        return true;
    }
    if template.is_null() {
        return false;
    }
    // SAFETY: Caller verified template slice bounds.
    let attrs = unsafe { std::slice::from_raw_parts(template, count) };
    for attr in attrs {
        let Some(actual) = get_attribute_bytes(card, handle, attr.type_) else {
            return false;
        };
        if attr.pValue.is_null() {
            if !actual.is_empty() || attr.ulValueLen != 0 {
                return false;
            }
            continue;
        }
        // SAFETY: Caller passed a valid PKCS#11 attribute buffer of `ulValueLen` bytes.
        let expected = unsafe {
            std::slice::from_raw_parts(attr.pValue.cast::<u8>(), attr.ulValueLen as usize)
        };
        if attr.type_ == CKA_TOKEN
            || attr.type_ == CKA_PRIVATE
            || attr.type_ == CKA_SIGN
            || attr.type_ == CKA_VERIFY
            || attr.type_ == CKA_ALWAYS_AUTHENTICATE
        {
            if expected.len() != std::mem::size_of::<CK_BBOOL>() || actual.len() != 1 {
                return false;
            }
            if (expected[0] != 0) != (actual[0] != 0) {
                return false;
            }
        } else if actual.as_slice() != expected {
            return false;
        }
    }
    true
}

fn x509_subject_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    X509::from_der(cert_der).ok()?.subject_name().to_der().ok()
}

fn x509_issuer_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    X509::from_der(cert_der).ok()?.issuer_name().to_der().ok()
}

fn x509_serial_der(cert_der: &[u8]) -> Option<Vec<u8>> {
    let cert = X509::from_der(cert_der).ok()?;
    let bn = cert.serial_number().to_bn().ok()?;
    let mut bytes = bn.to_vec();
    if bytes.is_empty() {
        bytes.push(0);
    }
    let pad = (bytes[0] & 0x80) != 0;
    let len = bytes.len() + usize::from(pad);
    let mut der = Vec::with_capacity(len + 2);
    der.push(0x02);
    der.push(len as u8);
    if pad {
        der.push(0x00);
    }
    der.extend_from_slice(&bytes);
    Some(der)
}
