//! Synthetic Spanish DNIe PKI generator (`AC RAIZ DNIE TEST` -> `AC DNIE 001 TEST` ->
//! `CertAutenticacion` + `CertFirma`) with official DGP-FNMT DPC policy OIDs, KeyUsage,
//! and eIDAS QCStatements.

use crate::profile::{CardConfig, KeyAlgorithm};
use openssl::{
    asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{
        extension::{AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509Extension, X509NameBuilder, X509,
    },
};
use std::{fs, path::Path};

/// Official Spanish DNIe DPC Qualified Signature policy OID (`CertFirma`).
pub const DNIE_SIGN_POLICY_OID: &str = "2.16.724.1.2.2.2.3";
/// Official Spanish DNIe DPC Authentication policy OID (`CertAutenticacion`).
pub const DNIE_AUTH_POLICY_OID: &str = "2.16.724.1.2.2.2.4";
/// RFC 3739 / ETSI EN 319 412-5 `id-pe-qcStatements` extension OID.
pub const QC_STATEMENTS_OID: &str = "1.3.6.1.5.5.7.1.3";
/// ETSI EN 319 412-5 `esi4-qcStatement-1` (`QCCompliance`).
pub const QC_COMPLIANCE_OID: &str = "0.4.0.1862.1.1";
/// ETSI EN 319 412-5 `esi4-qcStatement-4` (`QCQSCD` / `QCSSCD`).
pub const QC_QSCD_OID: &str = "0.4.0.1862.1.4";
/// ETSI EN 319 412-5 `esi4-qcStatement-6` (`QCType`).
pub const QC_TYPE_OID: &str = "0.4.0.1862.1.6";
/// ETSI EN 319 412-5 `id-etsi-qct-esign` (electronic signature).
pub const QC_TYPE_ESIGN_OID: &str = "0.4.0.1862.1.6.1";

/// Complete synthetic PKI material held by a virtual DNIe card.
pub struct CertificateBundle {
    /// Synthetic Root CA (`AC RAIZ DNIE TEST`) DER bytes.
    pub root_ca_der: Vec<u8>,
    /// Synthetic Sub-CA (`AC DNIE 001 TEST`) DER bytes (stored on card, ID `0x03`).
    pub sub_ca_der: Vec<u8>,
    /// `CertAutenticacion` leaf DER bytes (stored on card, ID `0x01`).
    pub auth_cert_der: Vec<u8>,
    /// `CertAutenticacion` private key.
    pub auth_key: PKey<Private>,
    /// `CertFirma` leaf DER bytes (stored on card, ID `0x02`).
    pub sign_cert_der: Vec<u8>,
    /// `CertFirma` private key.
    pub sign_key: PKey<Private>,
}

/// Errors from synthetic PKI generation or PEM bundle loading.
#[derive(Debug, thiserror::Error)]
pub enum PkiError {
    /// OpenSSL cryptographic or X.509 encoding failure.
    #[error("OpenSSL PKI error: {0}")]
    OpenSsl(#[from] openssl::error::ErrorStack),
    /// Filesystem I/O failure.
    #[error("PKI I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Incomplete custom PEM configuration.
    #[error("custom PKI files must supply auth_cert, auth_key, sign_cert, and sign_key together")]
    IncompleteCustomFiles,
}

impl CertificateBundle {
    /// Load custom PEM files when configured in [`CardConfig::files`], or generate a fresh
    /// synthetic DNIe PKI matching `config`.
    pub fn from_config(config: &CardConfig) -> Result<Self, PkiError> {
        let f = &config.files;
        if f.auth_cert.is_some()
            || f.auth_key.is_some()
            || f.sign_cert.is_some()
            || f.sign_key.is_some()
        {
            let (Some(ac), Some(ak), Some(sc), Some(sk)) =
                (&f.auth_cert, &f.auth_key, &f.sign_cert, &f.sign_key)
            else {
                return Err(PkiError::IncompleteCustomFiles);
            };
            let auth_cert_der = X509::from_pem(&fs::read(ac)?)?.to_der()?;
            let auth_key = PKey::private_key_from_pem(&fs::read(ak)?)?;
            let sign_cert_der = X509::from_pem(&fs::read(sc)?)?.to_der()?;
            let sign_key = PKey::private_key_from_pem(&fs::read(sk)?)?;
            let sub_ca_der = match &f.sub_ca_cert {
                Some(p) => X509::from_pem(&fs::read(p)?)?.to_der()?,
                None => sign_cert_der.clone(),
            };
            let root_ca_der = match &f.root_ca_cert {
                Some(p) => X509::from_pem(&fs::read(p)?)?.to_der()?,
                None => sub_ca_der.clone(),
            };
            return Ok(Self {
                root_ca_der,
                sub_ca_der,
                auth_cert_der,
                auth_key,
                sign_cert_der,
                sign_key,
            });
        }
        Self::generate(config)
    }

    /// Generate a fresh synthetic Spanish DNIe PKI hierarchy matching `config`.
    pub fn generate(config: &CardConfig) -> Result<Self, PkiError> {
        // 1. Root CA (RSA-2048 for universal interoperability across verifiers)
        let root_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let root_cert = build_ca_cert(
            "AC RAIZ DNIE TEST",
            None,
            &config.citizen.country,
            1,
            &root_key,
            None,
            None,
            true,
        )?;

        // 2. Subordinate CA (`AC DNIE 001 TEST`)
        let sub_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let sub_cert = build_ca_cert(
            "AC DNIE 001 TEST",
            Some("DNIE"),
            &config.citizen.country,
            2,
            &sub_key,
            Some(&root_cert),
            Some(&root_key),
            false,
        )?;

        // 3. Leaf 1: `CertAutenticacion`
        let auth_key = generate_leaf_key(config.key_algorithm)?;
        let auth_cn = format!(
            "{}, {} (AUTENTICACIÓN)",
            config.citizen.surname, config.citizen.given_name
        );
        let auth_cert = build_leaf_cert(
            &auth_cn, config, 0x1001, &auth_key, &sub_cert, &sub_key, false, false,
        )?;

        // 4. Leaf 2: `CertFirma`
        let sign_key = generate_leaf_key(config.key_algorithm)?;
        let sign_cn = format!(
            "{}, {} (FIRMA)",
            config.citizen.surname, config.citizen.given_name
        );
        let sign_cert = build_leaf_cert(
            &sign_cn,
            config,
            0x1002,
            &sign_key,
            &sub_cert,
            &sub_key,
            true,
            config.sign_cert_expired,
        )?;

        Ok(Self {
            root_ca_der: root_cert.to_der()?,
            sub_ca_der: sub_cert.to_der()?,
            auth_cert_der: auth_cert.to_der()?,
            auth_key,
            sign_cert_der: sign_cert.to_der()?,
            sign_key,
        })
    }

    /// Encode the Root CA certificate as PEM.
    pub fn root_ca_pem(&self) -> Result<String, PkiError> {
        let cert = X509::from_der(&self.root_ca_der)?;
        Ok(String::from_utf8_lossy(&cert.to_pem()?).into_owned())
    }

    /// Encode the Root CA + Sub-CA chain as a PEM bundle.
    pub fn ca_chain_pem(&self) -> Result<String, PkiError> {
        let sub = X509::from_der(&self.sub_ca_der)?;
        let root = X509::from_der(&self.root_ca_der)?;
        let mut out = String::from_utf8_lossy(&sub.to_pem()?).into_owned();
        out.push_str(&String::from_utf8_lossy(&root.to_pem()?));
        Ok(out)
    }
}

/// Initialize a persistent virtual DNIe card directory containing `card.toml` (or `.json`)
/// and PEM keys/certificates so PKCS#11 and `vpcd` share the exact same virtual card.
pub fn init_card_bundle(dir: &Path, mut config: CardConfig) -> Result<CardConfig, PkiError> {
    fs::create_dir_all(dir)?;
    let bundle = CertificateBundle::generate(&config)?;

    let root_path = dir.join("root-ca.pem");
    let sub_path = dir.join("sub-ca.pem");
    let auth_cert_path = dir.join("auth-cert.pem");
    let auth_key_path = dir.join("auth-key.pem");
    let sign_cert_path = dir.join("sign-cert.pem");
    let sign_key_path = dir.join("sign-key.pem");

    fs::write(&root_path, X509::from_der(&bundle.root_ca_der)?.to_pem()?)?;
    fs::write(&sub_path, X509::from_der(&bundle.sub_ca_der)?.to_pem()?)?;
    fs::write(
        &auth_cert_path,
        X509::from_der(&bundle.auth_cert_der)?.to_pem()?,
    )?;
    fs::write(&auth_key_path, bundle.auth_key.private_key_to_pem_pkcs8()?)?;
    fs::write(
        &sign_cert_path,
        X509::from_der(&bundle.sign_cert_der)?.to_pem()?,
    )?;
    fs::write(&sign_key_path, bundle.sign_key.private_key_to_pem_pkcs8()?)?;

    config.files.root_ca_cert = Some("root-ca.pem".into());
    config.files.sub_ca_cert = Some("sub-ca.pem".into());
    config.files.auth_cert = Some("auth-cert.pem".into());
    config.files.auth_key = Some("auth-key.pem".into());
    config.files.sign_cert = Some("sign-cert.pem".into());
    config.files.sign_key = Some("sign-key.pem".into());

    let cfg_path = dir.join("card.toml");
    config
        .save_file(&cfg_path)
        .map_err(|e| std::io::Error::other(e.to_string()))?;

    Ok(config)
}

fn generate_leaf_key(alg: KeyAlgorithm) -> Result<PKey<Private>, PkiError> {
    match alg {
        KeyAlgorithm::Rsa2048 => Ok(PKey::from_rsa(Rsa::generate(2048)?)?),
        KeyAlgorithm::Rsa3072 => Ok(PKey::from_rsa(Rsa::generate(3072)?)?),
        KeyAlgorithm::EcdsaP256 => {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
        }
        KeyAlgorithm::EcdsaP384 => {
            let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
            Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_ca_cert(
    cn: &str,
    ou: Option<&str>,
    country: &str,
    serial: u32,
    key: &PKey<Private>,
    issuer_cert: Option<&X509>,
    issuer_key: Option<&PKey<Private>>,
    is_root: bool,
) -> Result<X509, PkiError> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COUNTRYNAME, country)?;
    name.append_entry_by_nid(
        Nid::ORGANIZATIONNAME,
        "DIRECCION GENERAL DE LA POLICIA (TEST)",
    )?;
    if let Some(unit) = ou {
        name.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, unit)?;
    }
    name.append_entry_by_nid(Nid::COMMONNAME, cn)?;
    let name = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    let bn = BigNum::from_u32(serial)?;
    let serial_asn1 = Asn1Integer::from_bn(&bn)?;
    builder.set_serial_number(&serial_asn1)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(issuer_cert.map(|c| c.subject_name()).unwrap_or(&name))?;
    builder.set_pubkey(key)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(3650)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;

    let bc = if is_root {
        BasicConstraints::new().critical().ca().build()?
    } else {
        BasicConstraints::new().critical().ca().pathlen(0).build()?
    };
    builder.append_extension(bc)?;
    builder.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;
    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(issuer_cert.map(|c| &**c), None))?;
    builder.append_extension(ski)?;
    if let Some(ic) = issuer_cert {
        let aki = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(&**ic), None))?;
        builder.append_extension(aki)?;
    }
    builder.sign(issuer_key.unwrap_or(key), MessageDigest::sha256())?;
    Ok(builder.build())
}

#[allow(clippy::too_many_arguments)]
fn build_leaf_cert(
    cn: &str,
    config: &CardConfig,
    serial: u32,
    key: &PKey<Private>,
    issuer_cert: &X509,
    issuer_key: &PKey<Private>,
    is_signature: bool,
    expired: bool,
) -> Result<X509, PkiError> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COUNTRYNAME, &config.citizen.country)?;
    name.append_entry_by_nid(Nid::SERIALNUMBER, &config.citizen.serial_number)?;
    name.append_entry_by_nid(Nid::SURNAME, &config.citizen.surname)?;
    name.append_entry_by_nid(Nid::GIVENNAME, &config.citizen.given_name)?;
    name.append_entry_by_nid(Nid::COMMONNAME, cn)?;
    let name = name.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    let bn = BigNum::from_u32(serial)?;
    let serial_asn1 = Asn1Integer::from_bn(&bn)?;
    builder.set_serial_number(&serial_asn1)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(issuer_cert.subject_name())?;
    builder.set_pubkey(key)?;

    if expired {
        let nb = Asn1Time::from_unix(1_600_000_000)?;
        let na = Asn1Time::from_unix(1_650_000_000)?;
        builder.set_not_before(&nb)?;
        builder.set_not_after(&na)?;
    } else {
        let nb = Asn1Time::days_from_now(0)?;
        let na = Asn1Time::days_from_now(1825)?;
        builder.set_not_before(&nb)?;
        builder.set_not_after(&na)?;
    }

    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    if is_signature {
        builder.append_extension(KeyUsage::new().critical().non_repudiation().build()?)?;
    } else {
        builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    }

    let ski =
        SubjectKeyIdentifier::new().build(&builder.x509v3_context(Some(issuer_cert), None))?;
    builder.append_extension(ski)?;
    let aki = AuthorityKeyIdentifier::new()
        .keyid(true)
        .build(&builder.x509v3_context(Some(issuer_cert), None))?;
    builder.append_extension(aki)?;

    // Official Spanish DNIe DPC CertificatePolicies OID (2.16.724.1.2.2.2.3 or .4)
    let policy_oid = if is_signature {
        DNIE_SIGN_POLICY_OID
    } else {
        DNIE_AUTH_POLICY_OID
    };
    let cp_der = encode_certificate_policies_der(policy_oid);
    builder.append_extension(raw_extension("2.5.29.32", false, &cp_der)?)?;

    // eIDAS QCStatements (QCCompliance; + QCQSCD + QcType(esign) on CertFirma)
    let qc_der = encode_qc_statements_der(is_signature);
    builder.append_extension(raw_extension(QC_STATEMENTS_OID, false, &qc_der)?)?;

    builder.sign(issuer_key, MessageDigest::sha256())?;
    Ok(builder.build())
}

fn raw_extension(
    oid_str: &str,
    critical: bool,
    der_bytes: &[u8],
) -> Result<X509Extension, PkiError> {
    let oid = Asn1Object::from_str(oid_str)?;
    let oct = Asn1OctetString::new_from_bytes(der_bytes)?;
    Ok(X509Extension::new_from_der(&oid, critical, &oct)?)
}

fn encode_oid_tlv(oid: &str) -> Vec<u8> {
    let oid = der::asn1::ObjectIdentifier::new_unwrap(oid);
    der::Encode::to_der(&oid).expect("valid OID")
}

fn wrap_seq(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    encode_der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn encode_certificate_policies_der(policy_oid: &str) -> Vec<u8> {
    let policy_info = wrap_seq(&encode_oid_tlv(policy_oid));
    wrap_seq(&policy_info)
}

fn encode_qc_statements_der(include_qscd_and_esign: bool) -> Vec<u8> {
    let mut statements = Vec::new();
    // QCCompliance: SEQUENCE { OID 0.4.0.1862.1.1 }
    statements.extend_from_slice(&wrap_seq(&encode_oid_tlv(QC_COMPLIANCE_OID)));
    if include_qscd_and_esign {
        // QCQSCD: SEQUENCE { OID 0.4.0.1862.1.4 }
        statements.extend_from_slice(&wrap_seq(&encode_oid_tlv(QC_QSCD_OID)));
        // QCType: SEQUENCE { OID 0.4.0.1862.1.6, SEQUENCE { OID 0.4.0.1862.1.6.1 } }
        let mut qct = encode_oid_tlv(QC_TYPE_OID);
        qct.extend_from_slice(&wrap_seq(&encode_oid_tlv(QC_TYPE_ESIGN_OID)));
        statements.extend_from_slice(&wrap_seq(&qct));
    }
    wrap_seq(&statements)
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Decode;

    #[test]
    fn generates_authentic_dnie_certificates_and_oids() {
        let cfg = CardConfig::default();
        let bundle = CertificateBundle::generate(&cfg).expect("generate PKI");

        let auth = x509_cert::Certificate::from_der(&bundle.auth_cert_der).unwrap();
        let sign = x509_cert::Certificate::from_der(&bundle.sign_cert_der).unwrap();
        assert!(auth
            .tbs_certificate
            .subject
            .to_string()
            .contains("IDCES-99999999R"));
        assert!(sign.tbs_certificate.subject.to_string().contains("FIRMA"));

        // Verify signatures with Sub-CA public key
        let sub_x509 = X509::from_der(&bundle.sub_ca_der).unwrap();
        let sub_pub = sub_x509.public_key().unwrap();
        assert!(X509::from_der(&bundle.auth_cert_der)
            .unwrap()
            .verify(&sub_pub)
            .unwrap());
        assert!(X509::from_der(&bundle.sign_cert_der)
            .unwrap()
            .verify(&sub_pub)
            .unwrap());

        // Check DNIe policy OIDs and QCStatements are embedded
        let auth_der = &bundle.auth_cert_der;
        let sign_der = &bundle.sign_cert_der;
        let auth_pol_tlv = encode_oid_tlv(DNIE_AUTH_POLICY_OID);
        let sign_pol_tlv = encode_oid_tlv(DNIE_SIGN_POLICY_OID);
        let qscd_tlv = encode_oid_tlv(QC_QSCD_OID);
        assert!(auth_der
            .windows(auth_pol_tlv.len())
            .any(|w| w == auth_pol_tlv));
        assert!(sign_der
            .windows(sign_pol_tlv.len())
            .any(|w| w == sign_pol_tlv));
        assert!(sign_der.windows(qscd_tlv.len()).any(|w| w == qscd_tlv));
    }

    #[test]
    fn persistent_card_bundle_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = CardConfig::from_preset(crate::Preset::Dnie40EcdsaP256);
        init_card_bundle(dir.path(), cfg).unwrap();
        let loaded_cfg = CardConfig::load_file(&dir.path().join("card.toml")).unwrap();
        let loaded_bundle = CertificateBundle::from_config(&loaded_cfg).unwrap();
        assert!(!loaded_bundle.sign_cert_der.is_empty());
        assert!(!loaded_bundle.auth_cert_der.is_empty());
    }
}
