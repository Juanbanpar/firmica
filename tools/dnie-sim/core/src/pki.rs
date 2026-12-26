//! Synthetic Spanish DNIe PKI generator (`AC RAIZ DNIE TEST` -> `AC DNIE 001 TEST` ->
//! `CertAutenticacion` + `CertFirma`) with official DGP-FNMT DPC policy OIDs, KeyUsage,
//! and eIDAS QCStatements.

use crate::profile::{CardConfig, KeyAlgorithm, Preset};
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
/// Spanish FNMT-RCM CERES citizen qualified signature policy OID.
pub const FNMT_CERES_POLICY_OID: &str = "1.3.6.1.4.1.5734.3.3.1.1";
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
    /// Synthetic Sub-CA private key (present for generated bundles or when `sub_ca_key` PEM is supplied).
    pub sub_ca_key: Option<PKey<Private>>,
    /// `CertAutenticacion` leaf DER bytes (stored on card, ID `0x01`).
    pub auth_cert_der: Vec<u8>,
    /// `CertAutenticacion` private key.
    pub auth_key: PKey<Private>,
    /// `CertFirma` leaf DER bytes (stored on card, ID `0x02`).
    pub sign_cert_der: Vec<u8>,
    /// `CertFirma` private key.
    pub sign_key: PKey<Private>,
    /// Synthetic ICAO 9303 Country Signing CA (`CSCA ESPANA TEST`) DER bytes.
    pub csca_cert_der: Vec<u8>,
    /// Synthetic ICAO 9303 Document Signer (`DS DNIE TEST`) DER bytes (signs `EF.SOD`).
    pub ds_cert_der: Vec<u8>,
    /// Document Signer private key used to sign CMS `EF.SOD`.
    pub ds_key: PKey<Private>,
    /// Active Authentication RSA-2048 private key (public SPKI stored in `EF.DG15`).
    pub aa_key: PKey<Private>,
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
            let sub_ca_key = match &f.sub_ca_key {
                Some(p) if p.is_file() => Some(PKey::private_key_from_pem(&fs::read(p)?)?),
                _ => None,
            };
            let root_ca_der = match &f.root_ca_cert {
                Some(p) => X509::from_pem(&fs::read(p)?)?.to_der()?,
                None => sub_ca_der.clone(),
            };
            let emrtd = generate_emrtd_pki(config)?;
            return Ok(Self {
                root_ca_der,
                sub_ca_der,
                sub_ca_key,
                auth_cert_der,
                auth_key,
                sign_cert_der,
                sign_key,
                csca_cert_der: emrtd.csca_cert_der,
                ds_cert_der: emrtd.ds_cert_der,
                ds_key: emrtd.ds_key,
                aa_key: emrtd.aa_key,
            });
        }
        Self::generate(config)
    }

    /// Generate a fresh synthetic Spanish DNIe (or FNMT CERES) PKI hierarchy matching `config`.
    pub fn generate(config: &CardConfig) -> Result<Self, PkiError> {
        let is_fnmt = config.preset == Preset::FnmtCeres;
        let issuer_org = if is_fnmt {
            "FNMT-RCM (TEST)"
        } else {
            "DIRECCION GENERAL DE LA POLICIA (TEST)"
        };
        let root_cn = if is_fnmt {
            "AC RAIZ FNMT-RCM TEST"
        } else {
            "AC RAIZ DNIE TEST"
        };
        let sub_cn = if is_fnmt {
            "AC FNMT USUARIOS TEST"
        } else {
            "AC DNIE 001 TEST"
        };
        let sub_ou = if is_fnmt { "CERES" } else { "DNIE" };
        let seed_base = config.seed.map(|s| ((s & 0x7FFF_FFFF) as u32).max(1));
        let root_serial = seed_base.unwrap_or(1);
        let sub_serial = seed_base.map(|s| s.wrapping_add(1)).unwrap_or(2);
        let auth_serial = seed_base.map(|s| s.wrapping_add(0x1001)).unwrap_or(0x1001);
        let sign_serial = seed_base.map(|s| s.wrapping_add(0x1002)).unwrap_or(0x1002);

        // 1. Root CA (RSA-2048 for universal interoperability across verifiers)
        let root_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let root_cert = build_ca_cert(
            root_cn,
            None,
            issuer_org,
            &config.citizen.country,
            root_serial,
            &root_key,
            None,
            None,
            true,
        )?;

        // 2. Subordinate CA
        let sub_key = PKey::from_rsa(Rsa::generate(2048)?)?;
        let sub_cert = build_ca_cert(
            sub_cn,
            Some(sub_ou),
            issuer_org,
            &config.citizen.country,
            sub_serial,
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
            &auth_cn,
            config,
            auth_serial,
            &auth_key,
            &sub_cert,
            &sub_key,
            false,
            false,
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
            sign_serial,
            &sign_key,
            &sub_cert,
            &sub_key,
            true,
            config.sign_cert_expired,
        )?;

        let emrtd = generate_emrtd_pki(config)?;

        Ok(Self {
            root_ca_der: root_cert.to_der()?,
            sub_ca_der: sub_cert.to_der()?,
            sub_ca_key: Some(sub_key),
            auth_cert_der: auth_cert.to_der()?,
            auth_key,
            sign_cert_der: sign_cert.to_der()?,
            sign_key,
            csca_cert_der: emrtd.csca_cert_der,
            ds_cert_der: emrtd.ds_cert_der,
            ds_key: emrtd.ds_key,
            aa_key: emrtd.aa_key,
        })
    }

    /// Encode the Root CA certificate as PEM.
    pub fn root_ca_pem(&self) -> Result<String, PkiError> {
        let cert = X509::from_der(&self.root_ca_der)?;
        Ok(String::from_utf8_lossy(&cert.to_pem()?).into_owned())
    }

    /// Encode the synthetic ICAO 9303 CSCA certificate (`CSCA ESPANA TEST`) as PEM.
    pub fn csca_pem(&self) -> Result<String, PkiError> {
        let cert = X509::from_der(&self.csca_cert_der)?;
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
    let sub_key_path = dir.join("sub-ca-key.pem");
    let auth_cert_path = dir.join("auth-cert.pem");
    let auth_key_path = dir.join("auth-key.pem");
    let sign_cert_path = dir.join("sign-cert.pem");
    let sign_key_path = dir.join("sign-key.pem");

    fs::write(&root_path, X509::from_der(&bundle.root_ca_der)?.to_pem()?)?;
    fs::write(&sub_path, X509::from_der(&bundle.sub_ca_der)?.to_pem()?)?;
    if let Some(ref sub_key) = bundle.sub_ca_key {
        fs::write(&sub_key_path, sub_key.private_key_to_pem_pkcs8()?)?;
        config.files.sub_ca_key = Some("sub-ca-key.pem".into());
    }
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

struct EmrtdPkiMaterial {
    csca_cert_der: Vec<u8>,
    ds_cert_der: Vec<u8>,
    ds_key: PKey<Private>,
    aa_key: PKey<Private>,
}

fn generate_emrtd_pki(config: &CardConfig) -> Result<EmrtdPkiMaterial, PkiError> {
    let seed_base = config.seed.map(|s| ((s & 0x7FFF_FFFF) as u32).max(1));
    let csca_serial = seed_base.map(|s| s.wrapping_add(0x2001)).unwrap_or(0x2001);
    let ds_serial = seed_base.map(|s| s.wrapping_add(0x2002)).unwrap_or(0x2002);

    // Synthetic ICAO 9303 Country Signing CA (CSCA)
    let csca_key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let csca_cert = build_ca_cert(
        "CSCA ESPANA TEST",
        Some("DNIE-EMRTD"),
        "DIRECCION GENERAL DE LA POLICIA (TEST)",
        &config.citizen.country,
        csca_serial,
        &csca_key,
        None,
        None,
        true,
    )?;

    // Synthetic ICAO 9303 Document Signer (DS) signing EF.SOD
    let ds_key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    let ds_bn = BigNum::from_u32(ds_serial)?;
    let serial = Asn1Integer::from_bn(&ds_bn)?;
    builder.set_serial_number(&serial)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("C", &config.citizen.country)?;
    name.append_entry_by_text("O", "DIRECCION GENERAL DE LA POLICIA (TEST)")?;
    name.append_entry_by_text("CN", "DS DNIE TEST")?;
    let subject = name.build();
    builder.set_subject_name(&subject)?;
    builder.set_issuer_name(csca_cert.subject_name())?;
    builder.set_pubkey(&ds_key)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(3650)?;
    builder.set_not_before(&not_before)?;
    builder.set_not_after(&not_after)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    {
        let ctx = builder.x509v3_context(Some(&csca_cert), None);
        let ski = SubjectKeyIdentifier::new().build(&ctx)?;
        let aki = AuthorityKeyIdentifier::new().keyid(false).build(&ctx)?;
        builder.append_extension(ski)?;
        builder.append_extension(aki)?;
    }
    builder.sign(&csca_key, MessageDigest::sha256())?;
    let ds_cert = builder.build();

    // Synthetic ICAO 9303 Active Authentication keypair (EF.DG15 + INTERNAL AUTHENTICATE 00 88)
    let aa_key = PKey::from_rsa(Rsa::generate(2048)?)?;

    Ok(EmrtdPkiMaterial {
        csca_cert_der: csca_cert.to_der()?,
        ds_cert_der: ds_cert.to_der()?,
        ds_key,
        aa_key,
    })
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
    org: &str,
    country: &str,
    serial: u32,
    key: &PKey<Private>,
    issuer_cert: Option<&X509>,
    issuer_key: Option<&PKey<Private>>,
    is_root: bool,
) -> Result<X509, PkiError> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COUNTRYNAME, country)?;
    name.append_entry_by_nid(Nid::ORGANIZATIONNAME, org)?;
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

    // CertificatePolicies OID (DNIe DPC 2.16.724.1.2.2.2.3/.4 or FNMT CERES)
    let policy_oid = if config.preset == Preset::FnmtCeres {
        FNMT_CERES_POLICY_OID
    } else if is_signature {
        DNIE_SIGN_POLICY_OID
    } else {
        DNIE_AUTH_POLICY_OID
    };
    let cp_der = encode_certificate_policies_der(policy_oid);
    builder.append_extension(raw_extension("2.5.29.32", false, &cp_der)?)?;

    // eIDAS QCStatements (QCCompliance; + QCQSCD + QcType(esign) on CertFirma)
    let qc_der = encode_qc_statements_der(is_signature);
    builder.append_extension(raw_extension(QC_STATEMENTS_OID, false, &qc_der)?)?;

    // Optional CRL Distribution Points (2.5.29.31) and OCSP AIA (1.3.6.1.5.5.7.1.1)
    if is_signature {
        if let Some(ref cdp_uri) = config.crl_distribution_point {
            let cdp_der = encode_cdp_der(cdp_uri);
            builder.append_extension(raw_extension("2.5.29.31", false, &cdp_der)?)?;
        }
        if let Some(ref ocsp_uri) = config.ocsp_url {
            let aia_der = encode_aia_ocsp_der(ocsp_uri);
            builder.append_extension(raw_extension("1.3.6.1.5.5.7.1.1", false, &aia_der)?)?;
        }
    }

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

fn wrap_tag(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    encode_der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn encode_cdp_der(uri: &str) -> Vec<u8> {
    // CRLDistributionPoints ::= SEQUENCE OF DistributionPoint {
    //   distributionPoint [0] EXPLICIT fullName [0] IMPLICIT GeneralNames { uniformResourceIdentifier [6] IA5String }
    // }
    let uri_gn = wrap_tag(0x86, uri.as_bytes());
    let full_name = wrap_tag(0xA0, &uri_gn);
    let dp_name = wrap_tag(0xA0, &full_name);
    let dp = wrap_seq(&dp_name);
    wrap_seq(&dp)
}

fn encode_aia_ocsp_der(uri: &str) -> Vec<u8> {
    // AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription {
    //   accessMethod id-ad-ocsp (1.3.6.1.5.5.7.48.1), accessLocation [6] IA5String
    // }
    let mut desc = encode_oid_tlv("1.3.6.1.5.5.7.48.1");
    desc.extend_from_slice(&wrap_tag(0x86, uri.as_bytes()));
    wrap_seq(&wrap_seq(&desc))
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

    #[test]
    fn fnmt_ceres_revoked_cdp_ocsp_and_deterministic_seed_work() {
        let fnmt_cfg = CardConfig::from_preset(Preset::FnmtCeres);
        assert!(!fnmt_cfg.always_authenticate_sign_key);
        let fnmt_bundle = CertificateBundle::generate(&fnmt_cfg).unwrap();
        let fnmt_oid = encode_oid_tlv(FNMT_CERES_POLICY_OID);
        assert!(fnmt_bundle
            .sign_cert_der
            .windows(fnmt_oid.len())
            .any(|w| w == fnmt_oid));

        let mut rev_cfg = CardConfig::from_preset(Preset::Dnie30Revoked);
        rev_cfg.seed = Some(0x123456);
        let rev_bundle = CertificateBundle::generate(&rev_cfg).unwrap();
        let sign_x509 = x509_cert::Certificate::from_der(&rev_bundle.sign_cert_der).unwrap();
        assert!(rev_bundle
            .sign_cert_der
            .windows(b"dnie-test.crl".len())
            .any(|w| w == b"dnie-test.crl"));
        assert!(rev_bundle
            .sign_cert_der
            .windows(b"127.0.0.1:18080/ocsp".len())
            .any(|w| w == b"127.0.0.1:18080/ocsp"));
        // Deterministic seed yields identical serial numbers across generations
        let rev_bundle2 = CertificateBundle::generate(&rev_cfg).unwrap();
        let sign_x509_2 = x509_cert::Certificate::from_der(&rev_bundle2.sign_cert_der).unwrap();
        assert_eq!(
            sign_x509.tbs_certificate.serial_number,
            sign_x509_2.tbs_certificate.serial_number
        );
    }
}
