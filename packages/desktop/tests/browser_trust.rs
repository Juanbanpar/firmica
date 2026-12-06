#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use desktop::{browser_trust, local_tls::Profiles};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{X509Name, X509},
};
use std::fs;

fn unconstrained_ca_pem(path: &std::path::Path) -> String {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Unconstrained Fake CA")
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(42).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = builder.build();
    fs::write(path, cert.to_pem().unwrap()).unwrap();
    cert.digest(MessageDigest::sha256())
        .unwrap()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[test]
fn browser_trust_refuses_unconstrained_or_mismatched_ca_certificates() {
    let temp = tempfile::tempdir().unwrap();
    let fake_ca = temp.path().join("fake-ca.pem");
    let fake_fp = unconstrained_ca_pem(&fake_ca);
    assert!(matches!(
        browser_trust::inspect(&fake_ca, &fake_fp),
        Err(browser_trust::Error::InvalidCa)
    ));
    assert!(matches!(
        browser_trust::install_all(&fake_ca, &fake_fp),
        Err(browser_trust::Error::InvalidCa)
    ));

    // Real NameConstraints CA with wrong expected fingerprint also fails closed.
    let profiles = Profiles::at(temp.path().join("config"));
    let status = profiles.ensure_initialized().unwrap().status().unwrap();
    assert!(matches!(
        browser_trust::inspect(&status.trust_certificate, "00:11:22:33"),
        Err(browser_trust::Error::InvalidCa)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_nss_trust_installs_replaces_on_renewal_and_removes_cleanly() {
    use desktop::browser_trust::{
        inspect_nss_database, install_nss_database, remove_nss_database, TrustState,
    };

    let temp = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temp.path().join("config"));
    let status1 = profiles.ensure_initialized().unwrap().status().unwrap();
    let ca1_der = X509::from_pem(&fs::read(&status1.trust_certificate).unwrap())
        .unwrap()
        .to_der()
        .unwrap();

    let nss_dir = temp.path().join("disposable-nssdb");
    let initial = inspect_nss_database(&nss_dir, &ca1_der);
    if initial == TrustState::ToolUnavailable {
        return;
    }
    assert_eq!(initial, TrustState::NotTrusted);

    // Installing creates the disposable SQL NSS DB and trusts CA #1.
    install_nss_database(
        &nss_dir,
        &status1.trust_certificate,
        &status1.fingerprint,
        true,
    )
    .unwrap();
    assert_eq!(
        inspect_nss_database(&nss_dir, &ca1_der),
        TrustState::Trusted
    );

    // Renewing rotates the CA: old CA is no longer matched by CA #2, and re-installing replaces it.
    let status2 = profiles.renew().unwrap().status().unwrap();
    let ca2_der = X509::from_pem(&fs::read(&status2.trust_certificate).unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    assert_ne!(ca1_der, ca2_der);
    assert_eq!(
        inspect_nss_database(&nss_dir, &ca2_der),
        TrustState::NotTrusted
    );

    install_nss_database(
        &nss_dir,
        &status2.trust_certificate,
        &status2.fingerprint,
        false,
    )
    .unwrap();
    assert_eq!(
        inspect_nss_database(&nss_dir, &ca2_der),
        TrustState::Trusted
    );
    assert_eq!(
        inspect_nss_database(&nss_dir, &ca1_der),
        TrustState::NotTrusted
    );

    // Removal leaves the store clean.
    remove_nss_database(&nss_dir).unwrap();
    assert_eq!(
        inspect_nss_database(&nss_dir, &ca2_der),
        TrustState::NotTrusted
    );
}
