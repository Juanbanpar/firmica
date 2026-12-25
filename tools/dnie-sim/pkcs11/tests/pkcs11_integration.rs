//! End-to-end OASIS PKCS#11 v2.40 integration tests loading the compiled
//! `libdnie_sim_pkcs11` shared library through `cryptoki`.

use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::{
        rsa::{PkcsMgfType, PkcsPssParams},
        Mechanism, MechanismType,
    },
    object::{Attribute, AttributeType, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use dnie_sim_core::{send_control_command, ControlRequest, FaultMode, Preset};
use openssl::{
    hash::MessageDigest,
    rsa::Padding,
    sign::{RsaPssSaltlen, Verifier},
    x509::X509,
};
use std::{net::TcpListener, path::PathBuf};

fn find_cdylib() -> PathBuf {
    let filename = if cfg!(target_os = "macos") {
        "libdnie_sim_pkcs11.dylib"
    } else if cfg!(windows) {
        "dnie_sim_pkcs11.dll"
    } else {
        "libdnie_sim_pkcs11.so"
    };
    let exe = std::env::current_exe().expect("test binary path");
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join(filename);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "expected compiled cdylib `{filename}` under target profile directory (run `cargo build -p dnie-sim-pkcs11` first)"
    );
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn pkcs11_full_dnie_lifecycle_always_auth_pss_lockout_and_live_faults() {
    let lib_path = find_cdylib();
    let ctl_port = free_loopback_port();
    let ctl_addr = format!("127.0.0.1:{ctl_port}");

    // Configure control server port before C_Initialize
    std::env::set_var("DNIE_SIM_CONTROL_PORT", ctl_port.to_string());
    std::env::remove_var("DNIE_SIM_CONFIG");
    std::env::set_var("DNIE_SIM_PROFILE", "dnie30-rsa2048");

    let pkcs11 = Pkcs11::new(&lib_path).expect("load libdnie_sim_pkcs11");
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .expect("C_Initialize");

    let slots = pkcs11.get_slots_with_token().expect("C_GetSlotList");
    assert_eq!(slots.len(), 1);
    let slot = slots[0];

    let token_info = pkcs11.get_token_info(slot).expect("C_GetTokenInfo");
    assert_eq!(token_info.label(), "DNIe SIM");
    assert!(token_info.token_initialized());
    assert!(token_info.login_required());
    assert!(!token_info.protected_authentication_path());

    let session = pkcs11.open_ro_session(slot).expect("C_OpenSession");

    // 1. Public certificate discovery (without login): CertAutenticacion + CertFirma + AC DNIE 001
    let certs = session
        .find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])
        .expect("find public certs");
    assert_eq!(certs.len(), 3);

    // Extract CertFirma DER by ID [0x02]
    let sign_certs = session
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::Id(vec![0x02]),
        ])
        .unwrap();
    assert_eq!(sign_certs.len(), 1);
    let cert_attrs = session
        .get_attributes(sign_certs[0], &[AttributeType::Value, AttributeType::Label])
        .unwrap();
    let sign_cert_der = match &cert_attrs[0] {
        Attribute::Value(v) => v.clone(),
        other => panic!("unexpected value attr: {other:?}"),
    };
    let sign_x509 = X509::from_der(&sign_cert_der).unwrap();
    let sign_pubkey = sign_x509.public_key().unwrap();

    // Private keys must NOT be visible before login
    let priv_before = session
        .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
        .unwrap();
    assert!(priv_before.is_empty());

    // 2. Wrong PIN 3 times locks the token and sets token flags
    for expected_low in [true, true] {
        assert!(session
            .login(UserType::User, Some(&AuthPin::new("00000000".into())))
            .is_err());
        let ti = pkcs11.get_token_info(slot).unwrap();
        assert_eq!(ti.user_pin_count_low(), expected_low);
    }
    assert!(session
        .login(UserType::User, Some(&AuthPin::new("00000000".into())))
        .is_err());
    assert!(pkcs11.get_token_info(slot).unwrap().user_pin_locked());

    // Unlock via live control server
    let resp = send_control_command(&ctl_addr, &ControlRequest::ResetPin).unwrap();
    assert!(resp.ok && !resp.status.pin_locked);

    // 3. Valid user login reveals both private keys; CertFirma has CKA_ALWAYS_AUTHENTICATE = true
    let pin = AuthPin::new("12345678".into());
    session.login(UserType::User, Some(&pin)).expect("login");

    let sign_keys = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(vec![0x02]),
        ])
        .unwrap();
    assert_eq!(sign_keys.len(), 1);
    let sign_key = sign_keys[0];
    let aa_attr = session
        .get_attributes(sign_key, &[AttributeType::AlwaysAuthenticate])
        .unwrap();
    assert_eq!(aa_attr, vec![Attribute::AlwaysAuthenticate(true)]);

    // 4. Signing with CertFirma WITHOUT CKU_CONTEXT_SPECIFIC must fail closed!
    let msg = b"DNIe simulator end-to-end PKCS#11 test payload";
    assert!(session
        .sign(&Mechanism::Sha256RsaPkcs, sign_key, msg)
        .is_err());

    // 5. Multi-part C_SignInit -> C_Login(ContextSpecific) -> C_SignUpdate -> C_SignFinal
    session
        .sign_init(&Mechanism::Sha256RsaPkcs, sign_key)
        .expect("C_SignInit");
    session
        .login(UserType::ContextSpecific, Some(&pin))
        .expect("CKU_CONTEXT_SPECIFIC");
    session.sign_update(&msg[..15]).expect("C_SignUpdate 1");
    session.sign_update(&msg[15..]).expect("C_SignUpdate 2");
    let sig = session.sign_final().expect("C_SignFinal");

    let mut verifier = Verifier::new(MessageDigest::sha256(), &sign_pubkey).unwrap();
    verifier.update(msg).unwrap();
    assert!(verifier.verify(&sig).unwrap());

    // 6. RSA-PSS with explicit PKCS#11 PSS params + context login
    let pss = Mechanism::Sha256RsaPkcsPss(PkcsPssParams {
        hash_alg: MechanismType::SHA256,
        mgf: PkcsMgfType::MGF1_SHA256,
        s_len: 32.into(),
    });
    session.sign_init(&pss, sign_key).expect("C_SignInit PSS");
    session
        .login(UserType::ContextSpecific, Some(&pin))
        .expect("CKU_CONTEXT_SPECIFIC PSS");
    session.sign_update(msg).unwrap();
    let pss_sig = session.sign_final().expect("C_SignFinal PSS");
    let mut pss_v = Verifier::new(MessageDigest::sha256(), &sign_pubkey).unwrap();
    pss_v.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    pss_v.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    pss_v
        .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
        .unwrap();
    pss_v.update(msg).unwrap();
    assert!(pss_v.verify(&pss_sig).unwrap());

    // 7. Fault injection: CorruptSignature produces an invalid signature
    send_control_command(
        &ctl_addr,
        &ControlRequest::SetFault {
            fault: FaultMode::CorruptSignature,
        },
    )
    .unwrap();
    session
        .sign_init(&Mechanism::Sha256RsaPkcs, sign_key)
        .unwrap();
    session
        .login(UserType::ContextSpecific, Some(&pin))
        .unwrap();
    session.sign_update(msg).unwrap();
    let bad_sig = session.sign_final().unwrap();
    let mut bad_v = Verifier::new(MessageDigest::sha256(), &sign_pubkey).unwrap();
    bad_v.update(msg).unwrap();
    assert!(!bad_v.verify(&bad_sig).unwrap_or(false));
    send_control_command(
        &ctl_addr,
        &ControlRequest::SetFault {
            fault: FaultMode::None,
        },
    )
    .unwrap();

    // 8. Live card removal & re-insertion + hot-swap to DNIe 4.0 ECDSA P-256
    send_control_command(&ctl_addr, &ControlRequest::SetPresent { present: false }).unwrap();
    assert!(pkcs11.get_slots_with_token().unwrap().is_empty());

    send_control_command(
        &ctl_addr,
        &ControlRequest::SwitchProfile {
            preset: Preset::Dnie40EcdsaP256,
        },
    )
    .unwrap();
    assert_eq!(pkcs11.get_slots_with_token().unwrap().len(), 1);
    session.login(UserType::User, Some(&pin)).unwrap();
    session
        .sign_init(&Mechanism::EcdsaSha256, sign_key)
        .expect("C_SignInit ECDSA");
    session
        .login(UserType::ContextSpecific, Some(&pin))
        .unwrap();
    session.sign_update(msg).unwrap();
    let ec_raw = session.sign_final().expect("ECDSA raw r||s");
    assert_eq!(ec_raw.len(), 64);

    session.logout().unwrap();
    drop(session);
    pkcs11.finalize().expect("C_Finalize");
}
