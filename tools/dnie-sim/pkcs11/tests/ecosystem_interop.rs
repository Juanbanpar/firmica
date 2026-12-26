//! Multi-slot PKCS#11 v2.40 operational tests (`C_SetPIN`, `CKU_SO` + `C_InitPIN`,
//! `C_Verify`, `C_Decrypt`, `C_WaitForSlotEvent`) and independent external ecosystem
//! interop tests against Mozilla NSS (`modutil`/`certutil`) and Java `SunPKCS11`.

use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::Mechanism,
    object::{Attribute, ObjectClass},
    session::UserType,
    types::AuthPin,
};
use dnie_sim_core::{send_control_command, ControlRequest};
use openssl::{rsa::Padding, x509::X509};
use std::{net::TcpListener, path::PathBuf, process::Command};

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
    panic!("expected compiled `{filename}` under target directory");
}

fn free_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[test]
fn pkcs11_multislot_pin_change_puk_unblock_verify_decrypt_and_slot_events() {
    let port = free_loopback_port();
    let addr = format!("127.0.0.1:{port}");
    std::env::set_var("DNIE_SIM_SLOTS", "dnie30-rsa2048,empty,dnie40-ecdsa-p256");
    std::env::set_var("DNIE_SIM_AUTH_DECRYPT", "1");
    std::env::set_var("DNIE_SIM_CONTROL_PORT", port.to_string());

    let pkcs11 = Pkcs11::new(find_cdylib()).expect("load dnie-sim-pkcs11 cdylib");
    pkcs11
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .expect("C_Initialize");

    // 1. Multi-slot topology: 3 total slots (slot 0 = RSA-2048, slot 1 = empty, slot 2 = ECDSA P-256)
    let all_slots = pkcs11.get_all_slots().unwrap();
    assert_eq!(all_slots.len(), 3);
    let present_slots = pkcs11.get_slots_with_token().unwrap();
    assert_eq!(present_slots.len(), 2);

    let rsa_slot = present_slots[0];
    let ec_slot = present_slots[1];
    assert!(pkcs11
        .get_token_info(ec_slot)
        .unwrap()
        .model()
        .contains("EC256"));

    // 2. C_SetPIN (user PIN change) + C_Verify + C_Decrypt on slot 0 (RW session)
    let rw = pkcs11.open_rw_session(rsa_slot).unwrap();
    rw.login(UserType::User, Some(&AuthPin::new("12345678".into())))
        .unwrap();
    rw.set_pin(
        &AuthPin::new("12345678".into()),
        &AuthPin::new("87654321".into()),
    )
    .expect("C_SetPIN succeeds");

    // Sign + on-token C_Verify with CertAutenticacion (ID=01)
    let auth_priv = rw
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(vec![0x01]),
        ])
        .unwrap()[0];
    let auth_pub = rw
        .find_objects(&[
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::Id(vec![0x01]),
        ])
        .unwrap()[0];
    let auth_cert_obj = rw
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::Id(vec![0x01]),
        ])
        .unwrap()[0];
    let auth_cert_der = match &rw
        .get_attributes(auth_cert_obj, &[cryptoki::object::AttributeType::Value])
        .unwrap()[0]
    {
        Attribute::Value(v) => v.clone(),
        _ => panic!("expected CKA_VALUE"),
    };

    let msg = b"PKCS#11 C_Verify and C_Decrypt verification payload";
    let sig = rw.sign(&Mechanism::Sha256RsaPkcs, auth_priv, msg).unwrap();
    rw.verify(&Mechanism::Sha256RsaPkcs, auth_pub, msg, &sig)
        .expect("on-token C_Verify succeeds");
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0xFF;
    assert!(
        rw.verify(&Mechanism::Sha256RsaPkcs, auth_pub, msg, &bad_sig)
            .is_err(),
        "corrupted signature must fail C_Verify"
    );

    // Encrypt with auth public key via OpenSSL, decrypt on-token via C_Decrypt (CKM_RSA_PKCS)
    let pub_rsa = X509::from_der(&auth_cert_der)
        .unwrap()
        .public_key()
        .unwrap()
        .rsa()
        .unwrap();
    let plaintext = b"secret-session-key-32-bytes-test";
    let mut ciphertext = vec![0u8; pub_rsa.size() as usize];
    let ct_len = pub_rsa
        .public_encrypt(plaintext, &mut ciphertext, Padding::PKCS1)
        .unwrap();
    ciphertext.truncate(ct_len);
    let decrypted = rw
        .decrypt(&Mechanism::RsaPkcs, auth_priv, &ciphertext)
        .expect("C_Decrypt succeeds on auth key");
    assert_eq!(decrypted, plaintext);

    // 3. CKU_SO login with PUK + C_InitPIN resets user PIN
    rw.logout().unwrap();
    rw.login(UserType::So, Some(&AuthPin::new("1234567890123456".into())))
        .expect("CKU_SO login with PUK");
    rw.init_pin(&AuthPin::new("44445555".into()))
        .expect("C_InitPIN resets user PIN");
    rw.logout().unwrap();
    rw.login(UserType::User, Some(&AuthPin::new("44445555".into())))
        .expect("login with SO-reset PIN succeeds");
    drop(rw);

    // 4. C_WaitForSlotEvent (non-blocking) observes live hot-unplug via control server
    assert!(pkcs11.get_slot_event().unwrap().is_none());
    let resp = send_control_command(&addr, &ControlRequest::SetPresent { present: false }).unwrap();
    assert!(resp.ok);
    let ev_slot = pkcs11
        .get_slot_event()
        .unwrap()
        .expect("expected slot 0 removal event");
    assert_eq!(ev_slot, rsa_slot);
    assert!(pkcs11.get_slot_event().unwrap().is_none());

    let _ = pkcs11.finalize();
    std::env::remove_var("DNIE_SIM_SLOTS");
    std::env::remove_var("DNIE_SIM_AUTH_DECRYPT");
    std::env::remove_var("DNIE_SIM_CONTROL_PORT");
}

#[test]
#[ignore = "requires Mozilla NSS tools (modutil, certutil)"]
fn mozilla_nss_loads_dnie_sim_pkcs11_and_lists_certificates() {
    let dir = std::env::temp_dir().join(format!("dnie-sim-nss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db_arg = format!("sql:{}", dir.display());
    let cdylib = find_cdylib();

    // Initialize empty NSS SQLite DB with empty password
    let init = Command::new("certutil")
        .args(["-N", "--empty-password", "-d", &db_arg])
        .output()
        .expect("run certutil -N");
    assert!(
        init.status.success(),
        "certutil -N failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Register libdnie_sim_pkcs11.so via modutil
    let add = Command::new("modutil")
        .args([
            "-force",
            "-dbdir",
            &db_arg,
            "-add",
            "dnie-sim",
            "-libfile",
            &cdylib.to_string_lossy(),
        ])
        .output()
        .expect("run modutil -add");
    assert!(
        add.status.success(),
        "modutil -add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // List certificates from all tokens (including dnie-sim) with non-interactive PIN file
    let pin_file = dir.join("pin.txt");
    std::fs::write(&pin_file, "12345678\n").unwrap();
    let list = Command::new("certutil")
        .env_remove("DNIE_SIM_SLOTS")
        .env_remove("DNIE_SIM_CONTROL_PORT")
        .args([
            "-L",
            "-h",
            "all",
            "-d",
            &db_arg,
            "-f",
            &pin_file.to_string_lossy(),
        ])
        .output()
        .expect("run certutil -L");
    let stdout = String::from_utf8_lossy(&list.stdout);
    let stderr = String::from_utf8_lossy(&list.stderr);
    assert!(
        list.status.success(),
        "certutil -L failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("CertAutenticacion")
            && stdout.contains("CertFirma")
            && stdout.contains("AC DNIE 001 TEST"),
        "expected DNIe certs in NSS certutil -L output:\n{stdout}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires JDK (javac, java) with SunPKCS11"]
fn java_sunpkcs11_loads_dnie_sim_keystore_and_signs() {
    let dir = std::env::temp_dir().join(format!("dnie-sim-java-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cdylib = find_cdylib();

    let cfg_path = dir.join("dnie-sim.cfg");
    std::fs::write(
        &cfg_path,
        format!(
            "name = DnieSim\nlibrary = {}\nslot = 0\n",
            cdylib.to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();

    let java_src = dir.join("DnieSimSunPkcs11Test.java");
    std::fs::write(
        &java_src,
        r#"
import java.security.*;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;

public class DnieSimSunPkcs11Test {
    public static void main(String[] args) throws Exception {
        Provider p = Security.getProvider("SunPKCS11").configure(args[0]);
        Security.addProvider(p);
        KeyStore ks = KeyStore.getInstance("PKCS11", p);
        ks.load(null, "12345678".toCharArray());
        List<String> aliases = Collections.list(ks.aliases());
        System.out.println("ALIASES=" + aliases);
        if (!aliases.contains("CertAutenticacion") || !aliases.contains("CertFirma")) {
            throw new AssertionError("Missing DNIe aliases: " + aliases);
        }
        PrivateKey authKey = (PrivateKey) ks.getKey("CertAutenticacion", null);
        X509Certificate authCert = (X509Certificate) ks.getCertificate("CertAutenticacion");
        byte[] payload = "Java SunPKCS11 DNIe simulator test".getBytes("UTF-8");
        Signature sig = Signature.getInstance("SHA256withRSA", p);
        sig.initSign(authKey);
        sig.update(payload);
        byte[] signed = sig.sign();

        Signature ver = Signature.getInstance("SHA256withRSA");
        ver.initVerify(authCert.getPublicKey());
        ver.update(payload);
        if (!ver.verify(signed)) {
            throw new AssertionError("SunPKCS11 signature verification failed");
        }
        System.out.println("SUNPKCS11_OK");
    }
}
"#,
    )
    .unwrap();

    let compile = Command::new("javac")
        .arg(&java_src)
        .output()
        .expect("run javac");
    assert!(
        compile.status.success(),
        "javac failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let run = Command::new("java")
        .env_remove("DNIE_SIM_SLOTS")
        .env_remove("DNIE_SIM_CONTROL_PORT")
        .args([
            "-cp",
            &dir.to_string_lossy(),
            "DnieSimSunPkcs11Test",
            &cfg_path.to_string_lossy(),
        ])
        .output()
        .expect("run java DnieSimSunPkcs11Test");
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && stdout.contains("SUNPKCS11_OK"),
        "SunPKCS11 test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
