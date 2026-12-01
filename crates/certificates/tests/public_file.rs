#![cfg(target_os = "linux")]

use firmica_certificates::public_file::inspect_public_certificates;
use openssl::x509::X509;
use std::{fs, process::Command};

const DER: &[u8] = include_bytes!("../../../tests/fixtures/certificates/document-signer.der");

#[test]
fn openssl_pkcs7_collection_yields_public_certificates_in_pem_and_der() {
    let certificate = X509::from_der(DER).unwrap();
    let pem = certificate.to_pem().unwrap();
    let temp = tempfile::tempdir().unwrap();
    let file = temp.path().join("certificate.pem");
    fs::write(&file, &pem).unwrap();
    assert_eq!(inspect_public_certificates(&pem).unwrap(), [DER]);
    for output in ["DER", "PEM"] {
        let collection = Command::new("openssl")
            .args(["crl2pkcs7", "-nocrl", "-certfile"])
            .arg(&file)
            .args(["-certfile"])
            .arg(&file)
            .args(["-outform", output])
            .output()
            .unwrap();
        assert!(
            collection.status.success(),
            "{}",
            String::from_utf8_lossy(&collection.stderr)
        );
        assert_eq!(
            inspect_public_certificates(&collection.stdout).unwrap(),
            [DER, DER]
        );
    }
}
