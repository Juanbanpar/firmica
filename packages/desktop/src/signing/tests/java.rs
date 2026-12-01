use super::*;
use crate::signing::keystore::{FileType, KeyStoreSelection};
use firmica_providers::keystore::JavaFormat;
use openssl::cms::{CMSOptions, CmsContentInfo};

#[test]
#[ignore = "requires keytool, the built companion worker, Poppler and XMLSec"]
fn java_store_selection_freezes_file_and_signs_with_separate_entry_password() {
    const STORE_PASSWORD: &str = "synthetic-store-pass";
    const ENTRY_PASSWORD: &str = "synthetic-entry-pass";
    let pdf = include_bytes!("../../../../../crates/pades/tests/fixtures/document.pdf");
    for (format, name, algorithm, key_algorithm) in [
        (JavaFormat::Jks, "JKS", RSA, "RSA"),
        (JavaFormat::Jceks, "JCEKS", EC, "EC"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("identities.store");
        let mut keytool = Command::new("keytool");
        keytool.args(["-genkeypair", "-keyalg", key_algorithm]);
        if algorithm == EC {
            keytool.args(["-groupname", "secp256r1"]);
        } else {
            keytool.args(["-keysize", "2048"]);
        }
        let output = keytool
            .args([
                "-alias",
                "synthetic",
                "-dname",
                "CN=Synthetic Java",
                "-ext",
                "KU=digitalSignature",
                "-keypass",
                ENTRY_PASSWORD,
                "-storetype",
                name,
                "-storepass",
                STORE_PASSWORD,
                "-keystore",
            ])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = fs::read(&path).unwrap();
        let load = |expected, fixed| {
            KeyStoreSelection::load_from(
                &worker(),
                &path,
                STORE_PASSWORD.into(),
                FileType::Java(Some(expected)),
                fixed,
                &|| false,
            )
        };
        let other = if format == JavaFormat::Jks {
            JavaFormat::Jceks
        } else {
            JavaFormat::Jks
        };
        assert!(load(other, None).is_err());
        let incompatible = if algorithm == RSA { EC } else { RSA };
        let rejected = load(format, Some(incompatible)).unwrap();
        assert!(!rejected.entries[0].eligible);
        rejected.close().unwrap();
        let before = children();
        for (signature_format, document) in [
            (Format::Cades(ContentMode::Detached), DOCUMENT),
            (Format::Pades(PdfOptions::default()), pdf.as_slice()),
            (Format::Xades(XmlMode::Enveloped), b"<doc/>".as_slice()),
        ] {
            fs::write(&path, &bytes).unwrap();
            let mut store = load(format, Some(algorithm)).unwrap();
            assert_eq!(store.entries.len(), 1);
            assert_eq!(store.entries[0].alias, "synthetic");
            let certificate = &store.entries[0].candidate.identity().certificate_der;
            fs::write(
                temp.path().join("certificate.pem"),
                X509::from_der(certificate).unwrap().to_pem().unwrap(),
            )
            .unwrap();
            assert!(!store.ready());
            store.selected = Some(0);
            assert!(store.ready());
            fs::write(&path, b"replacement after review selection").unwrap();
            let pending = store
                .prepare(
                    ("synthetic browser document".into(), document.to_vec()),
                    ENTRY_PASSWORD.into(),
                    signature_format.clone(),
                    Some(algorithm),
                    &|| false,
                )
                .unwrap();
            assert_eq!(pending.review().algorithm(), algorithm);
            let response = pending
                .sign_for_browser(&AtomicBool::new(false))
                .unwrap()
                .into_wire();
            assert_eq!(children(), before);
            let (_, signature) = response.split_once('|').unwrap();
            use base64::Engine;
            let signed = base64::engine::general_purpose::URL_SAFE
                .decode(signature)
                .unwrap();
            if matches!(signature_format, Format::Cades(_)) {
                let mut cms = CmsContentInfo::from_der(&signed).unwrap();
                let mut verified = Vec::new();
                cms.verify(
                    None,
                    None,
                    Some(document),
                    Some(&mut verified),
                    CMSOptions::NO_SIGNER_CERT_VERIFY,
                )
                .unwrap();
                assert_eq!(verified, document);
            } else {
                verify_pdf_or_xml(temp.path(), &signature_format, &signed);
            }
        }
    }
}
