use super::*;
use crate::signing::keystore::{FileType, KeyStoreSelection};
use openssl::cms::{CMSOptions, CmsContentInfo};

#[path = "../../../../../crates/key-worker/tests/support/pkcs12_entries.rs"]
mod fixtures;
use fixtures::{Fixtures, ENTRY_PASSWORD, PASSWORD as PFX_PASSWORD};

#[test]
#[ignore = "requires OpenJDK, the built companion worker, Poppler and XMLSec"]
fn pkcs12_entry_selection_binds_review_to_original_key_and_chain() {
    let fixtures = Fixtures::new();
    let temp = tempfile::tempdir().unwrap();
    let pfx = temp.path().join("selected.p12");
    let encoded = fs::read(fixtures.store).unwrap();
    let pdf = include_bytes!("../../../../../crates/pades/tests/fixtures/document.pdf");
    let open = |algorithm| {
        fs::write(&pfx, &encoded).unwrap();
        KeyStoreSelection::load_from(
            &worker(),
            &pfx,
            PFX_PASSWORD.into(),
            FileType::Pkcs12,
            algorithm,
            &|| false,
        )
        .unwrap()
    };
    let mut ambiguous = open(None);
    assert!(!ambiguous.ready());
    ambiguous.selected = ambiguous.entries.iter().position(|entry| !entry.eligible);
    assert!(!ambiguous.ready());
    ambiguous.close().unwrap();
    let before = children();
    for (alias, algorithm, leaf, root, password) in [
        ("rsa", RSA, &fixtures.rsa, &fixtures.rsa_root, ""),
        ("ec", EC, &fixtures.ec, &fixtures.ec_root, ENTRY_PASSWORD),
    ] {
        let leaf_der = leaf.to_der().unwrap();
        let chain = vec![root.to_der().unwrap()];
        fs::write(temp.path().join("certificate.pem"), root.to_pem().unwrap()).unwrap();
        let mut browser = open(Some(algorithm));
        assert!(!browser.ready());
        assert_eq!(
            browser
                .entries
                .iter()
                .filter(|entry| entry.eligible)
                .count(),
            1
        );
        browser.selected = browser.entries.iter().position(|entry| entry.eligible);
        assert!(browser.ready());
        assert_eq!(browser.algorithm(), Some(algorithm));
        let (sender, receiver) = async_channel::bounded::<firmica_core::ReviewOutcome>(1);
        let browser = browser
            .prepare(
                ("browser document".into(), DOCUMENT.to_vec()),
                password.into(),
                Format::Cades(ContentMode::Detached),
                Some(algorithm),
                &|| sender.is_closed(),
            )
            .unwrap();
        receiver.close();
        assert!(matches!(
            browser.sign_for_browser_if_active(&|| sender.is_closed()),
            Err(Error::Cancelled)
        ));
        assert_eq!(children(), before);

        let mut browser = open(Some(algorithm));
        browser.selected = browser
            .entries
            .iter()
            .position(|entry| entry.alias == alias);
        let browser = browser
            .prepare(
                ("browser document".into(), DOCUMENT.to_vec()),
                password.into(),
                Format::Cades(ContentMode::Detached),
                Some(algorithm),
                &|| false,
            )
            .unwrap();
        let wire = browser
            .sign_for_browser(&AtomicBool::new(false))
            .unwrap()
            .into_wire();
        let (cert, signature) = wire.split_once('|').unwrap();
        use base64::{engine::general_purpose::URL_SAFE, Engine};
        assert_eq!(URL_SAFE.decode(cert).unwrap(), leaf_der);
        let mut cms = CmsContentInfo::from_der(&URL_SAFE.decode(signature).unwrap()).unwrap();
        let mut verified = Vec::new();
        cms.verify(
            None,
            None,
            Some(DOCUMENT),
            Some(&mut verified),
            CMSOptions::NO_SIGNER_CERT_VERIFY,
        )
        .unwrap();
        assert_eq!(verified, DOCUMENT);
        assert_eq!(children(), before);

        for (n, (format, document)) in [
            (Format::Cades(ContentMode::Detached), DOCUMENT),
            (Format::Pades(PdfOptions::default()), pdf.as_slice()),
            (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut store = open(None);
            store.selected = store
                .entries
                .iter()
                .position(|entry| entry.alias == alias && entry.eligible);
            assert!(store.ready());
            assert_eq!(store.needs_password(), algorithm == EC);
            assert_eq!(
                store.entries[store.selected.unwrap()]
                    .candidate
                    .identity()
                    .additional_certificates,
                chain
            );
            fs::write(&pfx, b"file replaced after loading").unwrap();
            let prepared = store
                .prepare(
                    ("local test".into(), document.to_vec()),
                    password.into(),
                    format.clone(),
                    None,
                    &|| false,
                )
                .unwrap();
            assert_eq!(
                prepared.review().certificate().fingerprint(),
                &openssl::sha::sha256(&leaf_der)
            );
            assert_eq!(prepared.review().algorithm(), algorithm);
            let destination = temp.path().join(format!("{alias}-{n}"));
            prepared
                .sign_and_save(&destination, &AtomicBool::new(false))
                .unwrap();
            assert_eq!(children(), before);
            let signed = fs::read(destination).unwrap();
            if matches!(format, Format::Cades(_)) {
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
                verify_pdf_or_xml(temp.path(), &format, &signed);
            }
        }
    }
}
