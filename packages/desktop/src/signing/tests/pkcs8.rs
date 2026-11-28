use super::*;
use crate::signing::pkcs8::Pkcs8Paths;
use openssl::{
    cms::{CMSOptions, CmsContentInfo},
    symm::Cipher,
};

#[test]
#[ignore = "requires the built companion worker, Poppler and XMLSec"]
fn encrypted_pkcs8_uses_the_existing_review_and_signature_formats() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path(), EC, false);
    let container = Pkcs12::from_der(&fs::read(temp.path().join("identity.p12")).unwrap()).unwrap();
    let test_key = container.parse2(PASSWORD).unwrap().pkey.unwrap();
    let encrypted = test_key
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), PASSWORD.as_bytes())
        .unwrap();
    let key = temp.path().join("encrypted.pem");
    fs::write(&key, encrypted).unwrap();
    let certificate = temp.path().join("certificate.pem");
    let input = temp.path().join("document");
    let before = children();
    let pdf = include_bytes!("../../../../../crates/pades/tests/fixtures/document.pdf");
    for (index, (format, bytes)) in [
        (Format::Cades(ContentMode::Detached), DOCUMENT),
        (Format::Pades(PdfOptions::default()), pdf.as_slice()),
        (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
    ]
    .into_iter()
    .enumerate()
    {
        fs::write(&input, bytes).unwrap();
        let pending = Prepared::open_pkcs8_from(
            &worker(),
            &input,
            Pkcs8Paths {
                key: key.clone(),
                leaf: certificate.clone(),
                additional: None,
            },
            PASSWORD.into(),
            format.clone(),
            &|| false,
        )
        .unwrap();
        assert_eq!(pending.review().algorithm(), EC);
        assert_eq!(pending.review().format(), &format);
        fs::write(&input, b"changed after review").unwrap();
        let output = temp.path().join(format!("signed-{index}"));
        pending
            .sign_and_save(&output, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(children(), before);
        let result = fs::read(output).unwrap();
        if matches!(format, Format::Cades(_)) {
            let mut cms = CmsContentInfo::from_der(&result).unwrap();
            let mut verified = Vec::new();
            cms.verify(
                None,
                None,
                Some(bytes),
                Some(&mut verified),
                CMSOptions::NO_SIGNER_CERT_VERIFY,
            )
            .unwrap();
            assert_eq!(verified, bytes);
        } else {
            verify_pdf_or_xml(temp.path(), &format, &result);
        }
    }
}
