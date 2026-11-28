use super::*;
use crate::signing::native::{register, NativeSource};
use firmica_providers::nss::NssProvider;
use openssl::cms::{CMSOptions, CmsContentInfo};

#[test]
#[ignore = "requires NSS CLI tools, packaged worker, Poppler and XMLSec"]
fn nss_signs_all_desktop_formats_after_review() {
    let pdf = include_bytes!("../../../../../crates/pades/tests/fixtures/document.pdf");
    for (source, algorithm) in [(NativeSource::SharedNss, RSA), (NativeSource::Firefox, EC)] {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path(), algorithm, false);
        let database = temp.path().join("profile");
        fs::create_dir(&database).unwrap();
        let sql = format!("sql:{}", database.display());
        let password = temp.path().join("synthetic-primary-password.txt");
        fs::write(&password, format!("{PASSWORD}\n")).unwrap();

        let mut init = Command::new("certutil");
        init.args(["-N", "-d", &sql]);
        let mut import = Command::new("pk12util");
        import
            .args(["-d", &sql, "-W", PASSWORD, "-i"])
            .arg(temp.path().join("identity.p12"));
        if source == NativeSource::Firefox {
            init.arg("-f").arg(&password);
            import.arg("-k").arg(&password);
        } else {
            init.arg("--empty-password");
        }
        for command in [&mut init, &mut import] {
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let setup_registry =
            || register(NssProvider::new(worker(), database.clone()).unwrap()).unwrap();
        let (registry, id) = setup_registry();
        let mut candidates = registry.discover(&id).unwrap();
        assert_eq!(candidates.len(), 1);
        let candidate = candidates.pop().unwrap();
        let path = temp.path().join("input");
        for (index, (format, input)) in [
            (Format::Cades(ContentMode::Detached), DOCUMENT),
            (Format::Pades(PdfOptions::default()), pdf.as_slice()),
            (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            fs::write(&path, input).unwrap();
            let credential = if source == NativeSource::Firefox {
                Credentials::Password(PASSWORD.into())
            } else {
                Credentials::None
            };
            let before = children();
            let prepared = Prepared::open_native_from_registry(
                &path,
                source,
                &candidate,
                credential,
                format.clone(),
                setup_registry(),
            )
            .unwrap();
            assert_eq!(
                prepared.review().certificate().fingerprint(),
                candidate.fingerprint()
            );
            assert_eq!(prepared.review().algorithm(), algorithm);
            fs::write(&path, b"modified after review").unwrap();
            let output = temp.path().join(format!("signed-{index}"));
            prepared
                .sign_and_save(&output, &AtomicBool::new(false))
                .unwrap();
            assert_eq!(children(), before);
            let signed = fs::read(output).unwrap();
            if format == Format::Cades(ContentMode::Detached) {
                let mut cms = CmsContentInfo::from_der(&signed).unwrap();
                let mut verified = Vec::new();
                cms.verify(
                    None,
                    None,
                    Some(input),
                    Some(&mut verified),
                    CMSOptions::NO_SIGNER_CERT_VERIFY,
                )
                .unwrap();
                assert_eq!(verified, input);
            } else {
                verify_pdf_or_xml(temp.path(), &format, &signed);
            }
        }
    }
}
