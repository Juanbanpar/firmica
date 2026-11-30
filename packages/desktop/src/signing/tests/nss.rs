use super::*;
use crate::signing::native::{register, NativeSource};
use firmica_providers::nss::NssProvider;
use openssl::cms::{CMSOptions, CmsContentInfo};

fn nss_tool(name: &str) -> Command {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::var_os("FIRMICA_TEST_NSS_TOOLS").map_or_else(
        || PathBuf::from(&file),
        |dir| PathBuf::from(dir).join(&file),
    );
    Command::new(path)
}

#[test]
#[ignore = "requires NSS CLI tools, packaged worker, Poppler and XMLSec"]
fn nss_signs_all_desktop_formats_after_review() {
    let pdf = include_bytes!("../../../../../crates/pades/tests/fixtures/document.pdf");
    for (source, algorithm, locked) in [
        #[cfg(target_os = "linux")]
        (NativeSource::SharedNss, RSA, false),
        #[cfg(not(target_os = "linux"))]
        (NativeSource::Firefox, RSA, false),
        (NativeSource::Firefox, EC, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path(), algorithm, false);
        let database = temp.path().join("perfíl");
        fs::create_dir(&database).unwrap();
        let password = temp.path().join("synthetic-primary-password.txt");
        fs::write(&password, format!("{PASSWORD}\n")).unwrap();

        let mut init = nss_tool("certutil");
        init.current_dir(&database).args(["-N", "-d", "sql:."]);
        let mut import = nss_tool("pk12util");
        import
            .current_dir(&database)
            .args(["-d", "sql:.", "-W", PASSWORD, "-i"])
            .arg(temp.path().join("identity.p12"));
        if locked {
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
        let credentials = || {
            if locked {
                Credentials::Password(PASSWORD.into())
            } else {
                Credentials::None
            }
        };
        let prepare_browser = |algorithm, cancelled: &dyn Fn() -> bool| {
            Prepared::open_native_from_registry_if_active(
                ("Browser document".into(), DOCUMENT.to_vec()),
                source,
                &candidate,
                credentials(),
                (Some(algorithm), Format::Cades(ContentMode::Detached)),
                setup_registry().0,
                cancelled,
            )
        };
        let mismatched = if algorithm == RSA { EC } else { RSA };
        let before = children();
        assert!(matches!(
            prepare_browser(mismatched, &|| false),
            Err(Error::Approval(ApprovalError::UnsupportedAlgorithm))
        ));
        assert!(matches!(
            prepare_browser(algorithm, &|| true),
            Err(Error::Cancelled)
        ));
        let (send, receive) = async_channel::bounded::<firmica_core::ReviewOutcome>(1);
        let authorized = prepare_browser(algorithm, &|| send.is_closed()).unwrap();
        receive.close();
        assert!(matches!(
            authorized.sign_for_browser_if_active(&|| send.is_closed()),
            Err(Error::Cancelled)
        ));
        let browser = prepare_browser(algorithm, &|| false).unwrap();
        assert_eq!(browser.native_source(), Some(source));
        let response = browser
            .sign_for_browser(&AtomicBool::new(false))
            .unwrap()
            .into_wire();
        let (certificate, signature) = response.split_once('|').unwrap();
        use base64::Engine;
        let decode = |value| {
            base64::engine::general_purpose::URL_SAFE
                .decode(value)
                .unwrap()
        };
        assert_eq!(decode(certificate), candidate.identity().certificate_der);
        let mut cms = CmsContentInfo::from_der(&decode(signature)).unwrap();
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
            let credential = credentials();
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
