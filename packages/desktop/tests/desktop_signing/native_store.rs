use super::*;
use desktop::signing::native::{discover_if_active, NativeSource};
use firmica_providers::CertificateCandidate;
use openssl::cms::{CMSOptions, CmsContentInfo};

pub(super) fn exercise(
    source: NativeSource,
    algorithm: SignatureAlgorithm,
    profile: &str,
    der: &[u8],
    remove: impl FnOnce(),
) {
    let discovery = discover_if_active(source, &|| false).unwrap();
    let candidate = discovery
        .certificates
        .into_iter()
        .find(|candidate| candidate.identity().certificate_der == der)
        .expect("synthetic certificate must be listed by its exact DER");
    assert_eq!(candidate.capabilities()[0].algorithm, algorithm);

    let evidence = std::env::var_os("FIRMICA_TEST_NATIVE_SIGNATURES")
        .filter(|path| !path.is_empty())
        .map(|path| {
            let path = PathBuf::from(path).join(profile);
            fs::create_dir_all(&path).unwrap();
            let certificate = X509::from_der(der).unwrap().to_pem().unwrap();
            fs::write(path.join("certificate.pem"), certificate).unwrap();
            path
        });

    let directory = tempfile::tempdir().unwrap();
    let input = directory.path().join("document");
    let cancelled = AtomicBool::new(false);
    for (format, document) in [
        (Format::cades(ContentMode::Attached), DOCUMENT),
        (Format::Pades(PdfOptions::default()), PDF),
        (Format::xades(XmlMode::Enveloped), b"<document/>".as_slice()),
    ] {
        fs::write(&input, document).unwrap();
        let pending = open_configured(
            &input,
            source,
            &candidate,
            firmica_providers::Credentials::None,
            format.clone(),
        )
        .unwrap();
        assert_eq!(
            pending.native_source(),
            Some(discovery.locations[candidate.reference().provider()].source)
        );
        assert_eq!(
            pending.review().certificate().fingerprint(),
            candidate.fingerprint()
        );
        assert_eq!(pending.review().algorithm(), algorithm);
        assert_eq!(pending.review().format(), &format);
        fs::write(&input, b"changed after review").unwrap();

        let target = directory
            .path()
            .join(format!("signature.{}", format.extension()));
        pending.sign_and_save(&target, &cancelled).unwrap();
        let bytes = fs::read(&target).unwrap();
        if let Some(path) = &evidence {
            fs::write(path.join(target.file_name().unwrap()), &bytes).unwrap();
        }
        match format {
            Format::Cades(_) => {
                let mut signature = CmsContentInfo::from_der(&bytes).unwrap();
                let mut content = Vec::new();
                signature
                    .verify(
                        None,
                        None,
                        None,
                        Some(&mut content),
                        CMSOptions::NO_SIGNER_CERT_VERIFY,
                    )
                    .unwrap();
                assert_eq!(content, DOCUMENT);
            }
            Format::Pades(_) => assert!(bytes.starts_with(PDF) && bytes.len() > PDF.len()),
            Format::Xades(_) => assert!(String::from_utf8(bytes)
                .unwrap()
                .contains("<ds:SignatureValue")),
            Format::Asic(_) | Format::Jades(_) | _ => assert!(!bytes.is_empty()),
        }
    }

    let cancelled_output = directory.path().join("cancelled.csig");
    let format = Format::cades(ContentMode::Attached);
    assert!(matches!(
        open_configured(
            &input,
            source,
            &candidate,
            firmica_providers::Credentials::None,
            format.clone()
        )
        .unwrap()
        .sign_and_save(&cancelled_output, &AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    assert!(!cancelled_output.exists());
    let pending = open_configured(
        &input,
        source,
        &candidate,
        firmica_providers::Credentials::None,
        format.clone(),
    )
    .unwrap();
    remove();
    let stale_output = directory.path().join("stale.csig");
    assert!(pending.sign_and_save(&stale_output, &cancelled).is_err());
    assert!(!stale_output.exists());
    assert!(matches!(
        open_configured(
            &input,
            source,
            &candidate,
            firmica_providers::Credentials::None,
            format
        ),
        Err(Error::Provider(firmica_providers::Error::StaleIdentity))
    ));
}

fn open_configured(
    path: &Path,
    source: NativeSource,
    candidate: &CertificateCandidate,
    credentials: Credentials,
    format: Format,
) -> Result<Prepared, Error> {
    let document = read_document(path)?;
    let (source, registry) = source.resolve(candidate, &|| false)?;
    Prepared::open_native(
        document,
        source,
        candidate,
        credentials,
        (None, format),
        registry,
        &|| false,
    )
}
