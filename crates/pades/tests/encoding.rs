use firmica_pades::{
    page_transforms, preflight, sign, Appearance, AppearanceStyle, DrawingPosition, PadesError,
    PdfOptions, SignaturePlacement,
};
use firmica_signing::software_key::SoftwareKey;
use firmica_signing::{
    verification::Integrity, CertificateIdentity, SignatureAlgorithm, SigningKey,
};
use lopdf::{dictionary, Document, Object, Stream};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509Name, X509},
};
use std::{fs, process::Command, time::SystemTime};

fn key(algorithm: SignatureAlgorithm) -> SoftwareKey {
    let private = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPkcs1v15Sha512
        | SignatureAlgorithm::RsaPkcs1v15Sha3_256
        | SignatureAlgorithm::RsaPkcs1v15Sha3_384
        | SignatureAlgorithm::RsaPkcs1v15Sha3_512
        | SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512
        | SignatureAlgorithm::RsaPssSha3_256
        | SignatureAlgorithm::RsaPssSha3_384
        | SignatureAlgorithm::RsaPssSha3_512 => {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        }
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaP256Sha3_256 => {
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
            )
            .unwrap()
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaP384Sha3_384 => {
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
            )
            .unwrap()
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaP521Sha3_512 => {
            PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
            )
            .unwrap()
        }
        SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P384R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        SignatureAlgorithm::Ed448 => PKey::generate_ed448().unwrap(),
        other => panic!("unexpected algorithm in default PAdES fixture: {other:?}"),
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "Firmica synthetic PDF test")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&private).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let md = if algorithm.is_eddsa() {
        MessageDigest::null()
    } else {
        MessageDigest::sha256()
    };
    cert.sign(&private, md).unwrap();
    SoftwareKey::from_pkcs8_der(
        &private.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert.build().to_der().unwrap(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

fn pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let font =
        doc.add_object(dictionary! {"Type"=>"Font", "Subtype"=>"Type1", "BaseFont"=>"Helvetica"});
    let content = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 20 Tf 50 700 Td (Original document) Tj ET".to_vec(),
    ));
    let page = doc.add_object(dictionary! {"Type"=>"Page", "Parent"=>pages,
    "MediaBox"=>vec![0.into(),0.into(),595.into(),842.into()], "Contents"=>content,
    "Resources"=>dictionary! {"Font"=>dictionary! {"F1"=>font}}});
    doc.set_object(
        pages,
        dictionary! {"Type"=>"Pages", "Kids"=>vec![page.into()], "Count"=>1},
    );
    let catalog = doc.add_object(dictionary! {"Type"=>"Catalog", "Pages"=>pages});
    doc.trailer.set("Root", catalog);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn signatures(bytes: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let doc = Document::load_mem(bytes).unwrap();
    doc.objects
        .values()
        .filter_map(|o| {
            let d = o.as_dict().ok()?;
            if d.get(b"Type").ok()?.as_name().ok()? != b"Sig" {
                return None;
            }
            let r: Vec<usize> = d
                .get(b"ByteRange")
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|o| o.as_i64().unwrap() as usize)
                .collect();
            assert_eq!(r.len(), 4);
            assert_eq!(r[0], 0);
            let mut data = bytes[r[0]..r[0] + r[1]].to_vec();
            data.extend_from_slice(&bytes[r[2]..r[2] + r[3]]);
            Some((d.get(b"Contents").unwrap().as_str().unwrap().to_vec(), data))
        })
        .collect()
}

fn verify(bytes: &[u8]) -> bool {
    signatures(bytes).iter().all(|(cms, data)| {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("sig.der"), cms).unwrap();
        fs::write(temp.path().join("data"), data).unwrap();
        Command::new("openssl")
            .current_dir(temp.path())
            .args([
                "cms",
                "-verify",
                "-binary",
                "-inform",
                "DER",
                "-in",
                "sig.der",
                "-content",
                "data",
                "-noverify",
                "-out",
                "verified",
            ])
            .output()
            .unwrap()
            .status
            .success()
    })
}

#[test]
fn rsa_and_ec_incremental_signatures_preserve_revisions_and_verify_with_openssl() {
    for &algorithm in SignatureAlgorithm::ALL {
        if algorithm == SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 || algorithm.is_pqc() {
            // Brainpool P-512r1 is verify-only in SoftwareKey; PQC is tested in `firmica-engine`.
            continue;
        }
        let mut key = key(algorithm);
        let original = pdf();
        let first = sign(
            &mut key,
            &original,
            algorithm,
            &PdfOptions::default(),
            SystemTime::now(),
        )
        .unwrap();
        assert!(first.starts_with(&original));
        assert_eq!(signatures(&first).len(), 1);
        assert!(verify(&first));
        let second = sign(
            &mut key,
            &first,
            algorithm,
            &PdfOptions {
                appearance: Some(Appearance::single(
                    1,
                    [40., 30., 400., 70.],
                    "Signed by synthetic test (not trusted)".into(),
                )),
                ..Default::default()
            },
            SystemTime::now(),
        )
        .unwrap();
        assert!(second.starts_with(&first));
        assert_eq!(signatures(&second).len(), 2);
        assert!(verify(&second));
        let mut tampered = second;
        let at = tampered
            .windows(17)
            .position(|w| w == b"Original document")
            .unwrap();
        tampered[at] = b'X';
        assert!(!verify(&tampered));
    }
}

#[test]
fn verification_distinguishes_signed_revisions_and_rejects_tampering() {
    use firmica_signing::verification::Integrity;

    let original = pdf();
    assert!(firmica_pades::verify(&original).unwrap().is_empty());
    let algorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    let mut key = key(algorithm);
    let options = PdfOptions {
        appearance: Some(Appearance {
            placements: vec![SignaturePlacement {
                page: 1,
                rectangle: [40., 30., 400., 95.],
            }],
            text: "Titular: María Pérez\nEmisor: Certificación".into(),
            template: None,
            drawing: vec![vec![[10, 800], [150, 100], [999, 300]]],
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle::default(),
        }),
        ..Default::default()
    };
    let preview = firmica_pades::preview(&original, &options)
        .unwrap()
        .unwrap();
    assert!(firmica_pades::verify(&preview).unwrap().is_empty());
    let first = sign(&mut key, &original, algorithm, &options, SystemTime::now()).unwrap();
    let preview_pdf = Document::load_mem(&preview).unwrap();
    let signed_pdf = Document::load_mem(&first).unwrap();
    let appearance_stream = |document: &Document| {
        let page = *document.get_pages().get(&1).unwrap();
        let annotation = document
            .get_dictionary(page)
            .unwrap()
            .get(b"Annots")
            .unwrap()
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .as_reference()
            .unwrap();
        let appearance = document
            .get_dictionary(annotation)
            .unwrap()
            .get(b"AP")
            .unwrap()
            .as_dict()
            .unwrap()
            .get(b"N")
            .unwrap()
            .as_reference()
            .unwrap();
        document
            .get_object(appearance)
            .unwrap()
            .as_stream()
            .unwrap()
            .content
            .clone()
    };
    let stream = appearance_stream(&signed_pdf);
    assert_eq!(stream, appearance_stream(&preview_pdf));
    assert!(String::from_utf8_lossy(&stream).contains("4D6172ED612050E972657A"));
    let single = firmica_pades::verify(&first).unwrap();
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].signature.status, Integrity::Valid);
    assert!(!single[0].later_revision);
    let second = sign(
        &mut key,
        &first,
        algorithm,
        &PdfOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    let double = firmica_pades::verify(&second).unwrap();
    assert_eq!(double.len(), 2);
    assert!(double
        .iter()
        .all(|check| check.signature.status == Integrity::Valid));
    assert_eq!(
        double.iter().filter(|check| check.later_revision).count(),
        1
    );
    let mut tampered = second;
    let at = tampered
        .windows(17)
        .position(|w| w == b"Original document")
        .unwrap();
    tampered[at] = b'X';
    let checks = firmica_pades::verify(&tampered).unwrap();
    assert!(checks
        .iter()
        .all(|check| check.signature.status == Integrity::Invalid));
}

#[test]
fn rejects_malformed_restricted_and_invalid_appearance_inputs() {
    assert_eq!(
        preflight(b"not a PDF", &PdfOptions::default()),
        Err(PadesError::InvalidPdf)
    );
    let original = pdf();
    for appearance in [
        Appearance {
            placements: Vec::new(),
            text: "test".into(),
            template: None,
            drawing: Vec::new(),
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle::default(),
        },
        Appearance::single(0, [1., 1., 2., 2.], "test".into()),
        Appearance::single(1, [1., 1., f32::NAN, 2.], "test".into()),
        Appearance::single(1, [1., 1., 999., 2.], "test".into()),
        Appearance::single(1, [1., 1., 2., 2.], "\n".into()),
    ] {
        assert_eq!(
            preflight(
                &original,
                &PdfOptions {
                    appearance: Some(appearance),
                    ..Default::default()
                }
            ),
            Err(PadesError::InvalidAppearance)
        );
    }
    for restriction in ["Perms", "AcroForm", "NestedLock"] {
        let mut doc = Document::load_mem(&original).unwrap();
        let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        let value = if restriction == "NestedLock" {
            Object::Dictionary(
                dictionary! {"Fields"=>vec![Object::Dictionary(dictionary! {"FT"=>"Sig","Lock"=>dictionary! {}})]},
            )
        } else if restriction == "AcroForm" {
            Object::Dictionary(dictionary! {"XFA"=>Object::Null})
        } else {
            Object::Dictionary(dictionary! {})
        };
        doc.get_object_mut(root)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set(
                if restriction == "NestedLock" {
                    "AcroForm"
                } else {
                    restriction
                },
                value,
            );
        let mut bytes = Vec::new();
        doc.save_to(&mut bytes).unwrap();
        assert_eq!(
            preflight(&bytes, &PdfOptions::default()),
            Err(PadesError::UnsupportedPdf)
        );
    }
}

#[test]
#[ignore = "requires Poppler pdfsig and pdftoppm"]
fn poppler_independently_verifies_both_revisions_and_renders_appearance() {
    for algorithm in [
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        SignatureAlgorithm::RsaPkcs1v15Sha384,
        SignatureAlgorithm::RsaPkcs1v15Sha512,
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::EcdsaP384Sha384,
    ] {
        let temp = tempfile::tempdir().unwrap();
        let mut key = key(algorithm);
        let first = sign(
            &mut key,
            &pdf(),
            algorithm,
            &PdfOptions::default(),
            SystemTime::now(),
        )
        .unwrap();
        let second = sign(
            &mut key,
            &first,
            algorithm,
            &PdfOptions {
                appearance: Some(Appearance::single(
                    1,
                    [40., 30., 400., 70.],
                    "Firmica independent verification".into(),
                )),
                ..Default::default()
            },
            SystemTime::now(),
        )
        .unwrap();
        fs::write(temp.path().join("signed.pdf"), &second).unwrap();
        let result = Command::new("pdfsig")
            .current_dir(temp.path())
            .args(["-nocert", "signed.pdf"])
            .output()
            .expect("Poppler pdfsig required");
        let text = String::from_utf8_lossy(&result.stdout);
        assert!(result.status.success(), "{text}");
        assert_eq!(text.matches("Signature is Valid").count(), 2, "{text}");
        let result = Command::new("pdftoppm")
            .current_dir(temp.path())
            .args([
                "-singlefile",
                "-scale-to",
                "800",
                "-png",
                "signed.pdf",
                "page",
            ])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(temp.path().join("page.png").metadata().unwrap().len() > 1000);
        if let Ok(destination) = std::env::var("FIRMICA_PDF_TEST_OUTPUT") {
            fs::copy(temp.path().join("page.png"), &destination).unwrap();
            fs::write(
                std::path::Path::new(&destination).with_extension("input.pdf"),
                pdf(),
            )
            .unwrap();
        }
    }
}

fn two_page_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.7");
    let pages = doc.new_object_id();
    let font =
        doc.add_object(dictionary! {"Type"=>"Font", "Subtype"=>"Type1", "BaseFont"=>"Helvetica"});
    let resources = doc.add_object(dictionary! {"Font" => dictionary! {"F1" => font}});
    let content1 = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 18 Tf 50 700 Td (Page one) Tj ET".to_vec(),
    ));
    let content2 = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 18 Tf 50 400 Td (Page two) Tj ET".to_vec(),
    ));
    let page1 = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => resources, "Contents" => content1,
    });
    let page2 = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "MediaBox" => vec![0.into(), 0.into(), 842.into(), 595.into()],
        "Rotate" => 90,
        "Resources" => resources, "Contents" => content2,
    });
    doc.objects.insert(
        pages,
        Object::Dictionary(
            dictionary! {"Type" => "Pages", "Kids" => vec![page1.into(), page2.into()], "Count" => 2},
        ),
    );
    let catalog = doc.add_object(dictionary! {"Type" => "Catalog", "Pages" => pages});
    doc.trailer.set("Root", catalog);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

#[test]
fn signs_and_previews_multiple_pages_and_coordinates_with_valid_transforms() {
    use firmica_signing::verification::Integrity;

    let original = two_page_pdf();
    let transforms = page_transforms(&original).unwrap();
    assert_eq!(transforms.len(), 2);
    // Page 1: upright 595x842
    assert!((transforms[0][0] - 1.0 / 595.0).abs() < 1e-9);
    assert!((transforms[0][3] + 1.0 / 842.0).abs() < 1e-9);
    // Page 2: rotated 90 degrees, 842x595
    assert!((transforms[1][1] - 1.0 / 842.0).abs() < 1e-9);
    assert!((transforms[1][2] - 1.0 / 595.0).abs() < 1e-9);

    let options = PdfOptions {
        appearance: Some(Appearance {
            placements: vec![
                SignaturePlacement {
                    page: 1,
                    rectangle: [40., 40., 240., 100.],
                },
                SignaturePlacement {
                    page: 1,
                    rectangle: [300., 40., 500., 100.],
                },
                SignaturePlacement {
                    page: 2,
                    rectangle: [50., 50., 250., 120.],
                },
            ],
            text: "Firmado por María Pérez\nFecha: 04/12/2026".into(),
            template: None,
            drawing: Vec::new(),
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle {
                drawing_position: DrawingPosition::BesideText,
                border: true,
                ..AppearanceStyle::default()
            },
        }),
        ..Default::default()
    };
    let preview = firmica_pades::preview(&original, &options)
        .unwrap()
        .unwrap();
    let preview_doc = Document::load_mem(&preview).unwrap();
    let p1_annots = preview_doc
        .get_dictionary(*preview_doc.get_pages().get(&1).unwrap())
        .unwrap()
        .get(b"Annots")
        .unwrap()
        .as_array()
        .unwrap();
    let p2_annots = preview_doc
        .get_dictionary(*preview_doc.get_pages().get(&2).unwrap())
        .unwrap()
        .get(b"Annots")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(p1_annots.len(), 2);
    assert_eq!(p2_annots.len(), 1);

    let algorithm = SignatureAlgorithm::EcdsaP256Sha256;
    let mut key = key(algorithm);
    let signed = sign(&mut key, &original, algorithm, &options, SystemTime::now()).unwrap();
    assert!(verify(&signed));
    let checks = firmica_pades::verify(&signed).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    assert!(!checks[0].later_revision);
    let signed_doc = Document::load_mem(&signed).unwrap();
    let signed_p1 = signed_doc
        .get_dictionary(*signed_doc.get_pages().get(&1).unwrap())
        .unwrap()
        .get(b"Annots")
        .unwrap()
        .as_array()
        .unwrap();
    let signed_p2 = signed_doc
        .get_dictionary(*signed_doc.get_pages().get(&2).unwrap())
        .unwrap()
        .get(b"Annots")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(signed_p1.len(), 2);
    assert_eq!(signed_p2.len(), 1);
}

#[test]
#[ignore = "requires Poppler pdfsig and pdftoppm"]
fn poppler_verifies_multipage_multicoordinate_styled_appearance() {
    let temp = tempfile::tempdir().unwrap();
    let original = two_page_pdf();
    let algorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    let mut key = key(algorithm);
    let options = PdfOptions {
        appearance: Some(Appearance {
            placements: vec![
                SignaturePlacement {
                    page: 1,
                    rectangle: [40., 40., 260., 110.],
                },
                SignaturePlacement {
                    page: 1,
                    rectangle: [310., 40., 530., 110.],
                },
                SignaturePlacement {
                    page: 2,
                    rectangle: [50., 50., 290., 120.],
                },
            ],
            text: "Firmado por María Pérez\nEmisor: FNMT\nFecha: 04/12/2026".into(),
            template: None,
            drawing: vec![vec![[50, 800], [300, 180], [650, 720], [940, 260]]],
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle {
                drawing_position: DrawingPosition::BesideText,
                border: true,
                ..AppearanceStyle::default()
            },
        }),
        reason: Some("Aprobación de resolución".into()),
        location: Some("A Coruña".into()),
        contact_info: Some("soporte@ejemplo.es".into()),
        deferred_pages: Vec::new(),
        ..PdfOptions::default()
    };
    let signed = sign(&mut key, &original, algorithm, &options, SystemTime::now()).unwrap();
    fs::write(temp.path().join("multi.pdf"), &signed).unwrap();
    let sig_check = Command::new("pdfsig")
        .current_dir(temp.path())
        .args(["-nocert", "multi.pdf"])
        .output()
        .expect("Poppler pdfsig required");
    let stdout = String::from_utf8_lossy(&sig_check.stdout);
    assert!(sig_check.status.success(), "{stdout}");
    assert_eq!(stdout.matches("Signature is Valid").count(), 1, "{stdout}");
    let render = Command::new("pdftoppm")
        .current_dir(temp.path())
        .args(["-scale-to", "800", "-png", "multi.pdf", "page"])
        .output()
        .unwrap();
    assert!(
        render.status.success(),
        "{}",
        String::from_utf8_lossy(&render.stderr)
    );
    assert!(temp.path().join("page-1.png").metadata().unwrap().len() > 1000);
    assert!(temp.path().join("page-2.png").metadata().unwrap().len() > 1000);
}

#[test]
fn last_page_resolution_and_spanish_pdf_metadata_round_trip() {
    use firmica_pades::{resolve_pages, AppearanceFont, AppearanceFontStyle, PageTarget};

    let original = two_page_pdf();
    let mut options = PdfOptions {
        appearance: Some(Appearance::single(
            1,
            [50., 50., 250., 110.],
            "Firmado en última página".into(),
        )),
        deferred_pages: vec![PageTarget::FromEnd(1)],
        reason: Some("Aprobación de resolución".into()),
        location: Some("A Coruña".into()),
        contact_info: Some("soporte@ejemplo.es".into()),
        ..PdfOptions::default()
    };
    resolve_pages(&original, &mut options).unwrap();
    assert!(options.deferred_pages.is_empty());
    assert_eq!(options.appearance.as_ref().unwrap().primary_page(), Some(2));

    let algorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    let mut key = key(algorithm);
    let signed = sign(&mut key, &original, algorithm, &options, SystemTime::now()).unwrap();
    assert!(verify(&signed));
    let doc = Document::load_mem(&signed).unwrap();
    let p1 = doc
        .get_dictionary(*doc.get_pages().get(&1).unwrap())
        .unwrap();
    let p2 = doc
        .get_dictionary(*doc.get_pages().get(&2).unwrap())
        .unwrap();
    assert!(!p1.has(b"Annots"));
    assert_eq!(p2.get(b"Annots").unwrap().as_array().unwrap().len(), 1);
    let sig_dict = doc
        .objects
        .values()
        .find_map(|obj| {
            let dict = obj.as_dict().ok()?;
            (dict.get(b"Type").and_then(Object::as_name).ok() == Some(b"Sig")).then_some(dict)
        })
        .unwrap();
    assert_eq!(
        lopdf::decode_text_string(sig_dict.get(b"Reason").unwrap()).unwrap(),
        "Aprobación de resolución"
    );
    assert_eq!(
        lopdf::decode_text_string(sig_dict.get(b"Location").unwrap()).unwrap(),
        "A Coruña"
    );
    assert_eq!(
        lopdf::decode_text_string(sig_dict.get(b"ContactInfo").unwrap()).unwrap(),
        "soporte@ejemplo.es"
    );

    // Deferred all-pages selection and custom Type 1 font family/style/size.
    let mut all_pages = PdfOptions {
        appearance: Some(Appearance {
            placements: vec![SignaturePlacement {
                page: 1,
                rectangle: [40., 40., 260., 100.],
            }],
            text: "Firmado con Courier Bold".into(),
            template: None,
            drawing: Vec::new(),
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle {
                font_family: AppearanceFont::Courier,
                font_style: AppearanceFontStyle::Bold,
                font_size: Some(9),
                ..AppearanceStyle::default()
            },
        }),
        deferred_pages: vec![PageTarget::All],
        ..Default::default()
    };
    resolve_pages(&original, &mut all_pages).unwrap();
    assert_eq!(
        all_pages.appearance.as_ref().unwrap().page_numbers(),
        vec![1, 2]
    );
    let signed_all = sign(
        &mut key,
        &original,
        algorithm,
        &all_pages,
        SystemTime::now(),
    )
    .unwrap();
    assert!(verify(&signed_all));
    let doc_all = Document::load_mem(&signed_all).unwrap();
    assert!(doc_all.objects.values().any(|obj| {
        obj.as_dict()
            .ok()
            .and_then(|d| d.get(b"BaseFont").ok())
            .and_then(|v| v.as_name().ok())
            == Some(b"Courier-Bold")
    }));

    // Invalid metadata, out-of-range page target, bad font size, or deferred_pages without appearance fails closed.
    assert_eq!(
        preflight(
            &original,
            &PdfOptions {
                deferred_pages: vec![PageTarget::FromEnd(1)],
                ..Default::default()
            }
        ),
        Err(PadesError::InvalidAppearance)
    );
    assert_eq!(
        preflight(
            &original,
            &PdfOptions {
                appearance: Some(Appearance::single(1, [40., 40., 200., 90.], "ok".into())),
                deferred_pages: vec![PageTarget::FromEnd(3)],
                ..Default::default()
            }
        ),
        Err(PadesError::InvalidAppearance)
    );
    assert_eq!(
        preflight(
            &original,
            &PdfOptions {
                appearance: Some(Appearance {
                    placements: vec![SignaturePlacement {
                        page: 1,
                        rectangle: [40., 40., 200., 90.],
                    }],
                    text: "ok".into(),
                    template: None,
                    drawing: Vec::new(),
                    rubric_image: None,
                    embedded_font: None,
                    style: AppearanceStyle {
                        font_size: Some(2),
                        ..AppearanceStyle::default()
                    },
                }),
                ..Default::default()
            }
        ),
        Err(PadesError::InvalidAppearance)
    );
    assert_eq!(
        preflight(
            &original,
            &PdfOptions {
                reason: Some("bad\nreason".into()),
                ..Default::default()
            }
        ),
        Err(PadesError::InvalidAppearance)
    );
}

#[test]
fn appearance_text_support_matches_windows_1252_across_bmp() {
    for code in 0_u32..=0xFFFF {
        let Some(ch) = char::from_u32(code) else {
            continue;
        };
        let mut buf = [0u8; 4];
        let s = ch.encode_utf8(&mut buf);
        let expected = (ch == '\n' || !ch.is_control()) && !encoding_rs::WINDOWS_1252.encode(s).2;
        assert_eq!(
            firmica_pades::supports_appearance_text(s),
            expected,
            "mismatch for U+{code:04X}"
        );
    }
}

#[test]
fn pades_epes_age_policy_and_claimed_roles_verify_and_reject_non_oid_policy() {
    use firmica_signing::format::SignaturePolicy;

    let original = two_page_pdf();
    let algorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    let mut key = key(algorithm);
    let options = PdfOptions {
        reason: Some("Aprobación expediente".into()),
        location: Some("Madrid".into()),
        contact_info: Some("firma@ejemplo.es".into()),
        policy: Some(SignaturePolicy::age_19()),
        claimed_roles: vec!["Funcionario".into()],
        ..Default::default()
    };
    let signed = sign(&mut key, &original, algorithm, &options, SystemTime::now()).unwrap();
    let verified = firmica_pades::verify(&signed).unwrap();
    assert_eq!(verified.len(), 1);
    assert_eq!(
        verified[0].signature.status,
        firmica_signing::verification::Integrity::Valid
    );
    assert_eq!(verified[0].signature.algorithm, Some(algorithm));
    assert!(verified[0].signature.claimed_signing_time.is_some());
    assert_eq!(
        verified[0].signature.policy.as_deref(),
        Some("2.16.724.1.3.1.1.2.1.9")
    );
    assert_eq!(
        verified[0].signature.claimed_roles,
        vec!["Funcionario".to_owned()]
    );
    assert_eq!(verified[0].reason.as_deref(), Some("Aprobación expediente"));
    assert_eq!(verified[0].location.as_deref(), Some("Madrid"));
    assert_eq!(
        verified[0].contact_info.as_deref(),
        Some("firma@ejemplo.es")
    );

    // Non-OID URL policy fails preflight cleanly.
    let bad = PdfOptions {
        policy: Some(SignaturePolicy::facturae_31()),
        ..Default::default()
    };
    assert_eq!(
        preflight(&original, &bad),
        Err(PadesError::InvalidAppearance)
    );
}

#[test]
fn append_page_rubric_image_and_existing_signature_field_sign_and_verify() {
    use firmica_pades::{resolve_pages, PageTarget};
    use firmica_signing::{
        format::{RubricImage, RubricImageData},
        verification::Integrity,
    };

    let algorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    let mut key = key(algorithm);

    // 1. PageTarget::Append adds a 3rd page in both preview and signed PDF, with PNG RGBA rubric image.
    let original = two_page_pdf();
    let png_rubric = RubricImage {
        width: 2,
        height: 2,
        data: RubricImageData::Rgb {
            rgb: vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0],
            alpha: Some(vec![255, 128, 255, 64]),
        },
    };
    let mut append_opts = PdfOptions {
        appearance: Some(Appearance {
            placements: vec![SignaturePlacement {
                page: 1,
                rectangle: [50., 50., 260., 120.],
            }],
            text: "Firmado en página añadida".into(),
            template: None,
            drawing: Vec::new(),
            rubric_image: Some(png_rubric),
            embedded_font: None,
            style: AppearanceStyle::default(),
        }),
        deferred_pages: vec![PageTarget::Append],
        ..Default::default()
    };
    resolve_pages(&original, &mut append_opts).unwrap();
    assert!(append_opts.append_page);
    assert!(append_opts.deferred_pages.is_empty());
    assert_eq!(
        append_opts.appearance.as_ref().unwrap().primary_page(),
        Some(3)
    );

    let preview_bytes = firmica_pades::preview(&original, &append_opts)
        .unwrap()
        .unwrap();
    assert_eq!(
        Document::load_mem(&preview_bytes)
            .unwrap()
            .get_pages()
            .len(),
        3
    );

    let signed_append = sign(
        &mut key,
        &original,
        algorithm,
        &append_opts,
        SystemTime::now(),
    )
    .unwrap();
    let parsed_append = Document::load_mem(&signed_append).unwrap();
    assert_eq!(parsed_append.get_pages().len(), 3);
    assert!(parsed_append.objects.values().any(|obj| {
        obj.as_stream().ok().is_some_and(|s| {
            s.dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Image")
                && s.dict.has(b"SMask")
        })
    }));
    let checks = firmica_pades::verify(&signed_append).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);

    // 2. Existing empty signatureField is filled in-place without duplicating AcroForm /Fields.
    let mut doc = Document::load_mem(&original).unwrap();
    let page1_id = *doc.get_pages().get(&1).unwrap();
    let field_id = doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Sig",
        "T" => Object::string_literal("FirmaCiudadano"),
        "P" => page1_id,
        "Rect" => vec![40.0.into(), 40.0.into(), 240.0.into(), 100.0.into()],
        "F" => 132,
    });
    doc.get_object_mut(page1_id)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("Annots", vec![field_id.into()]);
    let acro = doc.add_object(dictionary! { "Fields" => vec![field_id.into()] });
    let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    doc.get_object_mut(root)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("AcroForm", acro);
    let mut with_field = Vec::new();
    doc.save_to(&mut with_field).unwrap();

    let mut field_opts = PdfOptions {
        signature_field: Some("FirmaCiudadano".into()),
        appearance: Some(Appearance::single(
            1,
            [0.0, 0.0, 0.0, 0.0],
            "Firmado en campo existente".into(),
        )),
        ..Default::default()
    };
    resolve_pages(&with_field, &mut field_opts).unwrap();
    assert_eq!(
        field_opts.appearance.as_ref().unwrap().placements[0].rectangle,
        [40.0, 40.0, 240.0, 100.0]
    );
    let signed_field = sign(
        &mut key,
        &with_field,
        algorithm,
        &field_opts,
        SystemTime::now(),
    )
    .unwrap();
    let parsed_field = Document::load_mem(&signed_field).unwrap();
    let acro_dict = parsed_field
        .dereference(parsed_field.catalog().unwrap().get(b"AcroForm").unwrap())
        .unwrap()
        .1
        .as_dict()
        .unwrap();
    let fields_arr = parsed_field
        .dereference(acro_dict.get(b"Fields").unwrap())
        .unwrap()
        .1
        .as_array()
        .unwrap();
    assert_eq!(fields_arr.len(), 1, "existing field must not be duplicated");
    let field_checks = firmica_pades::verify(&signed_field).unwrap();
    assert_eq!(field_checks.len(), 1);
    assert_eq!(field_checks[0].signature.status, Integrity::Valid);

    // Re-signing the same already-signed field fails closed.
    assert_eq!(
        preflight(&signed_field, &field_opts),
        Err(PadesError::InvalidAppearance)
    );
}

#[test]
fn owner_password_encrypted_and_docmdp_certified_pdfs() {
    use firmica_signing::verification::Integrity;
    use lopdf::encryption::{EncryptionState, EncryptionVersion, Permissions};

    let algorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    let mut key = key(algorithm);
    let original = two_page_pdf();

    // 1. Owner-password-only encrypted PDF (empty user password "", FILLABLE allowed).
    let encrypt_pdf = |user_pw: &str, perms: Permissions| -> Vec<u8> {
        let mut doc = Document::load_mem(&original).unwrap();
        doc.trailer.set(
            "ID",
            vec![
                Object::string_literal("0123456789abcdef"),
                Object::string_literal("0123456789abcdef"),
            ],
        );
        let state = EncryptionState::try_from(EncryptionVersion::V2 {
            document: &doc,
            owner_password: "owner-secret-password",
            user_password: user_pw,
            key_length: 128,
            permissions: perms,
        })
        .unwrap();
        doc.encrypt(&state).unwrap();
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    };
    let enc_bytes = encrypt_pdf("", Permissions::PRINTABLE | Permissions::FILLABLE);

    let signed_enc = sign(
        &mut key,
        &enc_bytes,
        algorithm,
        &PdfOptions {
            reason: Some("Firma en PDF con contraseña de propietario".into()),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    let checks = firmica_pades::verify(&signed_enc).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);

    // User-password-protected PDF MUST still be rejected.
    let user_pw_bytes = encrypt_pdf("user-secret", Permissions::all());
    assert_eq!(
        preflight(&user_pw_bytes, &PdfOptions::default()),
        Err(PadesError::UnsupportedPdf)
    );

    // Owner-password PDF forbidding FILLABLE MUST still be rejected.
    let no_fill_bytes = encrypt_pdf("", Permissions::PRINTABLE);
    assert_eq!(
        preflight(&no_fill_bytes, &PdfOptions::default()),
        Err(PadesError::UnsupportedPdf)
    );

    // 2. Certified PDFs (/Perms /DocMDP): /P 1 rejected, /P 2 & /P 3 permitted (except append/blocked).
    let make_certified = |p_level: i64| -> Vec<u8> {
        let mut doc = Document::load_mem(&original).unwrap();
        let cert_sig = doc.add_object(dictionary! {
            "Type" => "Sig",
            "Reference" => vec![Object::Dictionary(dictionary! {
                "Type" => "SigRef",
                "TransformMethod" => "DocMDP",
                "TransformParams" => dictionary! { "Type" => "TransformParams", "P" => p_level, "V" => "1.2" },
            })],
        });
        let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
        doc.get_object_mut(root)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Perms", dictionary! { "DocMDP" => cert_sig });
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    };

    let cert_p1 = make_certified(1);
    assert_eq!(
        preflight(
            &cert_p1,
            &PdfOptions {
                allow_certified: Some(true),
                ..Default::default()
            }
        ),
        Err(PadesError::UnsupportedPdf)
    );

    let cert_p2 = make_certified(2);
    assert!(preflight(&cert_p2, &PdfOptions::default()).is_ok());
    assert_eq!(
        preflight(
            &cert_p2,
            &PdfOptions {
                allow_certified: Some(false),
                ..Default::default()
            }
        ),
        Err(PadesError::UnsupportedPdf)
    );
    assert_eq!(
        preflight(
            &cert_p2,
            &PdfOptions {
                appearance: Some(Appearance::single(1, [40., 40., 200., 90.], "ok".into())),
                deferred_pages: vec![firmica_pades::PageTarget::Append],
                ..Default::default()
            }
        ),
        Err(PadesError::UnsupportedPdf)
    );

    let cert_p3 = make_certified(3);
    let signed_p3 = sign(
        &mut key,
        &cert_p3,
        algorithm,
        &PdfOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    let p3_checks = firmica_pades::verify(&signed_p3).unwrap();
    assert_eq!(p3_checks.len(), 1);
    assert_eq!(p3_checks[0].signature.status, Integrity::Valid);
}

#[test]
fn pades_font_color_emits_rgb_operator_and_verifies() {
    use firmica_signing::verification::Integrity;

    let algorithm = SignatureAlgorithm::EcdsaP256Sha256;
    let mut key = key(algorithm);
    let pdf = two_page_pdf();
    let mut appearance = Appearance::single(1, [40., 40., 220., 100.], "Firmado en azul".into());
    appearance.style.font_color = Some([0, 0, 255]);
    let signed = sign(
        &mut key,
        &pdf,
        algorithm,
        &PdfOptions {
            appearance: Some(appearance),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    assert!(signed
        .windows(b"0.0000 0.0000 1.0000 rg ".len())
        .any(|w| w == b"0.0000 0.0000 1.0000 rg "));
    let checks = firmica_pades::verify(&signed).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);
}

#[test]
fn pades_compensates_rotated_pages_and_supports_signature_rotation() {
    use firmica_signing::verification::Integrity;

    let algorithm = SignatureAlgorithm::EcdsaP256Sha256;
    let mut key = key(algorithm);
    let base = two_page_pdf();

    // Helper: inspect the Form XObject BBox and optional Matrix of the first /AP /N stream.
    let inspect_form = |pdf_bytes: &[u8]| -> (Vec<f32>, Option<Vec<f32>>) {
        let doc = Document::load_mem(pdf_bytes).unwrap();
        let form = doc
            .objects
            .values()
            .filter_map(|obj| obj.as_stream().ok())
            .find(|stream| {
                stream.dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Form")
            })
            .expect("expected Form XObject appearance stream");
        let numbers = |key: &[u8]| -> Option<Vec<f32>> {
            form.dict.get(key).ok()?.as_array().ok().map(|arr| {
                arr.iter()
                    .map(|v| match v {
                        Object::Real(r) => *r as f32,
                        Object::Integer(i) => *i as f32,
                        _ => panic!("expected numeric entry"),
                    })
                    .collect()
            })
        };
        (numbers(b"BBox").unwrap(), numbers(b"Matrix"))
    };

    // 1. Page with /Rotate 90 and style.rotation=0 emits 90° CCW Form Matrix with swapped BBox.
    let rotated_90 = {
        let mut doc = Document::load_mem(&base).unwrap();
        let page1 = *doc.get_pages().get(&1).unwrap();
        doc.get_object_mut(page1)
            .unwrap()
            .as_dict_mut()
            .unwrap()
            .set("Rotate", 90);
        let mut out = Vec::new();
        doc.save_to(&mut out).unwrap();
        out
    };
    let rect = [40.0_f32, 60.0, 100.0, 260.0]; // rect_w = 60, rect_h = 200
    let options = PdfOptions {
        appearance: Some(Appearance::single(1, rect, "Firma vertical".into())),
        ..Default::default()
    };
    let preview_bytes = firmica_pades::preview(&rotated_90, &options)
        .unwrap()
        .unwrap();
    let signed_rot = sign(
        &mut key,
        &rotated_90,
        algorithm,
        &options,
        SystemTime::now(),
    )
    .unwrap();
    for bytes in [&preview_bytes, &signed_rot] {
        let (bbox, matrix) = inspect_form(bytes);
        assert_eq!(bbox, vec![0.0, 0.0, 200.0, 60.0]);
        assert_eq!(matrix, Some(vec![0.0, 1.0, -1.0, 0.0, 60.0, 0.0]));
    }
    let checks = firmica_pades::verify(&signed_rot).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);

    // 2. Upright page with explicit signatureRotation=90/180/270 (e.g. vertical marginal stamp).
    for (angle, expected_bbox, expected_matrix) in [
        (
            90_u16,
            vec![0.0, 0.0, 200.0, 60.0],
            vec![0.0, 1.0, -1.0, 0.0, 60.0, 0.0],
        ),
        (
            180,
            vec![0.0, 0.0, 60.0, 200.0],
            vec![-1.0, 0.0, 0.0, -1.0, 60.0, 200.0],
        ),
        (
            270,
            vec![0.0, 0.0, 200.0, 60.0],
            vec![0.0, -1.0, 1.0, 0.0, 0.0, 200.0],
        ),
    ] {
        let mut appearance = Appearance::single(1, rect, "Sello marginal".into());
        appearance.style.rotation = angle;
        let opts = PdfOptions {
            appearance: Some(appearance),
            ..Default::default()
        };
        let signed = sign(&mut key, &base, algorithm, &opts, SystemTime::now()).unwrap();
        let (bbox, matrix) = inspect_form(&signed);
        assert_eq!(bbox, expected_bbox, "bbox mismatch for rotation={angle}");
        assert_eq!(
            matrix,
            Some(expected_matrix),
            "matrix mismatch for rotation={angle}"
        );
        let checks = firmica_pades::verify(&signed).unwrap();
        assert_eq!(checks[0].signature.status, Integrity::Valid);
    }

    // 3. Page /Rotate 90 + style.rotation=270 cancels out to 0° (no Matrix needed).
    let mut cancel_app = Appearance::single(1, rect, "Sin rotación neta".into());
    cancel_app.style.rotation = 270;
    let cancel_signed = sign(
        &mut key,
        &rotated_90,
        algorithm,
        &PdfOptions {
            appearance: Some(cancel_app),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    let (bbox, matrix) = inspect_form(&cancel_signed);
    assert_eq!(bbox, vec![0.0, 0.0, 60.0, 200.0]);
    assert_eq!(matrix, None);

    // 4. Arbitrary rotation angles (0..360) are supported; >= 360 fails closed in preflight.
    let mut arbitrary_app = Appearance::single(1, rect, "Angled".into());
    arbitrary_app.style.rotation = 45;
    assert_eq!(
        preflight(
            &base,
            &PdfOptions {
                appearance: Some(arbitrary_app),
                ..Default::default()
            }
        ),
        Ok(())
    );
    let mut bad_app = Appearance::single(1, rect, "Bad".into());
    bad_app.style.rotation = 360;
    assert_eq!(
        preflight(
            &base,
            &PdfOptions {
                appearance: Some(bad_app),
                ..Default::default()
            }
        ),
        Err(PadesError::InvalidAppearance)
    );
}

#[test]
fn pades_t_embeds_and_verifies_openssl_rfc3161_timestamp_token() {
    use firmica_signing::{verification::Integrity, DigestAlgorithm};

    let tmp = tempfile::tempdir().unwrap();
    let tsa_key_path = tmp.path().join("tsa.key");
    let tsa_cert_path = tmp.path().join("tsa.crt");
    let tsa_cfg_path = tmp.path().join("tsa.cnf");
    let serial_path = tmp.path().join("serial");
    std::fs::write(&serial_path, "01\n").unwrap();
    let cfg = format!(
        "[req]\n\
         distinguished_name = dn\n\
         x509_extensions = ext\n\
         prompt = no\n\
         [dn]\n\
         CN = Firmica OpenSSL Test TSA\n\
         [ext]\n\
         basicConstraints = CA:FALSE\n\
         keyUsage = digitalSignature\n\
         extendedKeyUsage = critical,timeStamping\n\
         [tsa]\n\
         default_tsa = tsa_config1\n\
         [tsa_config1]\n\
         serial = {}\n\
         crypto_device = builtin\n\
         signer_cert = {}\n\
         signer_key = {}\n\
         signer_digest = sha256\n\
         default_policy = 1.2.3.4.9\n\
         digests = sha256, sha384, sha512\n\
         ess_cert_id_alg = sha256\n",
        serial_path.display(),
        tsa_cert_path.display(),
        tsa_key_path.display()
    );
    std::fs::write(&tsa_cfg_path, cfg).unwrap();
    let gen = std::process::Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout",
        ])
        .arg(&tsa_key_path)
        .arg("-out")
        .arg(&tsa_cert_path)
        .arg("-config")
        .arg(&tsa_cfg_path)
        .output()
        .unwrap();
    assert!(
        gen.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&gen.stderr)
    );

    let original = two_page_pdf();
    let algorithm = SignatureAlgorithm::EcdsaP256Sha256;
    let mut signer = key(algorithm);
    let nonce = 0x1122_3344_5566_7788_u64;

    let signed_t = firmica_pades::sign_with_timestamp(
        &mut signer,
        &original,
        algorithm,
        &PdfOptions::default(),
        SystemTime::now(),
        |sig_value| {
            let req =
                firmica_cades::build_timestamp_request(DigestAlgorithm::Sha256, sig_value, nonce)?;
            let req_path = tmp.path().join("pades.tsq");
            let resp_path = tmp.path().join("pades.tsr");
            std::fs::write(&req_path, &req).unwrap();
            let reply = std::process::Command::new("openssl")
                .args(["ts", "-reply", "-config"])
                .arg(&tsa_cfg_path)
                .arg("-queryfile")
                .arg(&req_path)
                .arg("-out")
                .arg(&resp_path)
                .output()
                .unwrap();
            assert!(
                reply.status.success(),
                "openssl ts -reply failed: {}",
                String::from_utf8_lossy(&reply.stderr)
            );
            let resp_der = std::fs::read(&resp_path).unwrap();
            Ok(firmica_cades::extract_verified_timestamp_token(
                &resp_der, sig_value, nonce,
            )?)
        },
    )
    .unwrap();

    let checks = firmica_pades::verify(&signed_t).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    let ts = checks[0]
        .signature
        .timestamp
        .as_ref()
        .expect("expected PAdES-T timestamp from OpenSSL TSA");
    assert_eq!(ts.status, Integrity::Valid);
    assert_eq!(ts.policy_oid.as_deref(), Some("1.2.3.4.9"));
    assert!(ts
        .tsa_subject
        .as_deref()
        .is_some_and(|s| s.contains("Firmica OpenSSL Test TSA")));
}

#[test]
fn pades_b_lt_dss_vri_and_shadow_attack_classification() {
    use firmica_pades::{add_dss, inspect_dss, LaterRevisionKind, ValidationData};
    use lopdf::{IncrementalDocument, Object, Stream};

    let original = two_page_pdf();
    let mut signer1 = key(SignatureAlgorithm::RsaPkcs1v15Sha256);
    let cert_der = signer1.identity().certificate_der.clone();

    let signed1 = sign(
        &mut signer1,
        &original,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    let checks1 = firmica_pades::verify(&signed1).unwrap();
    assert_eq!(checks1.len(), 1);
    assert_eq!(checks1[0].later_revision_kind, LaterRevisionKind::None);
    assert!(!checks1[0].has_dss);

    // 1. Add PAdES-B-LT /DSS + /VRI incremental update.
    let synthetic_der_seq = vec![0x30, 0x03, 0x02, 0x01, 0x01];
    let ltv_pdf = add_dss(
        &signed1,
        &ValidationData {
            certificates: vec![cert_der.clone()],
            crls: vec![synthetic_der_seq.clone()],
            ocsps: vec![synthetic_der_seq],
        },
    )
    .unwrap();
    let dss = inspect_dss(&ltv_pdf).unwrap().expect("expected /DSS");
    assert_eq!(dss.cert_count, 1);
    assert_eq!(dss.crl_count, 1);
    assert_eq!(dss.ocsp_count, 1);
    assert_eq!(dss.vri_keys.len(), 1);
    assert_eq!(dss.vri_keys[0].len(), 40);

    let ltv_checks = firmica_pades::verify(&ltv_pdf).unwrap();
    assert_eq!(ltv_checks.len(), 1);
    assert_eq!(ltv_checks[0].signature.status, Integrity::Valid);
    assert!(ltv_checks[0].later_revision);
    assert!(ltv_checks[0].has_dss);
    assert_eq!(
        ltv_checks[0].later_revision_kind,
        LaterRevisionKind::PermittedLtvOrTimestamp
    );

    // 2. Append a legitimate co-signature -> classified as LaterRevisionKind::Cosignature.
    let mut signer2 = key(SignatureAlgorithm::EcdsaP256Sha256);
    let cosigned = sign(
        &mut signer2,
        &signed1,
        SignatureAlgorithm::EcdsaP256Sha256,
        &PdfOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    let cosig_checks = firmica_pades::verify(&cosigned).unwrap();
    assert_eq!(cosig_checks.len(), 2);
    assert!(cosig_checks
        .iter()
        .any(|c| c.later_revision_kind == LaterRevisionKind::None));
    assert!(cosig_checks
        .iter()
        .any(|c| c.later_revision_kind == LaterRevisionKind::Cosignature));

    // 3. Append a malicious incremental update altering page /Contents (PDF Shadow Attack!).
    let doc = Document::load_mem(&signed1).unwrap();
    let page1_id = *doc.get_pages().get(&1).unwrap();
    let mut page1_dict = doc.get_dictionary(page1_id).unwrap().clone();
    let mut inc = IncrementalDocument::create_from(signed1.clone(), doc);
    let evil_stream_id = inc.new_document.add_object(Stream::new(
        lopdf::dictionary! {},
        b"BT /F1 12 Tf (EVIL) Tj ET".to_vec(),
    ));
    page1_dict.set("Contents", Object::Reference(evil_stream_id));
    inc.new_document.set_object(page1_id, page1_dict);
    let mut shadow_pdf = Vec::new();
    inc.save_to(&mut shadow_pdf).unwrap();

    let shadow_checks = firmica_pades::verify(&shadow_pdf).unwrap();
    assert_eq!(shadow_checks.len(), 1);
    assert_eq!(shadow_checks[0].signature.status, Integrity::Valid);
    assert_eq!(
        shadow_checks[0].later_revision_kind,
        LaterRevisionKind::SuspiciousContentChange
    );

    // 4. Regression (Wave 0): AcroForm reassignment to a new indirect object that removes
    //    existing /Fields (or injects /XFA) must be flagged as SuspiciousContentChange.
    let doc_af = Document::load_mem(&signed1).unwrap();
    let root_id = doc_af.trailer.get(b"Root").unwrap().as_reference().unwrap();
    let mut catalog = doc_af.catalog().unwrap().clone();
    let mut inc_af = IncrementalDocument::create_from(signed1.clone(), doc_af);
    let rogue_af_id = inc_af
        .new_document
        .add_object(lopdf::dictionary! { "Fields" => Vec::<Object>::new() });
    catalog.set("AcroForm", Object::Reference(rogue_af_id));
    inc_af.new_document.set_object(root_id, catalog);
    let mut rogue_af_pdf = Vec::new();
    inc_af.save_to(&mut rogue_af_pdf).unwrap();
    let rogue_checks = firmica_pades::verify(&rogue_af_pdf).unwrap();
    assert_eq!(rogue_checks.len(), 1);
    assert_eq!(
        rogue_checks[0].later_revision_kind,
        LaterRevisionKind::SuspiciousContentChange
    );

    // 5. Regression (Wave 0): FieldMDP /Lock allows co-signing unlocked fields, and
    //    /DocMDP /P 1 certified PDFs still permit /DSS + /DocTimeStamp LTV updates,
    //    while preserving prior /VRI entries across multi-DSS updates.
    let lock_opts = PdfOptions {
        field_lock: Some(firmica_pades::PdfFieldLock::Include(vec![
            "LockedField".into()
        ])),
        ..Default::default()
    };
    let field_locked_pdf = sign(
        &mut signer1,
        &original,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &lock_opts,
        SystemTime::now(),
    )
    .unwrap();
    // Co-signing a non-locked field succeeds (previously rejected by inspect_objects).
    let cosigned_locked = sign(
        &mut signer2,
        &field_locked_pdf,
        SignatureAlgorithm::EcdsaP256Sha256,
        &PdfOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    let cosigned_locked_checks = firmica_pades::verify(&cosigned_locked).unwrap();
    assert_eq!(cosigned_locked_checks.len(), 2);
    assert!(cosigned_locked_checks
        .iter()
        .all(|c| c.signature.status == Integrity::Valid));

    // /DocMDP /P 1 certified PDF allows /DSS and preserves existing /VRI entries on 2nd /DSS.
    let cert_opts = PdfOptions {
        certification_level: Some(firmica_pades::DocMdpPermission::NoChanges),
        ..Default::default()
    };
    let certified_p1 = sign(
        &mut signer1,
        &original,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &cert_opts,
        SystemTime::now(),
    )
    .unwrap();
    let dss1 = add_dss(
        &certified_p1,
        &ValidationData {
            certificates: vec![cert_der.clone()],
            crls: Vec::new(),
            ocsps: Vec::new(),
        },
    )
    .unwrap();
    let dss2 = add_dss(
        &dss1,
        &ValidationData {
            certificates: vec![signer2.identity().certificate_der.clone()],
            crls: Vec::new(),
            ocsps: Vec::new(),
        },
    )
    .unwrap();
    let dss2_info = inspect_dss(&dss2).unwrap().expect("expected /DSS");
    assert_eq!(dss2_info.cert_count, 2);
    assert_eq!(dss2_info.vri_keys.len(), 1);
    let cert_checks = firmica_pades::verify(&dss2).unwrap();
    assert_eq!(cert_checks.len(), 1);
    assert_eq!(
        cert_checks[0].later_revision_kind,
        LaterRevisionKind::PermittedLtvOrTimestamp
    );
}
