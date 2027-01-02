use firmica_pades::{
    add_dss_with_password, analyze_modifications, analyze_modifications_with_password,
    complete_external_sign, create_signature_field, create_signature_field_with_password,
    detect_placement_overlaps, extract_dss_with_password, inspect_dss_with_password, inspect_pdfa,
    list_signature_fields, list_signature_fields_with_password, preflight, preflight_with_password,
    prepare_external_sign, preview_with_password, sign, sign_with_password, verify,
    verify_with_password, Appearance, AppearanceStyle, DocMdpPermission, EmbeddedFontData,
    ImageScaling, ImageTextLayout, LaterRevisionKind, NewSignatureFieldSpec, PadesError,
    PdfAConformance, PdfFieldLock, PdfModificationKind, PdfOptions, PdfPolicyStore,
    TextHorizontalAlign, TextVerticalAlign, ValidationData,
};
use firmica_signing::{
    format::{
        CommitmentType, PolicyDigestAlgorithm, RubricImage, RubricImageData, SignaturePolicy,
        SignatureProductionPlace,
    },
    software_key::SoftwareKey,
    verification::Integrity,
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use lopdf::{
    dictionary,
    encryption::{EncryptionState, EncryptionVersion, Permissions},
    Document, IncrementalDocument, Object, Stream, StringFormat,
};
use secrecy::SecretString;
use std::{collections::BTreeMap, time::SystemTime};

fn base_pdf() -> Vec<u8> {
    let mut doc = Document::with_version("1.4");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });
    let content_id = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 760 Td (Wave 6 PDF baseline) Tj ET".to_vec(),
    ));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => resources_id,
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set(
        "ID",
        vec![
            Object::string_literal("0123456789ABCDEF"),
            Object::string_literal("0123456789ABCDEF"),
        ],
    );
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn pdfa_pdf(part: u8, conformance: &str) -> Vec<u8> {
    let mut doc = Document::load_mem(&base_pdf()).unwrap();
    let xmp = format!(
        r#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about="" xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/">
   <pdfaid:part>{part}</pdfaid:part>
   <pdfaid:conformance>{conformance}</pdfaid:conformance>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"#
    );
    let meta_id = doc.add_object(Stream::new(
        dictionary! { "Type" => "Metadata", "Subtype" => "XML" },
        xmp.into_bytes(),
    ));
    let oi_id = doc.add_object(dictionary! {
        "Type" => "OutputIntent",
        "S" => "GTS_PDFA1",
        "OutputConditionIdentifier" => Object::string_literal("sRGB IEC61966-2.1"),
    });
    let root_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    let root = doc.get_dictionary_mut(root_id).unwrap();
    root.set("Metadata", meta_id);
    root.set("OutputIntents", vec![Object::Reference(oi_id)]);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    bytes
}

fn rsa_key() -> SoftwareKey {
    let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
    let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
    let mut builder = openssl::x509::X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = openssl::bn::BigNum::from_u32(42)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    builder.set_serial_number(&serial).unwrap();
    let mut name = openssl::x509::X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Wave6 PAdES Signer")
        .unwrap();
    name.append_entry_by_text("O", "Firmica QA").unwrap();
    let name = name.build();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    let not_before = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
    let not_after = openssl::asn1::Asn1Time::days_from_now(365).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();
    builder
        .sign(&pkey, openssl::hash::MessageDigest::sha256())
        .unwrap();
    let cert_der = builder.build().to_der().unwrap();
    let key_der = pkey.private_key_to_pkcs8().unwrap();
    let identity = firmica_signing::CertificateIdentity {
        certificate_der: cert_der,
        additional_certificates: Vec::new(),
    };
    SoftwareKey::from_pkcs8_der(&key_der, identity).unwrap()
}

/// Build a valid minimal TrueType SFNT in pure Rust containing `.notdef`, simple glyph 1,
/// component glyph 2, and composite glyph 3, mapped via cmap format 12 to ASCII + Spanish +
/// Cyrillic + Greek + Polish codepoints so tests are 100% self-contained on every OS.
fn build_synthetic_ttf() -> Vec<u8> {
    let num_glyphs: u16 = 4;
    let upem: u16 = 1000;

    // 1. `head` (54 bytes)
    let mut head = vec![0u8; 54];
    head[0..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes()); // major/minor
    head[12..16].copy_from_slice(&0x5F0F_3CF5_u32.to_be_bytes()); // magicNumber
    head[18..20].copy_from_slice(&upem.to_be_bytes()); // unitsPerEm
    head[36..38].copy_from_slice(&0_i16.to_be_bytes()); // xMin
    head[38..40].copy_from_slice(&(-200_i16).to_be_bytes()); // yMin
    head[40..42].copy_from_slice(&800_i16.to_be_bytes()); // xMax
    head[42..44].copy_from_slice(&800_i16.to_be_bytes()); // yMax
    head[50..52].copy_from_slice(&1_i16.to_be_bytes()); // indexToLocFormat = long (32-bit)

    // 2. `hhea` (36 bytes)
    let mut hhea = vec![0u8; 36];
    hhea[0..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
    hhea[4..6].copy_from_slice(&800_i16.to_be_bytes()); // ascender
    hhea[6..8].copy_from_slice(&(-200_i16).to_be_bytes()); // descender
    hhea[34..36].copy_from_slice(&num_glyphs.to_be_bytes()); // numberOfHMetrics

    // 3. `maxp` (32 bytes, version 1.0)
    let mut maxp = vec![0u8; 32];
    maxp[0..4].copy_from_slice(&0x0001_0000_u32.to_be_bytes());
    maxp[4..6].copy_from_slice(&num_glyphs.to_be_bytes());
    maxp[6..8].copy_from_slice(&4_u16.to_be_bytes()); // maxPoints
    maxp[8..10].copy_from_slice(&1_u16.to_be_bytes()); // maxContours
    maxp[10..12].copy_from_slice(&4_u16.to_be_bytes()); // maxCompositePoints
    maxp[12..14].copy_from_slice(&1_u16.to_be_bytes()); // maxCompositeContours

    // 4. `hmtx` (4 * 4 bytes: advanceWidth + lsb)
    let mut hmtx = Vec::new();
    for adv in [500_u16, 600, 450, 700] {
        hmtx.extend_from_slice(&adv.to_be_bytes());
        hmtx.extend_from_slice(&20_i16.to_be_bytes());
    }

    // 5. `glyf` + 32-bit `loca`:
    // - GID 0 (.notdef): empty
    // - GID 1 (simple triangle outline): 1 contour, 3 points
    let mut simple_glyph = Vec::new();
    simple_glyph.extend_from_slice(&1_i16.to_be_bytes()); // numberOfContours = 1
    simple_glyph.extend_from_slice(&0_i16.to_be_bytes()); // xMin
    simple_glyph.extend_from_slice(&0_i16.to_be_bytes()); // yMin
    simple_glyph.extend_from_slice(&500_i16.to_be_bytes()); // xMax
    simple_glyph.extend_from_slice(&700_i16.to_be_bytes()); // yMax
    simple_glyph.extend_from_slice(&2_u16.to_be_bytes()); // endPtsOfContours[0] = 2
    simple_glyph.extend_from_slice(&0_u16.to_be_bytes()); // instructionLength = 0
                                                          // flags: 3 points, on-curve (0x01) + xShort (0x02) + yShort (0x04) + positive (0x10|0x20)
    simple_glyph.extend_from_slice(&[0x37, 0x37, 0x37]);
    // x deltas
    simple_glyph.extend_from_slice(&[50, 200, 100]);
    // y deltas
    simple_glyph.extend_from_slice(&[50, 200, 100]);
    while simple_glyph.len() % 4 != 0 {
        simple_glyph.push(0);
    }

    // - GID 2: simple glyph (component target)
    let component_glyph = simple_glyph.clone();

    // - GID 3: composite glyph referencing GID 2 (tests composite closure in subsetter!)
    let mut composite_glyph = Vec::new();
    composite_glyph.extend_from_slice(&(-1_i16).to_be_bytes()); // numberOfContours = -1 (composite)
    composite_glyph.extend_from_slice(&0_i16.to_be_bytes());
    composite_glyph.extend_from_slice(&0_i16.to_be_bytes());
    composite_glyph.extend_from_slice(&500_i16.to_be_bytes());
    composite_glyph.extend_from_slice(&700_i16.to_be_bytes());
    // Component flags: ARGS_ARE_XY_VALUES (0x0002)
    composite_glyph.extend_from_slice(&0x0002_u16.to_be_bytes());
    composite_glyph.extend_from_slice(&2_u16.to_be_bytes()); // glyphIndex = 2
    composite_glyph.extend_from_slice(&[0_u8, 0_u8]); // dx=0, dy=0 (8-bit signed)
    while composite_glyph.len() % 4 != 0 {
        composite_glyph.push(0);
    }

    let mut glyf = Vec::new();
    let mut offsets: Vec<u32> = Vec::new();
    // GID 0 empty
    offsets.push(0);
    // GID 1
    offsets.push(0);
    glyf.extend_from_slice(&simple_glyph);
    // GID 2
    offsets.push(glyf.len() as u32);
    glyf.extend_from_slice(&component_glyph);
    // GID 3 (composite -> GID 2)
    offsets.push(glyf.len() as u32);
    glyf.extend_from_slice(&composite_glyph);
    offsets.push(glyf.len() as u32);

    let mut loca = Vec::new();
    for off in offsets {
        loca.extend_from_slice(&off.to_be_bytes());
    }

    // 6. `cmap` (format 12, platform 3 encoding 10 Unicode full repertoire)
    // Map ASCII (0x20..=0x7E) -> GID 1, Latin-1 (0x00A0..=0x00FF) -> GID 1,
    // Polish Ł (0x0141) -> GID 3 (composite!), Greek Ω (0x03A9) -> GID 1,
    // Cyrillic (0x0410..=0x044F) -> GID 1, Euro € (0x20AC) -> GID 1.
    let groups: &[(u32, u32, u32)] = &[
        (0x0020, 0x007E, 1),
        (0x00A0, 0x00FF, 1),
        (0x0141, 0x0141, 3), // Ł -> composite GID 3 (referencing GID 2)
        (0x03A9, 0x03A9, 1), // Ω
        (0x0410, 0x044F, 1), // Cyrillic А..я
        (0x20AC, 0x20AC, 1), // €
    ];
    let mut subtable = Vec::new();
    subtable.extend_from_slice(&12_u16.to_be_bytes()); // format 12
    subtable.extend_from_slice(&0_u16.to_be_bytes()); // reserved
    let sub_len = (16 + groups.len() * 12) as u32;
    subtable.extend_from_slice(&sub_len.to_be_bytes());
    subtable.extend_from_slice(&0_u32.to_be_bytes()); // language
    subtable.extend_from_slice(&(groups.len() as u32).to_be_bytes());
    for &(start, end, gid) in groups {
        subtable.extend_from_slice(&start.to_be_bytes());
        subtable.extend_from_slice(&end.to_be_bytes());
        subtable.extend_from_slice(&gid.to_be_bytes());
    }
    let mut cmap = Vec::new();
    cmap.extend_from_slice(&0_u16.to_be_bytes()); // version
    cmap.extend_from_slice(&1_u16.to_be_bytes()); // numTables = 1
    cmap.extend_from_slice(&3_u16.to_be_bytes()); // platformID = 3 (Windows)
    cmap.extend_from_slice(&10_u16.to_be_bytes()); // encodingID = 10 (Unicode UCS-4)
    cmap.extend_from_slice(&12_u32.to_be_bytes()); // offset = 12
    cmap.extend_from_slice(&subtable);

    let mut tables: BTreeMap<[u8; 4], Vec<u8>> = BTreeMap::new();
    tables.insert(*b"cmap", cmap);
    tables.insert(*b"glyf", glyf);
    tables.insert(*b"head", head);
    tables.insert(*b"hhea", hhea);
    tables.insert(*b"hmtx", hmtx);
    tables.insert(*b"loca", loca);
    tables.insert(*b"maxp", maxp);

    let num_tables = tables.len() as u16;
    let max_pow2 = num_tables.next_power_of_two() >> usize::from(!num_tables.is_power_of_two());
    let search_range = max_pow2 * 16;
    let entry_selector = max_pow2.trailing_zeros() as u16;
    let range_shift = num_tables * 16 - search_range;

    let mut out = Vec::new();
    out.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
    out.extend_from_slice(&num_tables.to_be_bytes());
    out.extend_from_slice(&search_range.to_be_bytes());
    out.extend_from_slice(&entry_selector.to_be_bytes());
    out.extend_from_slice(&range_shift.to_be_bytes());

    let mut offset = 12 + usize::from(num_tables) * 16;
    for (tag, data) in &tables {
        out.extend_from_slice(tag);
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&(offset as u32).to_be_bytes());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        offset += (data.len() + 3) & !3;
    }
    for data in tables.values() {
        out.extend_from_slice(data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out
}

#[test]
fn embedded_truetype_unicode_font_subsetting_and_word_wrap() {
    let mut key = rsa_key();
    let pdf = base_pdf();
    let ttf = EmbeddedFontData {
        name: "FirmicaTestSans".into(),
        bytes: build_synthetic_ttf(),
    };
    let unicode_text = "Firmado: María €\nПривет мир\nΕλληνικά Ω\nŁódź\nLine 5\nLine 6\nLine 7\nLine 8\nLine 9\nLine 10";
    let mut appearance = Appearance::single(1, [40., 40., 340., 220.], unicode_text.into());
    appearance.embedded_font = Some(ttf);
    appearance.style.max_lines = Some(16);
    appearance.style.horizontal_align = TextHorizontalAlign::Center;
    appearance.style.vertical_align = TextVerticalAlign::Middle;

    let signed = sign(
        &mut key,
        &pdf,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions {
            appearance: Some(appearance),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();

    let checks = verify(&signed).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);

    let doc = Document::load_mem(&signed).unwrap();
    let has_type0_identity = doc.objects.values().any(|obj| {
        obj.as_dict().ok().is_some_and(|d| {
            d.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Type0")
                && d.get(b"Encoding").and_then(Object::as_name).ok() == Some(b"Identity-H")
                && d.has(b"ToUnicode")
                && d.has(b"DescendantFonts")
        })
    });
    assert!(
        has_type0_identity,
        "expected embedded Type0 Identity-H font"
    );

    let has_cid_font_file2 = doc.objects.values().any(|obj| {
        obj.as_dict().ok().is_some_and(|d| {
            d.get(b"Type").and_then(Object::as_name).ok() == Some(b"FontDescriptor")
                && d.has(b"FontFile2")
        })
    });
    assert!(
        has_cid_font_file2,
        "expected /FontDescriptor with /FontFile2"
    );

    // Verify optional real system TTF font subsets cleanly when present on host.
    let system_ttf_path = "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf";
    if let Ok(real_bytes) = std::fs::read(system_ttf_path) {
        let mut real_app =
            Appearance::single(1, [40., 40., 320., 120.], "Firmado: Привет Ω €".into());
        real_app.embedded_font = Some(EmbeddedFontData {
            name: "LiberationSans".into(),
            bytes: real_bytes.clone(),
        });
        let signed_real = sign(
            &mut key,
            &pdf,
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            &PdfOptions {
                appearance: Some(real_app),
                ..Default::default()
            },
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(
            verify(&signed_real).unwrap()[0].signature.status,
            Integrity::Valid
        );
        // Embedded subset + PDF wrapper must be much smaller than the raw un-subsetted font.
        assert!(
            signed_real.len() < real_bytes.len(),
            "expected subsetted PDF ({}) to be smaller than raw TTF ({})",
            signed_real.len(),
            real_bytes.len()
        );
    }
}

#[test]
fn visual_layouts_opacity_background_combined_graphic_and_overlap_detection() {
    let mut key = rsa_key();
    let pdf = base_pdf();
    let rubric = RubricImage {
        width: 4,
        height: 4,
        data: RubricImageData::Rgb {
            rgb: vec![200u8; 4 * 4 * 3],
            alpha: Some(vec![180u8; 4 * 4]),
        },
    };

    for (layout, scaling) in [
        (ImageTextLayout::Above, ImageScaling::Fit),
        (ImageTextLayout::Below, ImageScaling::Stretch),
        (ImageTextLayout::Left, ImageScaling::ZoomAndCenter),
        (ImageTextLayout::Right, ImageScaling::Center),
        (ImageTextLayout::BehindWatermark, ImageScaling::Fit),
    ] {
        let mut app =
            Appearance::single(1, [50., 50., 300., 140.], "Signed by Alice\nDept QA".into());
        app.rubric_image = Some(rubric.clone());
        app.drawing = vec![vec![[50, 500], [500, 100], [950, 500]]];
        app.style = AppearanceStyle {
            border: true,
            border_color: Some([20, 60, 180]),
            border_width_tenths: Some(15),
            background_color: Some([245, 248, 255]),
            opacity_percent: Some(75),
            image_text_layout: Some(layout),
            horizontal_align: TextHorizontalAlign::Right,
            vertical_align: TextVerticalAlign::Bottom,
            image_scaling: scaling,
            rotation: 15,
            ..AppearanceStyle::default()
        };
        let signed = sign(
            &mut key,
            &pdf,
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            &PdfOptions {
                appearance: Some(app),
                ..Default::default()
            },
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(
            verify(&signed).unwrap()[0].signature.status,
            Integrity::Valid
        );
        let doc = Document::load_mem(&signed).unwrap();
        assert!(doc.objects.values().any(|obj| {
            obj.as_dict()
                .ok()
                .and_then(|d| d.get(b"Type").and_then(Object::as_name).ok())
                == Some(b"ExtGState")
        }));
    }

    // Overlap detection: create an existing field at [50, 50, 200, 120] and test overlap vs non-overlap.
    let with_field = create_signature_field(
        &pdf,
        &NewSignatureFieldSpec {
            name: "ExistingBox".into(),
            page: 1,
            rectangle: [50., 50., 200., 120.],
            field_lock: None,
        },
    )
    .unwrap();
    let overlapping = detect_placement_overlaps(
        &with_field,
        &PdfOptions {
            appearance: Some(Appearance::single(
                1,
                [150., 80., 300., 150.],
                "Overlap".into(),
            )),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(overlapping.len(), 1);
    assert_eq!(overlapping[0].field_name.as_deref(), Some("ExistingBox"));

    let clear = detect_placement_overlaps(
        &with_field,
        &PdfOptions {
            appearance: Some(Appearance::single(
                1,
                [250., 250., 400., 320.],
                "Clear".into(),
            )),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(clear.is_empty());

    // Targeting ExistingBox itself must NOT self-report an overlap.
    let self_target = detect_placement_overlaps(
        &with_field,
        &PdfOptions {
            signature_field: Some("ExistingBox".into()),
            appearance: Some(Appearance::single(1, [0., 0., 0., 0.], "Self".into())),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(self_target.is_empty());
}

#[test]
fn pdfa_detection_font_enforcement_and_pdfa1_preservation() {
    let mut key = rsa_key();
    let pdfa1b = pdfa_pdf(1, "B");
    let pdfa2u = pdfa_pdf(2, "U");

    let p1 = inspect_pdfa(&pdfa1b).unwrap().unwrap();
    assert_eq!(p1.part, 1);
    assert_eq!(p1.conformance, Some(PdfAConformance::B));
    assert!(p1.has_output_intent);
    assert!(p1.forbids_transparency());
    assert!(p1.forbids_version_bump());

    let p2 = inspect_pdfa(&pdfa2u).unwrap().unwrap();
    assert_eq!(p2.part, 2);
    assert_eq!(p2.conformance, Some(PdfAConformance::U));
    assert!(!p2.forbids_transparency());

    // Unembedded Standard 14 visible text MUST fail closed on PDF/A.
    let unembedded = PdfOptions {
        appearance: Some(Appearance::single(
            1,
            [40., 40., 240., 100.],
            "Plain text".into(),
        )),
        ..Default::default()
    };
    assert_eq!(
        preflight(&pdfa1b, &unembedded),
        Err(PadesError::InvalidAppearance)
    );

    // Embedded TrueType font + RGBA image + opacity < 100 on PDF/A-1b:
    // must succeed, flatten alpha (no /SMask), suppress /ExtGState opacity, and keep PDF 1.4!
    let mut app = Appearance::single(1, [40., 40., 260., 120.], "PDF/A-1b Signed".into());
    app.embedded_font = Some(EmbeddedFontData {
        name: "PdfaSans".into(),
        bytes: build_synthetic_ttf(),
    });
    app.rubric_image = Some(RubricImage {
        width: 2,
        height: 2,
        data: RubricImageData::Rgb {
            rgb: vec![255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30],
            alpha: Some(vec![128, 64, 255, 0]),
        },
    });
    app.style.opacity_percent = Some(60);

    let signed = sign(
        &mut key,
        &pdfa1b,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions {
            appearance: Some(app),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    let checks = verify(&signed).unwrap();
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    assert_eq!(checks[0].pdfa_profile.as_ref().map(|p| p.part), Some(1));

    let doc = Document::load_mem(&signed).unwrap();
    assert!(
        !doc.catalog().unwrap().has(b"Version"),
        "PDF/A-1 must not bump Catalog /Version to 1.7"
    );
    assert!(
        !doc.objects.values().any(|obj| {
            obj.as_stream().ok().is_some_and(|s| s.dict.has(b"SMask"))
                || obj
                    .as_dict()
                    .ok()
                    .and_then(|d| d.get(b"Type").and_then(Object::as_name).ok())
                    == Some(b"ExtGState")
        }),
        "PDF/A-1 must not emit /SMask or /ExtGState transparency"
    );
}

#[test]
fn two_step_external_signing_prepare_and_complete() {
    let mut key = rsa_key();
    let pdf = base_pdf();
    let options = PdfOptions {
        signer_name: Some("External HSM Signer".into()),
        prop_build_app: Some("FirmicaExternalTest".into()),
        reserved_contents_bytes: Some(32 * 1024),
        ..Default::default()
    };

    let prepared =
        prepare_external_sign(&pdf, DigestAlgorithm::Sha256, &options, SystemTime::now()).unwrap();
    assert_eq!(prepared.reserved_contents_bytes, 32 * 1024);
    assert_eq!(
        prepared.digest,
        DigestAlgorithm::Sha256.digest(&prepared.data_to_sign().unwrap())
    );

    let cms_der = firmica_cades::sign_pdf_digest(
        &mut key,
        &prepared.digest,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
    )
    .unwrap();
    let finalized = complete_external_sign(prepared, &cms_der).unwrap();
    let checks = verify(&finalized).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    assert_eq!(
        checks[0].signer_name.as_deref(),
        Some("External HSM Signer")
    );
    assert_eq!(
        checks[0].prop_build_app.as_deref(),
        Some("FirmicaExternalTest")
    );
    assert_eq!(checks[0].filter.as_deref(), Some("Adobe.PPKLite"));
    assert_eq!(checks[0].subfilter.as_deref(), Some("ETSI.CAdES.detached"));
    assert!(checks[0].vri_key.as_ref().is_some_and(|k| k.len() == 40));
}

#[test]
fn field_management_auto_lock_and_qualified_name_disambiguation() {
    let mut key = rsa_key();
    let pdf = base_pdf();

    let with_a = create_signature_field(
        &pdf,
        &NewSignatureFieldSpec {
            name: "SigA".into(),
            page: 1,
            rectangle: [40., 40., 220., 100.],
            field_lock: Some(PdfFieldLock::All),
        },
    )
    .unwrap();
    let with_ab = create_signature_field(
        &with_a,
        &NewSignatureFieldSpec {
            name: "SigB".into(),
            page: 1,
            rectangle: [260., 40., 440., 100.],
            field_lock: None,
        },
    )
    .unwrap();

    let listed = list_signature_fields(&with_ab).unwrap();
    assert_eq!(listed.len(), 2);
    let a_info = listed.iter().find(|f| f.name == "SigA").unwrap();
    assert!(!a_info.is_signed);
    assert_eq!(a_info.page, Some(1));
    assert_eq!(a_info.field_lock, Some(PdfFieldLock::All));

    // Sign SigA WITHOUT setting options.field_lock — must automatically honor SigA's /Lock /All!
    let signed_a = sign(
        &mut key,
        &with_ab,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions {
            signature_field: Some("SigA".into()),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();

    let listed_after = list_signature_fields(&signed_a).unwrap();
    assert!(
        listed_after
            .iter()
            .find(|f| f.name == "SigA")
            .unwrap()
            .is_signed
    );
    assert!(
        !listed_after
            .iter()
            .find(|f| f.name == "SigB")
            .unwrap()
            .is_signed
    );

    let checks = verify(&signed_a).unwrap();
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    assert_eq!(checks[0].field_lock, Some(PdfFieldLock::All));

    // Signing SigB now MUST fail preflight because SigA locked all fields!
    assert_eq!(
        preflight(
            &signed_a,
            &PdfOptions {
                signature_field: Some("SigB".into()),
                ..Default::default()
            }
        ),
        Err(PadesError::UnsupportedPdf)
    );

    // Duplicate local field names under distinct parent groups: ambiguous local fails, qualified succeeds.
    let mut doc = Document::load_mem(&base_pdf()).unwrap();
    let page_id = *doc.get_pages().get(&1).unwrap();
    let g1_id = doc.new_object_id();
    let g2_id = doc.new_object_id();
    let w1 = doc.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Sig",
        "T" => Object::string_literal("Approval"),
        "Parent" => g1_id, "P" => page_id,
        "Rect" => vec![40.into(), 40.into(), 180.into(), 90.into()],
    });
    let w2 = doc.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Sig",
        "T" => Object::string_literal("Approval"),
        "Parent" => g2_id, "P" => page_id,
        "Rect" => vec![220.into(), 40.into(), 360.into(), 90.into()],
    });
    doc.objects.insert(
        g1_id,
        Object::Dictionary(dictionary! {
            "T" => Object::string_literal("Group1"),
            "Kids" => vec![w1.into()],
        }),
    );
    doc.objects.insert(
        g2_id,
        Object::Dictionary(dictionary! {
            "T" => Object::string_literal("Group2"),
            "Kids" => vec![w2.into()],
        }),
    );
    let af_id = doc.add_object(dictionary! { "Fields" => vec![g1_id.into(), g2_id.into()] });
    let root_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    doc.get_dictionary_mut(root_id)
        .unwrap()
        .set("AcroForm", af_id);
    doc.get_dictionary_mut(page_id)
        .unwrap()
        .set("Annots", vec![w1.into(), w2.into()]);
    let mut dup_pdf = Vec::new();
    doc.save_to(&mut dup_pdf).unwrap();

    // Ambiguous local name rejected.
    assert_eq!(
        preflight(
            &dup_pdf,
            &PdfOptions {
                signature_field: Some("Approval".into()),
                ..Default::default()
            }
        ),
        Err(PadesError::InvalidAppearance)
    );
    // Qualified name succeeds.
    let signed_q = sign(
        &mut key,
        &dup_pdf,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions {
            signature_field: Some("Group2.Approval".into()),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();
    assert_eq!(
        verify(&signed_q).unwrap()[0].signature.status,
        Integrity::Valid
    );
}

#[test]
fn user_and_owner_password_encrypted_pdf_full_lifecycle() {
    let mut key = rsa_key();

    // 1. User-password encrypted PDF WITH FILLABLE permission.
    let mut doc_user = Document::load_mem(&base_pdf()).unwrap();
    let enc_user = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc_user,
        owner_password: "owner-pass-1",
        user_password: "user-pass-1",
        key_length: 128,
        permissions: Permissions::PRINTABLE | Permissions::FILLABLE,
    })
    .unwrap();
    doc_user.encrypt(&enc_user).unwrap();
    let mut enc_user_bytes = Vec::new();
    doc_user.save_to(&mut enc_user_bytes).unwrap();

    let user_pw = SecretString::from("user-pass-1".to_owned());
    let wrong_pw = SecretString::from("wrong-pass".to_owned());

    // Without password or with wrong password fails closed.
    assert_eq!(
        preflight(&enc_user_bytes, &PdfOptions::default()),
        Err(PadesError::UnsupportedPdf)
    );
    assert_eq!(
        preflight_with_password(&enc_user_bytes, &PdfOptions::default(), Some(&wrong_pw)),
        Err(PadesError::UnsupportedPdf)
    );

    // With user password: create field, preview, sign, add_dss, inspect_dss, extract_dss, verify, analyze_modifications!
    let with_field = create_signature_field_with_password(
        &enc_user_bytes,
        &NewSignatureFieldSpec {
            name: "EncField".into(),
            page: 1,
            rectangle: [40., 40., 220., 100.],
            field_lock: None,
        },
        Some(&user_pw),
    )
    .unwrap();
    assert_eq!(
        list_signature_fields_with_password(&with_field, Some(&user_pw))
            .unwrap()
            .len(),
        1
    );
    let opts = PdfOptions {
        signature_field: Some("EncField".into()),
        appearance: Some(Appearance::single(
            1,
            [0., 0., 0., 0.],
            "Encrypted Sign".into(),
        )),
        ..Default::default()
    };
    assert!(preview_with_password(&with_field, &opts, Some(&user_pw))
        .unwrap()
        .is_some());
    let signed = sign_with_password(
        &mut key,
        &with_field,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &opts,
        SystemTime::now(),
        Some(&user_pw),
    )
    .unwrap();
    let dss_pdf = add_dss_with_password(
        &signed,
        &ValidationData {
            certificates: vec![key.identity().certificate_der.clone()],
            crls: Vec::new(),
            ocsps: Vec::new(),
        },
        Some(&user_pw),
    )
    .unwrap();
    let dss_summary = inspect_dss_with_password(&dss_pdf, Some(&user_pw))
        .unwrap()
        .unwrap();
    assert_eq!(dss_summary.cert_count, 1);
    assert_eq!(
        extract_dss_with_password(&dss_pdf, Some(&user_pw))
            .unwrap()
            .certificates
            .len(),
        1
    );
    let checks = verify_with_password(&dss_pdf, Some(&user_pw)).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    assert!(checks[0].has_dss);
    assert_eq!(
        checks[0].later_revision_kind,
        LaterRevisionKind::PermittedLtvOrTimestamp
    );
    let mods = analyze_modifications_with_password(&dss_pdf, Some(&user_pw)).unwrap();
    assert_eq!(mods.len(), 1);
    assert!(mods[0].entries.is_empty());

    // 2. User-password encrypted PDF WITHOUT FILLABLE permission: user pw rejected, owner pw allowed!
    let mut doc_owner = Document::load_mem(&base_pdf()).unwrap();
    let enc_owner = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc_owner,
        owner_password: "owner-master",
        user_password: "restricted-user",
        key_length: 128,
        permissions: Permissions::PRINTABLE, // no FILLABLE!
    })
    .unwrap();
    doc_owner.encrypt(&enc_owner).unwrap();
    let mut enc_owner_bytes = Vec::new();
    doc_owner.save_to(&mut enc_owner_bytes).unwrap();

    let restricted_user_pw = SecretString::from("restricted-user".to_owned());
    let owner_pw = SecretString::from("owner-master".to_owned());
    assert_eq!(
        preflight_with_password(
            &enc_owner_bytes,
            &PdfOptions::default(),
            Some(&restricted_user_pw)
        ),
        Err(PadesError::UnsupportedPdf)
    );
    let signed_owner = sign_with_password(
        &mut key,
        &enc_owner_bytes,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions::default(),
        SystemTime::now(),
        Some(&owner_pw),
    )
    .unwrap();
    assert_eq!(
        verify_with_password(&signed_owner, Some(&owner_pw)).unwrap()[0]
            .signature
            .status,
        Integrity::Valid
    );
}

#[test]
fn legacy_subfilters_and_cms_commitments_location_policy_store() {
    let mut key = rsa_key();
    let pdf = base_pdf();

    // 1. Opt-in `adbe.pkcs7.detached` + CMS commitments + production_place + policy_store.
    let policy_doc = b"Official Firmica Policy Document v1".to_vec();
    let policy = SignaturePolicy {
        identifier: "urn:oid:1.2.840.113549.1.9.16.6.1".into(),
        hash: DigestAlgorithm::Sha256.digest(&policy_doc),
        hash_algorithm: PolicyDigestAlgorithm::Sha256,
        qualifier: Some("https://example.invalid/policy.pdf".into()),
        description: None,
    };
    let options = PdfOptions {
        legacy_adbe_pkcs7_detached: true,
        signer_name: Some("Legacy Mode Signer".into()),
        prop_build_app: Some("FirmicaLegacyTest".into()),
        policy: Some(policy),
        commitments: vec![CommitmentType::proof_of_approval()],
        production_place: Some(SignatureProductionPlace {
            city: Some("Vigo".into()),
            country_name: Some("ES".into()),
            ..Default::default()
        }),
        policy_store: Some(PdfPolicyStore {
            sp_doc_spec_oid: "1.2.840.113549.1.9.16.6.1".into(),
            sp_doc_spec_description: None,
            policy_document: Some(policy_doc),
            local_uri: None,
        }),
        ..Default::default()
    };
    let signed = sign(
        &mut key,
        &pdf,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &options,
        SystemTime::now(),
    )
    .unwrap();
    let checks = verify(&signed).unwrap();
    assert_eq!(checks[0].signature.status, Integrity::Valid);
    assert_eq!(checks[0].subfilter.as_deref(), Some("adbe.pkcs7.detached"));
    assert_eq!(
        checks[0]
            .signature
            .production_place
            .as_ref()
            .and_then(|p| p.city.as_deref()),
        Some("Vigo")
    );
    // Extract raw CMS /Contents and inspect details via firmica_cades!
    let doc = Document::load_mem(&signed).unwrap();
    let cms_raw = doc
        .objects
        .values()
        .find_map(|obj| {
            let d = obj.as_dict().ok()?;
            (d.get(b"Type").and_then(Object::as_name).ok() == Some(b"Sig"))
                .then(|| d.get(b"Contents").and_then(Object::as_str).ok())
                .flatten()
        })
        .unwrap();
    // Strip zero padding via DER SEQUENCE length.
    let details =
        firmica_cades::extract_signature_details(trim_cms_padding(cms_raw), None).unwrap();
    assert_eq!(
        details[0].commitment_type_oids,
        vec!["1.2.840.113549.1.9.16.6.5".to_owned()]
    );
    assert_eq!(details[0].policy_store_hash_valid, Some(true));

    // 2. Read-only verification of legacy `adbe.pkcs7.sha1`.
    let pkcs7_sha1_pdf = build_legacy_pdf(&pdf, "adbe.pkcs7.sha1", None, |data_to_sign| {
        let sha1_digest = DigestAlgorithm::Sha1.digest(data_to_sign);
        firmica_cades::sign(
            &mut key,
            &sha1_digest,
            firmica_cades::SigningOptions {
                algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
                mode: firmica_cades::ContentMode::Attached,
                signing_time: SystemTime::now(),
                policy: None,
                claimed_roles: Vec::new(),
            },
        )
        .unwrap()
    });
    let sha1_checks = verify(&pkcs7_sha1_pdf).unwrap();
    assert_eq!(sha1_checks.len(), 1);
    assert_eq!(sha1_checks[0].signature.status, Integrity::Valid);
    assert_eq!(sha1_checks[0].subfilter.as_deref(), Some("adbe.pkcs7.sha1"));

    // 3. Read-only verification of legacy `adbe.x509.rsa_sha1`.
    let cert_der = key.identity().certificate_der.clone();
    let x509_pdf = build_legacy_pdf(&pdf, "adbe.x509.rsa_sha1", Some(cert_der), |data_to_sign| {
        use der::Encode;
        let raw_sig = key
            .sign(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                firmica_signing::SigningInput::Message(data_to_sign),
            )
            .unwrap();
        der::asn1::OctetString::new(raw_sig.value)
            .unwrap()
            .to_der()
            .unwrap()
    });
    let x509_checks = verify(&x509_pdf).unwrap();
    assert_eq!(x509_checks.len(), 1);
    assert_eq!(x509_checks[0].signature.status, Integrity::Valid);
    assert_eq!(
        x509_checks[0].subfilter.as_deref(),
        Some("adbe.x509.rsa_sha1")
    );
}

fn trim_cms_padding(raw: &[u8]) -> &[u8] {
    if raw.len() < 4 || raw[0] != 0x30 {
        return raw;
    }
    let (hdr, len) = if raw[1] & 0x80 == 0 {
        (2, raw[1] as usize)
    } else {
        let count = (raw[1] & 0x7F) as usize;
        let mut l = 0usize;
        for &b in &raw[2..2 + count] {
            l = (l << 8) | usize::from(b);
        }
        (2 + count, l)
    };
    &raw[..hdr + len]
}

fn build_legacy_pdf<F>(
    pdf: &[u8],
    subfilter: &str,
    cert_der: Option<Vec<u8>>,
    produce_contents: F,
) -> Vec<u8>
where
    F: FnOnce(&[u8]) -> Vec<u8>,
{
    let doc = Document::load_mem(pdf).unwrap();
    let root = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    let mut catalog = doc.catalog().unwrap().clone();
    let page_id = *doc.get_pages().get(&1).unwrap();
    let mut page = doc.get_dictionary(page_id).unwrap().clone();
    let reserve = 16 * 1024;
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), doc);
    let mut sig_dict = dictionary! {
        "Type" => "Sig",
        "Filter" => "Adobe.PPKLite",
        "SubFilter" => subfilter,
        "ByteRange" => vec![0_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into()],
        "Contents" => Object::String(vec![0; reserve], StringFormat::Hexadecimal),
    };
    if let Some(cert) = cert_der {
        sig_dict.set("Cert", Object::String(cert, StringFormat::Literal));
    }
    let sig_id = update.new_document.add_object(sig_dict);
    let widget = update.new_document.add_object(dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Sig",
        "T" => Object::string_literal("LegacySig"),
        "V" => sig_id, "P" => page_id,
        "Rect" => vec![0.into(), 0.into(), 0.into(), 0.into()],
    });
    let af_id = update.new_document.add_object(dictionary! {
        "Fields" => vec![widget.into()],
        "SigFlags" => 3_i64,
    });
    catalog.set("AcroForm", af_id);
    update.new_document.set_object(root, catalog);
    page.set("Annots", vec![widget.into()]);
    update.new_document.set_object(page_id, page);
    let mut out = Vec::new();
    update.save_to(&mut out).unwrap();

    // Locate ByteRange placeholder and Contents slot inside `sig_id` in the appended revision.
    let obj_hdr = format!("\n{} 0 obj", sig_id.0);
    let obj_start = out[pdf.len()..]
        .windows(obj_hdr.len())
        .position(|w| w == obj_hdr.as_bytes())
        .unwrap()
        + pdf.len();
    let obj_end = out[obj_start..]
        .windows(6)
        .position(|w| w == b"endobj")
        .unwrap()
        + obj_start;
    let needle = b"[0 9999999999 9999999999 9999999999]";
    let br_pos = out[obj_start..obj_end]
        .windows(needle.len())
        .position(|w| w == needle)
        .unwrap()
        + obj_start;
    let contents_kw = out[obj_start..obj_end]
        .windows(b"/Contents".len())
        .position(|w| w == b"/Contents")
        .unwrap()
        + obj_start
        + b"/Contents".len();
    let start = out[contents_kw..obj_end]
        .iter()
        .position(|&b| b == b'<')
        .unwrap()
        + contents_kw;
    let end = start + reserve * 2 + 2;
    let range_str = format!("[0 {start} {end} {}]", out.len() - end);
    out[br_pos..br_pos + needle.len()].fill(b' ');
    out[br_pos..br_pos + range_str.len()].copy_from_slice(range_str.as_bytes());

    let mut data_to_sign = Vec::with_capacity(start + (out.len() - end));
    data_to_sign.extend_from_slice(&out[..start]);
    data_to_sign.extend_from_slice(&out[end..]);
    let payload = produce_contents(&data_to_sign);
    assert!(payload.len() <= reserve);
    const HEX: &[u8] = b"0123456789ABCDEF";
    for (byte, pair) in payload
        .iter()
        .zip(out[start + 1..end - 1].as_chunks_mut::<2>().0)
    {
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 15) as usize];
    }
    out
}

#[test]
fn fine_grained_modification_report_and_shadow_attack_detection() {
    let mut key = rsa_key();
    let pdf = base_pdf();

    // Certify PDF with DocMDP /P 1 (no changes allowed).
    let certified = sign(
        &mut key,
        &pdf,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &PdfOptions {
            certification_level: Some(DocMdpPermission::NoChanges),
            ..Default::default()
        },
        SystemTime::now(),
    )
    .unwrap();

    // Clean certified PDF has zero modifications.
    let clean_report = analyze_modifications(&certified).unwrap();
    assert_eq!(clean_report.len(), 1);
    assert!(!clean_report[0].later_revision);
    assert!(clean_report[0].entries.is_empty());

    // Tamper in an incremental update: alter page 1 content stream (shadow attack) + add a Stamp annot.
    let doc = Document::load_mem(&certified).unwrap();
    let page_id = *doc.get_pages().get(&1).unwrap();
    let mut page_dict = doc.get_dictionary(page_id).unwrap().clone();
    let content_id = page_dict.get(b"Contents").unwrap().as_reference().unwrap();
    let mut annots = page_dict
        .get(b"Annots")
        .unwrap()
        .as_array()
        .unwrap()
        .clone();
    let mut update = IncrementalDocument::create_from(certified.clone(), doc);
    update.new_document.set_object(
        content_id,
        Stream::new(
            dictionary! {},
            b"q 0 0 0 rg 50 700 200 80 re f Q BT /F1 12 Tf 72 760 Td (ALTERED) Tj ET".to_vec(),
        ),
    );
    let extra_annot = update.new_document.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "Stamp",
        "Rect" => vec![10.into(), 10.into(), 100.into(), 60.into()],
    });
    annots.push(extra_annot.into());
    page_dict.set("Annots", annots);
    update.new_document.set_object(page_id, page_dict);
    let mut shadowed = Vec::new();
    update.save_to(&mut shadowed).unwrap();

    let report = analyze_modifications(&shadowed).unwrap();
    assert_eq!(report.len(), 1);
    assert!(report[0].later_revision);
    assert_eq!(
        report[0].later_revision_kind,
        LaterRevisionKind::SuspiciousContentChange
    );
    assert!(
        report[0]
            .entries
            .iter()
            .any(|e| e.kind == PdfModificationKind::ShadowAttackSuspected),
        "expected ShadowAttackSuspected in {:?}",
        report[0].entries
    );
    assert!(
        report[0]
            .entries
            .iter()
            .any(|e| e.kind == PdfModificationKind::AnnotationAdded),
        "expected AnnotationAdded in {:?}",
        report[0].entries
    );
    assert!(
        report[0]
            .entries
            .iter()
            .any(|e| e.kind == PdfModificationKind::DocMdpViolation),
        "expected DocMdpViolation in {:?}",
        report[0].entries
    );

    #[cfg(feature = "visual-diff")]
    {
        let visual = firmica_pades::analyze_visual_modifications(&shadowed, None).unwrap();
        assert_eq!(visual.len(), 1);
        assert_eq!(visual[0].visual_diffs.len(), 1);
        assert!(
            visual[0].visual_diffs[0].changed_pixels > 0,
            "expected visual pixel difference after shadow content rewrite"
        );
        assert!(visual[0].visual_diffs[0].bounding_box.is_some());
    }
}
