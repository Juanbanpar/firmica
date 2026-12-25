use firmica_pades::{
    audit_pdfa, audit_pdfa_against, sign, PdfACategory, PdfAFlavor, PdfASeverity, PdfOptions,
};
use firmica_signing::{software_key::SoftwareKey, CertificateIdentity, SignatureAlgorithm};
use lopdf::{dictionary, Document, Object, Stream};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{X509Name, X509},
};
use std::time::SystemTime;

/// Minimal valid 128-byte ICC profile header with `RGB ` color space and `acsp` signature.
fn minimal_rgb_icc_profile() -> Vec<u8> {
    let mut icc = vec![0u8; 132];
    icc[0..4].copy_from_slice(&(132u32).to_be_bytes());
    icc[16..20].copy_from_slice(b"RGB ");
    icc[20..24].copy_from_slice(b"XYZ ");
    icc[36..40].copy_from_slice(b"acsp");
    icc
}

/// Build a structurally compliant PDF/A document for the requested flavor (`1b`, `2b`, `3b`, `4`, `4f`, `2a`).
fn build_compliant_pdfa(flavor: PdfAFlavor) -> Vec<u8> {
    let part = flavor.part();
    let version = match part {
        1 => "1.4",
        2 | 3 => "1.7",
        _ => "2.0",
    };
    let mut doc = Document::with_version(version);
    let pages_id = doc.new_object_id();

    let content_stream = Stream::new(dictionary! {}, b"q 0 0 0 RG 0 0 100 100 re S Q".to_vec());
    let content_id = doc.add_object(content_stream);
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        "Resources" => dictionary! {},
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

    let conf_xml = match flavor {
        PdfAFlavor::PdfA1a | PdfAFlavor::PdfA2a | PdfAFlavor::PdfA3a => {
            "<pdfaid:conformance>A</pdfaid:conformance>"
        }
        PdfAFlavor::PdfA1b | PdfAFlavor::PdfA2b | PdfAFlavor::PdfA3b => {
            "<pdfaid:conformance>B</pdfaid:conformance>"
        }
        PdfAFlavor::PdfA2u | PdfAFlavor::PdfA3u => "<pdfaid:conformance>U</pdfaid:conformance>",
        PdfAFlavor::PdfA4 => "",
        PdfAFlavor::PdfA4e => "<pdfaid:conformance>E</pdfaid:conformance>",
        PdfAFlavor::PdfA4f => "<pdfaid:conformance>F</pdfaid:conformance>",
    };
    let rev_xml = if part == 4 {
        "<pdfaid:rev>2020</pdfaid:rev>"
    } else {
        ""
    };
    let xmp = format!(
        r#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"
    xmlns:dc="http://purl.org/dc/elements/1.1/">
   <pdfaid:part>{part}</pdfaid:part>
   {conf_xml}
   {rev_xml}
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">Firmica Test</rdf:li></rdf:Alt></dc:title>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end="w"?>"#
    );
    let metadata_id = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "Metadata",
            "Subtype" => "XML",
        },
        xmp.into_bytes(),
    ));

    let icc_id = doc.add_object(Stream::new(
        dictionary! { "N" => 3 },
        minimal_rgb_icc_profile(),
    ));
    let output_intent_id = doc.add_object(dictionary! {
        "Type" => "OutputIntent",
        "S" => "GTS_PDFA1",
        "OutputConditionIdentifier" => Object::string_literal("sRGB IEC61966-2.1"),
        "DestOutputProfile" => icc_id,
    });

    let mut catalog = dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
        "Metadata" => metadata_id,
        "OutputIntents" => vec![output_intent_id.into()],
    };
    if flavor.requires_tagged_structure() {
        let struct_root = doc.add_object(dictionary! { "Type" => "StructTreeRoot" });
        catalog.set("MarkInfo", dictionary! { "Marked" => true });
        catalog.set("StructTreeRoot", struct_root);
        catalog.set("Lang", Object::string_literal("en-US"));
    }
    let catalog_id = doc.add_object(catalog);
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set(
        "ID",
        vec![
            Object::string_literal("0123456789abcdef"),
            Object::string_literal("0123456789abcdef"),
        ],
    );
    if part < 4 {
        let info_id = doc.add_object(dictionary! {
            "Title" => Object::string_literal("Firmica Test"),
        });
        doc.trailer.set("Info", info_id);
    }

    if part == 1 {
        doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
    }
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn generate_ec_signer() -> SoftwareKey {
    let ec = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "PDF/A Signer")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&pkey).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = cert.build().to_der().unwrap();
    let pkcs8 = pkey.private_key_to_pkcs8().unwrap();
    SoftwareKey::from_pkcs8_der(
        &pkcs8,
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

#[test]
fn compliant_pdfa_1b_2a_2b_3b_4_and_4f_pass_full_audit() {
    for flavor in [
        PdfAFlavor::PdfA1b,
        PdfAFlavor::PdfA2a,
        PdfAFlavor::PdfA2b,
        PdfAFlavor::PdfA3b,
        PdfAFlavor::PdfA4,
        PdfAFlavor::PdfA4f,
    ] {
        let bytes = build_compliant_pdfa(flavor);
        let report = audit_pdfa(&bytes).unwrap();
        assert_eq!(report.target_flavor, Some(flavor));
        assert!(
            report.compliant,
            "expected {:?} to be compliant, findings: {:?}",
            flavor, report.findings
        );
        assert_eq!(report.error_count(), 0);
    }
}

#[test]
fn pdfa_auditor_catches_transparency_unembedded_font_js_xmp_mismatch_and_embedded_files() {
    // 1. Transparency (/ExtGState /ca 0.5) forbidden in PDF/A-1b, allowed in PDF/A-2b
    let mut doc = Document::load_mem(&build_compliant_pdfa(PdfAFlavor::PdfA1b)).unwrap();
    doc.add_object(dictionary! {
        "Type" => "ExtGState",
        "ca" => 0.5_f32,
        "BM" => "Multiply",
    });
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    let r1 = audit_pdfa(&bytes).unwrap();
    assert!(!r1.compliant);
    assert!(r1
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::Transparency && f.severity == PdfASeverity::Error));

    // 2. Unembedded Helvetica font MUST be rejected
    let mut doc = Document::load_mem(&build_compliant_pdfa(PdfAFlavor::PdfA2b)).unwrap();
    doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    let r2 = audit_pdfa(&bytes).unwrap();
    assert!(!r2.compliant);
    assert!(r2
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::Fonts && f.severity == PdfASeverity::Error));

    // 3. JavaScript action + AcroForm /NeedAppearances true MUST be rejected
    let mut doc = Document::load_mem(&build_compliant_pdfa(PdfAFlavor::PdfA2b)).unwrap();
    doc.add_object(dictionary! {
        "Type" => "Action",
        "S" => "JavaScript",
        "JS" => Object::string_literal("app.alert('x')"),
    });
    let acro_id = doc.add_object(dictionary! { "NeedAppearances" => true });
    let root_id = doc.trailer.get(b"Root").unwrap().as_reference().unwrap();
    doc.get_object_mut(root_id)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("AcroForm", acro_id);
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    let r3 = audit_pdfa(&bytes).unwrap();
    assert!(!r3.compliant);
    assert!(r3
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::ActionsAndJavaScript));
    assert!(r3
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::FormsAndSignatures));

    // 4. Info/XMP Title desynchronization MUST be rejected
    let mut doc = Document::load_mem(&build_compliant_pdfa(PdfAFlavor::PdfA2b)).unwrap();
    let info_id = doc.trailer.get(b"Info").unwrap().as_reference().unwrap();
    doc.get_object_mut(info_id)
        .unwrap()
        .as_dict_mut()
        .unwrap()
        .set("Title", Object::string_literal("Mismatched Title"));
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    let r4 = audit_pdfa(&bytes).unwrap();
    assert!(!r4.compliant);
    assert!(r4
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::MetadataAndXmp));

    // 5. Embedded file without /AF or /AFRelationship in PDF/A-3b MUST be rejected,
    // and embedded file in PDF/A-1b MUST be rejected
    let mut doc = Document::load_mem(&build_compliant_pdfa(PdfAFlavor::PdfA3b)).unwrap();
    let ef_stream = doc.add_object(Stream::new(dictionary! {}, b"invoice-xml".to_vec()));
    doc.add_object(dictionary! {
        "Type" => "Filespec",
        "F" => Object::string_literal("invoice.xml"),
        "EF" => dictionary! { "F" => ef_stream },
    });
    let mut bytes = Vec::new();
    doc.save_to(&mut bytes).unwrap();
    let r5 = audit_pdfa(&bytes).unwrap();
    assert!(!r5.compliant);
    assert_eq!(r5.checked_embedded_files, 1);
    assert!(r5
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::EmbeddedFiles));

    // 6. Auditing a PDF/A-2b document against PDF/A-2a catches missing /MarkInfo & /StructTreeRoot
    let pdfa2b = build_compliant_pdfa(PdfAFlavor::PdfA2b);
    let r6 = audit_pdfa_against(&pdfa2b, PdfAFlavor::PdfA2a).unwrap();
    assert!(!r6.compliant);
    assert!(r6
        .findings
        .iter()
        .any(|f| f.category == PdfACategory::LogicalStructure));
}

#[test]
fn pades_incremental_signing_preserves_pdfa_1b_and_2b_conformance() {
    let mut key = generate_ec_signer();
    for flavor in [PdfAFlavor::PdfA1b, PdfAFlavor::PdfA2b] {
        let original = build_compliant_pdfa(flavor);
        let signed = sign(
            &mut key,
            &original,
            SignatureAlgorithm::EcdsaP256Sha256,
            &PdfOptions::default(),
            SystemTime::now(),
        )
        .unwrap();
        let report = audit_pdfa(&signed).unwrap();
        assert!(
            report.compliant,
            "PAdES incremental signing broke {:?} conformance: {:?}",
            flavor, report.findings
        );
    }
}
