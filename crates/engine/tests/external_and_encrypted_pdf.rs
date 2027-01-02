#![cfg(all(
    feature = "pades",
    feature = "cades",
    feature = "validation",
    feature = "software-key",
    feature = "serde"
))]

use firmica_engine::{
    ltv::{embed_validation_data_with_pdf_password, ValidationMaterial},
    signing::{sign_at, PreparedExternalSignature},
    verification::{verify_with_options, Verification, VerifyOptions},
    CertificateIdentity, Integrity, SignatureAlgorithm, SigningInput, SigningKey, SoftwareKey,
};
use firmica_signing::format::{
    CadesOptions, ContentMode, Format, PdfOptions, SignatureProductionPlace,
};
use lopdf::{Document, EncryptionState, EncryptionVersion, Permissions};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{extension::KeyUsage, X509Name, X509},
};
use secrecy::SecretString;
use std::time::SystemTime;

fn synthetic_ec_key() -> SoftwareKey {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();

    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Encrypted PDF Test Signer")
        .unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(101).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    builder
        .append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();

    SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: builder.build().to_der().unwrap(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

fn encrypted_sample_pdf(user_password: &str) -> Vec<u8> {
    let raw = include_bytes!("../../../tests/fixtures/documents/document.pdf");
    let mut doc = Document::load_mem(raw).unwrap();
    if doc.trailer.get(b"ID").is_err() {
        let id = lopdf::Object::String(
            b"0123456789abcdef".to_vec(),
            lopdf::StringFormat::Hexadecimal,
        );
        doc.trailer
            .set("ID", lopdf::Object::Array(vec![id.clone(), id]));
    }
    let state = EncryptionState::try_from(EncryptionVersion::V2 {
        document: &doc,
        owner_password: "owner-secret-password",
        user_password,
        key_length: 128,
        permissions: Permissions::all(),
    })
    .unwrap();
    doc.encrypt(&state).unwrap();
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

#[test]
fn encrypted_pdf_works_across_sign_verify_ltv_and_serialized_external_signing() {
    let mut key = synthetic_ec_key();
    let pw = SecretString::from("user-pdf-pass".to_owned());
    let encrypted = encrypted_sample_pdf("user-pdf-pass");
    let alg = SignatureAlgorithm::EcdsaP256Sha256;
    let now = SystemTime::now();

    // 1. Direct sign_at + verify_with_options + embed_validation_data_with_pdf_password
    let signed = sign_at(
        "secret.pdf",
        &encrypted,
        &mut key,
        alg,
        PdfOptions::new().with_reason("Approved"),
        now,
        Some(&pw),
    )
    .expect("sign encrypted PDF");

    let verify_opts = VerifyOptions {
        pdf_password: Some(&pw),
        ..VerifyOptions::default()
    };
    match verify_with_options(&signed, None, &verify_opts) {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].check.status, Integrity::Valid);
        }
        other => panic!("expected Valid encrypted PDF signature, got {other:?}"),
    }

    let ltv_pdf = embed_validation_data_with_pdf_password(
        &signed,
        None,
        &ValidationMaterial {
            certificates: vec![key.identity().certificate_der.clone()],
            crls: Vec::new(),
            ocsps: Vec::new(),
        },
        Some(&pw),
    )
    .expect("embed DSS on encrypted PDF must succeed");
    match verify_with_options(&ltv_pdf, None, &verify_opts) {
        Verification::Signatures(sigs) => {
            assert!(sigs[0].pdf_has_dss);
            assert_eq!(sigs[0].check.status, Integrity::Valid);
        }
        other => panic!("expected Valid LTV encrypted PDF, got {other:?}"),
    }

    // 2. PreparedExternalSignature in-memory finalize (reuses stored pdf_password)
    let prepared = PreparedExternalSignature::prepare_at(
        "secret.pdf",
        encrypted.clone(),
        key.identity(),
        alg,
        Format::pades(),
        now,
        Some(SecretString::from("user-pdf-pass".to_owned())),
    )
    .expect("prepare external on encrypted PDF");
    let digest: [u8; 32] = prepared.digest_bytes().try_into().unwrap();
    let raw_sig = key.sign(alg, SigningInput::Sha256Digest(&digest)).unwrap();
    let finalized = prepared
        .finalize(&raw_sig.value)
        .expect("in-memory finalize on encrypted PDF must succeed");
    match verify_with_options(&finalized, None, &verify_opts) {
        Verification::Signatures(sigs) => assert_eq!(sigs[0].check.status, Integrity::Valid),
        other => panic!("expected Valid finalized encrypted PDF, got {other:?}"),
    }

    // 3. Stateless serde JSON round-trip (pdf_password is NOT serialized!)
    let prepared2 = PreparedExternalSignature::prepare_at(
        "secret.pdf",
        encrypted,
        key.identity(),
        alg,
        Format::pades(),
        now,
        Some(SecretString::from("user-pdf-pass".to_owned())),
    )
    .unwrap();
    let serialized =
        serde_json::to_string(&prepared2).expect("serialize PreparedExternalSignature");
    assert!(
        !serialized.contains("user-pdf-pass"),
        "PDF password must never be serialized"
    );
    let restored: PreparedExternalSignature =
        serde_json::from_str(&serialized).expect("deserialize PreparedExternalSignature");
    let digest2: [u8; 32] = restored.digest_bytes().try_into().unwrap();
    let raw_sig2 = key.sign(alg, SigningInput::Sha256Digest(&digest2)).unwrap();
    let finalized2 = restored
        .finalize_with_password(&raw_sig2.value, Some(&pw))
        .expect("stateless deserialized finalize_with_password must succeed");
    match verify_with_options(&finalized2, None, &verify_opts) {
        Verification::Signatures(sigs) => assert_eq!(sigs[0].check.status, Integrity::Valid),
        other => panic!("expected Valid stateless finalized PDF, got {other:?}"),
    }
}

#[test]
fn format_from_options_and_production_place_work_across_all_formats() {
    let place = SignatureProductionPlace {
        city: Some("A Coruña".into()),
        country_name: Some("ES".into()),
        ..Default::default()
    };
    let cades_fmt: Format = CadesOptions::new(ContentMode::Attached)
        .with_production_place(place.clone())
        .into();
    assert_eq!(cades_fmt.production_place(), Some(&place));

    let pades_fmt: Format = PdfOptions::new()
        .with_production_place(place.clone())
        .into();
    assert_eq!(pades_fmt.production_place(), Some(&place));

    assert!(matches!(Format::pades(), Format::Pades(_)));
    assert!(matches!(Format::facturae(), Format::Xades(ref x) if x.facturae));
}
