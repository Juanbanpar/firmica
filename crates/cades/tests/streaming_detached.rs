use firmica_cades::{
    sign_detached_reader, verify, verify_detached_reader, CadesError, CadesExtendedOptions,
    CadesSigningOptions, ContentMode, Verification, MAX_CONTENT_BYTES,
};
use firmica_signing::{
    software_key::SoftwareKey, verification::Integrity, CertificateIdentity, SignatureAlgorithm,
    SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{extension::KeyUsage, X509Name, X509},
};
use std::{
    io::{self, Cursor, Read},
    time::SystemTime,
};

struct RepeatingReader {
    remaining: u64,
    byte: u8,
}

impl Read for RepeatingReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(self.remaining) as usize;
        buf[..n].fill(self.byte);
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn synthetic_ec_key() -> SoftwareKey {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();

    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Streaming Test Signer")
        .unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap())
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
    let ku = KeyUsage::new().digital_signature().build().unwrap();
    builder.append_extension(ku).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();

    let cert_der = builder.build().to_der().unwrap();
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
    SoftwareKey::from_pkcs8_der(
        &pkcs8_der,
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

#[test]
fn streaming_detached_cades_handles_over_16_mib_in_constant_memory() {
    let mut key = synthetic_ec_key();
    let size = (MAX_CONTENT_BYTES as u64) + 2 * 1024 * 1024; // 18 MiB (> 16 MiB limit)
    let opts = CadesSigningOptions {
        algorithm: SignatureAlgorithm::EcdsaP256Sha256,
        mode: ContentMode::Detached,
        signing_time: SystemTime::now(),
        policy: None,
        claimed_roles: Vec::new(),
    };

    let mut sign_reader = RepeatingReader {
        remaining: size,
        byte: 0x5A,
    };
    let cms = sign_detached_reader(
        &mut key,
        &mut sign_reader,
        opts.clone(),
        &CadesExtendedOptions::default(),
        Some(size),
    )
    .expect("18 MiB streaming detached CAdES must succeed");

    // Verify with matching 18 MiB reader
    let mut verify_reader = RepeatingReader {
        remaining: size,
        byte: 0x5A,
    };
    match verify_detached_reader(&cms, &mut verify_reader, Some(size)).unwrap() {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].status, Integrity::Valid);
        }
        other => panic!("expected Valid signature, got {other:?}"),
    }

    // Tampered 18 MiB stream must fail verification
    let mut tampered_reader = RepeatingReader {
        remaining: size,
        byte: 0x5B,
    };
    match verify_detached_reader(&cms, &mut tampered_reader, Some(size)).unwrap() {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].status, Integrity::Invalid);
        }
        other => panic!("expected Invalid signature, got {other:?}"),
    }

    // Exceeding max_bytes fails closed with InputTooLarge
    let mut bounded_reader = RepeatingReader {
        remaining: size,
        byte: 0x5A,
    };
    let err = sign_detached_reader(
        &mut key,
        &mut bounded_reader,
        opts,
        &CadesExtendedOptions::default(),
        Some(size - 1),
    )
    .unwrap_err();
    assert_eq!(err, CadesError::InputTooLarge);
}

#[test]
fn streaming_detached_cades_matches_in_memory_verify() {
    let mut key = synthetic_ec_key();
    let payload = b"small payload verified both via slice and reader";
    let opts = CadesSigningOptions {
        algorithm: key.default_algorithm().unwrap(),
        mode: ContentMode::Detached,
        signing_time: SystemTime::now(),
        policy: None,
        claimed_roles: Vec::new(),
    };

    let mut reader = Cursor::new(payload);
    let cms = sign_detached_reader(
        &mut key,
        &mut reader,
        opts,
        &CadesExtendedOptions::default(),
        None,
    )
    .unwrap();

    match verify(&cms, Some(payload)).unwrap() {
        Verification::Signatures(sigs) => assert_eq!(sigs[0].status, Integrity::Valid),
        other => panic!("expected Valid from slice verify, got {other:?}"),
    }
}

#[test]
fn sign_detached_reader_preflights_before_reading_and_countersign_rejects_content_timestamps() {
    struct PanicOnRead;
    impl Read for PanicOnRead {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("reader must not be read when preflight fails")
        }
    }

    let mut key = synthetic_ec_key();
    // RSA algorithm is unsupported by the P-256 EC key -> must fail before touching reader.
    let bad_opts = CadesSigningOptions {
        algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
        mode: ContentMode::Detached,
        signing_time: SystemTime::now(),
        policy: None,
        claimed_roles: Vec::new(),
    };
    let mut reader = PanicOnRead;
    assert!(sign_detached_reader(
        &mut key,
        &mut reader,
        bad_opts,
        &CadesExtendedOptions::default(),
        None,
    )
    .is_err());

    // Countersigning must fail closed if `ext.content_timestamps` is non-empty.
    let good_opts = CadesSigningOptions {
        algorithm: SignatureAlgorithm::EcdsaP256Sha256,
        mode: ContentMode::Attached,
        signing_time: SystemTime::now(),
        policy: None,
        claimed_roles: Vec::new(),
    };
    let cms = firmica_cades::sign(&mut key, b"hello", good_opts.clone()).unwrap();
    let bad_ext = CadesExtendedOptions {
        content_timestamps: vec![vec![0x30, 0x00]],
        ..Default::default()
    };
    assert_eq!(
        firmica_cades::countersign_with_ext(
            &mut key,
            &cms,
            good_opts.clone(),
            firmica_cades::CountersignTarget::Leafs,
            &bad_ext,
        )
        .unwrap_err(),
        CadesError::InvalidExistingSignature
    );
    assert_eq!(
        firmica_cades::countersign_signer(&mut key, &cms, 0, good_opts, &bad_ext).unwrap_err(),
        CadesError::InvalidExistingSignature
    );
}
