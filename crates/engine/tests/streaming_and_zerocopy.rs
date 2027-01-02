#![cfg(all(feature = "cades", feature = "validation", feature = "software-key"))]

use firmica_engine::{
    signing::{sign, sign_detached_cades_reader},
    verification::{verify, verify_detached_cades_reader, Verification},
    CertificateIdentity, Integrity, SignatureAlgorithm, SigningKey, SoftwareKey,
};
use firmica_signing::format::{CadesOptions, ContentMode};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{extension::KeyUsage, X509Name, X509},
};
use std::io::{self, Read};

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

fn synthetic_key() -> SoftwareKey {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();

    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Engine Streaming Signer")
        .unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(77).unwrap().to_asn1_integer().unwrap())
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
fn sign_zero_copy_round_trip() {
    let mut key = synthetic_key();
    let payload = b"zero-copy engine signing payload";
    let alg = key.default_algorithm().unwrap();
    let signed = sign("hello.bin", payload, &mut key, alg, ContentMode::Attached)
        .expect("sign should succeed");
    match verify(&signed, None) {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].check.status, Integrity::Valid);
        }
        other => panic!("expected Valid signature, got {other:?}"),
    }
}

#[test]
fn engine_streaming_detached_cades_over_16_mib() {
    let mut key = synthetic_key();
    let size = (firmica_signing::limits::MAX_CONTENT_BYTES as u64) + 1024 * 1024;
    let mut sign_reader = RepeatingReader {
        remaining: size,
        byte: 0x3C,
    };
    let cms = sign_detached_cades_reader(
        &mut sign_reader,
        &mut key,
        SignatureAlgorithm::EcdsaP256Sha256,
        CadesOptions::new(ContentMode::Detached),
        Some(size),
    )
    .expect("engine streaming detached CAdES >16 MiB must succeed");

    let mut verify_reader = RepeatingReader {
        remaining: size,
        byte: 0x3C,
    };
    match verify_detached_cades_reader(&cms, &mut verify_reader, Some(size)) {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].check.status, Integrity::Valid);
        }
        other => panic!("expected Valid streaming verification, got {other:?}"),
    }
}

#[test]
fn sign_at_with_timestamp_preflight_rejects_without_invoking_key_or_tsa() {
    use firmica_engine::{
        signing::{sign_at_with_timestamp, ApprovalError},
        validate_document_with_options, DigestAlgorithm, DocumentValidationOptions,
        EtsiValidationPolicy,
    };
    use firmica_signing::{
        format::Format, Signature, SigningCapability, SigningError, SigningInput,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::UNIX_EPOCH;

    struct CountingKey {
        inner: SoftwareKey,
        sign_calls: AtomicUsize,
    }
    impl SigningKey for CountingKey {
        fn identity(&self) -> &CertificateIdentity {
            self.inner.identity()
        }
        fn capabilities(&self) -> &[SigningCapability] {
            self.inner.capabilities()
        }
        fn sign(
            &mut self,
            algorithm: SignatureAlgorithm,
            input: SigningInput<'_>,
        ) -> Result<Signature, SigningError> {
            self.sign_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.sign(algorithm, input)
        }
    }

    let mut key = CountingKey {
        inner: synthetic_key(),
        sign_calls: AtomicUsize::new(0),
    };
    let alg = key.default_algorithm().unwrap();
    let tsa_calls = AtomicUsize::new(0);
    let tsa = |_req: &[u8]| -> Result<Vec<u8>, ApprovalError> {
        tsa_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApprovalError::TimestampFailed)
    };
    let now = UNIX_EPOCH + std::time::Duration::from_secs(1_750_000_000);

    // Zero nonce must be rejected before key/TSA invocation.
    assert_eq!(
        sign_at_with_timestamp(
            "doc.bin",
            b"payload",
            &mut key,
            alg,
            Format::cades(ContentMode::Attached),
            now,
            DigestAlgorithm::Sha256,
            0,
            None,
            tsa,
        ),
        Err(ApprovalError::TimestampFailed)
    );
    // Empty document name must be rejected before key/TSA invocation.
    assert_eq!(
        sign_at_with_timestamp(
            "   ",
            b"payload",
            &mut key,
            alg,
            Format::cades(ContentMode::Attached),
            now,
            DigestAlgorithm::Sha256,
            42,
            None,
            tsa,
        ),
        Err(ApprovalError::InvalidDocumentName)
    );
    // Oversized input must be rejected before key/TSA invocation.
    let oversized = vec![0u8; firmica_signing::limits::MAX_CONTENT_BYTES + 1];
    assert_eq!(
        sign_at_with_timestamp(
            "huge.bin",
            &oversized,
            &mut key,
            alg,
            Format::cades(ContentMode::Attached),
            now,
            DigestAlgorithm::Sha256,
            42,
            None,
            tsa,
        ),
        Err(ApprovalError::InputTooLarge)
    );
    assert_eq!(key.sign_calls.load(Ordering::SeqCst), 0);
    assert_eq!(tsa_calls.load(Ordering::SeqCst), 0);

    // Verify borrowed `preverified: Some(&v)` avoids cloning and produces a complete report.
    let signed = sign(
        "doc.bin",
        b"payload",
        &mut key.inner,
        alg,
        ContentMode::Attached,
    )
    .unwrap();
    let v = verify(&signed, None);
    let report = validate_document_with_options(
        &signed,
        None,
        &EtsiValidationPolicy::default(),
        &DocumentValidationOptions {
            preverified: Some(&v),
            ..DocumentValidationOptions::default()
        },
    );
    assert_eq!(report.signatures.len(), 1);
}
