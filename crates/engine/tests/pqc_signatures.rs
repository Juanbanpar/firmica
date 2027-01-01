//! Pure-Rust end-to-end integration tests for NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA)
//! post-quantum signatures across CAdES, PAdES, XAdES, ASiC, JAdES, X.509 chain validation,
//! and ETSI EN 319 102-1 policy evaluation.

#![cfg(all(
    feature = "cades",
    feature = "pades",
    feature = "xades",
    feature = "asic",
    feature = "jades",
    feature = "validation"
))]

use der::{
    asn1::{BitString, ObjectIdentifier, OctetString},
    Encode,
};
use firmica_engine::{
    etsi_validation::validate_document,
    format::{
        AsicContainerKind, AsicFormatOptions, AsicSignatureFormat, CadesOptions, ContentMode,
        Format, JadesFormatOptions, JadesSerialization, PdfOptions, XadesOptions, XmlMode,
    },
    signing::sign,
    verification::{verify, Verification},
    CertificateIdentity, CryptoAlgorithmStatus, CryptoValidationPolicy, EtsiValidationPolicy,
    Integrity, SignatureAlgorithm, SigningInput, SigningKey, TrustAnchor, ValidationIndication,
    ValidationSubIndication,
};
use firmica_signing::software_key::SoftwareKey;
use pkcs8::EncodePrivateKey;
use signature::{Keypair, Signer};
use std::time::{Duration, UNIX_EPOCH};
use x509_cert::{
    ext::Extension,
    name::Name,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
    Certificate, TbsCertificate, Version,
};

struct TestRng(u64);

impl ml_dsa::common::rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        Ok((self.0 >> 32) as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        Ok(self.0)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

impl ml_dsa::common::rand_core::TryCryptoRng for TestRng {}

/// Build a synthetic DER X.509 v3 certificate signed with a caller-supplied PQC signer closure.
#[allow(clippy::too_many_arguments)]
fn build_pqc_cert(
    subject_dn: &str,
    issuer_dn: &str,
    serial: u8,
    is_ca: bool,
    subject_oid: ObjectIdentifier,
    subject_pub_bytes: &[u8],
    issuer_oid: ObjectIdentifier,
    sign_tbs: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let not_before = Time::UtcTime(
        der::asn1::UtcTime::from_unix_duration(Duration::from_secs(1_735_689_600)).unwrap(),
    );
    let not_after = Time::UtcTime(
        der::asn1::UtcTime::from_unix_duration(Duration::from_secs(1_893_456_000)).unwrap(),
    );

    let mut exts = Vec::new();
    // BasicConstraints (2.5.29.19)
    let bc_der = if is_ca {
        vec![0x30, 0x03, 0x01, 0x01, 0xFF] // SEQUENCE { BOOLEAN TRUE }
    } else {
        vec![0x30, 0x00] // SEQUENCE {}
    };
    exts.push(Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.19"),
        critical: true,
        extn_value: OctetString::new(bc_der).unwrap(),
    });
    // KeyUsage (2.5.29.15)
    let ku_der = if is_ca {
        // keyCertSign (bit 5) + cRLSign (bit 6) => 0x06, unused bits 1
        vec![0x03, 0x02, 0x01, 0x06]
    } else {
        // digitalSignature (bit 0) + nonRepudiation (bit 1) => 0xC0, unused bits 6
        vec![0x03, 0x02, 0x06, 0xC0]
    };
    exts.push(Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.15"),
        critical: true,
        extn_value: OctetString::new(ku_der).unwrap(),
    });

    let sig_alg = AlgorithmIdentifierOwned {
        oid: issuer_oid,
        parameters: None,
    };
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: subject_oid,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(subject_pub_bytes).unwrap(),
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).unwrap(),
        signature: sig_alg.clone(),
        issuer: issuer_dn.parse::<Name>().unwrap(),
        validity: Validity {
            not_before,
            not_after,
        },
        subject: subject_dn.parse::<Name>().unwrap(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(exts),
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig_bytes = sign_tbs(&tbs_der);
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig_bytes).unwrap(),
    };
    cert.to_der().unwrap()
}

/// Generate a minimal valid single-page PDF for PAdES PQC tests.
fn minimal_pdf() -> Vec<u8> {
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    let objs = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".as_slice(),
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".as_slice(),
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n".as_slice(),
    ];
    for obj in objs {
        offsets.push(pdf.len());
        pdf.extend_from_slice(obj);
    }
    let xref_pos = pdf.len();
    pdf.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
    for off in offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes(),
    );
    pdf
}

struct PqcFixture {
    ca_der: Vec<u8>,
    key: SoftwareKey,
    algorithm: SignatureAlgorithm,
}

fn make_mldsa_fixture<P: ml_dsa::MlDsaParams>(
    algorithm: SignatureAlgorithm,
    oid: ObjectIdentifier,
    seed_tag: u8,
) -> PqcFixture
where
    ml_dsa::SigningKey<P>: EncodePrivateKey,
{
    let ca_seed = [seed_tag; 32].into();
    let leaf_seed = [seed_tag.wrapping_add(17); 32].into();
    let ca_sk = ml_dsa::SigningKey::<P>::from_seed(&ca_seed);
    let ca_pk = ca_sk.verifying_key().encode();
    let ca_der = build_pqc_cert(
        "CN=Firmica PQC Root CA",
        "CN=Firmica PQC Root CA",
        1,
        true,
        oid,
        ca_pk.as_slice(),
        oid,
        &|tbs| ca_sk.sign(tbs).encode().to_vec(),
    );

    let leaf_sk = ml_dsa::SigningKey::<P>::from_seed(&leaf_seed);
    let leaf_pk = leaf_sk.verifying_key().encode();
    let leaf_der = build_pqc_cert(
        "CN=Firmica PQC Signer",
        "CN=Firmica PQC Root CA",
        2,
        false,
        oid,
        leaf_pk.as_slice(),
        oid,
        &|tbs| ca_sk.sign(tbs).encode().to_vec(),
    );
    let pkcs8_der = leaf_sk.to_pkcs8_der().unwrap();
    let identity = CertificateIdentity {
        certificate_der: leaf_der,
        additional_certificates: vec![ca_der.clone()],
    };
    let key = SoftwareKey::from_pkcs8_der(pkcs8_der.as_bytes(), identity).unwrap();
    PqcFixture {
        ca_der,
        key,
        algorithm,
    }
}

fn make_slhdsa_fixture<P: slh_dsa::ParameterSet>(
    algorithm: SignatureAlgorithm,
    oid: ObjectIdentifier,
    seed: u64,
) -> PqcFixture {
    let mut rng = TestRng(seed);
    let ca_sk = slh_dsa::SigningKey::<P>::new(&mut rng);
    let ca_pk = ca_sk.as_ref().to_bytes();
    let ca_der = build_pqc_cert(
        "CN=Firmica SLH-DSA Root CA",
        "CN=Firmica SLH-DSA Root CA",
        1,
        true,
        oid,
        ca_pk.as_slice(),
        oid,
        &|tbs| ca_sk.sign(tbs).to_vec(),
    );

    let leaf_sk = slh_dsa::SigningKey::<P>::new(&mut rng);
    let leaf_pk = leaf_sk.as_ref().to_bytes();
    let leaf_der = build_pqc_cert(
        "CN=Firmica SLH-DSA Signer",
        "CN=Firmica SLH-DSA Root CA",
        2,
        false,
        oid,
        leaf_pk.as_slice(),
        oid,
        &|tbs| ca_sk.sign(tbs).to_vec(),
    );
    let pkcs8_der = leaf_sk.to_pkcs8_der().unwrap();
    let identity = CertificateIdentity {
        certificate_der: leaf_der,
        additional_certificates: vec![ca_der.clone()],
    };
    let key = SoftwareKey::from_pkcs8_der(pkcs8_der.as_bytes(), identity).unwrap();
    PqcFixture {
        ca_der,
        key,
        algorithm,
    }
}

#[test]
fn ml_dsa_44_65_87_round_trip_all_formats_and_etsi_validation() {
    let validation_time = UNIX_EPOCH + Duration::from_secs(1_767_225_600); // 2026-01-01T00:00:00Z
    let fixtures = [
        make_mldsa_fixture::<ml_dsa::MlDsa44>(
            SignatureAlgorithm::MlDsa44,
            firmica_signing::pqc::OID_ML_DSA_44,
            0x11,
        ),
        make_mldsa_fixture::<ml_dsa::MlDsa65>(
            SignatureAlgorithm::MlDsa65,
            firmica_signing::pqc::OID_ML_DSA_65,
            0x22,
        ),
        make_mldsa_fixture::<ml_dsa::MlDsa87>(
            SignatureAlgorithm::MlDsa87,
            firmica_signing::pqc::OID_ML_DSA_87,
            0x33,
        ),
    ];

    let pdf = minimal_pdf();
    let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc>Post-Quantum XML</doc>";
    let payload = b"Post-Quantum eIDAS 2.0 payload";

    for mut fx in fixtures {
        let alg = fx.algorithm;
        let anchor = TrustAnchor::from_der(fx.ca_der.clone()).unwrap();
        let policy = EtsiValidationPolicy {
            trust_anchors: vec![anchor.clone()],
            validation_time,
            require_revocation_check: false,
            ..Default::default()
        };

        // Prehashed digest input must be rejected (pure ML-DSA is message-only).
        assert!(fx
            .key
            .sign(alg, SigningInput::Sha256Digest(&[0u8; 32]))
            .is_err());

        // 1. CAdES-B-B attached + ETSI validation
        let cades = sign(
            "payload.bin",
            payload.to_vec(),
            &mut fx.key,
            alg,
            Format::Cades(CadesOptions::new(ContentMode::Attached)),
        )
        .unwrap();
        let report = validate_document(&cades, None, &policy);
        assert_eq!(report.signatures.len(), 1);
        assert_eq!(
            report.signatures[0].indication,
            ValidationIndication::TotalPassed,
            "CAdES failed for {alg:?}: {:?}",
            report.signatures[0]
        );

        // 2. PAdES-B-B
        let pades = sign(
            "doc.pdf",
            pdf.clone(),
            &mut fx.key,
            alg,
            Format::Pades(PdfOptions::default()),
        )
        .unwrap();
        match verify(&pades, None) {
            Verification::Signatures(signatures) => {
                assert_eq!(signatures.len(), 1);
                assert_eq!(signatures[0].check.status, Integrity::Valid);
                assert_eq!(signatures[0].check.algorithm, Some(alg));
            }
            other => panic!("unexpected PAdES verify result for {alg:?}: {other:?}"),
        }

        // 3. XAdES-B-B enveloped
        let xades = sign(
            "doc.xml",
            xml.to_vec(),
            &mut fx.key,
            alg,
            Format::Xades(XadesOptions::new(XmlMode::Enveloped)),
        )
        .unwrap();
        let xades_report = validate_document(&xades, None, &policy);
        assert_eq!(
            xades_report.signatures[0].indication,
            ValidationIndication::TotalPassed,
            "XAdES failed for {alg:?}: {:?}",
            xades_report.signatures[0]
        );

        // 4. JAdES-B-B (RFC 9964)
        let jades = sign(
            "payload.json",
            payload.to_vec(),
            &mut fx.key,
            alg,
            Format::Jades(JadesFormatOptions::new(JadesSerialization::FlattenedJson)),
        )
        .unwrap();
        let jades_report = validate_document(&jades, None, &policy);
        assert_eq!(
            jades_report.signatures[0].indication,
            ValidationIndication::TotalPassed,
            "JAdES failed for {alg:?}: {:?}",
            jades_report.signatures[0]
        );

        // 5. ASiC-S (CAdES)
        let asic = sign(
            "payload.bin",
            payload.to_vec(),
            &mut fx.key,
            alg,
            Format::Asic(AsicFormatOptions::new(
                AsicContainerKind::Simple,
                AsicSignatureFormat::Cades,
            )),
        )
        .unwrap();
        match verify(&asic, None) {
            Verification::Signatures(signatures) => {
                assert_eq!(signatures[0].check.status, Integrity::Valid);
                assert_eq!(signatures[0].check.algorithm, Some(alg));
            }
            other => panic!("unexpected ASiC verify result for {alg:?}: {other:?}"),
        }

        // 6. Crypto policy enforcement: disallowing ML-DSA yields TOTAL_FAILED / CRYPTO_CONSTRAINTS_FAILURE.
        let mut no_mldsa = policy.clone();
        no_mldsa.crypto_policy.allow_ml_dsa = false;
        let denied = validate_document(&cades, None, &no_mldsa);
        assert_eq!(
            denied.signatures[0].indication,
            ValidationIndication::TotalFailed
        );
        assert_eq!(
            denied.signatures[0].sub_indication,
            Some(ValidationSubIndication::SigConstraintsFailure)
        );

        // 7. Sunset date enforcement: expired ML-DSA without POE yields INDETERMINATE / CRYPTO_CONSTRAINTS_FAILURE_NO_POE.
        let mut expired_mldsa = policy.clone();
        expired_mldsa.crypto_policy = expired_mldsa
            .crypto_policy
            .with_signature_expiration(alg, validation_time - Duration::from_secs(60));
        let expired = validate_document(&cades, None, &expired_mldsa);
        assert_eq!(
            expired.signatures[0].indication,
            ValidationIndication::Indeterminate
        );
        assert_eq!(
            expired.signatures[0].sub_indication,
            Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe)
        );
    }
}

#[test]
fn slh_dsa_sha2_and_shake_round_trip_and_tamper_detection() {
    let validation_time = UNIX_EPOCH + Duration::from_secs(1_767_225_600);
    let fixtures = [
        make_slhdsa_fixture::<slh_dsa::Sha2_128f>(
            SignatureAlgorithm::SlhDsaSha2_128f,
            firmica_signing::pqc::OID_SLH_DSA_SHA2_128F,
            0xCAFE_0001,
        ),
        make_slhdsa_fixture::<slh_dsa::Shake128f>(
            SignatureAlgorithm::SlhDsaShake128f,
            firmica_signing::pqc::OID_SLH_DSA_SHAKE_128F,
            0xCAFE_0002,
        ),
    ];

    let pdf = minimal_pdf();
    let payload = b"SLH-DSA FIPS 205 eIDAS 2.0 test document";

    for mut fx in fixtures {
        let alg = fx.algorithm;
        let anchor = TrustAnchor::from_der(fx.ca_der.clone()).unwrap();
        let policy = EtsiValidationPolicy {
            trust_anchors: vec![anchor],
            validation_time,
            require_revocation_check: false,
            ..Default::default()
        };

        // CAdES-B-B + full ETSI chain validation
        let cades = sign(
            "payload.bin",
            payload.to_vec(),
            &mut fx.key,
            alg,
            Format::Cades(CadesOptions::new(ContentMode::Attached)),
        )
        .unwrap();
        let report = validate_document(&cades, None, &policy);
        assert_eq!(
            report.signatures[0].indication,
            ValidationIndication::TotalPassed,
            "SLH-DSA CAdES failed for {alg:?}: {:?}",
            report.signatures[0]
        );

        // PAdES-B-B (17 KiB SLH-DSA signature fits cleanly in PDF /Contents)
        let pades = sign(
            "doc.pdf",
            pdf.clone(),
            &mut fx.key,
            alg,
            Format::Pades(PdfOptions::default()),
        )
        .unwrap();
        match verify(&pades, None) {
            Verification::Signatures(signatures) => {
                assert_eq!(signatures[0].check.status, Integrity::Valid);
                assert_eq!(signatures[0].check.algorithm, Some(alg));
            }
            other => panic!("unexpected SLH-DSA PAdES result: {other:?}"),
        }

        // JAdES-B-B + tamper detection
        let mut jades = sign(
            "payload.json",
            payload.to_vec(),
            &mut fx.key,
            alg,
            Format::Jades(JadesFormatOptions::new(JadesSerialization::FlattenedJson)),
        )
        .unwrap();
        match verify(&jades, None) {
            Verification::Signatures(signatures) => {
                assert_eq!(signatures[0].check.status, Integrity::Valid);
            }
            other => panic!("unexpected SLH-DSA JAdES result: {other:?}"),
        }
        // Flip one character inside the JWS signature value to confirm tamper rejection.
        let sig_pos = jades
            .windows(12)
            .position(|w| w == b"\"signature\":")
            .unwrap()
            + 14;
        jades[sig_pos] = if jades[sig_pos] == b'A' { b'B' } else { b'A' };
        match verify(&jades, None) {
            Verification::Signatures(signatures) => {
                assert_eq!(signatures[0].check.status, Integrity::Invalid);
            }
            Verification::Invalid => {}
            other => panic!("expected tampered SLH-DSA JAdES to fail, got {other:?}"),
        }

        // Two-phase PreparedExternalSignature round-trip with PQC (SLH-DSA / ML-DSA)
        let ext_prep = firmica_engine::signing::PreparedExternalSignature::prepare_at(
            "doc.bin",
            payload.to_vec(),
            fx.key.identity(),
            alg,
            Format::cades(ContentMode::Attached),
            validation_time,
            None,
        )
        .expect("PQC PreparedExternalSignature::prepare_at must succeed");
        let tbs = ext_prep
            .tbs_bytes()
            .expect("message-only PQC must expose tbs_bytes");
        let raw_sig = fx.key.sign(alg, SigningInput::Message(tbs)).unwrap();
        let ext_signed = ext_prep
            .finalize(&raw_sig.value)
            .expect("PQC PreparedExternalSignature::finalize must succeed");
        match verify(&ext_signed, None) {
            Verification::Signatures(signatures) => {
                assert_eq!(signatures[0].check.status, Integrity::Valid);
                assert_eq!(signatures[0].check.algorithm, Some(alg));
            }
            other => panic!("unexpected PQC external signature verify result: {other:?}"),
        }

        // Crypto policy toggle check
        let mut crypto_policy = CryptoValidationPolicy::default_etsi_119_312();
        assert_eq!(
            crypto_policy.check_signature_algorithm(alg, None, validation_time),
            CryptoAlgorithmStatus::Accepted
        );
        crypto_policy.allow_slh_dsa = false;
        assert!(matches!(
            crypto_policy.check_signature_algorithm(alg, None, validation_time),
            CryptoAlgorithmStatus::Rejected(_)
        ));
    }
}
