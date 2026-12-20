mod reference;

use cms::{
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier},
};
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Any, Decode, Encode, Reader,
};
use firmica_cades::{
    sign, CadesError, ContentMode, SigningOptions, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES,
    MAX_CONTENT_BYTES,
};
use firmica_signing::software_key::SoftwareKey;
use firmica_signing::{
    CertificateIdentity, DigestAlgorithm, InputKind, Signature, SignatureAlgorithm,
    SigningCapability, SigningError, SigningInput, SigningKey,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::PKey,
    rsa::Rsa,
    sha::sha256,
    x509::{extension::KeyUsage, X509Name, X509},
};
use std::{
    fs,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MESSAGE: &[u8] = b"Binary document\0\xff\r\nDo not normalize\n";
const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
const RSA384: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha384;
const RSA512: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha512;
const PSS256: SignatureAlgorithm = SignatureAlgorithm::RsaPssSha256;
const PSS384: SignatureAlgorithm = SignatureAlgorithm::RsaPssSha384;
const PSS512: SignatureAlgorithm = SignatureAlgorithm::RsaPssSha512;
const EC: SignatureAlgorithm = SignatureAlgorithm::EcdsaP256Sha256;
const EC384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;
const EC521: SignatureAlgorithm = SignatureAlgorithm::EcdsaP521Sha512;
const ALL_ALGORITHMS: [SignatureAlgorithm; 9] = [
    RSA, RSA384, RSA512, PSS256, PSS384, PSS512, EC, EC384, EC521,
];

fn oid(value: &str) -> ObjectIdentifier {
    ObjectIdentifier::new(value).unwrap()
}

fn options(algorithm: SignatureAlgorithm, mode: ContentMode) -> SigningOptions {
    SigningOptions {
        algorithm,
        mode,
        signing_time: SystemTime::now(),
        policy: None,
        claimed_roles: Vec::new(),
    }
}

struct Fixture {
    provider: SoftwareKey,
    certificate: X509,
    private_pem: Vec<u8>,
    pkcs12: Vec<u8>,
}

fn fixture(algorithm: SignatureAlgorithm) -> Fixture {
    fixture_with_identity(algorithm, "Firmica synthetic CAdES test", 7)
}

fn fixture_with_identity(algorithm: SignatureAlgorithm, cn: &str, serial: u32) -> Fixture {
    let private = match algorithm {
        RSA | RSA384 | RSA512 | PSS256 | PSS384 | PSS512 => {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        }
        EC => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap(),
        EC384 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
        )
        .unwrap(),
        EC521 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        other => panic!("unexpected algorithm in default CAdES fixture: {other:?}"),
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap())
        .unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    certificate.set_pubkey(&private).unwrap();
    certificate
        .append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    let md = if algorithm.is_ed25519() {
        MessageDigest::null()
    } else {
        MessageDigest::sha256()
    };
    certificate.sign(&private, md).unwrap();
    let certificate = certificate.build();
    let pfx = Pkcs12::builder()
        .pkey(&private)
        .cert(&certificate)
        .build2("synthetic-test")
        .unwrap()
        .to_der()
        .unwrap();
    let private_pem = private.private_key_to_pem_pkcs8().unwrap();
    let provider = SoftwareKey::from_pkcs8_der(
        &private.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: certificate.to_der().unwrap(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    Fixture {
        provider,
        certificate,
        private_pem,
        pkcs12: pfx,
    }
}

// OpenSSL's CMS verifier parses DER, verifies the signature/content and, with -cades,
// checks the ESS certificate binding. Only this temporary synthetic leaf is trusted.
fn verify(
    encoded: &[u8],
    certificate: &X509,
    detached: Option<&[u8]>,
    cades: bool,
) -> Option<Vec<u8>> {
    let temp = tempfile::tempdir().unwrap();
    fs::write(temp.path().join("signature.der"), encoded).unwrap();
    fs::write(temp.path().join("trust.pem"), certificate.to_pem().unwrap()).unwrap();
    let mut command = Command::new("openssl");
    command.current_dir(temp.path()).args([
        "cms",
        "-verify",
        "-binary",
        "-inform",
        "DER",
        "-in",
        "signature.der",
        "-CAfile",
        "trust.pem",
        "-no-CApath",
        "-no-CAstore",
        "-partial_chain",
        "-purpose",
        "any",
        "-out",
        "verified.bin",
    ]);
    if cades {
        command.arg("-cades");
    }
    if let Some(content) = detached {
        fs::write(temp.path().join("content.bin"), content).unwrap();
        command.args(["-content", "content.bin"]);
    }
    let result = command
        .output()
        .expect("OpenSSL CLI is required for CMS integration tests");
    result
        .status
        .success()
        .then(|| fs::read(temp.path().join("verified.bin")).unwrap())
}

fn parse(encoded: &[u8]) -> SignedData {
    let info = ContentInfo::from_der(encoded).unwrap();
    assert_eq!(info.content_type, oid("1.2.840.113549.1.7.2"));
    info.content.decode_as().unwrap()
}

fn attribute(data: &SignedData, id: &str) -> Any {
    let attrs = data
        .signer_infos
        .0
        .get(0)
        .unwrap()
        .signed_attrs
        .as_ref()
        .unwrap();
    let found: Vec<_> = attrs.iter().filter(|attr| attr.oid == oid(id)).collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].values.len(), 1);
    found[0].values.get(0).unwrap().clone()
}

#[test]
fn pdf_cms_omits_signing_time_and_retains_ess_binding() {
    for algorithm in ALL_ALGORITHMS {
        let mut fixture = fixture(algorithm);
        let digest = algorithm.digest().digest(MESSAGE);
        let encoded =
            firmica_cades::sign_pdf_digest(&mut fixture.provider, &digest, algorithm).unwrap();
        let data = parse(&encoded);
        assert!(data.encap_content_info.econtent.is_none());
        let attrs = data
            .signer_infos
            .0
            .get(0)
            .unwrap()
            .signed_attrs
            .as_ref()
            .unwrap();
        assert_eq!(attrs.len(), 3);
        assert!(attrs
            .iter()
            .all(|attr| attr.oid != oid("1.2.840.113549.1.9.5")));
        assert_eq!(
            verify(&encoded, &fixture.certificate, Some(MESSAGE), true).unwrap(),
            MESSAGE
        );
        assert!(verify(&encoded, &fixture.certificate, Some(b"tampered"), true).is_none());
    }
}

#[test]
fn attached_and_detached_rsa_and_ecdsa_pass_cades_verification() {
    for algorithm in ALL_ALGORITHMS {
        let mut fixture = fixture(algorithm);
        let expected_digest_oid = match algorithm.digest() {
            DigestAlgorithm::Sha256 => oid("2.16.840.1.101.3.4.2.1"),
            DigestAlgorithm::Sha384 => oid("2.16.840.1.101.3.4.2.2"),
            DigestAlgorithm::Sha512 => oid("2.16.840.1.101.3.4.2.3"),
            other => panic!("unexpected digest in default CAdES test: {other:?}"),
        };
        for content in [MESSAGE, b"".as_slice()] {
            for mode in [ContentMode::Attached, ContentMode::Detached] {
                let encoded =
                    sign(&mut fixture.provider, content, options(algorithm, mode)).unwrap();
                let data = parse(&encoded);
                assert_eq!(data.signer_infos.0.len(), 1);
                assert_eq!(data.digest_algorithms.len(), 1);
                assert_eq!(
                    data.digest_algorithms.get(0).unwrap().oid,
                    expected_digest_oid
                );
                assert!(data.digest_algorithms.get(0).unwrap().parameters.is_none());
                assert!(data.crls.is_none());
                assert_eq!(data.certificates.as_ref().unwrap().0.len(), 1);
                let signer = data.signer_infos.0.get(0).unwrap();
                assert_eq!(signer.version as u8, 1);
                assert!(matches!(
                    signer.sid,
                    SignerIdentifier::IssuerAndSerialNumber(_)
                ));
                assert_eq!(signer.signed_attrs.as_ref().unwrap().len(), 4);
                assert!(signer.unsigned_attrs.is_none());
                assert_eq!(
                    attribute(&data, "1.2.840.113549.1.9.3")
                        .decode_as::<ObjectIdentifier>()
                        .unwrap(),
                    oid("1.2.840.113549.1.7.1")
                );
                assert_eq!(
                    attribute(&data, "1.2.840.113549.1.9.4")
                        .decode_as::<OctetString>()
                        .unwrap()
                        .as_bytes(),
                    algorithm.digest().digest(content).as_slice()
                );
                // Default SHA-256 omitted; one ESSCertIDv2; no issuerSerial/policies.
                let mut expected = vec![0x30, 0x26, 0x30, 0x24, 0x30, 0x22, 0x04, 0x20];
                expected.extend(sha256(&fixture.certificate.to_der().unwrap()));
                assert_eq!(
                    attribute(&data, "1.2.840.113549.1.9.16.2.47")
                        .to_der()
                        .unwrap(),
                    expected
                );
                if mode == ContentMode::Attached {
                    assert_eq!(
                        data.encap_content_info
                            .econtent
                            .unwrap()
                            .decode_as::<OctetString>()
                            .unwrap()
                            .as_bytes(),
                        content
                    );
                } else {
                    assert!(data.encap_content_info.econtent.is_none());
                }
                let detached = (mode == ContentMode::Detached).then_some(content);
                assert_eq!(
                    verify(&encoded, &fixture.certificate, detached, true).unwrap(),
                    content
                );
                // Even attached signatures must reject substituted external content.
                assert!(verify(&encoded, &fixture.certificate, Some(b"modified"), true).is_none());
                let mut corrupt = parse(&encoded);
                let mut signers = corrupt.signer_infos.0.clone().into_vec();
                let mut value = signers[0].signature.as_bytes().to_vec();
                value[0] ^= 1;
                signers[0].signature = OctetString::new(value).unwrap();
                corrupt.signer_infos.0 = signers.try_into().unwrap();
                assert!(verify(&encode(&corrupt), &fixture.certificate, detached, true).is_none());
            }
        }
    }
}

#[test]
fn offline_verification_requires_exact_detached_content() {
    use firmica_cades::Verification;
    use firmica_signing::verification::Integrity;
    for algorithm in ALL_ALGORITHMS {
        let mut fixture = fixture(algorithm);
        let detached = sign(
            &mut fixture.provider,
            b"example",
            options(algorithm, ContentMode::Detached),
        )
        .unwrap();
        assert!(matches!(
            firmica_cades::verify(&detached, None),
            Ok(Verification::NeedsOriginal)
        ));
        for (original, expected) in [
            (b"example".as_slice(), Integrity::Valid),
            (b"tampered".as_slice(), Integrity::Invalid),
        ] {
            let Verification::Signatures(checks) =
                firmica_cades::verify(&detached, Some(original)).unwrap()
            else {
                panic!("expected signature checks");
            };
            assert_eq!(checks[0].status, expected);
        }
        let attached = sign(
            &mut fixture.provider,
            b"example",
            options(algorithm, ContentMode::Attached),
        )
        .unwrap();
        let Verification::Signatures(checks) = firmica_cades::verify(&attached, None).unwrap()
        else {
            panic!("expected signature checks");
        };
        assert_eq!(checks[0].status, Integrity::Valid);
    }
}

fn encode(data: &SignedData) -> Vec<u8> {
    ContentInfo {
        content_type: oid("1.2.840.113549.1.7.2"),
        content: Any::encode_from(data).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[test]
fn cades_verifier_rejects_wrong_or_missing_binding_despite_valid_cms_signature() {
    let mut fixture = fixture(RSA);
    let encoded = sign(
        &mut fixture.provider,
        MESSAGE,
        options(RSA, ContentMode::Detached),
    )
    .unwrap();
    for missing in [false, true] {
        let mut data = parse(&encoded);
        let mut signers = data.signer_infos.0.into_vec();
        let mut attrs = signers[0].signed_attrs.take().unwrap().into_vec();
        let id = oid("1.2.840.113549.1.9.16.2.47");
        if missing {
            attrs.retain(|a| a.oid != id);
        } else {
            let attr = attrs.iter_mut().find(|a| a.oid == id).unwrap();
            let mut value = attr.values.get(0).unwrap().to_der().unwrap();
            *value.last_mut().unwrap() ^= 1;
            attr.values = vec![Any::from_der(&value).unwrap()].try_into().unwrap();
        }
        let attrs: x509_cert::attr::Attributes = attrs.try_into().unwrap();
        let signed = fixture
            .provider
            .sign(RSA, SigningInput::Message(&attrs.to_der().unwrap()))
            .unwrap();
        signers[0].signature = OctetString::new(signed.value).unwrap();
        signers[0].signed_attrs = Some(attrs);
        data.signer_infos.0 = signers.try_into().unwrap();
        let encoded = encode(&data);
        assert!(verify(&encoded, &fixture.certificate, Some(MESSAGE), false).is_some());
        assert!(verify(&encoded, &fixture.certificate, Some(MESSAGE), true).is_none());
    }
}

#[test]
fn openssl_cades_reference_has_matching_content_digest_and_certificate_binding() {
    for algorithm in [RSA, EC] {
        let mut fixture = fixture(algorithm);
        let ours = parse(
            &sign(
                &mut fixture.provider,
                MESSAGE,
                options(algorithm, ContentMode::Detached),
            )
            .unwrap(),
        );
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("key.pem"), &fixture.private_pem).unwrap();
        fs::write(
            temp.path().join("cert.pem"),
            fixture.certificate.to_pem().unwrap(),
        )
        .unwrap();
        fs::write(temp.path().join("content.bin"), MESSAGE).unwrap();
        let output = Command::new("openssl")
            .current_dir(temp.path())
            .args([
                "cms",
                "-sign",
                "-cades",
                "-binary",
                "-md",
                "sha256",
                "-nosmimecap",
                "-in",
                "content.bin",
                "-signer",
                "cert.pem",
                "-inkey",
                "key.pem",
                "-outform",
                "DER",
                "-out",
                "reference.der",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reference = fs::read(temp.path().join("reference.der")).unwrap();
        assert!(verify(&reference, &fixture.certificate, Some(MESSAGE), true).is_some());
        let reference = parse(&reference);
        for id in ["1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4"] {
            assert_eq!(attribute(&ours, id), attribute(&reference, id));
        }
        // OpenSSL includes optional issuerSerial. Compare the certificate hash, not bytes.
        let value = attribute(&reference, "1.2.840.113549.1.9.16.2.47");
        let hash = value
            .sequence(|r| {
                let ids: Any = r.decode()?;
                ids.sequence(|r| {
                    let id: Any = r.decode()?;
                    id.sequence(|r| {
                        let hash: OctetString = r.decode()?;
                        let _: Any = r.decode()?;
                        Ok(hash)
                    })
                })
            })
            .unwrap();
        assert_eq!(
            hash.as_bytes(),
            sha256(&fixture.certificate.to_der().unwrap())
        );
    }
}

struct RestrictedKey {
    provider: SoftwareKey,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    calls: usize,
    error: Option<SigningError>,
}

impl SigningKey for RestrictedKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }
    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }
    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        self.calls += 1;
        assert!(self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind()
        }));
        if let Some(error) = self.error {
            return Err(error);
        }
        self.provider.sign(algorithm, input)
    }
}

#[test]
fn digest_only_keys_and_duplicate_certificates_are_supported() {
    let extra = fixture(RSA).certificate.to_der().unwrap();
    let fixture = fixture(EC);
    let mut identity = fixture.provider.identity().clone();
    identity.additional_certificates = vec![identity.certificate_der.clone(); MAX_CERTIFICATES - 1];
    let mut key = RestrictedKey {
        provider: fixture.provider,
        identity,
        capabilities: vec![SigningCapability {
            algorithm: EC,
            input: InputKind::Sha256Digest,
        }],
        calls: 0,
        error: None,
    };
    let encoded = sign(&mut key, MESSAGE, options(EC, ContentMode::Detached)).unwrap();
    assert_eq!(key.calls, 1);
    assert_eq!(parse(&encoded).certificates.unwrap().0.len(), 1);
    assert!(verify(&encoded, &fixture.certificate, Some(MESSAGE), true).is_some());
    key.identity.additional_certificates = vec![extra.clone(), extra];
    let encoded = sign(&mut key, MESSAGE, options(EC, ContentMode::Attached)).unwrap();
    assert_eq!(parse(&encoded).certificates.unwrap().0.len(), 2);
    assert!(verify(&encoded, &fixture.certificate, None, true).is_some());
    let largest = vec![0; MAX_CONTENT_BYTES];
    let encoded = sign(&mut key, &largest, options(EC, ContentMode::Detached)).unwrap();
    assert_eq!(
        verify(&encoded, &fixture.certificate, Some(&largest), true).unwrap(),
        largest
    );
}

#[test]
fn invalid_inputs_and_capabilities_are_rejected_before_key_invocation() {
    let fixture = fixture(RSA);
    let mut key = RestrictedKey {
        identity: fixture.provider.identity().clone(),
        capabilities: fixture.provider.capabilities().to_vec(),
        provider: fixture.provider,
        calls: 0,
        error: None,
    };
    let original = key.identity.clone();
    let opts = options(RSA, ContentMode::Detached);
    assert_eq!(
        sign(&mut key, &vec![0; MAX_CONTENT_BYTES + 1], opts.clone()).err(),
        Some(CadesError::InputTooLarge)
    );
    key.identity.certificate_der = vec![0; MAX_CERTIFICATE_BYTES + 1];
    assert_eq!(
        sign(&mut key, MESSAGE, opts.clone()).err(),
        Some(CadesError::InputTooLarge)
    );
    key.identity = original.clone();
    key.identity.additional_certificates = vec![vec![]; MAX_CERTIFICATES];
    assert_eq!(
        sign(&mut key, MESSAGE, opts.clone()).err(),
        Some(CadesError::InputTooLarge)
    );
    for invalid in [vec![], vec![0x30, 0x00], {
        let mut v = original.certificate_der.clone();
        v.push(0);
        v
    }] {
        key.identity.certificate_der = invalid;
        key.identity.additional_certificates.clear();
        assert_eq!(
            sign(&mut key, MESSAGE, opts.clone()).err(),
            Some(CadesError::InvalidCertificate)
        );
    }
    key.identity = original.clone();
    key.identity.additional_certificates.push(vec![0]);
    assert_eq!(
        sign(&mut key, MESSAGE, opts.clone()).err(),
        Some(CadesError::InvalidCertificate)
    );
    key.identity = original;
    assert_eq!(
        sign(
            &mut key,
            MESSAGE,
            SigningOptions {
                signing_time: UNIX_EPOCH + Duration::from_secs(253_402_300_800),
                ..opts.clone()
            }
        )
        .err(),
        Some(CadesError::InvalidTime)
    );
    assert_eq!(
        sign(
            &mut key,
            MESSAGE,
            SigningOptions {
                signing_time: UNIX_EPOCH - Duration::from_secs(1),
                ..opts.clone()
            }
        )
        .err(),
        Some(CadesError::InvalidTime)
    );
    key.capabilities.clear();
    assert_eq!(
        sign(&mut key, MESSAGE, opts).err(),
        Some(CadesError::Signing(SigningError::UnsupportedOperation))
    );
    assert_eq!(key.calls, 0);
}

#[test]
fn signing_time_switches_at_2050_and_backend_failures_return_no_output() {
    let fixture = fixture(EC);
    let mut key = RestrictedKey {
        identity: fixture.provider.identity().clone(),
        capabilities: fixture.provider.capabilities().to_vec(),
        provider: fixture.provider,
        calls: 0,
        error: None,
    };
    for (seconds, tag) in [(2_524_607_999, 0x17), (2_524_608_000, 0x18)] {
        let opts = SigningOptions {
            signing_time: UNIX_EPOCH + Duration::new(seconds, 999_999_999),
            ..options(EC, ContentMode::Detached)
        };
        let data = parse(&sign(&mut key, MESSAGE, opts).unwrap());
        let time = attribute(&data, "1.2.840.113549.1.9.5");
        assert_eq!(time.to_der().unwrap()[0], tag);
        assert_eq!(
            x509_cert::time::Time::from_der(&time.to_der().unwrap())
                .unwrap()
                .to_unix_duration()
                .as_secs(),
            seconds
        );
    }
    key.error = Some(SigningError::BackendFailure);
    assert_eq!(
        sign(&mut key, MESSAGE, options(EC, ContentMode::Attached)).err(),
        Some(CadesError::Signing(SigningError::BackendFailure))
    );
    assert_eq!(key.calls, 3);
}

#[test]
#[ignore = "requires Java 17+; downloads checksum-pinned AutoFirma reference jars"]
fn autofirma_reference_and_spongycastle_verify_shared_semantics() {
    let classpath = reference::classpath();
    for algorithm in [RSA, EC] {
        let mut fixture = fixture(algorithm);
        for mode in [ContentMode::Attached, ContentMode::Detached] {
            for content in [MESSAGE, b"".as_slice()] {
                let temp = tempfile::tempdir().unwrap();
                fs::write(temp.path().join("key.p12"), &fixture.pkcs12).unwrap();
                fs::write(temp.path().join("document.bin"), content).unwrap();
                let encoded =
                    sign(&mut fixture.provider, content, options(algorithm, mode)).unwrap();
                fs::write(temp.path().join("ours.der"), encoded).unwrap();
                let java = Command::new("java")
                    .current_dir(temp.path())
                    .args(["-Djava.awt.headless=true", "--class-path"])
                    .arg(&classpath)
                    .arg(
                        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                            .join("tests/CadesReference.java"),
                    )
                    .args([
                        "key.p12",
                        "document.bin",
                        "ours.der",
                        if mode == ContentMode::Attached {
                            "attached"
                        } else {
                            "detached"
                        },
                        if algorithm == RSA {
                            "SHA256withRSA"
                        } else {
                            "SHA256withECDSA"
                        },
                        "reference.der",
                    ])
                    .output()
                    .expect("Java 17+ is required for the reference test");
                assert!(
                    java.status.success(),
                    "{}",
                    String::from_utf8_lossy(&java.stderr)
                );
                let reference = fs::read(temp.path().join("reference.der")).unwrap();
                assert_eq!(
                    verify(
                        &reference,
                        &fixture.certificate,
                        (mode == ContentMode::Detached).then_some(content),
                        true
                    )
                    .unwrap(),
                    content
                );
            }
        }
    }
}

#[test]
fn cades_epes_encodes_age_policy_and_claimed_roles_and_verifies() {
    use firmica_cades::SignaturePolicy;

    let mut fixture = fixture(RSA);
    let policy = SignaturePolicy::age_19();
    let opts = SigningOptions {
        algorithm: RSA,
        mode: ContentMode::Detached,
        signing_time: SystemTime::now(),
        policy: Some(policy.clone()),
        claimed_roles: vec!["Apoderado".into(), "Representante".into()],
    };
    let signed = sign(&mut fixture.provider, MESSAGE, opts).unwrap();

    // OpenSSL + Firmica independent verification both pass.
    assert_eq!(
        verify(&signed, &fixture.certificate, Some(MESSAGE), true).unwrap(),
        MESSAGE
    );
    let firmica_cades::Verification::Signatures(sigs) =
        firmica_cades::verify(&signed, Some(MESSAGE)).unwrap()
    else {
        panic!("expected verified signatures");
    };
    assert_eq!(sigs.len(), 1);
    assert_eq!(
        sigs[0].status,
        firmica_signing::verification::Integrity::Valid
    );
    assert_eq!(sigs[0].algorithm, Some(RSA));
    assert!(sigs[0].claimed_signing_time.is_some());
    assert_eq!(sigs[0].policy.as_deref(), Some("2.16.724.1.3.1.1.2.1.9"));
    assert_eq!(
        sigs[0].claimed_roles,
        vec!["Apoderado".to_owned(), "Representante".to_owned()]
    );
    assert!(!sigs[0].is_countersignature);
    assert_eq!(
        sigs[0].certificate_der.as_deref(),
        Some(fixture.certificate.to_der().unwrap().as_slice())
    );

    // Inspect exact DER signed attributes: id-aa-ets-sigPolicyId & id-aa-ets-signerAttr.
    let data = parse(&signed);
    let policy_attr = attribute(&data, "1.2.840.113549.1.9.16.2.15");
    let policy_der = policy_attr.to_der().unwrap();
    let expected_oid_der = ObjectIdentifier::new_unwrap("2.16.724.1.3.1.1.2.1.9")
        .to_der()
        .unwrap();
    assert!(policy_der
        .windows(expected_oid_der.len())
        .any(|w| w == expected_oid_der));
    assert!(policy_der
        .windows(policy.hash.len())
        .any(|w| w == policy.hash.as_slice()));
    let uri_bytes = b"https://sede.administracion.gob.es/politica_de_firma_anexo_1.pdf";
    assert!(policy_der.windows(uri_bytes.len()).any(|w| w == uri_bytes));

    let signer_attr = attribute(&data, "0.4.0.19122.1.1");
    let signer_der = signer_attr.to_der().unwrap();
    assert!(signer_der
        .windows(b"Apoderado".len())
        .any(|w| w == b"Apoderado"));
    assert!(signer_der
        .windows(b"Representante".len())
        .any(|w| w == b"Representante"));

    // Non-OID URL policy fails closed before invoking the key.
    let bad_opts = SigningOptions {
        algorithm: RSA,
        mode: ContentMode::Detached,
        signing_time: SystemTime::now(),
        policy: Some(SignaturePolicy::facturae_31()),
        claimed_roles: Vec::new(),
    };
    assert_eq!(
        sign(&mut fixture.provider, MESSAGE, bad_opts).err(),
        Some(CadesError::InvalidPolicy)
    );
}

#[test]
fn cades_cosign_appends_second_signer_and_verifies_in_firmica_and_openssl() {
    let mut first = fixture_with_identity(RSA, "Firmica Signer 1", 11);
    let mut second = fixture_with_identity(EC, "Firmica Signer 2", 22);
    let initial = sign(
        &mut first.provider,
        MESSAGE,
        options(RSA, ContentMode::Attached),
    )
    .unwrap();
    firmica_cades::preflight_cosign(&initial).unwrap();

    let cosigned = firmica_cades::cosign(
        &mut second.provider,
        &initial,
        options(EC, ContentMode::Attached),
    )
    .unwrap();
    let firmica_cades::Verification::Signatures(sigs) =
        firmica_cades::verify(&cosigned, None).unwrap()
    else {
        panic!("expected verified signatures");
    };
    assert_eq!(sigs.len(), 2);
    assert!(sigs
        .iter()
        .all(|sig| sig.status == firmica_signing::verification::Integrity::Valid));

    // OpenSSL verifies both SignerInfos against the combined cert store.
    let data = parse(&cosigned);
    assert_eq!(data.signer_infos.0.len(), 2);
    assert!(data.certificates.as_ref().unwrap().0.len() >= 2);

    // Detached CAdES fails closed for cosign because original content is absent.
    let detached = sign(
        &mut first.provider,
        MESSAGE,
        options(RSA, ContentMode::Detached),
    )
    .unwrap();
    assert_eq!(
        firmica_cades::preflight_cosign(&detached).err(),
        Some(CadesError::InvalidExistingSignature)
    );
    assert_eq!(
        firmica_cades::cosign(
            &mut second.provider,
            &detached,
            options(EC, ContentMode::Attached)
        )
        .err(),
        Some(CadesError::InvalidExistingSignature)
    );
    assert_eq!(
        firmica_cades::preflight_cosign(b"not a cms").err(),
        Some(CadesError::InvalidExistingSignature)
    );
}

#[test]
fn cades_countersign_adds_rfc5652_countersignature_and_verifies() {
    let mut first = fixture_with_identity(RSA, "Firmica Signer 1", 31);
    let mut second = fixture_with_identity(EC, "Firmica Countersigner", 32);
    for mode in [ContentMode::Attached, ContentMode::Detached] {
        let initial = sign(&mut first.provider, MESSAGE, options(RSA, mode)).unwrap();
        firmica_cades::preflight_countersign(&initial).unwrap();

        let countersigned =
            firmica_cades::countersign(&mut second.provider, &initial, options(EC, mode)).unwrap();
        let original = (mode == ContentMode::Detached).then_some(MESSAGE);

        // OpenSSL still verifies the primary SignerInfo cleanly.
        assert_eq!(
            verify(&countersigned, &first.certificate, original, true).unwrap(),
            MESSAGE
        );

        // Firmica verifies BOTH the primary SignerInfo and the RFC 5652 §11.4 countersignature.
        let firmica_cades::Verification::Signatures(sigs) =
            firmica_cades::verify(&countersigned, original).unwrap()
        else {
            panic!("expected verified signatures");
        };
        assert_eq!(sigs.len(), 2);
        assert!(sigs
            .iter()
            .all(|sig| sig.status == firmica_signing::verification::Integrity::Valid));
        assert!(!sigs[0].is_countersignature);
        assert!(sigs[1].is_countersignature);
        assert_eq!(sigs[0].algorithm, Some(RSA));
        assert_eq!(sigs[1].algorithm, Some(EC));

        // Inspect unsigned attribute OID 1.2.840.113549.1.9.6 and confirm no content-type in countersig.
        let data = parse(&countersigned);
        let unsigned = data
            .signer_infos
            .0
            .get(0)
            .unwrap()
            .unsigned_attrs
            .as_ref()
            .unwrap();
        let cs_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.6");
        let ct_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
        let cs_attr = unsigned.iter().find(|a| a.oid == cs_oid).unwrap();
        let counter_si: cms::signed_data::SignerInfo =
            cs_attr.values.get(0).unwrap().decode_as().unwrap();
        assert!(counter_si
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .all(|a| a.oid != ct_oid));
    }

    assert_eq!(
        firmica_cades::preflight_countersign(b"garbage").err(),
        Some(CadesError::InvalidExistingSignature)
    );
}

#[test]
fn verifies_rfc3161_timestamp_tokens_and_cades_t_unsigned_attribute() {
    use cms::{
        cert::CertificateChoices,
        content_info::{CmsVersion, ContentInfo},
        signed_data::{
            EncapsulatedContentInfo, SignedAttributes, SignedData, SignerIdentifier, SignerInfo,
            SignerInfos, UnsignedAttributes,
        },
    };
    use der::{
        asn1::{GeneralizedTime, OctetString, SetOfVec},
        Any, Sequence,
    };
    use firmica_signing::{
        verification::Integrity, DigestAlgorithm, SigningCapability, SigningKey,
    };
    use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned, Certificate};

    #[derive(Sequence)]
    struct MsgImprint {
        hash_alg: AlgorithmIdentifierOwned,
        digest: OctetString,
    }
    #[derive(Sequence)]
    struct TstInfo {
        version: u8,
        policy: ObjectIdentifier,
        imprint: MsgImprint,
        serial: u64,
        gen_time: GeneralizedTime,
        nonce: u64,
    }

    #[derive(Sequence)]
    struct EssCertIdV2Test {
        cert_hash: OctetString,
    }
    #[derive(Sequence)]
    struct SigningCertV2Test {
        certs: Vec<EssCertIdV2Test>,
    }

    // Build an RFC 3161 §2.3 compliant TSA cert (critical ExtendedKeyUsage: timeStamping).
    let build_tsa = |with_eku: bool| -> Fixture {
        let private = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Firmica Test TSA")
            .unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(99).unwrap()).unwrap())
            .unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        builder.set_pubkey(&private).unwrap();
        builder
            .append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        if with_eku {
            builder
                .append_extension(
                    openssl::x509::extension::ExtendedKeyUsage::new()
                        .critical()
                        .time_stamping()
                        .build()
                        .unwrap(),
                )
                .unwrap();
        }
        builder.sign(&private, MessageDigest::sha256()).unwrap();
        let certificate = builder.build();
        let pfx = Pkcs12::builder()
            .pkey(&private)
            .cert(&certificate)
            .build2("synthetic-test")
            .unwrap()
            .to_der()
            .unwrap();
        let der = certificate.to_der().unwrap();
        let provider = SoftwareKey::from_pkcs8_der(
            &private.private_key_to_pkcs8().unwrap(),
            firmica_signing::CertificateIdentity {
                certificate_der: der,
                additional_certificates: Vec::new(),
            },
        )
        .unwrap();
        Fixture {
            provider,
            certificate,
            private_pem: private.private_key_to_pem_pkcs8().unwrap(),
            pkcs12: pfx,
        }
    };

    let mut tsa = build_tsa(true);
    let mut non_tsa = build_tsa(false);
    let tsa_cert = Certificate::from_der(&tsa.provider.identity().certificate_der).unwrap();
    let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let rsa_sha256_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
    let signed_data_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
    let tst_info_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
    let ct_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
    let md_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
    let signing_cert_v2_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
    let sig_ts_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
    let tsa_policy_oid = ObjectIdentifier::new_unwrap("1.2.3.4.5.6");

    let build_tst_token_opts = |tsa_key: &mut dyn SigningKey,
                                target: &[u8],
                                include_cert_binding: bool,
                                frac_time_bytes: Option<&[u8]>|
     -> Vec<u8> {
        let cert_der = tsa_key.identity().certificate_der.clone();
        let signer_cert = Certificate::from_der(&cert_der).unwrap();
        let digest_bytes = DigestAlgorithm::Sha256.digest(target);
        let tst_der = if let Some(raw_time) = frac_time_bytes {
            #[derive(Sequence)]
            struct TstInfoAnyTime {
                version: u8,
                policy: ObjectIdentifier,
                imprint: MsgImprint,
                serial: u64,
                gen_time: Any,
                nonce: u64,
            }
            TstInfoAnyTime {
                version: 1,
                policy: tsa_policy_oid,
                imprint: MsgImprint {
                    hash_alg: AlgorithmIdentifierOwned {
                        oid: sha256_oid,
                        parameters: None,
                    },
                    digest: OctetString::new(digest_bytes).unwrap(),
                },
                serial: 0x0102,
                gen_time: Any::new(der::Tag::GeneralizedTime, raw_time).unwrap(),
                nonce: 0x4243,
            }
            .to_der()
            .unwrap()
        } else {
            let gen_time = GeneralizedTime::from_date_time(
                der::DateTime::new(2026, 12, 7, 12, 34, 56).unwrap(),
            );
            TstInfo {
                version: 1,
                policy: tsa_policy_oid,
                imprint: MsgImprint {
                    hash_alg: AlgorithmIdentifierOwned {
                        oid: sha256_oid,
                        parameters: None,
                    },
                    digest: OctetString::new(digest_bytes).unwrap(),
                },
                serial: 0x0102,
                gen_time,
                nonce: 0x4243,
            }
            .to_der()
            .unwrap()
        };
        let tst_hash = DigestAlgorithm::Sha256.digest(&tst_der);
        let mut attr_vec = vec![
            Attribute {
                oid: ct_oid,
                values: SetOfVec::try_from(vec![Any::encode_from(&tst_info_oid).unwrap()]).unwrap(),
            },
            Attribute {
                oid: md_oid,
                values: SetOfVec::try_from(vec![Any::encode_from(
                    &OctetString::new(tst_hash).unwrap(),
                )
                .unwrap()])
                .unwrap(),
            },
        ];
        if include_cert_binding {
            let scv2 = SigningCertV2Test {
                certs: vec![EssCertIdV2Test {
                    cert_hash: OctetString::new(DigestAlgorithm::Sha256.digest(&cert_der)).unwrap(),
                }],
            };
            attr_vec.push(Attribute {
                oid: signing_cert_v2_oid,
                values: SetOfVec::try_from(vec![Any::encode_from(&scv2).unwrap()]).unwrap(),
            });
        }
        let signed_attrs = SignedAttributes::try_from(attr_vec).unwrap();
        let to_sign = signed_attrs.to_der().unwrap();
        let input_kind = SigningCapability::preferred_input(tsa_key.capabilities(), RSA).unwrap();
        let sig = input_kind.sign_message(tsa_key, RSA, &to_sign).unwrap();
        let sid = SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
            issuer: signer_cert.tbs_certificate.issuer.clone(),
            serial_number: signer_cert.tbs_certificate.serial_number.clone(),
        });
        let signer_info = SignerInfo {
            version: CmsVersion::V1,
            sid,
            digest_alg: AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: None,
            },
            signed_attrs: Some(signed_attrs),
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: rsa_sha256_oid,
                parameters: Some(Any::null()),
            },
            signature: OctetString::new(sig.value).unwrap(),
            unsigned_attrs: None,
        };
        let sd = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: SetOfVec::try_from(vec![AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: None,
            }])
            .unwrap(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: tst_info_oid,
                econtent: Some(Any::encode_from(&OctetString::new(tst_der).unwrap()).unwrap()),
            },
            certificates: Some(cms::signed_data::CertificateSet(
                SetOfVec::try_from(vec![CertificateChoices::Certificate(signer_cert)]).unwrap(),
            )),
            crls: None,
            signer_infos: SignerInfos(SetOfVec::try_from(vec![signer_info]).unwrap()),
        };
        ContentInfo {
            content_type: signed_data_oid,
            content: Any::encode_from(&sd).unwrap(),
        }
        .to_der()
        .unwrap()
    };
    let build_tst_token = |tsa_key: &mut dyn SigningKey, target: &[u8]| -> Vec<u8> {
        build_tst_token_opts(tsa_key, target, true, None)
    };
    let _ = &tsa_cert;

    // 1. Direct TimeStampToken verification (unpadded + fractional seconds + PDF zero-padded + RFC 3161 rejections).
    let direct_token = build_tst_token(&mut tsa.provider, b"hello-rfc3161");
    let ts_check = firmica_cades::verify_timestamp_token(&direct_token, &[b"hello-", b"rfc3161"]);
    assert_eq!(ts_check.status, Integrity::Valid);
    assert_eq!(ts_check.gen_time.as_deref(), Some("2026-12-07T12:34:56Z"));
    assert_eq!(ts_check.policy_oid.as_deref(), Some("1.2.3.4.5.6"));
    assert_eq!(ts_check.hash_algorithm, Some(DigestAlgorithm::Sha256));
    assert!(ts_check
        .tsa_subject
        .as_deref()
        .is_some_and(|s| s.contains("Firmica Test TSA")));

    // RFC 3161 §2.4.2 permits fractional seconds in TSTInfo.genTime.
    let frac_token = build_tst_token_opts(
        &mut tsa.provider,
        b"hello-rfc3161",
        true,
        Some(b"20261207123456.789Z"),
    );
    let frac_check = firmica_cades::verify_timestamp_token(&frac_token, &[b"hello-rfc3161"]);
    assert_eq!(frac_check.status, Integrity::Valid);
    assert_eq!(
        frac_check.gen_time.as_deref(),
        Some("2026-12-07T12:34:56.789Z")
    );

    // RFC 3161 §2.4.2 / RFC 5816: missing SigningCertificate(V2) MUST be rejected.
    let no_binding_token = build_tst_token_opts(&mut tsa.provider, b"hello-rfc3161", false, None);
    assert_eq!(
        firmica_cades::verify_timestamp_token(&no_binding_token, &[b"hello-rfc3161"]).status,
        Integrity::Invalid
    );

    // RFC 3161 §2.3: non-TSA cert lacking id-kp-timeStamping EKU MUST be rejected.
    let no_eku_token = build_tst_token(&mut non_tsa.provider, b"hello-rfc3161");
    assert_eq!(
        firmica_cades::verify_timestamp_token(&no_eku_token, &[b"hello-rfc3161"]).status,
        Integrity::Invalid
    );

    let mut padded = direct_token.clone();
    padded.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        firmica_cades::verify_pdf_timestamp_slices(&padded, &[b"hello-rfc3161"]).status,
        Integrity::Valid
    );
    assert_eq!(
        firmica_cades::verify_timestamp_token(&direct_token, &[b"tampered"]).status,
        Integrity::Invalid
    );

    // 2. Embed TimeStampToken into a CAdES signature's unsignedAttrs -> CAdES-T!
    let mut signer = fixture_with_identity(EC, "Firmica CAdES-T Signer", 42);
    let base_cades = sign(
        &mut signer.provider,
        MESSAGE,
        options(EC, ContentMode::Attached),
    )
    .unwrap();
    let mut sd = parse(&base_cades);
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.as_slice().to_vec();
    let sig_val_bytes = infos[0].signature.as_bytes().to_vec();
    let cades_ts_token = build_tst_token(&mut tsa.provider, &sig_val_bytes);
    infos[0].unsigned_attrs = Some(
        UnsignedAttributes::try_from(vec![Attribute {
            oid: sig_ts_oid,
            values: SetOfVec::try_from(vec![Any::from_der(&cades_ts_token).unwrap()]).unwrap(),
        }])
        .unwrap(),
    );
    sd.signer_infos = SignerInfos(SetOfVec::try_from(infos).unwrap());
    let cades_t = ContentInfo {
        content_type: signed_data_oid,
        content: Any::encode_from(&sd).unwrap(),
    }
    .to_der()
    .unwrap();

    let firmica_cades::Verification::Signatures(sigs) =
        firmica_cades::verify(&cades_t, None).unwrap()
    else {
        panic!("expected verified CAdES-T signature");
    };
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].status, Integrity::Valid);
    let embedded_ts = sigs[0]
        .timestamp
        .as_ref()
        .expect("expected RFC 3161 timestamp");
    assert_eq!(embedded_ts.status, Integrity::Valid);
    assert_eq!(
        embedded_ts.gen_time.as_deref(),
        Some("2026-12-07T12:34:56Z")
    );

    // 3. Embedding a timestamp covering the WRONG bytes marks timestamp Invalid while signature itself stays Valid.
    let mut bad_sd = parse(&base_cades);
    let mut bad_infos: Vec<SignerInfo> = bad_sd.signer_infos.0.as_slice().to_vec();
    bad_infos[0].unsigned_attrs = Some(
        UnsignedAttributes::try_from(vec![Attribute {
            oid: sig_ts_oid,
            values: SetOfVec::try_from(vec![Any::from_der(&direct_token).unwrap()]).unwrap(),
        }])
        .unwrap(),
    );
    bad_sd.signer_infos = SignerInfos(SetOfVec::try_from(bad_infos).unwrap());
    let bad_cades_t = ContentInfo {
        content_type: signed_data_oid,
        content: Any::encode_from(&bad_sd).unwrap(),
    }
    .to_der()
    .unwrap();
    let firmica_cades::Verification::Signatures(bad_sigs) =
        firmica_cades::verify(&bad_cades_t, None).unwrap()
    else {
        panic!("expected signatures");
    };
    assert_eq!(bad_sigs[0].status, Integrity::Valid);
    assert_eq!(
        bad_sigs[0].timestamp.as_ref().unwrap().status,
        Integrity::Invalid
    );

    // 4. End-to-end RFC 3161 TimeStampReq / TimeStampResp codec & add_timestamp_token (CAdES-T).
    let sig_bytes = firmica_cades::latest_signature_value(&base_cades).unwrap();
    let nonce = 0x4243_u64;
    let ts_req =
        firmica_cades::build_timestamp_request(DigestAlgorithm::Sha256, &sig_bytes, nonce).unwrap();
    // Independently verify our TimeStampReq DER parses cleanly with OpenSSL `ts -query -text`.
    let tmp = tempfile::tempdir().unwrap();
    let req_path = tmp.path().join("req.tsq");
    std::fs::write(&req_path, &ts_req).unwrap();
    let openssl_out = std::process::Command::new("openssl")
        .args(["ts", "-query", "-text", "-in"])
        .arg(&req_path)
        .output()
        .unwrap();
    assert!(openssl_out.status.success());
    let req_text = String::from_utf8_lossy(&openssl_out.stdout);
    assert!(req_text.contains("Version: 1"));
    assert!(req_text.contains("Hash Algorithm: sha256"));
    assert!(req_text.contains("Nonce: 0x4243"));
    assert!(req_text.contains("Certificate required: yes"));

    // Wrap the TimeStampToken inside an RFC 3161 TimeStampResp SEQUENCE { PKIStatusInfo(0), token }.
    #[derive(Sequence)]
    struct PkiStatusInfo {
        status: u8,
    }
    #[derive(Sequence)]
    struct TsResp {
        status: PkiStatusInfo,
        token: Any,
    }
    let resp_der = TsResp {
        status: PkiStatusInfo { status: 0 },
        token: Any::from_der(&cades_ts_token).unwrap(),
    }
    .to_der()
    .unwrap();

    // Wrong nonce and denied status fail closed.
    assert!(
        firmica_cades::extract_verified_timestamp_token(&resp_der, &sig_bytes, 0x9999).is_err()
    );
    let denied_der = TsResp {
        status: PkiStatusInfo { status: 2 },
        token: Any::from_der(&cades_ts_token).unwrap(),
    }
    .to_der()
    .unwrap();
    assert!(
        firmica_cades::extract_verified_timestamp_token(&denied_der, &sig_bytes, nonce).is_err()
    );

    let verified_token =
        firmica_cades::extract_verified_timestamp_token(&resp_der, &sig_bytes, nonce).unwrap();
    let upgraded_cades_t =
        firmica_cades::add_timestamp_token(&base_cades, &verified_token).unwrap();
    let firmica_cades::Verification::Signatures(upgraded_sigs) =
        firmica_cades::verify(&upgraded_cades_t, None).unwrap()
    else {
        panic!("expected upgraded CAdES-T");
    };
    assert_eq!(upgraded_sigs.len(), 1);
    assert_eq!(upgraded_sigs[0].status, Integrity::Valid);
    assert_eq!(
        upgraded_sigs[0].timestamp.as_ref().unwrap().status,
        Integrity::Valid
    );
    // Reject mismatched token before embedding.
    assert!(firmica_cades::add_timestamp_token(&base_cades, &direct_token).is_err());
}

#[test]
fn cades_recursive_countersign_distinguishes_leafs_and_tree() {
    use firmica_cades::{countersign_with_target, verify, CountersignTarget, Verification};
    use firmica_signing::verification::Integrity;

    let mut signer1 = fixture_with_identity(RSA, "Primary Signer", 10);
    let mut signer2 = fixture_with_identity(EC, "First Countersigner", 11);
    let mut signer3 = fixture_with_identity(RSA384, "Second Countersigner", 12);

    let base = sign(
        &mut signer1.provider,
        MESSAGE,
        options(RSA, ContentMode::Attached),
    )
    .unwrap();
    let level1 = countersign_with_target(
        &mut signer2.provider,
        &base,
        options(EC, ContentMode::Attached),
        CountersignTarget::Leafs,
    )
    .unwrap();

    // Leafs on a 2-node chain (Primary -> Counter1) countersigns ONLY Counter1 (total 3 records).
    let leafs = countersign_with_target(
        &mut signer3.provider,
        &level1,
        options(RSA384, ContentMode::Attached),
        CountersignTarget::Leafs,
    )
    .unwrap();
    let Verification::Signatures(leaf_checks) = verify(&leafs, None).unwrap() else {
        panic!("expected attached CMS");
    };
    assert_eq!(leaf_checks.len(), 3);
    assert!(!leaf_checks[0].is_countersignature);
    assert!(leaf_checks[1].is_countersignature);
    assert!(leaf_checks[2].is_countersignature);
    assert!(leaf_checks.iter().all(|c| c.status == Integrity::Valid));

    // Tree on the same 2-node chain countersigns BOTH Primary and Counter1 (total 4 records).
    let tree = countersign_with_target(
        &mut signer3.provider,
        &level1,
        options(RSA384, ContentMode::Attached),
        CountersignTarget::Tree,
    )
    .unwrap();
    let Verification::Signatures(tree_checks) = verify(&tree, None).unwrap() else {
        panic!("expected attached CMS");
    };
    assert_eq!(tree_checks.len(), 4);
    assert!(!tree_checks[0].is_countersignature);
    assert_eq!(
        tree_checks.iter().filter(|c| c.is_countersignature).count(),
        3
    );
    assert!(tree_checks.iter().all(|c| c.status == Integrity::Valid));
}

#[test]
fn cades_ed25519_rfc8419_round_trips_and_verifies_with_openssl() {
    use firmica_signing::software_key::SoftwareKey;
    use firmica_signing::verification::Integrity;
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        x509::{X509Builder, X509NameBuilder},
    };

    let pkey = PKey::generate_ed25519().unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Ed25519 CAdES Signer")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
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
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&pkey, MessageDigest::null()).unwrap();
    let cert = builder.build();
    let cert_der = cert.to_der().unwrap();
    let mut key = SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        firmica_signing::CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();

    let cms = sign(
        &mut key,
        MESSAGE,
        options(SignatureAlgorithm::Ed25519, ContentMode::Attached),
    )
    .unwrap();
    // Verify with Firmica's offline verifier.
    let firmica_cades::Verification::Signatures(checks) =
        firmica_cades::verify(&cms, None).unwrap()
    else {
        panic!("expected attached CMS");
    };
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(checks[0].algorithm, Some(SignatureAlgorithm::Ed25519));

    // Verify with OpenSSL CMS!
    assert_eq!(verify(&cms, &cert, None, true).unwrap(), MESSAGE);
}

#[test]
fn cades_signer_location_and_ltv_validation_data_round_trip() {
    use firmica_cades::{
        add_validation_data, build_archive_timestamp_v3_input, inspect_ltv, sign_with_location,
        CadesValidationData, SignatureProductionPlace,
    };
    use firmica_signing::{verification::Integrity, DigestAlgorithm};

    let mut signer = fixture(RSA);
    let extra = fixture_with_identity(EC, "Intermediate CA", 99);
    let place = SignatureProductionPlace {
        city: Some("Santiago de Compostela".into()),
        state_or_province: Some("A Coruña".into()),
        postal_code: Some("15701".into()),
        country_name: Some("ES".into()),
    };

    let cms = sign_with_location(
        &mut signer.provider,
        MESSAGE,
        options(RSA, ContentMode::Attached),
        Some(&place),
    )
    .unwrap();
    let firmica_cades::Verification::Signatures(checks) =
        firmica_cades::verify(&cms, None).unwrap()
    else {
        panic!("expected attached CMS");
    };
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(checks[0].production_place.as_ref(), Some(&place));

    // Upgrade to CAdES-B-LT by embedding an extra certificate + synthetic OCSP response.
    let synthetic_ocsp = vec![0x30, 0x03, 0x0A, 0x01, 0x00];
    let ltv_cms = add_validation_data(
        &cms,
        &CadesValidationData {
            certificates: vec![extra.certificate.to_der().unwrap()],
            crls: Vec::new(),
            ocsps: vec![synthetic_ocsp],
        },
    )
    .unwrap();
    let firmica_cades::Verification::Signatures(ltv_checks) =
        firmica_cades::verify(&ltv_cms, None).unwrap()
    else {
        panic!("expected attached CMS");
    };
    assert_eq!(ltv_checks[0].status, Integrity::Valid);
    let summary = inspect_ltv(&ltv_cms, None).unwrap();
    assert_eq!(summary.certificate_count, 2);
    assert_eq!(summary.ocsp_count, 1);

    // Archive timestamp v3 input builds deterministically over ATSHashIndexV3.
    let imprint_a =
        build_archive_timestamp_v3_input(&ltv_cms, None, DigestAlgorithm::Sha256).unwrap();
    let imprint_b =
        build_archive_timestamp_v3_input(&ltv_cms, None, DigestAlgorithm::Sha256).unwrap();
    assert_eq!(imprint_a, imprint_b);
    assert!(!imprint_a.is_empty());
}

#[test]
fn verifies_rfc5753_decoupled_ecdsa_curve_and_digest_pairs() {
    use cms::{
        cert::CertificateChoices,
        content_info::{CmsVersion, ContentInfo},
        signed_data::{
            EncapsulatedContentInfo, SignedAttributes, SignedData, SignerIdentifier, SignerInfo,
            SignerInfos,
        },
    };
    use der::{
        asn1::{OctetString, SetOfVec},
        Any,
    };
    use firmica_signing::{verification::Integrity, DigestAlgorithm};
    use openssl::sign::Signer as OsslSigner;
    use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned, Certificate};

    let pairs = [
        (
            Nid::X9_62_PRIME256V1,
            MessageDigest::sha384(),
            DigestAlgorithm::Sha384,
            "2.16.840.1.101.3.4.2.2",
            "1.2.840.10045.4.3.3",
        ),
        (
            Nid::SECP384R1,
            MessageDigest::sha256(),
            DigestAlgorithm::Sha256,
            "2.16.840.1.101.3.4.2.1",
            "1.2.840.10045.4.3.2",
        ),
    ];

    for (curve, ossl_md, digest_alg, digest_oid, sig_oid) in pairs {
        let group = EcGroup::from_curve_name(curve).unwrap();
        let private = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Decoupled ECDSA Signer")
            .unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(77).unwrap()).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&private).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        builder.sign(&private, ossl_md).unwrap();
        let cert_der = builder.build().to_der().unwrap();
        let cert = Certificate::from_der(&cert_der).unwrap();

        let digest_alg_id = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap(digest_oid),
            parameters: None,
        };
        let sig_alg_id = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap(sig_oid),
            parameters: None,
        };
        let content_type_attr = Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3"),
            values: SetOfVec::try_from(vec![Any::encode_from(&ObjectIdentifier::new_unwrap(
                "1.2.840.113549.1.7.1",
            ))
            .unwrap()])
            .unwrap(),
        };
        let msg_digest_attr = Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"),
            values: SetOfVec::try_from(vec![Any::encode_from(
                &OctetString::new(digest_alg.digest(MESSAGE)).unwrap(),
            )
            .unwrap()])
            .unwrap(),
        };
        let signed_attrs =
            SignedAttributes::try_from(vec![content_type_attr, msg_digest_attr]).unwrap();
        let signed_attrs_der = signed_attrs.to_der().unwrap();

        let mut ossl_signer = OsslSigner::new(ossl_md, &private).unwrap();
        ossl_signer.update(&signed_attrs_der).unwrap();
        let sig_bytes = ossl_signer.sign_to_vec().unwrap();

        let signer_info = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
                issuer: cert.tbs_certificate.issuer.clone(),
                serial_number: cert.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: digest_alg_id.clone(),
            signed_attrs: Some(signed_attrs),
            signature_algorithm: sig_alg_id,
            signature: OctetString::new(sig_bytes).unwrap(),
            unsigned_attrs: None,
        };
        let sd = SignedData {
            version: CmsVersion::V1,
            digest_algorithms: SetOfVec::try_from(vec![digest_alg_id]).unwrap(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1"),
                econtent: Some(
                    Any::encode_from(&OctetString::new(MESSAGE.to_vec()).unwrap()).unwrap(),
                ),
            },
            certificates: Some(cms::signed_data::CertificateSet(
                SetOfVec::try_from(vec![CertificateChoices::Certificate(cert)]).unwrap(),
            )),
            crls: None,
            signer_infos: SignerInfos::try_from(vec![signer_info]).unwrap(),
        };
        let der_cms = ContentInfo {
            content_type: ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
            content: Any::encode_from(&sd).unwrap(),
        }
        .to_der()
        .unwrap();

        let firmica_cades::Verification::Signatures(checks) =
            firmica_cades::verify(&der_cms, None).unwrap()
        else {
            panic!("expected verified CMS signatures");
        };
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Integrity::Valid);
        assert_eq!(checks[0].algorithm, None);
    }
}

#[test]
fn cades_b_lta_embeds_ats_hash_index_v3_and_verifies_chain_and_tamper() {
    use cms::{
        cert::{CertificateChoices, IssuerAndSerialNumber},
        content_info::CmsVersion,
        signed_data::{
            EncapsulatedContentInfo, SignedAttributes, SignedData, SignerIdentifier, SignerInfo,
            SignerInfos,
        },
    };
    use der::asn1::{SetOfVec, UintRef};
    use firmica_cades::{
        add_archive_timestamp_v3, add_timestamp_token, add_validation_data,
        build_archive_timestamp_v3_input, inspect_ltv, latest_signature_value, CadesValidationData,
    };
    use firmica_signing::verification::Integrity;
    use openssl::x509::extension::ExtendedKeyUsage;
    use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned, Certificate};

    let build_tsa = || -> Fixture {
        let private = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Firmica LTA Test TSA")
            .unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(701).unwrap()).unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        cert.set_pubkey(&private).unwrap();
        cert.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        cert.append_extension(
            ExtendedKeyUsage::new()
                .critical()
                .time_stamping()
                .build()
                .unwrap(),
        )
        .unwrap();
        cert.sign(&private, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let pkcs8 = private.private_key_to_pkcs8().unwrap();
        let provider = SoftwareKey::from_pkcs8_der(
            &pkcs8,
            CertificateIdentity {
                certificate_der: cert.to_der().unwrap(),
                additional_certificates: Vec::new(),
            },
        )
        .unwrap();
        Fixture {
            provider,
            certificate: cert,
            private_pem: private.private_key_to_pem_pkcs8().unwrap(),
            pkcs12: Vec::new(),
        }
    };

    let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let len_bytes = body.len().to_be_bytes();
            let first = len_bytes.iter().position(|&b| b != 0).unwrap();
            let slice = &len_bytes[first..];
            out.push(0x80 | slice.len() as u8);
            out.extend_from_slice(slice);
        }
        out.extend_from_slice(body);
        out
    };

    let mut tsa = build_tsa();
    let issue_tst = |tsa_key: &mut dyn SigningKey, target: &[u8], gen_time: &[u8]| -> Vec<u8> {
        let sha256_oid = oid("2.16.840.1.101.3.4.2.1");
        let tst_info_oid = oid("1.2.840.113549.1.9.16.1.4");
        let signed_data_oid = oid("1.2.840.113549.1.7.2");
        let content_type_oid = oid("1.2.840.113549.1.9.3");
        let message_digest_oid = oid("1.2.840.113549.1.9.4");
        let ess_v2_oid = oid("1.2.840.113549.1.9.16.2.47");
        let rsa_sha256_oid = oid("1.2.840.113549.1.1.11");

        let digest = DigestAlgorithm::Sha256.digest(target);
        let mut msg_imprint = Vec::new();
        msg_imprint.extend_from_slice(
            &AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: None,
            }
            .to_der()
            .unwrap(),
        );
        msg_imprint.extend_from_slice(&OctetString::new(digest).unwrap().to_der().unwrap());
        let msg_imprint_seq = der_wrap(0x30, &msg_imprint);
        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&1u8.to_der().unwrap());
        tst_body.extend_from_slice(&oid("1.2.3.4.5.99").to_der().unwrap());
        tst_body.extend_from_slice(&msg_imprint_seq);
        tst_body.extend_from_slice(&UintRef::new(&[1]).unwrap().to_der().unwrap());
        tst_body.extend_from_slice(&der_wrap(0x18, gen_time));
        let tst_der = der_wrap(0x30, &tst_body);

        let cert_der = tsa_key.identity().certificate_der.clone();
        let cert = Certificate::from_der(&cert_der).unwrap();
        let ess_cert_id = der_wrap(
            0x30,
            &OctetString::new(DigestAlgorithm::Sha256.digest(&cert_der))
                .unwrap()
                .to_der()
                .unwrap(),
        );
        let signing_cert_v2 = der_wrap(0x30, &der_wrap(0x30, &ess_cert_id));
        let signed_attrs = SignedAttributes::try_from(vec![
            Attribute {
                oid: content_type_oid,
                values: SetOfVec::try_from(vec![Any::encode_from(&tst_info_oid).unwrap()]).unwrap(),
            },
            Attribute {
                oid: message_digest_oid,
                values: SetOfVec::try_from(vec![Any::encode_from(
                    &OctetString::new(DigestAlgorithm::Sha256.digest(&tst_der)).unwrap(),
                )
                .unwrap()])
                .unwrap(),
            },
            Attribute {
                oid: ess_v2_oid,
                values: SetOfVec::try_from(vec![Any::from_der(&signing_cert_v2).unwrap()]).unwrap(),
            },
        ])
        .unwrap();
        let signed_attrs_der = signed_attrs.to_der().unwrap();
        let sig = tsa_key
            .sign(RSA, SigningInput::Message(&signed_attrs_der))
            .unwrap();
        let signer_info = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: cert.tbs_certificate.issuer.clone(),
                serial_number: cert.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: None,
            },
            signed_attrs: Some(signed_attrs),
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: rsa_sha256_oid,
                parameters: None,
            },
            signature: OctetString::new(sig.value).unwrap(),
            unsigned_attrs: None,
        };
        let sd = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: SetOfVec::try_from(vec![AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: None,
            }])
            .unwrap(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: tst_info_oid,
                econtent: Some(Any::encode_from(&OctetString::new(tst_der).unwrap()).unwrap()),
            },
            certificates: Some(cms::signed_data::CertificateSet(
                SetOfVec::try_from(vec![CertificateChoices::Certificate(cert)]).unwrap(),
            )),
            crls: None,
            signer_infos: SignerInfos(SetOfVec::try_from(vec![signer_info]).unwrap()),
        };
        ContentInfo {
            content_type: signed_data_oid,
            content: Any::encode_from(&sd).unwrap(),
        }
        .to_der()
        .unwrap()
    };

    for mode in [ContentMode::Attached, ContentMode::Detached] {
        let original = (mode == ContentMode::Detached).then_some(MESSAGE);
        let mut signer = fixture_with_identity(EC, "CAdES B-LTA Signer", 702);
        let extra = fixture_with_identity(RSA, "CAdES B-LTA Extra CA", 703);

        // B-B -> B-T -> B-LT -> B-LTA -> B-LTA (chained second archive timestamp)
        let bb = sign(&mut signer.provider, MESSAGE, options(EC, mode)).unwrap();
        let sig_val = latest_signature_value(&bb).unwrap();
        let sig_tst = issue_tst(&mut tsa.provider, &sig_val, b"20261220080000Z");
        let bt = add_timestamp_token(&bb, &sig_tst).unwrap();
        let blt = add_validation_data(
            &bt,
            &CadesValidationData {
                certificates: vec![
                    extra.certificate.to_der().unwrap(),
                    tsa.certificate.to_der().unwrap(),
                ],
                crls: Vec::new(),
                ocsps: vec![vec![0x30, 0x03, 0x0A, 0x01, 0x00]],
            },
        )
        .unwrap();

        let imprint1 =
            build_archive_timestamp_v3_input(&blt, original, DigestAlgorithm::Sha256).unwrap();
        // Verify ETSI EN 319 122-1 §5.5.3 starts with DER(id-data OID) and raw H(eContent).
        let id_data_der = oid("1.2.840.113549.1.7.1").to_der().unwrap();
        assert!(imprint1.starts_with(&id_data_der));
        assert_eq!(
            &imprint1[id_data_der.len()..id_data_der.len() + 32],
            DigestAlgorithm::Sha256.digest(MESSAGE).as_slice()
        );

        let ats1_token = issue_tst(&mut tsa.provider, &imprint1, b"20261220080100Z");
        let blta1 = add_archive_timestamp_v3(&blt, &ats1_token).unwrap();

        // Confirm `id-aa-ATSHashIndex-v3` (0.4.0.19122.1.5) was embedded inside the
        // TimeStampToken's own SignerInfo.unsignedAttrs per ETSI EN 319 122-1 §5.5.2.
        let sd = parse(&blta1);
        let ats_attr = sd.signer_infos.0.as_slice()[0]
            .unsigned_attrs
            .as_ref()
            .unwrap()
            .iter()
            .find(|a| a.oid == oid("0.4.0.1733.2.4"))
            .expect("archive-time-stamp-v3 attribute present");
        let embedded_tst_der = ats_attr.values.get(0).unwrap().to_der().unwrap();
        let embedded_tst_sd = parse(&embedded_tst_der);
        let has_ats_hash_index_v3 = embedded_tst_sd.signer_infos.0.as_slice()[0]
            .unsigned_attrs
            .as_ref()
            .unwrap()
            .iter()
            .any(|a| a.oid == oid("0.4.0.19122.1.5"));
        assert!(
            has_ats_hash_index_v3,
            "ATSHashIndexV3 must be in TST unsignedAttrs"
        );

        let summary1 = inspect_ltv(&blta1, original).unwrap();
        assert_eq!(summary1.certificate_count, 3);
        assert_eq!(summary1.ocsp_count, 1);
        assert_eq!(summary1.archive_timestamps.len(), 1);
        assert_eq!(summary1.archive_timestamps[0].status, Integrity::Valid);

        // Regression check (Wave 0): extract_validation_data must recover exact embedded OCSP DER bytes.
        let (extracted, extracted_ats) =
            firmica_cades::extract_validation_data(&blta1, original).unwrap();
        assert_eq!(extracted.ocsps.len(), 1);
        assert_eq!(extracted.ocsps[0], vec![0x30, 0x03, 0x0A, 0x01, 0x00]);
        assert_eq!(extracted_ats.len(), 1);
        assert_eq!(extracted_ats[0].status, Integrity::Valid);

        // Chained second archive-time-stamp-v3 (covers the first archive-time-stamp-v3).
        let imprint2 =
            build_archive_timestamp_v3_input(&blta1, original, DigestAlgorithm::Sha256).unwrap();
        let ats2_token = issue_tst(&mut tsa.provider, &imprint2, b"20261220080200Z");
        let blta2 = add_archive_timestamp_v3(&blta1, &ats2_token).unwrap();
        let summary2 = inspect_ltv(&blta2, original).unwrap();
        assert_eq!(summary2.archive_timestamps.len(), 2);
        assert!(summary2
            .archive_timestamps
            .iter()
            .all(|ts| ts.status == Integrity::Valid));

        // Tampering with SignedData.certificates must invalidate ATSHashIndexV3 verification.
        let mut tampered_sd = parse(&blta1);
        let mut certs: Vec<CertificateChoices> = tampered_sd
            .certificates
            .as_ref()
            .unwrap()
            .0
            .iter()
            .cloned()
            .collect();
        certs.pop();
        tampered_sd.certificates = Some(cms::signed_data::CertificateSet::try_from(certs).unwrap());
        let tampered_cms = ContentInfo {
            content_type: oid("1.2.840.113549.1.7.2"),
            content: Any::encode_from(&tampered_sd).unwrap(),
        }
        .to_der()
        .unwrap();
        let tampered_summary = inspect_ltv(&tampered_cms, original).unwrap();
        assert_eq!(
            tampered_summary.archive_timestamps[0].status,
            Integrity::Invalid
        );
    }
}
