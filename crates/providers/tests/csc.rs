use firmica_net::{CscError, CscSignHashRequest, CscSignatureActivation};
use firmica_providers::csc::{CscHashSigner, RemoteCscSigningKey};
use firmica_signing::{
    software_key::SoftwareKey, CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
    SigningError, SigningInput, SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{X509Builder, X509NameBuilder},
};
use secrecy::SecretString;
use std::time::{Duration, SystemTime};

struct MockQtspSigner {
    backing: SoftwareKey,
    algorithm: SignatureAlgorithm,
    corrupt_output: bool,
}

impl CscHashSigner for MockQtspSigner {
    fn sign_hash(&mut self, request: CscSignHashRequest) -> Result<Vec<u8>, CscError> {
        let digest = request.hashes.first().ok_or(CscError::InvalidResponse)?;
        let input = SigningInput::from_digest(self.algorithm, digest)
            .map_err(|_| CscError::UnsupportedAlgorithm)?;
        let mut sig = self
            .backing
            .sign(self.algorithm, input)
            .map_err(|_| CscError::InvalidResponse)?
            .value;
        if self.corrupt_output {
            if let Some(last) = sig.last_mut() {
                *last ^= 0xFF;
            }
        }
        Ok(sig)
    }
}

fn generate_ec_key() -> (SoftwareKey, CertificateIdentity) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Remote QES Signer")
        .unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(
        BigNum::from_u32(99)
            .unwrap()
            .to_asn1_integer()
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    b.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    b.set_not_after(Asn1Time::days_from_now(365).unwrap().as_ref())
        .unwrap();
    b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = b.build().to_der().unwrap();
    let id = CertificateIdentity {
        certificate_der: cert_der,
        additional_certificates: Vec::new(),
    };
    let sk = SoftwareKey::from_pkcs8_der(&pkcs8_der, id.clone()).unwrap();
    (sk, id)
}

#[test]
fn remote_csc_signing_key_enforces_scal2_binding_expiry_and_output_verification() {
    let (sk, identity) = generate_ec_key();
    let alg = SignatureAlgorithm::EcdsaP256Sha256;
    let payload = b"Important eIDAS 2.0 remote QES payload";
    let digest = DigestAlgorithm::Sha256.digest(payload);
    let now = SystemTime::now();

    let activation = CscSignatureActivation::new(
        "cred-qes-1",
        SecretString::from("sad-token-123"),
        "2.16.840.1.101.3.4.2.1",
        vec![digest.clone()],
        now,
        60,
    );

    // 1. Authorized digest succeeds and verifies cleanly
    let mut key = RemoteCscSigningKey::new(
        identity.clone(),
        &[alg],
        activation,
        MockQtspSigner {
            backing: sk,
            algorithm: alg,
            corrupt_output: false,
        },
    )
    .unwrap()
    .with_clock(now);

    let sig = key.sign(alg, SigningInput::Message(payload)).unwrap();
    assert_eq!(sig.algorithm, alg);
    assert!(!sig.value.is_empty());

    // 2. Unauthorized digest MUST fail closed (SCAL2 sole-control invariant)
    let err = key
        .sign(alg, SigningInput::Message(b"Tampered different document"))
        .err();
    assert_eq!(err, Some(SigningError::BackendFailure));

    // 3. Expired SAD MUST fail closed
    let mut expired_key = key.with_clock(now + Duration::from_secs(120));
    let err = expired_key.sign(alg, SigningInput::Message(payload)).err();
    assert_eq!(err, Some(SigningError::BackendFailure));

    // 4. Corrupted signature returned by remote QTSP MUST fail closed (InvalidSignature)
    let (sk2, identity2) = generate_ec_key();
    let activation2 = CscSignatureActivation::new(
        "cred-qes-2",
        SecretString::from("sad-token-456"),
        "2.16.840.1.101.3.4.2.1",
        vec![digest],
        now,
        60,
    );
    let mut bad_remote = RemoteCscSigningKey::new(
        identity2,
        &[alg],
        activation2,
        MockQtspSigner {
            backing: sk2,
            algorithm: alg,
            corrupt_output: true,
        },
    )
    .unwrap()
    .with_clock(now);
    assert_eq!(
        bad_remote.sign(alg, SigningInput::Message(payload)).err(),
        Some(SigningError::InvalidSignature)
    );
}
