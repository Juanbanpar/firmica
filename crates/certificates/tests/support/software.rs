use firmica_signing::{DigestAlgorithm, Signature, SignatureAlgorithm};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{HasPublic, PKey, PKeyRef, Private},
    rsa::Rsa,
    x509::{extension::KeyUsage, X509Name, X509},
};
use std::{fs, process::Command};

pub(super) const MESSAGE: &[u8] = b"Firmica synthetic signing fixture\x00\xff";

pub(super) fn key(algorithm: SignatureAlgorithm) -> PKey<Private> {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha1
        | SignatureAlgorithm::RsaPkcs1v15Sha256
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
        SignatureAlgorithm::EcdsaP256Sha1
        | SignatureAlgorithm::EcdsaP256Sha256
        | SignatureAlgorithm::EcdsaP256Sha3_256 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap(),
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
        SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P512R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        SignatureAlgorithm::Ed448 => PKey::generate_ed448().unwrap(),
        SignatureAlgorithm::DsaSha1 | SignatureAlgorithm::DsaSha256 => {
            PKey::from_dsa(openssl::dsa::Dsa::generate(2048).unwrap()).unwrap()
        }
        other => panic!("unexpected non-OpenSSL algorithm in software fixture: {other:?}"),
    }
}

pub(super) fn certificate<T: HasPublic>(public: &PKeyRef<T>, issuer: &PKeyRef<Private>) -> X509 {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica synthetic test")
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder.set_pubkey(public).unwrap();
    builder
        .append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    builder.sign(issuer, MessageDigest::sha256()).unwrap();
    builder.build()
}

// A separate CLI/EVP_DigestVerify path detects encoding errors and accidental double hashing.
pub(super) fn verify_with_cli(certificate: &X509, signature: &Signature, message: &[u8]) -> bool {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("public.pem");
    let value = directory.path().join("signature.bin");
    let document = directory.path().join("document.bin");
    fs::write(
        &public,
        certificate
            .public_key()
            .unwrap()
            .public_key_to_pem()
            .unwrap(),
    )
    .unwrap();
    fs::write(&value, &signature.value).unwrap();
    fs::write(&document, message).unwrap();
    if signature.algorithm.is_eddsa() {
        if message.is_empty() {
            // OpenSSL 3's `pkeyutl -rawin` CLI refuses 0-byte `-in` files ("Could not allocate 0 bytes").
            // Verify empty-message PureEd25519 directly through OpenSSL's EVP_DigestVerify oneshot API.
            let pubkey = certificate.public_key().unwrap();
            let mut verifier = openssl::sign::Verifier::new_without_digest(&pubkey).unwrap();
            return verifier.verify_oneshot(&signature.value, message).unwrap();
        }
        let output = Command::new("openssl")
            .args(["pkeyutl", "-verify", "-pubin", "-inkey"])
            .arg(public)
            .arg("-rawin")
            .arg("-in")
            .arg(document)
            .arg("-sigfile")
            .arg(value)
            .output()
            .expect("OpenSSL CLI is required for provider integration tests");
        return output.status.success();
    }
    let digest_flag = match signature.algorithm.digest() {
        DigestAlgorithm::Sha1 => "-sha1",
        DigestAlgorithm::Sha224 => "-sha224",
        DigestAlgorithm::Sha256 => "-sha256",
        DigestAlgorithm::Sha384 => "-sha384",
        DigestAlgorithm::Sha512 => "-sha512",
        DigestAlgorithm::Sha3_224 => "-sha3-224",
        DigestAlgorithm::Sha3_256 => "-sha3-256",
        DigestAlgorithm::Sha3_384 => "-sha3-384",
        DigestAlgorithm::Sha3_512 => "-sha3-512",
        DigestAlgorithm::Ripemd160 => "-rmd160",
        DigestAlgorithm::Shake256 => "-shake256",
    };
    let mut command = Command::new("openssl");
    command.args(["dgst", digest_flag, "-verify"]).arg(public);
    if signature.algorithm.is_rsa_pss() {
        let md_name = match signature.algorithm.digest() {
            DigestAlgorithm::Sha1 => "sha1",
            DigestAlgorithm::Sha224 => "sha224",
            DigestAlgorithm::Sha256 => "sha256",
            DigestAlgorithm::Sha384 => "sha384",
            DigestAlgorithm::Sha512 => "sha512",
            DigestAlgorithm::Sha3_224 => "sha3-224",
            DigestAlgorithm::Sha3_256 => "sha3-256",
            DigestAlgorithm::Sha3_384 => "sha3-384",
            DigestAlgorithm::Sha3_512 => "sha3-512",
            DigestAlgorithm::Ripemd160 => "rmd160",
            DigestAlgorithm::Shake256 => "shake256",
        };
        command.args([
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:digest",
            "-sigopt",
            &format!("rsa_mgf1_md:{md_name}"),
        ]);
    }
    let output = command
        .arg("-signature")
        .arg(value)
        .arg(document)
        .output()
        .expect("OpenSSL CLI is required for provider integration tests");
    output.status.success()
}
