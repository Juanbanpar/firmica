use firmica_signing::{
    software_key::SoftwareKey, verification::Integrity, CertificateIdentity, SignatureAlgorithm,
};
use firmica_xades::{sign, verify, XmlMode};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    dsa::Dsa,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{X509Builder, X509NameBuilder},
};
use std::time::SystemTime;

fn cert_der(pkey: &PKey<Private>, md: MessageDigest) -> Vec<u8> {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica XAdES Wave 1")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(88).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(pkey, md).unwrap();
    builder.build().to_der().unwrap()
}

#[test]
fn xades_round_trips_sha3_brainpool_ed448_and_opt_in_legacy_dsa_sha1() {
    let doc = b"<invoice><total>42.00</total></invoice>";

    let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let bp256 = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1).unwrap()).unwrap(),
    )
    .unwrap();
    let bp384 = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P384R1).unwrap()).unwrap(),
    )
    .unwrap();
    let ed448 = PKey::generate_ed448().unwrap();
    let dsa = PKey::from_dsa(Dsa::generate(2048).unwrap()).unwrap();

    let cases: &[(&PKey<Private>, MessageDigest, SignatureAlgorithm, bool)] = &[
        (
            &rsa,
            MessageDigest::sha256(),
            SignatureAlgorithm::RsaPkcs1v15Sha3_256,
            false,
        ),
        (
            &rsa,
            MessageDigest::sha256(),
            SignatureAlgorithm::RsaPssSha3_384,
            false,
        ),
        (
            &bp256,
            MessageDigest::sha256(),
            SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
            false,
        ),
        (
            &bp384,
            MessageDigest::sha384(),
            SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
            false,
        ),
        (
            &ed448,
            MessageDigest::null(),
            SignatureAlgorithm::Ed448,
            false,
        ),
        (
            &rsa,
            MessageDigest::sha256(),
            SignatureAlgorithm::RsaPkcs1v15Sha1,
            true,
        ),
        (
            &dsa,
            MessageDigest::sha256(),
            SignatureAlgorithm::DsaSha256,
            true,
        ),
    ];

    for &(pkey, md, alg, legacy) in cases {
        let cert = cert_der(pkey, md);
        let pkcs8 = pkey.private_key_to_pkcs8().unwrap();
        let id = CertificateIdentity {
            certificate_der: cert,
            additional_certificates: Vec::new(),
        };
        let mut sw = if legacy {
            SoftwareKey::from_pkcs8_der_with_legacy(&pkcs8, id).unwrap()
        } else {
            SoftwareKey::from_pkcs8_der(&pkcs8, id).unwrap()
        };

        let signed = sign(&mut sw, doc, alg, XmlMode::Enveloped, SystemTime::now()).unwrap();
        let check = verify(&signed).unwrap().unwrap();
        assert_eq!(
            check.status,
            Integrity::Valid,
            "XAdES verify failed for {alg:?}"
        );
    }
}
