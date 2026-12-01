use super::*;
use openssl::{asn1::Asn1Time, hash::MessageDigest, rsa::Rsa, x509::X509Name};

fn key() -> PKey<PrivateKey> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn cert(private: &PKey<PrivateKey>, name: &str, id: Option<u8>) -> Certificate {
    let mut subject = X509Name::builder().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut builder = X509::builder().unwrap();
    builder.set_subject_name(&subject).unwrap();
    builder.set_issuer_name(&subject).unwrap();
    builder.set_pubkey(private).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder.sign(private, MessageDigest::sha256()).unwrap();
    let cert = builder.build();
    Certificate {
        attrs: Attributes {
            local_id: id.map(|id| vec![id]),
            alias: None,
        },
        public: cert.public_key().unwrap(),
        der: cert.to_der().unwrap(),
        cert,
    }
}

fn entry(key: PKey<PrivateKey>, id: Option<u8>) -> Key {
    Key {
        attrs: Attributes {
            local_id: id.map(|id| vec![id]),
            alias: Some("duplicate name".into()),
        },
        private: Private::Open(key),
    }
}

#[test]
fn snapshots_preserve_single_identity_with_an_empty_password() {
    let private = key();
    let leaf = cert(&private, "Single", None);
    let der = Pkcs12::builder()
        .name("single")
        .pkey(&private)
        .cert(&leaf.cert)
        .build2("")
        .unwrap()
        .to_der()
        .unwrap();
    let snapshot = Snapshot::parse(&der, "").unwrap();
    let entry = snapshot.certificates().next().unwrap();
    assert_eq!(entry.alias, "single");
    assert!(!entry.needs_password);
    assert_eq!(entry.identity.certificate_der, leaf.der);
    assert!(snapshot.open(0, "").is_ok());
}

#[test]
fn rejects_excessive_mac_iterations_before_password_verification() {
    let private = key();
    let leaf = cert(&private, "Synthetic", None);
    let mut der = Pkcs12::builder()
        .pkey(&private)
        .cert(&leaf.cert)
        .mac_iter(65_536)
        .build2("synthetic")
        .unwrap()
        .to_der()
        .unwrap();
    assert!(matches!(
        Snapshot::parse(&der, "wrong"),
        Err(Error::UnlockFailed)
    ));

    // The trailing MacData integer has the same DER width after replacement.
    assert!(der.ends_with(&[0x02, 0x03, 0x01, 0x00, 0x00]));
    let offset = der.len() - 3;
    der[offset..].copy_from_slice(&[0x0f, 0x42, 0x41]);
    assert!(matches!(
        Snapshot::parse(&der, "wrong"),
        Err(Error::InvalidContainer)
    ));
}

#[test]
fn duplicate_aliases_and_shared_ids_do_not_override_public_key_matching() {
    let first = key();
    let second = key();
    let first_cert = cert(&first, "First", Some(4));
    let second_cert = cert(&second, "Second", Some(4));
    let expected = [first_cert.der.clone(), second_cert.der.clone()];
    let entries = pair(Contents {
        keys: vec![entry(first, Some(4)), entry(second, Some(4))],
        certificates: vec![second_cert, first_cert],
        seen: 4,
    })
    .unwrap();
    assert_eq!(entries.len(), 2);
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(entry.metadata.index as usize, index);
        assert_eq!(entry.metadata.alias, "duplicate name");
        assert_eq!(entry.metadata.identity.certificate_der, expected[index]);
    }
}

#[test]
fn rejects_ambiguous_or_conflicting_associations() {
    let first = key();
    let second = key();
    assert!(matches!(
        pair(Contents {
            keys: vec![entry(first.clone(), None)],
            certificates: vec![cert(&first, "First", None), cert(&first, "Second", None)],
            seen: 3,
        }),
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        pair(Contents {
            keys: vec![entry(first.clone(), Some(2))],
            certificates: vec![
                cert(&second, "Declared id", Some(2)),
                cert(&first, "Unlabelled", None)
            ],
            seen: 3,
        }),
        Err(Error::KeyMismatch)
    ));
    let expected = cert(&first, "Only match", None);
    let der = expected.der.clone();
    let fallback = pair(Contents {
        keys: vec![entry(first, None)],
        certificates: vec![cert(&second, "Unrelated", None), expected],
        seen: 3,
    })
    .unwrap();
    assert_eq!(fallback[0].metadata.identity.certificate_der, der);
}
