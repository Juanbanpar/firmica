use der::{
    asn1::{GeneralizedTime, Ia5String, ObjectIdentifier, OctetString},
    oid::AssociatedOid,
    Any, Decode, Encode,
};
use firmica_signing::limits::MAX_CERTIFICATE_BYTES;
use firmica_validation::{assess_document_signing, AssessmentError, Restriction, UncheckedCheck};
use openssl::sha::sha256;
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{X509Name, X509},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::{
    ext::{
        pkix::{
            certpolicy::{PolicyInformation, PolicyQualifierInfo},
            BasicConstraints, CertificatePolicies, ExtendedKeyUsage, KeyUsage, KeyUsages,
            PrivateKeyUsagePeriod,
        },
        Extension,
    },
    time::Time,
    Certificate,
};

const NOW: u64 = 1_700_000_000;
fn instant(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn fixture() -> Certificate {
    let key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Synthetic, untrusted subject")
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(17).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix((NOW - 60) as i64).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix((NOW + 60) as i64).unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    Certificate::from_der(&builder.build().to_der().unwrap()).unwrap()
}

// Mutations intentionally do not re-sign: local restrictions cannot authenticate
// certificate claims. Every resulting assessment must retain that unchecked scope.
fn extend<T: AssociatedOid + Encode>(certificate: &mut Certificate, value: T, critical: bool) {
    raw_extension(certificate, T::OID, value.to_der().unwrap(), critical);
}
fn raw_extension(
    certificate: &mut Certificate,
    oid: ObjectIdentifier,
    value: Vec<u8>,
    critical: bool,
) {
    certificate
        .tbs_certificate
        .extensions
        .get_or_insert_with(Vec::new)
        .push(Extension {
            extn_id: oid,
            critical,
            extn_value: OctetString::new(value).unwrap(),
        });
}
fn restrictions(certificate: &Certificate, seconds: u64) -> Vec<Restriction> {
    assess_document_signing(&certificate.to_der().unwrap(), instant(seconds))
        .unwrap()
        .restrictions()
        .to_vec()
}
fn invalid(certificate: &Certificate) {
    assert_eq!(
        assess_document_signing(&certificate.to_der().unwrap(), instant(NOW)).err(),
        Some(AssessmentError::InvalidCertificate)
    );
}

#[test]
fn reports_claims_and_exact_fingerprint_without_implying_trust() {
    let certificate = fixture();
    let encoded = certificate.to_der().unwrap();
    let report = assess_document_signing(&encoded, instant(NOW)).unwrap();
    assert!(report.permits_local_signing());
    assert_eq!(report.subject(), "CN=Synthetic\\, untrusted subject");
    assert_eq!(report.issuer(), report.subject());
    assert_eq!(report.serial(), &[17]);
    assert_eq!(report.fingerprint(), &sha256(&encoded));
    assert_eq!(report.not_before(), instant(NOW - 60));
    assert_eq!(report.not_after(), instant(NOW + 60));
    assert_eq!(report.assessed_at(), instant(NOW));
    assert_eq!(
        report.unchecked_checks(),
        &[
            UncheckedCheck::CertificateSignature,
            UncheckedCheck::CertificationPath,
            UncheckedCheck::Revocation,
            UncheckedCheck::Qualification,
        ]
    );
}

#[test]
fn validity_is_inclusive_and_inverted_periods_are_invalid() {
    let mut certificate = fixture();
    assert!(restrictions(&certificate, NOW - 60).is_empty());
    assert!(restrictions(&certificate, NOW + 60).is_empty());
    assert_eq!(
        restrictions(&certificate, NOW - 61),
        [Restriction::NotYetValid]
    );
    assert_eq!(restrictions(&certificate, NOW + 61), [Restriction::Expired]);
    certificate.tbs_certificate.validity.not_before = Time::try_from(instant(NOW + 61)).unwrap();
    invalid(&certificate);
}

#[test]
fn key_usage_and_ca_restrictions_apply_independently() {
    for usage in [KeyUsages::DigitalSignature, KeyUsages::NonRepudiation] {
        let mut certificate = fixture();
        extend(&mut certificate, KeyUsage(usage.into()), true);
        assert!(restrictions(&certificate, NOW).is_empty());
    }
    let mut certificate = fixture();
    extend(
        &mut certificate,
        KeyUsage(KeyUsages::KeyEncipherment.into()),
        false,
    );
    extend(
        &mut certificate,
        BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        },
        true,
    );
    assert_eq!(
        restrictions(&certificate, NOW),
        [Restriction::KeyUsage, Restriction::CertificateAuthority]
    );
    let mut certificate = fixture();
    extend(
        &mut certificate,
        KeyUsage(KeyUsages::DigitalSignature | KeyUsages::KeyCertSign),
        true,
    );
    extend(
        &mut certificate,
        BasicConstraints {
            ca: true,
            path_len_constraint: None,
        },
        true,
    );
    assert_eq!(
        restrictions(&certificate, NOW),
        [Restriction::CertificateAuthority]
    );
}

#[test]
fn eku_requires_document_purpose_or_any_usage_when_present() {
    for oid in [
        "1.3.6.1.5.5.7.3.36",
        "1.3.6.1.4.1.311.10.3.12",
        "2.5.29.37.0",
    ] {
        let mut certificate = fixture();
        extend(
            &mut certificate,
            ExtendedKeyUsage(vec![ObjectIdentifier::new(oid).unwrap()]),
            true,
        );
        assert!(restrictions(&certificate, NOW).is_empty());
    }
    for oid in [
        "1.3.6.1.5.5.7.3.1",
        "1.3.6.1.5.5.7.3.2",
        "1.3.6.1.5.5.7.3.3",
        "1.3.6.1.5.5.7.3.4",
        "1.2.840.113583.1.1.5",
    ] {
        let mut certificate = fixture();
        extend(
            &mut certificate,
            ExtendedKeyUsage(vec![ObjectIdentifier::new(oid).unwrap()]),
            false,
        );
        assert_eq!(
            restrictions(&certificate, NOW),
            [Restriction::ExtendedKeyUsage]
        );
    }
    let mut certificate = fixture();
    extend(
        &mut certificate,
        ExtendedKeyUsage(vec![ObjectIdentifier::new("1.3.6.1.5.5.7.3.36").unwrap()]),
        false,
    );
    extend(
        &mut certificate,
        KeyUsage(KeyUsages::KeyEncipherment.into()),
        true,
    );
    assert_eq!(restrictions(&certificate, NOW), [Restriction::KeyUsage]);
}

#[test]
fn fnmt_citizen_profile_document_eku_is_accepted_with_its_key_usage() {
    // FNMT Citizen Profiles v2.6, sections 3 (Usuarios) and 5 (Usuarios G2).
    for key_usage in [
        KeyUsages::DigitalSignature | KeyUsages::NonRepudiation,
        KeyUsages::DigitalSignature | KeyUsages::NonRepudiation | KeyUsages::KeyEncipherment,
    ] {
        let mut certificate = fixture();
        extend(&mut certificate, KeyUsage(key_usage), true);
        extend(
            &mut certificate,
            ExtendedKeyUsage(vec![
                ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2"),
                ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.10.3.12"),
                ObjectIdentifier::new_unwrap("1.2.840.113583.1.1.5"),
            ]),
            false,
        );
        assert!(restrictions(&certificate, NOW).is_empty());
        assert_eq!(restrictions(&certificate, NOW + 61), [Restriction::Expired]);
        raw_extension(
            &mut certificate,
            ObjectIdentifier::new_unwrap("1.2.3.4"),
            vec![5, 0],
            true,
        );
        assert_eq!(
            restrictions(&certificate, NOW),
            [Restriction::UnhandledCriticalExtension]
        );
    }
}

#[test]
fn dnie_authentication_policy_is_blocked_even_without_eku() {
    // DNIe DPC v3.4, section 7.1.2. Neither profile contains an EKU.
    for (id, usage, expected) in [
        ("2.16.724.1.2.2.2.3", KeyUsages::NonRepudiation, &[][..]),
        (
            "2.16.724.1.2.2.2.4",
            KeyUsages::DigitalSignature,
            &[Restriction::KeyUsage][..],
        ),
    ] {
        let mut certificate = fixture();
        extend(&mut certificate, KeyUsage(usage.into()), true);
        extend(
            &mut certificate,
            BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
            true,
        );
        extend(
            &mut certificate,
            CertificatePolicies(vec![PolicyInformation {
                policy_identifier: ObjectIdentifier::new(id).unwrap(),
                policy_qualifiers: None,
            }]),
            false,
        );
        assert_eq!(restrictions(&certificate, NOW), expected);
        extend(
            &mut certificate,
            ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.36")]),
            false,
        );
        assert_eq!(restrictions(&certificate, NOW), expected);
    }
}

#[test]
fn certificate_policies_are_parsed_without_processing_critical_policy_semantics() {
    let policy = PolicyInformation {
        policy_identifier: ObjectIdentifier::new_unwrap("2.16.724.1.2.2.2.3"),
        policy_qualifiers: Some(vec![PolicyQualifierInfo {
            policy_qualifier_id: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.2.1"),
            qualifier: Some(
                Any::encode_from(&Ia5String::new("https://example.invalid/cps").unwrap()).unwrap(),
            ),
        }]),
    };
    for (critical, expected) in [
        (false, &[][..]),
        (true, &[Restriction::UnhandledCriticalExtension][..]),
    ] {
        let mut certificate = fixture();
        extend(
            &mut certificate,
            CertificatePolicies(vec![policy.clone()]),
            critical,
        );
        assert_eq!(restrictions(&certificate, NOW), expected);
    }
    for policies in [vec![], vec![policy.clone(), policy]] {
        let mut certificate = fixture();
        extend(&mut certificate, CertificatePolicies(policies), false);
        invalid(&certificate);
    }
    for qualifiers in [
        vec![],
        vec![PolicyQualifierInfo {
            policy_qualifier_id: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.2.1"),
            qualifier: None,
        }],
    ] {
        let mut certificate = fixture();
        extend(
            &mut certificate,
            CertificatePolicies(vec![PolicyInformation {
                policy_identifier: ObjectIdentifier::new_unwrap("2.16.724.1.2.2.2.3"),
                policy_qualifiers: Some(qualifiers),
            }]),
            false,
        );
        invalid(&certificate);
    }
}

#[test]
fn unknown_critical_extensions_block_but_noncritical_ones_do_not() {
    for critical in [false, true] {
        let mut certificate = fixture();
        raw_extension(
            &mut certificate,
            ObjectIdentifier::new_unwrap("1.2.3.4"),
            vec![5, 0],
            critical,
        );
        assert_eq!(
            restrictions(&certificate, NOW),
            if critical {
                vec![Restriction::UnhandledCriticalExtension]
            } else {
                vec![]
            }
        );
    }
}

#[test]
fn duplicates_and_malformed_constraints_never_become_permission() {
    let mut certificate = fixture();
    for _ in 0..2 {
        raw_extension(
            &mut certificate,
            ObjectIdentifier::new_unwrap("1.2.3.4"),
            vec![5, 0],
            false,
        );
    }
    invalid(&certificate);
    for oid in [
        KeyUsage::OID,
        ExtendedKeyUsage::OID,
        BasicConstraints::OID,
        CertificatePolicies::OID,
        PrivateKeyUsagePeriod::OID,
    ] {
        let mut certificate = fixture();
        raw_extension(&mut certificate, oid, vec![5, 0], false);
        invalid(&certificate);
    }
    let mut certificate = fixture();
    extend(&mut certificate, KeyUsage(Default::default()), true);
    invalid(&certificate);
    let mut certificate = fixture();
    extend(&mut certificate, ExtendedKeyUsage(vec![]), false);
    invalid(&certificate);
    let mut certificate = fixture();
    extend(
        &mut certificate,
        BasicConstraints {
            ca: false,
            path_len_constraint: Some(0),
        },
        true,
    );
    invalid(&certificate);
    let mut certificate = fixture();
    extend(
        &mut certificate,
        KeyUsage(KeyUsages::DigitalSignature | KeyUsages::EncipherOnly),
        true,
    );
    invalid(&certificate);
    // A digitalSignature bit plus an unknown bit. FlagSet alone truncates the latter.
    let mut certificate = fixture();
    raw_extension(
        &mut certificate,
        KeyUsage::OID,
        vec![3, 3, 6, 0x80, 0x40],
        true,
    );
    invalid(&certificate);
}

#[test]
fn private_key_usage_period_is_enforced_even_when_noncritical() {
    let mut certificate = fixture();
    let start = GeneralizedTime::from_system_time(instant(NOW - 10)).unwrap();
    let end = GeneralizedTime::from_system_time(instant(NOW + 10)).unwrap();
    extend(
        &mut certificate,
        PrivateKeyUsagePeriod {
            not_before: Some(start),
            not_after: Some(end),
        },
        false,
    );
    assert!(restrictions(&certificate, NOW - 10).is_empty());
    assert!(restrictions(&certificate, NOW + 10).is_empty());
    assert_eq!(
        restrictions(&certificate, NOW - 11),
        [Restriction::PrivateKeyNotYetValid]
    );
    assert_eq!(
        restrictions(&certificate, NOW + 11),
        [Restriction::PrivateKeyExpired]
    );
    for period in [
        PrivateKeyUsagePeriod {
            not_before: None,
            not_after: None,
        },
        PrivateKeyUsagePeriod {
            not_before: Some(end),
            not_after: Some(start),
        },
    ] {
        let mut certificate = fixture();
        extend(&mut certificate, period, false);
        invalid(&certificate);
    }
    for period in [
        PrivateKeyUsagePeriod {
            not_before: Some(start),
            not_after: None,
        },
        PrivateKeyUsagePeriod {
            not_before: None,
            not_after: Some(end),
        },
    ] {
        let mut certificate = fixture();
        extend(&mut certificate, period, false);
        assert!(restrictions(&certificate, NOW).is_empty());
    }
}

#[test]
fn rejects_empty_malformed_trailing_and_oversize_der() {
    let mut certificate = fixture();
    certificate.tbs_certificate.serial_number =
        x509_cert::serial_number::SerialNumber::from_der(&[2, 1, 0xff]).unwrap();
    invalid(&certificate);
    for encoded in [vec![], vec![0x30, 0], {
        let mut bytes = fixture().to_der().unwrap();
        bytes.push(0);
        bytes
    }] {
        assert_eq!(
            assess_document_signing(&encoded, instant(NOW)).err(),
            Some(AssessmentError::InvalidCertificate)
        );
    }
    assert_eq!(
        assess_document_signing(&vec![0; MAX_CERTIFICATE_BYTES + 1], instant(NOW)).err(),
        Some(AssessmentError::InputTooLarge)
    );
}

#[test]
fn parses_qc_statements_and_client_auth_eku_for_selection_filters() {
    use der::{Any, Sequence};
    use firmica_validation::QcType;

    #[derive(Sequence)]
    struct QcStatement {
        statement_id: ObjectIdentifier,
        statement_info: Option<Any>,
    }

    let mut certificate = fixture();
    let qc_type_oids = vec![
        ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.1"), // id-etsi-qct-esign
        ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.2"), // id-etsi-qct-eseal
    ];
    let statements = vec![
        QcStatement {
            statement_id: ObjectIdentifier::new_unwrap("0.4.0.1862.1.1"), // id-etsi-qcs-QcCompliance
            statement_info: None,
        },
        QcStatement {
            statement_id: ObjectIdentifier::new_unwrap("0.4.0.1862.1.4"), // id-etsi-qcs-QcSSCD
            statement_info: None,
        },
        QcStatement {
            statement_id: ObjectIdentifier::new_unwrap("0.4.0.1862.1.6"), // id-etsi-qcs-QcType
            statement_info: Some(Any::encode_from(&qc_type_oids).unwrap()),
        },
    ];
    raw_extension(
        &mut certificate,
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3"), // QCStatements
        statements.to_der().unwrap(),
        false,
    );
    extend(
        &mut certificate,
        ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2")]), // id-kp-clientAuth
        false,
    );
    let der = certificate.to_der().unwrap();
    let report = assess_document_signing(&der, instant(NOW)).unwrap();
    assert!(report.is_qualified());
    assert!(report.is_qscd());
    assert_eq!(report.qc_types(), &[QcType::Esign, QcType::Eseal]);
    assert!(report.is_auth_certificate());
    assert_eq!(report.extended_key_usages(), &["1.3.6.1.5.5.7.3.2"]);
    // ClientAuth-only EKU still restricts local document signing!
    assert!(!report.permits_local_signing());
    assert_eq!(report.restrictions(), &[Restriction::ExtendedKeyUsage]);

    // Malformed QCStatements DER MUST fail closed with InvalidCertificate.
    let mut bad_qc = fixture();
    raw_extension(
        &mut bad_qc,
        ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3"),
        vec![0x30, 0x01, 0xff],
        false,
    );
    assert_eq!(
        assess_document_signing(&bad_qc.to_der().unwrap(), instant(NOW)).err(),
        Some(AssessmentError::InvalidCertificate)
    );

    // ClientAuth EKU WITHOUT digitalSignature KU is NOT a valid auth certificate.
    let mut non_repud_only = fixture();
    extend(
        &mut non_repud_only,
        KeyUsage(KeyUsages::NonRepudiation.into()),
        true,
    );
    extend(
        &mut non_repud_only,
        ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2")]),
        false,
    );
    let nr_report =
        assess_document_signing(&non_repud_only.to_der().unwrap(), instant(NOW)).unwrap();
    assert!(!nr_report.is_auth_certificate());
}

#[test]
fn reports_rsa_modulus_bits_non_repudiation_dnie_auth_and_pseudonym_claims() {
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509Name, X509},
    };

    // 1. 3072-bit RSA with pseudonym (2.5.4.65), nonRepudiation KU, and DNIe auth policy.
    let rsa3072 = PKey::from_rsa(Rsa::generate(3072).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_text("CN", "Pseudonym Signer").unwrap();
    name.append_entry_by_text("2.5.4.65", "FUNC-12345").unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(99).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&rsa3072).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder.sign(&rsa3072, MessageDigest::sha256()).unwrap();
    let mut parsed = Certificate::from_der(&builder.build().to_der().unwrap()).unwrap();
    extend(
        &mut parsed,
        KeyUsage(KeyUsages::NonRepudiation.into()),
        true,
    );
    extend(
        &mut parsed,
        CertificatePolicies(vec![PolicyInformation {
            policy_identifier: ObjectIdentifier::new_unwrap("2.16.724.1.2.2.2.4"),
            policy_qualifiers: None,
        }]),
        false,
    );
    let report = assess_document_signing(&parsed.to_der().unwrap(), SystemTime::now()).unwrap();
    assert_eq!(report.rsa_modulus_bits(), Some(3072));
    assert!(report.has_non_repudiation());
    assert!(report.is_dnie_auth());
    assert!(report.is_pseudonym());

    // 2. ECDSA P-521 key returns None for rsa_modulus_bits and false for pseudonym/DNIe auth.
    let ec521 = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
    )
    .unwrap();
    let mut ec_name = X509Name::builder().unwrap();
    ec_name.append_entry_by_text("CN", "EC Signer").unwrap();
    let ec_name = ec_name.build();
    let mut ec_builder = X509::builder().unwrap();
    ec_builder.set_version(2).unwrap();
    ec_builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(100).unwrap()).unwrap())
        .unwrap();
    ec_builder.set_subject_name(&ec_name).unwrap();
    ec_builder.set_issuer_name(&ec_name).unwrap();
    ec_builder.set_pubkey(&ec521).unwrap();
    ec_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    ec_builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    ec_builder.sign(&ec521, MessageDigest::sha512()).unwrap();
    let ec_report =
        assess_document_signing(&ec_builder.build().to_der().unwrap(), SystemTime::now()).unwrap();
    assert_eq!(ec_report.rsa_modulus_bits(), None);
    assert!(!ec_report.has_non_repudiation());
    assert!(!ec_report.is_dnie_auth());
    assert!(!ec_report.is_pseudonym());
}

#[test]
fn extracts_aia_ocsp_ca_issuers_and_cdp_crl_urls_read_only() {
    use x509_cert::ext::pkix::{
        crl::dp::DistributionPoint,
        name::{DistributionPointName, GeneralName},
        AccessDescription, AuthorityInfoAccessSyntax, CrlDistributionPoints,
    };

    let mut cert = fixture();
    let aia = AuthorityInfoAccessSyntax(vec![
        AccessDescription {
            access_method: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1"),
            access_location: GeneralName::UniformResourceIdentifier(
                Ia5String::new("http://ocsp.dnie.es/ocsp").unwrap(),
            ),
        },
        AccessDescription {
            access_method: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2"),
            access_location: GeneralName::UniformResourceIdentifier(
                Ia5String::new("https://ca.dnie.es/issuer.crt").unwrap(),
            ),
        },
    ]);
    extend(&mut cert, aia, false);

    let cdp = CrlDistributionPoints(vec![DistributionPoint {
        distribution_point: Some(DistributionPointName::FullName(vec![
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("http://crl.dnie.es/ca.crl").unwrap(),
            ),
        ])),
        reasons: None,
        crl_issuer: None,
    }]);
    extend(&mut cert, cdp, false);

    let report = assess_document_signing(&cert.to_der().unwrap(), instant(NOW)).unwrap();
    assert_eq!(report.ocsp_urls(), &["http://ocsp.dnie.es/ocsp"]);
    assert_eq!(report.ca_issuer_urls(), &["https://ca.dnie.es/issuer.crt"]);
    assert_eq!(report.crl_urls(), &["http://crl.dnie.es/ca.crl"]);
}
