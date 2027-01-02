use firmica_validation::{
    export_dss_eaa_report_json, export_dss_eaa_report_xml, validate_eaa_qualification,
    AttestationQualification, AttestationStatus, EaaFormat, EaaQualificationInput,
    EtsiValidationPolicy, LoTEDigitalIdentity, LoTEEntityService, LoTEFormat, LoTEServiceStatus,
    LoTEServiceType, LoTESummary, LoTETrustedEntity, LoTEType, ServiceStatusInterval, TrustAnchor,
    TrustService, TrustedListSummary, ValidationIndication, SERVICE_STATUS_GRANTED,
    SERVICE_TYPE_EAA_Q, TSL_TYPE_EU_GENERIC,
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
use std::time::{Duration, SystemTime};

fn self_signed_issuer(cn: &str) -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(
        BigNum::from_u32(7)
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
    b.build().to_der().unwrap()
}

fn make_lote(
    lote_type: LoTEType,
    svc_type: LoTEServiceType,
    entity_name: &str,
    cert_der: Vec<u8>,
    start: SystemTime,
) -> LoTESummary {
    LoTESummary {
        format: LoTEFormat::Json,
        version_identifier: Some("1".into()),
        sequence_number: Some(1),
        lote_type: Some(lote_type),
        scheme_territory: Some("ES".into()),
        scheme_operator_name: Some("EU Commission".into()),
        scheme_name: Some("EU LoTE".into()),
        issue_date_raw: None,
        issue_time: Some(start),
        next_update_raw: None,
        next_update_time: Some(start + Duration::from_secs(86_400)),
        scheme_information_uris: Vec::new(),
        trusted_entities: vec![LoTETrustedEntity {
            name: entity_name.into(),
            trade_names: Vec::new(),
            territory: Some("ES".into()),
            information_uris: Vec::new(),
            services: vec![LoTEEntityService {
                name: Some("Issuance".into()),
                service_type: svc_type,
                status: LoTEServiceStatus::from_uri(firmica_validation::LOTE_SVC_STATUS_NOTIFIED),
                status_starting_time: Some(start),
                digital_identities: vec![LoTEDigitalIdentity::X509Certificate(cert_der)],
                history: Vec::new(),
            }],
        }],
        other_pointers: Vec::new(),
        signature_verified: true,
        signer_certificate_der: None,
    }
}

#[test]
fn eaa_qualification_covers_pid_pubeaa_qeaa_revoked_and_dss_report_export() {
    let issuer_cert = self_signed_issuer("EU Attestation Issuer");
    let now = SystemTime::now() + Duration::from_secs(60);
    let earlier = now - Duration::from_secs(3600);
    let later = now + Duration::from_secs(86_400);

    let policy = EtsiValidationPolicy {
        require_revocation_check: false,
        trust_anchors: TrustAnchor::from_der(issuer_cert.clone()).unwrap().into(),
        ..Default::default()
    };

    // 1. PID via LoTE EUPIDProvidersList
    let pid_lote = make_lote(
        LoTEType::EuPidProviders,
        LoTEServiceType::PidIssuance,
        "Spain National PID Provider",
        issuer_cert.clone(),
        earlier,
    );
    let pid_report = validate_eaa_qualification(
        &EaaQualificationInput {
            format: EaaFormat::SdJwtVc,
            credential_type: "urn:eudi:pid:1".into(),
            signature_valid: true,
            holder_binding_valid: Some(true),
            issuer_cert_der: issuer_cert.clone(),
            issuer_chain_der: Vec::new(),
            issued_at: Some(now),
            not_before: Some(earlier),
            expires_at: Some(later),
            attestation_status: AttestationStatus::Valid,
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            trusted_lists: &[],
            lotes: &[pid_lote],
        },
        &policy,
        now,
    );
    assert_eq!(pid_report.indication, ValidationIndication::TotalPassed);
    assert_eq!(pid_report.qualification, AttestationQualification::Pid);
    assert_eq!(
        pid_report.matched_provider_name.as_deref(),
        Some("Spain National PID Provider")
    );

    let xml = export_dss_eaa_report_xml(&pid_report);
    assert!(xml.contains("<Qualification>PID</Qualification>"));
    assert!(xml.contains("<AttestationFormat>SD-JWT</AttestationFormat>"));
    let json = export_dss_eaa_report_json(&pid_report);
    assert_eq!(json["qualification"], "PID");
    assert_eq!(json["indication"], "TOTAL_PASSED");

    // 2. PuB-EAA via LoTE EUPubEAAProvidersList
    let pubeaa_lote = make_lote(
        LoTEType::EuPubEaaProviders,
        LoTEServiceType::PubEaaIssuance,
        "Ministry of Education",
        issuer_cert.clone(),
        earlier,
    );
    let pubeaa_report = validate_eaa_qualification(
        &EaaQualificationInput {
            format: EaaFormat::Mdoc,
            credential_type: "eu.europa.ec.eudi.diploma.1".into(),
            signature_valid: true,
            holder_binding_valid: None,
            issuer_cert_der: issuer_cert.clone(),
            issuer_chain_der: Vec::new(),
            issued_at: Some(now),
            not_before: Some(earlier),
            expires_at: Some(later),
            attestation_status: AttestationStatus::Valid,
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            trusted_lists: &[],
            lotes: &[pubeaa_lote],
        },
        &policy,
        now,
    );
    assert_eq!(pubeaa_report.indication, ValidationIndication::TotalPassed);
    assert_eq!(
        pubeaa_report.qualification,
        AttestationQualification::PubEaa
    );

    // 3. QEAA via EUTL TSL EAA/Q service
    let qeaa_tsl = TrustedListSummary {
        tsl_type: Some(TSL_TYPE_EU_GENERIC.into()),
        scheme_territory: Some("DE".into()),
        sequence_number: Some(12),
        anchors: vec![TrustAnchor::from_der(issuer_cert.clone()).unwrap()],
        services: vec![TrustService {
            provider_name: Some("Bundesdruckerei QEAA QTSP".into()),
            service_name: Some("QEAA Issuance".into()),
            certificates_der: vec![issuer_cert.clone()],
            current: ServiceStatusInterval {
                service_type: SERVICE_TYPE_EAA_Q.into(),
                status: SERVICE_STATUS_GRANTED.into(),
                start_time: Some(earlier),
                end_time: None,
                additional_service_info: Vec::new(),
                qualifications: Vec::new(),
                expired_certs_revocation_info: None,
            },
            ..Default::default()
        }],
        ..Default::default()
    };
    let qeaa_report = validate_eaa_qualification(
        &EaaQualificationInput {
            format: EaaFormat::SdJwtVc,
            credential_type: "urn:eudi:qeaa:iban:1".into(),
            signature_valid: true,
            holder_binding_valid: Some(true),
            issuer_cert_der: issuer_cert.clone(),
            issuer_chain_der: Vec::new(),
            issued_at: Some(now),
            not_before: Some(earlier),
            expires_at: Some(later),
            attestation_status: AttestationStatus::Valid,
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            trusted_lists: &[qeaa_tsl],
            lotes: &[],
        },
        &policy,
        now,
    );
    assert_eq!(qeaa_report.indication, ValidationIndication::TotalPassed);
    assert_eq!(qeaa_report.qualification, AttestationQualification::Qeaa);
    assert_eq!(qeaa_report.matched_territory.as_deref(), Some("DE"));

    // 4. Revoked attestation in Token Status List MUST fail closed as NOT_EAA / TOTAL_FAILED
    let revoked = validate_eaa_qualification(
        &EaaQualificationInput {
            format: EaaFormat::SdJwtVc,
            credential_type: "urn:eudi:pid:1".into(),
            signature_valid: true,
            holder_binding_valid: Some(true),
            issuer_cert_der: issuer_cert,
            issuer_chain_der: Vec::new(),
            issued_at: Some(now),
            not_before: Some(earlier),
            expires_at: Some(later),
            attestation_status: AttestationStatus::Invalid,
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            trusted_lists: &[],
            lotes: &[],
        },
        &policy,
        now,
    );
    assert_eq!(revoked.indication, ValidationIndication::TotalFailed);
    assert_eq!(revoked.qualification, AttestationQualification::NotEaa);
}
