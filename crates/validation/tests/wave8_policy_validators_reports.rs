use der::{asn1::ObjectIdentifier, Encode};
use firmica_signing::{
    format::SignatureProductionPlace,
    verification::{Integrity, SignatureCheck, TimestampCheck},
    DigestAlgorithm, SignatureAlgorithm,
};
use firmica_validation::{
    export_dss_detailed_report_json, export_dss_detailed_report_xml,
    export_dss_diagnostic_data_json, export_dss_diagnostic_data_xml,
    export_dss_simple_certificate_report_json, export_dss_simple_certificate_report_xml,
    export_dss_simple_report_json, export_dss_simple_report_xml,
    export_etsi_validation_report_with_context_json,
    export_etsi_validation_report_with_context_xml, format_iso8601_time, parse_trusted_list,
    parse_validation_policy_xml, validate_certificate_etsi, validate_evidence_record_etsi,
    validate_signature_etsi, validate_timestamp_etsi, CertificateQualification,
    CertificateValidationInput, DssReportContext, EtsiValidationPolicy,
    EvidenceRecordValidationInput, PoeKind, ReportExportOptions, SignatureValidationInput,
    StandaloneEvidenceRecordInput, StandaloneTimestampValidationInput, TimestampQualification,
    TrustAnchor, ValidationIndication, ValidationModel, ValidationReportContext,
    ValidationSubIndication, DSS_DETAILED_REPORT_NS, DSS_DIAGNOSTIC_DATA_NS,
    DSS_SIMPLE_CERTIFICATE_REPORT_NS, DSS_SIMPLE_REPORT_NS, ETSI_VALIDATION_REPORT_NS,
    OBJECT_TYPE_CERTIFICATE, OBJECT_TYPE_CRL, OBJECT_TYPE_EVIDENCE_RECORD, OBJECT_TYPE_OCSP,
    OBJECT_TYPE_PUBLIC_KEY, OBJECT_TYPE_SIGNED_DATA, OBJECT_TYPE_TIMESTAMP,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509Extension, X509NameBuilder, X509,
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn gen_rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xFF {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_oid(oid: &str) -> Vec<u8> {
    ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_cert(
    cn: &str,
    org: Option<&str>,
    country: Option<&str>,
    serial: u32,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    is_ca: bool,
    nb: SystemTime,
    na: SystemTime,
    extra_exts: &[(&str, bool, Vec<u8>)],
) -> (X509, Vec<u8>) {
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    if let Some(o) = org {
        name.append_entry_by_nid(Nid::ORGANIZATIONNAME, o).unwrap();
    }
    if let Some(c) = country {
        name.append_entry_by_nid(Nid::COUNTRYNAME, c).unwrap();
    }
    let name = name.build();
    b.set_subject_name(&name).unwrap();
    if let Some((iss, _)) = issuer {
        b.set_issuer_name(iss.subject_name()).unwrap();
    } else {
        b.set_issuer_name(&name).unwrap();
    }
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(unix_secs(nb)).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(unix_secs(na)).unwrap())
        .unwrap();

    if is_ca {
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    } else {
        b.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .non_repudiation()
                .build()
                .unwrap(),
        )
        .unwrap();
    }

    let ski = SubjectKeyIdentifier::new()
        .build(&b.x509v3_context(issuer.map(|(c, _)| c.as_ref()), None))
        .unwrap();
    b.append_extension(ski).unwrap();

    for (oid, critical, der_val) in extra_exts {
        let ext = X509Extension::new_from_der(
            &openssl::asn1::Asn1Object::from_str(oid).unwrap(),
            *critical,
            &openssl::asn1::Asn1OctetString::new_from_bytes(der_val).unwrap(),
        )
        .unwrap();
        b.append_extension(ext).unwrap();
    }

    let signing_key = issuer.map_or(key, |(_, k)| k);
    b.sign(signing_key, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    (cert, der)
}

#[test]
fn parses_and_enforces_complete_eu_dss_constraint_xml_schema() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ConstraintsParameters Name="Full DSS Parity Policy" xmlns="http://dss.esig.europa.eu/validation/policy">
  <Description>Exercises every section of EU DSS constraint.xml</Description>
  <ContainerConstraints>
    <AcceptableContainerTypes Level="FAIL">
      <Id>ASiC-E</Id>
      <Id>ASiC-S</Id>
    </AcceptableContainerTypes>
    <ZipCommentPresent Level="WARN"/>
    <MimeTypeFilePresent Level="FAIL"/>
    <AcceptableMimeTypeFileContent Level="FAIL">
      <Id>application/vnd.etsi.asic-e+zip</Id>
    </AcceptableMimeTypeFileContent>
    <ManifestFilePresent Level="FAIL"/>
    <SignedFilesPresent Level="FAIL"/>
    <AllFilesSigned Level="FAIL"/>
  </ContainerConstraints>
  <SignatureConstraints>
    <StructuralValidation Level="FAIL"/>
    <AcceptablePolicies Level="FAIL">
      <Id>2.16.724.1.3.1.1.2.1.9</Id>
      <Id>1.2.3.4.5.6</Id>
    </AcceptablePolicies>
    <PolicyAvailable Level="WARN"/>
    <PolicyHashMatch Level="FAIL"/>
    <PolicyStore Level="INFORM"/>
    <AcceptableFormats Level="FAIL">
      <Id>CAdES</Id>
      <Id>PAdES</Id>
    </AcceptableFormats>
    <BasicSignatureConstraints>
      <SigningCertificate>
        <Recognition Level="FAIL"/>
        <Signature Level="FAIL"/>
        <NotExpired Level="FAIL"/>
        <KeyUsage Level="FAIL">
          <Id>nonRepudiation</Id>
        </KeyUsage>
        <PolicyIds Level="FAIL">
          <Id>1.2.840.113549.99.1</Id>
        </PolicyIds>
        <Country Level="FAIL">
          <Id>ES</Id>
        </Country>
        <OrganizationName Level="FAIL">
          <Id>Firmica Org</Id>
        </OrganizationName>
        <ForbiddenExtensions Level="FAIL">
          <Id>1.2.3.4.99.88</Id>
        </ForbiddenExtensions>
        <RevocationDataAvailable Level="IGNORE"/>
      </SigningCertificate>
      <CACertificate>
        <Signature Level="FAIL"/>
        <NotExpired Level="FAIL"/>
        <CA Level="FAIL"/>
        <MaxPathLength Level="FAIL" Value="1"/>
        <RevocationDataAvailable Level="IGNORE"/>
      </CACertificate>
      <Cryptographic Level="FAIL">
        <AcceptableEncryptionAlgo>
          <Algo>RSA</Algo>
          <Algo>RSASSA-PSS</Algo>
          <Algo>ECDSA</Algo>
          <Algo>EDDSA</Algo>
        </AcceptableEncryptionAlgo>
        <MiniPublicKeySize>
          <Algo Size="2048">RSA</Algo>
          <Algo Size="256">ECDSA</Algo>
        </MiniPublicKeySize>
        <AcceptableDigestAlgo>
          <Algo>SHA256</Algo>
          <Algo>SHA384</Algo>
          <Algo>SHA512</Algo>
        </AcceptableDigestAlgo>
      </Cryptographic>
    </BasicSignatureConstraints>
    <SignedAttributes>
      <SigningTime Level="FAIL"/>
      <SignerLocation Level="FAIL"/>
      <ClaimedRoles Level="FAIL">
        <Id>emisor</Id>
      </ClaimedRoles>
    </SignedAttributes>
    <UnsignedAttributes>
      <CounterSignature Level="INFORM"/>
    </UnsignedAttributes>
  </SignatureConstraints>
  <CounterSignatureConstraints>
    <AcceptableFormats Level="FAIL">
      <Id>CAdES</Id>
    </AcceptableFormats>
  </CounterSignatureConstraints>
  <TimestampConstraints>
    <TimestampDelay Level="FAIL" Unit="MINUTES" Value="5"/>
    <RevocationTimeAgainstBestSignatureTime Level="FAIL"/>
    <BestSignatureTimeBeforeExpirationDateOfSigningCertificate Level="FAIL"/>
    <Coherence Level="FAIL"/>
    <TSAGeneralNamePresent Level="WARN"/>
    <AtsHashIndex Level="FAIL"/>
    <BasicSignatureConstraints>
      <SigningCertificate>
        <RevocationDataAvailable Level="IGNORE"/>
      </SigningCertificate>
    </BasicSignatureConstraints>
  </TimestampConstraints>
  <RevocationConstraints>
    <UnknownStatus Level="FAIL"/>
    <OCSPCertHashPresent Level="WARN"/>
    <OCSPCertHashMatch Level="WARN"/>
    <SelfIssuedOCSP Level="WARN"/>
    <RevocationFreshness Level="FAIL" Unit="HOURS" Value="24"/>
    <RevocationFreshnessNextUpdate Level="FAIL"/>
  </RevocationConstraints>
  <EvidenceRecordConstraints>
    <DataObjectExistence Level="FAIL"/>
    <DataObjectIntact Level="FAIL"/>
    <DataObjectFound Level="FAIL"/>
    <HashTreeRenewal Level="FAIL"/>
  </EvidenceRecordConstraints>
  <Model Value="HYBRID"/>
  <eIDAS>
    <TLWellSigned Level="FAIL"/>
    <TLFreshness Level="FAIL" Unit="HOURS" Value="48"/>
    <TLNotExpired Level="FAIL"/>
    <TLVersion Level="FAIL">
      <Id>5</Id>
      <Id>6</Id>
    </TLVersion>
  </eIDAS>
</ConstraintsParameters>"#;

    let parsed = parse_validation_policy_xml(xml.as_bytes()).unwrap();
    assert_eq!(parsed.name.as_deref(), Some("Full DSS Parity Policy"));
    assert_eq!(parsed.policy.validation_model, ValidationModel::Hybrid);
    assert!(parsed.policy.require_trusted_list_signature);
    assert!(parsed.policy.require_revocation_after_best_signature_time);
    assert_eq!(
        parsed.policy.revocation_freshness,
        Some(Duration::from_secs(24 * 3600))
    );
    assert_eq!(
        parsed.policy.extended.timestamp.timestamp_delay,
        Some(Duration::from_secs(5 * 60))
    );
    assert_eq!(parsed.policy.extended.eidas.tl_version, vec![5, 6]);
    assert_eq!(
        parsed
            .policy
            .extended
            .signature
            .ca_certificate
            .max_path_length,
        Some(1)
    );
    assert_eq!(
        parsed
            .policy
            .extended
            .container
            .acceptable_container_types
            .values,
        vec!["ASiC-E", "ASiC-S"]
    );

    // Build a matching CA + Leaf certificate and verify enforcement.
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(3600);
    let na = now + Duration::from_secs(86_400 * 30);
    let ca_key = gen_rsa();
    let leaf_key = gen_rsa();
    let (ca_x, ca_der) = make_cert(
        "Policy CA",
        Some("Firmica CA"),
        Some("ES"),
        1,
        &ca_key,
        None,
        true,
        nb,
        na,
        &[],
    );
    let pol_ext = wrap_tlv(0x30, &wrap_tlv(0x30, &der_oid("1.2.840.113549.99.1")));
    let (_, leaf_ok_der) = make_cert(
        "Ana Signer",
        Some("Firmica Org"),
        Some("ES"),
        2,
        &leaf_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[("2.5.29.32", false, pol_ext.clone())],
    );
    let (_, leaf_forb_der) = make_cert(
        "Forbidden Ext Signer",
        Some("Firmica Org"),
        Some("ES"),
        3,
        &leaf_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[
            ("2.5.29.32", false, pol_ext),
            ("1.2.3.4.99.88", false, vec![0x05, 0x00]),
        ],
    );

    let mut policy = parsed.policy;
    policy.validation_time = now;
    policy.trust_anchors = TrustAnchor::from_der(ca_der).unwrap().into();

    let base_check = SignatureCheck {
        subject: Some("CN=Ana Signer, O=Firmica Org, C=ES".into()),
        issuer: Some("CN=Policy CA".into()),
        status: Integrity::Valid,
        algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        claimed_signing_time: Some(format_iso8601_time(now - Duration::from_secs(60))),
        policy: Some("1.2.3.4.5.6".into()), // 2nd entry in AcceptablePolicies!
        claimed_roles: vec!["emisor".into()],
        production_place: Some(SignatureProductionPlace {
            city: Some("Vigo".into()),
            state_or_province: None,
            postal_code: None,
            country_name: Some("ES".into()),
        }),
        is_countersignature: false,
        is_document_timestamp: false,
        timestamp: None,
        certificate_der: Some(leaf_ok_der.clone()),
    };

    // 1. All constraints satisfied (including 2nd policy OID in list) -> TOTAL_PASSED!
    let ok_res = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: base_check.clone(),
            embedded_certificates_der: Vec::new(),
            embedded_crls_der: Vec::new(),
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(
        ok_res.indication,
        ValidationIndication::TotalPassed,
        "errors={:?}",
        ok_res.errors
    );

    // 2. Disallowed format ("XAdES" not in AcceptableFormats [CAdES, PAdES]) -> TOTAL_FAILED / FORMAT_FAILURE!
    let bad_fmt = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "XAdES".into(),
            check: base_check.clone(),
            embedded_certificates_der: Vec::new(),
            embedded_crls_der: Vec::new(),
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(bad_fmt.indication, ValidationIndication::TotalFailed);
    assert_eq!(
        bad_fmt.sub_indication,
        Some(ValidationSubIndication::FormatFailure)
    );

    // 3. Forbidden X.509 extension -> TOTAL_FAILED / SIG_CONSTRAINTS_FAILURE!
    let mut forb_check = base_check.clone();
    forb_check.certificate_der = Some(leaf_forb_der);
    let bad_ext = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: forb_check,
            embedded_certificates_der: Vec::new(),
            embedded_crls_der: Vec::new(),
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(bad_ext.indication, ValidationIndication::TotalFailed);
    assert_eq!(
        bad_ext.sub_indication,
        Some(ValidationSubIndication::SigConstraintsFailure)
    );

    // 4. Missing required SignerLocation -> TOTAL_FAILED / SIG_CONSTRAINTS_FAILURE!
    let mut no_loc = base_check;
    no_loc.production_place = None;
    let bad_loc = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: no_loc,
            embedded_certificates_der: Vec::new(),
            embedded_crls_der: Vec::new(),
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(bad_loc.indication, ValidationIndication::TotalFailed);
    assert_eq!(
        bad_loc.sub_indication,
        Some(ValidationSubIndication::SigConstraintsFailure)
    );
}

#[test]
fn standalone_validators_and_all_etsi_and_dss_reports_xml_and_json() {
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(7200);
    let na = now + Duration::from_secs(86_400 * 30);
    let ca_key = gen_rsa();
    let leaf_key = gen_rsa();
    let tsa_key = gen_rsa();

    let (ca_x, ca_der) = make_cert(
        "Trust Root",
        Some("Test QTSP"),
        Some("ES"),
        1,
        &ca_key,
        None,
        true,
        nb,
        na,
        &[],
    );
    // QCStatements: QcCompliance (0.4.0.1862.1.1) + QcSSCD (0.4.0.1862.1.4) + QcType Esign (0.4.0.1862.1.6.1)
    let qc_compliance = wrap_tlv(0x30, &der_oid("0.4.0.1862.1.1"));
    let qc_sscd = wrap_tlv(0x30, &der_oid("0.4.0.1862.1.4"));
    let qc_type = wrap_tlv(
        0x30,
        &[
            der_oid("0.4.0.1862.1.6"),
            wrap_tlv(0x30, &der_oid("0.4.0.1862.1.6.1")),
        ]
        .concat(),
    );
    let qc_ext = wrap_tlv(0x30, &[qc_compliance, qc_sscd, qc_type].concat());
    let (_, leaf_der) = make_cert(
        "Qualified Citizen",
        Some("Citizen Org"),
        Some("ES"),
        10,
        &leaf_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[("1.3.6.1.5.5.7.1.3", false, qc_ext)],
    );
    let eku_ts = wrap_tlv(0x30, &der_oid("1.3.6.1.5.5.7.3.8"));
    let (_, tsa_der) = make_cert(
        "Qualified TSA",
        Some("Test QTSP"),
        Some("ES"),
        11,
        &tsa_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[("2.5.29.37", true, eku_ts)],
    );

    use base64::Engine as _;
    let ca_b64 = base64::engine::general_purpose::STANDARD.encode(&ca_der);
    let tsl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>10</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
    <ListIssueDateTime>{}</ListIssueDateTime>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">Test QTSP</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Qualified CA</Name></ServiceName>
            <ServiceDigitalIdentity><DigitalId><X509Certificate>{ca_b64}</X509Certificate></DigitalId></ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Qualified TSA</Name></ServiceName>
            <ServiceDigitalIdentity><DigitalId><X509Certificate>{ca_b64}</X509Certificate></DigitalId></ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
            <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
        format_iso8601_time(now - Duration::from_secs(60))
    );
    let tsl = parse_trusted_list(tsl_xml.as_bytes()).unwrap();

    let policy = EtsiValidationPolicy {
        validation_time: now,
        trust_anchors: TrustAnchor::from_der(ca_der).unwrap().into(),
        trusted_lists: vec![tsl.clone()],
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };

    // 1. Standalone CertificateValidator + SimpleCertificateReport (XML + JSON)
    let cert_rep = validate_certificate_etsi(
        &CertificateValidationInput {
            certificate_der: leaf_der.clone(),
            extra_certificates_der: Vec::new(),
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
        },
        &policy,
    );
    assert_eq!(cert_rep.indication, ValidationIndication::TotalPassed);
    assert_eq!(
        cert_rep.qualification_at_issuance,
        CertificateQualification::CertForEsigQualifiedWithQscd
    );
    let opts = ReportExportOptions::default();
    let scr_xml = export_dss_simple_certificate_report_xml(&cert_rep, &opts).unwrap();
    let scr_json = export_dss_simple_certificate_report_json(&cert_rep, &opts).unwrap();
    assert!(scr_xml.contains(DSS_SIMPLE_CERTIFICATE_REPORT_NS));
    assert!(scr_xml.contains("Qualified Citizen"));
    assert!(scr_xml.contains("QC for eSig with QSCD"));
    assert!(scr_json.contains("\"indication\": \"TOTAL_PASSED\""));

    // 2. Standalone TimestampValidator (QTSA)
    let ts_check = TimestampCheck {
        status: Integrity::Valid,
        gen_time: Some(format_iso8601_time(now - Duration::from_secs(300))),
        tsa_subject: Some("CN=Qualified TSA".into()),
        tsa_issuer: Some("CN=Trust Root".into()),
        policy_oid: Some("1.2.3.4.1".into()),
        hash_algorithm: Some(DigestAlgorithm::Sha256),
        certificate_der: Some(tsa_der.clone()),
    };
    let ts_rep = validate_timestamp_etsi(
        &StandaloneTimestampValidationInput {
            check: ts_check.clone(),
            extra_certificates_der: Vec::new(),
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            kind: PoeKind::External,
        },
        &policy,
    );
    assert_eq!(ts_rep.indication, ValidationIndication::TotalPassed);
    assert!(ts_rep.tsa_qualified);
    assert_eq!(ts_rep.timestamp_qualification, TimestampQualification::Qtsa);

    // 3. Standalone EvidenceRecordValidator (valid & broken hash chain)
    let er_rep = validate_evidence_record_etsi(
        &StandaloneEvidenceRecordInput {
            evidence_record: EvidenceRecordValidationInput {
                format_label: "ERS-ASN1".into(),
                hash_chain_valid: true,
                covers_signature: true,
                archive_timestamps: vec![ts_check.clone()],
            },
            extra_certificates_der: Vec::new(),
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
        },
        &policy,
    );
    assert_eq!(er_rep.indication, ValidationIndication::TotalPassed);
    assert!(er_rep.lowest_poe.is_some());

    let bad_er = validate_evidence_record_etsi(
        &StandaloneEvidenceRecordInput {
            evidence_record: EvidenceRecordValidationInput {
                format_label: "XMLERS".into(),
                hash_chain_valid: false,
                covers_signature: false,
                archive_timestamps: vec![ts_check],
            },
            extra_certificates_der: Vec::new(),
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
        },
        &policy,
    );
    assert_eq!(bad_er.indication, ValidationIndication::TotalFailed);
    assert_eq!(
        bad_er.sub_indication,
        Some(ValidationSubIndication::HashFailure)
    );

    // 4. Complete ETSI TS 119 102-2 V1.4.1 XML & JSON (with 0 signatures AND with all 6 VO types!)
    let sig_res = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "PAdES".into(),
            check: SignatureCheck {
                subject: Some("CN=Qualified Citizen".into()),
                issuer: Some("CN=Trust Root".into()),
                status: Integrity::Valid,
                algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
                claimed_signing_time: None,
                policy: None,
                claimed_roles: Vec::new(),
                production_place: None,
                is_countersignature: false,
                is_document_timestamp: false,
                timestamp: None,
                certificate_der: Some(leaf_der),
            },
            embedded_certificates_der: Vec::new(),
            embedded_crls_der: Vec::new(),
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(sig_res.indication, ValidationIndication::TotalPassed);

    let full_ctx = ValidationReportContext {
        document_name: Some("contract.pdf".into()),
        document_sha256: Some([0xAA; 32]),
        policy_identifier: Some("urn:firmica:policy:eu-dss".into()),
        crls_der: vec![b"synthetic-crl".to_vec()],
        ocsps_der: vec![b"synthetic-ocsp".to_vec()],
        timestamps_der: vec![b"synthetic-tst".to_vec()],
        evidence_records_raw: vec![b"synthetic-er".to_vec()],
        signed_data_blobs: vec![b"synthetic-signed-data".to_vec()],
        public_keys_der: vec![b"synthetic-spki".to_vec()],
        standalone_timestamps: vec![ts_rep.clone()],
        standalone_evidence_records: vec![er_rep.clone()],
        validation_time: Some(now),
    };
    let etsi_xml = export_etsi_validation_report_with_context_xml(
        std::slice::from_ref(&sig_res),
        &full_ctx,
        &opts,
    )
    .unwrap();
    let etsi_json = export_etsi_validation_report_with_context_json(
        std::slice::from_ref(&sig_res),
        &full_ctx,
        &opts,
    )
    .unwrap();
    for expected in [
        ETSI_VALIDATION_REPORT_NS,
        OBJECT_TYPE_CERTIFICATE,
        OBJECT_TYPE_CRL,
        OBJECT_TYPE_OCSP,
        OBJECT_TYPE_TIMESTAMP,
        OBJECT_TYPE_EVIDENCE_RECORD,
        OBJECT_TYPE_SIGNED_DATA,
        OBJECT_TYPE_PUBLIC_KEY,
        "<vr:ValidationPolicy>",
        "<vr:SignersDocument>",
        "<vr:POEProvisioning>",
        "<vr:SignerInformation Pseudonym=\"false\">",
    ] {
        assert!(etsi_xml.contains(expected), "ETSI XML missing {expected}");
    }
    assert!(etsi_json.contains("\"policyIdentifier\": \"urn:firmica:policy:eu-dss\""));

    // 0-signature document report (with standalone timestamp & ER)
    let zero_sig_xml =
        export_etsi_validation_report_with_context_xml(&[], &full_ctx, &opts).unwrap();
    assert!(zero_sig_xml.contains("<vr:ValidationReport"));
    assert!(zero_sig_xml.contains("StandaloneTimestamp"));

    // 5. All EU DSS Proprietary Reports — BOTH XML and JSON!
    let dss_ctx = DssReportContext {
        document_name: Some("contract.pdf".into()),
        policy_name: Some("EU DSS Policy".into()),
        policy_description: Some("Classic AdES parity policy".into()),
        validation_time: Some(now),
        trusted_lists: vec![tsl],
        standalone_timestamps: vec![ts_rep],
        standalone_evidence_records: vec![er_rep],
    };
    let diag_xml =
        export_dss_diagnostic_data_xml(std::slice::from_ref(&sig_res), &dss_ctx, &opts).unwrap();
    let diag_json =
        export_dss_diagnostic_data_json(std::slice::from_ref(&sig_res), &dss_ctx, &opts).unwrap();
    assert!(diag_xml.contains(DSS_DIAGNOSTIC_DATA_NS));
    assert!(diag_xml.contains("<UsedCertificates>"));
    assert!(diag_xml.contains("<TrustedLists>"));
    assert!(diag_json.contains("\"documentName\": \"contract.pdf\""));

    let det_xml =
        export_dss_detailed_report_xml(std::slice::from_ref(&sig_res), &dss_ctx, &opts).unwrap();
    let det_json =
        export_dss_detailed_report_json(std::slice::from_ref(&sig_res), &dss_ctx, &opts).unwrap();
    assert!(det_xml.contains(DSS_DETAILED_REPORT_NS));
    assert!(det_xml.contains("<BasicBuildingBlocks"));
    assert!(det_xml.contains("<SubXCV"));
    assert!(det_xml.contains("<ValidationSignatureQualification"));
    assert!(det_json.contains("\"basicBuildingBlocks\""));

    let simp_xml =
        export_dss_simple_report_xml(std::slice::from_ref(&sig_res), &dss_ctx, &opts).unwrap();
    let simp_json =
        export_dss_simple_report_json(std::slice::from_ref(&sig_res), &dss_ctx, &opts).unwrap();
    assert!(simp_xml.contains(DSS_SIMPLE_REPORT_NS));
    assert!(simp_xml.contains("<ValidSignaturesCount>1</ValidSignaturesCount>"));
    assert!(simp_xml.contains("<SignatureLevel>QESig</SignatureLevel>"));
    assert!(simp_json.contains("\"validSignaturesCount\": 1"));
    assert!(simp_json.contains("\"signatureLevel\": \"QESig\""));

    // Verify all generated XML documents are well-formed XML via roxmltree!
    for (name, doc) in [
        ("etsi_xml", &etsi_xml),
        ("zero_sig_xml", &zero_sig_xml),
        ("scr_xml", &scr_xml),
        ("diag_xml", &diag_xml),
        ("det_xml", &det_xml),
        ("simp_xml", &simp_xml),
    ] {
        roxmltree::Document::parse(doc)
            .unwrap_or_else(|e| panic!("{name} is not well-formed XML: {e}"));
    }

    // Verify all generated JSON documents parse cleanly!
    for (name, doc) in [
        ("etsi_json", &etsi_json),
        ("scr_json", &scr_json),
        ("diag_json", &diag_json),
        ("det_json", &det_json),
        ("simp_json", &simp_json),
    ] {
        let _: serde_json::Value =
            serde_json::from_str(doc).unwrap_or_else(|e| panic!("{name} is not valid JSON: {e}"));
    }
}
