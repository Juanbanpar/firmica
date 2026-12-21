#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use base64::Engine;
use desktop::cli::{
    execute_sign_with_worker, verify_certificate_cli, verify_document, CliError, CliFormat,
    CliValidationModel, CliVerifyStatus, SignArgs, VerifyArgs, VerifyCertArgs,
};
use firmica_core::signing::SigningReview;
use firmica_core::verification::ValidationIndication;
use firmica_signing::{
    format::{
        AsicContainerKind, AsicSignatureFormat, ContentMode, Format, JadesSerialization,
        PdfOptions, XmlMode,
    },
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    sign::Signer,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509NameBuilder, X509,
    },
};
use std::{fs, path::PathBuf};

const PDF: &[u8] = include_bytes!("../../../tests/fixtures/documents/document.pdf");

struct TestIdentity {
    pkey: PKey<Private>,
    leaf: X509,
    ca: X509,
    identity: CertificateIdentity,
    caps: Vec<SigningCapability>,
}

impl TestIdentity {
    fn generate(ca_cn: &str, signer_cn: &str) -> Self {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let ca_pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut ca_name = X509NameBuilder::new().unwrap();
        ca_name.append_entry_by_nid(Nid::COMMONNAME, ca_cn).unwrap();
        let ca_name = ca_name.build();

        let mut ca = X509Builder::new().unwrap();
        ca.set_version(2).unwrap();
        ca.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        ca.set_subject_name(&ca_name).unwrap();
        ca.set_issuer_name(&ca_name).unwrap();
        ca.set_pubkey(&ca_pkey).unwrap();
        ca.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        ca.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        ca.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        ca.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
        let ski = SubjectKeyIdentifier::new()
            .build(&ca.x509v3_context(None, None))
            .unwrap();
        ca.append_extension(ski).unwrap();
        ca.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
        let ca = ca.build();

        let leaf_pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut leaf_name = X509NameBuilder::new().unwrap();
        leaf_name
            .append_entry_by_nid(Nid::COMMONNAME, signer_cn)
            .unwrap();
        let leaf_name = leaf_name.build();

        let mut leaf = X509Builder::new().unwrap();
        leaf.set_version(2).unwrap();
        leaf.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        leaf.set_subject_name(&leaf_name).unwrap();
        leaf.set_issuer_name(ca.subject_name()).unwrap();
        leaf.set_pubkey(&leaf_pkey).unwrap();
        leaf.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        leaf.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        leaf.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        leaf.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .non_repudiation()
                .build()
                .unwrap(),
        )
        .unwrap();
        leaf.append_extension(
            ExtendedKeyUsage::new()
                .other("1.3.6.1.5.5.7.3.36")
                .build()
                .unwrap(),
        )
        .unwrap();
        leaf.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
        let leaf = leaf.build();

        let identity = CertificateIdentity {
            certificate_der: leaf.to_der().unwrap(),
            additional_certificates: vec![ca.to_der().unwrap()],
        };
        let caps = vec![SigningCapability {
            algorithm: SignatureAlgorithm::EcdsaP256Sha256,
            input: InputKind::Message,
        }];
        Self {
            pkey: leaf_pkey,
            leaf,
            ca,
            identity,
            caps,
        }
    }

    fn sign_bytes(&mut self, name: &str, data: &[u8], format: Format) -> Vec<u8> {
        SigningReview::prepare(
            name.into(),
            data.to_vec(),
            self.identity(),
            self.capabilities(),
            SignatureAlgorithm::EcdsaP256Sha256,
            format,
        )
        .unwrap()
        .approve()
        .sign(self)
        .unwrap()
    }

    fn pkcs12_bytes(&self, password: &str) -> Vec<u8> {
        let mut chain = openssl::stack::Stack::new().unwrap();
        chain.push(self.ca.clone()).unwrap();
        Pkcs12::builder()
            .name("cli-signer")
            .pkey(&self.pkey)
            .cert(&self.leaf)
            .ca(chain)
            .build2(password)
            .unwrap()
            .to_der()
            .unwrap()
    }
}

impl SigningKey for TestIdentity {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }
    fn capabilities(&self) -> &[SigningCapability] {
        &self.caps
    }
    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        let SigningInput::Message(msg) = input else {
            return Err(SigningError::UnsupportedOperation);
        };
        let mut signer = Signer::new(MessageDigest::sha256(), &self.pkey)
            .map_err(|_| SigningError::BackendFailure)?;
        signer
            .update(msg)
            .map_err(|_| SigningError::BackendFailure)?;
        let value = signer
            .sign_to_vec()
            .map_err(|_| SigningError::BackendFailure)?;
        Ok(Signature { algorithm, value })
    }
}

fn base_verify_args(input: PathBuf) -> VerifyArgs {
    VerifyArgs {
        input,
        original: None,
        evidence_records: Vec::new(),
        trust_anchors: Vec::new(),
        tsl: Vec::new(),
        tsl_signers: Vec::new(),
        check_revocation: false,
        aia_fetch: false,
        validation_model: None,
        json: false,
        report_xml: None,
        report_json: None,
        report_diagnostic: None,
        report_detailed: None,
        report_simple: None,
        sign_report: false,
        report_pkcs12: None,
        report_password_env: None,
        report_empty_password: false,
        policy: None,
        lotl_cache: None,
        lotl_signers: Vec::new(),
        lotl_pivots: Vec::new(),
        lotl_url: None,
        tsl_territory: None,
        sync_lotl: false,
    }
}

fn minimal_tsl_xml(ca_der: &[u8], provider_name: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(ca_der);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>1</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation>
        <TSPName><Name xml:lang="en">{provider_name}</Name></TSPName>
      </TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Qualified CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{b64}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#
    )
}

#[test]
fn cli_verify_handles_unsigned_detached_formats_tsl_trust_and_failures() {
    let dir = tempfile::tempdir().unwrap();
    let mut id = TestIdentity::generate("CLI Test Root CA", "CLI Signer");
    let other = TestIdentity::generate("Unrelated Root CA", "Other Signer");

    // 1. Unsigned PDF -> Unsigned
    let unsigned_pdf = dir.path().join("unsigned.pdf");
    fs::write(&unsigned_pdf, PDF).unwrap();
    let (status, _) = verify_document(&base_verify_args(unsigned_pdf)).unwrap();
    assert_eq!(status, CliVerifyStatus::Unsigned);

    // 2. Signed PAdES, ASiC-S, ASiC-E, JAdES -> Valid
    let signed_pades = id.sign_bytes("doc.pdf", PDF, Format::Pades(PdfOptions::default()));
    let pades_path = dir.path().join("signed.pdf");
    fs::write(&pades_path, &signed_pades).unwrap();

    for (name, bytes) in [
        ("signed.pdf", signed_pades.clone()),
        (
            "signed.asics",
            id.sign_bytes(
                "doc.txt",
                b"hello",
                Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades),
            ),
        ),
        (
            "signed.asice",
            id.sign_bytes(
                "doc.txt",
                b"hello",
                Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades),
            ),
        ),
        (
            "signed.json",
            id.sign_bytes(
                "doc.txt",
                b"hello",
                Format::jades(JadesSerialization::FlattenedJson),
            ),
        ),
        (
            "signed.xml",
            id.sign_bytes("doc.xml", b"<doc/>", Format::xades(XmlMode::Enveloped)),
        ),
    ] {
        let p = dir.path().join(name);
        fs::write(&p, bytes).unwrap();
        let (st, json_text) = verify_document(&VerifyArgs {
            json: true,
            ..base_verify_args(p)
        })
        .unwrap();
        assert_eq!(st, CliVerifyStatus::Valid, "format fixture {name}");
        let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        assert_eq!(parsed["status"], "valid");
        assert_eq!(parsed["signatures"][0]["integrity"], "valid");
        assert!(parsed["signatures"][0]["etsi_indication"].is_string());
        assert!(parsed["signatures"][0]["best_signature_time_utc"].is_string());
    }

    // 3. Detached CAdES requires --original, then verifies Valid with it.
    let orig_path = dir.path().join("payload.bin");
    fs::write(&orig_path, b"detached payload").unwrap();
    let detached = id.sign_bytes(
        "payload.bin",
        b"detached payload",
        Format::cades(ContentMode::Detached),
    );
    let detached_path = dir.path().join("payload.csig");
    fs::write(&detached_path, &detached).unwrap();

    let (st_missing, _) = verify_document(&base_verify_args(detached_path.clone())).unwrap();
    assert_eq!(st_missing, CliVerifyStatus::NeedsOriginal);

    let (st_paired, _) = verify_document(&VerifyArgs {
        original: Some(orig_path),
        ..base_verify_args(detached_path)
    })
    .unwrap();
    assert_eq!(st_paired, CliVerifyStatus::Valid);

    // 4. Trust anchors (PEM) & eIDAS TSL XML distinguish trusted vs untrusted roots.
    let ca_pem_path = dir.path().join("ca.pem");
    fs::write(&ca_pem_path, id.ca.to_pem().unwrap()).unwrap();
    let other_pem_path = dir.path().join("other.pem");
    fs::write(&other_pem_path, other.ca.to_pem().unwrap()).unwrap();
    let tsl_path = dir.path().join("es-tsl.xml");
    fs::write(
        &tsl_path,
        minimal_tsl_xml(&id.ca.to_der().unwrap(), "Synthetic Spanish QTSP"),
    )
    .unwrap();

    let (st_trusted, json_tsl) = verify_document(&VerifyArgs {
        tsl: vec![tsl_path],
        json: true,
        ..base_verify_args(pades_path.clone())
    })
    .unwrap();
    assert_eq!(st_trusted, CliVerifyStatus::Valid);
    let parsed: serde_json::Value = serde_json::from_str(&json_tsl).unwrap();
    assert_eq!(parsed["signatures"][0]["qualified_trust"], "granted_ca_qc");
    assert!(parsed["signatures"][0]["chain_status"]
        .as_str()
        .unwrap()
        .starts_with("trusted"));

    let (st_untrusted, _) = verify_document(&VerifyArgs {
        trust_anchors: vec![other_pem_path],
        ..base_verify_args(pades_path.clone())
    })
    .unwrap();
    assert_eq!(st_untrusted, CliVerifyStatus::Untrusted);

    // 5. --check-revocation without anchors fails closed.
    let err = verify_document(&VerifyArgs {
        check_revocation: true,
        ..base_verify_args(pades_path)
    })
    .unwrap_err();
    assert!(matches!(err, CliError::RevocationRequiresAnchors));
}

#[test]
fn cli_verify_exports_etsi_reports_and_enforces_signed_tsl() {
    let dir = tempfile::tempdir().unwrap();
    let mut id = TestIdentity::generate("ETSI CLI Root CA", "ETSI CLI Signer");
    let mut tsl_signer = TestIdentity::generate("TSL Operator CA", "TSL Operator Leaf");

    let signed_pades = id.sign_bytes("doc.pdf", PDF, Format::Pades(PdfOptions::default()));
    let pades_path = dir.path().join("signed.pdf");
    fs::write(&pades_path, &signed_pades).unwrap();

    // Sign a TSL XML with tsl_signer using enveloped XAdES (same XMLDSig structure as EU TSLs).
    let unsigned_tsl = minimal_tsl_xml(&id.ca.to_der().unwrap(), "Signed Synthetic QTSP");
    let signed_tsl = tsl_signer.sign_bytes(
        "es-tsl.xml",
        unsigned_tsl.as_bytes(),
        Format::xades(XmlMode::Enveloped),
    );
    let signed_tsl_path = dir.path().join("signed-tsl.xml");
    fs::write(&signed_tsl_path, &signed_tsl).unwrap();

    let tsl_signer_pem = dir.path().join("tsl-signer.pem");
    fs::write(&tsl_signer_pem, tsl_signer.leaf.to_pem().unwrap()).unwrap();
    let wrong_signer_pem = dir.path().join("wrong-signer.pem");
    fs::write(&wrong_signer_pem, id.ca.to_pem().unwrap()).unwrap();

    let report_xml_path = dir.path().join("etsi-report.xml");
    let report_json_path = dir.path().join("etsi-report.json");

    // Valid TSL signature + ETSI XML/JSON report export succeeds.
    let (status, text) = verify_document(&VerifyArgs {
        tsl: vec![signed_tsl_path.clone()],
        tsl_signers: vec![tsl_signer_pem.clone()],
        report_xml: Some(report_xml_path.clone()),
        report_json: Some(report_json_path.clone()),
        ..base_verify_args(pades_path.clone())
    })
    .unwrap();
    assert_eq!(status, CliVerifyStatus::Valid);
    assert!(text.contains("ETSI EN 319 102-1:"));
    assert!(text.contains("Best Signature Time:"));

    let xml_report = fs::read_to_string(&report_xml_path).unwrap();
    assert!(xml_report.contains("http://uri.etsi.org/19102/v1.4.1#"));
    assert!(xml_report.contains("<vr:ValidationReport"));

    let json_report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_json_path).unwrap()).unwrap();
    assert!(json_report["signatures"].as_array().unwrap().len() == 1);

    // Refuses to overwrite existing report file.
    let err = verify_document(&VerifyArgs {
        tsl: vec![signed_tsl_path.clone()],
        tsl_signers: vec![tsl_signer_pem],
        report_xml: Some(report_xml_path),
        ..base_verify_args(pades_path.clone())
    })
    .unwrap_err();
    assert!(matches!(err, CliError::ReportSave(_)));

    // Wrong --tsl-signer fails closed.
    let err = verify_document(&VerifyArgs {
        tsl: vec![signed_tsl_path],
        tsl_signers: vec![wrong_signer_pem],
        ..base_verify_args(pades_path.clone())
    })
    .unwrap_err();
    assert!(matches!(err, CliError::InvalidTrustAnchor));

    // --policy XML with RevocationDataAvailable Level="IGNORE" elevates trusted offline PAdES to TOTAL_PASSED.
    let ca_pem = dir.path().join("etsi-ca.pem");
    fs::write(&ca_pem, id.ca.to_pem().unwrap()).unwrap();
    let relaxed_policy_path = dir.path().join("relaxed-policy.xml");
    fs::write(
        &relaxed_policy_path,
        br#"<ConstraintsParameters Name="Offline Relaxed" xmlns="http://dss.esig.europa.eu/validation/policy">
  <SignatureConstraints>
    <BasicSignatureConstraints>
      <SigningCertificate>
        <RevocationDataAvailable Level="IGNORE" />
      </SigningCertificate>
    </BasicSignatureConstraints>
  </SignatureConstraints>
</ConstraintsParameters>"#,
    )
    .unwrap();
    let (st_relaxed, json_relaxed) = verify_document(&VerifyArgs {
        trust_anchors: vec![ca_pem.clone()],
        json: true,
        policy: Some(relaxed_policy_path),
        ..base_verify_args(pades_path.clone())
    })
    .unwrap();
    assert_eq!(st_relaxed, CliVerifyStatus::Valid);
    let parsed_relaxed: serde_json::Value = serde_json::from_str(&json_relaxed).unwrap();
    assert_eq!(
        parsed_relaxed["signatures"][0]["etsi_indication"],
        "TOTAL_PASSED"
    );

    // --policy XML requiring an unmatched signature policy OID produces POLICY_PROCESSING_ERROR.
    let strict_policy_path = dir.path().join("strict-policy.xml");
    fs::write(
        &strict_policy_path,
        br#"<ConstraintsParameters Name="AGE Required" xmlns="http://dss.esig.europa.eu/validation/policy">
  <SignatureConstraints>
    <AcceptablePolicies Level="FAIL">
      <Id>urn:oid:2.16.724.1.3.1.1.2.1.9</Id>
    </AcceptablePolicies>
    <BasicSignatureConstraints>
      <SigningCertificate>
        <RevocationDataAvailable Level="IGNORE" />
      </SigningCertificate>
    </BasicSignatureConstraints>
  </SignatureConstraints>
</ConstraintsParameters>"#,
    )
    .unwrap();
    let (st_strict, json_strict) = verify_document(&VerifyArgs {
        trust_anchors: vec![ca_pem],
        json: true,
        policy: Some(strict_policy_path),
        ..base_verify_args(pades_path)
    })
    .unwrap();
    assert_eq!(st_strict, CliVerifyStatus::Invalid);
    let parsed_strict: serde_json::Value = serde_json::from_str(&json_strict).unwrap();
    assert_eq!(
        parsed_strict["signatures"][0]["etsi_sub_indication"],
        "POLICY_PROCESSING_ERROR"
    );
}

#[test]
fn cli_verify_resolves_lotl_cache_with_oj_pivot_rotation() {
    use firmica_transport::tsl::{validate_tsl_url, TslDiskCache, EU_LOTL_URL};

    let dir = tempfile::tempdir().unwrap();
    let mut id = TestIdentity::generate("LOTL QTSP Root CA", "LOTL Signer");
    let mut oj_1 = TestIdentity::generate("OJ Root 1", "EU LOTL Signer 1");
    let mut oj_2 = TestIdentity::generate("OJ Root 2", "EU LOTL Signer 2");
    let mut es_op = TestIdentity::generate("ES TSL Root", "ES TSL Operator");

    let signed_pades = id.sign_bytes("doc.pdf", PDF, Format::Pades(PdfOptions::default()));
    let pades_path = dir.path().join("signed.pdf");
    fs::write(&pades_path, &signed_pades).unwrap();

    let oj_2_b64 = base64::engine::general_purpose::STANDARD.encode(oj_2.leaf.to_der().unwrap());
    let es_op_b64 = base64::engine::general_purpose::STANDARD.encode(es_op.leaf.to_der().unwrap());
    let ms_url = "https://sede.example.es/tsl-es.xml";

    // Pivot LOTL (expired NextUpdate OK for historical pivot) signed by oj_1, rotating EU LOTL signer to oj_2.
    let pivot_unsigned = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>10</TSLSequenceNumber>
    <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists</TSLType>
    <SchemeTerritory>EU</SchemeTerritory>
    <NextUpdate><dateTime>2020-01-01T00:00:00Z</dateTime></NextUpdate>
    <PointersToOtherTSL>
      <OtherTSLPointer>
        <ServiceDigitalIdentities>
          <ServiceDigitalIdentity>
            <DigitalId><X509Certificate>{oj_2_b64}</X509Certificate></DigitalId>
          </ServiceDigitalIdentity>
        </ServiceDigitalIdentities>
        <TSLLocation>{EU_LOTL_URL}</TSLLocation>
        <AdditionalInformation>
          <OtherInformation>
            <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists</TSLType>
          </OtherInformation>
          <OtherInformation>
            <SchemeTerritory>EU</SchemeTerritory>
          </OtherInformation>
        </AdditionalInformation>
      </OtherTSLPointer>
    </PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#
    );
    let pivot_signed = oj_1.sign_bytes(
        "pivot.xml",
        pivot_unsigned.as_bytes(),
        Format::xades(XmlMode::Enveloped),
    );
    let pivot_path = dir.path().join("pivot-1.xml");
    fs::write(&pivot_path, &pivot_signed).unwrap();

    // Current EU LOTL signed by rotated oj_2, pointing ES -> ms_url with signer es_op.
    let lotl_unsigned = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>11</TSLSequenceNumber>
    <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists</TSLType>
    <SchemeTerritory>EU</SchemeTerritory>
    <NextUpdate><dateTime>2099-01-01T00:00:00Z</dateTime></NextUpdate>
    <PointersToOtherTSL>
      <OtherTSLPointer>
        <ServiceDigitalIdentities>
          <ServiceDigitalIdentity>
            <DigitalId><X509Certificate>{es_op_b64}</X509Certificate></DigitalId>
          </ServiceDigitalIdentity>
        </ServiceDigitalIdentities>
        <TSLLocation>{ms_url}</TSLLocation>
        <AdditionalInformation>
          <OtherInformation>
            <TSLType>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric</TSLType>
          </OtherInformation>
          <OtherInformation>
            <SchemeTerritory>ES</SchemeTerritory>
          </OtherInformation>
        </AdditionalInformation>
      </OtherTSLPointer>
    </PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#
    );
    let lotl_signed = oj_2.sign_bytes(
        "eu-lotl.xml",
        lotl_unsigned.as_bytes(),
        Format::xades(XmlMode::Enveloped),
    );

    // Spanish Member State TSL signed by es_op, granting CA/QC to id.ca.
    let ms_unsigned = minimal_tsl_xml(&id.ca.to_der().unwrap(), "Spanish LOTL QTSP");
    let ms_signed = es_op.sign_bytes(
        "es-tsl.xml",
        ms_unsigned.as_bytes(),
        Format::xades(XmlMode::Enveloped),
    );

    let cache_dir = dir.path().join("tsl-cache");
    let cache = TslDiskCache::new(&cache_dir);
    cache
        .store(&validate_tsl_url(EU_LOTL_URL, false).unwrap(), &lotl_signed)
        .unwrap();
    cache
        .store(&validate_tsl_url(ms_url, false).unwrap(), &ms_signed)
        .unwrap();

    let oj_1_pem = dir.path().join("oj1.pem");
    fs::write(&oj_1_pem, oj_1.leaf.to_pem().unwrap()).unwrap();

    // Strictly offline (sync_lotl = false) resolution through OJ pivot + LOTL + ES TSL cache.
    let (status, json_out) = verify_document(&VerifyArgs {
        json: true,
        lotl_cache: Some(cache_dir.clone()),
        lotl_signers: vec![oj_1_pem.clone()],
        lotl_pivots: vec![pivot_path],
        tsl_territory: Some("ES".into()),
        sync_lotl: false,
        ..base_verify_args(pades_path.clone())
    })
    .unwrap();
    assert_eq!(status, CliVerifyStatus::Valid);
    let parsed: serde_json::Value = serde_json::from_str(&json_out).unwrap();
    assert_eq!(parsed["signatures"][0]["qualified_trust"], "granted_ca_qc");
    assert!(parsed["signatures"][0]["chain_status"]
        .as_str()
        .unwrap()
        .starts_with("trusted"));

    // Without --lotl-pivot, oj_1 cannot verify the rotated LOTL signed by oj_2 -> fails closed.
    let err = verify_document(&VerifyArgs {
        lotl_cache: Some(cache_dir.clone()),
        lotl_signers: vec![oj_1_pem.clone()],
        tsl_territory: Some("ES".into()),
        ..base_verify_args(pades_path.clone())
    })
    .unwrap_err();
    assert!(matches!(err, CliError::LotlFailed(_)));

    // Missing --lotl-signer fails closed.
    let err = verify_document(&VerifyArgs {
        lotl_cache: Some(cache_dir.clone()),
        tsl_territory: Some("ES".into()),
        ..base_verify_args(pades_path.clone())
    })
    .unwrap_err();
    assert!(matches!(err, CliError::LotlFailed(_)));

    // Invalid territory code fails closed.
    let err = verify_document(&VerifyArgs {
        lotl_cache: Some(cache_dir),
        lotl_signers: vec![oj_1_pem],
        tsl_territory: Some("SPAIN".into()),
        ..base_verify_args(pades_path)
    })
    .unwrap_err();
    assert!(matches!(err, CliError::LotlFailed(_)));
}

#[test]
fn cli_sign_fails_closed_without_password_or_with_invalid_tsa() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.bin");
    fs::write(&input, b"data").unwrap();
    let p12 = dir.path().join("id.p12");
    fs::write(&p12, b"unused").unwrap();

    let err = execute_sign_with_worker(
        SignArgs {
            input: input.clone(),
            output: dir.path().join("out.csig"),
            format: CliFormat::Auto,
            pkcs12: p12.clone(),
            password_env: None,
            password_stdin: false,
            empty_password: false,
            algorithm: None,
            tsa: None,
            certification_level: None,
            extra_files: Vec::new(),
        },
        &dir.path().join("worker"),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::MissingPasswordSource));

    let err = execute_sign_with_worker(
        SignArgs {
            input,
            output: dir.path().join("out2.csig"),
            format: CliFormat::Auto,
            pkcs12: p12,
            password_env: None,
            password_stdin: false,
            empty_password: true,
            algorithm: None,
            tsa: Some("http://127.0.0.1/tsa".into()),
            certification_level: None,
            extra_files: Vec::new(),
        },
        &dir.path().join("worker"),
    )
    .unwrap_err();
    assert!(matches!(err, CliError::InvalidTsaUrl));
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run against the built companion worker"]
fn cli_sign_uses_key_worker_publishes_privately_and_never_overwrites() {
    let worker = PathBuf::from(
        std::env::var_os("FIRMICA_TEST_WORKER").expect("FIRMICA_TEST_WORKER must be set"),
    );
    let dir = tempfile::tempdir().unwrap();
    let id = TestIdentity::generate("Worker CLI CA", "Worker CLI Signer");
    let p12_path = dir.path().join("signer.p12");
    fs::write(&p12_path, id.pkcs12_bytes("cli-test-secret")).unwrap();

    let env_var = "FIRMICA_CLI_TEST_P12_PASS";
    std::env::set_var(env_var, "cli-test-secret");

    let pdf_in = dir.path().join("doc.pdf");
    fs::write(&pdf_in, PDF).unwrap();
    let pdf_out = dir.path().join("doc-signed.pdf");

    let msg = execute_sign_with_worker(
        SignArgs {
            input: pdf_in.clone(),
            output: pdf_out.clone(),
            format: CliFormat::Auto,
            pkcs12: p12_path.clone(),
            password_env: Some(env_var.into()),
            password_stdin: false,
            empty_password: false,
            algorithm: Some("ecdsa_p256_sha256".into()),
            tsa: None,
            certification_level: None,
            extra_files: Vec::new(),
        },
        &worker,
    )
    .unwrap();
    assert!(msg.contains("PAdES"));
    assert!(!msg.contains("cli-test-secret"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&pdf_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Verify the signed PDF output with the CLI verifier + CA anchor.
    let ca_pem = dir.path().join("ca.pem");
    fs::write(&ca_pem, id.ca.to_pem().unwrap()).unwrap();
    let (status, _) = verify_document(&VerifyArgs {
        trust_anchors: vec![ca_pem],
        ..base_verify_args(pdf_out.clone())
    })
    .unwrap();
    assert_eq!(status, CliVerifyStatus::Valid);

    // Refuses to overwrite existing output file.
    let original_bytes = fs::read(&pdf_out).unwrap();
    let err = execute_sign_with_worker(
        SignArgs {
            input: pdf_in,
            output: pdf_out.clone(),
            format: CliFormat::Auto,
            pkcs12: p12_path.clone(),
            password_env: Some(env_var.into()),
            password_stdin: false,
            empty_password: false,
            algorithm: None,
            tsa: None,
            certification_level: None,
            extra_files: Vec::new(),
        },
        &worker,
    )
    .unwrap_err();
    assert!(err.to_string().contains("already exists"));
    assert_eq!(fs::read(&pdf_out).unwrap(), original_bytes);

    // Also test ASiC-S and JAdES via CLI sign.
    let txt_in = dir.path().join("note.txt");
    fs::write(&txt_in, b"headless cli signing test").unwrap();
    for (fmt, out_name) in [
        (CliFormat::Asics, "note.asics"),
        (CliFormat::Jades, "note.jades.json"),
    ] {
        let out_path = dir.path().join(out_name);
        execute_sign_with_worker(
            SignArgs {
                input: txt_in.clone(),
                output: out_path.clone(),
                format: fmt,
                pkcs12: p12_path.clone(),
                password_env: Some(env_var.into()),
                password_stdin: false,
                empty_password: false,
                algorithm: None,
                tsa: None,
                certification_level: None,
                extra_files: Vec::new(),
            },
            &worker,
        )
        .unwrap();
        let (st, _) = verify_document(&base_verify_args(out_path)).unwrap();
        assert_eq!(st, CliVerifyStatus::Valid);
    }

    std::env::remove_var(env_var);
}

#[test]
fn cli_verify_cert_dss_reports_and_validation_model() {
    let dir = tempfile::tempdir().unwrap();
    let mut id = TestIdentity::generate("Wave8 CLI Root CA", "Wave8 CLI Signer");

    let ca_pem = dir.path().join("ca.pem");
    let leaf_pem = dir.path().join("leaf.pem");
    fs::write(&ca_pem, id.ca.to_pem().unwrap()).unwrap();
    fs::write(&leaf_pem, id.leaf.to_pem().unwrap()).unwrap();

    // 1. Standalone `firmica verify-cert` + SimpleCertificateReport XML & JSON
    let scr_xml = dir.path().join("cert-report.xml");
    let (ind, text) = verify_certificate_cli(&VerifyCertArgs {
        input: leaf_pem.clone(),
        trust_anchors: vec![ca_pem.clone()],
        tsl: Vec::new(),
        tsl_signers: Vec::new(),
        extra_certs: Vec::new(),
        crls: Vec::new(),
        ocsps: Vec::new(),
        policy: None,
        validation_model: Some(CliValidationModel::Chain),
        aia_fetch: false,
        json: false,
        report_simple_cert: Some(scr_xml.clone()),
    })
    .unwrap();
    assert_eq!(ind, ValidationIndication::TotalPassed);
    assert!(text.contains("TOTAL_PASSED"));
    let scr_xml_content = fs::read_to_string(&scr_xml).unwrap();
    assert!(scr_xml_content.contains("<SimpleCertificateReport"));

    let scr_json = dir.path().join("cert-report.json");
    let (ind_j, json_out) = verify_certificate_cli(&VerifyCertArgs {
        input: leaf_pem,
        trust_anchors: vec![ca_pem.clone()],
        tsl: Vec::new(),
        tsl_signers: Vec::new(),
        extra_certs: Vec::new(),
        crls: Vec::new(),
        ocsps: Vec::new(),
        policy: None,
        validation_model: Some(CliValidationModel::Hybrid),
        aia_fetch: false,
        json: true,
        report_simple_cert: Some(scr_json.clone()),
    })
    .unwrap();
    assert_eq!(ind_j, ValidationIndication::TotalPassed);
    assert!(json_out.contains("\"TOTAL_PASSED\""));
    assert!(fs::read_to_string(&scr_json)
        .unwrap()
        .contains("\"TOTAL_PASSED\""));

    // 2. `firmica verify` exporting DiagnosticData XML, DetailedReport JSON, and SimpleReport XML
    let signed_cades = SigningReview::prepare(
        "wave8.txt".to_owned(),
        b"Wave 8 DSS reports CLI test".to_vec(),
        &id.identity,
        &id.caps,
        SignatureAlgorithm::EcdsaP256Sha256,
        Format::cades(ContentMode::Attached),
    )
    .unwrap()
    .approve()
    .sign(&mut id)
    .unwrap();
    let csig_path = dir.path().join("wave8.csig");
    fs::write(&csig_path, &signed_cades).unwrap();

    let diag_xml = dir.path().join("diagnostic.xml");
    let det_json = dir.path().join("detailed.json");
    let simp_xml = dir.path().join("simple.xml");
    let (status, _) = verify_document(&VerifyArgs {
        trust_anchors: vec![ca_pem],
        validation_model: Some(CliValidationModel::Chain),
        report_diagnostic: Some(diag_xml.clone()),
        report_detailed: Some(det_json.clone()),
        report_simple: Some(simp_xml.clone()),
        ..base_verify_args(csig_path)
    })
    .unwrap();
    assert_eq!(status, CliVerifyStatus::Valid);
    assert!(fs::read_to_string(&diag_xml)
        .unwrap()
        .contains("<DiagnosticData"));
    assert!(fs::read_to_string(&det_json)
        .unwrap()
        .contains("\"basicBuildingBlocks\""));
    assert!(fs::read_to_string(&simp_xml)
        .unwrap()
        .contains("<SimpleReport"));
}
