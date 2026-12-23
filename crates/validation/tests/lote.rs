//! Integration tests for ETSI TS 119 602 Lists of Trusted Entities (LoTE & LoLoTE),
//! JSON (JAdES/JWS) & XML (XAdES/XMLDSig) verification, ETSI TS 119 605 temporal matching,
//! and EU DSS 6.5.2 `XmlLoTEAnalysis` reporting.

use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use bergshamra_c14n::{canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use firmica_validation::{
    export_dss_lote_analysis_json, export_dss_lote_analysis_xml, match_trusted_entity_at_time,
    parse_iso8601_time, parse_lote, parse_lote_json, parse_lote_xml, parse_verified_lote,
    parse_verified_lote_with_policy, LoTEAnalysisRecord, LoTEError, LoTEFormat, LoTEServiceStatus,
    LoTEServiceType, LoTEType, LoTEVerificationPolicy, TrustAnchor, LOTE_SVC_STATUS_NOTIFIED,
    LOTE_SVC_STATUS_WITHDRAWN, LOTE_SVC_TYPE_PID_ISSUANCE, LOTE_SVC_TYPE_PUB_EAA_ISSUANCE,
    LOTE_TYPE_EU_PID_PROVIDERS, LOTE_TYPE_EU_PUB_EAA_PROVIDERS,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{X509Name, X509},
};
use serde_json::json;
use std::time::SystemTime;

fn make_rsa_signer(cn: &str) -> (PKey<Private>, Vec<u8>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(7).unwrap()).unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let der = cert.build().to_der().unwrap();
    (key, der)
}

fn sign_compact_jws(payload: &[u8], key: &PKey<Private>, cert_der: &[u8]) -> Vec<u8> {
    let header = json!({
        "alg": "RS256",
        "typ": "jose",
        "x5c": [B64_STD.encode(cert_der)],
        "x5t#S256": B64_URL.encode(firmica_signing::certificate_fingerprint(cert_der)),
    });
    let prot_b64 = B64_URL.encode(serde_json::to_vec(&header).unwrap());
    let payload_b64 = B64_URL.encode(payload);
    let signing_input = format!("{prot_b64}.{payload_b64}");
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(signing_input.as_bytes()).unwrap();
    let sig_b64 = B64_URL.encode(signer.sign_to_vec().unwrap());
    format!("{signing_input}.{sig_b64}").into_bytes()
}

fn sign_enveloped_xml_lote(unsigned_xml: &str, key: &PKey<Private>, cert_der: &[u8]) -> Vec<u8> {
    let xml_doc = XmlDocument::parse(unsigned_xml.to_owned()).unwrap();
    let uppsala = xml_doc.parse_doc().unwrap();
    let c14n_doc = canonicalize_doc::<&str>(&uppsala, C14nMode::Exclusive, None, &[]).unwrap();
    let digest_b64 = B64_STD.encode(firmica_signing::DigestAlgorithm::Sha256.digest(&c14n_doc));

    let signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/><ds:Reference URI=\"\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>{digest_b64}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
    );
    let si_doc = XmlDocument::parse(signed_info.clone()).unwrap();
    let si_u = si_doc.parse_doc().unwrap();
    let si_root =
        XmlDocument::find_elements(&si_u, "http://www.w3.org/2000/09/xmldsig#", "SignedInfo")[0];
    let si_nodes = NodeSet::tree_without_comments(si_root, &si_u);
    let c14n_si =
        canonicalize_doc::<&str>(&si_u, C14nMode::Exclusive, Some(&si_nodes), &[]).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(&c14n_si).unwrap();
    let sig_b64 = B64_STD.encode(signer.sign_to_vec().unwrap());
    let cert_b64 = B64_STD.encode(cert_der);

    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"
    );
    let close = "</ListOfTrustedEntities>";
    unsigned_xml
        .replace(close, &format!("{signature_xml}{close}"))
        .into_bytes()
}

#[test]
fn verifies_signed_json_lote_and_matches_service_history_intervals() {
    let (scheme_key, scheme_cert) = make_rsa_signer("EU PID LoTE Scheme Operator");
    let (_, pid_issuer_cert) = make_rsa_signer("ES National PID Issuer");
    let (_, other_cert) = make_rsa_signer("Untrusted Operator");

    let lote_payload = json!({
        "ListAndSchemeInformation": {
            "LoTEVersionIdentifier": "1",
            "LoTESequenceNumber": 42,
            "LoTEType": LOTE_TYPE_EU_PID_PROVIDERS,
            "SchemeTerritory": "ES",
            "SchemeOperatorName": [{"lang": "en", "value": "Ministry of Digital Transformation"}],
            "SchemeName": [{"lang": "en", "value": "Spanish PID Providers LoTE"}],
            "ListIssueDateTime": "2026-01-01T00:00:00Z",
            "NextUpdate": "2027-01-01T00:00:00Z"
        },
        "TrustedEntitiesList": [
            {
                "TrustedEntityInformation": {
                    "TEName": [{"lang": "en", "value": "FNMT PID Authority"}]
                },
                "TrustedEntityServices": [
                    {
                        "ServiceInformation": {
                            "ServiceName": [{"lang": "en", "value": "National PID Issuance"}],
                            "ServiceTypeIdentifier": LOTE_SVC_TYPE_PID_ISSUANCE,
                            "ServiceStatus": LOTE_SVC_STATUS_WITHDRAWN,
                            "StatusStartingTime": "2026-06-01T00:00:00Z",
                            "ServiceDigitalIdentity": {
                                "X509Certificates": [B64_STD.encode(&pid_issuer_cert)]
                            }
                        },
                        "ServiceHistory": [
                            {
                                "ServiceTypeIdentifier": LOTE_SVC_TYPE_PID_ISSUANCE,
                                "ServiceStatus": LOTE_SVC_STATUS_NOTIFIED,
                                "StatusStartingTime": "2025-01-01T00:00:00Z"
                            }
                        ]
                    }
                ]
            }
        ]
    });
    let payload_bytes = serde_json::to_vec(&lote_payload).unwrap();
    let signed_jws = sign_compact_jws(&payload_bytes, &scheme_key, &scheme_cert);

    // Unsigned JSON parse succeeds with signature_verified=false, while verified parse rejects unsigned.
    let unverified = parse_lote_json(&payload_bytes).unwrap();
    assert!(!unverified.signature_verified);
    assert_eq!(unverified.sequence_number, Some(42));
    assert_eq!(
        parse_verified_lote(
            &payload_bytes,
            &[TrustAnchor::from_der(scheme_cert.clone()).unwrap()],
            SystemTime::now()
        ),
        Err(LoTEError::Unsigned)
    );

    // Verified parse against trusted scheme operator succeeds.
    let anchor = TrustAnchor::from_der(scheme_cert.clone()).unwrap();
    let now = SystemTime::now();
    let verified = parse_verified_lote(&signed_jws, std::slice::from_ref(&anchor), now).unwrap();
    assert!(verified.signature_verified);
    assert_eq!(verified.format, LoTEFormat::Json);
    assert_eq!(verified.lote_type, Some(LoTEType::EuPidProviders));
    assert_eq!(verified.scheme_territory.as_deref(), Some("ES"));

    // Untrusted scheme operator anchor is rejected.
    let wrong_anchor = TrustAnchor::from_der(other_cert).unwrap();
    assert_eq!(
        parse_verified_lote(&signed_jws, &[wrong_anchor], now),
        Err(LoTEError::UntrustedSigner)
    );

    // Tampered JWS payload fails signature verification.
    let mut tampered = signed_jws.clone();
    let idx = tampered.len() - 3;
    tampered[idx] = if tampered[idx] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        parse_verified_lote(&tampered, std::slice::from_ref(&anchor), now),
        Err(LoTEError::InvalidSignature)
    );

    // Expired NextUpdate is rejected when enforce_next_update=true.
    let past_next_update = parse_iso8601_time("2027-06-01T00:00:00Z").unwrap();
    assert!(matches!(
        parse_verified_lote(&signed_jws, std::slice::from_ref(&anchor), past_next_update),
        Err(LoTEError::Expired)
    ));

    // ETSI TS 119 605 temporal matching: active before 2026-06-01, withdrawn on/after 2026-06-01.
    let before = parse_iso8601_time("2026-03-01T00:00:00Z").unwrap();
    let after = parse_iso8601_time("2026-09-01T00:00:00Z").unwrap();
    let m_before = match_trusted_entity_at_time(
        std::slice::from_ref(&pid_issuer_cert),
        std::slice::from_ref(&verified),
        before,
        true,
    )
    .unwrap();
    assert!(m_before.active_at_time);
    assert_eq!(m_before.service_type, LoTEServiceType::PidIssuance);
    assert!(matches!(m_before.status, LoTEServiceStatus::Active(_)));

    let m_after = match_trusted_entity_at_time(
        std::slice::from_ref(&pid_issuer_cert),
        std::slice::from_ref(&verified),
        after,
        true,
    )
    .unwrap();
    assert!(!m_after.active_at_time);
    assert!(matches!(m_after.status, LoTEServiceStatus::Inactive(_)));

    // Unverified LoTE is ignored when require_verified_lote=true.
    assert!(
        match_trusted_entity_at_time(&[pid_issuer_cert], &[unverified], before, true).is_none()
    );

    // DSS XmlLoTEAnalysis XML & JSON export.
    let rec = LoTEAnalysisRecord {
        id: "LOTE-ES-PID".into(),
        url: "https://lote.example.eu/es-pid.json".into(),
        summary: verified,
        validation_time: now,
    };
    let xml_report = export_dss_lote_analysis_xml(std::slice::from_ref(&rec));
    assert!(xml_report.contains("<LoTEAnalysis "));
    assert!(xml_report.contains("CountryCode=\"ES\""));
    assert!(xml_report.contains("<Indication>PASSED</Indication>"));
    let json_report = export_dss_lote_analysis_json(&[rec]);
    assert!(json_report.contains("\"countryCode\": \"ES\""));
    assert!(json_report.contains("\"signatureVerified\": true"));
}

#[test]
fn verifies_signed_xml_lote_and_lolote_pointers() {
    let (lolote_key, lolote_cert) = make_rsa_signer("EU Commission LoLoTE Operator");
    let (ms_key, ms_cert) = make_rsa_signer("ES PubEAA Operator");
    let (_, pubeaa_cert) = make_rsa_signer("Spanish Ministry Pub-EAA Issuer");

    let ms_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListOfTrustedEntities xmlns="http://uri.etsi.org/19602/v1#">
  <ListAndSchemeInformation>
    <LoTEVersionIdentifier>1</LoTEVersionIdentifier>
    <LoTESequenceNumber>9</LoTESequenceNumber>
    <LoTEType>{LOTE_TYPE_EU_PUB_EAA_PROVIDERS}</LoTEType>
    <SchemeTerritory>ES</SchemeTerritory>
    <SchemeOperatorName><Name xml:lang="en">Spain eID Authority</Name></SchemeOperatorName>
    <ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>
    <NextUpdate><dateTime>2027-01-01T00:00:00Z</dateTime></NextUpdate>
  </ListAndSchemeInformation>
  <TrustedEntitiesList>
    <TrustedEntity>
      <TrustedEntityInformation>
        <TEName><Name xml:lang="en">Spanish Tax Agency</Name></TEName>
      </TrustedEntityInformation>
      <TrustedEntityServices>
        <TrustedEntityService>
          <ServiceInformation>
            <ServiceName><Name xml:lang="en">Pub-EAA Issuance</Name></ServiceName>
            <ServiceTypeIdentifier>{LOTE_SVC_TYPE_PUB_EAA_ISSUANCE}</ServiceTypeIdentifier>
            <ServiceStatus>{LOTE_SVC_STATUS_NOTIFIED}</ServiceStatus>
            <StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime>
            <ServiceDigitalIdentity>
              <X509Certificate>{}</X509Certificate>
            </ServiceDigitalIdentity>
          </ServiceInformation>
        </TrustedEntityService>
      </TrustedEntityServices>
    </TrustedEntity>
  </TrustedEntitiesList>
</ListOfTrustedEntities>"#,
        B64_STD.encode(&pubeaa_cert)
    );
    let signed_ms_xml = sign_enveloped_xml_lote(&ms_xml, &ms_key, &ms_cert);

    // Build a JSON LoLoTE pointing to the Member State XML LoTE with its signing certificate.
    let lolote_payload = json!({
        "ListAndSchemeInformation": {
            "LoTEVersionIdentifier": "1",
            "LoTESequenceNumber": 3,
            "LoTEType": LOTE_TYPE_EU_PUB_EAA_PROVIDERS,
            "SchemeTerritory": "EU",
            "ListIssueDateTime": "2026-01-01T00:00:00Z",
            "NextUpdate": "2027-01-01T00:00:00Z",
            "PointersToOtherLoTE": [
                {
                    "LoTELocation": "https://lote.gob.es/pubeaa.xml",
                    "SchemeTerritory": "ES",
                    "LoTEType": LOTE_TYPE_EU_PUB_EAA_PROVIDERS,
                    "MimeType": "application/xml",
                    "ServiceDigitalIdentities": [
                        { "X509Certificates": [B64_STD.encode(&ms_cert)] }
                    ]
                }
            ]
        }
    });
    let signed_lolote = sign_compact_jws(
        &serde_json::to_vec(&lolote_payload).unwrap(),
        &lolote_key,
        &lolote_cert,
    );

    let now = SystemTime::now();
    let lolote = parse_verified_lote(
        &signed_lolote,
        &[TrustAnchor::from_der(lolote_cert).unwrap()],
        now,
    )
    .unwrap();
    assert!(lolote.is_lolote());
    assert_eq!(lolote.other_pointers.len(), 1);
    let es_ptr = &lolote.other_pointers[0];
    assert_eq!(es_ptr.scheme_territory.as_deref(), Some("ES"));

    // Verify the child XML LoTE using the signing certificate carried in the LoLoTE pointer!
    let es_signers = es_ptr.signer_trust_anchors();
    let policy = LoTEVerificationPolicy {
        expected_lote_type: Some(LoTEType::EuPubEaaProviders),
        ..Default::default()
    };
    let es_lote =
        parse_verified_lote_with_policy(&signed_ms_xml, &es_signers, now, &policy).unwrap();
    assert!(es_lote.signature_verified);
    assert_eq!(es_lote.format, LoTEFormat::Xml);
    assert_eq!(es_lote.trusted_entities.len(), 1);
    assert_eq!(es_lote.active_trust_anchors_at(now).len(), 1);

    // Auto-detect unsigned parse & DTD rejection.
    assert_eq!(parse_lote(&signed_ms_xml).unwrap().sequence_number, Some(9));
    let dtd = b"<!DOCTYPE x [<!ENTITY a 'b'>]><ListOfTrustedEntities/>";
    assert_eq!(parse_lote_xml(dtd), Err(LoTEError::Invalid));
}
