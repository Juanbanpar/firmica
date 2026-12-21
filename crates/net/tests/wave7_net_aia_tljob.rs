use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize, C14nMode};
use firmica_net::{
    build_ocsp_get_url, decode_aia_certificates, discover_lotl_pivot_urls, run_tl_validation_job,
    RevocationError, TlValidationJobConfig, TslDiskCache, TslFetchOptions, EU_LOTL_URL,
};
use firmica_validation::{
    format_iso8601_time, TrustAnchor, MRA_EQUIVALENCE_ENACTED, SERVICE_STATUS_GRANTED,
    SERVICE_TYPE_CA_QC, TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LOTL,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{extension::BasicConstraints, X509Builder, X509NameBuilder},
};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};
use url::Url;

fn build_cert(cn: &str, serial: u32, key: &PKey<Private>) -> (openssl::x509::X509, Vec<u8>) {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    b.sign(key, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    (cert, der)
}

fn sign_tsl(unsigned_xml: &str, cert_der: &[u8], key: &PKey<Private>) -> Vec<u8> {
    let root_c14n = canonicalize::<&str>(unsigned_xml, C14nMode::Exclusive, None, &[]).unwrap();
    let root_digest = B64.encode(Sha256::digest(&root_c14n));
    let si = format!(
        r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{root_digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#
    );
    let si_c14n = canonicalize::<&str>(&si, C14nMode::Exclusive, None, &[]).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(&si_c14n).unwrap();
    let sig_val = B64.encode(signer.sign_to_vec().unwrap());
    let sig_block = format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{si}<ds:SignatureValue>{sig_val}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"#,
        cert = B64.encode(cert_der)
    );
    unsigned_xml
        .replace(
            "</TrustServiceStatusList>",
            &format!("{sig_block}</TrustServiceStatusList>"),
        )
        .into_bytes()
}

#[test]
fn decodes_aia_der_pem_and_pkcs7_and_builds_ocsp_get_url() {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (c1, der1) = build_cert("AIA CA 1", 1, &key);
    let (c2, der2) = build_cert("AIA CA 2", 2, &key);

    // 1. Raw DER cert.
    assert_eq!(decode_aia_certificates(&der1).unwrap(), vec![der1.clone()]);

    // 2. PEM bundle with 2 certs.
    let mut pem = c1.to_pem().unwrap();
    pem.extend_from_slice(&c2.to_pem().unwrap());
    assert_eq!(
        decode_aia_certificates(&pem).unwrap(),
        vec![der1.clone(), der2.clone()]
    );

    // 3. PKCS#7 certs-only `.p7c` DER bundle.
    // Construct valid DER ContentInfo { id-signedData, [0] SignedData { v1, SET{}, ContentInfo{id-data}, [0] certs, SET{} } }.
    let p7c_der = build_p7c(&[&der1, &der2]);
    assert_eq!(
        decode_aia_certificates(&p7c_der).unwrap(),
        vec![der1.clone(), der2.clone()]
    );

    // 4. OCSP HTTP GET URL encoding + 255-byte bound.
    let base = Url::parse("http://ocsp.example.org/responder").unwrap();
    let get_url = build_ocsp_get_url(&base, b"\x30\x05\x02\x01\x01\x05\x00").unwrap();
    assert!(get_url
        .as_str()
        .starts_with("http://ocsp.example.org/responder/"));
    assert!(!get_url.as_str().contains('+'));
    assert_eq!(
        build_ocsp_get_url(&base, &[0u8; 300]),
        Err(RevocationError::RequestTooLarge)
    );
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

fn build_p7c(certs: &[&[u8]]) -> Vec<u8> {
    let signed_data_oid = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
    ];
    let data_oid = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];
    let version = [0x02, 0x01, 0x01];
    let empty_set = [0x31, 0x00];
    let eci = wrap_tlv(0x30, &data_oid);
    let certs_joined: Vec<u8> = certs.iter().flat_map(|c| c.iter().copied()).collect();
    let certs_tagged = wrap_tlv(0xA0, &certs_joined);
    let sd = wrap_tlv(
        0x30,
        &[
            &version[..],
            &empty_set[..],
            &eci,
            &certs_tagged,
            &empty_set[..],
        ]
        .concat(),
    );
    wrap_tlv(0x30, &[&signed_data_oid[..], &wrap_tlv(0xA0, &sd)].concat())
}

#[tokio::test]
async fn tl_validation_job_syncs_multiple_territories_discovers_pivots_and_applies_mra() {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (_, signer_der) = build_cert("LOTL & TSL Signer", 1, &key);
    let (_, es_ca_der) = build_cert("ES Qualified CA", 2, &key);
    let (_, tc_ca_der) = build_cert("TC MRA CA", 3, &key);
    let signer_anchor = TrustAnchor::from_der(signer_der.clone()).unwrap();

    let now = SystemTime::now() + Duration::from_secs(60);
    let future = format_iso8601_time(now + Duration::from_secs(86_400 * 7));
    let lotl_url = Url::parse(EU_LOTL_URL).unwrap();
    let es_url = Url::parse("https://sede.example.es/tsl.xml").unwrap();
    let tc_url = Url::parse("https://tc.example.org/tsl.xml").unwrap();

    let lotl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" xmlns:mra="http://ec.europa.eu/tools/lotl/mra#">
  <SchemeInformation>
    <TSLSequenceNumber>370</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_LOTL}</TSLType>
    <SchemeInformationURI><URI xml:lang="en">https://ec.europa.eu/tools/lotl/pivot-365.xml</URI></SchemeInformationURI>
    <SchemeTerritory>EU</SchemeTerritory>
    <NextUpdate><dateTime>{future}</dateTime></NextUpdate>
    <PointersToOtherTSL>
      <OtherTSLPointer>
        <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>
          <X509Certificate>{signer}</X509Certificate>
        </DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
        <TSLLocation>{es_url}</TSLLocation>
        <AdditionalInformation>
          <OtherInformation><SchemeTerritory>ES</SchemeTerritory></OtherInformation>
          <OtherInformation><TSLType>{TSL_TYPE_EU_GENERIC}</TSLType></OtherInformation>
        </AdditionalInformation>
      </OtherTSLPointer>
      <OtherTSLPointer>
        <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>
          <X509Certificate>{signer}</X509Certificate>
        </DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
        <TSLLocation>{tc_url}</TSLLocation>
        <AdditionalInformation>
          <OtherInformation><SchemeTerritory>TC</SchemeTerritory></OtherInformation>
          <OtherInformation>
            <mra:MutualRecognitionAgreementInformation>
              <mra:TrustServiceEquivalenceInformation>
                <mra:TrustServiceEquivalenceStatus>{MRA_EQUIVALENCE_ENACTED}</mra:TrustServiceEquivalenceStatus>
                <mra:TrustServiceTSLTypeEquivalence>
                  <mra:TrustServiceTSLTypePointingParty><ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier></mra:TrustServiceTSLTypePointingParty>
                  <mra:TrustServiceTSLTypePointedParty><ServiceTypeIdentifier>https://tc.example.org/ca-qc</ServiceTypeIdentifier></mra:TrustServiceTSLTypePointedParty>
                </mra:TrustServiceTSLTypeEquivalence>
                <mra:TrustServiceTSLStatusEquivalence>
                  <mra:TrustServiceStatusPointingParty><ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus></mra:TrustServiceStatusPointingParty>
                  <mra:TrustServiceStatusPointedParty><ServiceStatus>https://tc.example.org/granted</ServiceStatus></mra:TrustServiceStatusPointedParty>
                </mra:TrustServiceTSLStatusEquivalence>
              </mra:TrustServiceEquivalenceInformation>
            </mra:MutualRecognitionAgreementInformation>
          </OtherInformation>
        </AdditionalInformation>
      </OtherTSLPointer>
    </PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#,
        signer = B64.encode(&signer_der)
    );
    let es_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation><TSLSequenceNumber>90</TSLSequenceNumber><SchemeTerritory>ES</SchemeTerritory><NextUpdate><dateTime>{future}</dateTime></NextUpdate></SchemeInformation>
  <TrustServiceProviderList><TrustServiceProvider><TSPServices><TSPService><ServiceInformation>
    <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
    <ServiceDigitalIdentity><DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId></ServiceDigitalIdentity>
    <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
  </ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList>
</TrustServiceStatusList>"#,
        ca = B64.encode(&es_ca_der)
    );
    let tc_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation><TSLSequenceNumber>12</TSLSequenceNumber><SchemeTerritory>TC</SchemeTerritory><NextUpdate><dateTime>{future}</dateTime></NextUpdate></SchemeInformation>
  <TrustServiceProviderList><TrustServiceProvider><TSPServices><TSPService><ServiceInformation>
    <ServiceTypeIdentifier>https://tc.example.org/ca-qc</ServiceTypeIdentifier>
    <ServiceDigitalIdentity><DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId></ServiceDigitalIdentity>
    <ServiceStatus>https://tc.example.org/granted</ServiceStatus>
  </ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList>
</TrustServiceStatusList>"#,
        ca = B64.encode(&tc_ca_der)
    );

    let tmp = tempfile::tempdir().unwrap();
    let cache = TslDiskCache::new(tmp.path().join("job-cache"));
    cache
        .store(&lotl_url, &sign_tsl(&lotl_xml, &signer_der, &key))
        .unwrap();
    cache
        .store(&es_url, &sign_tsl(&es_xml, &signer_der, &key))
        .unwrap();
    cache
        .store(&tc_url, &sign_tsl(&tc_xml, &signer_der, &key))
        .unwrap();

    let summary = run_tl_validation_job(&TlValidationJobConfig {
        lotl_url,
        lotl_signers: vec![signer_anchor],
        pivot_urls: Vec::new(),
        territories: Vec::new(), // auto-select all EUgeneric + MRA pointers!
        max_concurrency: 4,
        validation_time: now,
        fetch_options: TslFetchOptions::default(),
        cache: Some(cache),
    })
    .await;

    assert!(summary.lotl.verified);
    assert_eq!(summary.lotl.sequence_number, Some(370));
    assert_eq!(summary.lotl.discovered_pivot_urls.len(), 1);
    assert_eq!(
        discover_lotl_pivot_urls(summary.lotl.summary.as_ref().unwrap()).len(),
        1
    );
    assert_eq!(summary.trusted_lists.len(), 2);
    assert_eq!(summary.verified_trusted_lists().len(), 2);

    let tc_info = summary
        .trusted_lists
        .iter()
        .find(|t| t.territory == "TC")
        .unwrap();
    assert!(tc_info.verified);
    assert!(tc_info.from_cache);
    assert!(tc_info.has_mra);
    assert_eq!(tc_info.anchor_count, 1);
}
