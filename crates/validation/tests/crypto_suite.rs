//! Tests for ETSI TS 119 322 XML (Annex A) and JSON (Annex B) machine-readable
//! cryptographic suite catalogs (`dss-policy-crypto-xml` / `dss-policy-crypto-json`).

use firmica_signing::{DigestAlgorithm, SignatureAlgorithm};
use firmica_validation::{
    parse_crypto_suite_json, parse_crypto_suite_xml, parse_iso8601_time, CryptoAlgorithmStatus,
    CryptoSuiteError, SuitabilityRecommendation,
};

const SAMPLE_SUITE_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<dssc:SecuritySuitabilityPolicy
    xmlns:dssc="urn:ietf:params:xml:ns:dssc"
    xmlns:etsi19322="http://uri.etsi.org/19322/v1.1.1#">
  <dssc:PolicyName>
    <dssc:Name>ETSI TS 119 312 PQC Catalogue</dssc:Name>
  </dssc:PolicyName>
  <dssc:Publisher>
    <dssc:Name>ETSI ESI</dssc:Name>
  </dssc:Publisher>
  <dssc:PolicyIssueDate>2026-01-01T00:00:00Z</dssc:PolicyIssueDate>
  <dssc:NextUpdate>2027-01-01T00:00:00Z</dssc:NextUpdate>

  <dssc:Algorithm>
    <dssc:AlgorithmIdentifier>
      <dssc:Name>SHA-256</dssc:Name>
      <dssc:ObjectIdentifier>2.16.840.1.101.3.4.2.1</dssc:ObjectIdentifier>
    </dssc:AlgorithmIdentifier>
    <dssc:Evaluation>
      <dssc:AlgorithmUsage>
        <dssc:Suitability><dssc:Recommendation>permitted</dssc:Recommendation></dssc:Suitability>
      </dssc:AlgorithmUsage>
    </dssc:Evaluation>
  </dssc:Algorithm>

  <dssc:Algorithm>
    <dssc:AlgorithmIdentifier>
      <dssc:Name>SHA-1</dssc:Name>
      <dssc:ObjectIdentifier>1.3.14.3.2.26</dssc:ObjectIdentifier>
    </dssc:AlgorithmIdentifier>
    <dssc:Evaluation>
      <dssc:Validity>
        <dssc:End>2012-08-01</dssc:End>
      </dssc:Validity>
      <dssc:AlgorithmUsage>
        <dssc:Suitability><dssc:Recommendation>legacy</dssc:Recommendation></dssc:Suitability>
      </dssc:AlgorithmUsage>
    </dssc:Evaluation>
  </dssc:Algorithm>

  <dssc:Algorithm>
    <dssc:AlgorithmIdentifier>
      <dssc:Name>ML-DSA-65</dssc:Name>
      <dssc:ObjectIdentifier>2.16.840.1.101.3.4.3.18</dssc:ObjectIdentifier>
    </dssc:AlgorithmIdentifier>
    <dssc:Evaluation>
      <dssc:AlgorithmUsage>
        <dssc:Suitability><dssc:Recommendation>permitted</dssc:Recommendation></dssc:Suitability>
      </dssc:AlgorithmUsage>
    </dssc:Evaluation>
  </dssc:Algorithm>

  <dssc:Algorithm>
    <dssc:AlgorithmIdentifier>
      <dssc:Name>RSA</dssc:Name>
      <dssc:Algorithm>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</dssc:Algorithm>
    </dssc:AlgorithmIdentifier>
    <dssc:Evaluation>
      <dssc:AlgorithmUsage>
        <dssc:Suitability><dssc:Recommendation>permitted</dssc:Recommendation></dssc:Suitability>
      </dssc:AlgorithmUsage>
      <etsi19322:MoreDetails>
        <etsi19322:Parameter>
          <etsi19322:KeyLength>3072</etsi19322:KeyLength>
        </etsi19322:Parameter>
      </etsi19322:MoreDetails>
    </dssc:Evaluation>
  </dssc:Algorithm>
</dssc:SecuritySuitabilityPolicy>"#;

const SAMPLE_SUITE_JSON: &str = r#"{
  "SecuritySuitabilityPolicy": {
    "PolicyName": { "Name": "ETSI TS 119 312 PQC Catalogue" },
    "Publisher": { "Name": "ETSI ESI" },
    "PolicyIssueDate": "2026-01-01T00:00:00Z",
    "NextUpdate": "2027-01-01T00:00:00Z",
    "Algorithm": [
      {
        "AlgorithmIdentifier": { "Name": "SHA-256", "ObjectIdentifier": "2.16.840.1.101.3.4.2.1" },
        "Evaluation": { "AlgorithmUsage": { "Suitability": { "Recommendation": "permitted" } } }
      },
      {
        "AlgorithmIdentifier": { "Name": "SHA-1", "ObjectIdentifier": "1.3.14.3.2.26" },
        "Evaluation": {
          "Validity": { "End": "2012-08-01" },
          "AlgorithmUsage": { "Suitability": { "Recommendation": "legacy" } }
        }
      },
      {
        "AlgorithmIdentifier": { "Name": "ML-DSA-65", "ObjectIdentifier": "2.16.840.1.101.3.4.3.18" },
        "Evaluation": { "AlgorithmUsage": { "Suitability": { "Recommendation": "permitted" } } }
      },
      {
        "AlgorithmIdentifier": { "Algorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" },
        "Evaluation": {
          "AlgorithmUsage": { "Suitability": { "Recommendation": "permitted" } },
          "MoreDetails": { "Parameter": { "KeyLength": 3072 } }
        }
      }
    ]
  }
}"#;

#[test]
fn xml_and_json_crypto_suites_produce_equivalent_policies() {
    let xml_cat = parse_crypto_suite_xml(SAMPLE_SUITE_XML.as_bytes()).unwrap();
    let json_cat = parse_crypto_suite_json(SAMPLE_SUITE_JSON.as_bytes()).unwrap();

    assert_eq!(
        xml_cat.policy_name.as_deref(),
        Some("ETSI TS 119 312 PQC Catalogue")
    );
    assert_eq!(json_cat.policy_name, xml_cat.policy_name);
    assert_eq!(xml_cat.publisher.as_deref(), Some("ETSI ESI"));
    assert_eq!(json_cat.publisher, xml_cat.publisher);
    assert_eq!(xml_cat.entries.len(), 4);
    assert_eq!(json_cat.entries.len(), 4);
    assert_eq!(
        xml_cat.entries[1].recommendation,
        SuitabilityRecommendation::Legacy
    );

    let t_2026 = parse_iso8601_time("2026-06-01T00:00:00Z").unwrap();
    let t_2011 = parse_iso8601_time("2011-06-01T00:00:00Z").unwrap();

    for policy in [xml_cat.to_crypto_policy(), json_cat.to_crypto_policy()] {
        assert_eq!(
            policy.check_digest_algorithm(DigestAlgorithm::Sha256, t_2026),
            CryptoAlgorithmStatus::Accepted
        );
        assert_eq!(
            policy.check_digest_algorithm(DigestAlgorithm::Sha1, t_2011),
            CryptoAlgorithmStatus::Accepted
        );
        assert!(matches!(
            policy.check_digest_algorithm(DigestAlgorithm::Sha1, t_2026),
            CryptoAlgorithmStatus::ExpiredAt { .. }
        ));
        assert!(matches!(
            policy.check_digest_algorithm(DigestAlgorithm::Sha512, t_2026),
            CryptoAlgorithmStatus::Rejected(_)
        ));
        assert_eq!(
            policy.check_signature_algorithm(SignatureAlgorithm::MlDsa65, None, t_2026),
            CryptoAlgorithmStatus::Accepted
        );
        assert!(matches!(
            policy.check_signature_algorithm(SignatureAlgorithm::SlhDsaSha2_128f, None, t_2026),
            CryptoAlgorithmStatus::Rejected(_)
        ));
        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(3072),
                t_2026
            ),
            CryptoAlgorithmStatus::Accepted
        );
        assert!(matches!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(2048),
                t_2026
            ),
            CryptoAlgorithmStatus::Rejected(_)
        ));
    }
}

#[test]
fn rejects_dtd_and_malformed_crypto_suites() {
    let dtd = b"<!DOCTYPE x [<!ENTITY a 'b'>]><SecuritySuitabilityPolicy/>";
    assert_eq!(
        parse_crypto_suite_xml(dtd),
        Err(CryptoSuiteError::InvalidFormat)
    );
    assert_eq!(
        parse_crypto_suite_xml(b"<WrongRoot/>"),
        Err(CryptoSuiteError::InvalidFormat)
    );
    assert_eq!(
        parse_crypto_suite_json(b"{}"),
        Err(CryptoSuiteError::InvalidFormat)
    );
    assert_eq!(
        parse_crypto_suite_json(b""),
        Err(CryptoSuiteError::InputTooLarge)
    );
}
