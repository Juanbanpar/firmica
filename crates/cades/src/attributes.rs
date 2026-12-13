use crate::{
    CadesError, CONTENT_TYPE, COUNTERSIGNATURE, DATA, ID_AT_TITLE, MESSAGE_DIGEST, SHA1, SHA256,
    SHA384, SHA512, SIGNER_ATTR_V2, SIGNER_LOCATION, SIGNING_CERTIFICATE_V2, SIGNING_TIME,
    SIG_POLICY_ID, SPQ_ETS_URI,
};
use cms::signed_data::{SignedAttributes, SignerInfo};
use der::{
    asn1::{
        GeneralizedTime, Ia5String, ObjectIdentifier, OctetString, SetOfVec, UtcTime, Utf8StringRef,
    },
    Any, Sequence,
};
use firmica_signing::{
    certificate_fingerprint,
    format::{
        is_valid_claimed_role, PolicyDigestAlgorithm, SignaturePolicy, SignatureProductionPlace,
        MAX_CLAIMED_ROLES,
    },
};
use std::time::SystemTime;
use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned, time::Time};

// RFC 5035 §4: SHA-256 is the DEFAULT and must be omitted in DER. issuerSerial
// is optional because SignerInfo identifies issuer/serial; ETSI §6.3(g) recommends
// omitting it.
#[derive(Sequence)]
struct EssCertIdV2 {
    cert_hash: OctetString,
}

#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
}

// RFC 5126 §5.8.1 / ETSI EN 319 122-1 §5.2.9: id-aa-ets-sigPolicyId.
#[derive(Sequence)]
struct OtherHashAlgAndValue {
    hash_algorithm: AlgorithmIdentifierOwned,
    hash_value: OctetString,
}

#[derive(Sequence)]
struct SigPolicyQualifierInfo {
    sig_policy_qualifier_id: ObjectIdentifier,
    sig_qualifier: Any,
}

#[derive(Sequence)]
struct SignaturePolicyId {
    sig_policy_id: ObjectIdentifier,
    sig_policy_hash: OtherHashAlgAndValue,
    sig_policy_qualifiers: Option<Vec<SigPolicyQualifierInfo>>,
}

// ETSI EN 319 122-1 §5.2.6.1: id-aa-ets-signerAttrV2 (0.4.0.19122.1.1) with claimedAttributes.
#[derive(Sequence)]
struct SignerAttributeV2 {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT")]
    claimed_attributes: Vec<Attribute>,
}

// ETSI EN 319 122-1 §5.2.5 / RFC 5126 §5.11.2: id-aa-ets-signerLocation (1.2.840.113549.1.9.16.2.17).
#[derive(Sequence)]
struct SignerLocation {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    country_name: Option<Any>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    locality_name: Option<Any>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    postal_address: Option<Vec<Any>>,
}

pub(super) fn signed_attributes(
    certificate: &[u8],
    content_digest: &[u8],
    signing_time: Option<SystemTime>,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
    production_place: Option<&SignatureProductionPlace>,
    include_content_type: bool,
) -> Result<SignedAttributes, CadesError> {
    let time = signing_time
        .map(|time| {
            let time =
                GeneralizedTime::from_system_time(time).map_err(|_| CadesError::InvalidTime)?;
            Ok::<_, CadesError>(if time.to_date_time().year() <= UtcTime::MAX_YEAR {
                Time::UtcTime(
                    UtcTime::from_date_time(time.to_date_time())
                        .map_err(|_| CadesError::InvalidTime)?,
                )
            } else {
                Time::GeneralTime(time)
            })
        })
        .transpose()?;
    let binding = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            cert_hash: OctetString::new(certificate_fingerprint(certificate).to_vec())?,
        }],
    };
    let mut attributes = Vec::with_capacity(6);
    if include_content_type {
        attributes.push(attribute(CONTENT_TYPE, Any::encode_from(&DATA)?)?);
    }
    attributes.push(attribute(
        MESSAGE_DIGEST,
        Any::encode_from(&OctetString::new(content_digest.to_vec())?)?,
    )?);
    attributes.push(attribute(
        SIGNING_CERTIFICATE_V2,
        Any::encode_from(&binding)?,
    )?);
    if let Some(time) = time {
        attributes.push(attribute(SIGNING_TIME, Any::encode_from(&time)?)?);
    }
    if let Some(policy) = policy {
        let encoded = encode_policy(policy)?;
        attributes.push(attribute(SIG_POLICY_ID, Any::encode_from(&encoded)?)?);
    }
    if !claimed_roles.is_empty() {
        let encoded = encode_claimed_roles(claimed_roles)?;
        attributes.push(attribute(SIGNER_ATTR_V2, Any::encode_from(&encoded)?)?);
    }
    if let Some(place) = production_place.filter(|p| !p.is_empty()) {
        let encoded = encode_signer_location(place)?;
        attributes.push(attribute(SIGNER_LOCATION, Any::encode_from(&encoded)?)?);
    }
    Ok(SignedAttributes::try_from(attributes)?)
}

pub(super) fn countersignature_attribute(
    signer_info: &SignerInfo,
) -> Result<Attribute, CadesError> {
    Ok(attribute(COUNTERSIGNATURE, Any::encode_from(signer_info)?)?)
}

fn encode_policy(policy: &SignaturePolicy) -> Result<SignaturePolicyId, CadesError> {
    if !policy.is_valid() {
        return Err(CadesError::InvalidPolicy);
    }
    let oid = policy
        .oid()
        .and_then(|value| ObjectIdentifier::new(value).ok())
        .ok_or(CadesError::InvalidPolicy)?;
    let hash_algorithm = match policy.hash_algorithm {
        PolicyDigestAlgorithm::Sha1 => AlgorithmIdentifierOwned {
            oid: SHA1,
            parameters: Some(Any::null()),
        },
        PolicyDigestAlgorithm::Sha256 => AlgorithmIdentifierOwned {
            oid: SHA256,
            parameters: None,
        },
        PolicyDigestAlgorithm::Sha384 => AlgorithmIdentifierOwned {
            oid: SHA384,
            parameters: None,
        },
        PolicyDigestAlgorithm::Sha512 => AlgorithmIdentifierOwned {
            oid: SHA512,
            parameters: None,
        },
    };
    let qualifiers = match policy.qualifier.as_deref() {
        Some(uri) => {
            let ia5 = Ia5String::new(uri).map_err(|_| CadesError::InvalidPolicy)?;
            Some(vec![SigPolicyQualifierInfo {
                sig_policy_qualifier_id: SPQ_ETS_URI,
                sig_qualifier: Any::encode_from(&ia5)?,
            }])
        }
        None => None,
    };
    Ok(SignaturePolicyId {
        sig_policy_id: oid,
        sig_policy_hash: OtherHashAlgAndValue {
            hash_algorithm,
            hash_value: OctetString::new(policy.hash.clone())?,
        },
        sig_policy_qualifiers: qualifiers,
    })
}

fn encode_claimed_roles(roles: &[String]) -> Result<SignerAttributeV2, CadesError> {
    if roles.len() > MAX_CLAIMED_ROLES || roles.iter().any(|r| !is_valid_claimed_role(r)) {
        return Err(CadesError::InvalidPolicy);
    }
    let mut claimed = Vec::with_capacity(roles.len());
    for role in roles {
        let value = Utf8StringRef::new(role.trim()).map_err(|_| CadesError::InvalidPolicy)?;
        claimed.push(attribute(ID_AT_TITLE, Any::encode_from(&value)?)?);
    }
    Ok(SignerAttributeV2 {
        claimed_attributes: claimed,
    })
}

fn encode_signer_location(place: &SignatureProductionPlace) -> Result<SignerLocation, CadesError> {
    if !place.is_valid() {
        return Err(CadesError::InvalidPolicy);
    }
    let encode_utf8 = |text: &str| -> Result<Any, CadesError> {
        let utf8 = Utf8StringRef::new(text.trim()).map_err(|_| CadesError::InvalidPolicy)?;
        Ok(Any::encode_from(&utf8)?)
    };
    let country_name = place
        .country_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(encode_utf8)
        .transpose()?;
    let locality_name = place
        .city
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(encode_utf8)
        .transpose()?;
    let mut postal_lines = Vec::new();
    for part in [
        place.state_or_province.as_deref(),
        place.postal_code.as_deref(),
    ] {
        if let Some(trimmed) = part.map(str::trim).filter(|s| !s.is_empty()) {
            postal_lines.push(encode_utf8(trimmed)?);
        }
    }
    Ok(SignerLocation {
        country_name,
        locality_name,
        postal_address: (!postal_lines.is_empty()).then_some(postal_lines),
    })
}

fn attribute(oid: ObjectIdentifier, value: Any) -> der::Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![value])?,
    })
}
