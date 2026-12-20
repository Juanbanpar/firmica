use crate::{
    encoding::CadesExtendedOptions, CadesError, CONTENT_TYPE, COUNTERSIGNATURE, DATA,
    ID_AA_ETS_COMMITMENT_TYPE, ID_AA_ETS_CONTENT_HINTS, ID_AA_ETS_CONTENT_IDENTIFIER,
    ID_AA_ETS_CONTENT_TIMESTAMP, ID_AA_ETS_MIME_TYPE, ID_AT_TITLE, MESSAGE_DIGEST, SHA1, SHA256,
    SHA384, SHA512, SIGNER_ATTR_V2, SIGNER_LOCATION, SIGNING_CERTIFICATE_V2, SIGNING_TIME,
    SIG_POLICY_ID, SPQ_ETS_DOC_SPEC, SPQ_ETS_UNOTICE, SPQ_ETS_URI,
};
use cms::signed_data::{SignedAttributes, SignerInfo};
use der::{
    asn1::{
        GeneralizedTime, Ia5String, ObjectIdentifier, OctetString, SetOfVec, UtcTime, Utf8StringRef,
    },
    Any, Decode, Sequence,
};
use firmica_signing::{
    format::{
        is_valid_claimed_role, is_valid_policy_text, CadesContentHints, CommitmentType,
        PolicyDigestAlgorithm, SignaturePolicy, SignatureProductionPlace, SpDocSpecification,
        SpUserNotice, MAX_CLAIMED_ROLES,
    },
    DigestAlgorithm,
};
use std::time::SystemTime;
use x509_cert::{
    attr::Attribute,
    ext::pkix::name::{GeneralName, GeneralNames},
    serial_number::SerialNumber,
    spki::AlgorithmIdentifierOwned,
    time::Time,
    Certificate,
};

// RFC 5035 §4: SHA-256 is the DEFAULT and must be omitted in DER.
#[derive(Sequence)]
struct IssuerSerial {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

#[derive(Sequence)]
struct EssCertIdV2 {
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    cert_hash: OctetString,
    issuer_serial: Option<IssuerSerial>,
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

#[derive(Sequence)]
struct NoticeReference {
    organization: Any,
    notice_numbers: Vec<u32>,
}

#[derive(Sequence)]
struct SpUserNoticeAsn1 {
    notice_ref: Option<NoticeReference>,
    explicit_text: Option<Any>,
}

// ETSI EN 319 122-1 §5.2.3: id-aa-ets-commitmentType (1.2.840.113549.1.9.16.2.16).
#[derive(Sequence)]
struct CommitmentTypeIndication {
    commitment_type_id: ObjectIdentifier,
    commitment_type_qualifier: Option<Vec<Any>>,
}

// RFC 2634 §5.2 / ETSI EN 319 122-1 §5.2.4.2: id-aa-ets-contentHints (1.2.840.113549.1.9.16.2.4).
#[derive(Sequence)]
struct ContentHintsAsn1 {
    content_description: Option<Any>,
    content_type: ObjectIdentifier,
}

// ETSI EN 319 122-1 §5.2.6.1: id-aa-ets-signerAttrV2 (0.4.0.19122.1.1).
#[derive(Sequence)]
struct SignerAttributeV2 {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    claimed_attributes: Option<Vec<Attribute>>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    certified_attributes_v2: Option<Vec<Any>>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    signed_assertions: Option<Vec<Any>>,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn signed_attributes(
    leaf_cert: &Certificate,
    certificate_der: &[u8],
    content_digest: &[u8],
    signing_time: Option<SystemTime>,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
    ext: &CadesExtendedOptions,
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

    let cert_hash_alg = ext
        .signing_certificate_digest
        .unwrap_or(DigestAlgorithm::Sha256);
    let cert_hash = cert_hash_alg.digest(certificate_der);
    let hash_algorithm =
        (cert_hash_alg != DigestAlgorithm::Sha256).then(|| AlgorithmIdentifierOwned {
            oid: crate::digest_to_oid(cert_hash_alg),
            parameters: None,
        });
    let issuer_serial = ext
        .include_issuer_serial_in_ess_cert_id
        .then(|| IssuerSerial {
            issuer: vec![GeneralName::DirectoryName(
                leaf_cert.tbs_certificate.issuer.clone(),
            )],
            serial_number: leaf_cert.tbs_certificate.serial_number.clone(),
        });
    let binding = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_algorithm,
            cert_hash: OctetString::new(cert_hash)?,
            issuer_serial,
        }],
    };

    let mut attributes = Vec::with_capacity(12);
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
        let encoded = encode_policy(
            policy,
            ext.policy_user_notice.as_ref(),
            ext.policy_doc_spec.as_ref(),
            ext.policy_zero_hash,
        )?;
        attributes.push(attribute(SIG_POLICY_ID, Any::encode_from(&encoded)?)?);
    }
    if !claimed_roles.is_empty()
        || !ext.certified_attributes_der.is_empty()
        || !ext.signed_assertions_der.is_empty()
    {
        let encoded = encode_signer_attributes_v2(
            claimed_roles,
            &ext.certified_attributes_der,
            &ext.signed_assertions_der,
        )?;
        attributes.push(attribute(SIGNER_ATTR_V2, Any::encode_from(&encoded)?)?);
    }
    if let Some(place) = ext.production_place.as_ref().filter(|p| !p.is_empty()) {
        let encoded = encode_signer_location(place)?;
        attributes.push(attribute(SIGNER_LOCATION, Any::encode_from(&encoded)?)?);
    }
    if ext.commitments.len() > 8 {
        return Err(CadesError::InvalidPolicy);
    }
    for commitment in &ext.commitments {
        let encoded = encode_commitment(commitment)?;
        attributes.push(attribute(
            ID_AA_ETS_COMMITMENT_TYPE,
            Any::encode_from(&encoded)?,
        )?);
    }
    if ext.content_timestamps.len() > 8 {
        return Err(CadesError::InputTooLarge);
    }
    for tst_der in &ext.content_timestamps {
        if tst_der.is_empty() || tst_der.len() > crate::MAX_TIMESTAMP_TOKEN_BYTES {
            return Err(CadesError::InputTooLarge);
        }
        let any = Any::from_der(tst_der).map_err(|_| CadesError::InvalidExistingSignature)?;
        attributes.push(attribute(ID_AA_ETS_CONTENT_TIMESTAMP, any)?);
    }
    if let Some(hints) = &ext.content_hints {
        let encoded = encode_content_hints(hints)?;
        attributes.push(attribute(
            ID_AA_ETS_CONTENT_HINTS,
            Any::encode_from(&encoded)?,
        )?);
    }
    if let Some(cid) = &ext.content_identifier {
        if cid.is_empty() || cid.len() > 256 {
            return Err(CadesError::InvalidPolicy);
        }
        attributes.push(attribute(
            ID_AA_ETS_CONTENT_IDENTIFIER,
            Any::encode_from(&OctetString::new(cid.as_slice())?)?,
        )?);
    }
    if let Some(mime) = &ext.mime_type {
        let trimmed = mime.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(CadesError::InvalidPolicy);
        }
        let utf8 = Utf8StringRef::new(trimmed).map_err(|_| CadesError::InvalidPolicy)?;
        attributes.push(attribute(ID_AA_ETS_MIME_TYPE, Any::encode_from(&utf8)?)?);
    }
    Ok(SignedAttributes::try_from(attributes)?)
}

pub(super) fn countersignature_attribute(
    signer_info: &SignerInfo,
) -> Result<Attribute, CadesError> {
    Ok(attribute(COUNTERSIGNATURE, Any::encode_from(signer_info)?)?)
}

fn encode_commitment(commitment: &CommitmentType) -> Result<CommitmentTypeIndication, CadesError> {
    if !commitment.is_valid() {
        return Err(CadesError::InvalidPolicy);
    }
    let oid = commitment
        .oid()
        .and_then(|value| ObjectIdentifier::new(value).ok())
        .ok_or(CadesError::InvalidPolicy)?;
    let qualifiers = if commitment.qualifiers_der.is_empty() {
        None
    } else {
        let mut parsed = Vec::with_capacity(commitment.qualifiers_der.len());
        for raw in &commitment.qualifiers_der {
            parsed.push(Any::from_der(raw).map_err(|_| CadesError::InvalidPolicy)?);
        }
        Some(parsed)
    };
    Ok(CommitmentTypeIndication {
        commitment_type_id: oid,
        commitment_type_qualifier: qualifiers,
    })
}

fn encode_content_hints(hints: &CadesContentHints) -> Result<ContentHintsAsn1, CadesError> {
    if !hints.is_valid() {
        return Err(CadesError::InvalidPolicy);
    }
    let oid =
        ObjectIdentifier::new(&hints.content_type_oid).map_err(|_| CadesError::InvalidPolicy)?;
    let content_description = hints
        .content_description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let utf8 = Utf8StringRef::new(s).map_err(|_| CadesError::InvalidPolicy)?;
            Ok::<_, CadesError>(Any::encode_from(&utf8)?)
        })
        .transpose()?;
    Ok(ContentHintsAsn1 {
        content_description,
        content_type: oid,
    })
}

fn encode_policy(
    policy: &SignaturePolicy,
    user_notice: Option<&SpUserNotice>,
    doc_spec: Option<&SpDocSpecification>,
    zero_hash: bool,
) -> Result<SignaturePolicyId, CadesError> {
    if !zero_hash && !policy.is_valid() {
        return Err(CadesError::InvalidPolicy);
    }
    if zero_hash && !is_valid_policy_text(&policy.identifier) {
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
    let mut qualifiers = Vec::new();
    if let Some(uri) = policy.qualifier.as_deref() {
        let ia5 = Ia5String::new(uri).map_err(|_| CadesError::InvalidPolicy)?;
        qualifiers.push(SigPolicyQualifierInfo {
            sig_policy_qualifier_id: SPQ_ETS_URI,
            sig_qualifier: Any::encode_from(&ia5)?,
        });
    }
    if let Some(notice) = user_notice {
        if !notice.is_valid() {
            return Err(CadesError::InvalidPolicy);
        }
        let notice_ref = match &notice.organization {
            Some(org) => {
                let utf8 = Utf8StringRef::new(org.trim()).map_err(|_| CadesError::InvalidPolicy)?;
                Some(NoticeReference {
                    organization: Any::encode_from(&utf8)?,
                    notice_numbers: notice.notice_numbers.clone(),
                })
            }
            None => None,
        };
        let explicit_text = notice
            .explicit_text
            .as_deref()
            .map(|t| {
                let utf8 = Utf8StringRef::new(t.trim()).map_err(|_| CadesError::InvalidPolicy)?;
                Ok::<_, CadesError>(Any::encode_from(&utf8)?)
            })
            .transpose()?;
        let asn1_notice = SpUserNoticeAsn1 {
            notice_ref,
            explicit_text,
        };
        qualifiers.push(SigPolicyQualifierInfo {
            sig_policy_qualifier_id: SPQ_ETS_UNOTICE,
            sig_qualifier: Any::encode_from(&asn1_notice)?,
        });
    }
    if let Some(spec) = doc_spec {
        if !spec.is_valid() {
            return Err(CadesError::InvalidPolicy);
        }
        let spec_any = if let Ok(spec_oid) = ObjectIdentifier::new(spec.identifier.trim()) {
            Any::encode_from(&spec_oid)?
        } else {
            let utf8 = Utf8StringRef::new(spec.identifier.trim())
                .map_err(|_| CadesError::InvalidPolicy)?;
            Any::encode_from(&utf8)?
        };
        qualifiers.push(SigPolicyQualifierInfo {
            sig_policy_qualifier_id: SPQ_ETS_DOC_SPEC,
            sig_qualifier: spec_any,
        });
    }
    // ETSI EN 319 122-1 §5.2.9: zero-hash convention encodes a single zero octet (0x00)
    // when the policy document is not hashed.
    let hash_value = if zero_hash {
        OctetString::new([0x00u8])?
    } else {
        OctetString::new(policy.hash.clone())?
    };
    Ok(SignaturePolicyId {
        sig_policy_id: oid,
        sig_policy_hash: OtherHashAlgAndValue {
            hash_algorithm,
            hash_value,
        },
        sig_policy_qualifiers: (!qualifiers.is_empty()).then_some(qualifiers),
    })
}

fn encode_signer_attributes_v2(
    roles: &[String],
    certified_der: &[Vec<u8>],
    assertions_der: &[Vec<u8>],
) -> Result<SignerAttributeV2, CadesError> {
    if roles.len() > MAX_CLAIMED_ROLES || roles.iter().any(|r| !is_valid_claimed_role(r)) {
        return Err(CadesError::InvalidPolicy);
    }
    if certified_der.len() > 8 || assertions_der.len() > 8 {
        return Err(CadesError::InputTooLarge);
    }
    let claimed_attributes = if roles.is_empty() {
        None
    } else {
        let mut claimed = Vec::with_capacity(roles.len());
        for role in roles {
            let value = Utf8StringRef::new(role.trim()).map_err(|_| CadesError::InvalidPolicy)?;
            claimed.push(attribute(ID_AT_TITLE, Any::encode_from(&value)?)?);
        }
        Some(claimed)
    };
    let certified_attributes_v2 = if certified_der.is_empty() {
        None
    } else {
        let mut certs = Vec::with_capacity(certified_der.len());
        for raw in certified_der {
            if raw.is_empty() || raw.len() > 64 * 1024 {
                return Err(CadesError::InputTooLarge);
            }
            // CertifiedAttributesV2 choice [0] attrCert AttributeCertificate (tag 0x30 / [0] IMPLICIT)
            let any = Any::from_der(raw).map_err(|_| CadesError::InvalidCertificate)?;
            certs.push(any);
        }
        Some(certs)
    };
    let signed_assertions = if assertions_der.is_empty() {
        None
    } else {
        let mut assertions = Vec::with_capacity(assertions_der.len());
        for raw in assertions_der {
            if raw.is_empty() || raw.len() > 64 * 1024 {
                return Err(CadesError::InputTooLarge);
            }
            let any = Any::from_der(raw).map_err(|_| CadesError::InvalidPolicy)?;
            assertions.push(any);
        }
        Some(assertions)
    };
    Ok(SignerAttributeV2 {
        claimed_attributes,
        certified_attributes_v2,
        signed_assertions,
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
