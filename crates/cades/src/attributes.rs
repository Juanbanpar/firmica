use crate::{CadesError, DATA};
use cms::signed_data::SignedAttributes;
use der::{
    asn1::{GeneralizedTime, ObjectIdentifier, OctetString, SetOfVec, UtcTime},
    Any, Sequence,
};
use firmica_signing::certificate_fingerprint;
use std::time::SystemTime;
use x509_cert::{attr::Attribute, time::Time};

const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");

// RFC 5035 §4: SHA-256 is the DEFAULT and must be omitted in DER. issuerSerial
// is optional because SignerInfo identifies issuer/serial; ETSI §6.3(g) recommends
// omitting it. Policies are deliberately absent (ETSI §5.2.2.3).
#[derive(Sequence)]
struct EssCertIdV2 {
    cert_hash: OctetString,
}

#[derive(Sequence)]
struct SigningCertificateV2 {
    certs: Vec<EssCertIdV2>,
}

pub(super) fn signed_attributes(
    certificate: &[u8],
    content_digest: [u8; 32],
    signing_time: Option<SystemTime>,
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
    let mut attributes = vec![
        attribute(CONTENT_TYPE, Any::encode_from(&DATA)?)?,
        attribute(
            MESSAGE_DIGEST,
            Any::encode_from(&OctetString::new(content_digest.to_vec())?)?,
        )?,
        attribute(SIGNING_CERTIFICATE_V2, Any::encode_from(&binding)?)?,
    ];
    if let Some(time) = time {
        attributes.push(attribute(SIGNING_TIME, Any::encode_from(&time)?)?);
    }
    Ok(SignedAttributes::try_from(attributes)?)
}

fn attribute(oid: ObjectIdentifier, value: Any) -> der::Result<Attribute> {
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![value])?,
    })
}
