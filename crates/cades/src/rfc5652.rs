//! Exact RFC 5652 §5.1 / §10.2.1 `SignedData` and `OtherRevocationInfoFormat` DER encoding
//! and decoding.
//!
//! `cms 0.2.x` types `OtherRevocationInfoFormat.other_format` as `AlgorithmIdentifierOwned`
//! (`SEQUENCE { OID }`), whereas RFC 5652 §10.2.1 defines `otherRevInfoFormat` as a bare
//! `OBJECT IDENTIFIER`:
//!
//! ```asn1
//! RevocationInfoChoice ::= CHOICE {
//!   crl CertificateList,
//!   other [1] IMPLICIT OtherRevocationInfoFormat }
//!
//! OtherRevocationInfoFormat ::= SEQUENCE {
//!   otherRevInfoFormat OBJECT IDENTIFIER,
//!   otherRevInfo ANY DEFINED BY otherRevInfoFormat }
//! ```
//!
//! This module encodes `SignedData` strictly per RFC 5652 §10.2.1 and accepts both
//! RFC 5652 bare-OID `OtherRevocationInfoFormat` (standard OpenSSL / BouncyCastle / EU DSS)
//! and legacy `AlgorithmIdentifier`-wrapped encodings on decode.

use crate::{CadesError, SIGNED_DATA};
use cms::{
    content_info::{CmsVersion, ContentInfo},
    revocation::{OtherRevocationInfoFormat, RevocationInfoChoice, RevocationInfoChoices},
    signed_data::{
        CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData,
        SignerInfos,
    },
};
use core::cmp::Ordering;
use der::{
    asn1::{ContextSpecificRef, ObjectIdentifier, SetOfVec},
    Any, Decode, DecodeValue, Encode, EncodeValue, FixedTag, Header, Length, Reader, Sequence,
    SliceReader, Tag, TagMode, TagNumber, Tagged, ValueOrd, Writer,
};
use x509_cert::{crl::CertificateList, spki::AlgorithmIdentifierOwned};

/// RFC 5652 §10.2.1 `OtherRevocationInfoFormat` with bare `OBJECT IDENTIFIER`.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
struct Rfc5652OtherRevocationInfoFormat {
    other_rev_info_format: ObjectIdentifier,
    other_rev_info: Any,
}

/// RFC 5652 §10.2.1 `RevocationInfoChoice`.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Rfc5652RevocationInfoChoice {
    Crl(Box<CertificateList>),
    Other(Rfc5652OtherRevocationInfoFormat),
}

impl Tagged for Rfc5652RevocationInfoChoice {
    fn tag(&self) -> Tag {
        match self {
            Self::Crl(_) => Tag::Sequence,
            Self::Other(_) => Tag::ContextSpecific {
                number: TagNumber::N1,
                constructed: true,
            },
        }
    }
}

impl ValueOrd for Rfc5652RevocationInfoChoice {
    fn value_cmp(&self, other: &Self) -> der::Result<Ordering> {
        Ok(self.to_der()?.cmp(&other.to_der()?))
    }
}

impl EncodeValue for Rfc5652RevocationInfoChoice {
    fn value_len(&self) -> der::Result<Length> {
        match self {
            Self::Crl(crl) => crl.value_len(),
            Self::Other(other) => other.value_len(),
        }
    }

    fn encode_value(&self, encoder: &mut impl Writer) -> der::Result<()> {
        match self {
            Self::Crl(crl) => crl.encode_value(encoder),
            Self::Other(other) => other.encode_value(encoder),
        }
    }
}

impl<'a> Decode<'a> for Rfc5652RevocationInfoChoice {
    fn decode<R: Reader<'a>>(decoder: &mut R) -> der::Result<Self> {
        let tag = decoder.peek_tag()?;
        match tag {
            Tag::Sequence => Ok(Self::Crl(Box::new(CertificateList::decode(decoder)?))),
            Tag::ContextSpecific {
                number: TagNumber::N1,
                constructed: true,
            } => {
                let header = Header::decode(decoder)?;
                decoder.read_nested(header.length, |nested| {
                    let first_tag = nested.peek_tag()?;
                    let oid = match first_tag {
                        Tag::ObjectIdentifier => ObjectIdentifier::decode(nested)?,
                        Tag::Sequence => {
                            // Compatibility fallback for older `cms 0.2.x` AlgorithmIdentifier wrapping.
                            AlgorithmIdentifierOwned::decode(nested)?.oid
                        }
                        other => {
                            return Err(nested.error(der::ErrorKind::TagUnexpected {
                                expected: Some(Tag::ObjectIdentifier),
                                actual: other,
                            }))
                        }
                    };
                    let other_rev_info = Any::decode(nested)?;
                    Ok(Self::Other(Rfc5652OtherRevocationInfoFormat {
                        other_rev_info_format: oid,
                        other_rev_info,
                    }))
                })
            }
            actual => Err(decoder.error(der::ErrorKind::TagUnexpected {
                expected: Some(Tag::Sequence),
                actual,
            })),
        }
    }
}

impl From<&RevocationInfoChoice> for Rfc5652RevocationInfoChoice {
    fn from(choice: &RevocationInfoChoice) -> Self {
        match choice {
            RevocationInfoChoice::Crl(crl) => Self::Crl(Box::new(crl.clone())),
            RevocationInfoChoice::Other(other) => Self::Other(Rfc5652OtherRevocationInfoFormat {
                other_rev_info_format: other.other_format.oid,
                other_rev_info: other.other.clone(),
            }),
        }
    }
}

impl From<Rfc5652RevocationInfoChoice> for RevocationInfoChoice {
    fn from(choice: Rfc5652RevocationInfoChoice) -> Self {
        match choice {
            Rfc5652RevocationInfoChoice::Crl(crl) => Self::Crl(*crl),
            Rfc5652RevocationInfoChoice::Other(other) => Self::Other(OtherRevocationInfoFormat {
                other_format: AlgorithmIdentifierOwned {
                    oid: other.other_rev_info_format,
                    parameters: None,
                },
                other: other.other_rev_info,
            }),
        }
    }
}

/// `[1] IMPLICIT SET OF Rfc5652RevocationInfoChoice` helper for `SignedData.crls`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Rfc5652RevocationInfoChoices(SetOfVec<Rfc5652RevocationInfoChoice>);

impl FixedTag for Rfc5652RevocationInfoChoices {
    const TAG: Tag = Tag::Set;
}

impl EncodeValue for Rfc5652RevocationInfoChoices {
    fn value_len(&self) -> der::Result<Length> {
        self.0.value_len()
    }

    fn encode_value(&self, encoder: &mut impl Writer) -> der::Result<()> {
        self.0.encode_value(encoder)
    }
}

impl<'a> DecodeValue<'a> for Rfc5652RevocationInfoChoices {
    fn decode_value<R: Reader<'a>>(reader: &mut R, header: Header) -> der::Result<Self> {
        Ok(Self(SetOfVec::decode_value(reader, header)?))
    }
}

#[derive(Sequence)]
struct Rfc5652SignedData {
    version: CmsVersion,
    digest_algorithms: DigestAlgorithmIdentifiers,
    encap_content_info: EncapsulatedContentInfo,
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", optional = "true")]
    certificates: Option<CertificateSet>,
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    crls: Option<Rfc5652RevocationInfoChoices>,
    signer_infos: SignerInfos,
}

/// Canonical RFC 5652 §10.2.1 DER encoding of one `RevocationInfoChoice` (used both on the wire
/// and inside ETSI EN 319 122-1 §5.5.2.2 `ATSHashIndexV3.crlsHashIndex`).
pub(crate) fn revocation_info_choice_to_der(choice: &RevocationInfoChoice) -> der::Result<Vec<u8>> {
    match choice {
        RevocationInfoChoice::Crl(crl) => crl.to_der(),
        RevocationInfoChoice::Other(other) => {
            let rfc = Rfc5652OtherRevocationInfoFormat {
                other_rev_info_format: other.other_format.oid,
                other_rev_info: other.other.clone(),
            };
            ContextSpecificRef {
                tag_number: TagNumber::N1,
                tag_mode: TagMode::Implicit,
                value: &rfc,
            }
            .to_der()
        }
    }
}

/// Encode a `SignedData` wrapped in a `ContentInfo` (`id-signedData`) strictly per RFC 5652 §10.2.1.
pub(crate) fn encode_signed_data_content_info(sd: &SignedData) -> Result<Vec<u8>, CadesError> {
    let crls = match &sd.crls {
        Some(existing) => {
            let converted: Vec<Rfc5652RevocationInfoChoice> = existing
                .0
                .iter()
                .map(Rfc5652RevocationInfoChoice::from)
                .collect();
            Some(Rfc5652RevocationInfoChoices(SetOfVec::try_from(converted)?))
        }
        None => None,
    };
    let rfc_sd = Rfc5652SignedData {
        version: sd.version,
        digest_algorithms: sd.digest_algorithms.clone(),
        encap_content_info: sd.encap_content_info.clone(),
        certificates: sd.certificates.clone(),
        crls,
        signer_infos: sd.signer_infos.clone(),
    };
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&rfc_sd)?,
    }
    .to_der()?)
}

/// Decode a `SignedData` from `ContentInfo.content` accepting RFC 5652 §10.2.1 bare-OID
/// `OtherRevocationInfoFormat` entries.
pub(crate) fn decode_signed_data_any(any: &Any) -> der::Result<SignedData> {
    let raw = any.to_der()?;
    let mut reader = SliceReader::new(&raw)?;
    let rfc_sd = Rfc5652SignedData::decode(&mut reader)?;
    if !reader.is_finished() {
        return Err(reader.error(der::ErrorKind::TrailingData {
            decoded: reader.position(),
            remaining: reader.remaining_len(),
        }));
    }
    let crls = match rfc_sd.crls {
        Some(set) => {
            let converted: Vec<RevocationInfoChoice> = set
                .0
                .into_vec()
                .into_iter()
                .map(RevocationInfoChoice::from)
                .collect();
            Some(RevocationInfoChoices(SetOfVec::try_from(converted)?))
        }
        None => None,
    };
    Ok(SignedData {
        version: rfc_sd.version,
        digest_algorithms: rfc_sd.digest_algorithms,
        encap_content_info: rfc_sd.encap_content_info,
        certificates: rfc_sd.certificates,
        crls,
        signer_infos: rfc_sd.signer_infos,
    })
}
