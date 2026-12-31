//! XAdES (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A v1.3.2`),
//! Spanish AGE & FacturaE 3.0–3.2.2, and RFC 6283 XML Evidence Record (XMLERS) encoding
//! and offline verification.
//!
//! Supports enveloped, enveloping (binary & XML), externally detached, internally detached,
//! `<ds:Manifest>`, co-signing, and recursive `<xades:CounterSignature>` using W3C XMLDSig,
//! Exclusive and Inclusive C14N (with/without comments and `InclusiveNamespaces`), bounded
//! XPath Filter 2.0 / XPath 1.0, `SigningTime`, `SigningCertificateV2`, extended signed
//! properties, `SignaturePolicyStore`, `TimeStampValidationData` / `AnyValidationData`, and
//! archive timestamps per ETSI EN 319 132-1.
//!
//! Scope limits: never resolves DTDs, external entities, files, URLs, or XSLT, and does
//! not perform certificate trust/revocation checks or network access.
//!
//! # Example
//! ```
//! use firmica_xades::{is_facturae_xml, verify_all};
//!
//! let xml = b"<doc><body/></doc>";
//! assert!(!is_facturae_xml(xml));
//! assert!(verify_all(xml).unwrap().is_empty());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod canonical;
mod encoding;
mod error;
pub mod ers;
pub mod legacy;
mod ltv;
mod markup;
mod preflight;
mod verification;

pub use encoding::{
    add_timestamp_token, add_timestamp_token_for_id, all_data_objects_timestamp_input, cosign,
    cosign_enveloping, cosign_internally_detached, countersign, countersign_signature_id,
    countersign_with_ids, latest_signature_value_c14n, sign, sign_externally_detached,
    sign_internally_detached_xml, sign_manifest, sign_with_extended_options, sign_xml_enveloping,
    signature_value_c14n_for_id, XadesDataObjectFormat, XadesExtendedOptions,
    XadesExternalDocument,
};
pub use error::XadesError;
pub use firmica_signing::format::{
    CommitmentType, CountersignTarget, SignaturePolicy, SignatureProductionPlace,
    SpDocSpecification, SpUserNotice, XadesOptions, XmlMode,
};
use firmica_signing::limits::MAX_CONTENT_BYTES;
pub use ltv::{
    add_any_validation_data, add_archive_timestamp, add_archive_timestamp_for_id,
    add_signature_policy_store, add_timestamp_validation_data, add_validation_data,
    add_validation_data_for_id, archive_timestamp_input, archive_timestamp_input_for_id,
    extract_validation_data, inspect_ltv, XadesLtvSummary, XadesPolicyStoreInput,
    XadesValidationData, XADES141,
};

/// Consistent format-crate alias for [`XadesValidationData`].
pub type ValidationData = XadesValidationData;
pub use preflight::{
    is_facturae_xml, preflight, preflight_cosign, preflight_countersign, preflight_facturae,
};
pub use verification::{
    extract_signature_details, verify, verify_all, verify_all_with_timestamps, verify_detached,
    verify_detached_with_timestamps, ExtractedTimestamp, VerificationError, XadesSignatureDetails,
};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DSIG11: &str = "http://www.w3.org/2009/xmldsig11#";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const XADES_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";
const XADES_COUNTERSIGNED_TYPE: &str = "http://uri.etsi.org/01903#CountersignedSignature";
const DS_MANIFEST_TYPE: &str = "http://www.w3.org/2000/09/xmldsig#Manifest";
const EC_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA224: &str = "http://www.w3.org/2001/04/xmldsig-more#sha224";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const SHA3_224: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-224";
const SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256";
const SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-384";
const SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-512";
const RIPEMD160: &str = "http://www.w3.org/2001/04/xmlenc#ripemd160";
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_10_COMMENTS: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
const C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
const C14N_11_COMMENTS: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const EXC_COMMENTS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
const XPATH_FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const XPATH_10: &str = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const RSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";
const RSA_SHA224: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha224";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const RSA_SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-256";
const RSA_SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-384";
const RSA_SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-512";
const RSA_RIPEMD160: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-ripemd160";
const RSA_PSS_SHA256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
const RSA_PSS_SHA384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
const RSA_PSS_SHA512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";
const RSA_PSS_SHA3_256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1";
const RSA_PSS_SHA3_384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1";
const RSA_PSS_SHA3_512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1";
const ECDSA_SHA1: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha1";
const ECDSA_SHA224: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha224";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
const ECDSA_SHA3_256: &str = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-256";
const ECDSA_SHA3_384: &str = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-384";
const ECDSA_SHA3_512: &str = "http://www.w3.org/2021/04/xmldsig-more#ecdsa-sha3-512";
const ECDSA_RIPEMD160: &str = "http://www.w3.org/2007/05/xmldsig-more#ecdsa-ripemd160";
const EDDSA_ED25519: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
const EDDSA_ED448: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448";
const DSA_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#dsa-sha1";
const DSA_SHA256: &str = "http://www.w3.org/2009/xmldsig11#dsa-sha256";
const ML_DSA_44: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44";
const ML_DSA_65: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65";
const ML_DSA_87: &str = "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87";
const SLH_DSA_SHA2_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s";
const SLH_DSA_SHA2_128F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f";
const SLH_DSA_SHA2_192S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s";
const SLH_DSA_SHA2_192F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f";
const SLH_DSA_SHA2_256S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s";
const SLH_DSA_SHA2_256F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f";
const SLH_DSA_SHAKE_128S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s";
const SLH_DSA_SHAKE_128F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f";
const SLH_DSA_SHAKE_192S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s";
const SLH_DSA_SHAKE_192F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f";
const SLH_DSA_SHAKE_256S: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s";
const SLH_DSA_SHAKE_256F: &str = "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f";

pub(crate) fn digest_to_uri(alg: firmica_signing::DigestAlgorithm) -> &'static str {
    use firmica_signing::DigestAlgorithm;
    match alg {
        DigestAlgorithm::Sha1 => SHA1,
        DigestAlgorithm::Sha224 => SHA224,
        DigestAlgorithm::Sha256 => SHA256,
        DigestAlgorithm::Sha384 => SHA384,
        DigestAlgorithm::Sha512 => SHA512,
        DigestAlgorithm::Sha3_224 => SHA3_224,
        DigestAlgorithm::Sha3_256 => SHA3_256,
        DigestAlgorithm::Sha3_384 => SHA3_384,
        DigestAlgorithm::Sha3_512 => SHA3_512,
        DigestAlgorithm::Shake256 => SHA512,
        DigestAlgorithm::Ripemd160 => RIPEMD160,
    }
}

pub(crate) fn uri_to_digest(uri: &str) -> Option<firmica_signing::DigestAlgorithm> {
    use firmica_signing::DigestAlgorithm;
    match uri {
        SHA1 => Some(DigestAlgorithm::Sha1),
        SHA224 => Some(DigestAlgorithm::Sha224),
        SHA256 => Some(DigestAlgorithm::Sha256),
        SHA384 => Some(DigestAlgorithm::Sha384),
        SHA512 => Some(DigestAlgorithm::Sha512),
        SHA3_224 => Some(DigestAlgorithm::Sha3_224),
        SHA3_256 => Some(DigestAlgorithm::Sha3_256),
        SHA3_384 => Some(DigestAlgorithm::Sha3_384),
        SHA3_512 => Some(DigestAlgorithm::Sha3_512),
        RIPEMD160 => Some(DigestAlgorithm::Ripemd160),
        _ => None,
    }
}

/// Maximum signed XML output size, including base64 content, certificates, and markup.
pub const MAX_SIGNATURE_BYTES: usize = 26 * 1024 * 1024;
