//! Pure-Rust eIDAS 2.0 Electronic Attestation of Attributes (EAA / QEAA / PuB-EAA) and
//! Person Identification Data (PID) cryptographic formats:
//!
//! - [`sd_jwt`]: **RFC 9901 SD-JWT** & `dc+sd-jwt` (SD-JWT VC) verification, selective disclosure
//!   reconstruction, Holder Key Binding JWT (`kb+jwt`), and opt-in issuance/presentation.
//! - [`mdoc`]: **ISO/IEC 18013-5 mdoc / mDL** `IssuerSigned` (`MobileSecurityObject` `COSE_Sign1`
//!   + `IssuerSignedItem` Tag-24 digest verification), `DeviceSigned` verification, and opt-in issuance.
//! - [`status_list`]: **IETF Token Status List** (`draft-ietf-oauth-status-list`) JWT
//!   (`statuslist+jwt`) and CWT (`application/statuslist+cwt`) zlib-compressed bitstring
//!   revocation/suspension lists with bounded decompression (zip-bomb protection) and opt-in creation.
//! - [`oid4vci`]: **OpenID4VCI** (1.0 / Draft 15) Credential Offers, Issuer Metadata,
//!   Proof-of-Possession JWTs (`openid4vci-proof+jwt`), and bounded issuance messages.
//! - [`oid4vp`]: **OpenID4VP** (1.0 / Draft 24+ / EUDI Wallet ARF) Authorization Requests,
//!   deterministic **DCQL** credential matching, and holder-bound `vp_token` verification.
//!
//! Strictly sans-IO and offline: performs no network or filesystem access. Pair with
//! `firmica-validation::eaa` for LoTE/TSL qualification (`EU_QEAA`, `EU_PUBEAA`, `PID`) and
//! `firmica-net::status_list` / `firmica-net::oid4vc` for opt-in SSRF-hardened retrieval.
//!
//! # Example
//! ```
//! use firmica_eaa::build_issuer_metadata_url;
//!
//! let url = build_issuer_metadata_url("https://issuer.example.eu").unwrap();
//! assert_eq!(url, "https://issuer.example.eu/.well-known/openid-credential-issuer");
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod error;
pub mod mdoc;
pub mod oid4vci;
pub mod oid4vp;
pub mod sd_jwt;
pub mod status_list;
mod uri;

pub use error::EaaError;
pub use mdoc::{
    issue_mdoc, issue_mdoc_device_response, issue_mdoc_issuer_signed, verify_mdoc, MdocAttribute,
    MdocIssueOptions, MdocValidityInfo, VerifiedMdoc,
};
pub use oid4vci::{
    build_credential_offer_uri_by_ref, build_issuer_metadata_url, build_proof_jwt,
    parse_credential_offer_uri, public_jwk_from_cert_der, verify_proof_jwt, verify_proof_jwt_at,
    AuthorizationCodeGrant, CredentialConfigurationMetadata, CredentialFormat,
    CredentialIssuerMetadata, CredentialOffer, CredentialOfferGrants, CredentialOfferSource,
    CredentialProof, CredentialProofs, CredentialRequest, CredentialResponse,
    DeferredCredentialRequest, IssuedCredentialItem, NonceResponse, PreAuthorizedCodeGrant,
    ProofHeaderKey, ProofJwtOptions, ProofTypeMetadata, TxCodeInputMode, TxCodeSpec,
    VerifiedProofJwt, FORMAT_DC_SD_JWT, FORMAT_MSO_MDOC, FORMAT_VC_SD_JWT,
    MAX_CREDENTIAL_CONFIGURATIONS, MAX_CREDENTIAL_ITEMS, MAX_OFFER_CREDENTIAL_IDS,
    MAX_OID4VCI_JSON_BYTES, MAX_OID4VCI_URI_LEN, MAX_OID4VCI_URL_LEN, MAX_PROOF_JWT_BYTES,
    OID4VCI_CREDENTIAL_OFFER_SCHEME, OID4VCI_ISSUER_METADATA_WELL_KNOWN, OID4VCI_PROOF_JWT_TYP,
    PRE_AUTHORIZED_CODE_GRANT_TYPE,
};
pub use oid4vp::{
    build_openid4vp_session_transcript, evaluate_dcql_query, parse_oid4vp_uri,
    parse_vp_request_object, present_mdoc_device_response, verify_vp_token_response,
    AuthorizationRequest, ClaimPathSegment, ClaimQuery, ClientIdScheme, CredentialQuery,
    CredentialQueryMeta, CredentialSetQuery, DcqlCredentialMatch, DcqlEvaluation, DcqlQuery,
    ResponseMode, VerifiedVpCredential, VerifiedVpRequestObject, VerifiedVpTokenResponse,
    VpRequestSigner, VpTokenResponse, VpVerificationOptions, WalletCredential, MAX_DCQL_CLAIMS,
    MAX_DCQL_CLAIM_PATH_LEN, MAX_DCQL_CREDENTIALS, MAX_DCQL_SETS, MAX_OID4VP_JSON_BYTES,
    MAX_OID4VP_URI_LEN, MAX_OID4VP_URL_LEN, MAX_VP_TOKEN_ENTRIES, OID4VP_REQUEST_OBJECT_TYP,
    OID4VP_RESPONSE_TYPE_VP_TOKEN, OID4VP_URI_SCHEME,
};
pub use sd_jwt::{
    issue_sd_jwt, present_sd_jwt, verify_sd_jwt, SdJwtDisclosure, SdJwtIssueOptions,
    SdJwtStatusReference, VerifiedKeyBinding, VerifiedSdJwt,
};
pub use status_list::{
    create_cwt_status_list, create_jwt_status_list, verify_status_list, TokenStatusList,
    TokenStatusListFormat, TokenStatusValue, MAX_STATUS_LIST_DECOMPRESSED_BYTES,
};

/// Maximum accepted EAA / PID credential or status-list input size (8 MiB).
pub const MAX_EAA_INPUT_BYTES: usize = 8 * 1024 * 1024;
