//! ETSI TS 119 602 Lists of Trusted Entities (LoTE & LoLoTE) and ETSI TS 119 605
//! entity-matching and validation support (JSON & XML bindings).
//!
//! Strictly offline: performs no network or filesystem I/O. For opt-in SSRF-hardened
//! HTTPS downloading, caching, pivot rotation, and `LoTEValidationJob`, pair with
//! `firmica-net::lote`.

mod json;
mod model;
mod verify;
mod xml;

pub use json::parse_lote_json;
pub use model::{
    match_trusted_entity_at_time, LoTEDigitalIdentity, LoTEEntityService, LoTEError, LoTEFormat,
    LoTEMatchResult, LoTEOtherPointer, LoTEServiceHistoryEntry, LoTEServiceStatus, LoTEServiceType,
    LoTESummary, LoTETrustedEntity, LoTEType, LoTEVerificationPolicy, LOTE_SVC_STATUS_NOTIFIED,
    LOTE_SVC_STATUS_WITHDRAWN, LOTE_SVC_TYPE_PID_ISSUANCE, LOTE_SVC_TYPE_PID_REVOCATION,
    LOTE_SVC_TYPE_PUB_EAA_ISSUANCE, LOTE_SVC_TYPE_PUB_EAA_REVOCATION, LOTE_SVC_TYPE_REGISTER,
    LOTE_SVC_TYPE_WALLET_ISSUANCE, LOTE_SVC_TYPE_WALLET_REVOCATION, LOTE_SVC_TYPE_WRPAC_ISSUANCE,
    LOTE_SVC_TYPE_WRPAC_REVOCATION, LOTE_SVC_TYPE_WRPRC_ISSUANCE, LOTE_SVC_TYPE_WRPRC_REVOCATION,
    LOTE_TYPE_EU_PID_PROVIDERS, LOTE_TYPE_EU_PUB_EAA_PROVIDERS,
    LOTE_TYPE_EU_REGISTRARS_AND_REGISTERS, LOTE_TYPE_EU_WALLET_PROVIDERS,
    LOTE_TYPE_EU_WRPAC_PROVIDERS, LOTE_TYPE_EU_WRPRC_PROVIDERS, MAX_LOTE_BYTES,
};
pub use verify::{
    export_dss_lote_analysis_json, export_dss_lote_analysis_xml, parse_lote, parse_verified_lote,
    parse_verified_lote_with_policy, LoTEAnalysisRecord,
};
pub use xml::parse_lote_xml;
