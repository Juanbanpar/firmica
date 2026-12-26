//! Pure-Rust, reusable Spanish DNIe 3.0 / 4.0 virtual smart-card core.
//!
//! Provides synthetic DNIe PKI generation (official DGP-FNMT certificate policies,
//! KeyUsage, and eIDAS QCStatements), configurable card profiles, a thread-safe
//! PIN/PUK/`ALWAYS_AUTHENTICATE` card state machine with fault injection, and a
//! loopback JSON control protocol shared by the PKCS#11 and `vpcd`/PC/SC adapters.
//!
//! All generated keys and certificates are strictly synthetic test material.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod control;
pub mod pki;
pub mod profile;
pub mod revocation;
pub mod state;
pub mod trace;

pub use control::{send_control_command, spawn_control_server, ControlRequest, ControlResponse};
pub use pki::{
    init_card_bundle, CertificateBundle, DNIE_AUTH_POLICY_OID, DNIE_SIGN_POLICY_OID,
    FNMT_CERES_POLICY_OID, QC_COMPLIANCE_OID, QC_QSCD_OID, QC_STATEMENTS_OID, QC_TYPE_ESIGN_OID,
    QC_TYPE_OID,
};
pub use profile::{CardConfig, CitizenIdentity, KeyAlgorithm, PaceCurve, Preset, ProfileError};
pub use revocation::{build_crl_der, handle_ocsp_request_der, spawn_ca_http_server};
pub use state::{
    CardCertificates, CardError, CardStatus, DigestKind, EcdsaEncoding, FaultMode, KeySlot,
    RevocationEntry, RevocationReason, SignMechanism, VirtualCard,
};
pub use trace::{apdu_ins_name, format_apdu_for_trace, TraceConfig, TraceEvent, TraceSink};
