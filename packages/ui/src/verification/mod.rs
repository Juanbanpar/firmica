//! Offline signature verification UI and exportable receipt formatting.

mod eidas2;
mod oid4vc;
mod page;
mod report;

pub use eidas2::{QwacProbeOutcome, QwacProbeRequest, QwacProbeResult};
pub use page::{
    use_verification_input, DocumentPicker, LotlSyncRequest, LtvUpgradeOutcome, LtvUpgradeRequest,
    LtvUpgradeResult, MultiDocumentPicker, ReportSaveOutcome, ReportSaveResult, TrustCheckOutcome,
    TrustCheckRequest, TrustCheckResult, VerificationInput, VerificationPage,
    VerificationReportFile,
};
