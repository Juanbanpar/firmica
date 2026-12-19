//! Offline signature verification UI and exportable receipt formatting.

mod page;
mod report;

pub use page::{
    use_verification_input, DocumentPicker, LtvUpgradeOutcome, LtvUpgradeRequest, LtvUpgradeResult,
    MultiDocumentPicker, ReportSaveOutcome, ReportSaveResult, TrustCheckOutcome, TrustCheckRequest,
    TrustCheckResult, VerificationInput, VerificationPage, VerificationReportFile,
};
