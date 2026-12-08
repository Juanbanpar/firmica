//! Offline signature verification UI and exportable receipt formatting.

mod page;
mod report;

pub use page::{
    use_verification_input, DocumentPicker, MultiDocumentPicker, ReportSaveOutcome,
    ReportSaveResult, VerificationInput, VerificationPage, VerificationReportFile,
};
