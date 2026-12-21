//! EU eSignature DSS-compatible validation report suite (both XML and JSON):
//! - **DiagnosticData** (`http://dss.esig.europa.eu/validation/diagnostic`)
//! - **DetailedReport** (`http://dss.esig.europa.eu/validation/detailed-report`)
//! - **SimpleReport** (`http://dss.esig.europa.eu/validation/simple-report`)
//! - **SimpleCertificateReport** (`http://dss.esig.europa.eu/validation/simple-certificate-report`)

mod detailed;
mod diagnostic;
mod simple;

pub use detailed::{
    export_dss_detailed_report_json, export_dss_detailed_report_xml, DSS_DETAILED_REPORT_NS,
};
pub use diagnostic::{
    export_dss_diagnostic_data_json, export_dss_diagnostic_data_xml, DssReportContext,
    DSS_DIAGNOSTIC_DATA_NS,
};
pub use simple::{
    export_dss_simple_certificate_report_json, export_dss_simple_certificate_report_xml,
    export_dss_simple_report_json, export_dss_simple_report_xml, DSS_SIMPLE_CERTIFICATE_REPORT_NS,
    DSS_SIMPLE_REPORT_NS,
};
