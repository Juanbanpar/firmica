use super::report::{
    etsi_indication_badge, etsi_qualification_badge, etsi_report_filename,
    etsi_sub_indication_label, find_matching_original_id, format_chain_status, format_json_report,
    format_markdown_report, format_production_place, format_qualified_trust,
    format_revocation_status, format_timestamp_details, format_verification_summary,
    js_string_literal, pdf_coverage_description, policy_display, report_filename, status_label,
    VerifiedDocumentReport,
};
use crate::{
    algorithm_name, format_bytes, tr, use_spanish, Alert, AlertVariant, AppIcon, Badge,
    BadgeVariant, Button, ButtonSize, ButtonVariant, Card, Collapsible, Icon, Item, PageHeading,
    SelectedDocument,
};
use dioxus::{html::HasFileData, prelude::*};
use firmica_core::verification::{
    self, audit_pdfa, eaa, export_dss_simple_certificate_report_json,
    export_dss_simple_certificate_report_xml, format_iso8601_time, parse_lote,
    parse_validation_policy_xml, validate_certificate, validate_document,
    validate_eaa_qualification, validate_qwac, validate_timestamp_token, AttestationStatus,
    CertificateValidationReport, ChainStatus, DocumentSignature, DocumentValidationReport,
    DssReportContext, EaaFormat, EaaQualificationInput, EaaValidationReport,
    EtsiSignatureValidation, EtsiValidationPolicy, LoTESummary, PdfAAuditReport, PdfASeverity,
    QualifiedTrustStatus, QwacValidationInput, QwacValidationReport, ReportExportOptions,
    RevocationStatus, StandaloneTimestampValidationReport, ValidationModel, Verification,
};
use firmica_signing::verification::Integrity;
use std::path::PathBuf;

/// Maximum number of documents queued simultaneously in batch verification.
const MAX_VERIFY_BATCH: usize = 20;

/// One-shot handoff of the signed copy from the result screen to Verify.
#[derive(Clone, Copy)]
pub struct VerificationInput(pub Signal<Option<SelectedDocument>>);

/// Access the application-local handoff slot.
pub fn use_verification_input() -> Signal<Option<SelectedDocument>> {
    use_context::<VerificationInput>().0
}

/// A platform document-picker request scoped to the current Verify screen.
pub type DocumentPicker =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<SelectedDocument>, ()>>>>;

/// A multi-file platform document-picker request for batch verification.
pub type MultiDocumentPicker =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<SelectedDocument>, ()>>>>;

/// Outcome of exporting a verification receipt on desktop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportSaveOutcome {
    /// Receipt was written privately to the chosen destination.
    Saved,
    /// User cancelled the save dialog.
    Cancelled,
    /// Chosen path already exists (never overwritten).
    DestinationExists,
    /// Writing failed.
    Failed,
}

/// Export payload passed to the host's private report-save callback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationReportFile {
    /// Suggested default filename including extension.
    pub filename: String,
    /// File extension without leading dot (`"md"` or `"json"`).
    pub extension: String,
    /// UTF-8 encoded receipt bytes.
    pub bytes: Vec<u8>,
}

/// Async result returned by the host's private report-save callback.
pub type ReportSaveResult = std::pin::Pin<Box<dyn std::future::Future<Output = ReportSaveOutcome>>>;

/// Parameters passed to the host's opt-in EU LOTL → Member State TSL sync callback.
#[derive(Clone, Debug)]
pub struct LotlSyncRequest {
    /// Signed document bytes being inspected.
    pub document_bytes: Vec<u8>,
    /// Detached original bytes when present.
    pub original_bytes: Option<Vec<u8>>,
    /// 2-letter EU/EEA Member State territory code (e.g. `"ES"`, `"FR"`, `"DE"`).
    pub territory: String,
    /// True only when the user explicitly opted in to online OCSP/CRL lookup.
    pub fetch_online_revocation: bool,
    /// Optional raw EU DSS `constraint.xml` validation policy bytes selected by the user.
    pub policy_xml: Option<Vec<u8>>,
    /// Certificate path temporal validation model (`Shell`, `Chain`, or `Hybrid`).
    pub validation_model: ValidationModel,
}

/// Parameters passed to the host's opt-in trust/revocation check callback.
#[derive(Clone, Debug)]
pub struct TrustCheckRequest {
    /// Signed document bytes being inspected.
    pub document_bytes: Vec<u8>,
    /// Detached original bytes when present.
    pub original_bytes: Option<Vec<u8>>,
    /// True only when the user explicitly opted in to online OCSP/CRL lookup.
    pub fetch_online_revocation: bool,
    /// Optional raw EU DSS `constraint.xml` validation policy bytes selected by the user.
    pub policy_xml: Option<Vec<u8>>,
    /// Certificate path temporal validation model (`Shell`, `Chain`, or `Hybrid`).
    pub validation_model: ValidationModel,
}

/// Outcome of an opt-in trust / revocation check.
#[derive(Clone, Debug)]
pub enum TrustCheckOutcome {
    /// Updated verification result and ETSI EN 319 102-1 report containing chain/revocation/TSL findings.
    Updated {
        /// Updated signature verification summary.
        verification: Verification,
        /// Updated ETSI EN 319 102-1 / TS 119 172-4 validation report.
        etsi_report: DocumentValidationReport,
    },
    /// User cancelled the trust-anchor / TSL picker.
    Cancelled,
    /// Trust file was unreadable or check failed.
    Failed,
}

/// Async result returned by the host's opt-in trust check callback.
pub type TrustCheckResult = std::pin::Pin<Box<dyn std::future::Future<Output = TrustCheckOutcome>>>;

/// Parameters passed to the host's opt-in LTV (B-LT / B-LTA) upgrade callback.
#[derive(Clone, Debug)]
pub struct LtvUpgradeRequest {
    /// Source signed document filename.
    pub filename: String,
    /// Source signed document bytes.
    pub document_bytes: Vec<u8>,
    /// Detached original bytes when present.
    pub original_bytes: Option<Vec<u8>>,
    /// True only when the user explicitly authorized online OCSP/CRL fetching.
    pub fetch_online_revocation: bool,
    /// True only when the user explicitly authorized attaching an archive/document timestamp.
    pub include_timestamp: bool,
}

/// Outcome of an opt-in LTV (B-LT / B-LTA) upgrade save.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LtvUpgradeOutcome {
    /// Upgraded LTV file saved privately at the returned display path.
    Saved(String),
    /// User cancelled the picker or save dialog.
    Cancelled,
    /// Destination path already existed (never overwritten).
    DestinationExists,
    /// Upgrade failed (unsupported format, missing TSA, or network/encoding error).
    Failed,
}

/// Async result returned by the host's opt-in LTV upgrade callback.
pub type LtvUpgradeResult = std::pin::Pin<Box<dyn std::future::Future<Output = LtvUpgradeOutcome>>>;

#[derive(Clone)]
struct VerifiedEntry {
    id: u64,
    document: SelectedDocument,
    original_name: Option<String>,
    original_bytes: Option<Vec<u8>>,
    result: Option<Verification>,
    etsi_report: Option<DocumentValidationReport>,
}

fn entry_badge(result: Option<&Verification>, es: bool) -> (&'static str, BadgeVariant) {
    match result {
        None => (tr(es, "Comprobando…", "Checking…"), BadgeVariant::Secondary),
        Some(Verification::Unsigned) => (tr(es, "Sin firma", "Unsigned"), BadgeVariant::Secondary),
        Some(Verification::NeedsOriginal) => (
            tr(es, "Falta original", "Needs original"),
            BadgeVariant::Warning,
        ),
        Some(Verification::Invalid) => (tr(es, "No válida", "Invalid"), BadgeVariant::Destructive),
        Some(Verification::Unsupported) => (
            tr(es, "No compatible", "Unsupported"),
            BadgeVariant::Warning,
        ),
        Some(Verification::Signatures(checks)) => {
            if checks
                .iter()
                .any(|sig| sig.check.status == Integrity::Invalid)
            {
                (tr(es, "No válida", "Invalid"), BadgeVariant::Destructive)
            } else if checks
                .iter()
                .any(|sig| sig.later_pdf_revision == Some(true))
            {
                (
                    tr(es, "Con cambios", "Later changes"),
                    BadgeVariant::Warning,
                )
            } else if checks
                .iter()
                .all(|sig| sig.check.status == Integrity::Valid)
                && !checks.is_empty()
            {
                let has_valid_ts = checks.iter().any(|sig| {
                    sig.check.is_document_timestamp
                        || sig
                            .check
                            .timestamp
                            .as_ref()
                            .is_some_and(|ts| ts.status == Integrity::Valid)
                });
                if has_valid_ts {
                    (tr(es, "Íntegra · -T", "Intact · -T"), BadgeVariant::Success)
                } else {
                    (tr(es, "Íntegra", "Intact"), BadgeVariant::Success)
                }
            } else {
                (
                    tr(es, "No compatible", "Unsupported"),
                    BadgeVariant::Secondary,
                )
            }
        }
        Some(_) => (
            tr(es, "No compatible", "Unsupported"),
            BadgeVariant::Secondary,
        ),
    }
}

fn is_entry_intact(result: Option<&Verification>) -> bool {
    matches!(
        result,
        Some(Verification::Signatures(checks))
            if !checks.is_empty()
                && checks.iter().all(|sig| sig.check.status == Integrity::Valid)
                && !checks.iter().any(|sig| sig.later_pdf_revision == Some(true))
    )
}

/// Read-only verification UI. The host supplies its document picker and optional
/// multi-file picker, file-drop reader, and private report-export handler.
#[component]
pub fn VerificationPage(
    on_pick: Callback<usize, DocumentPicker>,
    #[props(default)] on_pick_many: Option<Callback<usize, MultiDocumentPicker>>,
    #[props(default)] on_drop_file: Option<Callback<(PathBuf, usize), DocumentPicker>>,
    #[props(default)] native_drop: Option<Signal<Option<Vec<PathBuf>>>>,
    #[props(default)] on_save_report: Option<Callback<VerificationReportFile, ReportSaveResult>>,
    #[props(default)] on_check_trust: Option<Callback<TrustCheckRequest, TrustCheckResult>>,
    #[props(default)] on_sync_lotl: Option<Callback<LotlSyncRequest, TrustCheckResult>>,
    #[props(default)] on_upgrade_ltv: Option<Callback<LtvUpgradeRequest, LtvUpgradeResult>>,
) -> Element {
    let es = use_spanish();
    let mut incoming = use_verification_input();
    let mut entries = use_signal(Vec::<VerifiedEntry>::new);
    let mut active_index = use_signal(|| 0_usize);
    let mut next_id = use_signal(|| 1_u64);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| false);
    let mut batch_limit_notice = use_signal(|| false);
    let mut drop_active = use_signal(|| false);
    let mut copied = use_signal(|| false);
    let mut save_notice = use_signal(|| None::<ReportSaveOutcome>);
    let mut allow_online_revocation = use_signal(|| false);
    let mut include_ltv_timestamp = use_signal(|| false);
    let mut lotl_territory = use_signal(|| "ES".to_owned());
    let mut trust_notice = use_signal(|| None::<&'static str>);
    let mut ltv_notice = use_signal(|| None::<LtvUpgradeOutcome>);
    let mut policy_xml_state = use_signal(|| None::<(String, Vec<u8>)>);
    let mut policy_error = use_signal(|| false);
    let mut validation_model = use_signal(|| ValidationModel::Shell);
    let mut standalone_cert = use_signal(|| None::<(String, CertificateValidationReport)>);
    let mut standalone_ts = use_signal(|| None::<(String, StandaloneTimestampValidationReport)>);
    let mut standalone_eaa =
        use_signal(|| None::<(String, EaaValidationReport, Vec<(String, String)>)>);
    let mut standalone_lote = use_signal(|| None::<(String, LoTESummary)>);
    let mut standalone_qwac = use_signal(|| None::<(String, QwacValidationReport)>);
    let mut standalone_pdfa = use_signal(|| None::<(String, PdfAAuditReport)>);
    let mut standalone_error = use_signal(|| false);

    let mut verify_batch = move |inputs: Vec<SelectedDocument>, replace: bool| {
        if inputs.is_empty() {
            return;
        }
        busy.set(true);
        error.set(false);
        copied.set(false);
        save_notice.set(None);
        batch_limit_notice.set(false);

        let existing_len = if replace { 0 } else { entries.peek().len() };
        let capacity = MAX_VERIFY_BATCH.saturating_sub(existing_len);
        if inputs.len() > capacity {
            batch_limit_notice.set(true);
        }
        let accepted: Vec<SelectedDocument> = inputs.into_iter().take(capacity).collect();
        if accepted.is_empty() {
            busy.set(false);
            return;
        }

        let mut new_ids = Vec::with_capacity(accepted.len());
        let mut work = Vec::with_capacity(accepted.len());
        let pool: Vec<(u64, SelectedDocument, Option<Verification>)>;
        {
            let mut list = entries.write();
            if replace {
                list.clear();
            }
            let first_new_idx = list.len();
            for doc in accepted {
                let id = *next_id.peek();
                *next_id.write() += 1;
                new_ids.push(id);
                work.push((id, doc.clone()));
                list.push(VerifiedEntry {
                    id,
                    document: doc,
                    original_name: None,
                    original_bytes: None,
                    result: None,
                    etsi_report: None,
                });
            }
            pool = list
                .iter()
                .map(|entry| (entry.id, entry.document.clone(), entry.result.clone()))
                .collect();
            active_index.set(first_new_idx);
        }

        struct BatchOutcome {
            id: u64,
            verification: Verification,
            etsi_report: DocumentValidationReport,
            paired_original: Option<(String, Vec<u8>)>,
        }

        let (send, receive) = async_channel::bounded(1);
        let started = std::thread::Builder::new()
            .name("signature-verification".into())
            .spawn(move || {
                let offline_policy = EtsiValidationPolicy::default();
                let mut results: Vec<BatchOutcome> = work
                    .into_iter()
                    .map(|(id, doc)| {
                        let verification = verification::verify(doc.bytes(), None);
                        let etsi_report = validate_document(doc.bytes(), None, &offline_policy);
                        BatchOutcome {
                            id,
                            verification,
                            etsi_report,
                            paired_original: None,
                        }
                    })
                    .collect();

                // Collect every entry that needs an original (newly verified or previously waiting)
                // and try pairing ONLY against other documents already loaded in this batch.
                let mut waiting_ids: Vec<u64> = results
                    .iter()
                    .filter(|item| item.verification == Verification::NeedsOriginal)
                    .map(|item| item.id)
                    .collect();
                for (id, _, existing_res) in &pool {
                    if *existing_res == Some(Verification::NeedsOriginal)
                        && !waiting_ids.contains(id)
                    {
                        waiting_ids.push(*id);
                    }
                }
                for sig_id in waiting_ids {
                    let Some((_, sig_doc, _)) = pool.iter().find(|(id, _, _)| *id == sig_id) else {
                        continue;
                    };
                    let candidates: Vec<(u64, &str)> = pool
                        .iter()
                        .filter(|(id, doc, _)| {
                            *id != sig_id && doc.bytes().len() <= verification::MAX_ORIGINAL_BYTES
                        })
                        .map(|(id, doc, _)| (*id, doc.name()))
                        .collect();
                    if let Some(orig_id) = find_matching_original_id(sig_doc.name(), &candidates) {
                        if let Some((_, orig_doc, _)) =
                            pool.iter().find(|(id, _, _)| *id == orig_id)
                        {
                            let rechecked =
                                verification::verify(sig_doc.bytes(), Some(orig_doc.bytes()));
                            let rechecked_etsi = validate_document(
                                sig_doc.bytes(),
                                Some(orig_doc.bytes()),
                                &offline_policy,
                            );
                            let orig_pair =
                                Some((orig_doc.name().to_owned(), orig_doc.bytes().to_vec()));
                            if let Some(slot) = results.iter_mut().find(|item| item.id == sig_id) {
                                slot.verification = rechecked;
                                slot.etsi_report = rechecked_etsi;
                                slot.paired_original = orig_pair;
                            } else {
                                results.push(BatchOutcome {
                                    id: sig_id,
                                    verification: rechecked,
                                    etsi_report: rechecked_etsi,
                                    paired_original: orig_pair,
                                });
                            }
                        }
                    }
                }
                let _ = send.try_send(results);
            });
        if started.is_err() {
            busy.set(false);
            error.set(true);
            return;
        }
        spawn(async move {
            match receive.recv().await {
                Ok(outcomes) => {
                    let mut list = entries.write();
                    for outcome in outcomes {
                        if let Some(entry) = list.iter_mut().find(|e| e.id == outcome.id) {
                            if let Some((orig_name, orig_bytes)) = outcome.paired_original {
                                entry.original_name = Some(orig_name);
                                entry.original_bytes = Some(orig_bytes);
                            }
                            entry.result = Some(outcome.verification);
                            entry.etsi_report = Some(outcome.etsi_report);
                        }
                    }
                }
                Err(_) => error.set(true),
            }
            busy.set(false);
        });
    };

    let mut verify_original_for = move |entry_id: u64, original: SelectedDocument| {
        let Some(doc) = entries
            .peek()
            .iter()
            .find(|e| e.id == entry_id)
            .map(|e| e.document.clone())
        else {
            busy.set(false);
            return;
        };
        busy.set(true);
        error.set(false);
        copied.set(false);
        save_notice.set(None);
        let original_name = original.name().to_owned();
        let original_bytes = original.bytes().to_vec();
        let (send, receive) = async_channel::bounded(1);
        let started = std::thread::Builder::new()
            .name("signature-verification".into())
            .spawn(move || {
                let checked = verification::verify(doc.bytes(), Some(original.bytes()));
                let etsi = validate_document(
                    doc.bytes(),
                    Some(original.bytes()),
                    &EtsiValidationPolicy::default(),
                );
                let _ = send.try_send((checked, etsi));
            });
        if started.is_err() {
            busy.set(false);
            error.set(true);
            return;
        }
        spawn(async move {
            match receive.recv().await {
                Ok((checked, etsi)) => {
                    let mut list = entries.write();
                    if let Some(entry) = list.iter_mut().find(|e| e.id == entry_id) {
                        entry.original_name = Some(original_name);
                        entry.original_bytes = Some(original_bytes);
                        entry.result = Some(checked);
                        entry.etsi_report = Some(etsi);
                    }
                }
                Err(_) => error.set(true),
            }
            busy.set(false);
        });
    };

    use_effect(move || {
        if incoming.read().is_some() {
            let input = incoming.write().take();
            if let Some(input) = input {
                verify_batch(vec![input], true);
            }
        }
    });

    let mut choose_files = move |append: bool| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error.set(false);
        spawn(async move {
            if let Some(pick_many) = on_pick_many {
                match pick_many
                    .call(verification::MAX_SIGNED_DOCUMENT_BYTES)
                    .await
                {
                    Ok(files) if !files.is_empty() => {
                        verify_batch(files, !append);
                        return;
                    }
                    Ok(_) => (),
                    Err(()) => error.set(true),
                }
            } else {
                match on_pick.call(verification::MAX_SIGNED_DOCUMENT_BYTES).await {
                    Ok(Some(input)) => {
                        verify_batch(vec![input], !append);
                        return;
                    }
                    Ok(None) => (),
                    Err(()) => error.set(true),
                }
            }
            busy.set(false);
        });
    };

    let mut choose_original = move |entry_id: u64| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error.set(false);
        spawn(async move {
            match on_pick.call(verification::MAX_ORIGINAL_BYTES).await {
                Ok(Some(original)) => {
                    verify_original_for(entry_id, original);
                    return;
                }
                Ok(None) => (),
                Err(()) => error.set(true),
            }
            busy.set(false);
        });
    };

    let read_dropped_paths = EventHandler::new(move |paths: Vec<PathBuf>| {
        let Some(drop_reader) = on_drop_file else {
            return;
        };
        if *busy.peek() || paths.is_empty() {
            return;
        }
        busy.set(true);
        error.set(false);
        batch_limit_notice.set(false);
        spawn(async move {
            let mut docs = Vec::new();
            let mut any_error = false;
            let capped = paths.len() > MAX_VERIFY_BATCH;
            for path in paths.into_iter().take(MAX_VERIFY_BATCH) {
                match drop_reader
                    .call((path, verification::MAX_SIGNED_DOCUMENT_BYTES))
                    .await
                {
                    Ok(Some(doc)) => docs.push(doc),
                    Ok(None) => (),
                    Err(()) => any_error = true,
                }
            }
            if capped {
                batch_limit_notice.set(true);
            }
            if !docs.is_empty() {
                verify_batch(docs, false);
                if any_error {
                    error.set(true);
                }
                return;
            }
            if any_error {
                error.set(true);
            }
            busy.set(false);
        });
    });

    use_effect(move || {
        if let Some(mut slot) = native_drop {
            if slot.read().is_some() {
                let paths = slot.write().take();
                if let Some(paths) = paths {
                    read_dropped_paths.call(paths);
                }
            }
        }
    });

    let mut export_report = move |as_json: bool| {
        let Some(save_cb) = on_save_report else {
            return;
        };
        if *busy.peek() {
            return;
        }
        let snapshot = entries.peek().clone();
        let completed: Vec<VerifiedDocumentReport<'_>> = snapshot
            .iter()
            .filter_map(|entry| {
                entry
                    .result
                    .as_ref()
                    .map(|verification| VerifiedDocumentReport {
                        filename: entry.document.name(),
                        size_bytes: entry.document.bytes().len(),
                        original_name: entry.original_name.as_deref(),
                        verification,
                    })
            })
            .collect();
        if completed.is_empty() {
            return;
        }
        let (ext, content) = if as_json {
            ("json", format_json_report(&completed))
        } else {
            ("md", format_markdown_report(&completed, es))
        };
        let suggested_name = report_filename(&completed, ext);
        let bytes = content.into_bytes();
        let report_file = VerificationReportFile {
            filename: suggested_name,
            extension: ext.to_owned(),
            bytes,
        };
        busy.set(true);
        save_notice.set(None);
        spawn(async move {
            let outcome = save_cb.call(report_file).await;
            save_notice.set(Some(outcome));
            busy.set(false);
        });
    };

    let mut export_etsi_report = move |as_json: bool| {
        let Some(save_cb) = on_save_report else {
            return;
        };
        if *busy.peek() {
            return;
        }
        let list = entries.peek();
        let idx = if list.is_empty() {
            return;
        } else {
            (*active_index.peek()).min(list.len() - 1)
        };
        let Some(entry) = list.get(idx) else {
            return;
        };
        let Some(etsi_report) = entry.etsi_report.as_ref() else {
            return;
        };
        let opts = ReportExportOptions::default();
        let rendered = if as_json {
            etsi_report.to_etsi_json(&opts)
        } else {
            etsi_report.to_etsi_xml(&opts)
        };
        let Ok(content) = rendered else {
            save_notice.set(Some(ReportSaveOutcome::Failed));
            return;
        };
        let ext = if as_json { "json" } else { "xml" };
        let report_file = VerificationReportFile {
            filename: etsi_report_filename(entry.document.name(), ext),
            extension: ext.to_owned(),
            bytes: content.into_bytes(),
        };
        drop(list);
        busy.set(true);
        save_notice.set(None);
        spawn(async move {
            let outcome = save_cb.call(report_file).await;
            save_notice.set(Some(outcome));
            busy.set(false);
        });
    };

    let mut export_dss_report = move |kind: &'static str, as_json: bool| {
        let Some(save_cb) = on_save_report else {
            return;
        };
        if *busy.peek() {
            return;
        }
        let list = entries.peek();
        let idx = if list.is_empty() {
            return;
        } else {
            (*active_index.peek()).min(list.len() - 1)
        };
        let Some(entry) = list.get(idx) else {
            return;
        };
        let Some(etsi_report) = entry.etsi_report.as_ref() else {
            return;
        };
        let ctx = DssReportContext {
            document_name: Some(entry.document.name().to_owned()),
            policy_name: policy_xml_state.peek().as_ref().map(|(n, _)| n.clone()),
            validation_time: Some(etsi_report.validation_time),
            ..DssReportContext::default()
        };
        let opts = ReportExportOptions::default();
        let rendered = match (kind, as_json) {
            ("diagnostic", false) => etsi_report.to_dss_diagnostic_xml(&ctx, &opts),
            ("diagnostic", true) => etsi_report.to_dss_diagnostic_json(&ctx, &opts),
            ("detailed", false) => etsi_report.to_dss_detailed_xml(&ctx, &opts),
            ("detailed", true) => etsi_report.to_dss_detailed_json(&ctx, &opts),
            ("simple", false) => etsi_report.to_dss_simple_xml(&ctx, &opts),
            _ => etsi_report.to_dss_simple_json(&ctx, &opts),
        };
        let Ok(content) = rendered else {
            save_notice.set(Some(ReportSaveOutcome::Failed));
            return;
        };
        let ext = if as_json { "json" } else { "xml" };
        let stem = entry
            .document
            .name()
            .rsplit_once('.')
            .map_or(entry.document.name(), |(s, _)| s);
        let report_file = VerificationReportFile {
            filename: format!("{stem}-dss-{kind}.{ext}"),
            extension: ext.to_owned(),
            bytes: content.into_bytes(),
        };
        drop(list);
        busy.set(true);
        save_notice.set(None);
        spawn(async move {
            let outcome = save_cb.call(report_file).await;
            save_notice.set(Some(outcome));
            busy.set(false);
        });
    };

    let mut pick_policy_xml = move || {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        policy_error.set(false);
        let fut = on_pick.call(2 * 1024 * 1024);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    match parse_validation_policy_xml(doc.bytes()) {
                        Ok(parsed) => {
                            let label = parsed.name.unwrap_or_else(|| doc.name().to_owned());
                            let mut pol = parsed.policy;
                            pol.validation_model = *validation_model.peek();
                            policy_xml_state.set(Some((label, doc.bytes().to_vec())));
                            // Re-run offline ETSI validation on all loaded entries with the new policy.
                            let mut list = entries.write();
                            for entry in list.iter_mut() {
                                entry.etsi_report = Some(validate_document(
                                    entry.document.bytes(),
                                    entry.original_bytes.as_deref(),
                                    &pol,
                                ));
                            }
                        }
                        Err(_) => policy_error.set(true),
                    }
                }
                Ok(None) => {}
                Err(()) => policy_error.set(true),
            }
            busy.set(false);
        });
    };

    let mut inspect_standalone_artifact = move |is_timestamp: bool| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        standalone_error.set(false);
        let fut = on_pick.call(4 * 1024 * 1024);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let mut pol = policy_xml_state
                        .peek()
                        .as_ref()
                        .and_then(|(_, raw)| parse_validation_policy_xml(raw).ok())
                        .map(|p| p.policy)
                        .unwrap_or_default();
                    pol.validation_model = *validation_model.peek();
                    pol.require_revocation_check = false;
                    if is_timestamp {
                        let rep = validate_timestamp_token(doc.bytes(), None, &pol);
                        standalone_ts.set(Some((doc.name().to_owned(), rep)));
                        standalone_cert.set(None);
                        standalone_eaa.set(None);
                        standalone_lote.set(None);
                        standalone_qwac.set(None);
                        standalone_pdfa.set(None);
                    } else {
                        let rep = validate_certificate(doc.bytes(), &[], &[], &[], &pol);
                        standalone_cert.set(Some((doc.name().to_owned(), rep)));
                        standalone_ts.set(None);
                        standalone_eaa.set(None);
                        standalone_lote.set(None);
                        standalone_qwac.set(None);
                        standalone_pdfa.set(None);
                    }
                }
                Ok(None) => {}
                Err(()) => standalone_error.set(true),
            }
            busy.set(false);
        });
    };

    let mut inspect_eidas2_artifact = move |kind: u8| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        standalone_error.set(false);
        let fut = on_pick.call(8 * 1024 * 1024);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let pol = EtsiValidationPolicy {
                        require_revocation_check: false,
                        ..EtsiValidationPolicy::default()
                    };
                    standalone_cert.set(None);
                    standalone_ts.set(None);
                    standalone_eaa.set(None);
                    standalone_lote.set(None);
                    standalone_qwac.set(None);
                    standalone_pdfa.set(None);
                    match kind {
                        // 0 = EAA / PID (SD-JWT VC or ISO 18013-5 mdoc)
                        0 => {
                            let bytes = doc.bytes();
                            let now = std::time::SystemTime::now();
                            let parsed = if let Ok(text) = std::str::from_utf8(bytes) {
                                if text.trim().contains('~') {
                                    eaa::verify_sd_jwt(text.trim(), None, None, None).ok().map(
                                        |sd| {
                                            let claims = sd
                                                .disclosed_claims
                                                .iter()
                                                .map(|(k, v)| (k.clone(), v.to_string()))
                                                .collect::<Vec<_>>();
                                            let rep = validate_eaa_qualification(
                                                &EaaQualificationInput {
                                                    format: EaaFormat::SdJwtVc,
                                                    credential_type: sd
                                                        .vct
                                                        .unwrap_or_else(|| "SD-JWT".into()),
                                                    signature_valid: true,
                                                    holder_binding_valid: sd
                                                        .key_binding
                                                        .map(|k| k.sd_hash_matched),
                                                    issuer_cert_der: sd.issuer_cert_der,
                                                    issuer_chain_der: sd.issuer_chain_der,
                                                    issued_at: sd.issued_at,
                                                    not_before: sd.not_before,
                                                    expires_at: sd.expires_at,
                                                    attestation_status: AttestationStatus::Unknown,
                                                    crls_der: Vec::new(),
                                                    ocsps_der: Vec::new(),
                                                    trusted_lists: &[],
                                                    lotes: &[],
                                                },
                                                &pol,
                                                now,
                                            );
                                            (rep, claims)
                                        },
                                    )
                                } else {
                                    None
                                }
                            } else {
                                eaa::verify_mdoc(bytes, None, None)
                                    .ok()
                                    .and_then(|mut docs| docs.drain(..).next())
                                    .map(|md| {
                                        let claims = md
                                            .attributes
                                            .iter()
                                            .map(|a| {
                                                (
                                                    format!(
                                                        "{} / {}",
                                                        a.namespace, a.element_identifier
                                                    ),
                                                    format!("{:?}", a.element_value),
                                                )
                                            })
                                            .collect::<Vec<_>>();
                                        let rep = validate_eaa_qualification(
                                            &EaaQualificationInput {
                                                format: EaaFormat::Mdoc,
                                                credential_type: md.doc_type,
                                                signature_valid: true,
                                                holder_binding_valid: md.device_signed_verified,
                                                issuer_cert_der: md.issuer_cert_der,
                                                issuer_chain_der: md.issuer_chain_der,
                                                issued_at: None,
                                                not_before: None,
                                                expires_at: None,
                                                attestation_status: AttestationStatus::Unknown,
                                                crls_der: Vec::new(),
                                                ocsps_der: Vec::new(),
                                                trusted_lists: &[],
                                                lotes: &[],
                                            },
                                            &pol,
                                            now,
                                        );
                                        (rep, claims)
                                    })
                            };
                            if let Some((rep, claims)) = parsed {
                                standalone_eaa.set(Some((doc.name().to_owned(), rep, claims)));
                            } else {
                                standalone_error.set(true);
                            }
                        }
                        // 1 = LoTE / LoLoTE (ETSI TS 119 602 JSON/XML)
                        1 => match parse_lote(doc.bytes()) {
                            Ok(summary) => {
                                standalone_lote.set(Some((doc.name().to_owned(), summary)));
                            }
                            Err(_) => standalone_error.set(true),
                        },
                        // 2 = QWAC certificate (1-QWAC / 2-QWAC offline check)
                        2 => {
                            let input = QwacValidationInput {
                                tls_cert_chain_der: vec![doc.bytes().to_vec()],
                                ..QwacValidationInput::default()
                            };
                            let rep = validate_qwac(&input, &pol);
                            standalone_qwac.set(Some((doc.name().to_owned(), rep)));
                        }
                        // 3 = PDF/A-1/2/3/4 conformance audit (ISO 19005)
                        _ => match audit_pdfa(doc.bytes()) {
                            Ok(rep) => {
                                standalone_pdfa.set(Some((doc.name().to_owned(), rep)));
                            }
                            Err(_) => standalone_error.set(true),
                        },
                    }
                }
                Ok(None) => {}
                Err(()) => standalone_error.set(true),
            }
            busy.set(false);
        });
    };

    let list = entries.read();
    let count = list.len();
    let current_index = if count == 0 {
        0
    } else {
        active_index().min(count - 1)
    };
    let active = list.get(current_index).cloned();
    let intact_count = list
        .iter()
        .filter(|e| is_entry_intact(e.result.as_ref()))
        .count();
    let verified_count = list.iter().filter(|e| e.result.is_some()).count();
    let issue_count = verified_count.saturating_sub(intact_count);
    let rows: Vec<(u64, String, usize, &'static str, BadgeVariant)> = list
        .iter()
        .map(|entry| {
            let (badge_text, badge_variant) = entry_badge(entry.result.as_ref(), es);
            (
                entry.id,
                entry.document.name().to_owned(),
                entry.document.bytes().len(),
                badge_text,
                badge_variant,
            )
        })
        .collect();
    drop(list);

    let supports_drop = on_drop_file.is_some();
    let supports_many = on_pick_many.is_some() || supports_drop;

    rsx! {
        main { class: "page verification-page",
            PageHeading {
                title: tr(es, "Verificar firma", "Verify signature").to_owned(),
                subtitle: tr(es, "Comprueba la integridad de firmas PDF, CAdES y XAdES sin salir del dispositivo.", "Check PDF, CAdES and XAdES signature integrity offline.").to_owned(),
            }
            Card {
                id: "verify-drop-zone",
                class: if supports_drop { "verification-entry drop-zone".to_owned() } else { "verification-entry".to_owned() },
                "data-drop-active": if drop_active() { "true" } else { "false" },
                ondragover: move |event: DragEvent| {
                    if supports_drop {
                        event.prevent_default();
                        if !busy() && !*drop_active.peek() {
                            drop_active.set(true);
                        }
                    }
                },
                ondragleave: move |_| drop_active.set(false),
                ondrop: move |event: DragEvent| {
                    if supports_drop {
                        event.prevent_default();
                        drop_active.set(false);
                        let paths: Vec<PathBuf> = event
                            .files()
                            .into_iter()
                            .map(|file| file.path())
                            .collect();
                        if !paths.is_empty() {
                            read_dropped_paths.call(paths);
                        }
                    }
                },
                if let Some(entry) = active.as_ref().filter(|_| count == 1) {
                    Item {
                        label: entry.document.name().to_owned(),
                        icon: Icon::Document,
                        description: format_bytes(entry.document.bytes().len()),
                    }
                } else if count > 1 {
                    h2 {
                        if es {
                            "{count} archivos cargados ({intact_count} íntegros, {issue_count} con avisos)"
                        } else {
                            "{count} files loaded ({intact_count} intact, {issue_count} with notices)"
                        }
                    }
                } else {
                    h2 {
                        if supports_many {
                            {tr(es, "Elige o arrastra uno o varios archivos firmados", "Choose or drop one or more signed files")}
                        } else {
                            {tr(es, "Elige un archivo firmado", "Choose a signed file")}
                        }
                    }
                }
                div { class: "actions",
                    Button { variant: ButtonVariant::Primary, disabled: busy(), onclick: move |_| choose_files(false),
                        if count > 0 {
                            if supports_many {
                                {tr(es, "Elegir otros archivos…", "Choose other files…")}
                            } else {
                                {tr(es, "Elegir otro archivo…", "Choose another file…")}
                            }
                        } else if supports_many {
                            {tr(es, "Elegir archivos…", "Choose files…")}
                        } else {
                            {tr(es, "Elegir archivo…", "Choose file…")}
                        }
                    }
                    if supports_many && count > 0 && count < MAX_VERIFY_BATCH {
                        Button { variant: ButtonVariant::Outline, disabled: busy(), onclick: move |_| choose_files(true),
                            {tr(es, "Añadir más…", "Add more…")}
                        }
                    }
                    if count > 0 {
                        Button {
                            variant: ButtonVariant::Ghost,
                            disabled: busy(),
                            onclick: move |_| {
                                entries.write().clear();
                                active_index.set(0);
                                copied.set(false);
                                save_notice.set(None);
                                batch_limit_notice.set(false);
                            },
                            {tr(es, "Limpiar", "Clear")}
                        }
                    }
                }
                if busy() { Alert { variant: AlertVariant::Info, {tr(es, "Comprobando firma…", "Checking signature…")} } }
                if error() { Alert { variant: AlertVariant::Destructive, {tr(es, "No se pudo leer uno o más archivos.", "Could not read one or more files.")} } }
                if batch_limit_notice() {
                    Alert { variant: AlertVariant::Warning,
                        {tr(es, "Se muestran los primeros 20 archivos del lote.", "Showing the first 20 files in the batch.")}
                    }
                }
            }

            if count > 1 {
                Card { class: "doc-queue".to_owned(),
                    div { class: "doc-queue-header",
                        h3 { {tr(es, "Archivos verificados", "Verified files")} " ({count})" }
                    }
                    ul { class: "doc-queue-list", role: "list",
                        for (idx, (entry_id, name, size, badge_text, badge_variant)) in rows.into_iter().enumerate() {
                            li {
                                key: "verify-row-{entry_id}",
                                class: "doc-queue-item",
                                "data-interactive": "true",
                                "data-active": if idx == current_index { "true" } else { "false" },
                                button {
                                    r#type: "button",
                                    class: "doc-queue-select",
                                    disabled: busy(),
                                    aria_current: (idx == current_index).then_some("true"),
                                    onclick: move |_| {
                                        copied.set(false);
                                        active_index.set(idx);
                                    },
                                    span { class: "doc-queue-index", "{idx + 1}" }
                                    span { class: "doc-queue-meta",
                                        span { class: "doc-queue-name", title: "{name}", "{name}" }
                                        span { class: "doc-queue-sub", "{format_bytes(size)}" }
                                    }
                                }
                                span { class: "doc-queue-trailing",
                                    Badge { variant: badge_variant, "{badge_text}" }
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Icon,
                                        disabled: busy(),
                                        aria_label: tr(es, "Quitar archivo", "Remove file"),
                                        onclick: move |_| {
                                            let mut list = entries.write();
                                            if idx < list.len() {
                                                list.remove(idx);
                                            }
                                            let len = list.len();
                                            drop(list);
                                            if len == 0 {
                                                active_index.set(0);
                                            } else if active_index() >= len {
                                                active_index.set(len - 1);
                                            }
                                        },
                                        AppIcon { icon: Icon::Close }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if verified_count > 0 && on_save_report.is_some() {
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-export-md",
                        disabled: busy(),
                        onclick: move |_| export_report(false),
                        {tr(es, "Guardar informe (.md)…", "Save report (.md)…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-export-json",
                        disabled: busy(),
                        onclick: move |_| export_report(true),
                        {tr(es, "Guardar JSON…", "Save JSON…")}
                    }
                    if active
                        .as_ref()
                        .and_then(|e| e.etsi_report.as_ref())
                        .is_some_and(|r| !r.signatures.is_empty())
                    {
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-etsi-xml",
                            disabled: busy(),
                            onclick: move |_| export_etsi_report(false),
                            {tr(es, "Exportar ETSI XML…", "Export ETSI XML…")}
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-etsi-json",
                            disabled: busy(),
                            onclick: move |_| export_etsi_report(true),
                            {tr(es, "Exportar ETSI JSON…", "Export ETSI JSON…")}
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-dss-simple",
                            disabled: busy(),
                            onclick: move |_| export_dss_report("simple", false),
                            {tr(es, "DSS Simple XML…", "DSS Simple XML…")}
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-dss-detailed",
                            disabled: busy(),
                            onclick: move |_| export_dss_report("detailed", false),
                            {tr(es, "DSS Detallado XML…", "DSS Detailed XML…")}
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-dss-diagnostic",
                            disabled: busy(),
                            onclick: move |_| export_dss_report("diagnostic", false),
                            {tr(es, "DSS Diagnóstico XML…", "DSS Diagnostic XML…")}
                        }
                    }
                }
                match save_notice() {
                    Some(ReportSaveOutcome::Saved) => rsx! {
                        Alert { variant: AlertVariant::Success,
                            {tr(es, "Informe de verificación guardado de forma privada.", "Verification report saved privately.")}
                        }
                    },
                    Some(ReportSaveOutcome::DestinationExists) => rsx! {
                        Alert { variant: AlertVariant::Warning,
                            {tr(es, "El archivo de destino ya existe. No se ha reemplazado.", "Destination file already exists. It was not overwritten.")}
                        }
                    },
                    Some(ReportSaveOutcome::Failed) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se pudo guardar el informe de verificación.", "Could not save the verification report.")}
                        }
                    },
                    Some(ReportSaveOutcome::Cancelled) | None => rsx! {},
                }
            }

            if let Some(entry) = active {
                if matches!(entry.result, Some(Verification::NeedsOriginal)) {
                    {
                        let entry_id_for_drop = entry.id;
                        rsx! {
                            Card {
                                class: if supports_drop { "drop-zone".to_owned() } else { String::new() },
                                ondragover: move |event: DragEvent| {
                                    if supports_drop {
                                        event.prevent_default();
                                    }
                                },
                                ondrop: move |event: DragEvent| {
                                    if supports_drop {
                                        event.prevent_default();
                                        if let (Some(drop_reader), Some(file)) =
                                            (on_drop_file, event.files().into_iter().next())
                                        {
                                            if *busy.peek() {
                                                return;
                                            }
                                            busy.set(true);
                                            error.set(false);
                                            let path = file.path();
                                            spawn(async move {
                                                match drop_reader
                                                    .call((path, verification::MAX_ORIGINAL_BYTES))
                                                    .await
                                                {
                                                    Ok(Some(orig)) => {
                                                        verify_original_for(entry_id_for_drop, orig);
                                                        return;
                                                    }
                                                    Ok(None) => (),
                                                    Err(()) => error.set(true),
                                                }
                                                busy.set(false);
                                            });
                                        }
                                    }
                                },
                                h2 { {tr(es, "Se necesita el documento original", "Original document required")} }
                                p { class: "supporting-text",
                                    if supports_drop {
                                        {tr(es, "Esta firma va separada del archivo. Arrastra o selecciona el documento exacto que se firmó.", "This signature is detached. Drop or select the exact file that was signed.")}
                                    } else {
                                        {tr(es, "Esta firma va separada del archivo. Selecciona el documento exacto que se firmó.", "This signature is detached. Select the exact file that was signed.")}
                                    }
                                }
                                Button { disabled: busy(), onclick: move |_| choose_original(entry.id),
                                    {tr(es, "Elegir original…", "Choose original…")}
                                }
                            }
                        }
                    }
                }
                match entry.result.as_ref() {
                    Some(Verification::Unsigned) => rsx! {
                        Alert { variant: AlertVariant::Info, {tr(es, "No se encontraron firmas digitales en este archivo.", "No digital signatures found in this file.")} }
                    },
                    Some(Verification::Invalid) => rsx! {
                        Alert { variant: AlertVariant::Destructive, {tr(es, "El archivo o la firma están dañados.", "The file or signature is invalid.")} }
                    },
                    Some(Verification::Unsupported) => rsx! {
                        Alert { variant: AlertVariant::Warning, {tr(es, "Formato no compatible con la verificación local.", "Unsupported format for local verification.")} }
                    },
                    Some(Verification::Signatures(checks)) => {
                        let report = format_verification_summary(entry.document.name(), checks, es);
                        rsx! {
                            section { class: "verification-results", aria_live: "polite",
                                div { class: "actions",
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        onclick: move |_| {
                                            let script = format!(
                                                "navigator.clipboard?.writeText({})",
                                                js_string_literal(&report)
                                            );
                                            let _ = document::eval(&script);
                                            copied.set(true);
                                        },
                                        AppIcon { icon: Icon::Copy }
                                        if copied() {
                                            {tr(es, "Resumen copiado", "Summary copied")}
                                        } else {
                                            {tr(es, "Copiar resumen", "Copy summary")}
                                        }
                                    }
                                    if let Some(orig_name) = entry.original_name.as_deref() {
                                        span { class: "supporting-text",
                                            {tr(es, "Original:", "Original:")} " " strong { "{orig_name}" }
                                        }
                                        Button {
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::Small,
                                            disabled: busy(),
                                            onclick: move |_| choose_original(entry.id),
                                            {tr(es, "Cambiar original…", "Change original…")}
                                        }
                                    }
                                }
                                for (index, signature) in checks.iter().enumerate() {
                                    SignatureResult {
                                        key: "{entry.id}-{index}",
                                        es,
                                        signature: signature.clone(),
                                        etsi: entry
                                            .etsi_report
                                            .as_ref()
                                            .and_then(|r| {
                                                r.signature_for_verification_index(checks, index)
                                            })
                                            .cloned(),
                                    }
                                }
                                if on_check_trust.is_some()
                                    || on_sync_lotl.is_some()
                                    || on_upgrade_ltv.is_some()
                                {
                                    {
                                        let entry_id_for_actions = entry.id;
                                        let doc_name_for_actions = entry.document.name().to_owned();
                                        let doc_bytes_for_actions = entry.document.bytes().to_vec();
                                        let orig_bytes_for_actions = entry.original_bytes.clone();
                                        let can_ltv = checks.iter().any(|s| {
                                            s.check.status == Integrity::Valid
                                                && matches!(
                                                    s.format,
                                                    firmica_core::verification::SignatureFormat::Pades
                                                        | firmica_core::verification::SignatureFormat::Cades
                                                        | firmica_core::verification::SignatureFormat::Xades
                                                        | firmica_core::verification::SignatureFormat::AsicS
                                                        | firmica_core::verification::SignatureFormat::AsicE
                                                        | firmica_core::verification::SignatureFormat::Jades
                                                )
                                        });
                                        let mut ocsp_urls = Vec::new();
                                        let mut crl_urls = Vec::new();
                                        for s in checks {
                                            if let Some(c) = &s.certificate {
                                                for u in &c.ocsp_urls {
                                                    if !ocsp_urls.contains(u) {
                                                        ocsp_urls.push(u.clone());
                                                    }
                                                }
                                                for u in &c.crl_urls {
                                                    if !crl_urls.contains(u) {
                                                        crl_urls.push(u.clone());
                                                    }
                                                }
                                            }
                                        }
                                        let has_rev_urls = !ocsp_urls.is_empty() || !crl_urls.is_empty();
                                        rsx! {
                                            Collapsible {
                                                title: tr(es, "Confianza (CA / TSL) y actualización LTV (opcional)", "Trust (CA / TSL) & LTV upgrade (opt-in)").to_owned(),
                                                if has_rev_urls {
                                                    p { class: "supporting-text",
                                                        {tr(es, "URLs de revocación declaradas en el certificado (solo se consultan si marcas la casilla):", "Revocation URLs declared in the certificate (only contacted if you opt in):")}
                                                    }
                                                    ul { class: "supporting-text",
                                                        for u in &ocsp_urls {
                                                            li { class: "wrap-value", "OCSP: {u}" }
                                                        }
                                                        for u in &crl_urls {
                                                            li { class: "wrap-value", "CRL: {u}" }
                                                        }
                                                    }
                                                    crate::CheckField {
                                                        id: "verify-optin-revocation".to_owned(),
                                                        checked: allow_online_revocation(),
                                                        disabled: busy(),
                                                        on_change: move |v| allow_online_revocation.set(v),
                                                        {tr(es, "Permitir consulta OCSP/CRL en línea a las URLs mostradas", "Allow online OCSP/CRL lookup to the URLs listed above")}
                                                    }
                                                }
                                                if can_ltv && on_upgrade_ltv.is_some() {
                                                    crate::CheckField {
                                                        id: "verify-optin-ltv-tsa".to_owned(),
                                                        checked: include_ltv_timestamp(),
                                                        disabled: busy(),
                                                        on_change: move |v| include_ltv_timestamp.set(v),
                                                        {tr(es, "Incluir sello de archivo/documento (B-LTA) con la TSA configurada", "Include archive/document timestamp (B-LTA) with configured TSA")}
                                                    }
                                                }
                                                div { class: "actions",
                                                    if let Some(check_trust) = on_check_trust {
                                                        {
                                                            let doc_b = doc_bytes_for_actions.clone();
                                                            let orig_b = orig_bytes_for_actions.clone();
                                                            rsx! {
                                                                Button {
                                                                    variant: ButtonVariant::Secondary,
                                                                    size: ButtonSize::Small,
                                                                    disabled: busy(),
                                                                    onclick: move |_| {
                                                                        busy.set(true);
                                                                        trust_notice.set(None);
                                                                        let fut = check_trust.call(TrustCheckRequest {
                                                                            document_bytes: doc_b.clone(),
                                                                            original_bytes: orig_b.clone(),
                                                                            fetch_online_revocation: allow_online_revocation(),
                                                                            policy_xml: policy_xml_state.peek().as_ref().map(|(_, b)| b.clone()),
                                                                            validation_model: validation_model(),
                                                                        });
                                                                        spawn(async move {
                                                                            match fut.await {
                                                                                TrustCheckOutcome::Updated {
                                                                                    verification: updated,
                                                                                    etsi_report,
                                                                                } => {
                                                                                    let mut list = entries.write();
                                                                                    if let Some(e) = list.iter_mut().find(|e| e.id == entry_id_for_actions) {
                                                                                        e.result = Some(updated);
                                                                                        e.etsi_report = Some(etsi_report);
                                                                                    }
                                                                                }
                                                                                TrustCheckOutcome::Cancelled => {}
                                                                                TrustCheckOutcome::Failed => {
                                                                                    trust_notice.set(Some(tr(
                                                                                        es,
                                                                                        "No se pudo leer el archivo de confianza (CA PEM/DER o TSL XML).",
                                                                                        "Could not read trust anchor file (CA PEM/DER or TSL XML).",
                                                                                    )));
                                                                                }
                                                                            }
                                                                            busy.set(false);
                                                                        });
                                                                    },
                                                                    {tr(es, "Comprobar confianza (CA / TSL)…", "Verify trust (CA / TSL)…")}
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if let Some(sync_lotl) = on_sync_lotl {
                                                        {
                                                            let doc_b = doc_bytes_for_actions.clone();
                                                            let orig_b = orig_bytes_for_actions.clone();
                                                            rsx! {
                                                                input {
                                                                    id: "verify-lotl-territory",
                                                                    r#type: "text",
                                                                    maxlength: 2,
                                                                    style: "width: 3.5rem; text-transform: uppercase;",
                                                                    aria_label: tr(es, "Territorio UE (ej. ES)", "EU territory (e.g. ES)"),
                                                                    value: "{lotl_territory}",
                                                                    disabled: busy(),
                                                                    oninput: move |e| {
                                                                        let cleaned: String = e
                                                                            .value()
                                                                            .chars()
                                                                            .filter(char::is_ascii_alphabetic)
                                                                            .take(2)
                                                                            .collect::<String>()
                                                                            .to_ascii_uppercase();
                                                                        lotl_territory.set(cleaned);
                                                                    },
                                                                }
                                                                Button {
                                                                    variant: ButtonVariant::Outline,
                                                                    size: ButtonSize::Small,
                                                                    id: "verify-sync-lotl",
                                                                    disabled: busy() || lotl_territory.read().len() != 2,
                                                                    onclick: move |_| {
                                                                        busy.set(true);
                                                                        trust_notice.set(None);
                                                                        let fut = sync_lotl.call(LotlSyncRequest {
                                                                            document_bytes: doc_b.clone(),
                                                                            original_bytes: orig_b.clone(),
                                                                            territory: lotl_territory.read().clone(),
                                                                            fetch_online_revocation: allow_online_revocation(),
                                                                            policy_xml: policy_xml_state.peek().as_ref().map(|(_, b)| b.clone()),
                                                                            validation_model: validation_model(),
                                                                        });
                                                                        spawn(async move {
                                                                            match fut.await {
                                                                                TrustCheckOutcome::Updated {
                                                                                    verification: updated,
                                                                                    etsi_report,
                                                                                } => {
                                                                                    let mut list = entries.write();
                                                                                    if let Some(e) = list.iter_mut().find(|e| e.id == entry_id_for_actions) {
                                                                                        e.result = Some(updated);
                                                                                        e.etsi_report = Some(etsi_report);
                                                                                    }
                                                                                }
                                                                                TrustCheckOutcome::Cancelled => {}
                                                                                TrustCheckOutcome::Failed => {
                                                                                    trust_notice.set(Some(tr(
                                                                                        es,
                                                                                        "No se pudo sincronizar o verificar la TSL de la UE mediante LOTL (comprueba el certificado del Diario Oficial y la red).",
                                                                                        "Could not sync or verify the EU TSL via LOTL (check the Official Journal signing certificate and network).",
                                                                                    )));
                                                                                }
                                                                            }
                                                                            busy.set(false);
                                                                        });
                                                                    },
                                                                    {tr(es, "Sincronizar TSL UE (LOTL)…", "Sync EU TSL (LOTL)…")}
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if can_ltv {
                                                        if let Some(upgrade_ltv) = on_upgrade_ltv {
                                                            {
                                                                let name_l = doc_name_for_actions.clone();
                                                                let doc_b = doc_bytes_for_actions.clone();
                                                                let orig_b = orig_bytes_for_actions.clone();
                                                                rsx! {
                                                                    Button {
                                                                        variant: ButtonVariant::Outline,
                                                                        size: ButtonSize::Small,
                                                                        disabled: busy(),
                                                                        onclick: move |_| {
                                                                            busy.set(true);
                                                                            ltv_notice.set(None);
                                                                            let fut = upgrade_ltv.call(LtvUpgradeRequest {
                                                                                filename: name_l.clone(),
                                                                                document_bytes: doc_b.clone(),
                                                                                original_bytes: orig_b.clone(),
                                                                                fetch_online_revocation: allow_online_revocation(),
                                                                                include_timestamp: include_ltv_timestamp(),
                                                                            });
                                                                            spawn(async move {
                                                                                ltv_notice.set(Some(fut.await));
                                                                                busy.set(false);
                                                                            });
                                                                        },
                                                                        {tr(es, "Actualizar a LTV (B-LT / B-LTA)…", "Upgrade to LTV (B-LT / B-LTA)…")}
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                div { class: "actions",
                                                    Button {
                                                        variant: ButtonVariant::Outline,
                                                        size: ButtonSize::Small,
                                                        id: "verify-load-policy-xml",
                                                        disabled: busy(),
                                                        onclick: move |_| pick_policy_xml(),
                                                        {tr(es, "Cargar política XML (constraint.xml)…", "Load XML policy (constraint.xml)…")}
                                                    }
                                                    if let Some((ref pol_name, _)) = *policy_xml_state.read() {
                                                        Badge { variant: BadgeVariant::Secondary, "{pol_name}" }
                                                        Button {
                                                            variant: ButtonVariant::Ghost,
                                                            size: ButtonSize::Small,
                                                            disabled: busy(),
                                                            onclick: move |_| policy_xml_state.set(None),
                                                            {tr(es, "Quitar política", "Clear policy")}
                                                        }
                                                    }
                                                }
                                                if policy_error() {
                                                    Alert { variant: AlertVariant::Destructive,
                                                        {tr(es, "Archivo constraint.xml no válido o no compatible.", "Invalid or unsupported constraint.xml file.")}
                                                    }
                                                }
                                                div { class: "actions",
                                                    span { class: "supporting-text", {tr(es, "Modelo de validación:", "Validation model:")} }
                                                    for (m, label) in [
                                                        (ValidationModel::Shell, "Shell"),
                                                        (ValidationModel::Chain, "Chain"),
                                                        (ValidationModel::Hybrid, "Hybrid"),
                                                    ] {
                                                        Button {
                                                            key: "vm-{label}",
                                                            variant: if validation_model() == m { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                            size: ButtonSize::Small,
                                                            disabled: busy(),
                                                            onclick: move |_| validation_model.set(m),
                                                            "{label}"
                                                        }
                                                    }
                                                }
                                                if let Some(msg) = trust_notice() {
                                                    Alert { variant: AlertVariant::Destructive, "{msg}" }
                                                }
                                                if let Some(outcome) = ltv_notice() {
                                                    match outcome {
                                                        LtvUpgradeOutcome::Saved(path) => rsx! {
                                                            Alert { variant: AlertVariant::Success,
                                                                {tr(es, "Copia LTV guardada en:", "LTV copy saved to:")} " {path}"
                                                            }
                                                        },
                                                        LtvUpgradeOutcome::DestinationExists => rsx! {
                                                            Alert { variant: AlertVariant::Warning,
                                                                {tr(es, "El archivo de destino ya existe; elige otro nombre.", "Destination already exists; choose a new filename.")}
                                                            }
                                                        },
                                                        LtvUpgradeOutcome::Failed => rsx! {
                                                            Alert { variant: AlertVariant::Destructive,
                                                                {tr(es, "No se pudo generar o guardar la copia LTV.", "Could not create or save the LTV copy.")}
                                                            }
                                                        },
                                                        LtvUpgradeOutcome::Cancelled => VNode::empty(),
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                Alert { variant: AlertVariant::Info,
                                    {tr(es, "Comprobación local de integridad: no verifica cadena de confianza (ni de la TSA), revocación ni cualificación legal.", "Local integrity check only: certificate/TSA trust chain, revocation and legal qualification are not checked.")}
                                }
                            }
                        }
                    }
                    Some(Verification::NeedsOriginal) | None | Some(_) => VNode::empty(),
                }
            }
            Collapsible {
                title: tr(es, "Inspección individual (X.509 / sello RFC 3161 / eIDAS 2.0 EAA, LoTE, QWAC)", "Standalone inspection (X.509 / RFC 3161 / eIDAS 2.0 EAA, LoTE, QWAC)").to_owned(),
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-inspect-cert",
                        disabled: busy(),
                        onclick: move |_| inspect_standalone_artifact(false),
                        {tr(es, "Inspeccionar certificado (.cer/.pem)…", "Inspect certificate (.cer/.pem)…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-inspect-ts",
                        disabled: busy(),
                        onclick: move |_| inspect_standalone_artifact(true),
                        {tr(es, "Inspeccionar sello (.tsr/.tst)…", "Inspect timestamp (.tsr/.tst)…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-inspect-eaa",
                        disabled: busy(),
                        onclick: move |_| inspect_eidas2_artifact(0),
                        {tr(es, "Inspeccionar EAA / PID (SD-JWT / mdoc)…", "Inspect EAA / PID (SD-JWT / mdoc)…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-inspect-lote",
                        disabled: busy(),
                        onclick: move |_| inspect_eidas2_artifact(1),
                        {tr(es, "Inspeccionar LoTE / LoLoTE…", "Inspect LoTE / LoLoTE…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-inspect-qwac",
                        disabled: busy(),
                        onclick: move |_| inspect_eidas2_artifact(2),
                        {tr(es, "Inspeccionar QWAC…", "Inspect QWAC…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        id: "verify-inspect-pdfa",
                        disabled: busy(),
                        onclick: move |_| inspect_eidas2_artifact(3),
                        {tr(es, "Auditar PDF/A-1..4…", "Audit PDF/A-1..4…")}
                    }
                }
                if standalone_error() {
                    Alert { variant: AlertVariant::Destructive,
                        {tr(es, "No se pudo leer el certificado o sello de tiempo.", "Could not read certificate or timestamp file.")}
                    }
                }
                if let Some((ref cert_name, ref cert_rep)) = *standalone_cert.read() {
                    Card {
                        h3 { "{cert_name}" }
                        p { class: "supporting-text",
                            "{cert_rep.indication.dss_code()}"
                            if let Some(sub) = cert_rep.sub_indication {
                                " / {sub.dss_code()}"
                            }
                        }
                        if let Some(ref s) = cert_rep.subject {
                            p { class: "wrap-value", strong { {tr(es, "Titular: ", "Subject: ")} } "{s}" }
                        }
                        if let Some(ref i) = cert_rep.issuer {
                            p { class: "wrap-value", strong { {tr(es, "Emisor: ", "Issuer: ")} } "{i}" }
                        }
                        if let Some(save_cb) = on_save_report {
                            {
                                let rep_xml = cert_rep.clone();
                                let name_xml = cert_name.clone();
                                let rep_json = cert_rep.clone();
                                let name_json = cert_name.clone();
                                rsx! {
                                    div { class: "actions",
                                        Button {
                                            variant: ButtonVariant::Outline,
                                            size: ButtonSize::Small,
                                            disabled: busy(),
                                            onclick: move |_| {
                                                if let Ok(xml) = export_dss_simple_certificate_report_xml(&rep_xml, &ReportExportOptions::default()) {
                                                    let rf = VerificationReportFile {
                                                        filename: format!("{name_xml}-cert-report.xml"),
                                                        extension: "xml".to_owned(),
                                                        bytes: xml.into_bytes(),
                                                    };
                                                    busy.set(true);
                                                    spawn(async move {
                                                        save_notice.set(Some(save_cb.call(rf).await));
                                                        busy.set(false);
                                                    });
                                                }
                                            },
                                            {tr(es, "Exportar SimpleCertificateReport XML…", "Export SimpleCertificateReport XML…")}
                                        }
                                        Button {
                                            variant: ButtonVariant::Outline,
                                            size: ButtonSize::Small,
                                            disabled: busy(),
                                            onclick: move |_| {
                                                if let Ok(js) = export_dss_simple_certificate_report_json(&rep_json, &ReportExportOptions::default()) {
                                                    let rf = VerificationReportFile {
                                                        filename: format!("{name_json}-cert-report.json"),
                                                        extension: "json".to_owned(),
                                                        bytes: js.into_bytes(),
                                                    };
                                                    busy.set(true);
                                                    spawn(async move {
                                                        save_notice.set(Some(save_cb.call(rf).await));
                                                        busy.set(false);
                                                    });
                                                }
                                            },
                                            {tr(es, "Exportar SimpleCertificateReport JSON…", "Export SimpleCertificateReport JSON…")}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some((ref ts_name, ref ts_rep)) = *standalone_ts.read() {
                    Card {
                        h3 { "{ts_name}" }
                        p { class: "supporting-text",
                            "{ts_rep.indication.dss_code()}"
                            if let Some(sub) = ts_rep.sub_indication {
                                " / {sub.dss_code()}"
                            }
                            " · {ts_rep.timestamp_qualification.short_code()}"
                        }
                        if let Some(gt) = ts_rep.gen_time {
                            p { strong { "GenTime: " } "{format_iso8601_time(gt)}" }
                        }
                        if let Some(ref tsa) = ts_rep.tsa_subject {
                            p { class: "wrap-value", strong { "TSA: " } "{tsa}" }
                        }
                    }
                }
                if let Some((ref eaa_name, ref eaa_rep, ref claims)) = *standalone_eaa.read() {
                    Card {
                        h3 { "{eaa_name}" }
                        div { class: "actions",
                            Badge { variant: BadgeVariant::Secondary, "{eaa_rep.format.as_dss_label()}" }
                            Badge { variant: BadgeVariant::Primary, "{eaa_rep.qualification.as_dss_code()}" }
                            Badge { variant: BadgeVariant::Secondary, "{eaa_rep.indication.dss_code()}" }
                        }
                        p { class: "wrap-value",
                            strong { {tr(es, "Tipo de credencial: ", "Credential type: ")} }
                            "{eaa_rep.credential_type}"
                        }
                        p {
                            strong { {tr(es, "Estado (Token Status List): ", "Status (Token Status List): ")} }
                            "{eaa_rep.attestation_status.as_dss_str()}"
                        }
                        if !claims.is_empty() {
                            dl { class: "details",
                                for (k, v) in claims.iter() {
                                    dt { "{k}" }
                                    dd { class: "wrap-value", "{v}" }
                                }
                            }
                        }
                    }
                }
                if let Some((ref lote_name, ref lote)) = *standalone_lote.read() {
                    Card {
                        h3 { "{lote_name}" }
                        p { class: "supporting-text",
                            "{lote.format:?} · "
                            {lote.scheme_territory.as_deref().unwrap_or("EU")}
                            if let Some(seq) = lote.sequence_number {
                                " · #{seq}"
                            }
                        }
                        p {
                            strong { {tr(es, "Entidades de confianza: ", "Trusted entities: ")} }
                            "{lote.trusted_entities.len()}"
                            " · "
                            strong { {tr(es, "Punteros LoTE: ", "LoTE pointers: ")} }
                            "{lote.other_pointers.len()}"
                        }
                    }
                }
                if let Some((ref qwac_name, ref qwac_rep)) = *standalone_qwac.read() {
                    Card {
                        h3 { "{qwac_name}" }
                        div { class: "actions",
                            Badge { variant: BadgeVariant::Primary, "{qwac_rep.profile.as_dss_id()}" }
                            Badge { variant: BadgeVariant::Secondary, "{qwac_rep.indication.dss_code()}" }
                        }
                        if let Some(ref host) = qwac_rep.hostname {
                            p { class: "wrap-value", strong { "Host: " } "{host}" }
                        }
                        if let Some(ref subj) = qwac_rep.certificate_subject {
                            p { class: "wrap-value", strong { {tr(es, "Titular: ", "Subject: ")} } "{subj}" }
                        }
                        for err in qwac_rep.errors.iter() {
                            p { class: "supporting-text", "{err}" }
                        }
                    }
                }
                if let Some((ref pdfa_name, ref pdfa_rep)) = *standalone_pdfa.read() {
                    Card {
                        h3 { "{pdfa_name}" }
                        div { class: "actions",
                            Badge {
                                variant: if pdfa_rep.compliant { BadgeVariant::Success } else { BadgeVariant::Destructive },
                                if pdfa_rep.compliant {
                                    {tr(es, "PDF/A conforme", "PDF/A compliant")}
                                } else {
                                    {tr(es, "PDF/A no conforme", "PDF/A non-compliant")}
                                }
                            }
                            Badge { variant: BadgeVariant::Secondary, {pdfa_rep.profile_label().unwrap_or("NOT_PDFA")} }
                            Badge { variant: BadgeVariant::Secondary, "PDF {pdfa_rep.pdf_version}" }
                        }
                        p { class: "supporting-text",
                            "{pdfa_rep.error_count()} errors · {pdfa_rep.warning_count()} warnings · {pdfa_rep.checked_fonts} fonts · {pdfa_rep.checked_annotations} annotations"
                        }
                        if !pdfa_rep.findings.is_empty() {
                            dl { class: "details",
                                for f in pdfa_rep.findings.iter().take(25) {
                                    dt {
                                        if f.severity == PdfASeverity::Error { "ERROR · " } else { "WARN · " }
                                        "{f.clause}"
                                    }
                                    dd { class: "wrap-value", "{f.message}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn SignatureResult(
    es: bool,
    signature: DocumentSignature,
    #[props(default)] etsi: Option<EtsiSignatureValidation>,
) -> Element {
    let (status, badge_variant) = status_label(&signature, es);
    let etsi_badge = etsi.as_ref().map(|e| etsi_indication_badge(e.indication));
    let etsi_qual = etsi
        .as_ref()
        .and_then(|e| etsi_qualification_badge(e.signature_qualification));
    let etsi_sub = etsi
        .as_ref()
        .and_then(|e| e.sub_indication)
        .map(etsi_sub_indication_label);
    let etsi_bst = etsi
        .as_ref()
        .map(|e| format_iso8601_time(e.best_signature_time));
    let holder = signature
        .certificate
        .as_ref()
        .and_then(|c| c.holder_name.as_deref())
        .or(signature.check.subject.as_deref())
        .map(ToOwned::to_owned);
    let issuer = signature
        .certificate
        .as_ref()
        .and_then(|c| c.issuer_name.as_deref())
        .or(signature.check.issuer.as_deref())
        .map(ToOwned::to_owned);
    let policy = signature
        .check
        .policy
        .as_deref()
        .map(|raw| policy_display(raw, es));
    let roles = (!signature.check.claimed_roles.is_empty())
        .then(|| signature.check.claimed_roles.join(", "));
    let production_place = signature
        .check
        .production_place
        .as_ref()
        .and_then(format_production_place);
    let has_technical = signature.check.algorithm.is_some()
        || signature.check.subject.is_some()
        || signature.certificate.is_some();
    rsx! {
        Card { class: "verification-signature",
            div { class: "card-header-row",
                h2 { "{status}" }
                div { class: "chip-row",
                    Badge { variant: badge_variant, "{status}" }
                    Badge { variant: BadgeVariant::Outline, {signature.format.label()} }
                    if signature.check.is_countersignature {
                        Badge { variant: BadgeVariant::Secondary, {tr(es, "Contrafirma", "Countersignature")} }
                    }
                    if signature.check.is_document_timestamp {
                        Badge { variant: BadgeVariant::Secondary, {tr(es, "Sello de tiempo", "Document timestamp")} }
                    }
                    if signature.pdf_has_dss {
                        Badge { variant: BadgeVariant::Secondary, "LTV (/DSS)" }
                    }
                    if let Some(chain) = &signature.trust.chain {
                        match chain {
                            ChainStatus::Trusted { .. } => rsx! {
                                Badge { variant: BadgeVariant::Success, {tr(es, "Cadena confiable", "Chain trusted")} }
                            },
                            ChainStatus::UntrustedRoot { .. } | ChainStatus::IncompleteChain => rsx! {
                                Badge { variant: BadgeVariant::Warning, {tr(es, "Cadena no confiable", "Untrusted chain")} }
                            },
                            _ => rsx! {
                                Badge { variant: BadgeVariant::Destructive, {tr(es, "Error de cadena", "Chain error")} }
                            },
                        }
                    }
                    if let Some(rev) = &signature.trust.revocation {
                        match rev {
                            RevocationStatus::Good { .. } => rsx! {
                                Badge { variant: BadgeVariant::Success, {tr(es, "No revocado", "Not revoked")} }
                            },
                            RevocationStatus::Revoked { .. } => rsx! {
                                Badge { variant: BadgeVariant::Destructive, {tr(es, "Revocado", "Revoked")} }
                            },
                            _ => rsx! {
                                Badge { variant: BadgeVariant::Warning, {tr(es, "Revocación desconocida", "Revocation unknown")} }
                            },
                        }
                    }
                    if matches!(
                        signature.trust.qualified_trust,
                        QualifiedTrustStatus::GrantedCaQc { .. }
                            | QualifiedTrustStatus::GrantedQtst { .. }
                    ) {
                        Badge { variant: BadgeVariant::Success, "TSL eIDAS" }
                    }
                    if let Some((ind_label, ind_variant)) = etsi_badge {
                        Badge { variant: ind_variant, "ETSI: {ind_label}" }
                    }
                    if let Some((qual_label, qual_variant)) = etsi_qual {
                        Badge { variant: qual_variant, "{qual_label}" }
                    }
                }
            }
            dl { class: "details",
                if let Some((ind_label, _)) = etsi_badge {
                    dt { {tr(es, "Validación ETSI EN 319 102-1", "ETSI EN 319 102-1 validation")} }
                    dd { class: "wrap-value",
                        if let Some(sub) = etsi_sub {
                            "{ind_label} / {sub}"
                        } else {
                            "{ind_label}"
                        }
                    }
                }
                if let Some(bst) = etsi_bst {
                    dt { {tr(es, "Mejor hora de firma (Best Signature Time)", "Best Signature Time")} }
                    dd { class: "wrap-value", "{bst}" }
                }
                if let Some(holder) = holder {
                    dt {
                        if signature.check.is_document_timestamp {
                            {tr(es, "Autoridad de sellado (TSA)", "Timestamp authority (TSA)")}
                        } else {
                            {tr(es, "Titular", "Holder")}
                        }
                    }
                    dd { class: "wrap-value", "{holder}" }
                }
                if let Some(issuer) = issuer {
                    dt { {tr(es, "Emisor", "Issuer")} }
                    dd { class: "wrap-value", "{issuer}" }
                }
                if let Some(ts) = &signature.check.timestamp {
                    dt { {tr(es, "Sello de tiempo (RFC 3161)", "Timestamp (RFC 3161)")} }
                    dd { class: "wrap-value",
                        {format_timestamp_details(ts, es)}
                    }
                }
                if let Some(time) = &signature.check.claimed_signing_time {
                    dt { {tr(es, "Fecha declarada", "Claimed signing time")} }
                    dd { "{time} · " {tr(es, "sin sello de tiempo", "untrusted clock")} }
                }
                if let Some(policy) = policy {
                    dt { {tr(es, "Política de firma", "Signature policy")} }
                    dd { class: "wrap-value", "{policy}" }
                }
                if let Some(roles) = roles {
                    dt { {tr(es, "Rol declarado", "Claimed role")} }
                    dd { class: "wrap-value", "{roles}" }
                }
                if let Some(place) = production_place {
                    dt { {tr(es, "Lugar de firma", "Signing location")} }
                    dd { class: "wrap-value", "{place}" }
                }
                if let Some(reason) = &signature.pdf_reason {
                    dt { {tr(es, "Motivo", "Reason")} }
                    dd { class: "wrap-value", "{reason}" }
                }
                if let Some(location) = &signature.pdf_location {
                    dt { {tr(es, "Ubicación", "Location")} }
                    dd { class: "wrap-value", "{location}" }
                }
                if let Some(contact) = &signature.pdf_contact_info {
                    dt { {tr(es, "Contacto", "Contact")} }
                    dd { class: "wrap-value", "{contact}" }
                }
                if let Some(later) = signature.later_pdf_revision {
                    dt { {tr(es, "Cobertura", "Coverage")} }
                    dd {
                        {pdf_coverage_description(later, signature.pdf_later_revision_kind, es)}
                    }
                }
                if let Some(chain_text) = format_chain_status(&signature.trust.chain, es) {
                    dt { {tr(es, "Cadena de certificados", "Certificate chain")} }
                    dd { class: "wrap-value", "{chain_text}" }
                }
                if let Some(rev_text) = format_revocation_status(&signature.trust.revocation, es) {
                    dt { {tr(es, "Estado de revocación", "Revocation status")} }
                    dd { class: "wrap-value", "{rev_text}" }
                }
                if let Some(tsl_text) = format_qualified_trust(&signature.trust.qualified_trust, es)
                {
                    dt { {tr(es, "Lista de confianza (TSL)", "Trusted list (TSL)")} }
                    dd { class: "wrap-value", "{tsl_text}" }
                }
                if let Some(cert) = &signature.certificate {
                    dt { {tr(es, "Validez del certificado", "Certificate validity")} }
                    dd {
                        "{cert.not_before} – {cert.not_after}"
                        if cert.expired_now {
                            " · "
                            {tr(es, "caducado actualmente", "currently expired")}
                        }
                    }
                    if cert.claims_qualified || cert.claims_qscd {
                        dt { {tr(es, "Declaraciones eIDAS", "eIDAS certificate claims")} }
                        dd {
                            if cert.claims_qualified && cert.claims_qscd {
                                {tr(es, "Declara certificado cualificado y dispositivo QSCD (sin validar frente a listas de confianza).", "Declares qualified certificate and QSCD (not verified against trusted lists).")}
                            } else if cert.claims_qualified {
                                {tr(es, "Declara certificado cualificado (sin validar frente a listas de confianza).", "Declares qualified certificate (not verified against trusted lists).")}
                            } else {
                                {tr(es, "Declara dispositivo QSCD (sin validar frente a listas de confianza).", "Declares QSCD (not verified against trusted lists).")}
                            }
                        }
                    }
                }
            }
            if has_technical {
                Collapsible { title: tr(es, "Detalles técnicos", "Technical details").to_owned(),
                    dl { class: "details",
                        if let Some(algorithm) = signature.check.algorithm {
                            dt { {tr(es, "Algoritmo", "Algorithm")} }
                            dd { {algorithm_name(algorithm)} }
                        }
                        if let Some(subject) = &signature.check.subject {
                            dt { {tr(es, "Titular (DN)", "Subject (DN)")} }
                            dd { class: "wrap-value", "{subject}" }
                        }
                        if let Some(issuer) = &signature.check.issuer {
                            dt { {tr(es, "Emisor (DN)", "Issuer (DN)")} }
                            dd { class: "wrap-value", "{issuer}" }
                        }
                        if let Some(chain_text) = format_chain_status(&signature.trust.chain, es) {
                    dt { {tr(es, "Cadena de certificados", "Certificate chain")} }
                    dd { class: "wrap-value", "{chain_text}" }
                }
                if let Some(rev_text) = format_revocation_status(&signature.trust.revocation, es) {
                    dt { {tr(es, "Estado de revocación", "Revocation status")} }
                    dd { class: "wrap-value", "{rev_text}" }
                }
                if let Some(tsl_text) = format_qualified_trust(&signature.trust.qualified_trust, es)
                {
                    dt { {tr(es, "Lista de confianza (TSL)", "Trusted list (TSL)")} }
                    dd { class: "wrap-value", "{tsl_text}" }
                }
                if let Some(cert) = &signature.certificate {
                            dt { {tr(es, "Número de serie", "Serial number")} }
                            dd { class: "technical-value", "{cert.serial_hex}" }
                            dt { {tr(es, "Huella SHA-256", "SHA-256 fingerprint")} }
                            dd { class: "technical-value", "{cert.fingerprint_hex}" }
                        }
                    }
                }
            }
        }
    }
}
