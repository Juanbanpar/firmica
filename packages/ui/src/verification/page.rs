use super::eidas2::{QwacProbeRequest, QwacProbeResult, StandaloneEidas2Panel};
use super::report::{
    etsi_indication_badge, etsi_qualification_badge, etsi_report_filename,
    etsi_sub_indication_label, find_matching_original_id, format_chain_status, format_json_report,
    format_markdown_report, format_production_place, format_qualified_trust,
    format_revocation_status, format_timestamp_details, format_verification_summary,
    js_string_literal, pdf_coverage_description, policy_display, report_filename, status_label,
    VerifiedDocumentReport,
};
use crate::{
    algorithm_name, format_bytes, t, tr, use_locale, Alert, AlertVariant, AppIcon, Badge,
    BadgeVariant, Button, ButtonSize, ButtonVariant, Card, Collapsible, Icon, Item, Locale,
    PageHeading, PdfDocumentViewer, PdfOverlayBox, PdfOverlayTone, SelectedDocument, TextKey,
};
use dioxus::{html::HasFileData, prelude::*};
use firmica_core::verification::{
    self, format_iso8601_time, parse_validation_policy_xml, validate_document,
    validate_document_with_options, ChainStatus, DocumentSignature, DocumentValidationOptions,
    DocumentValidationReport, DssReportContext, EtsiSignatureValidation, EtsiValidationPolicy,
    QualifiedTrustStatus, ReportExportOptions, RevocationStatus, ValidationModel, Verification,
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

fn entry_badge(result: Option<&Verification>, locale: Locale) -> (&'static str, BadgeVariant) {
    match result {
        None => (t(locale, TextKey::VerifyChecking), BadgeVariant::Secondary),
        Some(Verification::Unsigned) => (
            t(locale, TextKey::VerifyVerdictUnsigned),
            BadgeVariant::Secondary,
        ),
        Some(Verification::NeedsOriginal) => (
            t(locale, TextKey::VerifyVerdictIncomplete),
            BadgeVariant::Warning,
        ),
        Some(Verification::Invalid) => (
            t(locale, TextKey::VerifyVerdictInvalid),
            BadgeVariant::Destructive,
        ),
        Some(Verification::Unsupported) => (
            t(locale, TextKey::VerifyVerdictUnsupported),
            BadgeVariant::Warning,
        ),
        Some(Verification::Signatures(checks)) => {
            if checks
                .iter()
                .any(|sig| sig.check.status == Integrity::Invalid)
            {
                (
                    t(locale, TextKey::VerifyVerdictInvalid),
                    BadgeVariant::Destructive,
                )
            } else if checks
                .iter()
                .any(|sig| sig.later_pdf_revision == Some(true))
            {
                (
                    t(locale, TextKey::VerifyVerdictIndeterminate),
                    BadgeVariant::Warning,
                )
            } else if checks
                .iter()
                .all(|sig| sig.check.status == Integrity::Valid)
                && !checks.is_empty()
            {
                (
                    t(locale, TextKey::VerifyVerdictValid),
                    BadgeVariant::Success,
                )
            } else {
                (
                    t(locale, TextKey::VerifyVerdictUnsupported),
                    BadgeVariant::Secondary,
                )
            }
        }
        Some(_) => (
            t(locale, TextKey::VerifyVerdictUnsupported),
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
    #[props(default)] on_probe_qwac: Option<Callback<QwacProbeRequest, QwacProbeResult>>,
) -> Element {
    let locale = use_locale();
    let es = locale.is_spanish_family();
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
    let mut selected_sig = use_signal(|| None::<(u64, usize)>);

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

        let Ok(receive) = crate::platform::spawn_compute("signature-verification", move || {
            let offline_policy = EtsiValidationPolicy::default();
            let validation_time = offline_policy.validation_time;
            let mut results: Vec<BatchOutcome> = work
                .into_iter()
                .map(|(id, doc)| {
                    let verification = verification::verify(doc.bytes(), None);
                    let etsi_report = validate_document_with_options(
                        doc.bytes(),
                        None,
                        &offline_policy,
                        &DocumentValidationOptions {
                            validation_time: Some(validation_time),
                            preverified: Some(verification.clone()),
                            ..DocumentValidationOptions::default()
                        },
                    );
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
                if *existing_res == Some(Verification::NeedsOriginal) && !waiting_ids.contains(id) {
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
                    if let Some((_, orig_doc, _)) = pool.iter().find(|(id, _, _)| *id == orig_id) {
                        let rechecked =
                            verification::verify(sig_doc.bytes(), Some(orig_doc.bytes()));
                        let rechecked_etsi = validate_document_with_options(
                            sig_doc.bytes(),
                            Some(orig_doc.bytes()),
                            &offline_policy,
                            &DocumentValidationOptions {
                                validation_time: Some(validation_time),
                                preverified: Some(rechecked.clone()),
                                ..DocumentValidationOptions::default()
                            },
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
            results
        }) else {
            busy.set(false);
            error.set(true);
            return;
        };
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
        let Ok(receive) = crate::platform::spawn_compute("signature-verification", move || {
            let checked = verification::verify(doc.bytes(), Some(original.bytes()));
            let policy = EtsiValidationPolicy::default();
            let etsi = validate_document_with_options(
                doc.bytes(),
                Some(original.bytes()),
                &policy,
                &DocumentValidationOptions {
                    validation_time: Some(policy.validation_time),
                    preverified: Some(checked.clone()),
                    ..DocumentValidationOptions::default()
                },
            );
            (checked, etsi)
        }) else {
            busy.set(false);
            error.set(true);
            return;
        };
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

    let mut revalidate_all_etsi = move |policy_override: Option<EtsiValidationPolicy>| {
        let model = *validation_model.peek();
        let pol = match policy_override {
            Some(mut p) => {
                p.validation_model = model;
                p
            }
            None => {
                let mut p = policy_xml_state
                    .peek()
                    .as_ref()
                    .and_then(|(_, raw)| parse_validation_policy_xml(raw).ok())
                    .map(|parsed| parsed.policy)
                    .unwrap_or_default();
                p.validation_model = model;
                p
            }
        };
        struct RevalidateItem {
            id: u64,
            doc: SelectedDocument,
            orig: Option<Vec<u8>>,
            cached: Option<Verification>,
        }
        let snapshot: Vec<RevalidateItem> = entries
            .peek()
            .iter()
            .map(|e| RevalidateItem {
                id: e.id,
                doc: e.document.clone(),
                orig: e.original_bytes.clone(),
                cached: e.result.clone(),
            })
            .collect();
        if snapshot.is_empty() {
            return;
        }
        busy.set(true);
        let Ok(receive) = crate::platform::spawn_compute("etsi-revalidation", move || {
            snapshot
                .into_iter()
                .map(|item| {
                    let report = match item.cached {
                        Some(v) => validate_document_with_options(
                            item.doc.bytes(),
                            item.orig.as_deref(),
                            &pol,
                            &DocumentValidationOptions {
                                validation_time: Some(pol.validation_time),
                                preverified: Some(v),
                                ..DocumentValidationOptions::default()
                            },
                        ),
                        None => validate_document(item.doc.bytes(), item.orig.as_deref(), &pol),
                    };
                    (item.id, report)
                })
                .collect::<Vec<_>>()
        }) else {
            busy.set(false);
            return;
        };
        spawn(async move {
            if let Ok(updated) = receive.recv().await {
                let mut list = entries.write();
                for (id, report) in updated {
                    if let Some(entry) = list.iter_mut().find(|e| e.id == id) {
                        entry.etsi_report = Some(report);
                    }
                }
            }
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
                Ok(Some(doc)) => match parse_validation_policy_xml(doc.bytes()) {
                    Ok(parsed) => {
                        let label = parsed.name.unwrap_or_else(|| doc.name().to_owned());
                        policy_xml_state.set(Some((label, doc.bytes().to_vec())));
                        busy.set(false);
                        revalidate_all_etsi(Some(parsed.policy));
                        return;
                    }
                    Err(_) => policy_error.set(true),
                },
                Ok(None) => {}
                Err(()) => policy_error.set(true),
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
    let active_pdf = active
        .as_ref()
        .filter(|e| e.document.is_pdf())
        .map(|e| e.document.clone());
    let intact_count = list
        .iter()
        .filter(|e| is_entry_intact(e.result.as_ref()))
        .count();
    let verified_count = list.iter().filter(|e| e.result.is_some()).count();
    let issue_count = verified_count.saturating_sub(intact_count);
    let rows: Vec<(u64, String, usize, &'static str, BadgeVariant)> = list
        .iter()
        .map(|entry| {
            let (badge_text, badge_variant) = entry_badge(entry.result.as_ref(), locale);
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
                title: t(locale, TextKey::VerifyTitle).to_owned(),
                subtitle: t(locale, TextKey::VerifySubtitle).to_owned(),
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
                            {t(locale, TextKey::VerifyChoosePromptMany)}
                        } else {
                            {t(locale, TextKey::VerifyChoosePromptSingle)}
                        }
                    }
                }
                div { class: "actions",
                    Button { variant: ButtonVariant::Primary, disabled: busy(), onclick: move |_| choose_files(false),
                        if count > 0 {
                            if supports_many {
                                {t(locale, TextKey::VerifyChooseOtherFiles)}
                            } else {
                                {t(locale, TextKey::VerifyChooseAnotherFile)}
                            }
                        } else if supports_many {
                            {t(locale, TextKey::VerifyChooseFiles)}
                        } else {
                            {t(locale, TextKey::VerifyChooseFile)}
                        }
                    }
                    if supports_many && count > 0 && count < MAX_VERIFY_BATCH {
                        Button { variant: ButtonVariant::Outline, disabled: busy(), onclick: move |_| choose_files(true),
                            {t(locale, TextKey::VerifyAddMore)}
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
                            {t(locale, TextKey::VerifyClear)}
                        }
                    }
                }
                if busy() { Alert { variant: AlertVariant::Info, {t(locale, TextKey::VerifyChecking)} } }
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
                Collapsible { title: t(locale, TextKey::VerifyExportReport).to_owned(),
                    div { class: "actions",
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-md",
                            disabled: busy(),
                            onclick: move |_| export_report(false),
                            {tr(es, "Resumen legible (.md)…", "Readable summary (.md)…")}
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            id: "verify-export-json",
                            disabled: busy(),
                            onclick: move |_| export_report(true),
                            {tr(es, "Informe técnico (.json)…", "Technical JSON (.json)…")}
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
                                {tr(es, "ETSI XML…", "ETSI XML…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                id: "verify-export-etsi-json",
                                disabled: busy(),
                                onclick: move |_| export_etsi_report(true),
                                {tr(es, "ETSI JSON…", "ETSI JSON…")}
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
                                id: "verify-export-dss-simple-json",
                                disabled: busy(),
                                onclick: move |_| export_dss_report("simple", true),
                                {tr(es, "DSS Simple JSON…", "DSS Simple JSON…")}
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
                                id: "verify-export-dss-detailed-json",
                                disabled: busy(),
                                onclick: move |_| export_dss_report("detailed", true),
                                {tr(es, "DSS Detallado JSON…", "DSS Detailed JSON…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                id: "verify-export-dss-diagnostic",
                                disabled: busy(),
                                onclick: move |_| export_dss_report("diagnostic", false),
                                {tr(es, "DSS Diagnóstico XML…", "DSS Diagnostic XML…")}
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                id: "verify-export-dss-diagnostic-json",
                                disabled: busy(),
                                onclick: move |_| export_dss_report("diagnostic", true),
                                {tr(es, "DSS Diagnóstico JSON…", "DSS Diagnostic JSON…")}
                            }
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
                        if entry.document.is_pdf() {
                            Collapsible {
                                key: "verify-pdf-unsigned-{entry.id}",
                                title: tr(es, "Vista previa del documento PDF", "Preview PDF document").to_owned(),
                                PdfDocumentViewer {
                                    bytes: entry.document.bytes_arc(),
                                    document_name: entry.document.name().to_owned(),
                                    es,
                                }
                            }
                        }
                    },
                    Some(Verification::Invalid) => rsx! {
                        Alert { variant: AlertVariant::Destructive, {tr(es, "El archivo o la firma están dañados.", "The file or signature is invalid.")} }
                    },
                    Some(Verification::Unsupported) => rsx! {
                        Alert { variant: AlertVariant::Warning, {tr(es, "Formato no compatible con la verificación local.", "Unsupported format for local verification.")} }
                    },
                    Some(Verification::Signatures(checks)) => {
                        let report = format_verification_summary(entry.document.name(), checks, es);
                        let all_intact = is_entry_intact(entry.result.as_ref());
                        let any_trust_checked = checks.iter().any(|s| {
                            format_chain_status(&s.trust.chain, es).is_some()
                                || format_revocation_status(&s.trust.revocation, es).is_some()
                                || format_qualified_trust(&s.trust.qualified_trust, es).is_some()
                        });
                        let first_holder = checks
                            .first()
                            .and_then(|s| {
                                s.certificate
                                    .as_ref()
                                    .and_then(|c| c.holder_name.as_deref())
                                    .or(s.check.subject.as_deref())
                            })
                            .unwrap_or_else(|| t(locale, TextKey::VerifyHeroSignerFallback));
                        let (hero_class, hero_title, hero_sub) = if !all_intact {
                            (
                                "verdict-hero verdict-hero--bad",
                                t(locale, TextKey::VerifyHeroInvalidTitle).to_owned(),
                                t(locale, TextKey::VerifyHeroInvalidSub).to_owned(),
                            )
                        } else if any_trust_checked {
                            (
                                "verdict-hero verdict-hero--ok",
                                format!(
                                    "{} · {first_holder}",
                                    t(locale, TextKey::VerifyHeroIntactPrefix)
                                ),
                                t(locale, TextKey::VerifyHeroIntactTrustedSub).to_owned(),
                            )
                        } else {
                            (
                                "verdict-hero verdict-hero--ok",
                                format!(
                                    "{} · {first_holder}",
                                    t(locale, TextKey::VerifyHeroIntactPrefix)
                                ),
                                t(locale, TextKey::VerifyHeroIntactOfflineSub).to_owned(),
                            )
                        };
                        rsx! {
                            section { class: "verification-results", aria_live: "polite",
                                div { class: "{hero_class}",
                                    p { class: "verdict-hero-title", "{hero_title}" }
                                    p { class: "verdict-hero-sub", "{hero_sub}" }
                                }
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
                                            {t(locale, TextKey::VerifySummaryCopied)}
                                        } else {
                                            {t(locale, TextKey::VerifyCopySummary)}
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
                                if entry.document.is_pdf() {
                                    {
                                        let entry_id = entry.id;
                                        let active_overlay_idx = selected_sig()
                                            .and_then(|(id, idx)| (id == entry_id).then_some(idx));
                                        let overlays = build_verify_pdf_overlays(
                                            entry.document.bytes(),
                                            checks,
                                            active_overlay_idx,
                                            es,
                                        );
                                        let initial_page = overlays.first().map(|o| o.page);
                                        let has_overlays = !overlays.is_empty();
                                        let title = if has_overlays {
                                            tr(
                                                es,
                                                "Vista previa del PDF y firmas visibles",
                                                "PDF preview & visible signatures",
                                            )
                                        } else {
                                            tr(es, "Vista previa del documento PDF", "Preview PDF document")
                                        };
                                        rsx! {
                                            Collapsible {
                                                key: "verify-pdf-{entry_id}",
                                                title: title.to_owned(),
                                                default_open: has_overlays,
                                                PdfDocumentViewer {
                                                    bytes: entry.document.bytes_arc(),
                                                    document_name: entry.document.name().to_owned(),
                                                    es,
                                                    initial_page,
                                                    overlays,
                                                    on_select_overlay: move |sig_idx| {
                                                        selected_sig.set(Some((entry_id, sig_idx)));
                                                    },
                                                }
                                            }
                                        }
                                    }
                                }
                                for (index, signature) in checks.iter().enumerate() {
                                    SignatureResult {
                                        key: "{entry.id}-{index}",
                                        es,
                                        signature: signature.clone(),
                                        selected: selected_sig() == Some((entry.id, index)),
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
                                                title: t(locale, TextKey::VerifyTrustLtvSection).to_owned(),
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
                                                                    {t(locale, TextKey::VerifyCheckTrustAction)}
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
                                                                    {t(locale, TextKey::VerifySyncLotlAction)}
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
                                                                        {t(locale, TextKey::VerifyUpgradeLtvAction)}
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
                                                            onclick: move |_| {
                                                                policy_xml_state.set(None);
                                                                revalidate_all_etsi(Some(EtsiValidationPolicy::default()));
                                                            },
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
                                                            onclick: move |_| {
                                                                validation_model.set(m);
                                                                revalidate_all_etsi(None);
                                                            },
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
                                if !any_trust_checked {
                                    Alert { variant: AlertVariant::Info,
                                        {tr(es, "Comprobación local de integridad: no verifica cadena de confianza (ni de la TSA), revocación ni cualificación legal.", "Local integrity check only: certificate/TSA trust chain, revocation and legal qualification are not checked.")}
                                    }
                                }
                            }
                        }
                    }
                    Some(Verification::NeedsOriginal) | None | Some(_) => VNode::empty(),
                }
            }
            StandaloneEidas2Panel {
                es,
                busy,
                on_pick,
                on_save_report,
                on_probe_qwac,
                save_notice,
                active_pdf,
            }
        }
    }
}

fn build_verify_pdf_overlays(
    pdf_bytes: &[u8],
    checks: &[DocumentSignature],
    selected_index: Option<usize>,
    es: bool,
) -> Vec<PdfOverlayBox> {
    let Ok(fields) = firmica_pades::list_signature_fields(pdf_bytes) else {
        return Vec::new();
    };
    let mut overlays = Vec::new();
    for (sig_idx, field) in fields.into_iter().filter(|f| f.is_signed).enumerate() {
        let (Some(page), Some(rect)) = (field.page, field.rectangle) else {
            continue;
        };
        if (rect[2] - rect[0]).abs() <= 1.0 || (rect[3] - rect[1]).abs() <= 1.0 {
            continue;
        }
        let check = checks.get(sig_idx);
        let tone = match check.map(|s| s.check.status) {
            Some(Integrity::Valid) => PdfOverlayTone::Valid,
            Some(Integrity::Invalid) => PdfOverlayTone::Invalid,
            _ => PdfOverlayTone::Warning,
        };
        let signer = check
            .and_then(|s| {
                s.certificate
                    .as_ref()
                    .and_then(|c| c.holder_name.as_deref())
                    .or(s.check.subject.as_deref())
            })
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                if !field.qualified_name.is_empty() {
                    field.qualified_name.as_str()
                } else if !field.name.is_empty() {
                    field.name.as_str()
                } else {
                    tr(es, "Firma", "Signature")
                }
            });
        overlays.push(PdfOverlayBox {
            page,
            rectangle: rect,
            label: format!("#{} · {signer}", sig_idx + 1),
            tone,
            index: sig_idx,
            selected: selected_index == Some(sig_idx),
        });
    }
    overlays
}

#[component]
fn SignatureResult(
    es: bool,
    signature: DocumentSignature,
    #[props(default)] selected: bool,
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
        Card {
            class: if selected {
                "verification-signature signature-result-selected"
            } else {
                "verification-signature"
            },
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
