//! Default Web landing page: 100% client-side, zero-upload signature, PDF/A, and eIDAS 2.0 verifier.

use crate::browser_io::{pick_multiple_files, pick_single_file, save_verification_report};
use crate::Route;
use dioxus::prelude::*;
use ui::{tr, use_spanish, AppIcon, Button, ButtonSize, ButtonVariant, Icon, VerificationPage};

/// Privacy-first client-side signature verifier and inspector.
#[component]
pub fn Home() -> Element {
    let es = use_spanish();
    let navigator = use_navigator();

    let on_pick = move |max_bytes: usize| -> ui::DocumentPicker {
        Box::pin(async move { pick_single_file(max_bytes, "").await })
    };
    let on_pick_many = move |max_bytes: usize| -> ui::MultiDocumentPicker {
        Box::pin(async move { pick_multiple_files(max_bytes, "").await })
    };
    let on_save_report = move |file: ui::VerificationReportFile| -> ui::ReportSaveResult {
        Box::pin(save_verification_report(file))
    };

    rsx! {
        div { class: "page",
            div { class: "actions",
                span { class: "privacy-pill",
                    AppIcon { icon: Icon::Verify }
                    {tr(
                        es,
                        "100 % en tu navegador · Tus archivos nunca se suben a ningún servidor",
                        "100% in your browser · Your files are never uploaded to any server",
                    )}
                }
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    onclick: move |_| {
                        navigator.push(Route::Sign {});
                    },
                    AppIcon { icon: Icon::Sign }
                    {tr(es, "¿Quieres firmar un documento?", "Need to sign a document?")}
                }
            }
        }
        VerificationPage {
            on_pick,
            on_pick_many,
            on_save_report,
        }
    }
}
