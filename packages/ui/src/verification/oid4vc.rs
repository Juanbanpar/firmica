//! Offline end-user eIDAS 2.0 OpenID4VCI & OpenID4VP 1.0 inspection panel.
//!
//! Covers:
//! 1. **OpenID4VCI**: parsing and validating `openid-credential-offer://` URIs,
//!    Credential Offer JSON, and Credential Issuer Metadata JSON.
//! 2. **OpenID4VP Verifier Trust**: parsing `openid4vp://` URIs and signed/unsigned
//!    Request Objects (`oauth-authz-req+jwt`) with full `x509_san_dns:` / `x509_hash:`
//!    `x5c` RFC 5280 chain trust and offline OCSP/CRL revocation verification.
//! 3. **DCQL Matching & `vp_token` Verification**: matching loaded local SD-JWT VC /
//!    ISO 18013-5 mdoc credentials against `dcql_query` and verifying holder-bound
//!    `vp_token` JSON presentations.

use super::eidas2::{decode_certs_pem_or_der, indication_variant};
use super::page::DocumentPicker;
use crate::{
    hex_upper, tr, Alert, AlertVariant, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant,
    Card, CheckField, Collapsible, Input,
};
use dioxus::prelude::*;
use firmica_core::verification::{
    eaa::{
        self,
        oid4vci::{
            parse_credential_offer_uri, CredentialIssuerMetadata, CredentialOffer,
            CredentialOfferSource,
        },
        oid4vp::{
            evaluate_dcql_query, parse_oid4vp_uri, verify_vp_token_response, AuthorizationRequest,
            ClaimPathSegment, DcqlEvaluation, VpTokenResponse, VpVerificationOptions,
            WalletCredential,
        },
        VerifiedMdoc, VerifiedSdJwt,
    },
    verify_vp_request_with_trust, ChainStatus, RevocationStatus, TrustAnchor, VpVerifierTrustInput,
    VpVerifierTrustReport,
};

const MAX_OID4VC_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone)]
enum ParsedOffer {
    ByValue(CredentialOffer),
    ByReference(String),
    IssuerMetadata(CredentialIssuerMetadata),
}

#[derive(Clone)]
enum LoadedWalletCred {
    SdJwt { name: String, parsed: VerifiedSdJwt },
    Mdoc { name: String, parsed: VerifiedMdoc },
}

impl LoadedWalletCred {
    fn display_name(&self) -> &str {
        match self {
            Self::SdJwt { name, .. } | Self::Mdoc { name, .. } => name,
        }
    }

    fn format_label(&self) -> &'static str {
        match self {
            Self::SdJwt { .. } => "dc+sd-jwt",
            Self::Mdoc { .. } => "mso_mdoc",
        }
    }

    fn as_wallet_cred(&self) -> WalletCredential<'_> {
        match self {
            Self::SdJwt { parsed, .. } => WalletCredential::SdJwt(parsed),
            Self::Mdoc { parsed, .. } => WalletCredential::Mdoc(parsed),
        }
    }
}

#[derive(Clone)]
struct VpTokenCheckSummary {
    presentation_count: usize,
    query_ids: Vec<String>,
    dcql_satisfied: Option<bool>,
    state: Option<String>,
}

fn format_claim_path(path: &[ClaimPathSegment]) -> String {
    path.iter()
        .map(|seg| match seg {
            ClaimPathSegment::Key(k) => k.clone(),
            ClaimPathSegment::Index(i) => format!("[{i}]"),
            ClaimPathSegment::All => "*".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn format_chain_status_label(status: &ChainStatus, es: bool) -> String {
    match status {
        ChainStatus::Trusted {
            anchor_subject,
            chain_len,
        } => {
            if es {
                format!("Cadena confiable ({chain_len} certs · {anchor_subject})")
            } else {
                format!("Trusted chain ({chain_len} certs · {anchor_subject})")
            }
        }
        ChainStatus::UntrustedRoot { chain_len } => {
            if es {
                format!("Raíz no confiable ({chain_len} certs)")
            } else {
                format!("Untrusted root ({chain_len} certs)")
            }
        }
        ChainStatus::IncompleteChain => tr(es, "Cadena incompleta", "Incomplete chain").to_owned(),
        ChainStatus::ExpiredOrNotYetValid => tr(
            es,
            "Certificado caducado o aún no válido",
            "Certificate expired or not yet valid",
        )
        .to_owned(),
        ChainStatus::ConstraintViolation => tr(
            es,
            "Violación de restricciones CA",
            "CA constraint violation",
        )
        .to_owned(),
        ChainStatus::InvalidSignature => tr(
            es,
            "Firma de certificado no válida",
            "Invalid certificate signature",
        )
        .to_owned(),
        ChainStatus::UnsupportedAlgorithm => {
            tr(es, "Algoritmo no soportado", "Unsupported algorithm").to_owned()
        }
        ChainStatus::InvalidCertificate => {
            tr(es, "Certificado malformado", "Malformed certificate").to_owned()
        }
        _ => tr(
            es,
            "Estado de cadena no reconocido",
            "Unrecognized chain status",
        )
        .to_owned(),
    }
}

fn format_revocation_label(status: Option<&RevocationStatus>, es: bool) -> String {
    match status {
        None => tr(es, "No comprobada sin conexión", "Not checked offline").to_owned(),
        Some(RevocationStatus::Good { .. }) => tr(
            es,
            "Vigente (OCSP/CRL verificado)",
            "Good (verified OCSP/CRL)",
        )
        .to_owned(),
        Some(RevocationStatus::Revoked {
            revocation_time,
            reason,
            ..
        }) => {
            let suffix = reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            if es {
                format!("Revocado desde {revocation_time}{suffix}")
            } else {
                format!("Revoked since {revocation_time}{suffix}")
            }
        }
        Some(RevocationStatus::OnHold {
            revocation_time, ..
        }) => {
            if es {
                format!("Suspendido desde {revocation_time}")
            } else {
                format!("On hold since {revocation_time}")
            }
        }
        Some(RevocationStatus::Unknown) => tr(es, "Desconocido", "Unknown").to_owned(),
        Some(RevocationStatus::Invalid) => tr(
            es,
            "Evidencia OCSP/CRL no válida o caducada",
            "Invalid or stale OCSP/CRL",
        )
        .to_owned(),
        Some(_) => tr(
            es,
            "Estado de revocación no reconocido",
            "Unrecognized revocation status",
        )
        .to_owned(),
    }
}

/// Interactive offline OpenID4VCI + OpenID4VP 1.0 + DCQL inspection panel.
#[component]
pub(super) fn Oid4vcPanel(
    es: bool,
    mut busy: Signal<bool>,
    on_pick: Callback<usize, DocumentPicker>,
) -> Element {
    let mut error_msg = use_signal(|| None::<String>);

    // 1. OpenID4VCI Offer / Issuer Metadata
    let mut offer_input = use_signal(String::new);
    let mut parsed_offer = use_signal(|| None::<ParsedOffer>);

    // 2. OpenID4VP Request & Verifier Trust
    let mut vp_uri_input = use_signal(String::new);
    let mut vp_expected_client_id = use_signal(String::new);
    let mut vp_request_object = use_signal(String::new);
    let mut vp_trust_file = use_signal(|| None::<(String, Vec<u8>)>);
    let mut vp_rev_file = use_signal(|| None::<(String, Vec<u8>)>);
    let mut vp_require_rev = use_signal(|| false);
    let mut parsed_vp_request = use_signal(|| None::<AuthorizationRequest>);
    let mut vp_trust_report = use_signal(|| None::<VpVerifierTrustReport>);

    // 3. Local Wallet Credentials for DCQL matching & vp_token verification
    let mut wallet_creds = use_signal(Vec::<LoadedWalletCred>::new);
    let mut dcql_eval = use_signal(|| None::<DcqlEvaluation>);
    let mut vp_token_input = use_signal(String::new);
    let mut vp_token_result = use_signal(|| None::<Result<VpTokenCheckSummary, String>>);

    let mut parse_offer = move || {
        error_msg.set(None);
        let raw = offer_input().trim().to_owned();
        if raw.is_empty() {
            parsed_offer.set(None);
            return;
        }
        if raw.starts_with("openid-credential-offer:") {
            match parse_credential_offer_uri(&raw) {
                Ok(CredentialOfferSource::Inline(offer)) => {
                    parsed_offer.set(Some(ParsedOffer::ByValue(offer)));
                }
                Ok(CredentialOfferSource::ByReference {
                    credential_offer_uri,
                }) => {
                    parsed_offer.set(Some(ParsedOffer::ByReference(credential_offer_uri)));
                }
                Err(_) => {
                    parsed_offer.set(None);
                    error_msg.set(Some(
                        tr(
                            es,
                            "No se pudo validar el URI openid-credential-offer://.",
                            "Could not validate the openid-credential-offer:// URI.",
                        )
                        .to_owned(),
                    ));
                }
            }
        } else if let Ok(offer) = CredentialOffer::from_json(raw.as_bytes()) {
            parsed_offer.set(Some(ParsedOffer::ByValue(offer)));
        } else if let Ok(meta) = CredentialIssuerMetadata::from_json(raw.as_bytes()) {
            parsed_offer.set(Some(ParsedOffer::IssuerMetadata(meta)));
        } else {
            parsed_offer.set(None);
            error_msg.set(Some(
                tr(
                    es,
                    "Introduce un URI openid-credential-offer:// o JSON válido de oferta/metadatos del emisor.",
                    "Enter a valid openid-credential-offer:// URI or Credential Offer / Issuer Metadata JSON.",
                )
                .to_owned(),
            ));
        }
    };

    let mut inspect_vp = move || {
        error_msg.set(None);
        dcql_eval.set(None);
        vp_token_result.set(None);

        let uri_raw = vp_uri_input().trim().to_owned();
        let req_obj_raw = vp_request_object().trim().to_owned();
        let mut expected_cid = vp_expected_client_id().trim().to_owned();

        let uri_req = if !uri_raw.is_empty() {
            match parse_oid4vp_uri(&uri_raw) {
                Ok(req) => {
                    if expected_cid.is_empty() {
                        expected_cid = req.client_id.clone();
                        vp_expected_client_id.set(expected_cid.clone());
                    }
                    Some(req)
                }
                Err(_) => {
                    error_msg.set(Some(
                        tr(
                            es,
                            "No se pudo analizar el URI openid4vp://.",
                            "Could not parse the openid4vp:// URI.",
                        )
                        .to_owned(),
                    ));
                    return;
                }
            }
        } else {
            None
        };

        if !req_obj_raw.is_empty() {
            if expected_cid.is_empty() {
                error_msg.set(Some(
                    tr(
                        es,
                        "Indica el client_id esperado (o pega el URI openid4vp://) para vincular el objeto de solicitud.",
                        "Provide the expected client_id (or paste the openid4vp:// URI) to bind the Request Object.",
                    )
                    .to_owned(),
                ));
                return;
            }
            let anchors: Vec<TrustAnchor> = vp_trust_file
                .peek()
                .as_ref()
                .map(|(_, bytes)| {
                    decode_certs_pem_or_der(bytes)
                        .into_iter()
                        .filter_map(TrustAnchor::from_der)
                        .collect()
                })
                .unwrap_or_default();
            let rev_bytes: Vec<Vec<u8>> = vp_rev_file
                .peek()
                .as_ref()
                .map(|(_, b)| vec![b.clone()])
                .unwrap_or_default();
            let trust = VpVerifierTrustInput {
                trust_anchors: anchors.into(),
                extra_intermediates: &[],
                ocsp_responses: &rev_bytes,
                crls: &rev_bytes,
                validation_time: crate::platform::now_system_time(),
                require_revocation_check: vp_require_rev(),
            };
            match verify_vp_request_with_trust(&req_obj_raw, &expected_cid, None, &trust) {
                Ok((verified, report)) => {
                    parsed_vp_request.set(Some(verified.request));
                    vp_trust_report.set(Some(report));
                }
                Err(_) => {
                    parsed_vp_request.set(None);
                    vp_trust_report.set(None);
                    error_msg.set(Some(
                        tr(
                            es,
                            "El objeto de solicitud OpenID4VP falló la verificación criptográfica o de vinculación de client_id.",
                            "The OpenID4VP Request Object failed cryptographic or client_id binding verification.",
                        )
                        .to_owned(),
                    ));
                }
            }
        } else if let Some(req) = uri_req {
            parsed_vp_request.set(Some(req));
            vp_trust_report.set(None);
        } else {
            parsed_vp_request.set(None);
            vp_trust_report.set(None);
        }
    };

    let mut add_wallet_credential = move || {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error_msg.set(None);
        let fut = on_pick.call(MAX_OID4VC_FILE_BYTES);
        spawn(async move {
            match fut.await {
                Ok(Some(doc)) => {
                    let bytes = doc.bytes();
                    let name = doc.name().to_owned();
                    let loaded = if let Ok(text) = std::str::from_utf8(bytes) {
                        if text.trim().contains('~') {
                            eaa::verify_sd_jwt(text.trim(), None, None, None)
                                .ok()
                                .map(|parsed| LoadedWalletCred::SdJwt {
                                    name: name.clone(),
                                    parsed,
                                })
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                    .or_else(|| {
                        eaa::verify_mdoc(bytes, None, None)
                            .ok()
                            .and_then(|mut docs| docs.drain(..).next())
                            .map(|parsed| LoadedWalletCred::Mdoc { name, parsed })
                    });
                    if let Some(cred) = loaded {
                        wallet_creds.write().push(cred);
                    } else {
                        error_msg.set(Some(
                            tr(
                                es,
                                "El archivo no es una credencial SD-JWT VC ni ISO 18013-5 mdoc válida.",
                                "The file is not a valid SD-JWT VC or ISO 18013-5 mdoc credential.",
                            )
                            .to_owned(),
                        ));
                    }
                }
                Ok(None) => {}
                Err(()) => error_msg.set(Some(
                    tr(
                        es,
                        "No se pudo leer la credencial.",
                        "Could not read credential file.",
                    )
                    .to_owned(),
                )),
            }
            busy.set(false);
        });
    };

    let mut run_dcql_match = move || {
        error_msg.set(None);
        let req_guard = parsed_vp_request.read();
        let Some(query) = req_guard.as_ref().and_then(|r| r.dcql_query.as_ref()) else {
            error_msg.set(Some(
                tr(
                    es,
                    "Analiza primero una solicitud OpenID4VP con dcql_query.",
                    "Parse an OpenID4VP request containing a dcql_query first.",
                )
                .to_owned(),
            ));
            return;
        };
        let creds_guard = wallet_creds.read();
        let candidates: Vec<WalletCredential<'_>> = creds_guard
            .iter()
            .map(LoadedWalletCred::as_wallet_cred)
            .collect();
        match evaluate_dcql_query(query, &candidates) {
            Ok(eval) => dcql_eval.set(Some(eval)),
            Err(_) => error_msg.set(Some(
                tr(
                    es,
                    "No se pudo evaluar la consulta DCQL.",
                    "Could not evaluate the DCQL query.",
                )
                .to_owned(),
            )),
        }
    };

    let mut run_vp_token_check = move || {
        error_msg.set(None);
        let req_guard = parsed_vp_request.read();
        let Some(req) = req_guard.as_ref() else {
            error_msg.set(Some(
                tr(
                    es,
                    "Analiza primero la solicitud OpenID4VP para fijar client_id y nonce.",
                    "Parse the OpenID4VP request first to bind client_id and nonce.",
                )
                .to_owned(),
            ));
            return;
        };
        let raw_token = vp_token_input().trim().to_owned();
        if raw_token.is_empty() {
            vp_token_result.set(None);
            return;
        }
        let Ok(resp) = VpTokenResponse::from_json(raw_token.as_bytes()) else {
            vp_token_result.set(Some(Err(tr(
                es,
                "JSON de vp_token no válido.",
                "Invalid vp_token JSON.",
            )
            .to_owned())));
            return;
        };
        let opts = VpVerificationOptions {
            expected_client_id: &req.client_id,
            expected_nonce: req.nonce.as_deref().unwrap_or(""),
            expected_response_uri: req.response_uri.as_deref(),
            expected_state: req.state.as_deref(),
            jwk_thumbprint: None,
            custom_session_transcript_cbor: None,
            fallback_issuer_cert_der: None,
        };
        match verify_vp_token_response(&resp, req.dcql_query.as_ref(), &opts) {
            Ok(verified) => {
                let presentation_count: usize = verified.presentations.values().map(Vec::len).sum();
                let query_ids: Vec<String> = verified.presentations.keys().cloned().collect();
                vp_token_result.set(Some(Ok(VpTokenCheckSummary {
                    presentation_count,
                    query_ids,
                    dcql_satisfied: verified.dcql_evaluation.map(|e| e.satisfied),
                    state: verified.state,
                })));
            }
            Err(_) => {
                vp_token_result.set(Some(Err(tr(
                    es,
                    "La verificación de vp_token falló (firma, vinculación kb+jwt/DeviceSigned, nonce, aud o DCQL).",
                    "vp_token verification failed (signature, kb+jwt/DeviceSigned holder binding, nonce, aud, or DCQL).",
                )
                .to_owned())));
            }
        }
    };

    rsx! {
        div { class: "oid4vc-panel",
            if let Some(err) = error_msg() {
                Alert { variant: AlertVariant::Destructive, "{err}" }
            }

            // 1. OpenID4VCI Credential Offer / Issuer Metadata
            Card {
                h3 { {tr(es, "1. Oferta de credencial (OpenID4VCI 1.0)", "1. Credential Offer (OpenID4VCI 1.0)")} }
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Inspecciona sin conexión un URI openid-credential-offer://, una oferta JSON o los metadatos de un emisor EUDI.",
                        "Inspect an openid-credential-offer:// URI, Credential Offer JSON, or EUDI Issuer Metadata JSON offline.",
                    )}
                }
                textarea {
                    class: "dx-input oid4vc-textarea",
                    rows: "3",
                    value: "{offer_input}",
                    placeholder: "openid-credential-offer://?credential_offer=...",
                    oninput: move |ev: FormEvent| offer_input.set(ev.value()),
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| parse_offer(),
                        {tr(es, "Analizar oferta", "Inspect offer")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| {
                            if *busy.peek() { return; }
                            busy.set(true);
                            let fut = on_pick.call(MAX_OID4VC_FILE_BYTES);
                            spawn(async move {
                                if let Ok(Some(doc)) = fut.await {
                                    if let Ok(s) = std::str::from_utf8(doc.bytes()) {
                                        offer_input.set(s.to_owned());
                                    }
                                }
                                busy.set(false);
                            });
                        },
                        {tr(es, "Cargar JSON/URI…", "Load JSON/URI…")}
                    }
                }
                if let Some(offer) = parsed_offer() {
                    match offer {
                        ParsedOffer::ByReference(url) => rsx! {
                            Alert { variant: AlertVariant::Info,
                                {tr(es, "Oferta por referencia HTTPS validada:", "Validated HTTPS credential_offer_uri:")} " {url}"
                            }
                        },
                        ParsedOffer::ByValue(o) => rsx! {
                            dl { class: "details",
                                dt { {tr(es, "Emisor", "Credential issuer")} }
                                dd { class: "wrap-value", "{o.credential_issuer}" }
                                dt { {tr(es, "Credenciales ofrecidas", "Offered configurations")} }
                                dd { class: "wrap-value", {o.credential_configuration_ids.join(", ")} }
                                if let Some(grants) = &o.grants {
                                    if grants.authorization_code.is_some() {
                                        dt { {tr(es, "Flujo", "Grant")} }
                                        dd { "authorization_code" }
                                    }
                                    if let Some(pre) = &grants.pre_authorized_code {
                                        dt { {tr(es, "Flujo", "Grant")} }
                                        dd {
                                            if let Some(tx) = &pre.tx_code {
                                                {format!("pre-authorized_code (tx_code: {:?})", tx.length)}
                                            } else {
                                                "pre-authorized_code"
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        ParsedOffer::IssuerMetadata(meta) => rsx! {
                            dl { class: "details",
                                dt { {tr(es, "Emisor", "Credential issuer")} }
                                dd { class: "wrap-value", "{meta.credential_issuer}" }
                                dt { {tr(es, "Endpoint de credenciales", "Credential endpoint")} }
                                dd { class: "wrap-value", "{meta.credential_endpoint}" }
                                dt { {tr(es, "Configuraciones soportadas", "Supported configurations")} }
                                dd { "{meta.credential_configurations_supported.len()}" }
                            }
                        },
                    }
                }
            }

            // 2. OpenID4VP Request & X.509 Verifier Trust
            Card {
                h3 { {tr(es, "2. Solicitud de presentación y confianza del verificador (OpenID4VP 1.0)", "2. Presentation Request & Verifier Trust (OpenID4VP 1.0)")} }
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Verifica solicitudes openid4vp:// y objetos oauth-authz-req+jwt con vinculación x509_san_dns:/x509_hash:, cadena RFC 5280 y revocación OCSP/CRL sin conexión.",
                        "Verify openid4vp:// URIs and oauth-authz-req+jwt Request Objects with x509_san_dns:/x509_hash: binding, RFC 5280 chain trust, and offline OCSP/CRL revocation.",
                    )}
                }
                label { class: "field-label",
                    {tr(es, "URI openid4vp:// (opcional si pegas client_id + objeto)", "openid4vp:// URI (optional if entering client_id + Request Object)")}
                    Input {
                        id: "oid4vp-uri".to_owned(),
                        value: vp_uri_input(),
                        placeholder: "openid4vp://?client_id=x509_san_dns:verifier.example.eu&...".to_owned(),
                        disabled: busy(),
                        oninput: move |ev: FormEvent| vp_uri_input.set(ev.value()),
                    }
                }
                label { class: "field-label",
                    {tr(es, "client_id esperado (vinculación obligatoria)", "Expected client_id (mandatory binding)")}
                    Input {
                        id: "oid4vp-client-id".to_owned(),
                        value: vp_expected_client_id(),
                        placeholder: "x509_san_dns:verifier.example.eu".to_owned(),
                        disabled: busy(),
                        oninput: move |ev: FormEvent| vp_expected_client_id.set(ev.value()),
                    }
                }
                label { class: "field-label",
                    {tr(es, "Objeto de solicitud JWT (oauth-authz-req+jwt) o JSON (opcional)", "Request Object JWT (oauth-authz-req+jwt) or JSON (optional)")}
                    textarea {
                        class: "dx-input oid4vc-textarea",
                        rows: "3",
                        value: "{vp_request_object}",
                        placeholder: "eyJ0eXAiOiJvYXV0aC1hdXRoei1yZXErand0Ii...",
                        oninput: move |ev: FormEvent| vp_request_object.set(ev.value()),
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| {
                            if *busy.peek() { return; }
                            busy.set(true);
                            let fut = on_pick.call(MAX_OID4VC_FILE_BYTES);
                            spawn(async move {
                                if let Ok(Some(doc)) = fut.await {
                                    vp_trust_file.set(Some((doc.name().to_owned(), doc.bytes().to_vec())));
                                }
                                busy.set(false);
                            });
                        },
                        {tr(es, "Anclas CA (PEM/DER)…", "CA trust anchors (PEM/DER)…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| {
                            if *busy.peek() { return; }
                            busy.set(true);
                            let fut = on_pick.call(MAX_OID4VC_FILE_BYTES);
                            spawn(async move {
                                if let Ok(Some(doc)) = fut.await {
                                    vp_rev_file.set(Some((doc.name().to_owned(), doc.bytes().to_vec())));
                                }
                                busy.set(false);
                            });
                        },
                        {tr(es, "CRL / OCSP (DER)…", "CRL / OCSP (DER)…")}
                    }
                    if let Some((ref name, _)) = *vp_trust_file.read() {
                        Badge { variant: BadgeVariant::Secondary, "CA: {name}" }
                    }
                    if let Some((ref name, _)) = *vp_rev_file.read() {
                        Badge { variant: BadgeVariant::Secondary, "Rev: {name}" }
                    }
                }
                CheckField {
                    id: "oid4vp-require-rev".to_owned(),
                    checked: vp_require_rev(),
                    disabled: busy(),
                    on_change: move |v| vp_require_rev.set(v),
                    {tr(es, "Exigir comprobación OCSP/CRL verificada para marcar PASSED", "Require verified OCSP/CRL revocation check to mark PASSED")}
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| inspect_vp(),
                        {tr(es, "Verificar solicitud y confianza", "Verify request & verifier trust")}
                    }
                }

                if let Some(report) = vp_trust_report() {
                    div { class: "oid4vc-result",
                        div { class: "chip-row",
                            Badge { variant: indication_variant(report.indication), "{report.indication.dss_code()}" }
                            Badge { variant: BadgeVariant::Secondary, "{report.scheme_label}" }
                        }
                        dl { class: "details",
                            dt { "client_id" }
                            dd { class: "wrap-value", "{report.client_id}" }
                            if let Some(ref chain) = report.chain_status {
                                dt { {tr(es, "Cadena X.509", "X.509 chain")} }
                                dd { class: "wrap-value", {format_chain_status_label(chain, es)} }
                            }
                            dt { {tr(es, "Revocación (OCSP/CRL)", "Revocation (OCSP/CRL)")} }
                            dd { class: "wrap-value", {format_revocation_label(report.revocation_status.as_ref(), es)} }
                            if let Some(ref subj) = report.leaf_subject {
                                dt { {tr(es, "Titular del verificador", "Verifier subject")} }
                                dd { class: "wrap-value", "{subj}" }
                            }
                            if let Some(ref iss) = report.leaf_issuer {
                                dt { {tr(es, "Emisor", "Issuer")} }
                                dd { class: "wrap-value", "{iss}" }
                            }
                            if let Some(fp) = report.leaf_fingerprint_sha256 {
                                dt { "SHA-256" }
                                dd { class: "technical-value", {hex_upper(&fp)} }
                            }
                        }
                        for warn in &report.warnings {
                            Alert { variant: AlertVariant::Warning, "{warn}" }
                        }
                    }
                }

                if let Some(req) = parsed_vp_request() {
                    dl { class: "details",
                        dt { "client_id" }
                        dd { class: "wrap-value", "{req.client_id}" }
                        if let Some(ref nonce) = req.nonce {
                            dt { "nonce" }
                            dd { class: "technical-value", "{nonce}" }
                        }
                        if let Some(ref uri) = req.response_uri {
                            dt { "response_uri" }
                            dd { class: "wrap-value", "{uri}" }
                        }
                        if let Some(ref uri) = req.request_uri {
                            dt { "request_uri" }
                            dd { class: "wrap-value", "{uri}" }
                        }
                    }
                    if let Some(ref dcql) = req.dcql_query {
                        Collapsible {
                            title: format!(
                                "{} ({})",
                                tr(es, "Credenciales solicitadas (DCQL)", "Requested credentials (DCQL)"),
                                dcql.credentials.len()
                            ),
                            default_open: true,
                            ul { class: "supporting-text",
                                for cq in &dcql.credentials {
                                    li { key: "dcql-{cq.id}",
                                        strong { "{cq.id}" } " · {cq.format.as_str()}"
                                        if let Some(ref claims) = cq.claims {
                                            " — "
                                            {claims.iter().map(|c| format_claim_path(&c.path)).collect::<Vec<_>>().join(", ")}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. Local Wallet DCQL Matching & vp_token Presentation Verification
            Card {
                h3 { {tr(es, "3. Coincidencia DCQL y verificación de vp_token", "3. DCQL Matching & vp_token Verification")} }
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Carga credenciales locales (SD-JWT VC o mdoc) para previsualizar qué atributos coinciden con la consulta DCQL, o verifica una respuesta vp_token JSON frente al nonce y client_id de la solicitud.",
                        "Load local credentials (SD-JWT VC or mdoc) to preview matching DCQL claims, or verify a vp_token JSON response against the request's nonce and client_id.",
                    )}
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| add_wallet_credential(),
                        {tr(es, "Añadir credencial (SD-JWT / mdoc)…", "Add credential (SD-JWT / mdoc)…")}
                    }
                    Button {
                        variant: ButtonVariant::Primary,
                        size: ButtonSize::Small,
                        disabled: busy() || parsed_vp_request().is_none() || wallet_creds.read().is_empty(),
                        onclick: move |_| run_dcql_match(),
                        {tr(es, "Evaluar DCQL", "Evaluate DCQL")}
                    }
                    if !wallet_creds.read().is_empty() {
                        Button {
                            variant: ButtonVariant::Ghost,
                            size: ButtonSize::Small,
                            onclick: move |_| {
                                wallet_creds.write().clear();
                                dcql_eval.set(None);
                            },
                            {tr(es, "Limpiar cartera", "Clear wallet")}
                        }
                    }
                }
                if !wallet_creds.read().is_empty() {
                    div { class: "chip-row",
                        for (idx, cred) in wallet_creds.read().iter().enumerate() {
                            Badge { key: "wc-{idx}", variant: BadgeVariant::Secondary,
                                "{cred.display_name()} ({cred.format_label()})"
                            }
                        }
                    }
                }
                if let Some(eval) = dcql_eval() {
                    Alert {
                        variant: if eval.satisfied { AlertVariant::Success } else { AlertVariant::Warning },
                        if eval.satisfied {
                            {tr(es, "La consulta DCQL queda satisfecha por las credenciales cargadas.", "DCQL query is satisfied by the loaded credentials.")}
                        } else {
                            {format!(
                                "{}: {}",
                                tr(es, "Faltan credenciales para los IDs DCQL", "Missing credentials for DCQL IDs"),
                                eval.missing_query_ids.join(", ")
                            )}
                        }
                    }
                    ul { class: "supporting-text",
                        for (qid, matches) in &eval.matches {
                            li { key: "dcql-m-{qid}",
                                strong { "{qid}" } ": {matches.len()} " {tr(es, "coincidencia(s)", "match(es)")}
                                for m in matches {
                                    if !m.matched_claims.is_empty() {
                                        " ["
                                        {m.matched_claims.iter().map(|p| format_claim_path(p)).collect::<Vec<_>>().join(", ")}
                                        "]"
                                    }
                                }
                            }
                        }
                    }
                }

                Collapsible {
                    title: tr(es, "Verificar respuesta vp_token JSON", "Verify vp_token JSON response").to_owned(),
                    textarea {
                        class: "dx-input oid4vc-textarea",
                        rows: "3",
                        value: "{vp_token_input}",
                        placeholder: r#"{"vp_token":{"pid":["..."]}}"#.to_owned(),
                        oninput: move |ev: FormEvent| vp_token_input.set(ev.value()),
                    }
                    div { class: "actions",
                        Button {
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Small,
                            disabled: busy() || parsed_vp_request().is_none(),
                            onclick: move |_| run_vp_token_check(),
                            {tr(es, "Verificar vp_token", "Verify vp_token")}
                        }
                    }
                    if let Some(res) = vp_token_result() {
                        match res {
                            Ok(summary) => rsx! {
                                Alert { variant: AlertVariant::Success,
                                    {format!(
                                        "{}: {} ({})",
                                        tr(es, "vp_token verificado con vinculación de titular", "vp_token verified with holder binding"),
                                        summary.presentation_count,
                                        summary.query_ids.join(", ")
                                    )}
                                    if let Some(sat) = summary.dcql_satisfied {
                                        {if sat { " · DCQL OK" } else { " · DCQL incomplete" }}
                                    }
                                    if let Some(ref st) = summary.state {
                                        {format!(" · state={st}")}
                                    }
                                }
                            },
                            Err(msg) => rsx! {
                                Alert { variant: AlertVariant::Destructive, "{msg}" }
                            },
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_core::verification::RevocationSource;

    #[test]
    fn formats_claim_paths_readably() {
        let path = vec![
            ClaimPathSegment::Key("eu.europa.ec.eudi.pid.1".to_owned()),
            ClaimPathSegment::Key("family_name".to_owned()),
            ClaimPathSegment::Index(0),
            ClaimPathSegment::All,
        ];
        assert_eq!(
            format_claim_path(&path),
            "eu.europa.ec.eudi.pid.1.family_name.[0].*"
        );
    }

    #[test]
    fn formats_chain_and_revocation_labels() {
        assert_eq!(
            format_chain_status_label(
                &ChainStatus::Trusted {
                    anchor_subject: "CN=Test Root".to_owned(),
                    chain_len: 2,
                },
                false
            ),
            "Trusted chain (2 certs · CN=Test Root)"
        );
        assert_eq!(
            format_chain_status_label(&ChainStatus::UntrustedRoot { chain_len: 1 }, true),
            "Raíz no confiable (1 certs)"
        );
        assert_eq!(
            format_revocation_label(
                Some(&RevocationStatus::Good {
                    source: RevocationSource::Ocsp,
                    this_update: None,
                    next_update: None,
                }),
                false
            ),
            "Good (verified OCSP/CRL)"
        );
        assert_eq!(
            format_revocation_label(None, true),
            "No comprobada sin conexión"
        );
    }
}
