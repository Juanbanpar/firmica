//! Desktop configuration and interactive OAuth 2.0 PKCE + PAR session setup for
//! CSC API v2.0.0.2 / ETSI TS 119 432 Remote Qualified Electronic Signature (QES) providers.

use crate::{
    csc_config::{self, CscConfigError, CscProfile},
    csc_session::{
        authorize_and_connect, connect_with_bearer_token, discover_rssp, ActiveCscSession,
        CscRemoteCredential, CscSessionError,
    },
    Route,
};
use dioxus::prelude::*;
use firmica_net::CscInfoResponse;
use secrecy::SecretString;
use ui::{
    algorithm_name, tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize,
    ButtonVariant, Card, Collapsible, Icon, Input, PageHeading,
};

/// App-wide, strictly in-memory store of authenticated CSC API v2 remote QES sessions.
/// Never persisted to disk; cleared when the user disconnects or closes Firmica.
#[derive(Clone, Copy)]
pub(crate) struct CscSessionStore {
    sessions: Signal<Vec<ActiveCscSession>>,
}

impl CscSessionStore {
    pub(crate) fn new() -> Self {
        Self {
            sessions: Signal::new(Vec::new()),
        }
    }

    pub(crate) fn upsert(&mut self, session: ActiveCscSession) {
        let mut list = self.sessions.write();
        if let Some(existing) = list.iter_mut().find(|s| s.profile_id == session.profile_id) {
            *existing = session;
        } else {
            list.push(session);
        }
    }

    pub(crate) fn disconnect(&mut self, profile_id: &str) {
        self.sessions.write().retain(|s| s.profile_id != profile_id);
    }

    pub(crate) fn disconnect_all(&mut self) {
        self.sessions.write().clear();
    }

    pub(crate) fn sessions(&self) -> Signal<Vec<ActiveCscSession>> {
        self.sessions
    }

    pub(crate) fn all_credentials(&self) -> Vec<(String, CscRemoteCredential)> {
        self.sessions
            .read()
            .iter()
            .flat_map(|s| {
                s.credentials
                    .iter()
                    .map(|c| (s.profile_id.clone(), c.clone()))
            })
            .collect()
    }

    pub(crate) fn access_token_for(&self, profile_id: &str) -> Option<SecretString> {
        self.sessions
            .read()
            .iter()
            .find(|s| s.profile_id == profile_id)
            .map(|s| crate::csc_session::clone_secret(&s.access_token))
    }
}

#[derive(Clone, PartialEq)]
enum SetupNotice {
    ProfileSaved,
    ProfileRemoved,
    Connected { name: String, count: usize },
    Disconnected,
    Error(String),
}

#[component]
pub fn CscSetup() -> Element {
    let es = ui::use_spanish();
    let mut store = use_context::<CscSessionStore>();
    let mut profiles = use_signal(|| csc_config::load().unwrap_or_default().profiles);
    let mut notice = use_signal(|| None::<SetupNotice>);
    let mut busy = use_signal(|| false);
    let mut discovered = use_signal(|| None::<(String, CscInfoResponse)>);

    // Form fields for adding or editing a non-secret QTSP profile.
    let mut form_name = use_signal(String::new);
    let mut form_base_url = use_signal(String::new);
    let mut form_client_id = use_signal(String::new);
    let mut form_scope = use_signal(|| "service".to_owned());
    let mut form_auth_url = use_signal(String::new);
    let mut form_token_url = use_signal(String::new);
    let mut form_par_url = use_signal(String::new);
    let mut form_redirect_port = use_signal(String::new);

    // Optional advanced direct bearer token connection (strictly in memory).
    let mut manual_profile_id = use_signal(String::new);
    let mut manual_token = use_signal(SecretString::default);
    let mut token_gen = use_signal(|| 0_u64);

    let active_sessions = store.sessions().read().clone();
    let saved_profiles = profiles.read().clone();

    let active_proxy = move || {
        crate::signing_config::load()
            .ok()
            .and_then(|c| c.active_proxy())
    };

    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {tr(es, "Ajustes", "Settings")}
            }
            PageHeading {
                title: tr(es, "Firma cualificada remota (CSC API v2)", "Remote QES signing (CSC API v2)").to_owned(),
                subtitle: tr(
                    es,
                    "Conecta proveedores remotos compatibles con CSC API v2.0.0.2 y ETSI TS 119 432 mediante OAuth 2.0 PKCE, PAR y activación SCAL2.",
                    "Connect CSC API v2.0.0.2 and ETSI TS 119 432 remote QTSP providers using OAuth 2.0 PKCE, PAR, and SCAL2 digest binding.",
                ).to_owned(),
            }

            Alert { variant: AlertVariant::Info,
                {tr(
                    es,
                    "Solo se guardan en disco los metadatos no secretos del proveedor (URL pública HTTPS y client_id). Los tokens OAuth 2.0, códigos PIN/OTP y SAD SCAL2 permanecen exclusivamente en memoria y se borran al desconectar o cerrar Firmica.",
                    "Only non-secret provider metadata (public HTTPS URL and client_id) is saved to disk. OAuth 2.0 tokens, PIN/OTP values, and SCAL2 SADs stay strictly in memory and are wiped when disconnecting or closing Firmica.",
                )}
            }

            match notice() {
                Some(SetupNotice::ProfileSaved) => rsx! {
                    Alert { variant: AlertVariant::Success,
                        {tr(es, "Proveedor CSC guardado de forma privada.", "CSC provider profile saved privately.")}
                    }
                },
                Some(SetupNotice::ProfileRemoved) => rsx! {
                    Alert { variant: AlertVariant::Info,
                        {tr(es, "Proveedor CSC eliminado.", "CSC provider profile removed.")}
                    }
                },
                Some(SetupNotice::Connected { name, count }) => rsx! {
                    Alert { variant: AlertVariant::Success,
                        if es {
                            "Conectado a {name}: {count} credencial(es) remota(s) disponible(s) en la pantalla Firmar."
                        } else {
                            "Connected to {name}: {count} remote credential(s) now available in the Sign workflow."
                        }
                    }
                },
                Some(SetupNotice::Disconnected) => rsx! {
                    Alert { variant: AlertVariant::Info,
                        {tr(es, "Sesión remota cerrada y tokens borrados de memoria.", "Remote session disconnected and tokens wiped from memory.")}
                    }
                },
                Some(SetupNotice::Error(msg)) => rsx! {
                    Alert { variant: AlertVariant::Destructive, "{msg}" }
                },
                None => VNode::empty(),
            }

            if !active_sessions.is_empty() {
                Card {
                    div { class: "doc-queue-header",
                        h2 { {tr(es, "Sesiones remotas activas (en memoria)", "Active remote sessions (in memory)")} }
                        Button {
                            variant: ButtonVariant::Ghost,
                            size: ButtonSize::Small,
                            disabled: busy(),
                            onclick: move |_| {
                                store.disconnect_all();
                                notice.set(Some(SetupNotice::Disconnected));
                            },
                            {tr(es, "Desconectar todas", "Disconnect all")}
                        }
                    }
                    for session in active_sessions.iter() {
                        {
                            let sid = session.profile_id.clone();
                            let specs = if session.info.specs.is_empty() {
                                "CSC v2".to_owned()
                            } else {
                                format!("CSC {}", session.info.specs)
                            };
                            rsx! {
                                div { key: "csc-sess-{session.profile_id}", class: "stack",
                                    div { class: "doc-queue-header",
                                        div {
                                            strong { "{session.profile_name}" }
                                            " "
                                            Badge { variant: BadgeVariant::Success, "{specs}" }
                                            if !session.info.region.is_empty() {
                                                " "
                                                Badge { variant: BadgeVariant::Secondary, "{session.info.region}" }
                                            }
                                            p { class: "supporting-text technical-value wrap-value", "{session.base_url}" }
                                        }
                                        Button {
                                            variant: ButtonVariant::Outline,
                                            size: ButtonSize::Small,
                                            disabled: busy(),
                                            onclick: move |_| {
                                                store.disconnect(&sid);
                                                notice.set(Some(SetupNotice::Disconnected));
                                            },
                                            {tr(es, "Desconectar", "Disconnect")}
                                        }
                                    }
                                    for cred in session.credentials.iter() {
                                        {
                                            let algos = cred
                                                .algorithms
                                                .iter()
                                                .map(|a| algorithm_name(*a))
                                                .collect::<Vec<_>>()
                                                .join(", ");
                                            let scal_label = cred
                                                .scal
                                                .as_deref()
                                                .map(|s| format!("SCAL{s}"))
                                                .unwrap_or_else(|| "SCAL2".to_owned());
                                            rsx! {
                                                div { key: "csc-cred-{cred.credential_id}", class: "saved-template-item",
                                                    div { class: "saved-template-meta",
                                                        div { class: "saved-template-title",
                                                            strong { "{cred.subject_display}" }
                                                            Badge { variant: BadgeVariant::Primary, "{scal_label}" }
                                                            if let Some(ref mode) = cred.auth_mode {
                                                                Badge { variant: BadgeVariant::Secondary, "{mode}" }
                                                            }
                                                        }
                                                        p { class: "supporting-text",
                                                            if !cred.issuer_display.is_empty() {
                                                                "{cred.issuer_display} · "
                                                            }
                                                            "ID: {cred.credential_id}"
                                                            if !algos.is_empty() {
                                                                " · {algos}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "actions",
                        Link { class: "dx-button", "data-style": "primary", "data-size": "sm", to: Route::Home {},
                            {tr(es, "Ir a Firmar con credencial remota", "Go to Sign with remote credential")}
                        }
                    }
                }
            }

            Card {
                h2 { {tr(es, "Proveedores QTSP / RSSP configurados", "Configured QTSP / RSSP providers")} }
                if saved_profiles.is_empty() {
                    p { class: "supporting-text",
                        {tr(
                            es,
                            "Aún no has añadido ningún proveedor CSC API v2. Añade uno abajo para descubrir sus capacidades y autenticarte con OAuth 2.0 PKCE.",
                            "No CSC API v2 providers saved yet. Add one below to discover its capabilities and sign in with OAuth 2.0 PKCE.",
                        )}
                    }
                } else {
                    ul { class: "saved-asset-list",
                        for profile in saved_profiles.iter() {
                            {
                                let p_info = profile.clone();
                                let p_auth = profile.clone();
                                let p_del_id = profile.id.clone();
                                let connected = active_sessions.iter().any(|s| s.profile_id == profile.id);
                                rsx! {
                                    li { key: "csc-prof-{profile.id}", class: "saved-template-item",
                                        div { class: "saved-template-meta",
                                            div { class: "saved-template-title",
                                                strong { "{profile.name}" }
                                                if connected {
                                                    Badge { variant: BadgeVariant::Success, {tr(es, "Conectado", "Connected")} }
                                                } else {
                                                    Badge { variant: BadgeVariant::Outline, {tr(es, "Sin sesión", "Signed out")} }
                                                }
                                                Badge { variant: BadgeVariant::Secondary, "{profile.scope}" }
                                            }
                                            div { class: "saved-template-snippet",
                                                "{profile.base_url}\nclient_id: {profile.client_id}"
                                            }
                                        }
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    if busy() { return; }
                                                    busy.set(true);
                                                    notice.set(None);
                                                    let target_url = p_info.base_url.clone();
                                                    let target_name = p_info.name.clone();
                                                    let proxy = active_proxy();
                                                    spawn(async move {
                                                        match discover_rssp(&target_url, proxy).await {
                                                            Ok(info) => discovered.set(Some((target_name, info))),
                                                            Err(err) => notice.set(Some(SetupNotice::Error(session_error_text(&err, es)))),
                                                        }
                                                        busy.set(false);
                                                    });
                                                },
                                                {tr(es, "Probar / Info", "Discover info")}
                                            }
                                            Button {
                                                variant: ButtonVariant::Primary,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    if busy() { return; }
                                                    busy.set(true);
                                                    notice.set(None);
                                                    let prof = p_auth.clone();
                                                    let proxy = active_proxy();
                                                    spawn(async move {
                                                        match authorize_and_connect(&prof, proxy, es).await {
                                                            Ok(session) => {
                                                                let name = session.profile_name.clone();
                                                                let count = session.credentials.len();
                                                                store.upsert(session);
                                                                notice.set(Some(SetupNotice::Connected { name, count }));
                                                            }
                                                            Err(err) => notice.set(Some(SetupNotice::Error(session_error_text(&err, es)))),
                                                        }
                                                        busy.set(false);
                                                    });
                                                },
                                                if busy() {
                                                    {tr(es, "Conectando…", "Connecting…")}
                                                } else {
                                                    {tr(es, "Autorizar (OAuth2 PKCE)…", "Authorize (OAuth2 PKCE)…")}
                                                }
                                            }
                                            Button {
                                                variant: ButtonVariant::Outline,
                                                size: ButtonSize::Small,
                                                disabled: busy(),
                                                aria_label: tr(es, "Eliminar proveedor", "Delete provider"),
                                                onclick: move |_| {
                                                    store.disconnect(&p_del_id);
                                                    match csc_config::remove_profile(&p_del_id) {
                                                        Ok(cfg) => {
                                                            profiles.set(cfg.profiles);
                                                            notice.set(Some(SetupNotice::ProfileRemoved));
                                                        }
                                                        Err(err) => notice.set(Some(SetupNotice::Error(config_error_text(&err, es)))),
                                                    }
                                                },
                                                AppIcon { icon: Icon::Trash }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some((ref name, ref info)) = *discovered.read() {
                    div { class: "stack",
                        h3 { "{name} · /csc/v2/info" }
                        dl { class: "details",
                            dt { {tr(es, "Especificación CSC", "CSC specification")} }
                            dd { "{info.specs}" }
                            if !info.name.is_empty() {
                                dt { {tr(es, "Proveedor (QTSP)", "Provider (QTSP)")} }
                                dd { "{info.name}" }
                            }
                            if !info.region.is_empty() {
                                dt { {tr(es, "Región", "Region")} }
                                dd { "{info.region}" }
                            }
                            if !info.auth_type.is_empty() {
                                dt { {tr(es, "Modos de autenticación", "Authentication modes")} }
                                dd { {info.auth_type.join(", ")} }
                            }
                            if let Some(ref oauth2) = info.oauth2 {
                                dt { "OAuth 2.0" }
                                dd { class: "technical-value wrap-value", "{oauth2}" }
                            }
                            if !info.methods.is_empty() {
                                dt { {tr(es, "Métodos soportados", "Supported methods")} }
                                dd { class: "wrap-value", {info.methods.join(", ")} }
                            }
                        }
                    }
                }
            }

            Card {
                h2 { {tr(es, "Añadir proveedor CSC API v2", "Add CSC API v2 provider")} }
                div { class: "field-grid",
                    label { class: "field-label",
                        {tr(es, "Nombre del proveedor", "Provider display name")}
                        Input {
                            id: "csc-profile-name".to_owned(),
                            value: form_name(),
                            placeholder: tr(es, "Ej.: QTSP Remoto UE", "E.g. EU Remote QTSP").to_owned(),
                            disabled: busy(),
                            oninput: move |e: FormEvent| {
                                notice.set(None);
                                form_name.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "URL base CSC (HTTPS público)", "CSC base URL (public HTTPS)")}
                        Input {
                            id: "csc-profile-url".to_owned(),
                            r#type: "url".to_owned(),
                            value: form_base_url(),
                            placeholder: "https://qtsp.example.eu".to_owned(),
                            disabled: busy(),
                            oninput: move |e: FormEvent| {
                                notice.set(None);
                                form_base_url.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        "OAuth 2.0 client_id"
                        Input {
                            id: "csc-profile-client-id".to_owned(),
                            value: form_client_id(),
                            placeholder: "firmica-desktop".to_owned(),
                            disabled: busy(),
                            oninput: move |e: FormEvent| {
                                notice.set(None);
                                form_client_id.set(e.value());
                            },
                        }
                    }
                    label { class: "field-label",
                        {tr(es, "Ámbito OAuth 2.0 (scope)", "OAuth 2.0 scope")}
                        Input {
                            id: "csc-profile-scope".to_owned(),
                            value: form_scope(),
                            placeholder: "service".to_owned(),
                            disabled: busy(),
                            oninput: move |e: FormEvent| {
                                notice.set(None);
                                form_scope.set(e.value());
                            },
                        }
                    }
                }
                Collapsible {
                    title: tr(es, "Opciones avanzadas de OAuth 2.0 (PAR / endpoints personalizados)", "Advanced OAuth 2.0 options (PAR / custom endpoints)").to_owned(),
                    div { class: "field-grid",
                        label { class: "field-label",
                            {tr(es, "Endpoint de autorización (opcional)", "Authorization endpoint (optional)")}
                            Input {
                                id: "csc-profile-auth-url".to_owned(),
                                r#type: "url".to_owned(),
                                value: form_auth_url(),
                                placeholder: "https://auth.example.eu/oauth2/authorize".to_owned(),
                                disabled: busy(),
                                oninput: move |e: FormEvent| form_auth_url.set(e.value()),
                            }
                        }
                        label { class: "field-label",
                            {tr(es, "Endpoint de token (opcional)", "Token endpoint (optional)")}
                            Input {
                                id: "csc-profile-token-url".to_owned(),
                                r#type: "url".to_owned(),
                                value: form_token_url(),
                                placeholder: "https://auth.example.eu/oauth2/token".to_owned(),
                                disabled: busy(),
                                oninput: move |e: FormEvent| form_token_url.set(e.value()),
                            }
                        }
                        label { class: "field-label",
                            {tr(es, "Endpoint PAR RFC 9126 (opcional)", "RFC 9126 PAR endpoint (optional)")}
                            Input {
                                id: "csc-profile-par-url".to_owned(),
                                r#type: "url".to_owned(),
                                value: form_par_url(),
                                placeholder: "https://auth.example.eu/oauth2/par".to_owned(),
                                disabled: busy(),
                                oninput: move |e: FormEvent| form_par_url.set(e.value()),
                            }
                        }
                        label { class: "field-label",
                            {tr(es, "Puerto loopback fijo (opcional, ≥ 1024)", "Fixed loopback port (optional, ≥ 1024)")}
                            Input {
                                id: "csc-profile-port".to_owned(),
                                value: form_redirect_port(),
                                placeholder: tr(es, "Automático (efímero)", "Automatic (ephemeral)").to_owned(),
                                disabled: busy(),
                                oninput: move |e: FormEvent| form_redirect_port.set(e.value()),
                            }
                        }
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        id: "csc-profile-save",
                        disabled: busy(),
                        onclick: move |_| {
                            let port_str = form_redirect_port.read().trim().to_owned();
                            let redirect_port = if port_str.is_empty() {
                                None
                            } else {
                                match port_str.parse::<u16>() {
                                    Ok(p) => Some(p),
                                    Err(_) => {
                                        notice.set(Some(SetupNotice::Error(
                                            config_error_text(&CscConfigError::InvalidPort, es),
                                        )));
                                        return;
                                    }
                                }
                            };
                            let opt_str = |s: &Signal<String>| {
                                let v = s.read().trim().to_owned();
                                (!v.is_empty()).then_some(v)
                            };
                            let name = form_name.read().trim().to_owned();
                            let profile = CscProfile {
                                id: csc_config::slugify_profile_id(&name),
                                name,
                                base_url: form_base_url.read().trim().to_owned(),
                                client_id: form_client_id.read().trim().to_owned(),
                                oauth_authorize_url: opt_str(&form_auth_url),
                                oauth_token_url: opt_str(&form_token_url),
                                oauth_par_url: opt_str(&form_par_url),
                                scope: form_scope.read().trim().to_owned(),
                                redirect_port,
                            };
                            match csc_config::upsert_profile(profile) {
                                Ok(cfg) => {
                                    profiles.set(cfg.profiles);
                                    form_name.set(String::new());
                                    form_base_url.set(String::new());
                                    form_client_id.set(String::new());
                                    form_scope.set("service".to_owned());
                                    form_auth_url.set(String::new());
                                    form_token_url.set(String::new());
                                    form_par_url.set(String::new());
                                    form_redirect_port.set(String::new());
                                    notice.set(Some(SetupNotice::ProfileSaved));
                                }
                                Err(err) => {
                                    notice.set(Some(SetupNotice::Error(config_error_text(&err, es))));
                                }
                            }
                        },
                        AppIcon { icon: Icon::Plus }
                        {tr(es, "Guardar proveedor", "Save provider")}
                    }
                }
            }

            if !saved_profiles.is_empty() {
                Collapsible {
                    title: tr(es, "Conectar con token Bearer temporal (avanzado / pruebas)", "Connect with short-lived Bearer token (advanced / testing)").to_owned(),
                    Card {
                        p { class: "supporting-text",
                            {tr(
                                es,
                                "Si ya obtuviste un token de acceso CSC v2 fuera de Firmica (por ejemplo en un entorno de pruebas QTSP), puedes cargar tus credenciales en memoria sin guardarlo en disco.",
                                "If you already obtained a CSC v2 access token outside Firmica (e.g. a QTSP sandbox), you can load your credentials strictly in memory without saving the token to disk.",
                            )}
                        }
                        label { class: "field-label",
                            {tr(es, "Proveedor guardado", "Saved provider")}
                            select {
                                id: "csc-manual-profile",
                                class: "dx-input",
                                value: manual_profile_id(),
                                onchange: move |e: FormEvent| manual_profile_id.set(e.value()),
                                option { value: "", {tr(es, "Selecciona un proveedor…", "Select a provider…")} }
                                for p in saved_profiles.iter() {
                                    option { value: "{p.id}", "{p.name} ({p.base_url})" }
                                }
                            }
                        }
                        label { class: "field-label",
                            {tr(es, "Token Bearer (solo en memoria)", "Bearer token (in-memory only)")}
                            for g in [token_gen()] {
                                Input {
                                    key: "csc-manual-tok-{g}",
                                    id: "csc-manual-token",
                                    r#type: "password".to_owned(),
                                    autocomplete: "off".to_owned(),
                                    disabled: busy(),
                                    oninput: move |e: FormEvent| manual_token.set(SecretString::from(e.value())),
                                }
                            }
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Secondary,
                                size: ButtonSize::Small,
                                disabled: busy() || manual_profile_id().is_empty(),
                                onclick: move |_| {
                                    let pid = manual_profile_id.peek().clone();
                                    let Some(prof) = profiles.peek().iter().find(|p| p.id == pid).cloned() else {
                                        return;
                                    };
                                    let tok = std::mem::take(&mut *manual_token.write());
                                    *token_gen.write() += 1;
                                    busy.set(true);
                                    notice.set(None);
                                    let proxy = active_proxy();
                                    spawn(async move {
                                        let res = async {
                                            let info = discover_rssp(&prof.base_url, proxy.clone()).await?;
                                            connect_with_bearer_token(&prof, info, tok, proxy).await
                                        }
                                        .await;
                                        match res {
                                            Ok(session) => {
                                                let name = session.profile_name.clone();
                                                let count = session.credentials.len();
                                                store.upsert(session);
                                                notice.set(Some(SetupNotice::Connected { name, count }));
                                            }
                                            Err(err) => {
                                                notice.set(Some(SetupNotice::Error(session_error_text(&err, es))));
                                            }
                                        }
                                        busy.set(false);
                                    });
                                },
                                {tr(es, "Cargar credenciales remotas", "Load remote credentials")}
                            }
                        }
                    }
                }
            }
        }
    }
}

fn config_error_text(err: &CscConfigError, es: bool) -> String {
    match err {
        CscConfigError::InvalidId => tr(
            es,
            "El identificador del proveedor no es válido.",
            "Provider identifier is invalid.",
        ),
        CscConfigError::InvalidName => tr(
            es,
            "Introduce un nombre válido para el proveedor (máx. 120 caracteres).",
            "Enter a valid provider name (max 120 characters).",
        ),
        CscConfigError::InvalidUrl => tr(
            es,
            "Las URLs del proveedor y de OAuth 2.0 deben ser direcciones públicas https:// válidas.",
            "Provider and OAuth 2.0 URLs must be valid public https:// addresses.",
        ),
        CscConfigError::InvalidClientId => tr(
            es,
            "Introduce un client_id OAuth 2.0 válido (sin espacios).",
            "Enter a valid OAuth 2.0 client_id (without whitespace).",
        ),
        CscConfigError::InvalidScope => tr(
            es,
            "El ámbito OAuth 2.0 (scope) no es válido.",
            "OAuth 2.0 scope is invalid.",
        ),
        CscConfigError::InvalidPort => tr(
            es,
            "El puerto loopback debe ser un número entre 1024 y 65535.",
            "Loopback port must be a number between 1024 and 65535.",
        ),
        CscConfigError::TooManyProfiles => tr(
            es,
            "Se alcanzó el límite de 16 proveedores CSC guardados.",
            "Maximum of 16 saved CSC providers reached.",
        ),
        CscConfigError::Storage => tr(
            es,
            "No se pudo guardar la configuración en el directorio privado.",
            "Could not save settings to the private configuration directory.",
        ),
    }
    .to_owned()
}

fn session_error_text(err: &CscSessionError, es: bool) -> String {
    match err {
        CscSessionError::Client(firmica_net::CscError::InvalidUrl) => tr(
            es,
            "La dirección del proveedor no es una URL pública https:// válida.",
            "Provider endpoint is not a valid public https:// URL.",
        ),
        CscSessionError::Client(firmica_net::CscError::NonPublicAddress) => tr(
            es,
            "Conexión bloqueada: el servidor resolvió a una dirección no pública.",
            "Connection blocked: the host resolved to a non-public IP address.",
        ),
        CscSessionError::Client(firmica_net::CscError::Unauthorized) => tr(
            es,
            "El proveedor QTSP rechazó la autorización o el token de acceso.",
            "The QTSP rejected authorization or the access token.",
        ),
        CscSessionError::Client(firmica_net::CscError::Timeout) => tr(
            es,
            "Se agotó el tiempo de espera al contactar con el proveedor QTSP.",
            "Timed out waiting for the QTSP server.",
        ),
        CscSessionError::Client(_) => tr(
            es,
            "No se pudo comunicar con el proveedor CSC API v2. Comprueba la URL HTTPS y la red.",
            "Could not communicate with the CSC API v2 server. Check the HTTPS URL and network.",
        ),
        CscSessionError::LoopbackBind => tr(
            es,
            "No se pudo abrir el puerto local 127.0.0.1 para recibir la respuesta OAuth 2.0.",
            "Could not bind a local 127.0.0.1 port to receive the OAuth 2.0 callback.",
        ),
        CscSessionError::BrowserLaunch => tr(
            es,
            "No se pudo abrir el navegador del sistema para completar la autorización OAuth 2.0.",
            "Could not open the system browser for OAuth 2.0 authorization.",
        ),
        CscSessionError::CallbackTimeout => tr(
            es,
            "Se agotó el tiempo esperando la autorización en el navegador (3 minutos).",
            "Timed out waiting for browser authorization (3 minutes).",
        ),
        CscSessionError::CallbackRejected => tr(
            es,
            "La autorización OAuth 2.0 fue cancelada o falló la verificación CSRF state.",
            "OAuth 2.0 authorization was cancelled or failed CSRF state verification.",
        ),
        CscSessionError::NoCredentials => tr(
            es,
            "El proveedor no devolvió ninguna credencial de firma válida para esta cuenta.",
            "The provider returned no eligible signing credentials for this account.",
        ),
        _ => tr(
            es,
            "No se pudo completar la sesión CSC API v2.",
            "Could not complete the CSC API v2 session.",
        ),
    }
    .to_owned()
}
