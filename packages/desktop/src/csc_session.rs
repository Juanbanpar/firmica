//! Desktop wrapper around [`firmica_net::csc::session`] binding system-browser launch
//! (`xdg-open`, `/usr/bin/open`, `ShellExecuteW`) to the reusable CSC API v2.0.0.2
//! loopback OAuth 2.0 PKCE + PAR session flow.

use crate::csc_config::CscProfile;
use firmica_net::{
    csc::session::{
        authorize_and_connect_with_browser, connect_with_bearer_token as net_connect_with_bearer,
        resolve_oauth_config as net_resolve_oauth_config,
    },
    validate_csc_base_url, CscError, CscInfoResponse, CscOAuthConfig, CscProfileConfig,
};
use firmica_transport::proxy::ProxyConfig;
use secrecy::SecretString;

pub use firmica_net::csc::session::{
    clone_secret, csc_oid_to_signature_algorithms, discover_rssp,
    parse_oauth_callback_request_line, ActiveCscSession, CscRemoteCredential, CscSessionError,
};

fn to_profile_config(profile: &CscProfile) -> CscProfileConfig {
    CscProfileConfig {
        id: profile.id.clone(),
        name: profile.name.clone(),
        base_url: profile.base_url.clone(),
        client_id: profile.client_id.clone(),
        oauth_authorize_url: profile.oauth_authorize_url.clone(),
        oauth_token_url: profile.oauth_token_url.clone(),
        oauth_par_url: profile.oauth_par_url.clone(),
        scope: profile.scope.clone(),
        redirect_port: profile.redirect_port,
    }
}

/// Resolve OAuth 2.0 endpoints for `profile` using explicit profile overrides or `/csc/v2/info`.
pub fn resolve_oauth_config(
    profile: &CscProfile,
    info: &CscInfoResponse,
    redirect_uri: String,
) -> Result<CscOAuthConfig, CscError> {
    net_resolve_oauth_config(&to_profile_config(profile), info, redirect_uri)
}

/// Perform interactive OAuth 2.0 Authorization Code + PKCE (`S256`) (+ optional RFC 9126 PAR)
/// via a `127.0.0.1` loopback listener, launching the system browser, then loading remote
/// signing credentials from the QTSP.
pub async fn authorize_and_connect(
    profile: &CscProfile,
    proxy: Option<ProxyConfig>,
    spanish: bool,
) -> Result<ActiveCscSession, CscSessionError> {
    authorize_and_connect_with_browser(
        &to_profile_config(profile),
        proxy,
        spanish,
        open_https_url_in_browser,
    )
    .await
}

/// Connect to an RSSP using an already-obtained bearer access token and discover all
/// available remote credentials.
pub async fn connect_with_bearer_token(
    profile: &CscProfile,
    info: CscInfoResponse,
    access_token: SecretString,
    proxy: Option<ProxyConfig>,
) -> Result<ActiveCscSession, CscSessionError> {
    net_connect_with_bearer(&to_profile_config(profile), info, access_token, proxy).await
}

fn open_https_url_in_browser(url: &str) -> Result<(), CscSessionError> {
    validate_csc_base_url(url)?;
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|_| CscSessionError::BrowserLaunch)?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .spawn()
            .map_err(|_| CscSessionError::BrowserLaunch)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let wide: Vec<u16> = std::ffi::OsStr::new(url).encode_wide().chain([0]).collect();
        let rc = unsafe {
            ShellExecuteW(
                null_mut(),
                std::ptr::null(),
                wide.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            ) as usize
        };
        if rc > 32 {
            Ok(())
        } else {
            Err(CscSessionError::BrowserLaunch)
        }
    }
}
