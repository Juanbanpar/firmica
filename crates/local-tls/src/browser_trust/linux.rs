//! Linux per-user NSS trust management (host/Flatpak/Snap Chromium NSS and Gecko profiles).

use super::{Error, StoreKind, TrustReport, TrustState, TrustTarget, VerifiedCa};
use crate::{local_tls::AppIdentity, nss_config};
use openssl::x509::X509;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
};

/// Nickname used when storing Firmica's local loopback CA in user NSS databases.
pub const DEFAULT_CA_NICKNAME: &str = "Firmica Local Loopback CA";

const CERTUTIL_PATHS: &[&str] = &[
    "/usr/bin/certutil",
    "/bin/certutil",
    "/usr/local/bin/certutil",
];

const SANDBOXED_CHROMIUM_ROOTS: &[(&str, &str)] = &[
    ("Chrome (Flatpak)", ".var/app/com.google.Chrome"),
    ("Chromium (Flatpak)", ".var/app/org.chromium.Chromium"),
    ("Brave (Flatpak)", ".var/app/com.brave.Browser"),
    ("Edge (Flatpak)", ".var/app/com.microsoft.Edge"),
    ("Chromium (Snap)", "snap/chromium/current"),
    ("Brave (Snap)", "snap/brave/current"),
];

fn find_certutil() -> Option<PathBuf> {
    if let Some(found) = CERTUTIL_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
    {
        return Some(found);
    }
    // Fallback to absolute directories in PATH (e.g. NixOS, Guix, custom Homebrew/Linuxbrew prefixes).
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("certutil");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn chromium_targets_in(home: &Path, xdg_data_home: Option<&Path>) -> Vec<(String, PathBuf)> {
    let mut targets = Vec::new();
    let primary = home.join(".pki").join("nssdb");
    let host = if primary.join("cert9.db").is_file() {
        primary
    } else if let Some(alt) = xdg_data_home
        .filter(|path| path.is_absolute())
        .map(|xdg| xdg.join("pki").join("nssdb"))
        .filter(|alt| alt.join("cert9.db").is_file())
    {
        alt
    } else {
        primary
    };
    targets.push(("Chrome / Chromium / Edge".to_owned(), host));

    for &(label, root_rel) in SANDBOXED_CHROMIUM_ROOTS {
        let root = home.join(root_rel);
        if root.is_dir() {
            targets.push((label.to_owned(), root.join(".pki").join("nssdb")));
        }
    }
    targets
}

fn gecko_browser_label(path: &Path, profile_name: &str) -> String {
    let text = path.to_string_lossy();
    let base = if text.contains("librewolf") {
        "LibreWolf"
    } else if text.contains(".zen") || text.contains("zen_browser") {
        "Zen"
    } else {
        "Firefox"
    };
    if profile_name.is_empty() {
        base.to_owned()
    } else {
        format!("{base} ({profile_name})")
    }
}

fn user_targets() -> Vec<(StoreKind, String, PathBuf)> {
    let mut targets = Vec::new();
    let mut seen = Vec::new();
    if let Some(home) = std::env::home_dir() {
        let xdg = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
        for (label, path) in chromium_targets_in(&home, xdg.as_deref()) {
            let dedup = path.canonicalize().unwrap_or_else(|_| path.clone());
            if seen.contains(&dedup) {
                continue;
            }
            seen.push(dedup);
            targets.push((StoreKind::ChromiumNss, label, path));
        }
    }
    for profile in nss_config::profiles() {
        if !profile.available {
            continue;
        }
        let canonical = profile
            .path
            .canonicalize()
            .unwrap_or_else(|_| profile.path.clone());
        if seen.contains(&canonical) {
            continue;
        }
        seen.push(canonical.clone());
        let label = gecko_browser_label(&canonical, &profile.name);
        targets.push((StoreKind::FirefoxProfile, label, canonical));
    }
    targets
}

/// Inspect a specific SQL NSS database directory for an exact CA DER match with SSL trust (`C`)
/// under [`DEFAULT_CA_NICKNAME`].
pub fn inspect_nss_database(db_dir: &Path, expected_ca_der: &[u8]) -> TrustState {
    inspect_nss_database_with_nickname(db_dir, expected_ca_der, DEFAULT_CA_NICKNAME)
}

/// Inspect a specific SQL NSS database directory under a custom NSS nickname.
pub fn inspect_nss_database_with_nickname(
    db_dir: &Path,
    expected_ca_der: &[u8],
    nickname: &str,
) -> TrustState {
    if !crate::local_tls::validate_identity_label(nickname) {
        return TrustState::NotTrusted;
    }
    let Some(certutil) = find_certutil() else {
        return TrustState::ToolUnavailable;
    };
    inspect_with_certutil(&certutil, db_dir, expected_ca_der, nickname)
}

fn inspect_with_certutil(
    certutil: &Path,
    db_dir: &Path,
    expected_ca_der: &[u8],
    nickname: &str,
) -> TrustState {
    if !crate::local_tls::validate_identity_label(nickname) || !db_dir.join("cert9.db").is_file() {
        return TrustState::NotTrusted;
    }
    let db_arg = format!("sql:{}", db_dir.display());
    // 1. Export stored certificate(s) by nickname and require a single unambiguous exact DER match.
    let export = Command::new(certutil)
        .args(["-L", "-d", &db_arg, "-n", nickname, "-a"])
        .output();
    let Ok(export) = export else {
        return TrustState::NotTrusted;
    };
    if !export.status.success() {
        return TrustState::NotTrusted;
    }
    let Ok(stored_certs) = X509::stack_from_pem(&export.stdout) else {
        return TrustState::NotTrusted;
    };
    if stored_certs.len() != 1 {
        return TrustState::NotTrusted;
    }
    let Ok(stored_der) = stored_certs[0].to_der() else {
        return TrustState::NotTrusted;
    };
    if stored_der != expected_ca_der {
        return TrustState::NotTrusted;
    }
    // 2. Verify trust flags grant SSL CA trust ('C' in the first trust triplet)
    //    on the single unambiguous matching nickname entry.
    let list = Command::new(certutil).args(["-L", "-d", &db_arg]).output();
    let Ok(list) = list else {
        return TrustState::NotTrusted;
    };
    if !list.status.success() {
        return TrustState::NotTrusted;
    }
    let stdout = String::from_utf8_lossy(&list.stdout);
    let trusted = certutil_list_has_ssl_ca_trust(&stdout, nickname);
    if trusted {
        TrustState::Trusted
    } else {
        TrustState::NotTrusted
    }
}

fn certutil_list_has_ssl_ca_trust(stdout: &str, nickname: &str) -> bool {
    let mut matched = 0usize;
    let mut trusted = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some((left, flags)) = trimmed.rsplit_once(char::is_whitespace) else {
            continue;
        };
        if flags.matches(',').count() != 2 || left.trim() != nickname {
            continue;
        }
        matched += 1;
        let ssl_flags = flags.split(',').next().unwrap_or("");
        trusted = ssl_flags.contains('C');
    }
    matched == 1 && trusted
}

/// Install a verified NameConstraints-locked CA PEM into a specific SQL NSS database
/// under [`DEFAULT_CA_NICKNAME`].
pub fn install_nss_database(
    db_dir: &Path,
    ca_pem: &Path,
    expected_fingerprint: &str,
    create_if_missing: bool,
) -> Result<(), Error> {
    install_nss_database_with_nickname(
        db_dir,
        ca_pem,
        expected_fingerprint,
        DEFAULT_CA_NICKNAME,
        create_if_missing,
    )
}

/// Install a verified NameConstraints-locked CA PEM into a specific SQL NSS database
/// under a custom NSS nickname.
pub fn install_nss_database_with_nickname(
    db_dir: &Path,
    ca_pem: &Path,
    expected_fingerprint: &str,
    nickname: &str,
    create_if_missing: bool,
) -> Result<(), Error> {
    if !crate::local_tls::validate_identity_label(nickname) {
        return Err(Error::OperationFailed);
    }
    let ca = super::verify_ca_certificate(ca_pem, expected_fingerprint)?;
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    install_with_certutil(
        &certutil,
        db_dir,
        ca_pem,
        &ca.der,
        nickname,
        create_if_missing,
    )
}

fn install_with_certutil(
    certutil: &Path,
    db_dir: &Path,
    ca_pem: &Path,
    expected_ca_der: &[u8],
    nickname: &str,
    create_if_missing: bool,
) -> Result<(), Error> {
    let db_arg = format!("sql:{}", db_dir.display());
    if !db_dir.join("cert9.db").is_file() {
        if !create_if_missing {
            return Err(Error::OperationFailed);
        }
        // Reject symlinks on the target path before creating a user NSS directory.
        if let Ok(meta) = fs::symlink_metadata(db_dir) {
            if !meta.is_dir() {
                return Err(Error::OperationFailed);
            }
        } else {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(db_dir)?;
        }
        let init = Command::new(certutil)
            .args(["-N", "-d", &db_arg, "--empty-password"])
            .output()?;
        if !init.status.success() {
            return Err(Error::OperationFailed);
        }
    }
    // Remove any stale prior CA entries under this nickname before adding the current CA.
    for _ in 0..8 {
        let deleted = Command::new(certutil)
            .args(["-D", "-d", &db_arg, "-n", nickname])
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    let add = Command::new(certutil)
        .args(["-A", "-d", &db_arg, "-n", nickname, "-t", "C,,", "-i"])
        .arg(ca_pem)
        .output()?;
    if !add.status.success() {
        return Err(Error::OperationFailed);
    }
    if inspect_with_certutil(certutil, db_dir, expected_ca_der, nickname) != TrustState::Trusted {
        return Err(Error::OperationFailed);
    }
    Ok(())
}

/// Remove Firmica's loopback CA from a specific SQL NSS database directory.
pub fn remove_nss_database(db_dir: &Path) -> Result<(), Error> {
    remove_nss_database_with_nickname(db_dir, DEFAULT_CA_NICKNAME)
}

/// Remove a loopback CA under a custom NSS nickname from a specific SQL NSS database directory.
pub fn remove_nss_database_with_nickname(db_dir: &Path, nickname: &str) -> Result<(), Error> {
    if !crate::local_tls::validate_identity_label(nickname) {
        return Err(Error::OperationFailed);
    }
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    remove_with_certutil(&certutil, db_dir, nickname)
}

fn remove_with_certutil(certutil: &Path, db_dir: &Path, nickname: &str) -> Result<(), Error> {
    if !db_dir.join("cert9.db").is_file() {
        return Ok(());
    }
    let db_arg = format!("sql:{}", db_dir.display());
    for _ in 0..8 {
        let deleted = Command::new(certutil)
            .args(["-D", "-d", &db_arg, "-n", nickname])
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    Ok(())
}

pub(super) fn inspect(ca: &VerifiedCa, identity: &AppIdentity) -> TrustReport {
    let certutil = find_certutil();
    let targets = user_targets()
        .into_iter()
        .map(|(kind, label, path)| {
            let state = match &certutil {
                Some(bin) => inspect_with_certutil(bin, &path, &ca.der, identity.nss_nickname()),
                None => TrustState::ToolUnavailable,
            };
            TrustTarget {
                kind,
                label,
                path: Some(path),
                state,
            }
        })
        .collect();
    TrustReport { targets }
}

pub(super) fn install_all(
    ca_pem: &Path,
    ca: &VerifiedCa,
    identity: &AppIdentity,
) -> Result<TrustReport, Error> {
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    let mut installed_any = false;
    for (kind, _, path) in user_targets() {
        let create = kind == StoreKind::ChromiumNss;
        if install_with_certutil(
            &certutil,
            &path,
            ca_pem,
            &ca.der,
            identity.nss_nickname(),
            create,
        )
        .is_ok()
        {
            installed_any = true;
        }
    }
    let report = inspect(ca, identity);
    if !installed_any && !report.any_trusted() {
        return Err(Error::OperationFailed);
    }
    Ok(report)
}

pub(super) fn remove_all(ca: &VerifiedCa, identity: &AppIdentity) -> Result<TrustReport, Error> {
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    for (_, _, path) in user_targets() {
        let _ = remove_with_certutil(&certutil, &path, identity.nss_nickname());
    }
    Ok(inspect(ca, identity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certutil_list_matches_exact_nickname_without_prefix_collision() {
        let output = "\
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Acme Corp                                                    u,u,u
Acme                                                         ,,
";
        assert!(!certutil_list_has_ssl_ca_trust(output, "Acme"));

        let trusted_output = "\
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Acme Corp                                                    u,u,u
Acme                                                         C,,
";
        assert!(certutil_list_has_ssl_ca_trust(trusted_output, "Acme"));
        assert!(!certutil_list_has_ssl_ca_trust(trusted_output, "Acme Corp"));
    }

    #[test]
    fn detects_host_plus_installed_flatpak_and_snap_chromium_stores() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(".var/app/com.google.Chrome")).unwrap();
        fs::create_dir_all(home.path().join("snap/chromium/current")).unwrap();
        let targets = chromium_targets_in(home.path(), None);
        let labels: Vec<&str> = targets.iter().map(|(label, _)| label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "Chrome / Chromium / Edge",
                "Chrome (Flatpak)",
                "Chromium (Snap)"
            ]
        );
        assert_eq!(
            targets[1].1,
            home.path().join(".var/app/com.google.Chrome/.pki/nssdb")
        );
        assert_eq!(
            targets[2].1,
            home.path().join("snap/chromium/current/.pki/nssdb")
        );
    }

    #[test]
    fn labels_firefox_librewolf_and_zen_profiles() {
        assert_eq!(
            gecko_browser_label(Path::new("/home/u/.mozilla/firefox/abc"), "default-release"),
            "Firefox (default-release)"
        );
        assert_eq!(
            gecko_browser_label(
                Path::new("/home/u/.var/app/io.gitlab.librewolf-community/.librewolf/p1"),
                "work"
            ),
            "LibreWolf (work)"
        );
        assert_eq!(gecko_browser_label(Path::new("/home/u/.zen/p1"), ""), "Zen");
    }

    #[test]
    fn certutil_list_rejects_duplicate_nicknames_and_invalid_public_nicknames() {
        let single_trusted = "Firmica Local Loopback CA                                    C,,  \n";
        assert!(certutil_list_has_ssl_ca_trust(
            single_trusted,
            "Firmica Local Loopback CA"
        ));
        let prefix_only = "Firmica Local Loopback CA 2                                  C,,  \n";
        assert!(!certutil_list_has_ssl_ca_trust(
            prefix_only,
            "Firmica Local Loopback CA"
        ));
        // Duplicate nickname entries (one untrusted, one trusted) must fail closed.
        let duplicate = "\
Firmica Local Loopback CA                                    ,,   \n\
Firmica Local Loopback CA                                    C,,  \n";
        assert!(!certutil_list_has_ssl_ca_trust(
            duplicate,
            "Firmica Local Loopback CA"
        ));

        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(
            inspect_nss_database_with_nickname(tmp.path(), b"der", "-bad"),
            TrustState::NotTrusted
        );
        assert_eq!(
            inspect_nss_database_with_nickname(tmp.path(), b"der", " padded "),
            TrustState::NotTrusted
        );
        assert!(remove_nss_database_with_nickname(tmp.path(), "-bad").is_err());
    }
}
