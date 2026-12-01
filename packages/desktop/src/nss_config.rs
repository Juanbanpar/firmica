//! Local selection of a Firefox NSS SQL profile.

use crate::local_tls::{self, app_config};
use secrecy::ExposeSecret;
use std::{
    fs::File,
    io::Read,
    path::{Component, Path, PathBuf},
};

const FILE: &str = "firefox-profile";
const LOCK: &str = "firefox-profile.lock";
const MAX_INI_BYTES: u64 = 256 * 1024;

pub(crate) fn selected_profile() -> Result<Option<PathBuf>, local_tls::Error> {
    let Some(value) = app_config::read(FILE)? else {
        return Ok(None);
    };
    if value.expose_secret().is_empty() {
        return Ok(None);
    }
    let text = std::str::from_utf8(value.expose_secret()).map_err(|_| local_tls::Error::Invalid)?;
    let path = PathBuf::from(text);
    if !path.is_absolute() || !valid_sql_db(&path) {
        return Err(local_tls::Error::Invalid);
    }
    Ok(Some(path))
}

pub(crate) fn select_profile(path: Option<&Path>) -> Result<(), local_tls::Error> {
    let data = match path {
        None => Vec::new(),
        Some(path) => {
            let path = path.canonicalize()?;
            if !valid_sql_db(&path) {
                return Err(local_tls::Error::Invalid);
            }
            path.to_str()
                .filter(|path| path.len() <= 4096)
                .ok_or(local_tls::Error::Invalid)?
                .as_bytes()
                .to_vec()
        }
    };
    app_config::update(FILE, LOCK, |_| Ok(data))
}

fn valid_sql_db(path: &Path) -> bool {
    ["cert9.db", "key4.db"].iter().all(|name| {
        path.join(name)
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.is_file())
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn shared_database() -> Option<PathBuf> {
    let home = std::env::home_dir();
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home.as_ref().map(|home| home.join(".local/share")));
    let paths = [
        home.as_ref().map(|home| home.join(".pki/nssdb")),
        data.map(|data| data.join("pki/nssdb")),
        home.map(|home| home.join("snap/chromium/current/.pki/nssdb")),
        Some(PathBuf::from("/etc/pki/nssdb")),
    ];
    paths
        .into_iter()
        .flatten()
        .find_map(|path| path.canonicalize().ok().filter(|path| valid_sql_db(path)))
}

#[derive(Clone, PartialEq)]
pub(crate) struct Profile {
    pub name: String,
    pub path: PathBuf,
    pub available: bool,
}

#[cfg(target_os = "linux")]
fn profile_roots() -> Vec<PathBuf> {
    let Some(home) = std::env::home_dir() else {
        return Vec::new();
    };
    let roots = [
        ".mozilla/firefox",
        ".config/mozilla/firefox",
        ".var/app/org.mozilla.firefox/.mozilla/firefox",
        ".var/app/org.mozilla.firefox/config/mozilla/firefox",
        "snap/firefox/common/.mozilla/firefox",
    ];
    roots
        .into_iter()
        .map(|relative| home.join(relative))
        .collect()
}

#[cfg(windows)]
fn profile_roots() -> Vec<PathBuf> {
    dirs::config_dir()
        .map(|base| base.join("Mozilla").join("Firefox"))
        .into_iter()
        .collect()
}

#[cfg(target_os = "macos")]
fn profile_roots() -> Vec<PathBuf> {
    dirs::data_dir()
        .map(|base| base.join("Firefox"))
        .into_iter()
        .collect()
}

pub(crate) fn profiles() -> Vec<Profile> {
    let mut profiles = Vec::new();
    for directory in profile_roots() {
        let ini = directory.join("profiles.ini");
        if !ini.metadata().is_ok_and(|metadata| metadata.is_file()) {
            continue;
        }
        let mut text = String::new();
        let result =
            File::open(ini).and_then(|file| file.take(MAX_INI_BYTES + 1).read_to_string(&mut text));
        if result.is_ok() && text.len() as u64 <= MAX_INI_BYTES {
            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
            for profile in parse(&directory, text) {
                if !profiles
                    .iter()
                    .any(|entry: &Profile| entry.path == profile.path)
                {
                    profiles.push(profile);
                }
            }
        }
    }
    profiles
}

fn parse(directory: &Path, ini: &str) -> Vec<Profile> {
    fn profile(directory: &Path, name: &str, path: &str, relative: &str) -> Option<Profile> {
        let path = Path::new(path);
        let path = match relative {
            "0" if path.is_absolute() => path.to_owned(),
            "1" if !path.as_os_str().is_empty()
                && path
                    .components()
                    .all(|part| matches!(part, Component::Normal(_))) =>
            {
                directory.join(path)
            }
            _ => return None,
        };
        let available = valid_sql_db(&path);
        Some(Profile {
            name: name
                .chars()
                .filter(|character| !character.is_control())
                .take(128)
                .collect(),
            path,
            available,
        })
    }

    let mut profiles = Vec::new();
    let (mut active, mut name, mut path, mut relative) = (false, "", "", "");
    for line in ini.lines().map(str::trim).chain(["[End]"]) {
        if line.starts_with('[') && line.ends_with(']') {
            if active {
                if let Some(profile) = profile(directory, name, path, relative) {
                    profiles.push(profile);
                }
            }
            if profiles.len() == 64 {
                break;
            }
            active = line
                .strip_prefix("[Profile")
                .and_then(|line| line.strip_suffix(']'))
                .is_some_and(|index| {
                    !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
                });
            (name, path, relative) = ("", "", "");
        } else if active {
            match line.split_once('=') {
                Some(("Name", value)) => name = value,
                Some(("Path", value)) => path = value,
                Some(("IsRelative", value)) => relative = value,
                _ => {}
            }
        }
    }
    profiles
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_named_relative_and_custom_profiles_without_scanning_directories() {
        #[cfg(windows)]
        let (root, custom) = (r"C:\Users\example\Firefox", r"D:\Custom\签名");
        #[cfg(unix)]
        let (root, custom) = ("/home/example/.mozilla/firefox", "/custom/签名");

        let text = format!("[Profile0]\nName=First\nPath=Profiles/perfíl.default\nIsRelative=1\n\n[Profile1]\nName=Second\nIsRelative=0\nPath={custom}\n[InstallABC]\nDefault=ignored\n[Profile2]\nPath=../outside\nIsRelative=1\n");
        let profiles = parse(Path::new(root), &text);
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "First");
        assert_eq!(
            profiles[0].path,
            Path::new(root).join("Profiles").join("perfíl.default")
        );
        assert_eq!(profiles[1].path, Path::new(custom));
        assert!(profiles.iter().all(|profile| !profile.available));
    }
}
