//! Per-user browser TLS provisioning. Only the server key is persisted; the issuing
//! CA key is discarded. Trust-store changes remain an explicit external action.
#[cfg(feature = "cli")]
use clap::Subcommand;
use der::{
    asn1::{Ia5String, OctetString},
    Encode,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rand::rand_bytes,
    ssl::{SslContext, SslFiletype, SslMethod},
    stack::Stack,
    x509::{
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectAlternativeName, SubjectKeyIdentifier,
        },
        store::X509StoreBuilder,
        verify::{X509VerifyFlags, X509VerifyParam},
        X509Builder, X509Extension, X509Name, X509PurposeId, X509StoreContext, X509,
    },
};
use secrecy::{ExposeSecret, SecretBox};
use std::{
    collections::BTreeSet,
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use x509_cert::ext::pkix::{
    constraints::name::{GeneralSubtree, NameConstraints},
    name::GeneralName,
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
mod windows;
use storage::{check_directory, read_private, write_private};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix as storage;
#[cfg(windows)]
use windows as storage;

pub mod app_config;

/// Default private per-user directory for verified EU LOTL / Member State TSL cache files.
pub fn default_tsl_cache_dir() -> Result<PathBuf, Error> {
    app_config::path("tsl-cache")
}

#[cfg(target_os = "linux")]
const PROFILE_PARENT: &str = "firmica";
#[cfg(target_os = "macos")]
const PROFILE_PARENT: &str = "org.firmica.client";
#[cfg(windows)]
const PROFILE_PARENT: &str = "firmica-config";

const DEFAULT_CA_CN: &str = "Firmica local browser CA";
const DEFAULT_LEAF_CN: &str = "Firmica loopback listener";
const DEFAULT_NSS_NICKNAME: &str = "Firmica Local Loopback CA";

/// Application branding and per-user storage identity for [`Profiles`] and [`crate::browser_trust`].
///
/// Third-party applications embedding `firmica-local-tls` should construct a custom
/// [`AppIdentity`] via [`AppIdentity::custom`] so their loopback CA, server leaf CN,
/// NSS nickname, and config directory do not collide with Firmica Desktop.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppIdentity {
    config_dir_name: String,
    ca_common_name: String,
    leaf_common_name: String,
    nss_nickname: String,
}

impl Default for AppIdentity {
    fn default() -> Self {
        Self::firmica()
    }
}

pub(crate) fn validate_identity_label(label: &str) -> bool {
    !label.is_empty()
        && label.trim() == label
        && label.len() <= 128
        && !label.starts_with('-')
        && !label.starts_with('/')
        && !label.chars().any(char::is_control)
}

impl AppIdentity {
    /// Default identity used by Firmica Desktop.
    pub fn firmica() -> Self {
        Self {
            config_dir_name: PROFILE_PARENT.to_owned(),
            ca_common_name: DEFAULT_CA_CN.to_owned(),
            leaf_common_name: DEFAULT_LEAF_CN.to_owned(),
            nss_nickname: DEFAULT_NSS_NICKNAME.to_owned(),
        }
    }

    /// Construct a validated custom application identity.
    ///
    /// Rejects empty fields, control characters, path separators, Windows-reserved
    /// characters (`:` or trailing `.`/space), or `..` traversal components in
    /// `config_dir_name`, and rejects leading `-`/`/`, control chars, or surrounding
    /// whitespace in certificate/NSS labels.
    pub fn custom(
        config_dir_name: impl Into<String>,
        ca_common_name: impl Into<String>,
        leaf_common_name: impl Into<String>,
        nss_nickname: impl Into<String>,
    ) -> Result<Self, Error> {
        let config_dir_name = config_dir_name.into();
        let ca_common_name = ca_common_name.into();
        let leaf_common_name = leaf_common_name.into();
        let nss_nickname = nss_nickname.into();

        let upper_stem = config_dir_name
            .split('.')
            .next()
            .unwrap_or("")
            .to_ascii_uppercase();
        let reserved_windows_name = matches!(
            upper_stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if config_dir_name.is_empty()
            || config_dir_name.len() > 128
            || config_dir_name == "."
            || config_dir_name == ".."
            || config_dir_name.ends_with('.')
            || config_dir_name.ends_with(' ')
            || reserved_windows_name
            || config_dir_name.chars().any(|c| {
                c.is_control() || matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
            })
        {
            return Err(Error::Directory);
        }
        for label in [&ca_common_name, &leaf_common_name, &nss_nickname] {
            if !validate_identity_label(label) {
                return Err(Error::Invalid);
            }
        }
        Ok(Self {
            config_dir_name,
            ca_common_name,
            leaf_common_name,
            nss_nickname,
        })
    }

    /// Subdirectory name created under the platform per-user config directory.
    pub fn config_dir_name(&self) -> &str {
        &self.config_dir_name
    }

    /// X.509 Common Name for the per-user NameConstraints-locked loopback CA.
    pub fn ca_common_name(&self) -> &str {
        &self.ca_common_name
    }

    /// X.509 Common Name for the loopback server leaf certificate.
    pub fn leaf_common_name(&self) -> &str {
        &self.leaf_common_name
    }

    /// NSS database nickname used on Linux Chromium/Gecko stores.
    pub fn nss_nickname(&self) -> &str {
        &self.nss_nickname
    }
}

/// Checks that a setting is exactly one canonical HTTP(S) browser origin.
/// Wildcards, paths, credentials, queries, fragments and opaque origins are rejected.
pub fn validate_origin(origin: &str) -> Result<(), Error> {
    if origin.len() > 2048 || origin.contains('*') {
        return Err(Error::Origin);
    }
    let parsed = url::Url::parse(origin).map_err(|_| Error::Origin)?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.origin().ascii_serialization() != origin
    {
        return Err(Error::Origin);
    }
    Ok(())
}

const MAX_FILE_BYTES: u64 = 64 * 1024;
const LIFETIME_SECONDS: i64 = 365 * 24 * 60 * 60;
const RENEWAL_NOTICE_DAYS: i32 = 30;

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub enum Command {
    /// Create a unique local TLS identity. Existing profiles are never replaced.
    Init {
        /// Optional initial browser origin, such as `https://example.org` (without a trailing slash).
        #[cfg_attr(feature = "cli", arg(long))]
        origin: Option<String>,
    },
    /// Ensure a valid local TLS identity exists, creating one if absent.
    Ensure,
    /// Rotate the local CA and server certificate while preserving authorized origins.
    Renew,
    /// Validate the configured identity and show its trust certificate fingerprint.
    Status,
    /// Manage the browser origins authorized to connect.
    Origins {
        #[cfg_attr(feature = "cli", command(subcommand))]
        command: OriginCommand,
    },
}

#[cfg_attr(feature = "cli", derive(Subcommand))]
pub enum OriginCommand {
    /// Show the authorized origins.
    List,
    /// Explicitly authorize an exact HTTP(S) origin.
    Add { origin: String },
    /// Revoke authorization for an exact HTTP(S) origin.
    Remove { origin: String },
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("cannot locate an absolute per-user configuration directory")]
    Directory,
    #[error("TLS profile paths require private user access and no symlinks, reparse points or macOS extended ACLs")]
    Permissions,
    #[error("cannot access the local TLS profile")]
    Io(#[from] io::Error),
    #[error("cannot generate or parse the local TLS identity")]
    Crypto(#[from] openssl::error::ErrorStack),
    #[error("cannot encode the local TLS certificate constraints")]
    Encoding(#[from] der::Error),
    #[error(
        "invalid browser origin list: use distinct canonical HTTP(S) origins without wildcards, credentials, paths, queries or fragments"
    )]
    Origin,
    #[error("browser origin list exceeds the profile size limit")]
    OriginLimit,
    #[error("local TLS profile already exists; it was not replaced")]
    Exists,
    #[error("destination file already exists")]
    DestinationExists,
    #[error("local TLS is not configured; use firmica tls init")]
    Missing,
    #[error("local TLS identity is invalid or expired; re-provision it and update browser trust")]
    Invalid,
}

pub struct Profile {
    pub origins: BTreeSet<String>,
    pub certificate: PathBuf,
    pub key: PathBuf,
    authority: X509,
    leaf: X509,
}

/// The public information needed to configure browser trust.
pub struct ProfileStatus {
    pub origins: BTreeSet<String>,
    pub trust_certificate: PathBuf,
    pub fingerprint: String,
    pub expires: String,
    pub expires_soon: bool,
}

impl Profile {
    pub fn status(self) -> Result<ProfileStatus, Error> {
        let fingerprint = self.authority.digest(MessageDigest::sha256())?;
        let now = Asn1Time::days_from_now(0)?;
        let leaf_remaining = now.diff(self.leaf.not_after())?;
        let ca_remaining = now.diff(self.authority.not_after())?;
        let expires_soon =
            leaf_remaining.days <= RENEWAL_NOTICE_DAYS || ca_remaining.days <= RENEWAL_NOTICE_DAYS;
        Ok(ProfileStatus {
            origins: self.origins,
            trust_certificate: self.certificate.with_file_name("ca.pem"),
            fingerprint: fingerprint
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
            expires: self.leaf.not_after().to_string(),
            expires_soon,
        })
    }
}

pub fn execute(command: Command) -> Result<(), Error> {
    let profiles = Profiles::system()?;
    let profile = match command {
        Command::Init { origin } => profiles.initialize_profile(origin.as_deref())?,
        Command::Ensure => profiles.ensure_initialized()?,
        Command::Renew => profiles.renew()?,
        Command::Status => profiles.load()?.ok_or(Error::Missing)?,
        Command::Origins { command } => {
            let directory =
                profile_directory(&profiles.base, &profiles.identity)?.ok_or(Error::Missing)?;
            let origins = match command {
                OriginCommand::List => read_origins(&directory)?,
                OriginCommand::Add { origin } => update_origins(&directory, origin, true)?,
                OriginCommand::Remove { origin } => update_origins(&directory, origin, false)?,
            };
            print_origins(&origins);
            return Ok(());
        }
    };
    let status = profile.status()?;
    print_origins(&status.origins);
    println!("Trust certificate: {}", status.trust_certificate.display());
    println!("CA SHA-256: {}", status.fingerprint);
    println!("Expires: {}", status.expires);
    println!("No trust store was changed. The CA signing key is not retained.");
    Ok(())
}

fn print_origins(origins: &BTreeSet<String>) {
    if origins.is_empty() {
        println!("No authorized browser origins.");
    }
    for origin in origins {
        println!("Origin: {origin}");
    }
}

/// Browser TLS profiles stored under a desktop configuration directory.
pub struct Profiles {
    base: PathBuf,
    identity: AppIdentity,
}

impl Profiles {
    /// Use the platform configuration directory for the current user with [`AppIdentity::firmica`].
    pub fn system() -> Result<Self, Error> {
        Self::system_with_identity(AppIdentity::firmica())
    }

    /// Use the platform configuration directory for the current user with a custom [`AppIdentity`].
    pub fn system_with_identity(identity: AppIdentity) -> Result<Self, Error> {
        Ok(Self::at_with_identity(storage::config_base()?, identity))
    }

    /// Use an explicit configuration directory with [`AppIdentity::firmica`].
    pub fn at(base: PathBuf) -> Self {
        Self::at_with_identity(base, AppIdentity::firmica())
    }

    /// Use an explicit configuration directory and custom [`AppIdentity`].
    pub fn at_with_identity(base: PathBuf, identity: AppIdentity) -> Self {
        Self { base, identity }
    }

    /// Active [`AppIdentity`] for this profile manager.
    pub fn identity(&self) -> &AppIdentity {
        &self.identity
    }

    /// Read and validate the profile and its authorized origins.
    pub fn load(&self) -> Result<Option<Profile>, Error> {
        load(&self.base, &self.identity)
    }

    /// Report the public trust configuration after validating the profile.
    pub fn status(&self) -> Result<Option<ProfileStatus>, Error> {
        self.load()?.map(Profile::status).transpose()
    }

    /// Create a TLS identity and authorize the first browser origin.
    pub fn initialize(&self, origin: &str) -> Result<Profile, Error> {
        initialize(&self.base, Some(origin), &self.identity)
    }

    /// Create a TLS identity with an optional initial browser origin.
    pub fn initialize_profile(&self, origin: Option<&str>) -> Result<Profile, Error> {
        initialize(&self.base, origin, &self.identity)
    }

    /// Return the existing validated TLS profile, or create a new unique local
    /// profile (with no pre-authorized origins) if none exists yet.
    ///
    /// Concurrent initializers converge on the winning profile; corrupted,
    /// expired, or improperly permissioned profiles still fail closed.
    pub fn ensure_initialized(&self) -> Result<Profile, Error> {
        if let Some(profile) = self.load()? {
            return Ok(profile);
        }
        match initialize(&self.base, None, &self.identity) {
            Ok(profile) => Ok(profile),
            Err(Error::Exists) => self.load()?.ok_or(Error::Invalid),
            Err(error) => Err(error),
        }
    }

    /// Generate a fresh NameConstraints-locked CA and loopback server keypair
    /// while preserving all currently authorized browser origins.
    ///
    /// If no profile exists yet, initializes a new one. Fails closed if
    /// directory permissions or the saved origin list are invalid.
    pub fn renew(&self) -> Result<Profile, Error> {
        renew(&self.base, &self.identity)
    }

    /// Export a copy of the public trust certificate (`ca.pem`) without overwriting
    /// existing files or symlinks.
    pub fn export_trust_certificate(&self, destination: &Path) -> Result<(), Error> {
        let profile = self.load()?.ok_or(Error::Missing)?;
        let pem = profile.authority.to_pem()?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    Error::DestinationExists
                } else {
                    Error::Io(error)
                }
            })?;
        file.write_all(&pem)?;
        file.sync_all()?;
        Ok(())
    }

    /// Verify the saved TLS profile, OpenSSL server certificate/key pair, and IPv4 loopback binding.
    pub fn self_test(&self) -> Result<ProfileStatus, Error> {
        let profile = self.load()?.ok_or(Error::Missing)?;
        let mut ctx = SslContext::builder(SslMethod::tls_server()).map_err(|_| Error::Invalid)?;
        ctx.set_certificate_chain_file(&profile.certificate)
            .map_err(|_| Error::Invalid)?;
        ctx.set_private_key_file(&profile.key, SslFiletype::PEM)
            .map_err(|_| Error::Invalid)?;
        ctx.check_private_key().map_err(|_| Error::Invalid)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        drop(listener);
        profile.status()
    }

    /// Update the authorized origins while keeping the existing TLS identity.
    pub fn update_origin(&self, origin: String, add: bool) -> Result<ProfileStatus, Error> {
        let directory = profile_directory(&self.base, &self.identity)?.ok_or(Error::Missing)?;
        let mut profile = read_profile(&directory)?;
        profile.origins = update_origins(&directory, origin, add)?;
        profile.status()
    }
}

fn initialize(base: &Path, origin: Option<&str>, identity: &AppIdentity) -> Result<Profile, Error> {
    if let Some(origin) = origin {
        validate_origin(origin)?;
    }
    let parent = storage::prepare(base, &identity.config_dir_name)?;
    let destination = parent.join("browser-tls");
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(Error::Exists);
    }
    let staging = storage::staging(&parent)?;
    let (authority_key, authority) = authority(&identity.ca_common_name)?;
    let (server_key, server) = listener(&authority_key, &authority, &identity.leaf_common_name)?;
    // No CA key bytes are serialized, even into the temporary profile.
    drop(authority_key);
    let server_key = SecretBox::new(Box::new(server_key.private_key_to_pem_pkcs8()?));
    write_private(&staging.path().join("ca.pem"), &authority.to_pem()?)?;
    write_private(&staging.path().join("certificate.pem"), &server.to_pem()?)?;
    write_private(
        &staging.path().join("private-key.pem"),
        server_key.expose_secret(),
    )?;
    let origin_bytes = origin.map(|value| format!("{value}\n")).unwrap_or_default();
    write_private(&staging.path().join("origin"), origin_bytes.as_bytes())?;
    // Publish only a complete, validated identity; concurrent initialization never overwrites it.
    read_profile(staging.path())?;
    storage::publish(staging.path(), &destination)?;
    read_profile(&destination)
}

fn renew(base: &Path, identity: &AppIdentity) -> Result<Profile, Error> {
    let Some(directory) = profile_directory(base, identity)? else {
        return match initialize(base, None, identity) {
            Ok(profile) => Ok(profile),
            Err(Error::Exists) => load(base, identity)?.ok_or(Error::Invalid),
            Err(error) => Err(error),
        };
    };
    let _lock = storage::lock(&directory.join("origins.lock"))?;
    let origins = read_origins(&directory)?;
    let mut origin_bytes = String::new();
    for origin in &origins {
        origin_bytes.push_str(origin);
        origin_bytes.push('\n');
    }
    let staging = storage::staging(&directory)?;
    let (authority_key, authority) = authority(&identity.ca_common_name)?;
    let (server_key, server) = listener(&authority_key, &authority, &identity.leaf_common_name)?;
    // No CA key bytes are serialized, even into the temporary staging directory.
    drop(authority_key);
    let server_key = SecretBox::new(Box::new(server_key.private_key_to_pem_pkcs8()?));
    let staged_ca = staging.path().join("ca.pem");
    let staged_cert = staging.path().join("certificate.pem");
    let staged_key = staging.path().join("private-key.pem");
    write_private(&staged_ca, &authority.to_pem()?)?;
    write_private(&staged_cert, &server.to_pem()?)?;
    write_private(&staged_key, server_key.expose_secret())?;
    write_private(&staging.path().join("origin"), origin_bytes.as_bytes())?;
    read_profile(staging.path())?;
    storage::replace(&staged_ca, &directory.join("ca.pem"))?;
    storage::replace(&staged_cert, &directory.join("certificate.pem"))?;
    storage::replace(&staged_key, &directory.join("private-key.pem"))?;
    read_profile(&directory)
}

fn load(base: &Path, identity: &AppIdentity) -> Result<Option<Profile>, Error> {
    profile_directory(base, identity)?
        .as_deref()
        .map(read_profile)
        .transpose()
}

fn profile_directory(base: &Path, identity: &AppIdentity) -> Result<Option<PathBuf>, Error> {
    let parent = base.join(&identity.config_dir_name);
    let directory = parent.join("browser-tls");
    for (path, private) in [
        (base, false),
        (parent.as_path(), true),
        (directory.as_path(), true),
    ] {
        match check_directory(path, private) {
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            result => result?,
        }
    }
    Ok(Some(directory))
}

fn read_origins(directory: &Path) -> Result<BTreeSet<String>, Error> {
    let bytes = read_private(&directory.join("origin"))?;
    let mut origins = BTreeSet::new();
    for origin in std::str::from_utf8(bytes.expose_secret())
        .map_err(|_| Error::Origin)?
        .split_terminator('\n')
    {
        validate_origin(origin)?;
        if !origins.insert(origin.to_owned()) {
            return Err(Error::Origin);
        }
    }
    Ok(origins)
}

fn update_origins(directory: &Path, origin: String, add: bool) -> Result<BTreeSet<String>, Error> {
    validate_origin(&origin)?;
    // Lock a separate file so replacing the allowlist does not replace the lock.
    let _lock = storage::lock(&directory.join("origins.lock"))?;
    let mut origins = read_origins(directory)?;
    let changed = if add {
        origins.insert(origin)
    } else {
        origins.remove(&origin)
    };
    if changed {
        let mut contents = String::new();
        for origin in &origins {
            contents.push_str(origin);
            contents.push('\n');
        }
        if contents.len() as u64 > MAX_FILE_BYTES {
            return Err(Error::OriginLimit);
        }
        let staging = storage::staging(directory)?;
        let replacement = staging.path().join("origin");
        write_private(&replacement, contents.as_bytes())?;
        storage::replace(&replacement, &directory.join("origin"))?;
    }
    Ok(origins)
}

fn read_profile(directory: &Path) -> Result<Profile, Error> {
    check_directory(directory, true)?;
    let origins = read_origins(directory)?;
    let certificate = directory.join("certificate.pem");
    let key = directory.join("private-key.pem");
    let leaf = one_certificate(read_private(&certificate)?.expose_secret())?;
    let authority = one_certificate(read_private(&directory.join("ca.pem"))?.expose_secret())?;
    let private_key = PKey::private_key_from_pem(read_private(&key)?.expose_secret())?;
    if !leaf.public_key()?.public_eq(&private_key) || !verify(&leaf, &authority)? {
        return Err(Error::Invalid);
    }
    Ok(Profile {
        origins,
        certificate,
        key,
        authority,
        leaf,
    })
}

fn one_certificate(pem: &[u8]) -> Result<X509, Error> {
    let mut certificates = X509::stack_from_pem(pem)?;
    if certificates.len() != 1 {
        return Err(Error::Invalid);
    }
    Ok(certificates.remove(0))
}

fn verify(leaf: &X509, authority: &X509) -> Result<bool, Error> {
    let mut parameters = X509VerifyParam::new()?;
    parameters.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))?;
    parameters.set_purpose(X509PurposeId::SSL_SERVER)?;
    parameters.set_flags(X509VerifyFlags::X509_STRICT | X509VerifyFlags::CHECK_SS_SIGNATURE)?;
    let mut store = X509StoreBuilder::new()?;
    store.set_param(&parameters)?;
    store.add_cert(authority.clone())?;
    let mut context = X509StoreContext::new()?;
    let chain = Stack::new()?;
    Ok(context.init(&store.build(), leaf, &chain, |context| {
        context.verify_cert()
    })?)
}

fn key() -> Result<PKey<Private>, Error> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    Ok(PKey::from_ec_key(EcKey::generate(&group)?)?)
}

fn certificate(key: &PKey<Private>, common_name: &str) -> Result<X509Builder, Error> {
    let mut serial = [0; 16];
    rand_bytes(&mut serial)?;
    serial[0] |= 1;
    let serial = BigNum::from_slice(&serial)?;
    let serial = Asn1Integer::from_bn(&serial)?;
    let mut name = X509Name::builder()?;
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Invalid)?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| Error::Invalid)?;
    let mut certificate = X509::builder()?;
    certificate.set_version(2)?;
    certificate.set_serial_number(&serial)?;
    let name = name.build();
    certificate.set_subject_name(&name)?;
    certificate.set_issuer_name(&name)?;
    certificate.set_pubkey(key)?;
    let not_before = Asn1Time::from_unix(now - 300)?;
    let not_after = Asn1Time::from_unix(now + LIFETIME_SECONDS)?;
    certificate.set_not_before(&not_before)?;
    certificate.set_not_after(&not_after)?;
    Ok(certificate)
}

fn authority(common_name: &str) -> Result<(PKey<Private>, X509), Error> {
    let key = key()?;
    let mut builder = certificate(&key, common_name)?;
    let name = builder.x509v3_context(None, None);
    let identifier = SubjectKeyIdentifier::new().build(&name)?;
    builder.append_extension(BasicConstraints::new().critical().ca().pathlen(0).build()?)?;
    builder.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    builder.append_extension(identifier)?;
    let constraints = NameConstraints {
        permitted_subtrees: Some(vec![
            GeneralSubtree {
                base: GeneralName::DnsName(Ia5String::new("localhost")?),
                minimum: 0,
                maximum: None,
            },
            GeneralSubtree {
                base: GeneralName::IpAddress(OctetString::new([127, 0, 0, 1, 255, 255, 255, 255])?),
                minimum: 0,
                maximum: None,
            },
        ]),
        excluded_subtrees: None,
    };
    let oid = Asn1Object::from_str("2.5.29.30")?;
    let constraints = Asn1OctetString::new_from_bytes(&constraints.to_der()?)?;
    builder.append_extension(X509Extension::new_from_der(&oid, true, &constraints)?)?;
    builder.sign(&key, MessageDigest::sha256())?;
    Ok((key, builder.build()))
}

fn listener(
    issuer: &PKey<Private>,
    authority: &X509,
    common_name: &str,
) -> Result<(PKey<Private>, X509), Error> {
    let key = key()?;
    let mut builder = certificate(&key, common_name)?;
    builder.set_issuer_name(authority.subject_name())?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    let context = builder.x509v3_context(Some(authority), None);
    let subject = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .dns("localhost")
        .build(&context)?;
    let identifier = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
    builder.append_extension(subject)?;
    builder.append_extension(identifier)?;
    builder.sign(issuer, MessageDigest::sha256())?;
    Ok((key, builder.build()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn root_constraints_reject_an_otherwise_valid_non_loopback_certificate() {
        let temporary = tempfile::tempdir().unwrap();
        let (issuer, authority) = authority(DEFAULT_CA_CN).unwrap();
        let key = key().unwrap();
        let mut builder = certificate(&key, "Synthetic forbidden host").unwrap();
        builder.set_issuer_name(authority.subject_name()).unwrap();
        builder
            .append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        builder
            .append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
            .unwrap();
        let context = builder.x509v3_context(Some(&authority), None);
        let names = SubjectAlternativeName::new()
            .ip("203.0.113.1")
            .dns("example.invalid")
            .build(&context)
            .unwrap();
        let identifier = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&context)
            .unwrap();
        builder.append_extension(names).unwrap();
        builder.append_extension(identifier).unwrap();
        builder.sign(&issuer, MessageDigest::sha256()).unwrap();
        let bad = builder.build();
        assert!(bad.verify(&issuer).unwrap());
        fs::write(temporary.path().join("ca.pem"), authority.to_pem().unwrap()).unwrap();
        fs::write(temporary.path().join("bad.pem"), bad.to_pem().unwrap()).unwrap();
        let output = Command::new("openssl")
            .current_dir(temporary.path())
            .args([
                "verify",
                "-purpose",
                "sslserver",
                "-verify_ip",
                "203.0.113.1",
                "-CAfile",
                "ca.pem",
                "bad.pem",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("permitted subtree violation"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configuration_paths_require_an_absolute_directory() {
        use super::unix::config_home;
        assert_eq!(
            config_home(Some("/tmp/private-config".into()), None).unwrap(),
            Path::new("/tmp/private-config")
        );
        assert_eq!(
            config_home(None, Some("/tmp/private-home".into())).unwrap(),
            Path::new("/tmp/private-home/.config")
        );
        assert!(config_home(Some("relative".into()), Some("/tmp/home".into())).is_err());
        assert!(config_home(None, None).is_err());
    }
}
