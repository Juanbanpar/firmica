//! Per-user browser TLS provisioning. Only the server key is persisted; the issuing
//! CA key is discarded. Trust-store changes remain an explicit external action.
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
    fs, io,
    net::{IpAddr, Ipv4Addr},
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

pub(crate) mod app_config;

#[cfg(target_os = "linux")]
const PROFILE_PARENT: &str = "firmica";
#[cfg(target_os = "macos")]
const PROFILE_PARENT: &str = "org.firmica.client";
#[cfg(windows)]
const PROFILE_PARENT: &str = "firmica-config";

const MAX_FILE_BYTES: u64 = 64 * 1024;
const LIFETIME_SECONDS: i64 = 365 * 24 * 60 * 60;

#[derive(Subcommand)]
pub enum Command {
    /// Create a unique local TLS identity. Existing profiles are never replaced.
    Init {
        /// Exact browser origin, such as `https://example.org` (without a trailing slash).
        #[arg(long)]
        origin: String,
    },
    /// Validate the configured identity and show its trust certificate fingerprint.
    Status,
    /// Manage the browser origins authorized to connect.
    Origins {
        #[command(subcommand)]
        command: OriginCommand,
    },
}

#[derive(Subcommand)]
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
    #[error("local TLS is not configured; use firmica tls init --origin <origin>")]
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
}

impl Profile {
    fn status(self) -> Result<ProfileStatus, Error> {
        let fingerprint = self.authority.digest(MessageDigest::sha256())?;
        Ok(ProfileStatus {
            origins: self.origins,
            trust_certificate: self.certificate.with_file_name("ca.pem"),
            fingerprint: fingerprint
                .iter()
                .map(|byte| format!("{byte:02X}"))
                .collect::<Vec<_>>()
                .join(":"),
            expires: self.leaf.not_after().to_string(),
        })
    }
}

pub fn execute(command: Command) -> Result<(), Error> {
    let base = storage::config_base()?;
    let profile = match command {
        Command::Init { origin } => initialize(&base, &origin)?,
        Command::Status => load(&base)?.ok_or(Error::Missing)?,
        Command::Origins { command } => {
            let directory = profile_directory(&base)?.ok_or(Error::Missing)?;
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

pub fn load_default() -> Result<Option<Profile>, Error> {
    load(&storage::config_base()?)
}

pub fn default_status() -> Result<Option<ProfileStatus>, Error> {
    load_default()?.map(Profile::status).transpose()
}

pub fn initialize_default(origin: &str) -> Result<ProfileStatus, Error> {
    initialize(&storage::config_base()?, origin)?.status()
}

pub fn update_default_origin(origin: String, add: bool) -> Result<ProfileStatus, Error> {
    let directory = profile_directory(&storage::config_base()?)?.ok_or(Error::Missing)?;
    let mut profile = read_profile(&directory)?;
    profile.origins = update_origins(&directory, origin, add)?;
    profile.status()
}

fn initialize(base: &Path, origin: &str) -> Result<Profile, Error> {
    firmica_transport::validate_origin(origin).map_err(|_| Error::Origin)?;
    let parent = storage::prepare(base)?;
    let destination = parent.join("browser-tls");
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(Error::Exists);
    }
    let staging = storage::staging(&parent)?;
    let (authority_key, authority) = authority()?;
    let (server_key, server) = listener(&authority_key, &authority)?;
    // No CA key bytes are serialized, even into the temporary profile.
    drop(authority_key);
    let server_key = SecretBox::new(Box::new(server_key.private_key_to_pem_pkcs8()?));
    write_private(&staging.path().join("ca.pem"), &authority.to_pem()?)?;
    write_private(&staging.path().join("certificate.pem"), &server.to_pem()?)?;
    write_private(
        &staging.path().join("private-key.pem"),
        server_key.expose_secret(),
    )?;
    write_private(
        &staging.path().join("origin"),
        format!("{origin}\n").as_bytes(),
    )?;
    // Publish only a complete, validated identity; concurrent initialization never overwrites it.
    read_profile(staging.path())?;
    storage::publish(staging.path(), &destination)?;
    read_profile(&destination)
}

fn load(base: &Path) -> Result<Option<Profile>, Error> {
    profile_directory(base)?
        .as_deref()
        .map(read_profile)
        .transpose()
}

fn profile_directory(base: &Path) -> Result<Option<PathBuf>, Error> {
    let parent = base.join(PROFILE_PARENT);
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
        firmica_transport::validate_origin(origin).map_err(|_| Error::Origin)?;
        if !origins.insert(origin.to_owned()) {
            return Err(Error::Origin);
        }
    }
    Ok(origins)
}

fn update_origins(directory: &Path, origin: String, add: bool) -> Result<BTreeSet<String>, Error> {
    firmica_transport::validate_origin(&origin).map_err(|_| Error::Origin)?;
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

fn authority() -> Result<(PKey<Private>, X509), Error> {
    let key = key()?;
    let mut builder = certificate(&key, "Firmica local browser CA")?;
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

fn listener(issuer: &PKey<Private>, authority: &X509) -> Result<(PKey<Private>, X509), Error> {
    let key = key()?;
    let mut builder = certificate(&key, "Firmica loopback listener")?;
    builder.set_issuer_name(authority.subject_name())?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    let context = builder.x509v3_context(Some(authority), None);
    let subject = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&context)?;
    let identifier = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
    builder.append_extension(subject)?;
    builder.append_extension(identifier)?;
    builder.sign(issuer, MessageDigest::sha256())?;
    Ok((key, builder.build()))
}

#[cfg(test)]
mod tests;
