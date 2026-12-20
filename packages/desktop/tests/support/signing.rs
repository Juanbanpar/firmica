use desktop::signing::{
    keystore::{FileType, KeyStoreSelection},
    read_document, Error, Prepared,
};
use firmica_providers::{Provider, ProviderId, Registry};
use firmica_signing::{
    format::{ContentMode, Format},
    SignatureAlgorithm,
};
use secrecy::SecretString;
use std::path::{Path, PathBuf};

pub use firmica_signing::SignatureAlgorithm::{EcdsaP256Sha256 as EC, RsaPkcs1v15Sha256 as RSA};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, KeyUsage},
        X509Name, X509,
    },
};
use std::{collections::BTreeSet, fs, process::Command};

pub const PDF: &[u8] = include_bytes!("../../../../tests/fixtures/documents/document.pdf");
pub const PASSWORD: &str = "synthetic test only";
pub const DOCUMENT: &[u8] = b"Frozen local document\x00\xff\r\n";

pub fn verify_pdf_or_xml(directory: &Path, format: &Format, bytes: &[u8]) {
    let verifier = |name| {
        let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        let path = std::env::var_os("FIRMICA_TEST_SIGNATURE_TOOLS").map_or_else(
            || PathBuf::from(&file),
            |dir| PathBuf::from(dir).join(&file),
        );
        Command::new(path)
    };
    if matches!(format, Format::Pades(_)) {
        fs::write(directory.join("signature.pdf"), bytes).unwrap();
        let output = verifier("pdfsig")
            .env("LC_ALL", "C")
            .env_remove("SOFTHSM2_CONF")
            .current_dir(directory)
            .args(["-nocert", "signature.pdf"])
            .output()
            .expect("Poppler pdfsig is required");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("Signature is Valid"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        fs::write(directory.join("signature.xml"), bytes).unwrap();
        let output = verifier("xmlsec1")
            .env_remove("SOFTHSM2_CONF")
            .current_dir(directory)
            .args([
                "--verify",
                "--crypto",
                "openssl",
                "--trusted-pem",
                "certificate.pem",
                "--enabled-reference-uris",
                "empty,same-doc",
                "--id-attr:Id",
                "http://uri.etsi.org/01903/v1.3.2#:SignedProperties",
                "--id-attr:Id",
                "http://www.w3.org/2000/09/xmldsig#:Object",
                "signature.xml",
            ])
            .output()
            .expect("XMLSec is required");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

pub fn synthetic_identity(
    algorithm: SignatureAlgorithm,
    ca: bool,
) -> (PKey<openssl::pkey::Private>, X509) {
    let key = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPkcs1v15Sha512
        | SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512 => PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
        SignatureAlgorithm::EcdsaP256Sha256 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaP384Sha384 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaP521Sha512 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        other => panic!("unexpected algorithm in desktop fixture: {other:?}"),
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica synthetic desktop")
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(23).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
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
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if ca {
        constraints.ca();
    }
    builder
        .append_extension(constraints.build().unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

pub fn fixture(directory: &Path, algorithm: SignatureAlgorithm, ca: bool) -> X509 {
    let (key, certificate) = synthetic_identity(algorithm, ca);
    let container = Pkcs12::builder()
        .pkey(&key)
        .cert(&certificate)
        .build2(PASSWORD)
        .unwrap()
        .to_der()
        .unwrap();
    fs::write(directory.join("identity.p12"), container).unwrap();
    fs::write(directory.join("document.bin"), DOCUMENT).unwrap();
    fs::write(
        directory.join("certificate.pem"),
        certificate.to_pem().unwrap(),
    )
    .unwrap();
    certificate
}

pub fn worker() -> PathBuf {
    PathBuf::from(
        std::env::var_os("FIRMICA_TEST_WORKER").expect("set an absolute FIRMICA_TEST_WORKER path"),
    )
}

pub fn open(
    directory: &Path,
    algorithm: SignatureAlgorithm,
    mode: ContentMode,
) -> Result<Prepared, Error> {
    prepare_pkcs12(
        read_document(&directory.join("document.bin"))?,
        &directory.join("identity.p12"),
        SecretString::from(PASSWORD),
        algorithm,
        mode,
    )
}

pub fn prepare_pkcs12(
    document: (String, Vec<u8>),
    container: &Path,
    password: SecretString,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
) -> Result<Prepared, Error> {
    let store = KeyStoreSelection::load(
        &worker(),
        container,
        password,
        FileType::Pkcs12,
        Some(algorithm),
        &|| false,
    )?;
    store.prepare(
        document,
        SecretString::default(),
        format.into(),
        Some(algorithm),
        &|| false,
    )
}
#[cfg(target_os = "linux")]
pub fn children() -> BTreeSet<u32> {
    fs::read_dir("/proc/self/task")
        .unwrap()
        .flat_map(|task| {
            fs::read_to_string(task.unwrap().path().join("children"))
                .unwrap_or_default()
                .split_whitespace()
                .map(|pid| pid.parse().unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[cfg(target_os = "macos")]
pub fn children() -> BTreeSet<u32> {
    let output = Command::new("ps")
        .args(["-axo", "pid=,ppid=,comm="])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let parent: u32 = fields.next()?.parse().ok()?;
            (parent == std::process::id() && line.ends_with("/firmica-key-worker")).then_some(pid)
        })
        .collect()
}

#[cfg(windows)]
pub fn children() -> BTreeSet<u32> {
    let query = format!(
        "Get-CimInstance Win32_Process -Filter \"ParentProcessId = {} AND Name = 'firmica-key-worker.exe'\" | Select-Object -ExpandProperty ProcessId",
        std::process::id()
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &query])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect()
}

pub fn register(provider: impl Provider + 'static) -> Result<(Registry, ProviderId), Error> {
    let id = provider.id().clone();
    let mut registry = Registry::default();
    registry.register(provider)?;
    Ok((registry, id))
}
