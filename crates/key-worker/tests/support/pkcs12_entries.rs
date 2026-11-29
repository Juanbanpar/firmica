use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::{PKey, Private},
    rsa::Rsa,
    stack::Stack,
    x509::{
        extension::{BasicConstraints, KeyUsage},
        X509Name, X509,
    },
};
use std::{fs, path::PathBuf, process::Command};

pub const PASSWORD: &str = "synthetic-store";
pub const ENTRY_PASSWORD: &str = "synthetic-entry";

pub struct Fixtures {
    _directory: tempfile::TempDir,
    pub store: PathBuf,
    pub rsa: X509,
    pub rsa_root: X509,
    pub ec: X509,
    pub ec_root: X509,
}

impl Fixtures {
    pub fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let make_rsa = || PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let rsa_key = make_rsa();
        let ec_key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let rsa_ca = make_rsa();
        let ec_ca = make_rsa();
        let rsa_root = certificate(&rsa_ca, &rsa_ca, "RSA root", "RSA root", 1, true);
        let ec_root = certificate(&ec_ca, &ec_ca, "EC root", "EC root", 2, true);
        let rsa = certificate(&rsa_key, &rsa_ca, "RSA leaf", "RSA root", 3, false);
        let ec = certificate(&ec_key, &ec_ca, "EC leaf", "EC root", 4, false);
        for (name, key, leaf, issuer) in [
            ("rsa.p12", &rsa_key, &rsa, &rsa_root),
            ("ec.p12", &ec_key, &ec, &ec_root),
        ] {
            let mut chain = Stack::new().unwrap();
            chain.push(issuer.clone()).unwrap();
            let bytes = Pkcs12::builder()
                .name("fixture")
                .pkey(key)
                .cert(leaf)
                .ca(chain)
                .build2(PASSWORD)
                .unwrap()
                .to_der()
                .unwrap();
            fs::write(directory.path().join(name), bytes).unwrap();
        }
        let java = directory.path().join("MakeStore.java");
        fs::write(
            &java,
            r#"
import java.nio.file.*;
import java.security.KeyStore;

class MakeStore {
    public static void main(String[] args) throws Exception {
        char[] password = args[3].toCharArray();
        KeyStore output = KeyStore.getInstance("PKCS12");
        output.load(null, password);
        for (int i = 0; i < 2; i++) {
            KeyStore input = KeyStore.getInstance("PKCS12");
            try (var file = Files.newInputStream(Path.of(args[i]))) {
                input.load(file, password);
            }
            String alias = input.aliases().nextElement();
            output.setKeyEntry(i == 0 ? "rsa" : "ec", input.getKey(alias, password),
                    i == 0 ? password : args[4].toCharArray(), input.getCertificateChain(alias));
            // SunPKCS12 derives localKeyID from the entry creation timestamp.
            Thread.sleep(20);
        }
        try (var file = Files.newOutputStream(Path.of(args[2]))) {
            output.store(file, password);
        }
    }
}
"#,
        )
        .unwrap();
        let store = directory.path().join("multi.p12");
        let output = Command::new("java")
            .arg(java)
            .arg(directory.path().join("rsa.p12"))
            .arg(directory.path().join("ec.p12"))
            .arg(&store)
            .args([PASSWORD, ENTRY_PASSWORD])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self {
            _directory: directory,
            store,
            rsa,
            rsa_root,
            ec,
            ec_root,
        }
    }
}

fn certificate(
    subject_key: &PKey<Private>,
    issuer_key: &PKey<Private>,
    subject: &str,
    issuer: &str,
    serial: u32,
    ca: bool,
) -> X509 {
    let name = |value: &str| {
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_text("CN", value).unwrap();
        name.build()
    };
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name(subject)).unwrap();
    cert.set_issuer_name(&name(issuer)).unwrap();
    cert.set_pubkey(subject_key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    if ca {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().key_cert_sign().build().unwrap())
            .unwrap();
    } else {
        cert.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
    }
    cert.sign(issuer_key, MessageDigest::sha256()).unwrap();
    cert.build()
}
