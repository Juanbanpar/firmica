//! Cross-validation interoperability test harness running official EU eSignature DSS 6.5.2
//! against Firmica-produced CAdES, PAdES, XAdES/FacturaE, ASiC-S/E, and JAdES signatures
//! (including B-B, B-T, B-LT, and B-LTA profiles).
//!
//! Run explicitly with:
//! `cargo test --locked -p firmica-engine --all-features --test dss_interop -- --ignored --nocapture`

#![cfg(all(
    feature = "cades",
    feature = "pades",
    feature = "xades",
    feature = "asic",
    feature = "jades",
    feature = "software-key",
    feature = "validation"
))]

use firmica_engine::{
    ers::{
        create_asn1_evidence_record, create_xml_evidence_record, embed_evidence_record,
        renew_asn1_evidence_record_hash_tree, renew_asn1_evidence_record_timestamp,
        renew_xml_evidence_record_hash_tree, renew_xml_evidence_record_timestamp,
        verify_embedded_evidence_records, verify_evidence_record, EvidenceRecordFormat,
    },
    format::{
        Appearance, AppearanceStyle, AsicContainerKind, AsicSignatureFormat, CadesContentHints,
        CommitmentType, ContentMode, DocMdpPermission, EmbeddedFontData, Format,
        JadesFormatOptions, JadesSerialization, PdfFieldLock, PdfOptions, PdfPolicyStore,
        SignaturePlacement, SignatureProductionPlace, SignerIdentifierMode, TextHorizontalAlign,
        XadesOptions, XmlMode,
    },
    ltv::{embed_validation_data, upgrade_archive_timestamp, LtvError, ValidationMaterial},
    signing::{sign, sign_with_timestamp, ApprovalError},
    validate_certificate, validate_document,
    verification::{verify, Verification},
    CertificateIdentity, DigestAlgorithm, DssReportContext, EtsiValidationPolicy, Integrity,
    ReportExportOptions, SignatureAlgorithm, SoftwareKey, TrustAnchor, ValidationIndication,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PDF: &[u8] = include_bytes!("fixtures/document.pdf");
const XML_DOC: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><document><id>42</id><title>EU DSS Interop</title></document>";
const FACTURAE_DOC: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><fe:Facturae xmlns:fe=\"http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml\"><FileHeader><SchemaVersion>3.2.2</SchemaVersion><Modality>I</Modality><InvoiceIssuerType>EM</InvoiceIssuerType></FileHeader></fe:Facturae>";
const BINARY_DOC: &[u8] = b"Firmica EU DSS 6.5.2 binary interop payload\x00\xff\r\n";
const JSON_DOC: &[u8] = b"{\"invoice\":\"INV-2026-001\",\"amount\":1250,\"currency\":\"EUR\"}";

struct SyntheticPki {
    dir: PathBuf,
    ca_cert_der: Vec<u8>,
    ca_cert_pem: PathBuf,
    ca_key_pem: PathBuf,
    signer_cert_pem: PathBuf,
    signer_pkcs8_der: Vec<u8>,
    tsa_cert_pem: PathBuf,
    tsa_key_pem: PathBuf,
    tsa_conf: PathBuf,
    ocsp_cert_pem: PathBuf,
    ocsp_key_pem: PathBuf,
    index_txt: PathBuf,
    crl_der: Vec<u8>,
    serial_counter: AtomicU64,
}

impl SyntheticPki {
    fn create(dir: &Path) -> (Self, SoftwareKey) {
        fs::create_dir_all(dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.pem");
        let ca_conf = dir.join("ca.cnf");
        let index_txt = dir.join("index.txt");
        let crlnumber = dir.join("crlnumber");
        let crl_der_path = dir.join("ca.crl");
        fs::write(&index_txt, "").unwrap();
        fs::write(&crlnumber, "01\n").unwrap();

        fs::write(
            &ca_conf,
            format!(
                "[ ca ]\n\
                 default_ca = CA_default\n\
                 [ CA_default ]\n\
                 database = {}\n\
                 crlnumber = {}\n\
                 default_md = sha256\n\
                 default_crl_days = 30\n\
                 [ tsa ]\n\
                 default_tsa = tsa_config1\n\
                 [ tsa_config1 ]\n\
                 serial = {}\n\
                 crypto_device = builtin\n\
                 signer_cert = {}\n\
                 certs = {}\n\
                 signer_key = {}\n\
                 signer_digest = sha256\n\
                 default_policy = 1.2.3.4.1\n\
                 digests = sha256, sha384, sha512\n\
                 ess_cert_id_alg = sha256\n\
                 ess_cert_id_chain = yes\n",
                index_txt.display(),
                crlnumber.display(),
                dir.join("tsaserial").display(),
                dir.join("tsa.pem").display(),
                ca_cert.display(),
                dir.join("tsa.key").display(),
            ),
        )
        .unwrap();
        fs::write(dir.join("tsaserial"), "01\n").unwrap();

        // 1. Root CA (RSA 2048, basicConstraints CA:TRUE, keyCertSign + cRLSign)
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-subj",
            "/CN=Firmica Synthetic Interop Root CA/O=Firmica/C=ES",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
        ]);

        // 2. Signer leaf cert (ECDSA P-256) signed by Root CA
        let signer_key = dir.join("signer.key");
        let signer_csr = dir.join("signer.csr");
        let signer_ext = dir.join("signer.ext");
        let signer_cert = dir.join("signer.pem");
        fs::write(
            &signer_ext,
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature,nonRepudiation\n\
             extendedKeyUsage=1.3.6.1.5.5.7.3.36\n\
             crlDistributionPoints=URI:http://crl.example.invalid/ca.crl\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid:always,issuer\n",
        )
        .unwrap();
        run_openssl(&[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            signer_key.to_str().unwrap(),
        ]);
        let signer_pkcs8 = dir.join("signer.pkcs8.pem");
        run_openssl(&[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            signer_key.to_str().unwrap(),
            "-out",
            signer_pkcs8.to_str().unwrap(),
        ]);
        run_openssl(&[
            "req",
            "-new",
            "-key",
            signer_pkcs8.to_str().unwrap(),
            "-subj",
            "/CN=Firmica Synthetic Signer/O=Firmica/C=ES",
            "-out",
            signer_csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            signer_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "365",
            "-sha256",
            "-extfile",
            signer_ext.to_str().unwrap(),
            "-out",
            signer_cert.to_str().unwrap(),
        ]);

        // 3. TSA leaf cert (RSA 2048, critical EKU timeStamping) signed by Root CA
        let tsa_key = dir.join("tsa.key");
        let tsa_csr = dir.join("tsa.csr");
        let tsa_ext = dir.join("tsa.ext");
        let tsa_cert = dir.join("tsa.pem");
        fs::write(
            &tsa_ext,
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature\n\
             extendedKeyUsage=critical,timeStamping\n\
             crlDistributionPoints=URI:http://crl.example.invalid/ca.crl\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid:always,issuer\n",
        )
        .unwrap();
        run_openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            tsa_key.to_str().unwrap(),
            "-subj",
            "/CN=Firmica Synthetic TSA/O=Firmica/C=ES",
            "-out",
            tsa_csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            tsa_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "365",
            "-sha256",
            "-extfile",
            tsa_ext.to_str().unwrap(),
            "-out",
            tsa_cert.to_str().unwrap(),
        ]);

        // 4. Signed DER CRL issued by Root CA
        let crl_pem_path = dir.join("ca.crl.pem");
        run_openssl(&[
            "ca",
            "-config",
            ca_conf.to_str().unwrap(),
            "-gencrl",
            "-keyfile",
            ca_key.to_str().unwrap(),
            "-cert",
            ca_cert.to_str().unwrap(),
            "-out",
            crl_pem_path.to_str().unwrap(),
        ]);
        run_openssl(&[
            "crl",
            "-in",
            crl_pem_path.to_str().unwrap(),
            "-outform",
            "DER",
            "-out",
            crl_der_path.to_str().unwrap(),
        ]);

        let ca_cert_der = pem_to_der(&ca_cert);
        let signer_cert_der = pem_to_der(&signer_cert);
        let crl_der = fs::read(&crl_der_path).unwrap();
        let pkcs8_pem = fs::read_to_string(&signer_pkcs8).unwrap();
        let signer_pkcs8_der = openssl::pkey::PKey::private_key_from_pem(pkcs8_pem.as_bytes())
            .unwrap()
            .private_key_to_pkcs8()
            .unwrap();

        // 5. Delegated OCSP responder cert (OCSPSigning + ocsp-nocheck) signed by Root CA
        let ocsp_key = dir.join("ocsp.key");
        let ocsp_csr = dir.join("ocsp.csr");
        let ocsp_ext = dir.join("ocsp.ext");
        let ocsp_cert = dir.join("ocsp.pem");
        fs::write(
            &ocsp_ext,
            "basicConstraints=critical,CA:FALSE\n\
             keyUsage=critical,digitalSignature\n\
             extendedKeyUsage=critical,OCSPSigning\n\
             noCheck=ignored\n\
             subjectKeyIdentifier=hash\n\
             authorityKeyIdentifier=keyid:always,issuer\n",
        )
        .unwrap();
        run_openssl(&[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            ocsp_key.to_str().unwrap(),
            "-subj",
            "/CN=Firmica Synthetic OCSP/O=Firmica/C=ES",
            "-out",
            ocsp_csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            ocsp_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "365",
            "-sha256",
            "-extfile",
            ocsp_ext.to_str().unwrap(),
            "-out",
            ocsp_cert.to_str().unwrap(),
        ]);

        let signer = SoftwareKey::from_pkcs8_der(
            &signer_pkcs8_der,
            CertificateIdentity {
                certificate_der: signer_cert_der,
                additional_certificates: vec![ca_cert_der.clone()],
            },
        )
        .unwrap();

        let pki = Self {
            dir: dir.to_path_buf(),
            ca_cert_der,
            ca_cert_pem: ca_cert,
            ca_key_pem: ca_key,
            signer_cert_pem: signer_cert.clone(),
            signer_pkcs8_der,
            tsa_cert_pem: tsa_cert.clone(),
            tsa_key_pem: tsa_key,
            tsa_conf: ca_conf,
            ocsp_cert_pem: ocsp_cert,
            ocsp_key_pem: ocsp_key,
            index_txt,
            crl_der,
            serial_counter: AtomicU64::new(10),
        };
        pki.register_cert_in_index(&signer_cert);
        pki.register_cert_in_index(&tsa_cert);
        (pki, signer)
    }

    fn register_cert_in_index(&self, cert_pem: &Path) {
        let cert = openssl::x509::X509::from_pem(&fs::read(cert_pem).unwrap()).unwrap();
        let serial_hex = cert
            .serial_number()
            .to_bn()
            .unwrap()
            .to_hex_str()
            .unwrap()
            .to_string();
        let padded = if serial_hex.len() % 2 == 1 {
            format!("0{serial_hex}")
        } else {
            serial_hex
        };
        let mut entry = fs::read_to_string(&self.index_txt).unwrap_or_default();
        // Format: V \t YYMMDDHHMMSSZ \t \t SERIAL \t unknown \t /CN=...
        entry.push_str(&format!(
            "V\t351231235959Z\t\t{padded}\tunknown\t/CN=Registered-{padded}\n"
        ));
        fs::write(&self.index_txt, entry).unwrap();
    }

    fn issue_ocsp_good(&self, cert_pem: &Path) -> Vec<u8> {
        let id = self.serial_counter.fetch_add(1, Ordering::Relaxed);
        let req_path = self.dir.join(format!("ocsp_req_{id}.der"));
        let resp_path = self.dir.join(format!("ocsp_resp_{id}.der"));
        run_openssl(&[
            "ocsp",
            "-issuer",
            self.ca_cert_pem.to_str().unwrap(),
            "-cert",
            cert_pem.to_str().unwrap(),
            "-no_nonce",
            "-reqout",
            req_path.to_str().unwrap(),
        ]);
        run_openssl(&[
            "ocsp",
            "-index",
            self.index_txt.to_str().unwrap(),
            "-rsigner",
            self.ocsp_cert_pem.to_str().unwrap(),
            "-rkey",
            self.ocsp_key_pem.to_str().unwrap(),
            "-CA",
            self.ca_cert_pem.to_str().unwrap(),
            "-ndays",
            "7",
            "-reqin",
            req_path.to_str().unwrap(),
            "-respout",
            resp_path.to_str().unwrap(),
        ]);
        fs::read(&resp_path).unwrap()
    }

    fn mint_signer(&self, tag: &str, keygen_args: &[&str]) -> (SoftwareKey, PathBuf, Vec<u8>) {
        let key_path = self.dir.join(format!("signer_{tag}.pkcs8.pem"));
        let csr_path = self.dir.join(format!("signer_{tag}.csr"));
        let cert_path = self.dir.join(format!("signer_{tag}.pem"));
        let ext_path = self.dir.join("signer.ext");
        let mut args: Vec<&str> = vec!["genpkey"];
        args.extend_from_slice(keygen_args);
        args.extend_from_slice(&["-out", key_path.to_str().unwrap()]);
        run_openssl(&args);
        run_openssl(&[
            "req",
            "-new",
            "-key",
            key_path.to_str().unwrap(),
            "-subj",
            &format!("/CN=Firmica {tag} Signer/O=Firmica/C=ES"),
            "-out",
            csr_path.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            csr_path.to_str().unwrap(),
            "-CA",
            self.ca_cert_pem.to_str().unwrap(),
            "-CAkey",
            self.ca_key_pem.to_str().unwrap(),
            "-CAcreateserial",
            "-days",
            "365",
            "-sha256",
            "-extfile",
            ext_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
        ]);
        self.register_cert_in_index(&cert_path);
        let cert_der = pem_to_der(&cert_path);
        let pkcs8_der = openssl::pkey::PKey::private_key_from_pem(&fs::read(&key_path).unwrap())
            .unwrap()
            .private_key_to_pkcs8()
            .unwrap();
        let sk = SoftwareKey::from_pkcs8_der(
            &pkcs8_der,
            CertificateIdentity {
                certificate_der: cert_der,
                additional_certificates: vec![self.ca_cert_der.clone()],
            },
        )
        .unwrap();
        (sk, cert_path, pkcs8_der)
    }

    fn validation_material_ocsp(&self) -> ValidationMaterial {
        let signer_ocsp = self.issue_ocsp_good(&self.signer_cert_pem);
        let tsa_ocsp = self.issue_ocsp_good(&self.tsa_cert_pem);
        ValidationMaterial {
            certificates: vec![
                self.ca_cert_der.clone(),
                pem_to_der(&self.tsa_cert_pem),
                pem_to_der(&self.ocsp_cert_pem),
            ],
            crls: Vec::new(),
            ocsps: vec![signer_ocsp, tsa_ocsp],
        }
    }

    fn issue_rfc3161_reply(&self, req_der: &[u8]) -> Result<Vec<u8>, ()> {
        let id = self.serial_counter.fetch_add(1, Ordering::Relaxed);
        let req_path = self.dir.join(format!("tsq_{id}.der"));
        let resp_path = self.dir.join(format!("tsr_{id}.der"));
        fs::write(&req_path, req_der).map_err(|_| ())?;
        run_openssl(&[
            "ts",
            "-reply",
            "-config",
            self.tsa_conf.to_str().unwrap(),
            "-queryfile",
            req_path.to_str().unwrap(),
            "-signer",
            self.tsa_cert_pem.to_str().unwrap(),
            "-inkey",
            self.tsa_key_pem.to_str().unwrap(),
            "-chain",
            self.ca_cert_pem.to_str().unwrap(),
            "-out",
            resp_path.to_str().unwrap(),
        ]);
        fs::read(&resp_path).map_err(|_| ())
    }

    fn validation_material(&self) -> ValidationMaterial {
        ValidationMaterial {
            certificates: vec![self.ca_cert_der.clone(), pem_to_der(&self.tsa_cert_pem)],
            crls: vec![self.crl_der.clone()],
            ocsps: Vec::new(),
        }
    }
}

fn pem_to_der(path: &Path) -> Vec<u8> {
    openssl::x509::X509::from_pem(&fs::read(path).unwrap())
        .unwrap()
        .to_der()
        .unwrap()
}

fn run_openssl(args: &[&str]) {
    let output = Command::new("openssl")
        .args(args)
        .output()
        .expect("OpenSSL CLI is required for EU DSS interop test");
    assert!(
        output.status.success(),
        "openssl {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn prepare_dss_classpath(workspace_root: &Path) -> std::ffi::OsString {
    static CLASSPATH: std::sync::OnceLock<std::ffi::OsString> = std::sync::OnceLock::new();
    CLASSPATH
        .get_or_init(|| {
            let dss_project = workspace_root.join("tests/interop/dss");
            let staging = workspace_root.join(".test-artifacts/dss-interop");
            let classes_dir = staging.join("classes");
            let deps_dir = staging.join("lib");
            fs::create_dir_all(&classes_dir).unwrap();
            fs::create_dir_all(&deps_dir).unwrap();

            let mvn = std::env::var("FIRMICA_MVN").unwrap_or_else(|_| "mvn".to_owned());
            let output = Command::new(&mvn)
                .current_dir(&dss_project)
                .args([
                    "-B",
                    "-q",
                    "compile",
                    "dependency:copy-dependencies",
                    &format!("-Ddss.build.dir={}", staging.display()),
                    &format!("-DoutputDirectory={}", deps_dir.display()),
                    "-DincludeScope=runtime",
                ])
                .output()
                .unwrap_or_else(|e| panic!("failed to run Maven ({mvn}): {e}"));
            assert!(
                output.status.success(),
                "Maven build for EU DSS interop harness failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );

            let mut entries = vec![classes_dir];
            for entry in fs::read_dir(&deps_dir).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|e| e == "jar") {
                    entries.push(path);
                }
            }
            std::env::join_paths(entries).unwrap()
        })
        .clone()
}

fn assert_firmica_valid(bytes: &[u8], original: Option<&[u8]>, label: &str) {
    match verify(bytes, original) {
        Verification::Signatures(sigs) => {
            assert!(
                !sigs.is_empty(),
                "{label}: no signatures verified by Firmica"
            );
            assert!(
                sigs.iter().all(|s| s.check.status == Integrity::Valid),
                "{label}: Firmica verification failed: {sigs:?}"
            );
        }
        other => panic!("{label}: unexpected Firmica verification: {other:?}"),
    }
}

#[test]
#[ignore = "requires Java 17+, Maven (mvn), and OpenSSL CLI; validates Firmica signatures with official EU DSS 6.5.2"]
fn eu_dss_6_5_2_cross_validates_all_firmica_formats_and_lta_profiles() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run_dir = workspace_root.join(".test-artifacts/dss-interop/run");
    if run_dir.exists() {
        fs::remove_dir_all(&run_dir).unwrap();
    }
    fs::create_dir_all(&run_dir).unwrap();

    let (pki, mut signer) = SyntheticPki::create(&run_dir.join("pki"));
    let ca_der_path = run_dir.join("ca.der");
    fs::write(&ca_der_path, &pki.ca_cert_der).unwrap();
    let detached_bin_path = run_dir.join("original.bin");
    fs::write(&detached_bin_path, BINARY_DOC).unwrap();

    let alg = SignatureAlgorithm::EcdsaP256Sha256;
    let material = pki.validation_material();
    let etsi_policy = EtsiValidationPolicy {
        validation_time: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
        trust_anchors: vec![TrustAnchor::from_der(pki.ca_cert_der.clone()).unwrap()],
        ..EtsiValidationPolicy::default()
    };
    let mut manifest_lines: Vec<String> = Vec::new();
    let mut record = |label: &str,
                      filename: &str,
                      bytes: &[u8],
                      expected_dss_format: &str,
                      min_ts: usize,
                      require_ats_idx: bool,
                      detached: Option<&Path>| {
        let original = detached.map(|_| BINARY_DOC);
        assert_firmica_valid(bytes, original, label);
        // Cross-check Firmica's ETSI EN 319 102-1 validation engine indication directly
        // against official EU DSS 6.5.2 SimpleReport on the exact same offline evidence.
        let etsi_rep = validate_document(bytes, original, &etsi_policy);
        assert!(
            !etsi_rep.signatures.is_empty(),
            "Firmica ETSI validator found no signatures for {label}"
        );
        let firmica_sig = &etsi_rep.signatures[0];
        let firmica_ind = match firmica_sig.sub_indication {
            Some(sub) => format!("{}/{}", firmica_sig.indication.dss_code(), sub.dss_code()),
            None => firmica_sig.indication.dss_code().to_owned(),
        };
        let expects_passed =
            expected_dss_format.ends_with("_LT") || expected_dss_format.ends_with("_LTA");
        if expects_passed {
            assert_eq!(
                firmica_ind, "TOTAL_PASSED",
                "Firmica ETSI validator expected TOTAL_PASSED for {label}, got {firmica_ind} ({:?})",
                firmica_sig.errors
            );
        } else {
            assert_eq!(
                firmica_ind, "INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE",
                "Firmica ETSI validator expected INDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE for {label}"
            );
        }
        let out_path = run_dir.join(filename);
        fs::write(&out_path, bytes).unwrap();
        let report_opts = if label == "jades-lta-json" {
            // Also XSD-validate the compact `<vr:DigestAlgAndValue>` branch against EU DSS 6.5.2.
            ReportExportOptions {
                include_raw_objects: false,
                include_building_blocks: true,
                pretty: true,
            }
        } else {
            ReportExportOptions::default()
        };
        let report_xml = etsi_rep
            .to_etsi_xml(&report_opts)
            .expect("ETSI TS 119 102-2 XML export failed");
        let report_json = etsi_rep
            .to_etsi_json(&report_opts)
            .expect("ETSI TS 119 102-2 JSON export failed");
        assert!(
            report_json.contains(firmica_sig.indication.urn()),
            "JSON report missing indication URN for {label}"
        );
        let report_xml_path = run_dir.join(format!("{label}.vr.xml"));
        fs::write(&report_xml_path, report_xml).unwrap();
        manifest_lines.push(format!(
            "{label}\t{expected_dss_format}\t{min_ts}\t{require_ats_idx}\t{}\t{}\t{firmica_ind}\t{}",
            out_path.display(),
            detached.map_or(String::new(), |p| p.display().to_string()),
            report_xml_path.display(),
        ));
    };

    // ── 1. CAdES (B-B attached/detached, B-T, B-LT, B-LTA attached & detached) ──
    let cades_bb_att = sign(
        "doc.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    record(
        "cades-b-attached",
        "cades-b-att.p7m",
        &cades_bb_att,
        "CAdES_BASELINE_B",
        0,
        false,
        None,
    );

    let cades_bb_det = sign(
        "doc.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::cades(ContentMode::Detached),
    )
    .unwrap();
    record(
        "cades-b-detached",
        "cades-b-det.p7s",
        &cades_bb_det,
        "CAdES_BASELINE_B",
        0,
        false,
        Some(&detached_bin_path),
    );

    let cades_bt_att = sign_with_timestamp(
        "doc.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::cades(ContentMode::Attached),
        100,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    record(
        "cades-t-attached",
        "cades-t-att.p7m",
        &cades_bt_att,
        "CAdES_BASELINE_T",
        1,
        false,
        None,
    );

    let cades_blt_att = embed_validation_data(&cades_bt_att, None, &material).unwrap();
    record(
        "cades-lt-attached",
        "cades-lt-att.p7m",
        &cades_blt_att,
        "CAdES_BASELINE_LT",
        1,
        false,
        None,
    );

    let cades_blta_att =
        upgrade_archive_timestamp(&cades_blt_att, None, DigestAlgorithm::Sha256, 1001, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record(
        "cades-lta-attached",
        "cades-lta-att.p7m",
        &cades_blta_att,
        "CAdES_BASELINE_LTA",
        2,
        true,
        None,
    );

    let cades_bt_det = sign_with_timestamp(
        "doc.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::cades(ContentMode::Detached),
        101,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    let cades_blt_det = embed_validation_data(&cades_bt_det, Some(BINARY_DOC), &material).unwrap();
    let cades_blta_det = upgrade_archive_timestamp(
        &cades_blt_det,
        Some(BINARY_DOC),
        DigestAlgorithm::Sha256,
        1002,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        },
    )
    .unwrap();
    record(
        "cades-lta-detached",
        "cades-lta-det.p7s",
        &cades_blta_det,
        "CAdES_BASELINE_LTA",
        2,
        true,
        Some(&detached_bin_path),
    );

    // ── 2. PAdES (B-B, B-T, B-LT /DSS, B-LTA /DocTimeStamp) ──
    let pades_bb = sign(
        "document.pdf",
        PDF.to_vec(),
        &mut signer,
        alg,
        Format::Pades(PdfOptions::default()),
    )
    .unwrap();
    record(
        "pades-b",
        "pades-b.pdf",
        &pades_bb,
        "PAdES_BASELINE_B",
        0,
        false,
        None,
    );

    let pades_bt = sign_with_timestamp(
        "document.pdf",
        PDF.to_vec(),
        &mut signer,
        alg,
        Format::Pades(PdfOptions::default()),
        200,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    record(
        "pades-t",
        "pades-t.pdf",
        &pades_bt,
        "PAdES_BASELINE_T",
        1,
        false,
        None,
    );

    let pades_blt = embed_validation_data(&pades_bt, None, &material).unwrap();
    record(
        "pades-lt",
        "pades-lt.pdf",
        &pades_blt,
        "PAdES_BASELINE_LT",
        1,
        false,
        None,
    );

    let pades_blta =
        upgrade_archive_timestamp(&pades_blt, None, DigestAlgorithm::Sha256, 2001, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record(
        "pades-lta",
        "pades-lta.pdf",
        &pades_blta,
        "PAdES_BASELINE_LTA",
        2,
        false,
        None,
    );

    let pades_certified = sign(
        "document.pdf",
        PDF.to_vec(),
        &mut signer,
        alg,
        Format::Pades(PdfOptions {
            certification_level: Some(DocMdpPermission::FormFillAndSign),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    record(
        "pades-b-certified-docmdp",
        "pades-b-certified.pdf",
        &pades_certified,
        "PAdES_BASELINE_B",
        0,
        false,
        None,
    );

    // ── 3. XAdES (Enveloped B/T/LT/LTA, Enveloping LTA, FacturaE 3.1) ──
    let xades_bb_env = sign(
        "doc.xml",
        XML_DOC.to_vec(),
        &mut signer,
        alg,
        Format::xades(XmlMode::Enveloped),
    )
    .unwrap();
    record(
        "xades-b-enveloped",
        "xades-b-env.xml",
        &xades_bb_env,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
    );

    let xades_bt_env = sign_with_timestamp(
        "doc.xml",
        XML_DOC.to_vec(),
        &mut signer,
        alg,
        Format::xades(XmlMode::Enveloped),
        300,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    record(
        "xades-t-enveloped",
        "xades-t-env.xml",
        &xades_bt_env,
        "XAdES_BASELINE_T",
        1,
        false,
        None,
    );

    let xades_blt_env = embed_validation_data(&xades_bt_env, None, &material).unwrap();
    record(
        "xades-lt-enveloped",
        "xades-lt-env.xml",
        &xades_blt_env,
        "XAdES_BASELINE_LT",
        1,
        false,
        None,
    );

    let xades_blta_env =
        upgrade_archive_timestamp(&xades_blt_env, None, DigestAlgorithm::Sha256, 3001, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record(
        "xades-lta-enveloped",
        "xades-lta-env.xml",
        &xades_blta_env,
        "XAdES_BASELINE_LTA",
        2,
        false,
        None,
    );

    let xades_bt_enveloping = sign_with_timestamp(
        "doc.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::xades(XmlMode::Enveloping),
        301,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    let xades_blt_enveloping =
        embed_validation_data(&xades_bt_enveloping, None, &material).unwrap();
    let xades_blta_enveloping = upgrade_archive_timestamp(
        &xades_blt_enveloping,
        None,
        DigestAlgorithm::Sha256,
        3002,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        },
    )
    .unwrap();
    record(
        "xades-lta-enveloping",
        "xades-lta-enveloping.xml",
        &xades_blta_enveloping,
        "XAdES_BASELINE_LTA",
        2,
        false,
        None,
    );

    let facturae_signed = sign(
        "invoice.xml",
        FACTURAE_DOC.to_vec(),
        &mut signer,
        alg,
        Format::Xades(XadesOptions::facturae()),
    )
    .unwrap();
    record(
        "xades-b-facturae",
        "facturae-31.xsig",
        &facturae_signed,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
    );

    // ── 4. ASiC-S & ASiC-E (CAdES + XAdES across B-B, B-T, B-LT, B-LTA) ──
    for (idx, (prefix, ext, kind, sig_kind, base_fmt, require_ats_idx)) in [
        (
            "asic-s-cades",
            "asics",
            AsicContainerKind::Simple,
            AsicSignatureFormat::Cades,
            "CAdES_BASELINE",
            true,
        ),
        (
            "asic-s-xades",
            "asics",
            AsicContainerKind::Simple,
            AsicSignatureFormat::Xades,
            "XAdES_BASELINE",
            false,
        ),
        (
            "asic-e-cades",
            "asice",
            AsicContainerKind::Extended,
            AsicSignatureFormat::Cades,
            "CAdES_BASELINE",
            false,
        ),
        (
            "asic-e-xades",
            "asice",
            AsicContainerKind::Extended,
            AsicSignatureFormat::Xades,
            "XAdES_BASELINE",
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let nonce_base = 500 + (idx as u64) * 10;
        let asic_bb = sign(
            "payload.bin",
            BINARY_DOC.to_vec(),
            &mut signer,
            alg,
            Format::asic(kind, sig_kind),
        )
        .unwrap();
        record(
            &format!("{prefix}-b"),
            &format!("{prefix}-b.{ext}"),
            &asic_bb,
            &format!("{base_fmt}_B"),
            0,
            false,
            None,
        );

        let asic_bt = sign_with_timestamp(
            "payload.bin",
            BINARY_DOC.to_vec(),
            &mut signer,
            alg,
            Format::asic(kind, sig_kind),
            nonce_base,
            |req| {
                pki.issue_rfc3161_reply(req)
                    .map_err(|_| ApprovalError::TimestampFailed)
            },
        )
        .unwrap();
        record(
            &format!("{prefix}-t"),
            &format!("{prefix}-t.{ext}"),
            &asic_bt,
            &format!("{base_fmt}_T"),
            1,
            false,
            None,
        );

        let asic_blt = embed_validation_data(&asic_bt, None, &material).unwrap();
        record(
            &format!("{prefix}-lt"),
            &format!("{prefix}-lt.{ext}"),
            &asic_blt,
            &format!("{base_fmt}_LT"),
            1,
            false,
            None,
        );

        let asic_blta = upgrade_archive_timestamp(
            &asic_blt,
            None,
            DigestAlgorithm::Sha256,
            nonce_base + 1,
            |req| {
                pki.issue_rfc3161_reply(req)
                    .map_err(|_| LtvError::TimestampFailed)
            },
        )
        .unwrap();
        record(
            &format!("{prefix}-lta"),
            &format!("{prefix}-lta.{ext}"),
            &asic_blta,
            &format!("{base_fmt}_LTA"),
            2,
            require_ats_idx,
            None,
        );
    }

    // ── 5. JAdES (Compact B-B, Flattened JSON B-B, Flattened JSON B-T) ──
    let jades_compact = sign(
        "payload.json",
        JSON_DOC.to_vec(),
        &mut signer,
        alg,
        Format::Jades(JadesFormatOptions {
            serialization: JadesSerialization::Compact,
            content_type: Some("application/json".into()),
            policy: None,
            production_place: None,
        }),
    )
    .unwrap();
    record(
        "jades-b-compact",
        "jades-b.jws",
        &jades_compact,
        "JAdES_BASELINE_B",
        0,
        false,
        None,
    );

    let jades_json = sign(
        "payload.json",
        JSON_DOC.to_vec(),
        &mut signer,
        alg,
        Format::Jades(JadesFormatOptions {
            serialization: JadesSerialization::FlattenedJson,
            content_type: Some("application/json".into()),
            policy: None,
            production_place: None,
        }),
    )
    .unwrap();
    record(
        "jades-b-json",
        "jades-b.json",
        &jades_json,
        "JAdES_BASELINE_B",
        0,
        false,
        None,
    );

    let jades_bt = sign_with_timestamp(
        "payload.json",
        JSON_DOC.to_vec(),
        &mut signer,
        alg,
        Format::Jades(JadesFormatOptions {
            serialization: JadesSerialization::FlattenedJson,
            content_type: Some("application/json".into()),
            policy: None,
            production_place: None,
        }),
        400,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    record(
        "jades-t-json",
        "jades-t.json",
        &jades_bt,
        "JAdES_BASELINE_T",
        1,
        false,
        None,
    );

    let jades_blt = embed_validation_data(&jades_bt, None, &material).unwrap();
    record(
        "jades-lt-json",
        "jades-lt.json",
        &jades_blt,
        "JAdES_BASELINE_LT",
        1,
        false,
        None,
    );

    let jades_blta =
        upgrade_archive_timestamp(&jades_blt, None, DigestAlgorithm::Sha256, 4001, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record(
        "jades-lta-json",
        "jades-lta.json",
        &jades_blta,
        "JAdES_BASELINE_LTA",
        2,
        false,
        None,
    );

    // ── 6. JAdES sigD detached (ObjectIdByURIHash) + Signed ETSI TS 119 102-2 XML Report ──
    let jades_detached_doc = firmica_jades::JadesDetachedDocument {
        uri: "original.bin",
        bytes: BINARY_DOC,
        content_type: Some("application/octet-stream"),
    };
    let jades_sigd = firmica_jades::sign_detached_uri_hash_json(
        &mut signer,
        &[jades_detached_doc],
        alg,
        &firmica_jades::JadesOptions::default(),
        std::time::SystemTime::now(),
    )
    .unwrap();
    let jades_sigd_path = run_dir.join("jades-b-sigd.json");
    fs::write(&jades_sigd_path, jades_sigd.as_bytes()).unwrap();
    manifest_lines.push(format!(
        "jades-b-detached-sigd\tJAdES_BASELINE_B\t0\tfalse\t{}\t{}\tINDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE\t",
        jades_sigd_path.display(),
        detached_bin_path.display(),
    ));

    let signed_vr_xml = validate_document(&pades_blta, None, &etsi_policy)
        .to_signed_etsi_xml(
            &mut signer,
            alg,
            &ReportExportOptions::default(),
            std::time::SystemTime::now(),
        )
        .unwrap();
    let signed_vr_path = run_dir.join("signed-etsi-report.xml");
    fs::write(&signed_vr_path, &signed_vr_xml).unwrap();
    manifest_lines.push(format!(
        "signed-etsi-validation-report\tXAdES_BASELINE_B\t0\tfalse\t{}\t\tINDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE\t",
        signed_vr_path.display(),
    ));

    // ── 7. RFC 4998 ASN.1 ERS & RFC 6283 XMLERS (single, multi, TS renewal, hash-tree renewal) ──
    let ers_doc1_path = run_dir.join("ers-doc1.bin");
    let ers_doc2_path = run_dir.join("ers-doc2.bin");
    fs::write(&ers_doc1_path, BINARY_DOC).unwrap();
    fs::write(&ers_doc2_path, JSON_DOC).unwrap();
    let ers_both_paths = format!("{};{}", ers_doc1_path.display(), ers_doc2_path.display());

    let ers_asn1_single =
        create_asn1_evidence_record(&[BINARY_DOC], DigestAlgorithm::Sha256, 5001, |req| {
            pki.issue_rfc3161_reply(req)
        })
        .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_asn1_single, &[BINARY_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_asn1_single_path = run_dir.join("ers-single.ers");
    fs::write(&ers_asn1_single_path, &ers_asn1_single).unwrap();
    manifest_lines.push(format!(
        "ers-asn1-single\tASN1_EVIDENCE_RECORD\t1\tfalse\t{}\t{}\t\t",
        ers_asn1_single_path.display(),
        ers_doc1_path.display(),
    ));

    let ers_asn1_multi = create_asn1_evidence_record(
        &[BINARY_DOC, JSON_DOC],
        DigestAlgorithm::Sha256,
        5002,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_asn1_multi, &[BINARY_DOC, JSON_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_asn1_multi_path = run_dir.join("ers-multi.ers");
    fs::write(&ers_asn1_multi_path, &ers_asn1_multi).unwrap();
    manifest_lines.push(format!(
        "ers-asn1-multi\tASN1_EVIDENCE_RECORD\t1\tfalse\t{}\t{}\t\t",
        ers_asn1_multi_path.display(),
        ers_both_paths,
    ));

    let ers_asn1_ts = renew_asn1_evidence_record_timestamp(&ers_asn1_multi, 5003, |req| {
        pki.issue_rfc3161_reply(req)
    })
    .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_asn1_ts, &[BINARY_DOC, JSON_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_asn1_ts_path = run_dir.join("ers-renewed-ts.ers");
    fs::write(&ers_asn1_ts_path, &ers_asn1_ts).unwrap();
    manifest_lines.push(format!(
        "ers-asn1-renewed-ts\tASN1_EVIDENCE_RECORD\t2\tfalse\t{}\t{}\t\t",
        ers_asn1_ts_path.display(),
        ers_both_paths,
    ));

    let ers_asn1_ht = renew_asn1_evidence_record_hash_tree(
        &ers_asn1_ts,
        &[BINARY_DOC, JSON_DOC],
        DigestAlgorithm::Sha384,
        5004,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_asn1_ht, &[BINARY_DOC, JSON_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_asn1_ht_path = run_dir.join("ers-renewed-ht.ers");
    fs::write(&ers_asn1_ht_path, &ers_asn1_ht).unwrap();
    manifest_lines.push(format!(
        "ers-asn1-renewed-hashtree\tASN1_EVIDENCE_RECORD\t3\tfalse\t{}\t{}\t\t",
        ers_asn1_ht_path.display(),
        ers_both_paths,
    ));

    let ers_xml_single =
        create_xml_evidence_record(&[BINARY_DOC], DigestAlgorithm::Sha256, 6001, |req| {
            pki.issue_rfc3161_reply(req)
        })
        .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_xml_single, &[BINARY_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_xml_single_path = run_dir.join("ers-single.xml");
    fs::write(&ers_xml_single_path, &ers_xml_single).unwrap();
    manifest_lines.push(format!(
        "ers-xml-single\tXML_EVIDENCE_RECORD\t1\tfalse\t{}\t{}\t\t",
        ers_xml_single_path.display(),
        ers_doc1_path.display(),
    ));

    let ers_xml_multi = create_xml_evidence_record(
        &[BINARY_DOC, JSON_DOC],
        DigestAlgorithm::Sha256,
        6002,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_xml_multi, &[BINARY_DOC, JSON_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_xml_multi_path = run_dir.join("ers-multi.xml");
    fs::write(&ers_xml_multi_path, &ers_xml_multi).unwrap();
    manifest_lines.push(format!(
        "ers-xml-multi\tXML_EVIDENCE_RECORD\t1\tfalse\t{}\t{}\t\t",
        ers_xml_multi_path.display(),
        ers_both_paths,
    ));

    let ers_xml_ts = renew_xml_evidence_record_timestamp(&ers_xml_multi, 6003, |req| {
        pki.issue_rfc3161_reply(req)
    })
    .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_xml_ts, &[BINARY_DOC, JSON_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_xml_ts_path = run_dir.join("ers-renewed-ts.xml");
    fs::write(&ers_xml_ts_path, &ers_xml_ts).unwrap();
    manifest_lines.push(format!(
        "ers-xml-renewed-ts\tXML_EVIDENCE_RECORD\t2\tfalse\t{}\t{}\t\t",
        ers_xml_ts_path.display(),
        ers_both_paths,
    ));

    let ers_xml_ht = renew_xml_evidence_record_hash_tree(
        &ers_xml_ts,
        &[BINARY_DOC, JSON_DOC],
        DigestAlgorithm::Sha384,
        6004,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    assert_eq!(
        verify_evidence_record(&ers_xml_ht, &[BINARY_DOC, JSON_DOC])
            .unwrap()
            .status,
        Integrity::Valid
    );
    let ers_xml_ht_path = run_dir.join("ers-renewed-ht.xml");
    fs::write(&ers_xml_ht_path, &ers_xml_ht).unwrap();
    manifest_lines.push(format!(
        "ers-xml-renewed-hashtree\tXML_EVIDENCE_RECORD\t3\tfalse\t{}\t{}\t\t",
        ers_xml_ht_path.display(),
        ers_both_paths,
    ));

    // ── 8. Embedded Evidence Records in CAdES, XAdES, and ASiC-E ──
    let cades_with_er = embed_evidence_record(
        &cades_blt_att,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        7001,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    let cades_er_checks = verify_embedded_evidence_records(&cades_with_er, None).unwrap();
    assert_eq!(cades_er_checks.len(), 1);
    assert_eq!(cades_er_checks[0].status, Integrity::Valid);
    let cades_with_er_path = run_dir.join("embedded-ers-cades.p7m");
    fs::write(&cades_with_er_path, &cades_with_er).unwrap();
    manifest_lines.push(format!(
        "embedded-ers-cades-attached\tCAdES_ERS\t1\tfalse\t{}\t\tTOTAL_PASSED\t",
        cades_with_er_path.display(),
    ));

    let xades_with_xml_er = embed_evidence_record(
        &xades_blt_env,
        None,
        EvidenceRecordFormat::XmlErs,
        DigestAlgorithm::Sha256,
        7002,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    let xades_xml_er_checks = verify_embedded_evidence_records(&xades_with_xml_er, None).unwrap();
    assert_eq!(xades_xml_er_checks.len(), 1);
    assert_eq!(xades_xml_er_checks[0].status, Integrity::Valid);
    let xades_with_xml_er_path = run_dir.join("embedded-ers-xades-xml.xml");
    fs::write(&xades_with_xml_er_path, &xades_with_xml_er).unwrap();
    manifest_lines.push(format!(
        "embedded-ers-xades-xml\tXAdES_ERS\t1\tfalse\t{}\t\tTOTAL_PASSED\t",
        xades_with_xml_er_path.display(),
    ));

    let xades_with_asn1_er = embed_evidence_record(
        &xades_blt_env,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        7003,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    let xades_asn1_er_checks = verify_embedded_evidence_records(&xades_with_asn1_er, None).unwrap();
    assert_eq!(xades_asn1_er_checks.len(), 1);
    assert_eq!(xades_asn1_er_checks[0].status, Integrity::Valid);
    let xades_with_asn1_er_path = run_dir.join("embedded-ers-xades-asn1.xml");
    fs::write(&xades_with_asn1_er_path, &xades_with_asn1_er).unwrap();
    manifest_lines.push(format!(
        "embedded-ers-xades-asn1\tXAdES_ERS\t1\tfalse\t{}\t\tTOTAL_PASSED\t",
        xades_with_asn1_er_path.display(),
    ));

    let asice_bt_for_er = sign_with_timestamp(
        "doc.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
        7004,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    let asice_blt_for_er = embed_validation_data(&asice_bt_for_er, None, &material).unwrap();

    let asice_with_asn1_er = embed_evidence_record(
        &asice_blt_for_er,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        7005,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    let asice_asn1_checks = verify_embedded_evidence_records(&asice_with_asn1_er, None).unwrap();
    assert_eq!(asice_asn1_checks.len(), 1);
    assert_eq!(asice_asn1_checks[0].status, Integrity::Valid);
    let asice_with_asn1_er_path = run_dir.join("embedded-ers-asice-asn1.asice");
    fs::write(&asice_with_asn1_er_path, &asice_with_asn1_er).unwrap();
    manifest_lines.push(format!(
        "embedded-ers-asice-asn1\tCAdES_BASELINE_LT\t1\tfalse\t{}\t\tTOTAL_PASSED\t",
        asice_with_asn1_er_path.display(),
    ));

    let asice_with_xml_er = embed_evidence_record(
        &asice_blt_for_er,
        None,
        EvidenceRecordFormat::XmlErs,
        DigestAlgorithm::Sha256,
        7006,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    let asice_xml_checks = verify_embedded_evidence_records(&asice_with_xml_er, None).unwrap();
    assert_eq!(asice_xml_checks.len(), 1);
    assert_eq!(asice_xml_checks[0].status, Integrity::Valid);
    let asice_with_xml_er_path = run_dir.join("embedded-ers-asice-xml.asice");
    fs::write(&asice_with_xml_er_path, &asice_with_xml_er).unwrap();
    manifest_lines.push(format!(
        "embedded-ers-asice-xml\tCAdES_BASELINE_LT\t1\tfalse\t{}\t\tTOTAL_PASSED\t",
        asice_with_xml_er_path.display(),
    ));

    // ── 9. JAdES General JSON (co-sign + B-LTA) & PAdES FieldMDP / Lock ──
    let jades_gen_1 = sign(
        "payload.json",
        JSON_DOC.to_vec(),
        &mut signer,
        alg,
        Format::jades(JadesSerialization::GeneralJson),
    )
    .unwrap();
    let jades_gen_cosign = firmica_jades::cosign_general_json(
        std::str::from_utf8(&jades_gen_1).unwrap(),
        &mut signer,
        alg,
        &firmica_jades::JadesOptions::default(),
        std::time::SystemTime::now() + std::time::Duration::from_secs(2),
    )
    .unwrap();
    let jades_gen_cosign_path = run_dir.join("jades-general-cosign.json");
    fs::write(&jades_gen_cosign_path, jades_gen_cosign.as_bytes()).unwrap();
    manifest_lines.push(format!(
        "jades-general-cosign-b\tJAdES_BASELINE_B\t0\tfalse\t{}\t\tINDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE\t",
        jades_gen_cosign_path.display(),
    ));

    let jades_gen_bt = sign_with_timestamp(
        "payload.json",
        JSON_DOC.to_vec(),
        &mut signer,
        alg,
        Format::jades(JadesSerialization::GeneralJson),
        8001,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    let jades_gen_blt = embed_validation_data(&jades_gen_bt, None, &material).unwrap();
    let jades_gen_blta =
        upgrade_archive_timestamp(&jades_gen_blt, None, DigestAlgorithm::Sha256, 8002, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    let jades_gen_blta_path = run_dir.join("jades-general-lta.json");
    fs::write(&jades_gen_blta_path, &jades_gen_blta).unwrap();
    manifest_lines.push(format!(
        "jades-general-lta\tJAdES_BASELINE_LTA\t2\tfalse\t{}\t\tTOTAL_PASSED\t",
        jades_gen_blta_path.display(),
    ));

    let pades_fieldmdp_all = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut signer,
        alg,
        Format::Pades(PdfOptions {
            field_lock: Some(PdfFieldLock::All),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    let pades_fieldmdp_all_path = run_dir.join("pades-b-fieldmdp-all.pdf");
    fs::write(&pades_fieldmdp_all_path, &pades_fieldmdp_all).unwrap();
    manifest_lines.push(format!(
        "pades-b-fieldmdp-all\tPAdES_BASELINE_B\t0\tfalse\t{}\t\tINDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE\t",
        pades_fieldmdp_all_path.display(),
    ));

    let pades_fieldmdp_inc = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut signer,
        alg,
        Format::Pades(PdfOptions {
            field_lock: Some(PdfFieldLock::Include(vec!["Amount".into(), "Date".into()])),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    let pades_fieldmdp_inc_path = run_dir.join("pades-b-fieldmdp-include.pdf");
    fs::write(&pades_fieldmdp_inc_path, &pades_fieldmdp_inc).unwrap();
    manifest_lines.push(format!(
        "pades-b-fieldmdp-include\tPAdES_BASELINE_B\t0\tfalse\t{}\t\tINDETERMINATE/CERTIFICATE_CHAIN_GENERAL_FAILURE\t",
        pades_fieldmdp_inc_path.display(),
    ));

    // ── 10. Wave 9: Full Crypto-Agility Matrix (RSA-PKCS1v15, RSA-PSS, SHA-3, ECDSA P-384/521, Ed25519, Ed448, Brainpool) ──
    let (mut rsa_key, _, _) = pki.mint_signer(
        "rsa",
        &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    );
    let (mut p384_key, _, _) = pki.mint_signer(
        "p384",
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
    );
    let (mut p521_key, _, _) = pki.mint_signer(
        "p521",
        &["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"],
    );
    let (mut ed25519_key, _, _) = pki.mint_signer("ed25519", &["-algorithm", "ED25519"]);
    let (mut ed448_key, _, _) = pki.mint_signer("ed448", &["-algorithm", "ED448"]);
    let (mut bp256_key, _, _) = pki.mint_signer(
        "bp256",
        &[
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:brainpoolP256r1",
        ],
    );
    let (mut bp384_key, _, _) = pki.mint_signer(
        "bp384",
        &[
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:brainpoolP384r1",
        ],
    );

    let mut record_simple = |label: &str,
                             filename: &str,
                             bytes: &[u8],
                             expected_dss_format: &str,
                             min_ts: usize,
                             require_ats_idx: bool,
                             detached: Option<&Path>,
                             expected_ind: &str,
                             min_sigs: usize| {
        if expected_dss_format != "ASIC_TIMESTAMP_CONTAINER"
            && expected_dss_format != "ASIC_ER_CONTAINER"
        {
            let original = detached.map(|_| BINARY_DOC);
            assert_firmica_valid(bytes, original, label);
        }
        let out_path = run_dir.join(filename);
        fs::write(&out_path, bytes).unwrap();
        manifest_lines.push(format!(
            "{label}\t{expected_dss_format}\t{min_ts}\t{require_ats_idx}\t{}\t{}\t{expected_ind}\t\t{min_sigs}",
            out_path.display(),
            detached.map_or(String::new(), |p| p.display().to_string()),
        ));
    };

    // RSA PKCS#1 v1.5 (SHA-256/384/512) & RSA-PSS (SHA-256/384/512, SHA3-256/384/512)
    for (tag, a) in [
        ("rsa-sha256", SignatureAlgorithm::RsaPkcs1v15Sha256),
        ("rsa-sha384", SignatureAlgorithm::RsaPkcs1v15Sha384),
        ("rsa-sha512", SignatureAlgorithm::RsaPkcs1v15Sha512),
        ("rsapss-sha256", SignatureAlgorithm::RsaPssSha256),
        ("rsapss-sha384", SignatureAlgorithm::RsaPssSha384),
        ("rsapss-sha512", SignatureAlgorithm::RsaPssSha512),
        ("rsapss-sha3-256", SignatureAlgorithm::RsaPssSha3_256),
        ("rsapss-sha3-384", SignatureAlgorithm::RsaPssSha3_384),
        ("rsapss-sha3-512", SignatureAlgorithm::RsaPssSha3_512),
    ] {
        let c = sign(
            "doc.bin",
            BINARY_DOC.to_vec(),
            &mut rsa_key,
            a,
            Format::cades(ContentMode::Attached),
        )
        .unwrap();
        record_simple(
            &format!("alg-cades-{tag}"),
            &format!("alg-cades-{tag}.p7m"),
            &c,
            "CAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
        let x = sign(
            "doc.xml",
            XML_DOC.to_vec(),
            &mut rsa_key,
            a,
            Format::xades(XmlMode::Enveloped),
        )
        .unwrap();
        record_simple(
            &format!("alg-xades-{tag}"),
            &format!("alg-xades-{tag}.xml"),
            &x,
            "XAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
        let p = sign(
            "doc.pdf",
            PDF.to_vec(),
            &mut rsa_key,
            a,
            Format::Pades(PdfOptions::default()),
        )
        .unwrap();
        record_simple(
            &format!("alg-pades-{tag}"),
            &format!("alg-pades-{tag}.pdf"),
            &p,
            "PAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
    }

    // ECDSA P-256/384/521 (SHA-2 & SHA-3)
    for (tag, a, key_idx) in [
        (
            "ecdsa-p256-sha3",
            SignatureAlgorithm::EcdsaP256Sha3_256,
            0usize,
        ),
        ("ecdsa-p384-sha384", SignatureAlgorithm::EcdsaP384Sha384, 1),
        ("ecdsa-p384-sha3", SignatureAlgorithm::EcdsaP384Sha3_384, 1),
        ("ecdsa-p521-sha512", SignatureAlgorithm::EcdsaP521Sha512, 2),
        ("ecdsa-p521-sha3", SignatureAlgorithm::EcdsaP521Sha3_512, 2),
    ] {
        let key: &mut SoftwareKey = match key_idx {
            0 => &mut signer,
            1 => &mut p384_key,
            _ => &mut p521_key,
        };
        let c = sign(
            "doc.bin",
            BINARY_DOC.to_vec(),
            key,
            a,
            Format::cades(ContentMode::Attached),
        )
        .unwrap();
        record_simple(
            &format!("alg-cades-{tag}"),
            &format!("alg-cades-{tag}.p7m"),
            &c,
            "CAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
        let x = sign(
            "doc.xml",
            XML_DOC.to_vec(),
            key,
            a,
            Format::xades(XmlMode::Enveloped),
        )
        .unwrap();
        record_simple(
            &format!("alg-xades-{tag}"),
            &format!("alg-xades-{tag}.xml"),
            &x,
            "XAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
        let p = sign(
            "doc.pdf",
            PDF.to_vec(),
            key,
            a,
            Format::Pades(PdfOptions::default()),
        )
        .unwrap();
        record_simple(
            &format!("alg-pades-{tag}"),
            &format!("alg-pades-{tag}.pdf"),
            &p,
            "PAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
    }

    // Ed25519 across all 5 formats + Ed448 across CAdES/XAdES/PAdES/JAdES
    for (fmt_tag, ext, fmt, dss_fmt, payload) in [
        (
            "cades",
            "p7m",
            Format::cades(ContentMode::Attached),
            "CAdES_BASELINE_B",
            BINARY_DOC,
        ),
        (
            "xades",
            "xml",
            Format::xades(XmlMode::Enveloped),
            "XAdES_BASELINE_B",
            XML_DOC,
        ),
        (
            "pades",
            "pdf",
            Format::Pades(PdfOptions::default()),
            "PAdES_BASELINE_B",
            PDF,
        ),
        (
            "jades",
            "json",
            Format::jades(JadesSerialization::FlattenedJson),
            "JAdES_BASELINE_B",
            JSON_DOC,
        ),
        (
            "asics",
            "asics",
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades),
            "CAdES_BASELINE_B",
            BINARY_DOC,
        ),
        (
            "asice",
            "asice",
            Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades),
            "XAdES_BASELINE_B",
            BINARY_DOC,
        ),
    ] {
        let s = sign(
            "doc",
            payload.to_vec(),
            &mut ed25519_key,
            SignatureAlgorithm::Ed25519,
            fmt.clone(),
        )
        .unwrap();
        record_simple(
            &format!("alg-ed25519-{fmt_tag}"),
            &format!("alg-ed25519-{fmt_tag}.{ext}"),
            &s,
            dss_fmt,
            0,
            false,
            None,
            "",
            1,
        );
    }
    for (fmt_tag, ext, fmt, dss_fmt, payload) in [
        (
            "cades",
            "p7m",
            Format::cades(ContentMode::Attached),
            "CAdES_BASELINE_B",
            BINARY_DOC,
        ),
        (
            "xades",
            "xml",
            Format::xades(XmlMode::Enveloped),
            "XAdES_BASELINE_B",
            XML_DOC,
        ),
        (
            "pades",
            "pdf",
            Format::Pades(PdfOptions::default()),
            "PAdES_BASELINE_B",
            PDF,
        ),
        (
            "jades",
            "json",
            Format::jades(JadesSerialization::FlattenedJson),
            "JAdES_BASELINE_B",
            JSON_DOC,
        ),
    ] {
        let s = sign(
            "doc",
            payload.to_vec(),
            &mut ed448_key,
            SignatureAlgorithm::Ed448,
            fmt,
        )
        .unwrap();
        record_simple(
            &format!("alg-ed448-{fmt_tag}"),
            &format!("alg-ed448-{fmt_tag}.{ext}"),
            &s,
            dss_fmt,
            0,
            false,
            None,
            "",
            1,
        );
    }

    // Brainpool P-256r1 / P-384r1 across CAdES, XAdES, PAdES
    for (tag, a, key_idx) in [
        (
            "bp256",
            SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
            0usize,
        ),
        ("bp384", SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384, 1),
    ] {
        let key: &mut SoftwareKey = if key_idx == 0 {
            &mut bp256_key
        } else {
            &mut bp384_key
        };
        let c = sign(
            "doc.bin",
            BINARY_DOC.to_vec(),
            key,
            a,
            Format::cades(ContentMode::Attached),
        )
        .unwrap();
        record_simple(
            &format!("alg-cades-{tag}"),
            &format!("alg-cades-{tag}.p7m"),
            &c,
            "CAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
        let x = sign(
            "doc.xml",
            XML_DOC.to_vec(),
            key,
            a,
            Format::xades(XmlMode::Enveloped),
        )
        .unwrap();
        record_simple(
            &format!("alg-xades-{tag}"),
            &format!("alg-xades-{tag}.xml"),
            &x,
            "XAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
        let p = sign(
            "doc.pdf",
            PDF.to_vec(),
            key,
            a,
            Format::Pades(PdfOptions::default()),
        )
        .unwrap();
        record_simple(
            &format!("alg-pades-{tag}"),
            &format!("alg-pades-{tag}.pdf"),
            &p,
            "PAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
    }

    // ── 11. Wave 9: OCSP Revocation Embeds (B-LT & B-LTA) across ALL 5 Formats ──
    let ocsp_material = pki.validation_material_ocsp();
    let cades_lt_ocsp = embed_validation_data(&cades_bt_att, None, &ocsp_material).unwrap();
    let cades_lta_ocsp =
        upgrade_archive_timestamp(&cades_lt_ocsp, None, DigestAlgorithm::Sha256, 9101, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "ocsp-cades-lt",
        "ocsp-cades-lt.p7m",
        &cades_lt_ocsp,
        "CAdES_BASELINE_LT",
        1,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );
    record_simple(
        "ocsp-cades-lta",
        "ocsp-cades-lta.p7m",
        &cades_lta_ocsp,
        "CAdES_BASELINE_LTA",
        2,
        true,
        None,
        "TOTAL_PASSED",
        1,
    );

    let pades_lt_ocsp = embed_validation_data(&pades_bt, None, &ocsp_material).unwrap();
    let pades_lta_ocsp =
        upgrade_archive_timestamp(&pades_lt_ocsp, None, DigestAlgorithm::Sha256, 9102, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "ocsp-pades-lt",
        "ocsp-pades-lt.pdf",
        &pades_lt_ocsp,
        "PAdES_BASELINE_LT",
        1,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );
    record_simple(
        "ocsp-pades-lta",
        "ocsp-pades-lta.pdf",
        &pades_lta_ocsp,
        "PAdES_BASELINE_LTA",
        2,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    let xades_lt_ocsp = embed_validation_data(&xades_bt_env, None, &ocsp_material).unwrap();
    let xades_lta_ocsp =
        upgrade_archive_timestamp(&xades_lt_ocsp, None, DigestAlgorithm::Sha256, 9103, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "ocsp-xades-lt",
        "ocsp-xades-lt.xml",
        &xades_lt_ocsp,
        "XAdES_BASELINE_LT",
        1,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );
    record_simple(
        "ocsp-xades-lta",
        "ocsp-xades-lta.xml",
        &xades_lta_ocsp,
        "XAdES_BASELINE_LTA",
        2,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    let jades_lt_ocsp = embed_validation_data(&jades_bt, None, &ocsp_material).unwrap();
    let jades_lta_ocsp =
        upgrade_archive_timestamp(&jades_lt_ocsp, None, DigestAlgorithm::Sha256, 9104, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "ocsp-jades-lt",
        "ocsp-jades-lt.json",
        &jades_lt_ocsp,
        "JAdES_BASELINE_LT",
        1,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );
    record_simple(
        "ocsp-jades-lta",
        "ocsp-jades-lta.json",
        &jades_lta_ocsp,
        "JAdES_BASELINE_LTA",
        2,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    let asice_bt_ocsp = sign_with_timestamp(
        "payload.bin",
        BINARY_DOC.to_vec(),
        &mut signer,
        alg,
        Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
        9105,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )
    .unwrap();
    let asice_lt_ocsp = embed_validation_data(&asice_bt_ocsp, None, &ocsp_material).unwrap();
    let asice_lta_ocsp =
        upgrade_archive_timestamp(&asice_lt_ocsp, None, DigestAlgorithm::Sha256, 9106, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "ocsp-asice-cades-lt",
        "ocsp-asice-cades-lt.asice",
        &asice_lt_ocsp,
        "CAdES_BASELINE_LT",
        1,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );
    record_simple(
        "ocsp-asice-cades-lta",
        "ocsp-asice-cades-lta.asice",
        &asice_lta_ocsp,
        "CAdES_BASELINE_LTA",
        2,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    // ── 12. Wave 9: Multi-LTA Archive Timestamp Renewal (2nd Archive TS!) across ALL 5 Formats ──
    let cades_lta_2 = upgrade_archive_timestamp(
        &cades_blta_att,
        None,
        DigestAlgorithm::Sha384,
        9201,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        },
    )
    .unwrap();
    record_simple(
        "renew-cades-lta-2",
        "renew-cades-lta-2.p7m",
        &cades_lta_2,
        "CAdES_BASELINE_LTA",
        3,
        true,
        None,
        "TOTAL_PASSED",
        1,
    );

    let cades_lta_det_2 = upgrade_archive_timestamp(
        &cades_blta_det,
        Some(BINARY_DOC),
        DigestAlgorithm::Sha384,
        9202,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        },
    )
    .unwrap();
    record_simple(
        "renew-cades-lta-det-2",
        "renew-cades-lta-det-2.p7s",
        &cades_lta_det_2,
        "CAdES_BASELINE_LTA",
        3,
        true,
        Some(&detached_bin_path),
        "TOTAL_PASSED",
        1,
    );

    let pades_lta_2 =
        upgrade_archive_timestamp(&pades_blta, None, DigestAlgorithm::Sha384, 9203, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "renew-pades-lta-2",
        "renew-pades-lta-2.pdf",
        &pades_lta_2,
        "PAdES_BASELINE_LTA",
        3,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    let xades_lta_tvd = firmica_xades::add_timestamp_validation_data(
        &xades_blta_env,
        None,
        &firmica_xades::XadesValidationData {
            certificates: material.certificates.clone(),
            crls: material.crls.clone(),
            ocsps: Vec::new(),
        },
    )
    .unwrap();
    let xades_lta_2 =
        upgrade_archive_timestamp(&xades_lta_tvd, None, DigestAlgorithm::Sha384, 9204, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "renew-xades-lta-2",
        "renew-xades-lta-2.xml",
        &xades_lta_2,
        "XAdES_BASELINE_LTA",
        3,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    let jades_lta_tvd = firmica_jades::add_timestamp_validation_data(
        &jades_blta,
        None,
        &firmica_jades::JadesValidationData {
            certificates: material.certificates.clone(),
            crls: material.crls.clone(),
            ocsps: Vec::new(),
        },
    )
    .unwrap();
    let jades_lta_2 =
        upgrade_archive_timestamp(&jades_lta_tvd, None, DigestAlgorithm::Sha384, 9205, |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        })
        .unwrap();
    record_simple(
        "renew-jades-lta-2",
        "renew-jades-lta-2.json",
        &jades_lta_2,
        "JAdES_BASELINE_LTA",
        3,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    let asice_lta_2 = upgrade_archive_timestamp(
        &asice_lta_ocsp,
        None,
        DigestAlgorithm::Sha384,
        9206,
        |req| {
            pki.issue_rfc3161_reply(req)
                .map_err(|_| LtvError::TimestampFailed)
        },
    )
    .unwrap();
    record_simple(
        "renew-asice-cades-lta-2",
        "renew-asice-cades-lta-2.asice",
        &asice_lta_2,
        "CAdES_BASELINE_LTA",
        3,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    // ── 13. Wave 9: Co-sign & Counter-sign across ALL 5 Formats + Multi-file ASiC-E ──
    let cades_rsa_opts = firmica_cades::SigningOptions {
        algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
        mode: ContentMode::Attached,
        signing_time: SystemTime::now(),
        policy: None,
        claimed_roles: Vec::new(),
    };
    let cades_cosign =
        firmica_cades::cosign(&mut rsa_key, &cades_bb_att, cades_rsa_opts.clone()).unwrap();
    record_simple(
        "cosign-cades-att",
        "cosign-cades-att.p7m",
        &cades_cosign,
        "CAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        2,
    );

    let cades_cosign_det = firmica_cades::cosign_detached(
        &mut rsa_key,
        &cades_bb_det,
        BINARY_DOC,
        firmica_cades::SigningOptions {
            mode: ContentMode::Detached,
            ..cades_rsa_opts.clone()
        },
        &firmica_cades::CadesExtendedOptions::default(),
    )
    .unwrap();
    record_simple(
        "cosign-cades-det",
        "cosign-cades-det.p7s",
        &cades_cosign_det,
        "CAdES_BASELINE_B",
        0,
        false,
        Some(&detached_bin_path),
        "",
        2,
    );

    let cades_csig =
        firmica_cades::countersign(&mut rsa_key, &cades_bb_att, cades_rsa_opts).unwrap();
    record_simple(
        "countersign-cades",
        "countersign-cades.p7m",
        &cades_csig,
        "CAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let xades_cosign = firmica_xades::cosign(
        &mut rsa_key,
        &xades_bb_env,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    record_simple(
        "cosign-xades-env",
        "cosign-xades-env.xml",
        &xades_cosign,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        2,
    );

    let xades_csig = firmica_xades::countersign(
        &mut rsa_key,
        &xades_bb_env,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        XmlMode::Enveloped,
        SystemTime::now(),
    )
    .unwrap();
    record_simple(
        "countersign-xades",
        "countersign-xades.xml",
        &xades_csig,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let pades_cosign = sign(
        "document.pdf",
        pades_bb.clone(),
        &mut rsa_key,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        Format::Pades(PdfOptions::default()),
    )
    .unwrap();
    record_simple(
        "cosign-pades",
        "cosign-pades.pdf",
        &pades_cosign,
        "PAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        2,
    );

    let jades_csig = firmica_jades::countersign_json(
        std::str::from_utf8(&jades_json).unwrap(),
        &mut rsa_key,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &firmica_jades::JadesOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    record_simple(
        "countersign-jades",
        "countersign-jades.json",
        jades_csig.as_bytes(),
        "JAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let asice_multi_cades = firmica_asic::sign_asic_e(
        &mut signer,
        &[
            firmica_asic::AsicPayload {
                name: "doc1.bin",
                bytes: BINARY_DOC,
                mime_type: Some("application/octet-stream"),
            },
            firmica_asic::AsicPayload {
                name: "doc2.json",
                bytes: JSON_DOC,
                mime_type: Some("application/json"),
            },
        ],
        firmica_asic::AsicSigningOptions {
            signature_kind: firmica_asic::AsicSignatureKind::Cades,
            algorithm: alg,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    record_simple(
        "multifile-asice-cades",
        "multifile-asice-cades.asice",
        &asice_multi_cades,
        "CAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let asice_multi_cosign = firmica_asic::cosign_asic_e(
        &asice_multi_cades,
        &mut rsa_key,
        firmica_asic::AsicSigningOptions {
            signature_kind: firmica_asic::AsicSignatureKind::Cades,
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
        false,
    )
    .unwrap();
    record_simple(
        "cosign-asice-cades",
        "cosign-asice-cades.asice",
        &asice_multi_cosign,
        "CAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        2,
    );

    let asice_multi_xades = firmica_asic::sign_asic_e(
        &mut signer,
        &[
            firmica_asic::AsicPayload {
                name: "doc1.bin",
                bytes: BINARY_DOC,
                mime_type: Some("application/octet-stream"),
            },
            firmica_asic::AsicPayload {
                name: "doc2.json",
                bytes: JSON_DOC,
                mime_type: Some("application/json"),
            },
        ],
        firmica_asic::AsicSigningOptions {
            signature_kind: firmica_asic::AsicSignatureKind::Xades,
            algorithm: alg,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    record_simple(
        "multifile-asice-xades",
        "multifile-asice-xades.asice",
        &asice_multi_xades,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    // ── 14. Wave 9: Extended Features (Commitments, PolicyStore, Content TS, Detached XAdES, JAdES sigD/ERS, ASiC TS/ER, PAdES Unicode TTF/Fields/Legacy) ──
    let store_policy_doc = b"Firmica test policy document";
    let store_policy_hash = DigestAlgorithm::Sha256.digest(store_policy_doc);
    let cades_base_opts = firmica_cades::SigningOptions {
        algorithm: alg,
        mode: ContentMode::Attached,
        signing_time: SystemTime::now(),
        policy: Some(firmica_signing::format::SignaturePolicy {
            identifier: "1.2.3.4.99".into(),
            hash: store_policy_hash.clone(),
            hash_algorithm: firmica_signing::format::PolicyDigestAlgorithm::Sha256,
            qualifier: None,
            description: None,
        }),
        claimed_roles: Vec::new(),
    };
    let cades_ext_opts = firmica_cades::CadesExtendedOptions {
        commitments: vec![CommitmentType::proof_of_origin()],
        production_place: Some(SignatureProductionPlace {
            city: Some("Santiago de Compostela".into()),
            state_or_province: Some("Galiza".into()),
            postal_code: Some("15701".into()),
            country_name: Some("ES".into()),
        }),
        content_hints: Some(CadesContentHints {
            content_description: Some("Wave 9 interop document".into()),
            content_type_oid: "1.2.840.113549.1.7.1".into(),
        }),
        signer_identifier: SignerIdentifierMode::SubjectKeyIdentifier,
        ..firmica_cades::CadesExtendedOptions::default()
    };
    let cades_ext_raw = firmica_cades::sign_with_extended_options(
        &mut signer,
        BINARY_DOC,
        cades_base_opts.clone(),
        &cades_ext_opts,
    )
    .unwrap();
    let cades_ext_store = firmica_cades::add_signature_policy_store(
        &cades_ext_raw,
        "1.2.3.4.99",
        &firmica_cades::CadesPolicyStoreInput::PolicyDocument(store_policy_doc.to_vec()),
        None,
    )
    .unwrap();
    record_simple(
        "ext-cades-props-ski-store",
        "ext-cades-props-ski-store.p7m",
        &cades_ext_store,
        "CAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    // CAdES with content timestamp
    let cts_req =
        firmica_cades::build_content_timestamp_request(DigestAlgorithm::Sha256, BINARY_DOC, 9301)
            .unwrap();
    let cts_reply = pki.issue_rfc3161_reply(&cts_req).unwrap();
    let cts_tok =
        firmica_cades::extract_verified_timestamp_token(&cts_reply, BINARY_DOC, 9301).unwrap();
    let cades_cts_opts = firmica_cades::CadesExtendedOptions {
        content_timestamps: vec![cts_tok],
        ..firmica_cades::CadesExtendedOptions::default()
    };
    let cades_cts = firmica_cades::sign_with_extended_options(
        &mut signer,
        BINARY_DOC,
        cades_base_opts,
        &cades_cts_opts,
    )
    .unwrap();
    record_simple(
        "ext-cades-content-ts",
        "ext-cades-content-ts.p7m",
        &cades_cts,
        "CAdES_BASELINE_B",
        1,
        false,
        None,
        "",
        1,
    );

    // XAdES: Externally detached, Internally detached, XML Enveloping, Commitments + AllDataObjectsTimeStamp + PolicyStore
    let xades_ext_det = firmica_xades::sign_externally_detached(
        &mut signer,
        &[firmica_xades::XadesExternalDocument {
            uri: "original.bin",
            bytes: BINARY_DOC,
            mime_type: Some("application/octet-stream"),
        }],
        alg,
        XadesOptions::new(XmlMode::Detached),
        &firmica_xades::XadesExtendedOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    record_simple(
        "ext-xades-ext-detached",
        "ext-xades-ext-detached.xml",
        &xades_ext_det,
        "XAdES_BASELINE_B",
        0,
        false,
        Some(&detached_bin_path),
        "",
        1,
    );

    let xml_with_id = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><wrapper><payload Id=\"doc-obj-1\">Internally detached XML</payload></wrapper>";
    let xades_int_det = firmica_xades::sign_internally_detached_xml(
        &mut signer,
        xml_with_id,
        "doc-obj-1",
        alg,
        XadesOptions::new(XmlMode::Detached),
        &firmica_xades::XadesExtendedOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    record_simple(
        "ext-xades-int-detached",
        "ext-xades-int-detached.xml",
        &xades_int_det,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let xades_xml_env = firmica_xades::sign_xml_enveloping(
        &mut signer,
        XML_DOC,
        alg,
        XadesOptions::new(XmlMode::Enveloping),
        &firmica_xades::XadesExtendedOptions::default(),
        SystemTime::now(),
    )
    .unwrap();
    record_simple(
        "ext-xades-xml-enveloping",
        "ext-xades-xml-enveloping.xml",
        &xades_xml_env,
        "XAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let xades_adots_input =
        firmica_xades::all_data_objects_timestamp_input(XML_DOC, XmlMode::Enveloped, false)
            .unwrap();
    let xts_req =
        firmica_cades::build_timestamp_request(DigestAlgorithm::Sha256, &xades_adots_input, 9302)
            .unwrap();
    let xts_tok = firmica_cades::extract_verified_timestamp_token(
        &pki.issue_rfc3161_reply(&xts_req).unwrap(),
        &xades_adots_input,
        9302,
    )
    .unwrap();
    let xades_ext_opts = firmica_xades::XadesExtendedOptions {
        commitments: vec![CommitmentType::proof_of_approval()],
        all_data_objects_timestamps: vec![xts_tok],
        ..firmica_xades::XadesExtendedOptions::default()
    };
    let xades_props = firmica_xades::sign_with_extended_options(
        &mut signer,
        XML_DOC,
        alg,
        XmlMode::Enveloped,
        &xades_ext_opts,
        SystemTime::now(),
    )
    .unwrap();
    let xades_props_store = firmica_xades::add_signature_policy_store(
        &xades_props,
        "1.2.3.4.99",
        &firmica_xades::XadesPolicyStoreInput::PolicyDocument(b"Firmica XAdES policy".to_vec()),
        None,
    )
    .unwrap();
    record_simple(
        "ext-xades-adots-store",
        "ext-xades-adots-store.xml",
        &xades_props_store,
        "XAdES_BASELINE_B",
        1,
        false,
        None,
        "",
        1,
    );

    // JAdES: commitments + sigD ObjectIdByURI + embedded ERS in JAdES
    let jades_ext_opts = firmica_jades::JadesExtendedOptions {
        commitments: vec![CommitmentType::proof_of_origin()],
        ..firmica_jades::JadesExtendedOptions::default()
    };
    let jades_ext = firmica_jades::sign_with_extended_options(
        &mut signer,
        JSON_DOC,
        alg,
        &firmica_jades::JadesOptions::default(),
        &jades_ext_opts,
        SystemTime::now(),
        firmica_jades::JadesSerializationKind::FlattenedJson,
    )
    .unwrap();
    record_simple(
        "ext-jades-commitments",
        "ext-jades-commitments.json",
        jades_ext.as_bytes(),
        "JAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let jades_sigd_uri = firmica_jades::sign_detached_uri(
        &mut signer,
        &[firmica_jades::JadesDetachedDocument {
            uri: "original.bin",
            bytes: BINARY_DOC,
            content_type: Some("application/octet-stream"),
        }],
        alg,
        &firmica_jades::JadesOptions::default(),
        &firmica_jades::JadesExtendedOptions::default(),
        SystemTime::now(),
        true,
        firmica_jades::JadesSerializationKind::FlattenedJson,
    )
    .unwrap();
    let jades_sigd_uri_path = run_dir.join("ext-jades-sigd-uri.json");
    fs::write(&jades_sigd_uri_path, jades_sigd_uri.as_bytes()).unwrap();
    let jades_sigd_uri_line = format!(
        "ext-jades-sigd-uri\tJAdES_BASELINE_B\t0\tfalse\t{}\t{}\t\t\t1",
        jades_sigd_uri_path.display(),
        detached_bin_path.display(),
    );

    let jades_with_er = embed_evidence_record(
        &jades_blt,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        9303,
        |req| pki.issue_rfc3161_reply(req),
    )
    .unwrap();
    let jades_er_checks = verify_embedded_evidence_records(&jades_with_er, None).unwrap();
    assert_eq!(jades_er_checks.len(), 1);
    assert_eq!(jades_er_checks[0].status, Integrity::Valid);
    // EU DSS 6.5.2 does not yet implement JAdES embedded ERS (`JAdESTimestampSource.isEvidenceRecord` returns false),
    // so DSS sees the signature + sigTst (1 timestamp) while Firmica verifies both sigTst and the embedded ERS above.
    record_simple(
        "jades-embedded-ers",
        "jades-embedded-ers.json",
        &jades_with_er,
        "JAdES_BASELINE_LT",
        1,
        false,
        None,
        "TOTAL_PASSED",
        1,
    );

    // ASiC-S & ASiC-E standalone timestamp containers
    let asics_ts_req =
        firmica_cades::build_timestamp_request(DigestAlgorithm::Sha256, BINARY_DOC, 9304).unwrap();
    let asics_ts_tok = firmica_cades::extract_verified_timestamp_token(
        &pki.issue_rfc3161_reply(&asics_ts_req).unwrap(),
        BINARY_DOC,
        9304,
    )
    .unwrap();
    let asics_ts_container = firmica_asic::create_asic_s_timestamp(
        firmica_asic::AsicPayload {
            name: "payload.bin",
            bytes: BINARY_DOC,
            mime_type: Some("application/octet-stream"),
        },
        &asics_ts_tok,
    )
    .unwrap();
    record_simple(
        "ext-asics-standalone-ts",
        "ext-asics-standalone-ts.asics",
        &asics_ts_container,
        "ASIC_TIMESTAMP_CONTAINER",
        1,
        false,
        None,
        "",
        0,
    );

    let asice_ts_container = firmica_asic::create_asic_e_timestamp(
        &[
            firmica_asic::AsicPayload {
                name: "doc1.bin",
                bytes: BINARY_DOC,
                mime_type: Some("application/octet-stream"),
            },
            firmica_asic::AsicPayload {
                name: "doc2.json",
                bytes: JSON_DOC,
                mime_type: Some("application/json"),
            },
        ],
        DigestAlgorithm::Sha256,
        |manifest_bytes| {
            let r = firmica_cades::build_timestamp_request(
                DigestAlgorithm::Sha256,
                manifest_bytes,
                9305,
            )
            .map_err(|_| ())?;
            let reply = pki.issue_rfc3161_reply(&r)?;
            firmica_cades::extract_verified_timestamp_token(&reply, manifest_bytes, 9305)
                .map_err(|_| ())
        },
    )
    .unwrap();
    record_simple(
        "ext-asice-standalone-ts",
        "ext-asice-standalone-ts.asice",
        &asice_ts_container,
        "ASIC_TIMESTAMP_CONTAINER",
        1,
        false,
        None,
        "",
        0,
    );

    // PAdES: Unicode TTF visible stamp, pre-existing AcroForm field, advanced layout (border/opacity/rotation), commitments + policy store, opt-in adbe.pkcs7.detached
    let ttf_bytes = [
        "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    .iter()
    .map(Path::new)
    .find(|p| p.exists())
    .map(|p| fs::read(p).unwrap());
    if let Some(ref font_bytes) = ttf_bytes {
        let pades_ttf = sign(
            "doc.pdf",
            PDF.to_vec(),
            &mut signer,
            alg,
            Format::Pades(PdfOptions {
                appearance: Some(Appearance {
                    placements: vec![SignaturePlacement {
                        page: 1,
                        rectangle: [40.0, 40.0, 280.0, 110.0],
                    }],
                    text: "Firmado por Firmica — España / Galiza / Ελληνικά / Кириллица".into(),
                    template: None,
                    drawing: Vec::new(),
                    rubric_image: None,
                    embedded_font: Some(EmbeddedFontData {
                        name: "LiberationSans".into(),
                        bytes: font_bytes.clone(),
                    }),
                    style: AppearanceStyle {
                        border: true,
                        opacity_percent: Some(85),
                        rotation: 15,
                        horizontal_align: TextHorizontalAlign::Center,
                        ..AppearanceStyle::default()
                    },
                }),
                commitments: vec![CommitmentType::proof_of_origin()],
                production_place: Some(SignatureProductionPlace {
                    city: Some("Vigo".into()),
                    state_or_province: None,
                    postal_code: None,
                    country_name: Some("ES".into()),
                }),
                policy_store: Some(PdfPolicyStore {
                    sp_doc_spec_oid: "1.2.3.4.99".into(),
                    sp_doc_spec_description: None,
                    policy_document: Some(b"PAdES policy store doc".to_vec()),
                    local_uri: None,
                }),
                ..PdfOptions::default()
            }),
        )
        .unwrap();
        record_simple(
            "ext-pades-unicode-ttf-props",
            "ext-pades-unicode-ttf-props.pdf",
            &pades_ttf,
            "PAdES_BASELINE_B",
            0,
            false,
            None,
            "",
            1,
        );
    }

    let pdf_with_field = firmica_pades::create_signature_field(
        PDF,
        &firmica_pades::NewSignatureFieldSpec {
            name: "PreExistingSig1".into(),
            page: 1,
            rectangle: [36.0, 120.0, 220.0, 180.0],
            field_lock: None,
        },
    )
    .unwrap();
    let pades_existing_field = sign(
        "doc.pdf",
        pdf_with_field,
        &mut signer,
        alg,
        Format::Pades(PdfOptions {
            signature_field: Some("PreExistingSig1".into()),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    record_simple(
        "ext-pades-existing-field",
        "ext-pades-existing-field.pdf",
        &pades_existing_field,
        "PAdES_BASELINE_B",
        0,
        false,
        None,
        "",
        1,
    );

    let pades_legacy_pkcs7 = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut rsa_key,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        Format::Pades(PdfOptions {
            legacy_adbe_pkcs7_detached: true,
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    record_simple(
        "ext-pades-legacy-pkcs7",
        "ext-pades-legacy-pkcs7.pdf",
        &pades_legacy_pkcs7,
        "PKCS7_B",
        0,
        false,
        None,
        "",
        1,
    );
    drop(record_simple);
    manifest_lines.push(jades_sigd_uri_line);

    // Wave 8 report suite sanity on a live LTA signature (all 4 DSS reports XML+JSON + ETSI XML+JSON)
    let lta_report = validate_document(&pades_blta, None, &etsi_policy);
    let dss_ctx = DssReportContext {
        document_name: Some("pades-lta.pdf".into()),
        policy_name: Some("EU DSS Interop Policy".into()),
        validation_time: Some(lta_report.validation_time),
        ..DssReportContext::default()
    };
    let r_opts = ReportExportOptions::default();
    for xml_rep in [
        lta_report.to_dss_diagnostic_xml(&dss_ctx, &r_opts).unwrap(),
        lta_report.to_dss_detailed_xml(&dss_ctx, &r_opts).unwrap(),
        lta_report.to_dss_simple_xml(&dss_ctx, &r_opts).unwrap(),
    ] {
        assert!(xml_rep.starts_with("<?xml"));
    }
    for json_rep in [
        lta_report
            .to_dss_diagnostic_json(&dss_ctx, &r_opts)
            .unwrap(),
        lta_report.to_dss_detailed_json(&dss_ctx, &r_opts).unwrap(),
        lta_report.to_dss_simple_json(&dss_ctx, &r_opts).unwrap(),
    ] {
        assert!(json_rep.trim_start().starts_with('{'));
    }
    let cert_rep = validate_certificate(
        &pem_to_der(&pki.signer_cert_pem),
        &[],
        std::slice::from_ref(&pki.crl_der),
        &[],
        &etsi_policy,
    );
    assert_eq!(cert_rep.indication, ValidationIndication::TotalPassed);

    assert!(
        manifest_lines.len() >= 120,
        "Expected >= 120 Direction-1 fixtures, got {}",
        manifest_lines.len()
    );

    let manifest_path = run_dir.join("manifest.tsv");
    fs::write(&manifest_path, manifest_lines.join("\n") + "\n").unwrap();

    let classpath = prepare_dss_classpath(&workspace_root);
    let output = Command::new("java")
        .arg("-cp")
        .arg(classpath)
        .arg("firmica.interop.DssInteropValidator")
        .arg(&ca_der_path)
        .arg(&manifest_path)
        .output()
        .expect("failed to execute Java for EU DSS interop validation");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "EU DSS 6.5.2 cross-validation failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// Direction 2 — Reverse Interop (**EU DSS 6.5.2 → Firmica**):
/// Official EU eSignature DSS 6.5.2 generates canonical CAdES, XAdES, PAdES, JAdES,
/// ASiC-S, and ASiC-E signatures (B-B/B-T/B-LT/B-LTA, 2nd LTA renewals, legacy -C/-X/-XL/-A,
/// Exclusive C14N with InclusiveNamespaces, clear-JSON etsiU, TTF-stamped & certified PAdES,
/// and multi-file ASiC-E), and Firmica verifies every single artifact end-to-end asserting
/// matching cryptographic validity, ETSI `ValidationIndication`, `ValidationSubIndication`,
/// and `BestSignatureTime` against EU DSS 6.5.2!
#[test]
#[ignore = "requires Java 17+, Maven (mvn), and OpenSSL CLI; validates EU DSS 6.5.2-generated signatures with Firmica"]
fn firmica_cross_validates_eu_dss_6_5_2_generated_signatures() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run_dir = workspace_root.join(".test-artifacts/dss-interop/reverse-run");
    if run_dir.exists() {
        fs::remove_dir_all(&run_dir).unwrap();
    }
    fs::create_dir_all(&run_dir).unwrap();

    let (pki, _ec_signer) = SyntheticPki::create(&run_dir.join("pki"));
    let (_rsa_signer, rsa_cert_pem, rsa_pkcs8_der) = pki.mint_signer(
        "dss_rsa",
        &["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    );

    let ca_der_path = run_dir.join("ca.der");
    let ec_cert_der_path = run_dir.join("ec.der");
    let ec_key_der_path = run_dir.join("ec.pk8");
    let rsa_cert_der_path = run_dir.join("rsa.der");
    let rsa_key_der_path = run_dir.join("rsa.pk8");
    let crl_der_path = run_dir.join("ca.crl");
    fs::write(&ca_der_path, &pki.ca_cert_der).unwrap();
    fs::write(&ec_cert_der_path, pem_to_der(&pki.signer_cert_pem)).unwrap();
    fs::write(&ec_key_der_path, &pki.signer_pkcs8_der).unwrap();
    fs::write(&rsa_cert_der_path, pem_to_der(&rsa_cert_pem)).unwrap();
    fs::write(&rsa_key_der_path, &rsa_pkcs8_der).unwrap();
    fs::write(&crl_der_path, &pki.crl_der).unwrap();

    // Sample documents for DSS 6.5.2 to sign
    fs::write(run_dir.join("input.pdf"), PDF).unwrap();
    fs::write(run_dir.join("input.bin"), BINARY_DOC).unwrap();
    fs::write(
        run_dir.join("input2.bin"),
        b"Second file inside multi-file ASiC-E from EU DSS 6.5.2",
    )
    .unwrap();
    fs::write(run_dir.join("input.xml"), XML_DOC).unwrap();
    fs::write(run_dir.join("input.json"), JSON_DOC).unwrap();

    if let Some(sys_ttf) = [
        "/usr/share/fonts/liberation-sans-fonts/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]
    .iter()
    .map(Path::new)
    .find(|p| p.exists())
    {
        fs::copy(sys_ttf, run_dir.join("font.ttf")).unwrap();
    }

    let classpath = prepare_dss_classpath(&workspace_root);
    let output = Command::new("java")
        .arg("-cp")
        .arg(classpath)
        .arg("firmica.interop.DssInteropGenerator")
        .arg(&run_dir)
        .arg(&ca_der_path)
        .arg(&ec_cert_der_path)
        .arg(&ec_key_der_path)
        .arg(&rsa_cert_der_path)
        .arg(&rsa_key_der_path)
        .arg(&crl_der_path)
        .arg(&pki.tsa_conf)
        .arg(&pki.tsa_cert_pem)
        .arg(&pki.tsa_key_pem)
        .arg(&pki.ca_cert_pem)
        .output()
        .expect("failed to execute Java for EU DSS 6.5.2 signature generation");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    println!("{stdout}");
    assert!(
        output.status.success(),
        "EU DSS 6.5.2 reverse-interop generator failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let manifest_text = fs::read_to_string(run_dir.join("dss-generated-manifest.tsv")).unwrap();
    let shared_policy_xml = fs::read(run_dir.join("shared-policy.xml"))
        .expect("DssInteropGenerator should export official EU DSS 6.5.2 policy/constraint.xml");
    let parsed_xml_policy = firmica_validation::parse_validation_policy_xml(&shared_policy_xml)
        .expect("Firmica should parse official EU DSS 6.5.2 constraint.xml cleanly");
    assert!(
        parsed_xml_policy
            .name
            .as_deref()
            .is_some_and(|n| !n.is_empty()),
        "Official EU DSS 6.5.2 constraint.xml should have a policy name"
    );
    let mut etsi_policy = parsed_xml_policy.policy;
    etsi_policy.validation_time = SystemTime::now() + Duration::from_secs(60);
    etsi_policy.trust_anchors = vec![TrustAnchor::from_der(pki.ca_cert_der.clone()).unwrap()];

    let mut verified_count = 0usize;
    let mut failures = Vec::new();
    for line in manifest_text.lines() {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 9, "unexpected reverse manifest row: {line}");
        let label = cols[0];
        let artifact_path = Path::new(cols[1]);
        let detached_path = cols[2];
        let dss_format = cols[3];
        let dss_ind = cols[4];
        let dss_sub = cols[5];
        let dss_bst_epoch: u64 = cols[6].parse().unwrap_or(0);
        let dss_combined = if dss_sub.is_empty() {
            dss_ind.to_owned()
        } else {
            format!("{dss_ind}/{dss_sub}")
        };

        let bytes = fs::read(artifact_path).unwrap();
        let original = if detached_path.is_empty() {
            None
        } else {
            Some(fs::read(detached_path).unwrap())
        };

        // 1. Cryptographic integrity check in Firmica
        match verify(&bytes, original.as_deref()) {
            Verification::Signatures(sigs)
                if !sigs.is_empty() && sigs.iter().all(|s| s.check.status == Integrity::Valid) => {}
            other => {
                failures.push(format!(
                    "[{label}] ({dss_format}) Firmica verify() failed: {other:?}"
                ));
                continue;
            }
        }

        // 2. Full ETSI EN 319 102-1 validation agreement with EU DSS 6.5.2
        let rep = validate_document(&bytes, original.as_deref(), &etsi_policy);
        if rep.signatures.is_empty() {
            failures.push(format!(
                "[{label}] ({dss_format}) Firmica validate_document returned 0 signatures"
            ));
            continue;
        }
        let sig = &rep.signatures[0];
        let firmica_combined = match sig.sub_indication {
            Some(sub) => format!("{}/{}", sig.indication.dss_code(), sub.dss_code()),
            None => sig.indication.dss_code().to_owned(),
        };

        if firmica_combined != dss_combined {
            failures.push(format!(
                "[{label}] ({dss_format}) indication mismatch: DSS={dss_combined} vs Firmica={firmica_combined} (errors={:?})",
                sig.errors
            ));
            continue;
        }

        // 3. When a trusted timestamp POE established BestSignatureTime in DSS, verify Firmica agrees within ±5s
        if dss_combined == "TOTAL_PASSED" && dss_bst_epoch > 0 {
            let firmica_bst_epoch = sig
                .best_signature_time
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let diff = firmica_bst_epoch.abs_diff(dss_bst_epoch);
            if diff > 5 {
                failures.push(format!(
                    "[{label}] BestSignatureTime drift: DSS={dss_bst_epoch} vs Firmica={firmica_bst_epoch} (diff={diff}s)"
                ));
                continue;
            }
        }

        println!(
            "REVERSE PASS [{label}] dssFormat={dss_format} indication={firmica_combined} poes={}",
            sig.poes.len()
        );
        verified_count += 1;
    }

    println!(
        "Reverse EU DSS 6.5.2 -> Firmica summary: {verified_count} passed, {} failed",
        failures.len()
    );
    assert!(
        failures.is_empty(),
        "Reverse interop failures:\n{}",
        failures.join("\n")
    );
    assert!(
        verified_count >= 35,
        "Expected >= 35 reverse-interop fixtures, got {verified_count}"
    );
}

#[cfg(all(feature = "cbades", feature = "eaa"))]
fn build_valid_srgb_icc_profile() -> Vec<u8> {
    // Minimal spec-compliant ICC v2.1.0 sRGB RGB Display profile (9 required tags per ICC.1)
    // so both Firmica's PDF/A auditor and EU DSS 6.5.2 / veraPDF accept it cleanly.
    let mut header = vec![0u8; 128];
    header[8..12].copy_from_slice(&0x0210_0000u32.to_be_bytes()); // v2.1.0
    header[12..16].copy_from_slice(b"mntr"); // Display device class
    header[16..20].copy_from_slice(b"RGB "); // Data color space
    header[20..24].copy_from_slice(b"XYZ "); // PCS
                                             // Creation date: 2026-01-01 00:00:00
    header[24..26].copy_from_slice(&2026u16.to_be_bytes());
    header[26..28].copy_from_slice(&1u16.to_be_bytes());
    header[28..30].copy_from_slice(&1u16.to_be_bytes());
    header[36..40].copy_from_slice(b"acsp"); // Profile file signature
                                             // PCS illuminant D50 (0.9642, 1.0000, 0.8249)
    header[68..72].copy_from_slice(&0x0000_F6D6u32.to_be_bytes());
    header[72..76].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    header[76..80].copy_from_slice(&0x0000_D32Du32.to_be_bytes());

    let mut desc_data = Vec::new();
    desc_data.extend_from_slice(b"desc");
    desc_data.extend_from_slice(&0u32.to_be_bytes());
    let ascii = b"sRGB\0";
    desc_data.extend_from_slice(&(ascii.len() as u32).to_be_bytes());
    desc_data.extend_from_slice(ascii);
    // Unicode language code (4) + count (4) + ScriptCode code (2) + count (1) + 67 bytes
    desc_data.extend_from_slice(&[0u8; 78]);

    let mut cprt_data = Vec::new();
    cprt_data.extend_from_slice(b"text");
    cprt_data.extend_from_slice(&0u32.to_be_bytes());
    cprt_data.extend_from_slice(b"Public Domain\0");

    let make_xyz = |x: u32, y: u32, z: u32| -> Vec<u8> {
        let mut v = Vec::with_capacity(20);
        v.extend_from_slice(b"XYZ ");
        v.extend_from_slice(&0u32.to_be_bytes());
        v.extend_from_slice(&x.to_be_bytes());
        v.extend_from_slice(&y.to_be_bytes());
        v.extend_from_slice(&z.to_be_bytes());
        v
    };
    let wtpt_data = make_xyz(0x0000_F6D6, 0x0001_0000, 0x0000_D32D);
    let rxyz_data = make_xyz(0x0000_6FA2, 0x0000_38F5, 0x0000_0390);
    let gxyz_data = make_xyz(0x0000_6299, 0x0000_B785, 0x0000_18DA);
    let bxyz_data = make_xyz(0x0000_24A0, 0x0000_0F84, 0x0000_B6CF);

    let mut trc_data = Vec::new();
    trc_data.extend_from_slice(b"curv");
    trc_data.extend_from_slice(&0u32.to_be_bytes());
    trc_data.extend_from_slice(&1u32.to_be_bytes());
    trc_data.extend_from_slice(&0x0233u16.to_be_bytes()); // gamma 2.2 (u8Fixed8Number)

    // Tag table: 9 tags -> 4 + 9 * 12 = 112 bytes, tag data starts at offset 128 + 112 = 240.
    let mut data_section = Vec::new();
    let base_offset = 128 + 4 + 9 * 12;
    let mut append_tag_data = |payload: &[u8]| -> (u32, u32) {
        while data_section.len() % 4 != 0 {
            data_section.push(0);
        }
        let off = (base_offset + data_section.len()) as u32;
        data_section.extend_from_slice(payload);
        (off, payload.len() as u32)
    };

    let (desc_off, desc_len) = append_tag_data(&desc_data);
    let (cprt_off, cprt_len) = append_tag_data(&cprt_data);
    let (wtpt_off, wtpt_len) = append_tag_data(&wtpt_data);
    let (rxyz_off, rxyz_len) = append_tag_data(&rxyz_data);
    let (gxyz_off, gxyz_len) = append_tag_data(&gxyz_data);
    let (bxyz_off, bxyz_len) = append_tag_data(&bxyz_data);
    let (trc_off, trc_len) = append_tag_data(&trc_data);
    while data_section.len() % 4 != 0 {
        data_section.push(0);
    }

    let tags: [([u8; 4], u32, u32); 9] = [
        (*b"desc", desc_off, desc_len),
        (*b"cprt", cprt_off, cprt_len),
        (*b"wtpt", wtpt_off, wtpt_len),
        (*b"rXYZ", rxyz_off, rxyz_len),
        (*b"gXYZ", gxyz_off, gxyz_len),
        (*b"bXYZ", bxyz_off, bxyz_len),
        (*b"rTRC", trc_off, trc_len),
        (*b"gTRC", trc_off, trc_len),
        (*b"bTRC", trc_off, trc_len),
    ];

    let total_len = (base_offset + data_section.len()) as u32;
    header[0..4].copy_from_slice(&total_len.to_be_bytes());

    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&header);
    out.extend_from_slice(&(tags.len() as u32).to_be_bytes());
    for (sig, off, len) in tags {
        out.extend_from_slice(&sig);
        out.extend_from_slice(&off.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
    }
    out.extend_from_slice(&data_section);
    out
}

#[cfg(all(feature = "cbades", feature = "eaa"))]
fn build_verapdf_compliant_pdfa(part: u8, conformance: &str, pdf_version: &str) -> Vec<u8> {
    use lopdf::{dictionary, Document, Object, Stream};
    let mut doc = Document::with_version(pdf_version);
    if part == 1 {
        doc.reference_table.cross_reference_type = lopdf::xref::XrefType::CrossReferenceTable;
    }

    let pages_id = doc.new_object_id();
    let content_id = doc.add_object(Stream::new(dictionary! {}, Vec::new()));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Resources" => dictionary! {},
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
        }),
    );

    let xmp = format!(
        "<?xpacket begin=\"\u{FEFF}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n\
         <rdf:Description rdf:about=\"\" xmlns:pdfaid=\"http://www.aiim.org/pdfa/ns/id/\">\n\
         <pdfaid:part>{part}</pdfaid:part>\n\
         <pdfaid:conformance>{conformance}</pdfaid:conformance>\n\
         </rdf:Description>\n\
         </rdf:RDF>\n\
         </x:xmpmeta>\n\
         <?xpacket end=\"w\"?>"
    );
    let metadata_id = doc.add_object(Stream::new(
        dictionary! {
            "Type" => "Metadata",
            "Subtype" => "XML",
        },
        xmp.into_bytes(),
    ));

    let icc_bytes = build_valid_srgb_icc_profile();
    let icc_id = doc.add_object(Stream::new(dictionary! { "N" => 3 }, icc_bytes));
    let output_intent_id = doc.add_object(dictionary! {
        "Type" => "OutputIntent",
        "S" => "GTS_PDFA1",
        "OutputConditionIdentifier" => Object::string_literal("sRGB"),
        "DestOutputProfile" => icc_id,
    });

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
        "Metadata" => metadata_id,
        "OutputIntents" => vec![output_intent_id.into()],
    });
    doc.trailer.set("Root", catalog_id);
    let doc_id = b"0123456789ABCDEF".to_vec();
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::String(doc_id.clone(), lopdf::StringFormat::Hexadecimal),
            Object::String(doc_id, lopdf::StringFormat::Hexadecimal),
        ]),
    );

    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    // Ensure ISO 19005 §6.1.2 4-byte binary comment immediately follows %PDF-x.y header.
    let expected_hdr = format!("%PDF-{pdf_version}\n");
    if out.starts_with(expected_hdr.as_bytes())
        && !out[expected_hdr.len()..].starts_with(&[b'%', 0xE2, 0xE3, 0xCF, 0xD3])
    {
        // Re-save after inserting binary comment isn't safe for xref offsets unless offsets shift,
        // so construct via lopdf::Document::save_modern or shift xref offsets cleanly.
        let mut patched = Vec::with_capacity(out.len() + 6);
        patched.extend_from_slice(expected_hdr.as_bytes());
        patched.extend_from_slice(&[b'%', 0xE2, 0xE3, 0xCF, 0xD3, b'\n']);
        patched.extend_from_slice(&out[expected_hdr.len()..]);
        // Re-load and save? No, lopdf strips comments on save. Instead, shift xref offsets by +6!
        if part == 1 {
            out = shift_classic_xref_offsets(&patched, 6);
        }
    }
    out
}

#[cfg(all(feature = "cbades", feature = "eaa"))]
fn shift_classic_xref_offsets(pdf: &[u8], delta: usize) -> Vec<u8> {
    let text = String::from_utf8_lossy(pdf);
    let Some(xref_pos) = text.rfind("\nxref\n") else {
        return pdf.to_vec();
    };
    let xref_start = xref_pos + 1;
    let Some(trailer_rel) = text[xref_start..].find("\ntrailer") else {
        return pdf.to_vec();
    };
    let trailer_start = xref_start + trailer_rel;
    let mut rebuilt = Vec::with_capacity(pdf.len() + 32);
    rebuilt.extend_from_slice(&pdf[..xref_start]);
    rebuilt.extend_from_slice(b"xref\n");
    for line in text[xref_start + 5..trailer_start].lines() {
        let bytes = line.as_bytes();
        if bytes.len() >= 18 && bytes[10] == b' ' && bytes[16] == b' ' && bytes[17] == b'n' {
            if let Ok(off) = line[..10].parse::<usize>() {
                rebuilt
                    .extend_from_slice(format!("{:010}{}\n", off + delta, &line[10..]).as_bytes());
                continue;
            }
        }
        rebuilt.extend_from_slice(line.as_bytes());
        rebuilt.push(b'\n');
    }
    let trailer_tail = &text[trailer_start + 1..];
    if let Some(sx_rel) = trailer_tail.find("startxref\n") {
        rebuilt.extend_from_slice(&trailer_tail.as_bytes()[..sx_rel]);
        rebuilt.extend_from_slice(format!("startxref\n{xref_start}\n%%EOF\n").as_bytes());
        rebuilt
    } else {
        pdf.to_vec()
    }
}

#[cfg(all(feature = "cbades", feature = "eaa"))]
fn sign_compact_jws_for_lote(
    signer: &mut SoftwareKey,
    alg: SignatureAlgorithm,
    payload_bytes: &[u8],
) -> String {
    use base64::{
        engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
        Engine,
    };
    use firmica_engine::SigningKey;
    let id = signer.identity();
    let mut x5c = vec![B64_STD.encode(&id.certificate_der)];
    for extra in &id.additional_certificates {
        x5c.push(B64_STD.encode(extra));
    }
    let iat = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header = serde_json::json!({
        "alg": "ES256",
        "typ": "jose+json",
        "cty": "application/json",
        "iat": iat,
        "x5c": x5c,
        "x5t#S256": B64_URL.encode(firmica_signing::certificate_fingerprint(&id.certificate_der)),
    });
    let prot_b64 = B64_URL.encode(serde_json::to_vec(&header).unwrap());
    let pay_b64 = B64_URL.encode(payload_bytes);
    let signing_input = format!("{prot_b64}.{pay_b64}");
    let input_kind =
        firmica_engine::SigningCapability::preferred_input(signer.capabilities(), alg).unwrap();
    let raw_sig = input_kind
        .sign_message(signer, alg, signing_input.as_bytes())
        .unwrap();
    let fixed_sig =
        firmica_engine::cbades::cose::encode_cose_signature(alg, &raw_sig.value).unwrap();
    format!("{signing_input}.{}", B64_URL.encode(fixed_sig))
}

#[cfg(all(feature = "cbades", feature = "eaa"))]
#[test]
#[ignore = "requires Java 17+, Maven (mvn), and OpenSSL CLI; bidirectional eIDAS 2.0 + veraPDF PDF/A interop with official EU DSS 6.5.2"]
fn bidirectional_eu_dss_6_5_2_eidas2_and_pdfa_interop() {
    use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
    use firmica_engine::{
        audit_pdfa, audit_pdfa_against,
        cbades::{
            add_archive_timestamp, add_signature_timestamp, add_validation_data,
            archive_timestamp_input, sign_sign1, CbadesOptions, CbadesValidationData,
        },
        eaa::{
            create_cwt_status_list, create_jwt_status_list, issue_mdoc_issuer_signed, issue_sd_jwt,
            verify_mdoc, verify_sd_jwt, verify_status_list, MdocIssueOptions, MdocValidityInfo,
            SdJwtIssueOptions, SdJwtStatusReference, TokenStatusValue,
        },
        parse_verified_lote, sign_tls_certificate_binding, PdfAFlavor,
    };
    use std::collections::BTreeMap;

    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let run_dir = workspace_root.join(".test-artifacts/dss-interop/eidas2");
    if run_dir.exists() {
        fs::remove_dir_all(&run_dir).unwrap();
    }
    fs::create_dir_all(&run_dir).unwrap();

    let (pki, mut signer) = SyntheticPki::create(&run_dir.join("pki"));
    let ca_der_path = run_dir.join("ca.der");
    let ec_cert_der = pem_to_der(&pki.signer_cert_pem);
    let ec_cert_path = run_dir.join("ec_signer.der");
    let ec_key_path = run_dir.join("ec_signer.pk8.der");
    let crl_path = run_dir.join("ca.crl");
    let bin_path = run_dir.join("input.bin");
    fs::write(&ca_der_path, &pki.ca_cert_der).unwrap();
    fs::write(&ec_cert_path, &ec_cert_der).unwrap();
    fs::write(&ec_key_path, &pki.signer_pkcs8_der).unwrap();
    fs::write(&crl_path, &pki.crl_der).unwrap();
    fs::write(&bin_path, BINARY_DOC).unwrap();

    let alg = SignatureAlgorithm::EcdsaP256Sha256;
    let now = SystemTime::now();
    let mut manifest: Vec<String> = Vec::new();

    // ── A. Firmica -> EU DSS 6.5.2: CB-AdES B-B (attached & detached), B-T, B-LT, B-LTA ──
    let cb_b = sign_sign1(&mut signer, BINARY_DOC, alg, &CbadesOptions::default(), now).unwrap();
    assert_firmica_valid(&cb_b, None, "firmica-cbades-b-att");
    let cb_b_path = run_dir.join("firmica-cbades-b-att.cbor");
    fs::write(&cb_b_path, &cb_b).unwrap();
    manifest.push(format!(
        "CBADES\tfirmica-cbades-b-att\t{}\tCB_AdES_BASELINE_B\t",
        cb_b_path.display()
    ));

    let cb_b_det = sign_sign1(
        &mut signer,
        BINARY_DOC,
        alg,
        &CbadesOptions {
            detached: true,
            ..Default::default()
        },
        now,
    )
    .unwrap();
    assert_firmica_valid(&cb_b_det, Some(BINARY_DOC), "firmica-cbades-b-det");
    let cb_b_det_path = run_dir.join("firmica-cbades-b-det.cbor");
    fs::write(&cb_b_det_path, &cb_b_det).unwrap();
    manifest.push(format!(
        "CBADES\tfirmica-cbades-b-det\t{}\tCB_AdES_BASELINE_B\t{}",
        cb_b_det_path.display(),
        bin_path.display()
    ));

    // Upgrade to B-T, B-LT, B-LTA using local OpenSSL RFC 3161 TSA
    let extract_sig = |cbor: &[u8]| -> Vec<u8> {
        match firmica_engine::cbades::cose::decode_cbor_bounded(cbor).unwrap() {
            ciborium::Value::Tag(18, inner) => {
                inner.into_array().unwrap()[3].clone().into_bytes().unwrap()
            }
            _ => panic!("expected Tag 18 COSE_Sign1"),
        }
    };
    let issue_tst_token = |data: &[u8]| -> Vec<u8> {
        let req =
            firmica_cades::build_timestamp_request(DigestAlgorithm::Sha256, data, 777).unwrap();
        let resp = pki.issue_rfc3161_reply(&req).unwrap();
        firmica_cades::extract_verified_timestamp_token(&resp, data, 777).unwrap()
    };

    let sig_tst = issue_tst_token(&extract_sig(&cb_b));
    let cb_t = add_signature_timestamp(&cb_b, &sig_tst).unwrap();
    assert_firmica_valid(&cb_t, None, "firmica-cbades-t-att");
    let cb_t_path = run_dir.join("firmica-cbades-t-att.cbor");
    fs::write(&cb_t_path, &cb_t).unwrap();
    manifest.push(format!(
        "CBADES\tfirmica-cbades-t-att\t{}\tCB_AdES_BASELINE_T\t",
        cb_t_path.display()
    ));

    let cb_lt = add_validation_data(
        &cb_t,
        &CbadesValidationData {
            certificates_der: vec![pki.ca_cert_der.clone(), pem_to_der(&pki.tsa_cert_pem)],
            crls_der: vec![pki.crl_der.clone()],
            ocsps_der: Vec::new(),
        },
    )
    .unwrap();
    assert_firmica_valid(&cb_lt, None, "firmica-cbades-lt-att");
    let cb_lt_path = run_dir.join("firmica-cbades-lt-att.cbor");
    fs::write(&cb_lt_path, &cb_lt).unwrap();
    manifest.push(format!(
        "CBADES\tfirmica-cbades-lt-att\t{}\tCB_AdES_BASELINE_LT\t",
        cb_lt_path.display()
    ));

    let arc_in = archive_timestamp_input(&cb_lt, None).unwrap();
    let arc_tst = issue_tst_token(&arc_in);
    let cb_lta = add_archive_timestamp(&cb_lt, None, &arc_tst).unwrap();
    assert_firmica_valid(&cb_lta, None, "firmica-cbades-lta-att");
    let cb_lta_path = run_dir.join("firmica-cbades-lta-att.cbor");
    fs::write(&cb_lta_path, &cb_lta).unwrap();
    manifest.push(format!(
        "CBADES\tfirmica-cbades-lta-att\t{}\tCB_AdES_BASELINE_LTA\t",
        cb_lta_path.display()
    ));

    // ── B. Firmica -> EU DSS 6.5.2: SD-JWT VC (`dc+sd-jwt`) ──
    let sd_jwt = issue_sd_jwt(
        &mut signer,
        alg,
        &SdJwtIssueOptions {
            typ: "dc+sd-jwt".into(),
            vct: "urn:eu.europa.ec.eudi:pid:1".into(),
            issuer: "https://issuer.firmica.example".into(),
            subject: Some("did:example:ana".into()),
            issued_at: now - Duration::from_secs(60),
            expires_at: Some(now + Duration::from_secs(86_400)),
            sd_alg: DigestAlgorithm::Sha256,
            plain_claims: serde_json::Map::new(),
            selective_claims: vec![
                (
                    "given_name".into(),
                    serde_json::json!("Ana"),
                    "salt-given-name-01".into(),
                ),
                (
                    "family_name".into(),
                    serde_json::json!("Lopez"),
                    "salt-family-name-02".into(),
                ),
            ],
            holder_jwk: None,
            status_reference: Some(SdJwtStatusReference {
                uri: "https://status.firmica.example/list.jwt".into(),
                index: 0,
            }),
            decoy_count: 1,
        },
    )
    .unwrap();
    assert!(verify_sd_jwt(&sd_jwt, None, None, None).is_ok());
    let sd_jwt_path = run_dir.join("firmica-pid.sdjwt");
    fs::write(&sd_jwt_path, sd_jwt.as_bytes()).unwrap();
    manifest.push(format!(
        "SD_JWT\tfirmica-sd-jwt-vc\t{}\t\t",
        sd_jwt_path.display()
    ));

    // ── C. Firmica -> EU DSS 6.5.2: ISO/IEC 18013-5 mdoc (IssuerSigned & DeviceResponse + DeviceSigned) ──
    let mut mdoc_ns = BTreeMap::new();
    mdoc_ns.insert(
        "eu.europa.ec.eudi.pid.1".into(),
        vec![
            (
                "given_name".into(),
                ciborium::Value::Text("Ana".into()),
                vec![0x11; 16],
            ),
            (
                "family_name".into(),
                ciborium::Value::Text("Lopez".into()),
                vec![0x22; 16],
            ),
        ],
    );
    let signer_x509 = openssl::x509::X509::from_der(&ec_cert_der).unwrap();
    let signer_ec = signer_x509.public_key().unwrap().ec_key().unwrap();
    let mut bn_ctx = openssl::bn::BigNumContext::new().unwrap();
    let mut x_bn = openssl::bn::BigNum::new().unwrap();
    let mut y_bn = openssl::bn::BigNum::new().unwrap();
    signer_ec
        .public_key()
        .affine_coordinates(signer_ec.group(), &mut x_bn, &mut y_bn, &mut bn_ctx)
        .unwrap();
    let device_cose_key = ciborium::Value::Map(vec![
        (
            firmica_engine::cbades::cose::cbor_int(1),
            firmica_engine::cbades::cose::cbor_int(2),
        ),
        (
            firmica_engine::cbades::cose::cbor_int(-1),
            firmica_engine::cbades::cose::cbor_int(1),
        ),
        (
            firmica_engine::cbades::cose::cbor_int(-2),
            ciborium::Value::Bytes(x_bn.to_vec_padded(32).unwrap()),
        ),
        (
            firmica_engine::cbades::cose::cbor_int(-3),
            ciborium::Value::Bytes(y_bn.to_vec_padded(32).unwrap()),
        ),
    ]);
    let mdoc_opts = MdocIssueOptions {
        doc_type: "eu.europa.ec.eudi.pid.1".into(),
        digest_algorithm: DigestAlgorithm::Sha256,
        validity_info: MdocValidityInfo {
            signed: "2026-01-01T00:00:00Z".into(),
            valid_from: "2026-01-01T00:00:00Z".into(),
            valid_until: "2030-01-01T00:00:00Z".into(),
            expected_update: None,
        },
        namespaces: mdoc_ns,
        device_key_cose: Some(device_cose_key),
        status_reference: None,
    };
    let mdoc_issuer_signed = issue_mdoc_issuer_signed(&mut signer, alg, &mdoc_opts).unwrap();
    assert_eq!(
        verify_mdoc(&mdoc_issuer_signed, None, None).unwrap().len(),
        1
    );
    let mdoc_is_path = run_dir.join("firmica-issuer-signed.mdoc.cbor");
    fs::write(&mdoc_is_path, &mdoc_issuer_signed).unwrap();
    manifest.push(format!(
        "MDOC_ISSUER_SIGNED\tfirmica-mdoc-issuer-signed\t{}\t\t",
        mdoc_is_path.display()
    ));

    // Full ISO/IEC 18013-5 DeviceResponse presentation with DeviceSigned + SessionTranscript.
    let transcript_val = ciborium::Value::Array(vec![
        ciborium::Value::Null,
        ciborium::Value::Null,
        ciborium::Value::Text("firmica-dss-interop-handover".into()),
    ]);
    let transcript_cbor = firmica_engine::cbades::cose::encode_cbor(&transcript_val).unwrap();
    let empty_dev_ns = ciborium::Value::Tag(
        24,
        Box::new(ciborium::Value::Bytes(
            firmica_engine::cbades::cose::encode_cbor(&ciborium::Value::Map(Vec::new())).unwrap(),
        )),
    );
    let dev_auth_struct = ciborium::Value::Array(vec![
        ciborium::Value::Text("DeviceAuthentication".into()),
        transcript_val,
        ciborium::Value::Text("eu.europa.ec.eudi.pid.1".into()),
        empty_dev_ns.clone(),
    ]);
    let dev_auth_tagged = firmica_engine::cbades::cose::encode_cbor(&ciborium::Value::Tag(
        24,
        Box::new(ciborium::Value::Bytes(
            firmica_engine::cbades::cose::encode_cbor(&dev_auth_struct).unwrap(),
        )),
    ))
    .unwrap();
    let dev_prot = firmica_engine::cbades::cose::encode_cbor(&ciborium::Value::Map(vec![(
        firmica_engine::cbades::cose::cbor_int(firmica_engine::cbades::cose::HDR_ALG),
        firmica_engine::cbades::cose::cbor_int(firmica_engine::cbades::cose::ALG_ES256),
    )]))
    .unwrap();
    let dev_sig_struct =
        firmica_engine::cbades::cose::build_sig_structure_sign1(&dev_prot, &[], &dev_auth_tagged)
            .unwrap();
    let dev_sig_bytes =
        firmica_engine::cbades::cose::sign_cose_input(&mut signer, alg, &dev_sig_struct).unwrap();
    let dev_cose_untagged = ciborium::Value::Array(vec![
        ciborium::Value::Bytes(dev_prot),
        ciborium::Value::Map(Vec::new()),
        ciborium::Value::Null,
        ciborium::Value::Bytes(dev_sig_bytes),
    ]);
    let device_signed = ciborium::Value::Map(vec![
        (ciborium::Value::Text("nameSpaces".into()), empty_dev_ns),
        (
            ciborium::Value::Text("deviceAuth".into()),
            ciborium::Value::Map(vec![(
                ciborium::Value::Text("deviceSignature".into()),
                dev_cose_untagged,
            )]),
        ),
    ]);
    let issuer_signed_val =
        firmica_engine::cbades::cose::decode_cbor_bounded(&mdoc_issuer_signed).unwrap();
    let mdoc_doc_val = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("docType".into()),
            ciborium::Value::Text("eu.europa.ec.eudi.pid.1".into()),
        ),
        (
            ciborium::Value::Text("issuerSigned".into()),
            issuer_signed_val,
        ),
        (ciborium::Value::Text("deviceSigned".into()), device_signed),
    ]);
    let mdoc_dev_resp = firmica_engine::cbades::cose::encode_cbor(&ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("version".into()),
            ciborium::Value::Text("1.0".into()),
        ),
        (
            ciborium::Value::Text("documents".into()),
            ciborium::Value::Array(vec![mdoc_doc_val]),
        ),
        (
            ciborium::Value::Text("status".into()),
            firmica_engine::cbades::cose::cbor_int(0),
        ),
    ]))
    .unwrap();
    let verified_dr = verify_mdoc(&mdoc_dev_resp, Some(&transcript_cbor), None).unwrap();
    assert_eq!(verified_dr.len(), 1);
    assert_eq!(verified_dr[0].device_signed_verified, Some(true));
    let mdoc_dr_path = run_dir.join("firmica-device-response.mdoc.cbor");
    let mdoc_transcript_path = run_dir.join("firmica-session-transcript.cbor");
    fs::write(&mdoc_dr_path, &mdoc_dev_resp).unwrap();
    fs::write(&mdoc_transcript_path, &transcript_cbor).unwrap();
    manifest.push(format!(
        "MDOC_DEVICE_RESPONSE\tfirmica-mdoc-device-response\t{}\t{}\t",
        mdoc_dr_path.display(),
        mdoc_transcript_path.display()
    ));

    // ── D. Firmica -> EU DSS 6.5.2: JWT & CWT Token Status Lists ──
    let statuses = [
        TokenStatusValue::Valid,
        TokenStatusValue::Invalid,
        TokenStatusValue::Suspended,
        TokenStatusValue::Valid,
    ];
    let jwt_sl = create_jwt_status_list(
        &mut signer,
        alg,
        "https://status.firmica.example/list.jwt",
        &statuses,
        2,
        now - Duration::from_secs(60),
        Some(now + Duration::from_secs(86_400)),
        Some(3600),
    )
    .unwrap();
    assert_eq!(
        verify_status_list(jwt_sl.as_bytes(), None)
            .unwrap()
            .status_at(2),
        Some(TokenStatusValue::Suspended)
    );
    let jwt_sl_path = run_dir.join("firmica-status-list.jwt");
    fs::write(&jwt_sl_path, jwt_sl.as_bytes()).unwrap();
    manifest.push(format!(
        "JWT_STATUS_LIST\tfirmica-jwt-status-list\t{}\t\t",
        jwt_sl_path.display()
    ));

    let cwt_sl = create_cwt_status_list(
        &mut signer,
        alg,
        "https://status.firmica.example/list.cwt",
        &statuses,
        2,
        now - Duration::from_secs(60),
        Some(now + Duration::from_secs(86_400)),
        Some(3600),
    )
    .unwrap();
    assert_eq!(
        verify_status_list(&cwt_sl, None).unwrap().status_at(1),
        Some(TokenStatusValue::Invalid)
    );
    let cwt_sl_path = run_dir.join("firmica-status-list.cwt");
    fs::write(&cwt_sl_path, &cwt_sl).unwrap();
    manifest.push(format!(
        "CWT_STATUS_LIST\tfirmica-cwt-status-list\t{}\t\t",
        cwt_sl_path.display()
    ));

    // ── E. Firmica -> EU DSS 6.5.2: Signed JSON LoTE & Signed XML LoTE ──
    let cert_b64 = B64_STD.encode(&ec_cert_der);
    let json_lote_payload = serde_json::json!({
        "LoTE": {
            "ListAndSchemeInformation": {
                "LoTEVersionIdentifier": 1,
                "LoTESequenceNumber": 42,
                "LoTEType": "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList",
                "SchemeOperatorName": [{"lang": "en", "value": "Firmica Synthetic LoTE Operator"}],
                "SchemeName": [{"lang": "en", "value": "Synthetic ES PID Providers"}],
                "SchemeTerritory": "ES",
                "ListIssueDateTime": "2026-01-01T00:00:00Z",
                "NextUpdate": "2030-01-01T00:00:00Z"
            },
            "TrustedEntitiesList": [{
                "TrustedEntityInformation": {
                    "TEName": [{"lang": "en", "value": "Synthetic ES PID Issuer"}]
                },
                "TrustedEntityServices": [{
                    "ServiceInformation": {
                        "ServiceName": [{"lang": "en", "value": "PID Issuance Service"}],
                        "ServiceTypeIdentifier": "http://uri.etsi.org/19602/SvcType/PID/Issuance",
                        "ServiceStatus": "http://uri.etsi.org/19602/SvcStatus/notified",
                        "StatusStartingTime": "2026-01-01T00:00:00Z",
                        "ServiceDigitalIdentity": {
                            "X509Certificates": [{"val": cert_b64}]
                        }
                    }
                }]
            }]
        }
    });
    let signed_json_lote = sign_compact_jws_for_lote(
        &mut signer,
        alg,
        &serde_json::to_vec(&json_lote_payload).unwrap(),
    );
    let lote_anchors = vec![TrustAnchor::from_der(ec_cert_der.clone()).unwrap()];
    let parsed_json_lote = parse_verified_lote(signed_json_lote.as_bytes(), &lote_anchors, now)
        .expect("Firmica should verify its own signed JSON LoTE");
    assert_eq!(parsed_json_lote.sequence_number, Some(42));
    let json_lote_path = run_dir.join("firmica-lote.jws");
    fs::write(&json_lote_path, signed_json_lote.as_bytes()).unwrap();
    manifest.push(format!(
        "JSON_LOTE\tfirmica-json-lote\t{}\t{}\t",
        json_lote_path.display(),
        ec_cert_path.display()
    ));

    let xml_lote_unsigned = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <ListOfTrustedEntities xmlns=\"http://uri.etsi.org/019602/v1#\" LOTETag=\"http://uri.etsi.org/19602/LOTETag\">\n\
           <ListAndSchemeInformation>\n\
             <LoTEVersionIdentifier>1</LoTEVersionIdentifier>\n\
             <LoTESequenceNumber>42</LoTESequenceNumber>\n\
             <LoTEType>http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList</LoTEType>\n\
             <SchemeOperatorName><Name xml:lang=\"en\">Firmica Synthetic LoTE Operator</Name></SchemeOperatorName>\n\
             <SchemeOperatorAddress>\n\
               <PostalAddresses><PostalAddress xml:lang=\"en\"><StreetAddress>Calle Mayor 1</StreetAddress><Locality>Madrid</Locality><CountryName>ES</CountryName></PostalAddress></PostalAddresses>\n\
               <ElectronicAddress><URI xml:lang=\"en\">mailto:ops@firmica.example</URI></ElectronicAddress>\n\
             </SchemeOperatorAddress>\n\
             <SchemeName><Name xml:lang=\"en\">Synthetic ES PID Providers</Name></SchemeName>\n\
             <SchemeInformationURI><URI xml:lang=\"en\">https://lote.firmica.example/info</URI></SchemeInformationURI>\n\
             <StatusDeterminationApproach>http://uri.etsi.org/19602/StatusDetn/EUappropriate</StatusDeterminationApproach>\n\
             <SchemeTerritory>ES</SchemeTerritory>\n\
             <ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>\n\
             <NextUpdate><dateTime>2030-01-01T00:00:00Z</dateTime></NextUpdate>\n\
           </ListAndSchemeInformation>\n\
           <TrustedEntitiesList>\n\
             <TrustedEntity>\n\
               <TrustedEntityInformation>\n\
                 <TEName><Name xml:lang=\"en\">Synthetic ES PID Issuer</Name></TEName>\n\
               </TrustedEntityInformation>\n\
               <TrustedEntityServices>\n\
                 <TrustedEntityService>\n\
                   <ServiceInformation>\n\
                     <ServiceName><Name xml:lang=\"en\">PID Issuance Service</Name></ServiceName>\n\
                     <ServiceDigitalIdentity><X509Certificate>{cert_b64}</X509Certificate></ServiceDigitalIdentity>\n\
                     <ServiceTypeIdentifier>http://uri.etsi.org/19602/SvcType/PID/Issuance</ServiceTypeIdentifier>\n\
                     <ServiceStatus>http://uri.etsi.org/19602/SvcStatus/notified</ServiceStatus>\n\
                     <StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime>\n\
                   </ServiceInformation>\n\
                 </TrustedEntityService>\n\
               </TrustedEntityServices>\n\
             </TrustedEntity>\n\
           </TrustedEntitiesList>\n\
         </ListOfTrustedEntities>"
    );
    let signed_xml_lote = sign(
        "lote.xml",
        xml_lote_unsigned.into_bytes(),
        &mut signer,
        alg,
        Format::xades(XmlMode::Enveloped),
    )
    .unwrap();
    let parsed_xml_lote = parse_verified_lote(&signed_xml_lote, &lote_anchors, now)
        .expect("Firmica should verify its own signed XML LoTE");
    assert_eq!(parsed_xml_lote.sequence_number, Some(42));
    let xml_lote_path = run_dir.join("firmica-lote.xml");
    fs::write(&xml_lote_path, &signed_xml_lote).unwrap();
    manifest.push(format!(
        "XML_LOTE\tfirmica-xml-lote\t{}\t{}\t",
        xml_lote_path.display(),
        ec_cert_path.display()
    ));

    // ── F. Firmica -> EU DSS 6.5.2: 2-QWAC TLS-Certificate-Binding-v1 (`QWACValidator`) ──
    let binding_jws = sign_tls_certificate_binding(
        &mut signer,
        alg,
        &[ec_cert_der.as_slice()],
        DigestAlgorithm::Sha256,
        now - Duration::from_secs(60),
        now + Duration::from_secs(86_400),
        None,
    )
    .unwrap();
    let binding_path = run_dir.join("firmica-tls-binding.jws");
    fs::write(&binding_path, binding_jws.as_bytes()).unwrap();
    manifest.push(format!(
        "QWAC_2_BINDING\tfirmica-qwac2-tls-binding\t{}\t{}\thttps://qwac.firmica.example",
        binding_path.display(),
        ec_cert_path.display()
    ));

    // ── G. Firmica <-> EU DSS 6.5.2 `dss-pdfa` (veraPDF) PDF/A conformance cross-check ──
    let pdfa_1b = build_verapdf_compliant_pdfa(1, "B", "1.4");
    let firmica_1b = audit_pdfa(&pdfa_1b).unwrap();
    assert!(
        firmica_1b.compliant,
        "Firmica PDF/A auditor expected compliant 1b: {:?}",
        firmica_1b.findings
    );
    assert_eq!(firmica_1b.target_flavor, Some(PdfAFlavor::PdfA1b));
    let pdfa_1b_path = run_dir.join("firmica-pdfa-1b.pdf");
    fs::write(&pdfa_1b_path, &pdfa_1b).unwrap();
    manifest.push(format!(
        "PDFA\tfirmica-pdfa-1b\t{}\ttrue\t1b",
        pdfa_1b_path.display()
    ));

    let pdfa_2b = build_verapdf_compliant_pdfa(2, "B", "1.7");
    let firmica_2b = audit_pdfa(&pdfa_2b).unwrap();
    assert!(
        firmica_2b.compliant,
        "Firmica PDF/A auditor expected compliant 2b: {:?}",
        firmica_2b.findings
    );
    let pdfa_2b_path = run_dir.join("firmica-pdfa-2b.pdf");
    fs::write(&pdfa_2b_path, &pdfa_2b).unwrap();
    manifest.push(format!(
        "PDFA\tfirmica-pdfa-2b\t{}\ttrue\t2b",
        pdfa_2b_path.display()
    ));

    // PAdES-signed PDF/A-2b must remain compliant under BOTH Firmica AND veraPDF!
    let pdfa_2b_signed = sign(
        "pdfa2b.pdf",
        pdfa_2b,
        &mut signer,
        alg,
        Format::Pades(PdfOptions::default()),
    )
    .unwrap();
    let firmica_2b_signed = audit_pdfa(&pdfa_2b_signed).unwrap();
    assert!(
        firmica_2b_signed.compliant,
        "Firmica PDF/A auditor expected PAdES-signed PDF/A-2b to remain compliant: {:?}",
        firmica_2b_signed.findings
    );
    let pdfa_2b_signed_path = run_dir.join("firmica-pdfa-2b-signed.pdf");
    fs::write(&pdfa_2b_signed_path, &pdfa_2b_signed).unwrap();
    manifest.push(format!(
        "PDFA\tfirmica-pdfa-2b-pades-signed\t{}\ttrue\t2b",
        pdfa_2b_signed_path.display()
    ));

    // Non-PDF/A fixture must fail under BOTH Firmica AND veraPDF!
    let firmica_non_pdfa = audit_pdfa_against(PDF, PdfAFlavor::PdfA2b).unwrap();
    assert!(!firmica_non_pdfa.compliant);
    let non_pdfa_path = run_dir.join("firmica-non-pdfa.pdf");
    fs::write(&non_pdfa_path, PDF).unwrap();
    manifest.push(format!(
        "PDFA\tfirmica-non-pdfa\t{}\tfalse\t",
        non_pdfa_path.display()
    ));

    let manifest_path = run_dir.join("eidas2-validate-manifest.tsv");
    fs::write(&manifest_path, manifest.join("\n") + "\n").unwrap();

    // ── Run Mode 1: Firmica -> EU DSS 6.5.2 ──
    let classpath = prepare_dss_classpath(&workspace_root);
    let val_out = Command::new("java")
        .arg("-cp")
        .arg(&classpath)
        .arg("firmica.interop.DssEidas2Interop")
        .arg("validate")
        .arg(&ca_der_path)
        .arg(&manifest_path)
        .output()
        .expect("failed to execute DssEidas2Interop validate");
    let val_stdout = String::from_utf8_lossy(&val_out.stdout);
    let val_stderr = String::from_utf8_lossy(&val_out.stderr);
    println!("{val_stdout}");
    assert!(
        val_out.status.success(),
        "EU DSS 6.5.2 eIDAS 2.0 & PDF/A forward validation failed!\nstdout:\n{val_stdout}\nstderr:\n{val_stderr}"
    );

    // ── Run Mode 2: EU DSS 6.5.2 -> Firmica reverse generation ──
    let gen_dir = run_dir.join("dss-generated");
    fs::create_dir_all(&gen_dir).unwrap();
    fs::write(gen_dir.join("input.bin"), BINARY_DOC).unwrap();

    let gen_out = Command::new("java")
        .arg("-cp")
        .arg(&classpath)
        .arg("firmica.interop.DssEidas2Interop")
        .arg("generate")
        .arg(&gen_dir)
        .arg(&ca_der_path)
        .arg(&ec_cert_path)
        .arg(&ec_key_path)
        .arg(&crl_path)
        .arg(&pki.tsa_conf)
        .arg(&pki.tsa_cert_pem)
        .arg(&pki.tsa_key_pem)
        .arg(&pki.ca_cert_pem)
        .output()
        .expect("failed to execute DssEidas2Interop generate");
    let gen_stdout = String::from_utf8_lossy(&gen_out.stdout);
    let gen_stderr = String::from_utf8_lossy(&gen_out.stderr);
    println!("{gen_stdout}");
    assert!(
        gen_out.status.success(),
        "EU DSS 6.5.2 eIDAS 2.0 reverse generation failed!\nstdout:\n{gen_stdout}\nstderr:\n{gen_stderr}"
    );

    // Cross-verify official EU DSS 6.5.2 eIDAS 2.0 XML policy files in Firmica!
    let qwac_policy_xml = fs::read(gen_dir.join("dss-qwac-constraint.xml")).unwrap();
    let parsed_qwac_pol = firmica_validation::parse_validation_policy_xml(&qwac_policy_xml)
        .expect("Firmica should parse official EU DSS 6.5.2 qwac-constraint.xml");
    assert!(parsed_qwac_pol.name.is_some());

    let eaa_policy_xml = fs::read(gen_dir.join("dss-eaa-constraint.xml")).unwrap();
    let parsed_eaa_pol = firmica_validation::parse_validation_policy_xml(&eaa_policy_xml)
        .expect("Firmica should parse official EU DSS 6.5.2 eaa-constraint.xml");
    assert!(parsed_eaa_pol.name.is_some());

    let etsi_policy = EtsiValidationPolicy {
        validation_time: SystemTime::now() + Duration::from_secs(60),
        trust_anchors: vec![TrustAnchor::from_der(pki.ca_cert_der.clone()).unwrap()],
        ..EtsiValidationPolicy::default()
    };

    let gen_manifest = fs::read_to_string(gen_dir.join("eidas2-generated-manifest.tsv")).unwrap();
    let mut reverse_passed = 0usize;
    for line in gen_manifest.lines() {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        let kind = cols[0];
        let label = cols[1];
        let path = Path::new(cols[2]);
        let detached = cols[3];
        let dss_format = cols[4];
        let dss_ind = cols[5];
        let dss_sub = cols[6];
        let dss_combined = if dss_sub.is_empty() {
            dss_ind.to_owned()
        } else {
            format!("{dss_ind}/{dss_sub}")
        };
        let bytes = fs::read(path).unwrap();

        match kind {
            "CBADES" => {
                let orig = if detached.is_empty() {
                    None
                } else {
                    Some(fs::read(detached).unwrap())
                };
                assert_firmica_valid(&bytes, orig.as_deref(), label);
                let rep = validate_document(&bytes, orig.as_deref(), &etsi_policy);
                assert!(
                    !rep.signatures.is_empty(),
                    "[{label}] Firmica validate_document returned 0 signatures"
                );
                let sig = &rep.signatures[0];
                let firmica_combined = match sig.sub_indication {
                    Some(sub) => format!("{}/{}", sig.indication.dss_code(), sub.dss_code()),
                    None => sig.indication.dss_code().to_owned(),
                };
                assert_eq!(
                    firmica_combined, dss_combined,
                    "[{label}] ({dss_format}) CB-AdES indication mismatch: DSS={dss_combined} vs Firmica={firmica_combined} ({:?})",
                    sig.errors
                );
                println!("REVERSE PASS [{label}] format={dss_format} ind={firmica_combined}");
                reverse_passed += 1;
            }
            "SD_JWT" => {
                let text = String::from_utf8(bytes).unwrap();
                let verified = verify_sd_jwt(&text, None, None, None)
                    .unwrap_or_else(|e| panic!("[{label}] Firmica verify_sd_jwt failed: {e:?}"));
                assert_eq!(
                    verified
                        .disclosed_claims
                        .get("given_name")
                        .and_then(|v| v.as_str()),
                    Some("Elena")
                );
                assert_eq!(
                    verified
                        .disclosed_claims
                        .get("family_name")
                        .and_then(|v| v.as_str()),
                    Some("Vazquez")
                );
                println!("REVERSE PASS [{label}] SD-JWT VC claims verified");
                reverse_passed += 1;
            }
            "MDOC" => {
                let docs = verify_mdoc(&bytes, None, None)
                    .unwrap_or_else(|e| panic!("[{label}] Firmica verify_mdoc failed: {e:?}"));
                assert_eq!(docs.len(), 1);
                assert_eq!(docs[0].doc_type, "eu.europa.ec.eudi.pid.1");
                assert!(docs[0]
                    .attributes
                    .iter()
                    .any(|a| a.element_identifier == "given_name"));
                println!("REVERSE PASS [{label}] ISO 18013-5 mdoc verified");
                reverse_passed += 1;
            }
            other => panic!("unexpected reverse eIDAS 2.0 kind: {other}"),
        }
    }
    assert!(
        reverse_passed >= 7,
        "Expected >= 7 reverse eIDAS 2.0 fixtures, got {reverse_passed}"
    );
    println!(
        "Reverse EU DSS 6.5.2 -> Firmica eIDAS 2.0 summary: {reverse_passed} passed, 0 failed"
    );
}
