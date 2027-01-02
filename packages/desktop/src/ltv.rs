//! Opt-in trust evaluation (CA / eIDAS TSL + OCSP/CRL) and LTV (B-LT / B-LTA)
//! upgrade orchestration for desktop verification and CLI workflows.
//!
//! Delegates to the shared pure-Rust orchestrator in [`firmica_net::ltv`].
//! Never performs unsolicited network requests: online OCSP, CRL, AIA, or TSA
//! exchanges run only when explicitly authorized by the caller.

use firmica_core::verification::{
    DocumentValidationReport, EtsiValidationPolicy, TrustAnchor, TrustAnchorPool,
    TrustedListSummary, Verification,
};
use firmica_net::{ltv as net_ltv, NetClient};
use firmica_signing::DigestAlgorithm;
use firmica_transport::ProxyConfig;

pub use firmica_engine::ltv::{collect_revocation_urls, load_trust_anchors};
pub use firmica_net::ltv::OnlineLtvError as LtvError;

/// Load trust anchors AND any full ETSI TS 119 612 `TrustedListSummary`
/// (preserving `ServiceHistory` and `Qualifications`) from PEM/DER certificates
/// or an EU eIDAS Trusted List XML file.
pub fn load_trust_anchors_and_tsls(
    raw: &[u8],
) -> Result<(Vec<TrustAnchor>, Vec<TrustedListSummary>), LtvError> {
    net_ltv::load_trust_anchors_and_tsls(raw)
}

/// Opt-in bounded AIA `caIssuers` intermediate certificate fetcher (max 4 hops, SSRF-hardened).
pub async fn fetch_aia_intermediates(
    seed_certs_der: &[Vec<u8>],
    proxy: Option<ProxyConfig>,
) -> Vec<Vec<u8>> {
    let Ok(client) = NetClient::for_proxy(proxy) else {
        return Vec::new();
    };
    client.fetch_aia_intermediates(seed_certs_der).await
}

/// Run trust-chain, ETSI EN 319 102-1 / TS 119 172-4 validation, eIDAS TSL
/// qualification, optional external Evidence Records, and optional consent-gated online
/// OCSP/CRL + AIA fetches on `document_bytes` under an explicit [`EtsiValidationPolicy`].
#[allow(clippy::too_many_arguments)]
pub async fn check_document_trust_with_policy_and_er(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    external_evidence_records: &[&[u8]],
    trust_anchors: Vec<TrustAnchor>,
    etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    fetch_aia: bool,
    proxy: Option<ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let opts = net_ltv::TrustCheckOptions {
        original_bytes: original_bytes.as_deref(),
        external_evidence_records,
        trust_anchors: trust_anchors.into(),
        etsi_policy: std::borrow::Cow::Owned(etsi_policy),
        fetch_online_revocation,
        fetch_aia,
        ..Default::default()
    };
    if !fetch_online_revocation && !fetch_aia {
        return net_ltv::check_document_trust_offline(&document_bytes, opts);
    }
    match NetClient::for_proxy(proxy) {
        Ok(client) => client.check_document_trust(&document_bytes, opts).await,
        // Never silently bypass a configured proxy or panic; fall back to pure offline evaluation.
        Err(_) => net_ltv::check_document_trust_offline(&document_bytes, opts),
    }
}

/// Upgrade a signed PAdES, CAdES, XAdES, ASiC-S/E, JAdES, or CB-AdES document to
/// **B-LT** (and **B-LTA** when an authorized HTTPS `tsa_url` is supplied) by
/// embedding certificates, optional consent-gated OCSP/CRL responses, and an
/// optional archive/document RFC 3161 timestamp.
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_document_ltv(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    fetch_online_revocation: bool,
    tsa_url: Option<String>,
    tsa_digest: DigestAlgorithm,
    proxy: Option<ProxyConfig>,
) -> Result<Vec<u8>, LtvError> {
    let client = NetClient::for_proxy(proxy).map_err(|_| LtvError::NetworkFailed)?;
    let pool: TrustAnchorPool = trust_anchors.into();
    upgrade_document_ltv_with_client(
        &client,
        &document_bytes,
        original_bytes.as_deref(),
        &pool,
        fetch_online_revocation,
        tsa_url.as_deref(),
        tsa_digest,
    )
    .await
}

/// Shared-client variant of [`upgrade_document_ltv`] for batch signing workflows,
/// reusing a single pooled [`NetClient`] (including its `RevocationCache`) and
/// pre-indexed [`TrustAnchorPool`] across documents.
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_document_ltv_with_client(
    client: &NetClient,
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    trust_anchors: &TrustAnchorPool,
    fetch_online_revocation: bool,
    tsa_url: Option<&str>,
    tsa_digest: DigestAlgorithm,
) -> Result<Vec<u8>, LtvError> {
    client
        .upgrade_document_ltv(
            document_bytes,
            net_ltv::LtvUpgradeOptions {
                original_bytes,
                trust_anchors: trust_anchors.clone(),
                fetch_online_revocation,
                tsa_url,
                tsa_digest,
                pdf_password: None,
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_core::signing::SigningReview;
    use firmica_core::verification::{verify, SignatureFormat};
    use firmica_signing::{
        format::{
            AsicContainerKind, AsicSignatureFormat, ContentMode, Format, JadesSerialization,
            PdfOptions, XmlMode,
        },
        verification::Integrity,
        CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability,
        SigningError, SigningInput, SigningKey,
    };
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        sign::Signer,
        x509::{
            extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
            X509Builder, X509NameBuilder, X509,
        },
    };

    struct SyntheticP256Key {
        pkey: PKey<Private>,
        identity: CertificateIdentity,
        caps: Vec<SigningCapability>,
        ca_der: Vec<u8>,
    }

    impl SyntheticP256Key {
        fn generate() -> Self {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            let ca_pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let mut ca_name = X509NameBuilder::new().unwrap();
            ca_name
                .append_entry_by_nid(Nid::COMMONNAME, "Test CA")
                .unwrap();
            let ca_name = ca_name.build();
            let mut ca = X509Builder::new().unwrap();
            ca.set_version(2).unwrap();
            ca.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            ca.set_subject_name(&ca_name).unwrap();
            ca.set_issuer_name(&ca_name).unwrap();
            ca.set_pubkey(&ca_pkey).unwrap();
            ca.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            ca.set_not_after(&Asn1Time::days_from_now(365).unwrap())
                .unwrap();
            ca.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            ca.append_extension(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            let ski = SubjectKeyIdentifier::new()
                .build(&ca.x509v3_context(None, None))
                .unwrap();
            ca.append_extension(ski).unwrap();
            ca.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
            let ca_cert: X509 = ca.build();
            let ca_der = ca_cert.to_der().unwrap();

            let leaf_pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
            let mut leaf_name = X509NameBuilder::new().unwrap();
            leaf_name
                .append_entry_by_nid(Nid::COMMONNAME, "Test Signer")
                .unwrap();
            let leaf_name = leaf_name.build();
            let mut leaf = X509Builder::new().unwrap();
            leaf.set_version(2).unwrap();
            leaf.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            leaf.set_subject_name(&leaf_name).unwrap();
            leaf.set_issuer_name(ca_cert.subject_name()).unwrap();
            leaf.set_pubkey(&leaf_pkey).unwrap();
            leaf.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            leaf.set_not_after(&Asn1Time::days_from_now(365).unwrap())
                .unwrap();
            leaf.append_extension(BasicConstraints::new().critical().build().unwrap())
                .unwrap();
            leaf.append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .non_repudiation()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            leaf.append_extension(
                ExtendedKeyUsage::new()
                    .other("1.3.6.1.5.5.7.3.36")
                    .build()
                    .unwrap(),
            )
            .unwrap();
            leaf.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
            let leaf_der = leaf.build().to_der().unwrap();

            Self {
                pkey: leaf_pkey,
                identity: CertificateIdentity {
                    certificate_der: leaf_der,
                    additional_certificates: vec![ca_der.clone()],
                },
                caps: vec![SigningCapability {
                    algorithm: SignatureAlgorithm::EcdsaP256Sha256,
                    input: InputKind::Message,
                }],
                ca_der,
            }
        }
    }

    impl SigningKey for SyntheticP256Key {
        fn identity(&self) -> &CertificateIdentity {
            &self.identity
        }
        fn capabilities(&self) -> &[SigningCapability] {
            &self.caps
        }
        fn sign(
            &mut self,
            algorithm: SignatureAlgorithm,
            input: SigningInput<'_>,
        ) -> Result<Signature, SigningError> {
            assert_eq!(algorithm, SignatureAlgorithm::EcdsaP256Sha256);
            let SigningInput::Message(msg) = input else {
                return Err(SigningError::UnsupportedOperation);
            };
            let mut signer = Signer::new(MessageDigest::sha256(), &self.pkey)
                .map_err(|_| SigningError::BackendFailure)?;
            signer
                .update(msg)
                .map_err(|_| SigningError::BackendFailure)?;
            let sig = signer
                .sign_to_vec()
                .map_err(|_| SigningError::BackendFailure)?;
            Ok(Signature {
                algorithm,
                value: sig,
            })
        }
    }

    #[test]
    fn load_trust_anchors_handles_der_pem_and_tsl_and_rejects_garbage() {
        let der = include_bytes!("../../../tests/fixtures/certificates/document-signer.der");
        assert_eq!(load_trust_anchors(der).unwrap().len(), 1);

        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der)
        );
        assert_eq!(load_trust_anchors(pem.as_bytes()).unwrap().len(), 1);

        assert!(load_trust_anchors(b"not a cert").is_err());
    }

    #[test]
    fn signing_review_signs_and_verifies_asic_and_jades_formats() {
        let mut key = SyntheticP256Key::generate();
        let payload = b"hello firmica asic and jades";
        let cases = [
            (
                Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades),
                SignatureFormat::AsicS,
            ),
            (
                Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Xades),
                SignatureFormat::AsicS,
            ),
            (
                Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
                SignatureFormat::AsicE,
            ),
            (
                Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades),
                SignatureFormat::AsicE,
            ),
            (
                Format::jades(JadesSerialization::FlattenedJson),
                SignatureFormat::Jades,
            ),
            (
                Format::jades(JadesSerialization::Compact),
                SignatureFormat::Jades,
            ),
        ];

        for (format, expected_fmt) in cases {
            let signed = SigningReview::prepare(
                "sample.txt".into(),
                payload.to_vec(),
                key.identity(),
                key.capabilities(),
                SignatureAlgorithm::EcdsaP256Sha256,
                format,
            )
            .unwrap()
            .approve()
            .sign(&mut key)
            .unwrap();

            let Verification::Signatures(sigs) = verify(&signed, None) else {
                panic!("expected valid verification for {expected_fmt:?}");
            };
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].format, expected_fmt);
            assert_eq!(sigs[0].check.status, Integrity::Valid);
        }
    }

    #[tokio::test]
    async fn offline_ltv_upgrade_and_trust_check_round_trip() {
        let mut key = SyntheticP256Key::generate();
        let pdf = include_bytes!("../../../tests/fixtures/documents/document.pdf");
        let anchor = TrustAnchor::from_der(key.ca_der.clone()).unwrap();

        let pades_signed = SigningReview::prepare(
            "document.pdf".into(),
            pdf.to_vec(),
            key.identity(),
            key.capabilities(),
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::Pades(PdfOptions::default()),
        )
        .unwrap()
        .approve()
        .sign(&mut key)
        .unwrap();

        // Offline trust check resolves leaf -> synthetic CA as Trusted.
        let (checked, _) = check_document_trust_with_policy_and_er(
            pades_signed.clone(),
            None,
            &[],
            vec![anchor.clone()],
            EtsiValidationPolicy::default(),
            false,
            false,
            None,
        )
        .await;
        let Verification::Signatures(sigs) = checked else {
            panic!("expected signatures");
        };
        assert_eq!(sigs[0].check.status, Integrity::Valid);
        let chain = sigs[0]
            .trust
            .chain
            .as_ref()
            .expect("chain evaluation present");
        assert!(matches!(
            chain,
            firmica_validation::ChainStatus::Trusted { .. }
        ));

        // Offline B-LT upgrades embed certificates and re-verify cleanly.
        let pades_ltv = upgrade_document_ltv(
            pades_signed,
            None,
            vec![anchor.clone()],
            false,
            None,
            DigestAlgorithm::Sha256,
            None,
        )
        .await
        .unwrap();
        assert!(pades_ltv.windows(4).any(|w| w == b"/DSS"));
        assert!(matches!(
            verify(&pades_ltv, None),
            Verification::Signatures(ref s) if s[0].check.status == Integrity::Valid
        ));

        let cades_signed = SigningReview::prepare(
            "doc.bin".into(),
            b"cades payload".to_vec(),
            key.identity(),
            key.capabilities(),
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::cades(ContentMode::Attached),
        )
        .unwrap()
        .approve()
        .sign(&mut key)
        .unwrap();
        let cades_ltv = upgrade_document_ltv(
            cades_signed,
            None,
            vec![anchor.clone()],
            false,
            None,
            DigestAlgorithm::Sha256,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            verify(&cades_ltv, None),
            Verification::Signatures(ref s) if s[0].check.status == Integrity::Valid
        ));

        let xades_signed = SigningReview::prepare(
            "doc.xml".into(),
            b"<doc/>".to_vec(),
            key.identity(),
            key.capabilities(),
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::xades(XmlMode::Enveloped),
        )
        .unwrap()
        .approve()
        .sign(&mut key)
        .unwrap();
        let xades_ltv = upgrade_document_ltv(
            xades_signed,
            None,
            vec![anchor],
            false,
            None,
            DigestAlgorithm::Sha256,
            None,
        )
        .await
        .unwrap();
        assert!(std::str::from_utf8(&xades_ltv)
            .unwrap()
            .contains("CertificateValues"));
        assert!(matches!(
            verify(&xades_ltv, None),
            Verification::Signatures(ref s) if s[0].check.status == Integrity::Valid
        ));
    }

    #[tokio::test]
    async fn offline_trust_check_skips_network_even_with_proxy_configured() {
        let mut key = SyntheticP256Key::generate();
        let anchor = TrustAnchor::from_der(key.ca_der.clone()).unwrap();
        let signed = SigningReview::prepare(
            "doc.bin".into(),
            b"offline trust check payload".to_vec(),
            key.identity(),
            key.capabilities(),
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::cades(ContentMode::Attached),
        )
        .unwrap()
        .approve()
        .sign(&mut key)
        .unwrap();

        let proxy = ProxyConfig::new("http://127.0.0.1:1", Vec::new()).unwrap();
        let (checked, report) = check_document_trust_with_policy_and_er(
            signed,
            None,
            &[],
            vec![anchor],
            EtsiValidationPolicy::default(),
            false,
            false,
            Some(proxy),
        )
        .await;
        let Verification::Signatures(sigs) = checked else {
            panic!("expected signatures");
        };
        assert_eq!(sigs[0].check.status, Integrity::Valid);
        assert!(matches!(
            sigs[0].trust.chain.as_ref(),
            Some(firmica_validation::ChainStatus::Trusted { .. })
        ));
        assert_eq!(report.signatures.len(), 1);
    }
}
