//! Opt-in trust evaluation (CA / eIDAS TSL + OCSP/CRL) and LTV (B-LT / B-LTA)
//! upgrade orchestration for desktop verification and CLI workflows.
//!
//! Never performs unsolicited network requests: online OCSP, CRL, or TSA
//! exchanges run only when explicitly authorized by the caller.

use firmica_cades::CadesValidationData;
use firmica_core::verification::{
    parse_trusted_list, verify, verify_with_trust, DocumentSignature, SignatureFormat, TrustAnchor,
    TrustVerificationOptions, Verification,
};
use firmica_pades::ValidationData as PadesValidationData;
use firmica_signing::{verification::Integrity, DigestAlgorithm};
use firmica_transport::{
    revocation::{fetch_crl_with_proxy, fetch_ocsp_with_proxy, validate_revocation_url},
    tsa::{request_timestamp_with_proxy, validate_tsa_url},
    ProxyConfig,
};
use firmica_validation::{
    build_ocsp_request, build_ocsp_request_sha1, verify_certificate_chain, verify_crl,
    verify_ocsp_response, RevocationStatus,
};
use firmica_xades::XadesValidationData;
use std::time::SystemTime;

/// Failure during opt-in trust checking or LTV upgrade.
#[derive(Debug, thiserror::Error)]
pub enum LtvError {
    /// Trust anchor or TSL XML file could not be parsed.
    #[error("invalid trust anchor or Trusted List file")]
    InvalidAnchors,
    /// Document has no valid signature eligible for LTV upgrade.
    #[error("no valid signature eligible for LTV upgrade")]
    NoEligibleSignature,
    /// Format does not support LTV embedding.
    #[error("LTV upgrade is supported for PAdES, CAdES, and XAdES only")]
    UnsupportedFormat,
    /// Outbound OCSP/CRL/TSA fetch failed.
    #[error("revocation or timestamp network request failed")]
    NetworkFailed,
    /// Embedding LTV validation data or archive timestamp failed.
    #[error("failed to embed LTV validation data")]
    EncodingFailed,
}

/// Load [`TrustAnchor`]s from a local ETSI TS 119 612 TSL XML file, a PEM
/// certificate bundle, or a single DER X.509 certificate.
pub fn load_trust_anchors(bytes: &[u8]) -> Result<Vec<TrustAnchor>, LtvError> {
    let trimmed = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let start = trimmed.trim_ascii_start();
    if start.starts_with(b"<") {
        let summary = parse_trusted_list(bytes).map_err(|_| LtvError::InvalidAnchors)?;
        if summary.anchors.is_empty() {
            return Err(LtvError::InvalidAnchors);
        }
        return Ok(summary.anchors);
    }
    if start.starts_with(b"-----BEGIN") {
        let anchors = TrustAnchor::from_pem_bundle(bytes);
        if anchors.is_empty() {
            return Err(LtvError::InvalidAnchors);
        }
        return Ok(anchors);
    }
    let anchor = TrustAnchor::from_der(bytes.to_vec()).ok_or(LtvError::InvalidAnchors)?;
    Ok(vec![anchor])
}

/// Collect unique outbound HTTP(S) OCSP and CRL URLs advertised by valid
/// signatures in `signatures`. Used to show exact destinations before consent.
pub fn collect_revocation_urls(signatures: &[DocumentSignature]) -> (Vec<String>, Vec<String>) {
    let mut ocsp_urls = Vec::new();
    let mut crl_urls = Vec::new();
    for sig in signatures {
        if sig.check.status != Integrity::Valid {
            continue;
        }
        if let Some(cert) = &sig.certificate {
            for url in &cert.ocsp_urls {
                if !ocsp_urls.contains(url) {
                    ocsp_urls.push(url.clone());
                }
            }
            for url in &cert.crl_urls {
                if !crl_urls.contains(url) {
                    crl_urls.push(url.clone());
                }
            }
        }
    }
    (ocsp_urls, crl_urls)
}

/// Run trust-chain, eIDAS TSL, and optional consent-gated online OCSP/CRL
/// revocation checks on `document_bytes`.
pub async fn check_document_trust(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    fetch_online_revocation: bool,
    proxy: Option<ProxyConfig>,
) -> Verification {
    let now = SystemTime::now();
    let base = verify(&document_bytes, original_bytes.as_deref());
    let Verification::Signatures(ref sigs) = base else {
        return base;
    };

    let mut ocsp_responses_der = Vec::new();
    let mut crls_der = Vec::new();

    if fetch_online_revocation {
        for sig in sigs {
            if sig.check.status != Integrity::Valid {
                continue;
            }
            let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
                continue;
            };
            let chain = verify_certificate_chain(leaf_der, &[], &trust_anchors, now);
            let Some(issuer_der) = chain.issuer_der.as_deref() else {
                continue;
            };
            let Some(cert) = &sig.certificate else {
                continue;
            };
            let mut fetched_valid_ocsp = false;
            for url in &cert.ocsp_urls {
                let Ok(parsed_url) = validate_revocation_url(url) else {
                    continue;
                };
                // Try SHA-1 CertID first (widely required by Spanish/EU OCSP responders), then SHA-256.
                for req in [
                    build_ocsp_request_sha1(leaf_der, issuer_der).ok(),
                    build_ocsp_request(leaf_der, issuer_der, DigestAlgorithm::Sha256).ok(),
                ]
                .into_iter()
                .flatten()
                {
                    if let Ok(resp) = fetch_ocsp_with_proxy(&parsed_url, &req, proxy.as_ref()).await
                    {
                        if matches!(
                            verify_ocsp_response(&resp, leaf_der, issuer_der, now),
                            RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                        ) {
                            ocsp_responses_der.push(resp);
                            fetched_valid_ocsp = true;
                            break;
                        }
                    }
                }
                if fetched_valid_ocsp {
                    break;
                }
            }
            if !fetched_valid_ocsp {
                for url in &cert.crl_urls {
                    let Ok(parsed_url) = validate_revocation_url(url) else {
                        continue;
                    };
                    if let Ok(crl) = fetch_crl_with_proxy(&parsed_url, proxy.as_ref()).await {
                        if matches!(
                            verify_crl(&crl, leaf_der, issuer_der, now),
                            RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                        ) {
                            crls_der.push(crl);
                            break;
                        }
                    }
                }
            }
        }
    }

    let opts = TrustVerificationOptions {
        trust_anchors,
        extra_certificates_der: Vec::new(),
        ocsp_responses_der,
        crls_der,
        reference_time: now,
    };
    verify_with_trust(&document_bytes, original_bytes.as_deref(), &opts)
}

/// Upgrade a signed PAdES, CAdES, or XAdES document to **B-LT** (and **B-LTA**
/// when an authorized HTTPS `tsa_url` is supplied) by embedding certificates,
/// optional consent-gated OCSP/CRL responses, and an optional archive/document
/// RFC 3161 timestamp.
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
    let now = SystemTime::now();
    let base = verify(&document_bytes, original_bytes.as_deref());
    let Verification::Signatures(sigs) = base else {
        return Err(LtvError::NoEligibleSignature);
    };
    let valid_sigs: Vec<&DocumentSignature> = sigs
        .iter()
        .filter(|s| s.check.status == Integrity::Valid)
        .collect();
    if valid_sigs.is_empty() {
        return Err(LtvError::NoEligibleSignature);
    }
    let format = valid_sigs[0].format;
    if !matches!(
        format,
        SignatureFormat::Pades | SignatureFormat::Cades | SignatureFormat::Xades
    ) {
        return Err(LtvError::UnsupportedFormat);
    }

    let mut certificates: Vec<Vec<u8>> = Vec::new();
    let mut ocsps: Vec<Vec<u8>> = Vec::new();
    let mut crls: Vec<Vec<u8>> = Vec::new();

    for sig in &valid_sigs {
        let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
            continue;
        };
        if !certificates.iter().any(|c| c.as_slice() == leaf_der) {
            certificates.push(leaf_der.to_vec());
        }
        let chain = verify_certificate_chain(leaf_der, &[], &trust_anchors, now);
        for cert in &chain.verified_chain_der {
            if !certificates.contains(cert) {
                certificates.push(cert.clone());
            }
        }
        if fetch_online_revocation {
            if let (Some(issuer_der), Some(cert_summary)) =
                (chain.issuer_der.as_deref(), sig.certificate.as_ref())
            {
                let mut got_ocsp = false;
                for url in &cert_summary.ocsp_urls {
                    let Ok(parsed_url) = validate_revocation_url(url) else {
                        continue;
                    };
                    if let Ok(req) = build_ocsp_request_sha1(leaf_der, issuer_der) {
                        if let Ok(resp) =
                            fetch_ocsp_with_proxy(&parsed_url, &req, proxy.as_ref()).await
                        {
                            if matches!(
                                verify_ocsp_response(&resp, leaf_der, issuer_der, now),
                                RevocationStatus::Good { .. }
                            ) {
                                ocsps.push(resp);
                                got_ocsp = true;
                                break;
                            }
                        }
                    }
                }
                if !got_ocsp {
                    for url in &cert_summary.crl_urls {
                        let Ok(parsed_url) = validate_revocation_url(url) else {
                            continue;
                        };
                        if let Ok(crl) = fetch_crl_with_proxy(&parsed_url, proxy.as_ref()).await {
                            if matches!(
                                verify_crl(&crl, leaf_der, issuer_der, now),
                                RevocationStatus::Good { .. }
                            ) {
                                crls.push(crl);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut upgraded = match format {
        SignatureFormat::Pades => firmica_pades::add_dss(
            &document_bytes,
            &PadesValidationData {
                certificates,
                crls,
                ocsps,
            },
        )
        .map_err(|_| LtvError::EncodingFailed)?,
        SignatureFormat::Cades => firmica_cades::add_validation_data(
            &document_bytes,
            &CadesValidationData {
                certificates,
                crls,
                ocsps,
            },
        )
        .map_err(|_| LtvError::EncodingFailed)?,
        SignatureFormat::Xades => firmica_xades::add_validation_data(
            &document_bytes,
            &XadesValidationData {
                certificates,
                crls,
                ocsps,
            },
        )
        .map_err(|_| LtvError::EncodingFailed)?,
        _ => return Err(LtvError::UnsupportedFormat),
    };

    // Optional B-LTA upgrade when an HTTPS TSA URL was explicitly authorized.
    if let Some(url) = tsa_url.as_deref() {
        let validated_tsa = validate_tsa_url(url).map_err(|_| LtvError::NetworkFailed)?;
        let mut nonce_bytes = [0u8; 8];
        openssl::rand::rand_bytes(&mut nonce_bytes).map_err(|_| LtvError::EncodingFailed)?;
        let nonce = u64::from_be_bytes(nonce_bytes).max(1);
        match format {
            SignatureFormat::Pades => {
                let proxy_ref = proxy.clone();
                let handle = tokio::runtime::Handle::current();
                upgraded = tokio::task::spawn_blocking(move || {
                    firmica_pades::timestamp_pdf_with_digest(
                        &upgraded,
                        tsa_digest,
                        nonce,
                        |req_der| {
                            handle
                                .block_on(request_timestamp_with_proxy(
                                    &validated_tsa,
                                    req_der,
                                    proxy_ref.as_ref(),
                                ))
                                .map_err(|_| firmica_pades::PadesError::Encoding)
                        },
                    )
                })
                .await
                .map_err(|_| LtvError::NetworkFailed)?
                .map_err(|_| LtvError::NetworkFailed)?;
            }
            SignatureFormat::Cades => {
                let imprint = firmica_cades::build_archive_timestamp_v3_input(
                    &upgraded,
                    original_bytes.as_deref(),
                    tsa_digest,
                )
                .map_err(|_| LtvError::EncodingFailed)?;
                let req = firmica_cades::build_timestamp_request(tsa_digest, &imprint, nonce)
                    .map_err(|_| LtvError::EncodingFailed)?;
                let resp = request_timestamp_with_proxy(&validated_tsa, &req, proxy.as_ref())
                    .await
                    .map_err(|_| LtvError::NetworkFailed)?;
                let token = firmica_cades::extract_verified_timestamp_token(&resp, &imprint, nonce)
                    .map_err(|_| LtvError::NetworkFailed)?;
                upgraded = firmica_cades::add_archive_timestamp_v3(&upgraded, &token)
                    .map_err(|_| LtvError::EncodingFailed)?;
            }
            SignatureFormat::Xades => {
                let imprint = firmica_xades::archive_timestamp_input(&upgraded)
                    .map_err(|_| LtvError::EncodingFailed)?;
                let req = firmica_cades::build_timestamp_request(tsa_digest, &imprint, nonce)
                    .map_err(|_| LtvError::EncodingFailed)?;
                let resp = request_timestamp_with_proxy(&validated_tsa, &req, proxy.as_ref())
                    .await
                    .map_err(|_| LtvError::NetworkFailed)?;
                let token = firmica_cades::extract_verified_timestamp_token(&resp, &imprint, nonce)
                    .map_err(|_| LtvError::NetworkFailed)?;
                upgraded = firmica_xades::add_archive_timestamp(&upgraded, &token)
                    .map_err(|_| LtvError::EncodingFailed)?;
            }
            _ => {}
        }
    }

    Ok(upgraded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_core::signing::SigningReview;
    use firmica_signing::{
        format::{
            AsicContainerKind, AsicSignatureFormat, ContentMode, Format, JadesSerialization,
            PdfOptions, XmlMode,
        },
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
        let checked = check_document_trust(
            pades_signed.clone(),
            None,
            vec![anchor.clone()],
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
}
