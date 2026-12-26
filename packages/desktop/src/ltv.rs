//! Opt-in trust evaluation (CA / eIDAS TSL + OCSP/CRL) and LTV (B-LT / B-LTA)
//! upgrade orchestration for desktop verification and CLI workflows.
//!
//! Never performs unsolicited network requests: online OCSP, CRL, or TSA
//! exchanges run only when explicitly authorized by the caller.

use firmica_core::verification::{
    extract_embedded_certificates, parse_trusted_list, validate_document,
    validate_document_with_evidence_records, verify, verify_with_trust, DocumentSignature,
    DocumentValidationReport, EtsiValidationPolicy, SignatureFormat, TrustAnchor,
    TrustVerificationOptions, TrustedListSummary, Verification,
};
use firmica_engine::ltv::{self as engine_ltv, ValidationMaterial};
use firmica_signing::{verification::Integrity, DigestAlgorithm};
use firmica_transport::{
    revocation::{
        fetch_aia_certificates_with_proxy, fetch_crl_with_proxy, fetch_ocsp_with_proxy,
        validate_revocation_url,
    },
    tsa::{request_timestamp_with_proxy, validate_tsa_url},
    ProxyConfig,
};
use firmica_validation::{
    assess_document_signing, build_ocsp_request, build_ocsp_request_sha1, verify_certificate_chain,
    verify_crl, verify_ocsp_response, RevocationStatus,
};
use std::time::SystemTime;

pub use firmica_engine::ltv::{collect_revocation_urls, load_trust_anchors};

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
    #[error("LTV upgrade is not supported for this signature format")]
    UnsupportedFormat,
    /// Outbound OCSP/CRL/TSA fetch failed.
    #[error("revocation or timestamp network request failed")]
    NetworkFailed,
    /// Embedding LTV validation data or archive timestamp failed.
    #[error("failed to embed LTV validation data")]
    EncodingFailed,
}

/// Load trust anchors AND any full ETSI TS 119 612 `TrustedListSummary`
/// (preserving `ServiceHistory` and `Qualifications`) from PEM/DER certificates
/// or an EU eIDAS Trusted List XML file.
pub fn load_trust_anchors_and_tsls(
    raw: &[u8],
) -> Result<(Vec<TrustAnchor>, Vec<TrustedListSummary>), LtvError> {
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if trimmed.starts_with(b"<") {
        let summary = parse_trusted_list(raw).map_err(|_| LtvError::InvalidAnchors)?;
        if summary.anchors.is_empty() {
            return Err(LtvError::InvalidAnchors);
        }
        let anchors = summary.anchors.clone();
        return Ok((anchors, vec![summary]));
    }
    let anchors = load_trust_anchors(raw).map_err(|_| LtvError::InvalidAnchors)?;
    Ok((anchors, Vec::new()))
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
    let (verification, _) = check_document_trust_with_etsi(
        document_bytes,
        original_bytes,
        trust_anchors,
        Vec::new(),
        fetch_online_revocation,
        proxy,
    )
    .await;
    verification
}

/// Opt-in bounded AIA `caIssuers` intermediate certificate fetcher (max 4 hops, SSRF-hardened).
pub async fn fetch_aia_intermediates(
    seed_certs_der: &[Vec<u8>],
    proxy: Option<ProxyConfig>,
) -> Vec<Vec<u8>> {
    let now = SystemTime::now();
    let mut fetched: Vec<Vec<u8>> = Vec::new();
    let mut queue: Vec<Vec<u8>> = seed_certs_der.to_vec();
    let mut visited_urls: Vec<String> = Vec::new();
    for _depth in 0..4 {
        let mut next_queue = Vec::new();
        for cert_der in &queue {
            let Ok(assessment) = assess_document_signing(cert_der, now) else {
                continue;
            };
            for url_str in assessment.ca_issuer_urls() {
                if visited_urls.iter().any(|u| u == url_str) || visited_urls.len() >= 16 {
                    continue;
                }
                visited_urls.push(url_str.clone());
                let Ok(url) = validate_revocation_url(url_str) else {
                    continue;
                };
                if let Ok(certs) = fetch_aia_certificates_with_proxy(&url, proxy.as_ref()).await {
                    for c in certs {
                        if !fetched.contains(&c) && !seed_certs_der.contains(&c) {
                            fetched.push(c.clone());
                            next_queue.push(c);
                        }
                    }
                }
            }
        }
        if next_queue.is_empty() {
            break;
        }
        queue = next_queue;
    }
    fetched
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
    mut etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    fetch_aia: bool,
    proxy: Option<ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let now = SystemTime::now();
    if fetch_aia {
        let embedded = extract_embedded_certificates(&document_bytes, original_bytes.as_deref());
        let aia_certs = fetch_aia_intermediates(&embedded, proxy.clone()).await;
        for c in aia_certs {
            if !etsi_policy.extra_certificates_der.contains(&c) {
                etsi_policy.extra_certificates_der.push(c);
            }
        }
    }
    let (verification, _) = check_document_trust_with_policy(
        document_bytes.clone(),
        original_bytes.clone(),
        trust_anchors.clone(),
        etsi_policy.clone(),
        fetch_online_revocation,
        proxy,
    )
    .await;
    etsi_policy.validation_time = now;
    etsi_policy.trust_anchors = trust_anchors;
    let etsi = validate_document_with_evidence_records(
        &document_bytes,
        original_bytes.as_deref(),
        external_evidence_records,
        &etsi_policy,
    );
    (verification, etsi)
}

/// Run trust-chain, ETSI EN 319 102-1 / TS 119 172-4 validation, eIDAS TSL
/// qualification, and optional consent-gated online OCSP/CRL revocation checks
/// on `document_bytes` using the default ETSI validation policy.
pub async fn check_document_trust_with_etsi(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    trusted_lists: Vec<TrustedListSummary>,
    fetch_online_revocation: bool,
    proxy: Option<ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let base_policy = EtsiValidationPolicy {
        trust_anchors: trust_anchors.clone(),
        trusted_lists,
        ..EtsiValidationPolicy::default()
    };
    check_document_trust_with_policy(
        document_bytes,
        original_bytes,
        trust_anchors,
        base_policy,
        fetch_online_revocation,
        proxy,
    )
    .await
}

/// Run trust-chain, ETSI EN 319 102-1 / TS 119 172-4 validation, eIDAS TSL
/// qualification, and optional consent-gated online OCSP/CRL revocation checks
/// on `document_bytes` under an explicit [`EtsiValidationPolicy`].
pub async fn check_document_trust_with_policy(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    mut etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    proxy: Option<ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let now = SystemTime::now();
    let base = verify(&document_bytes, original_bytes.as_deref());
    etsi_policy.validation_time = now;
    etsi_policy.trust_anchors = trust_anchors.clone();
    let Verification::Signatures(ref sigs) = base else {
        let etsi = validate_document(&document_bytes, original_bytes.as_deref(), &etsi_policy);
        return (base, etsi);
    };

    let mut ocsp_responses_der = Vec::new();
    let mut crls_der = Vec::new();
    let embedded_certs = extract_embedded_certificates(&document_bytes, original_bytes.as_deref());

    if fetch_online_revocation {
        for sig in sigs {
            if sig.check.status != Integrity::Valid {
                continue;
            }
            let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
                continue;
            };
            let chain = verify_certificate_chain(leaf_der, &embedded_certs, &trust_anchors, now);
            // Fetch OCSP/CRL for the leaf and every non-root intermediate CA in the verified chain.
            fetch_chain_revocations(
                &chain.verified_chain_der,
                now,
                proxy.as_ref(),
                &mut ocsp_responses_der,
                &mut crls_der,
                false,
            )
            .await;
            // Also fetch revocation for any embedded signature timestamp TSA certificate.
            if let Some(tsa_der) = sig
                .check
                .timestamp
                .as_ref()
                .and_then(|ts| ts.certificate_der.as_deref())
            {
                let tsa_chain =
                    verify_certificate_chain(tsa_der, &embedded_certs, &trust_anchors, now);
                fetch_chain_revocations(
                    &tsa_chain.verified_chain_der,
                    now,
                    proxy.as_ref(),
                    &mut ocsp_responses_der,
                    &mut crls_der,
                    false,
                )
                .await;
            }
        }
    }

    etsi_policy.extra_ocsps_der = ocsp_responses_der.clone();
    etsi_policy.extra_crls_der = crls_der.clone();
    let etsi = validate_document(&document_bytes, original_bytes.as_deref(), &etsi_policy);

    let opts = TrustVerificationOptions {
        trust_anchors,
        extra_certificates_der: embedded_certs,
        ocsp_responses_der,
        crls_der,
        reference_time: now,
    };
    let verification = verify_with_trust(&document_bytes, original_bytes.as_deref(), &opts);
    (verification, etsi)
}

async fn fetch_chain_revocations(
    verified_chain_der: &[Vec<u8>],
    now: SystemTime,
    proxy: Option<&ProxyConfig>,
    ocsp_out: &mut Vec<Vec<u8>>,
    crl_out: &mut Vec<Vec<u8>>,
    require_good_only: bool,
) {
    // `verified_chain_der` is ordered [leaf, intermediate_1, ..., root].
    // Fetch revocation for every subject cert that has an issuer in the chain.
    for pair in verified_chain_der.windows(2) {
        let subject_der = &pair[0];
        let issuer_der = &pair[1];
        let Ok(assessment) = firmica_validation::assess_document_signing(subject_der, now) else {
            continue;
        };
        let mut fetched_ocsp = false;
        for url in assessment.ocsp_urls() {
            let Ok(parsed_url) = validate_revocation_url(url) else {
                continue;
            };
            for req in [
                build_ocsp_request_sha1(subject_der, issuer_der).ok(),
                build_ocsp_request(subject_der, issuer_der, DigestAlgorithm::Sha256).ok(),
            ]
            .into_iter()
            .flatten()
            {
                if let Ok(resp) = fetch_ocsp_with_proxy(&parsed_url, &req, proxy).await {
                    let status = verify_ocsp_response(&resp, subject_der, issuer_der, now);
                    let accept = if require_good_only {
                        matches!(status, RevocationStatus::Good { .. })
                    } else {
                        matches!(
                            status,
                            RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                        )
                    };
                    if accept {
                        if !ocsp_out.contains(&resp) {
                            ocsp_out.push(resp);
                        }
                        fetched_ocsp = true;
                        break;
                    }
                }
            }
            if fetched_ocsp {
                break;
            }
        }
        if !fetched_ocsp {
            for url in assessment.crl_urls() {
                let Ok(parsed_url) = validate_revocation_url(url) else {
                    continue;
                };
                if let Ok(crl) = fetch_crl_with_proxy(&parsed_url, proxy).await {
                    let status = verify_crl(&crl, subject_der, issuer_der, now);
                    let accept = if require_good_only {
                        matches!(status, RevocationStatus::Good { .. })
                    } else {
                        matches!(
                            status,
                            RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                        )
                    };
                    if accept {
                        if !crl_out.contains(&crl) {
                            crl_out.push(crl);
                        }
                        break;
                    }
                }
            }
        }
    }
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
        SignatureFormat::Pades
            | SignatureFormat::Cades
            | SignatureFormat::Xades
            | SignatureFormat::AsicS
            | SignatureFormat::AsicE
            | SignatureFormat::Jades
    ) {
        return Err(LtvError::UnsupportedFormat);
    }

    let mut embedded_certs =
        extract_embedded_certificates(&document_bytes, original_bytes.as_deref());
    if fetch_online_revocation {
        let aia_certs = fetch_aia_intermediates(&embedded_certs, proxy.clone()).await;
        for cert in aia_certs {
            if !embedded_certs.contains(&cert) {
                embedded_certs.push(cert);
            }
        }
    }
    let mut certificates: Vec<Vec<u8>> = embedded_certs.clone();
    let mut ocsps: Vec<Vec<u8>> = Vec::new();
    let mut crls: Vec<Vec<u8>> = Vec::new();

    for sig in &valid_sigs {
        let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
            continue;
        };
        if !certificates.iter().any(|c| c.as_slice() == leaf_der) {
            certificates.push(leaf_der.to_vec());
        }
        let chain = verify_certificate_chain(leaf_der, &embedded_certs, &trust_anchors, now);
        for cert in &chain.verified_chain_der {
            if !certificates.contains(cert) {
                certificates.push(cert.clone());
            }
        }
        if fetch_online_revocation {
            fetch_chain_revocations(
                &chain.verified_chain_der,
                now,
                proxy.as_ref(),
                &mut ocsps,
                &mut crls,
                true,
            )
            .await;
        }
    }

    let material = ValidationMaterial {
        certificates,
        crls,
        ocsps,
    };
    let mut upgraded =
        engine_ltv::embed_validation_data(&document_bytes, original_bytes.as_deref(), &material)
            .map_err(map_engine_ltv_error)?;

    // Optional B-LTA upgrade when an HTTPS TSA URL was explicitly authorized.
    if let Some(url) = tsa_url.as_deref() {
        let validated_tsa = validate_tsa_url(url).map_err(|_| LtvError::NetworkFailed)?;
        let mut nonce_bytes = [0u8; 8];
        openssl::rand::rand_bytes(&mut nonce_bytes).map_err(|_| LtvError::EncodingFailed)?;
        let nonce = u64::from_be_bytes(nonce_bytes).max(1);
        let proxy_ref = proxy.clone();
        let orig_owned = original_bytes;
        let handle = tokio::runtime::Handle::current();
        upgraded = tokio::task::spawn_blocking(move || {
            engine_ltv::upgrade_archive_timestamp(
                &upgraded,
                orig_owned.as_deref(),
                tsa_digest,
                nonce,
                |req_der| {
                    handle
                        .block_on(request_timestamp_with_proxy(
                            &validated_tsa,
                            req_der,
                            proxy_ref.as_ref(),
                        ))
                        .map_err(|_| engine_ltv::LtvError::TimestampFailed)
                },
            )
        })
        .await
        .map_err(|_| LtvError::NetworkFailed)?
        .map_err(map_engine_ltv_error)?;
    }

    Ok(upgraded)
}

fn map_engine_ltv_error(error: engine_ltv::LtvError) -> LtvError {
    match error {
        engine_ltv::LtvError::InvalidAnchors => LtvError::InvalidAnchors,
        engine_ltv::LtvError::NoEligibleSignature => LtvError::NoEligibleSignature,
        engine_ltv::LtvError::UnsupportedFormat => LtvError::UnsupportedFormat,
        engine_ltv::LtvError::TimestampFailed => LtvError::NetworkFailed,
        engine_ltv::LtvError::EncodingFailed | _ => LtvError::EncodingFailed,
    }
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
