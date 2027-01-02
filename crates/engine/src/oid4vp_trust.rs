//! Offline X.509 chain trust and OCSP/CRL revocation validation for OpenID4VP
//! `x509_san_dns:` and `x509_hash:` verifier Request Objects.
//!
//! Composes [`firmica_eaa::oid4vp::parse_vp_request_object`] (which verifies the JWS
//! signature, `client_id` equality, and `dNSName` SAN / leaf SHA-256 hash binding)
//! with [`firmica_validation`] RFC 5280 certificate path validation and OCSP/CRL
//! revocation verification.

use firmica_eaa::oid4vp::{
    parse_vp_request_object, ClientIdScheme, VerifiedVpRequestObject, VpRequestSigner,
};
use firmica_eaa::EaaError;
use firmica_signing::certificate_fingerprint;
use firmica_validation::{
    assess_document_signing, verify_certificate_chain_with_pool, verify_crl_detailed,
    verify_ocsp_response_detailed, ChainStatus, RevocationCheckOptions, RevocationStatus,
    TrustAnchorPool, ValidationIndication, ValidationModel,
};
use std::time::SystemTime;

/// Caller-supplied offline trust and revocation material for evaluating an OpenID4VP
/// verifier's `x5c` certificate chain.
#[derive(Clone, Debug)]
pub struct VpVerifierTrustInput<'a> {
    /// Pre-parsed trusted CA / eIDAS LoTE WRPAC anchor pool. An empty pool never yields
    /// a trusted chain (`ValidationIndication::Indeterminate` at best).
    pub trust_anchors: TrustAnchorPool,
    /// Optional additional intermediate CA certificates (DER) beyond those in `x5c[1..]`.
    pub extra_intermediates: &'a [Vec<u8>],
    /// Optional offline DER OCSP responses covering the verifier leaf certificate.
    pub ocsp_responses: &'a [Vec<u8>],
    /// Optional offline DER CRLs covering the verifier leaf certificate.
    pub crls: &'a [Vec<u8>],
    /// Reference time for certificate validity windows and OCSP/CRL freshness.
    pub validation_time: SystemTime,
    /// When `true`, a trusted chain without verified `Good` OCSP/CRL revocation evidence
    /// yields [`ValidationIndication::Indeterminate`] rather than [`ValidationIndication::TotalPassed`].
    pub require_revocation_check: bool,
}

impl Default for VpVerifierTrustInput<'_> {
    fn default() -> Self {
        Self {
            trust_anchors: TrustAnchorPool::new(),
            extra_intermediates: &[],
            ocsp_responses: &[],
            crls: &[],
            validation_time: firmica_validation::current_time(),
            require_revocation_check: false,
        }
    }
}

/// Trust evaluation outcome for an authenticated OpenID4VP verifier Request Object.
///
/// Explicitly separates cryptographic request-object verification (`dNSName` / `x509_hash`
/// binding) from X.509 CA chain trust and OCSP/CRL revocation status so callers never
/// misrepresent unperformed checks as trusted.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct VpVerifierTrustReport {
    /// Verified verifier `client_id` (matching `expected_client_id`).
    pub client_id: String,
    /// Identifier scheme label (`"x509_san_dns"`, `"x509_hash"`, `"redirect_uri"`, `"pre_registered"`).
    pub scheme_label: &'static str,
    /// Overall fail-closed trust indication for the verifier identity.
    pub indication: ValidationIndication,
    /// RFC 5280 certificate chain verification status (`None` for unsigned / bare-JWK requests).
    pub chain_status: Option<ChainStatus>,
    /// Matched trust anchor subject DN when `chain_status` is [`ChainStatus::Trusted`].
    pub anchor_subject: Option<String>,
    /// OCSP / CRL revocation check outcome (`None` when revocation was not checked).
    pub revocation_status: Option<RevocationStatus>,
    /// Verifier leaf certificate subject DN, when an X.509 certificate authenticated the request.
    pub leaf_subject: Option<String>,
    /// Verifier leaf certificate issuer DN, when an X.509 certificate authenticated the request.
    pub leaf_issuer: Option<String>,
    /// Verifier leaf certificate SHA-256 fingerprint, when an X.509 certificate was present.
    pub leaf_fingerprint_sha256: Option<[u8; 32]>,
    /// Explicit list of checks performed.
    pub checks_performed: Vec<String>,
    /// Explicit list of warnings or unperformed checks.
    pub warnings: Vec<String>,
}

/// Parse, cryptographically verify, and evaluate X.509 chain trust and OCSP/CRL revocation
/// for an OpenID4VP Request Object (`oauth-authz-req+jwt` or inline JSON).
///
/// Enforces all fail-closed invariants of [`parse_vp_request_object`] and additionally validates
/// [`VpRequestSigner::X509Chain`] signers (`x509_san_dns:` and `x509_hash:`) against
/// `trust.trust_anchors`, `trust.ocsp_responses`, and `trust.crls`:
/// - `Revoked` or `OnHold` revocation evidence always yields [`ValidationIndication::TotalFailed`].
/// - `ExpiredOrNotYetValid`, `ConstraintViolation`, `InvalidSignature`, `InvalidCertificate`,
///   or `UntrustedRoot` (when trust anchors were supplied) yields [`ValidationIndication::TotalFailed`].
/// - Missing trust anchors or `IncompleteChain` without anchors yields
///   [`ValidationIndication::Indeterminate`].
/// - `ChainStatus::Trusted` yields [`ValidationIndication::TotalPassed`] when revocation is `Good`
///   (or when `require_revocation_check` is `false` and no revocation data was supplied, with
///   an explicit warning recording that revocation was not checked).
pub fn verify_vp_request_with_trust(
    raw: &str,
    expected_client_id: &str,
    fallback_verifier_cert_der: Option<&[u8]>,
    trust: &VpVerifierTrustInput<'_>,
) -> Result<(VerifiedVpRequestObject, VpVerifierTrustReport), EaaError> {
    let verified = parse_vp_request_object(raw, expected_client_id, fallback_verifier_cert_der)?;
    let scheme = verified.request.parsed_client_id()?;
    let scheme_label = match &scheme {
        ClientIdScheme::X509SanDns(_) => "x509_san_dns",
        ClientIdScheme::X509Hash(_) => "x509_hash",
        ClientIdScheme::RedirectUri(_) => "redirect_uri",
        ClientIdScheme::VerifierAttestation(_) => "verifier_attestation",
        ClientIdScheme::PreRegistered(_) => "pre_registered",
    };

    let mut checks_performed = vec![format!(
        "OpenID4VP client_id binding verified ({scheme_label})"
    )];
    let mut warnings = Vec::new();

    match &verified.signer {
        VpRequestSigner::Unsigned => {
            warnings.push(
                "Request object is unsigned; verifier identity is not cryptographically attested."
                    .into(),
            );
            let report = VpVerifierTrustReport {
                client_id: verified.request.client_id.clone(),
                scheme_label,
                indication: ValidationIndication::Indeterminate,
                chain_status: None,
                anchor_subject: None,
                revocation_status: None,
                leaf_subject: None,
                leaf_issuer: None,
                leaf_fingerprint_sha256: None,
                checks_performed,
                warnings,
            };
            Ok((verified, report))
        }
        VpRequestSigner::Key { cert_der, .. } => {
            checks_performed.push("JWS signature verified against pre-registered key".into());
            let (leaf_subject, leaf_issuer, leaf_fingerprint_sha256) = cert_der
                .as_deref()
                .map(|c| describe_cert(c, trust.validation_time))
                .unwrap_or((None, None, None));
            warnings.push(
                "Pre-registered verifier key; X.509 CA chain trust and revocation not applicable."
                    .into(),
            );
            let report = VpVerifierTrustReport {
                client_id: verified.request.client_id.clone(),
                scheme_label,
                indication: ValidationIndication::Indeterminate,
                chain_status: None,
                anchor_subject: None,
                revocation_status: None,
                leaf_subject,
                leaf_issuer,
                leaf_fingerprint_sha256,
                checks_performed,
                warnings,
            };
            Ok((verified, report))
        }
        VpRequestSigner::X509Chain(chain) => {
            let leaf_der = &chain[0];
            checks_performed.push(match &scheme {
                ClientIdScheme::X509SanDns(dns) => {
                    format!("JWS signature and dNSName SAN match verified for '{dns}'")
                }
                ClientIdScheme::X509Hash(_) => {
                    "JWS signature and SHA-256 leaf hash match verified".into()
                }
                _ => "JWS signature verified against x5c leaf certificate".into(),
            });

            let (leaf_subject, leaf_issuer, leaf_fingerprint_sha256) =
                describe_cert(leaf_der, trust.validation_time);

            let mut intermediates: Vec<Vec<u8>> = chain.iter().skip(1).cloned().collect();
            intermediates.extend(trust.extra_intermediates.iter().cloned());

            let chain_res = verify_certificate_chain_with_pool(
                leaf_der,
                &intermediates,
                &trust.trust_anchors,
                trust.validation_time,
                ValidationModel::Shell,
            );
            checks_performed.push("RFC 5280 certificate path validation performed".into());

            let anchor_subject = match &chain_res.status {
                ChainStatus::Trusted { anchor_subject, .. } => Some(anchor_subject.clone()),
                _ => None,
            };

            let revocation_status = evaluate_revocation(
                leaf_der,
                chain_res.issuer_der.as_deref(),
                &intermediates,
                trust,
                &mut checks_performed,
            );

            let has_anchors = !trust.trust_anchors.is_empty();
            let indication = match (&chain_res.status, &revocation_status) {
                (_, Some(RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. })) => {
                    warnings.push("Verifier leaf certificate is revoked or on hold.".into());
                    ValidationIndication::TotalFailed
                }
                (
                    ChainStatus::ExpiredOrNotYetValid
                    | ChainStatus::ConstraintViolation
                    | ChainStatus::InvalidSignature
                    | ChainStatus::InvalidCertificate,
                    _,
                ) => {
                    warnings.push(format!(
                        "Verifier X.509 chain failed validation: {:?}.",
                        chain_res.status
                    ));
                    ValidationIndication::TotalFailed
                }
                (ChainStatus::UntrustedRoot { .. }, _) => {
                    if has_anchors {
                        warnings.push(
                            "Verifier X.509 chain terminates at a root not in the supplied trust anchors."
                                .into(),
                        );
                        ValidationIndication::TotalFailed
                    } else {
                        warnings.push(
                            "No CA trust anchors supplied; verifier X.509 chain trust not verified."
                                .into(),
                        );
                        ValidationIndication::Indeterminate
                    }
                }
                (ChainStatus::IncompleteChain, _) => {
                    if has_anchors {
                        warnings.push(
                            "Verifier X.509 chain is incomplete and could not reach a supplied trust anchor."
                                .into(),
                        );
                    } else {
                        warnings.push(
                            "No CA trust anchors supplied and x5c chain is incomplete.".into(),
                        );
                    }
                    ValidationIndication::Indeterminate
                }
                (ChainStatus::UnsupportedAlgorithm, _) => {
                    warnings.push(
                        "Verifier X.509 chain uses an unsupported signature algorithm.".into(),
                    );
                    ValidationIndication::Indeterminate
                }
                (ChainStatus::Trusted { .. }, Some(RevocationStatus::Good { .. })) => {
                    ValidationIndication::TotalPassed
                }
                (ChainStatus::Trusted { .. }, Some(RevocationStatus::Unknown)) => {
                    warnings.push("Revocation status for verifier certificate is unknown.".into());
                    ValidationIndication::Indeterminate
                }
                (ChainStatus::Trusted { .. }, Some(RevocationStatus::Invalid)) => {
                    warnings.push("Supplied OCSP/CRL revocation data was invalid or stale.".into());
                    ValidationIndication::Indeterminate
                }
                (ChainStatus::Trusted { .. }, None) => {
                    warnings.push(
                        "Offline OCSP/CRL revocation was not checked for the verifier certificate."
                            .into(),
                    );
                    if trust.require_revocation_check {
                        ValidationIndication::Indeterminate
                    } else {
                        ValidationIndication::TotalPassed
                    }
                }
                (_, _) => ValidationIndication::Indeterminate,
            };

            let report = VpVerifierTrustReport {
                client_id: verified.request.client_id.clone(),
                scheme_label,
                indication,
                chain_status: Some(chain_res.status),
                anchor_subject,
                revocation_status,
                leaf_subject,
                leaf_issuer,
                leaf_fingerprint_sha256,
                checks_performed,
                warnings,
            };
            Ok((verified, report))
        }
    }
}

fn describe_cert(
    cert_der: &[u8],
    validation_time: SystemTime,
) -> (Option<String>, Option<String>, Option<[u8; 32]>) {
    let fp = Some(certificate_fingerprint(cert_der));
    match assess_document_signing(cert_der, validation_time) {
        Ok(assessment) => (
            Some(assessment.subject().to_owned()),
            Some(assessment.issuer().to_owned()),
            fp,
        ),
        Err(_) => (None, None, fp),
    }
}

fn evaluate_revocation(
    leaf_der: &[u8],
    issuer_der: Option<&[u8]>,
    intermediates: &[Vec<u8>],
    trust: &VpVerifierTrustInput<'_>,
    checks_performed: &mut Vec<String>,
) -> Option<RevocationStatus> {
    if trust.ocsp_responses.is_empty() && trust.crls.is_empty() {
        return None;
    }
    let Some(issuer) = issuer_der else {
        return Some(RevocationStatus::Unknown);
    };
    let options = RevocationCheckOptions {
        extra_certs_der: intermediates.to_vec(),
        trust_anchors: trust.trust_anchors.clone(),
        ..RevocationCheckOptions::default()
    };

    let mut best: Option<RevocationStatus> = None;
    for ocsp in trust.ocsp_responses {
        let details =
            verify_ocsp_response_detailed(ocsp, leaf_der, issuer, trust.validation_time, &options);
        checks_performed.push("OCSP response verified against verifier certificate".into());
        match details.status {
            RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. } => {
                return Some(details.status);
            }
            RevocationStatus::Good { .. } => best = Some(details.status),
            other if best.is_none() => best = Some(other),
            _ => {}
        }
    }
    for crl in trust.crls {
        let details = verify_crl_detailed(crl, leaf_der, issuer, trust.validation_time, &options);
        checks_performed.push("CRL verified against verifier certificate".into());
        match details.status {
            RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. } => {
                return Some(details.status);
            }
            RevocationStatus::Good { .. }
                if !matches!(best, Some(RevocationStatus::Good { .. })) =>
            {
                best = Some(details.status);
            }
            other if best.is_none() => best = Some(other),
            _ => {}
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{
        engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
        Engine,
    };
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        sign::Signer,
        x509::{
            extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
            X509Builder, X509NameBuilder, X509,
        },
    };
    use std::time::Duration;

    fn gen_p256() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn build_ca(cn: &str) -> (PKey<Private>, X509) {
        let key = gen_p256();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let sn = Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap();
        b.set_serial_number(&sn).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        (key, b.build())
    }

    fn build_leaf(
        cn: &str,
        dns: &str,
        serial: u32,
        ca_key: &PKey<Private>,
        ca_cert: &X509,
        not_after_days: u32,
    ) -> (PKey<Private>, X509) {
        let key = gen_p256();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
        b.set_serial_number(&sn).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(ca_cert.subject_name()).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(not_after_days).unwrap())
            .unwrap();
        b.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        let ctx = b.x509v3_context(Some(ca_cert), None);
        let san = SubjectAlternativeName::new().dns(dns).build(&ctx).unwrap();
        b.append_extension(san).unwrap();
        b.sign(ca_key, MessageDigest::sha256()).unwrap();
        (key, b.build())
    }

    fn sign_vp_request(leaf_key: &PKey<Private>, chain_der: &[Vec<u8>], client_id: &str) -> String {
        let x5c: Vec<String> = chain_der.iter().map(|c| B64_STD.encode(c)).collect();
        let header = serde_json::json!({
            "typ": "oauth-authz-req+jwt",
            "alg": "ES256",
            "x5c": x5c,
        });
        let payload = serde_json::json!({
            "client_id": client_id,
            "response_type": "vp_token",
            "response_mode": "direct_post",
            "response_uri": "https://verifier.example.eu/callback",
            "nonce": "n-1234567890",
            "dcql_query": {
                "credentials": [{
                    "id": "pid",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": ["urn:eu.europa.ec.eudi:pid:1"] }
                }]
            }
        });
        let h_b64 = B64_URL.encode(serde_json::to_vec(&header).unwrap());
        let p_b64 = B64_URL.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("{h_b64}.{p_b64}");
        let mut signer = Signer::new(MessageDigest::sha256(), leaf_key).unwrap();
        signer.update(signing_input.as_bytes()).unwrap();
        let der_sig = signer.sign_to_vec().unwrap();
        let raw_sig = der_ecdsa_to_raw(&der_sig, 32);
        format!("{signing_input}.{}", B64_URL.encode(raw_sig))
    }

    fn der_ecdsa_to_raw(der: &[u8], len: usize) -> Vec<u8> {
        use der::{asn1::UintRef, Decode, Reader, SliceReader};
        let mut reader = SliceReader::new(der).unwrap();
        let (r, s): (Vec<u8>, Vec<u8>) = reader
            .sequence(|seq| {
                let r = UintRef::decode(seq)?.as_bytes().to_vec();
                let s = UintRef::decode(seq)?.as_bytes().to_vec();
                Ok((r, s))
            })
            .unwrap();
        let mut out = vec![0u8; len * 2];
        out[len - r.len()..len].copy_from_slice(&r);
        out[2 * len - s.len()..].copy_from_slice(&s);
        out
    }

    fn build_crl_der(
        ca_key: &PKey<Private>,
        ca_cert: &X509,
        revoked_serial: Option<u32>,
    ) -> Vec<u8> {
        // Construct a minimal DER X.509 v2 CRL signed by ca_key using `der`.
        use der::{
            asn1::{BitString, GeneralizedTime, ObjectIdentifier},
            Decode, Encode, Sequence,
        };
        let ca_parsed = x509_cert::Certificate::from_der(&ca_cert.to_der().unwrap()).unwrap();
        let issuer = ca_parsed.tbs_certificate.subject.clone();
        let alg = x509_cert::spki::AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"), // ecdsa-with-SHA256
            parameters: None,
        };
        let now = SystemTime::now();
        let this_update = x509_cert::time::Time::GeneralTime(
            GeneralizedTime::from_system_time(now - Duration::from_secs(60)).unwrap(),
        );
        let next_update = x509_cert::time::Time::GeneralTime(
            GeneralizedTime::from_system_time(now + Duration::from_secs(3600)).unwrap(),
        );
        let revoked_entries = revoked_serial.map(|sn| {
            vec![x509_cert::crl::RevokedCert {
                serial_number: x509_cert::serial_number::SerialNumber::from(sn),
                revocation_date: this_update,
                crl_entry_extensions: None,
            }]
        });
        let tbs = x509_cert::crl::TbsCertList {
            version: x509_cert::Version::V2,
            signature: alg.clone(),
            issuer,
            this_update,
            next_update: Some(next_update),
            revoked_certificates: revoked_entries,
            crl_extensions: None,
        };
        let tbs_der = tbs.to_der().unwrap();
        let mut signer = Signer::new(MessageDigest::sha256(), ca_key).unwrap();
        signer.update(&tbs_der).unwrap();
        let sig = signer.sign_to_vec().unwrap();

        #[derive(Sequence)]
        struct CertListRaw {
            tbs: x509_cert::crl::TbsCertList,
            alg: x509_cert::spki::AlgorithmIdentifierOwned,
            sig: BitString,
        }
        let full = CertListRaw {
            tbs,
            alg,
            sig: BitString::from_bytes(&sig).unwrap(),
        };
        full.to_der().unwrap()
    }

    #[test]
    fn x509_san_dns_validates_trusted_chain_good_crl_revoked_crl_untrusted_ca_and_missing_anchors()
    {
        let (ca_key, ca_cert) = build_ca("EU WRPAC Test CA");
        let (_, other_ca_cert) = build_ca("Rogue Untrusted CA");
        let (leaf_key, leaf_cert) = build_leaf(
            "verifier.example.eu",
            "verifier.example.eu",
            42,
            &ca_key,
            &ca_cert,
            30,
        );
        let ca_der = ca_cert.to_der().unwrap();
        let leaf_der = leaf_cert.to_der().unwrap();
        let client_id = "x509_san_dns:verifier.example.eu";
        let jwt = sign_vp_request(&leaf_key, &[leaf_der.clone(), ca_der.clone()], client_id);
        let anchor = firmica_validation::TrustAnchor::from_der(ca_der.clone()).unwrap();
        let now = SystemTime::now() + Duration::from_secs(5);

        // 1. Trusted chain + Good CRL => Passed
        let good_crl = build_crl_der(&ca_key, &ca_cert, None);
        let (_, report) = verify_vp_request_with_trust(
            &jwt,
            client_id,
            None,
            &VpVerifierTrustInput {
                trust_anchors: anchor.clone().into(),
                extra_intermediates: &[],
                ocsp_responses: &[],
                crls: std::slice::from_ref(&good_crl),
                validation_time: now,
                require_revocation_check: true,
            },
        )
        .expect("trusted chain + good CRL");
        assert_eq!(report.indication, ValidationIndication::TotalPassed);
        assert!(matches!(
            report.chain_status,
            Some(ChainStatus::Trusted { .. })
        ));
        assert!(matches!(
            report.revocation_status,
            Some(RevocationStatus::Good { .. })
        ));

        // 1b. Invalid OCSP + Good CRL => Good CRL overrides earlier invalid OCSP.
        let (_, report) = verify_vp_request_with_trust(
            &jwt,
            client_id,
            None,
            &VpVerifierTrustInput {
                trust_anchors: anchor.clone().into(),
                extra_intermediates: &[],
                ocsp_responses: &[b"not-valid-ocsp".to_vec()],
                crls: &[good_crl],
                validation_time: now,
                require_revocation_check: true,
            },
        )
        .expect("good CRL overrides invalid OCSP");
        assert_eq!(report.indication, ValidationIndication::TotalPassed);
        assert!(matches!(
            report.revocation_status,
            Some(RevocationStatus::Good { .. })
        ));

        // 2. Trusted chain + Revoked CRL => Failed
        let revoked_crl = build_crl_der(&ca_key, &ca_cert, Some(42));
        let (_, report) = verify_vp_request_with_trust(
            &jwt,
            client_id,
            None,
            &VpVerifierTrustInput {
                trust_anchors: anchor.clone().into(),
                extra_intermediates: &[],
                ocsp_responses: &[],
                crls: &[revoked_crl],
                validation_time: now,
                require_revocation_check: true,
            },
        )
        .expect("revoked CRL returns Failed report");
        assert_eq!(report.indication, ValidationIndication::TotalFailed);
        assert!(matches!(
            report.revocation_status,
            Some(RevocationStatus::Revoked { .. })
        ));

        // 3. Wrong trust anchor => Failed
        let other_anchor =
            firmica_validation::TrustAnchor::from_der(other_ca_cert.to_der().unwrap()).unwrap();
        let (_, report) = verify_vp_request_with_trust(
            &jwt,
            client_id,
            None,
            &VpVerifierTrustInput {
                trust_anchors: other_anchor.into(),
                extra_intermediates: &[],
                ocsp_responses: &[],
                crls: &[],
                validation_time: now,
                require_revocation_check: false,
            },
        )
        .expect("untrusted root returns Failed report");
        assert_eq!(report.indication, ValidationIndication::TotalFailed);
        assert!(matches!(
            report.chain_status,
            Some(ChainStatus::UntrustedRoot { .. })
        ));

        // 4. No trust anchors => Indeterminate (never silently Passed)
        let (_, report) = verify_vp_request_with_trust(
            &jwt,
            client_id,
            None,
            &VpVerifierTrustInput {
                trust_anchors: TrustAnchorPool::new(),
                extra_intermediates: &[],
                ocsp_responses: &[],
                crls: &[],
                validation_time: now,
                require_revocation_check: false,
            },
        )
        .expect("no anchors returns Indeterminate");
        assert_eq!(report.indication, ValidationIndication::Indeterminate);

        // 5. Trusted chain without revocation when require_revocation_check = true => Indeterminate
        let (_, report) = verify_vp_request_with_trust(
            &jwt,
            client_id,
            None,
            &VpVerifierTrustInput {
                trust_anchors: anchor.clone().into(),
                extra_intermediates: &[],
                ocsp_responses: &[],
                crls: &[],
                validation_time: now,
                require_revocation_check: true,
            },
        )
        .expect("missing revocation with require_revocation_check returns Indeterminate");
        assert_eq!(report.indication, ValidationIndication::Indeterminate);

        // 6. x509_hash: with trusted anchor => Passed (with revocation warning)
        let hash_cid = format!(
            "x509_hash:{}",
            B64_URL.encode(certificate_fingerprint(&leaf_der))
        );
        let hash_jwt = sign_vp_request(&leaf_key, &[leaf_der, ca_der], &hash_cid);
        let (_, report) = verify_vp_request_with_trust(
            &hash_jwt,
            &hash_cid,
            None,
            &VpVerifierTrustInput {
                trust_anchors: anchor.into(),
                extra_intermediates: &[],
                ocsp_responses: &[],
                crls: &[],
                validation_time: now,
                require_revocation_check: false,
            },
        )
        .expect("x509_hash trusted chain");
        assert_eq!(report.scheme_label, "x509_hash");
        assert_eq!(report.indication, ValidationIndication::TotalPassed);
        assert!(!report.warnings.is_empty());
    }
}
