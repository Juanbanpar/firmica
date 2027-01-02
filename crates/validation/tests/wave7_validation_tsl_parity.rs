use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{
    asn1::{GeneralizedTime, ObjectIdentifier, OctetString, Uint},
    Decode, Encode,
};
use firmica_signing::{
    verification::{Integrity, SignatureCheck, TimestampCheck},
    DigestAlgorithm, SignatureAlgorithm,
};
use firmica_validation::{
    assess_document_signing, build_ocsp_request_with_nonce, evaluate_certificate_qualification,
    evaluate_signature_qualification_with_ades, evaluate_timestamp_qualification,
    format_iso8601_time, parse_trusted_list, parse_verified_trusted_list_with_policy,
    validate_signature_etsi, verify_certificate_chain_with_model, verify_crl_detailed,
    verify_ocsp_response_detailed, CertificateQualification, ChainStatus, ConstraintLevel,
    EtsiValidationPolicy, EvidenceRecordValidationInput, PoeKind, RevocationCheckOptions,
    RevocationSource, RevocationStatus, SignatureQualification, SignatureValidationInput,
    TimestampQualification, TimestampValidationInput, TrustAnchor, TslError, TslVerificationPolicy,
    ValidationIndication, ValidationModel, ValidationSubIndication, MRA_EQUIVALENCE_ENACTED,
    QUALIFIER_QC_QSCD_MANAGED_ON_BEHALF, QUALIFIER_QC_QSCD_STATUS_AS_IN_CERT,
    SERVICE_STATUS_GRANTED, SERVICE_TYPE_CA_QC, SERVICE_TYPE_QTST, TSL_TYPE_EU_GENERIC,
    TSL_TYPE_EU_LOTL,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        extension::{BasicConstraints, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509Extension, X509NameBuilder, X509,
    },
};
use sha1::{Digest as _, Sha1};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn gen_rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn unix_secs(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xFF {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

#[allow(clippy::too_many_arguments)]
fn make_cert(
    cn: &str,
    serial: u32,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    is_ca: bool,
    not_before: SystemTime,
    not_after: SystemTime,
    extra_exts: &[(&str, bool, Vec<u8>)],
) -> (X509, Vec<u8>) {
    let mut name_b = X509NameBuilder::new().unwrap();
    name_b.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name_b.build();

    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(unix_secs(not_before)).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(unix_secs(not_after)).unwrap())
        .unwrap();

    if let Some((iss_cert, _)) = issuer {
        b.set_issuer_name(iss_cert.subject_name()).unwrap();
    } else {
        b.set_issuer_name(&name).unwrap();
    }

    if is_ca {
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
    } else {
        b.append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .non_repudiation()
                .build()
                .unwrap(),
        )
        .unwrap();
    }

    let ski = SubjectKeyIdentifier::new()
        .build(&b.x509v3_context(issuer.map(|(c, _)| c.as_ref()), None))
        .unwrap();
    b.append_extension(ski).unwrap();

    for (oid, critical, der_val) in extra_exts {
        let ext = X509Extension::new_from_der(
            &openssl::asn1::Asn1Object::from_str(oid).unwrap(),
            *critical,
            &openssl::asn1::Asn1OctetString::new_from_bytes(der_val).unwrap(),
        )
        .unwrap();
        b.append_extension(ext).unwrap();
    }

    let signing_key = issuer.map_or(key, |(_, k)| k);
    b.sign(signing_key, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    (cert, der)
}

fn der_oid(oid: &str) -> Vec<u8> {
    ObjectIdentifier::new(oid).unwrap().to_der().unwrap()
}

fn der_ext(oid: &str, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = der_oid(oid);
    if critical {
        body.extend_from_slice(&[0x01, 0x01, 0xFF]);
    }
    body.extend_from_slice(&OctetString::new(value).unwrap().to_der().unwrap());
    wrap_tlv(0x30, &body)
}

fn build_der_crl(
    issuer_cert: &X509,
    issuer_key: &PKey<Private>,
    this_update: SystemTime,
    next_update: SystemTime,
    entries: &[(u32, SystemTime, Option<u8>, Option<&X509>)],
    crl_extensions: &[Vec<u8>],
) -> Vec<u8> {
    let version = [0x02, 0x01, 0x01]; // v2
                                      // sha256WithRSAEncryption
    let sig_alg = wrap_tlv(
        0x30,
        &[der_oid("1.2.840.113549.1.1.11"), vec![0x05, 0x00]].concat(),
    );
    let issuer_dn = issuer_cert.subject_name().to_der().unwrap();
    let tu = GeneralizedTime::from_system_time(this_update)
        .unwrap()
        .to_der()
        .unwrap();
    let nu = GeneralizedTime::from_system_time(next_update)
        .unwrap()
        .to_der()
        .unwrap();

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer_dn);
    tbs_body.extend_from_slice(&tu);
    tbs_body.extend_from_slice(&nu);

    if !entries.is_empty() {
        let mut entries_der = Vec::new();
        for &(serial, rev_t, reason_opt, cert_issuer_opt) in entries {
            let mut e_body = Vec::new();
            let sn = Uint::new(&serial.to_be_bytes()).unwrap().to_der().unwrap();
            e_body.extend_from_slice(&sn);
            e_body.extend_from_slice(
                &GeneralizedTime::from_system_time(rev_t)
                    .unwrap()
                    .to_der()
                    .unwrap(),
            );
            let mut e_exts = Vec::new();
            if let Some(code) = reason_opt {
                e_exts.extend_from_slice(&der_ext("2.5.29.21", false, &[0x0A, 0x01, code]));
            }
            if let Some(ci) = cert_issuer_opt {
                let dn = ci.subject_name().to_der().unwrap();
                let gn_dir = wrap_tlv(0xA4, &dn);
                let gns = wrap_tlv(0x30, &gn_dir);
                e_exts.extend_from_slice(&der_ext("2.5.29.29", true, &gns));
            }
            if !e_exts.is_empty() {
                e_body.extend_from_slice(&wrap_tlv(0x30, &e_exts));
            }
            entries_der.extend_from_slice(&wrap_tlv(0x30, &e_body));
        }
        tbs_body.extend_from_slice(&wrap_tlv(0x30, &entries_der));
    }

    if !crl_extensions.is_empty() {
        let joined: Vec<u8> = crl_extensions.concat();
        tbs_body.extend_from_slice(&wrap_tlv(0xA0, &wrap_tlv(0x30, &joined)));
    }

    let tbs = wrap_tlv(0x30, &tbs_body);
    let mut signer = Signer::new(MessageDigest::sha256(), issuer_key).unwrap();
    signer.update(&tbs).unwrap();
    let sig = signer.sign_to_vec().unwrap();
    let mut bit_str_body = vec![0x00];
    bit_str_body.extend_from_slice(&sig);
    let sig_bits = wrap_tlv(0x03, &bit_str_body);

    wrap_tlv(0x30, &[tbs, sig_alg, sig_bits].concat())
}

#[allow(clippy::too_many_arguments)]
fn build_der_ocsp_response(
    target_cert_der: &[u8],
    issuer_cert: &X509,
    responder_cert: &X509,
    responder_key: &PKey<Private>,
    embed_certs: &[Vec<u8>],
    status_tag: u8, // 0 = good, 1 = revoked, 2 = unknown
    rev_reason: Option<u8>,
    produced_at: SystemTime,
    this_update: SystemTime,
    next_update: Option<SystemTime>,
    nonce: Option<&[u8]>,
    cert_hash_bytes: Option<&[u8]>,
    archive_cutoff: Option<SystemTime>,
) -> Vec<u8> {
    let target_x509 = X509::from_der(target_cert_der).unwrap();
    let issuer_dn_der = issuer_cert.subject_name().to_der().unwrap();
    let issuer_parsed = x509_cert::Certificate::from_der(&issuer_cert.to_der().unwrap()).unwrap();
    let issuer_key_bytes = issuer_parsed
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .unwrap();
    let name_hash = Sha1::digest(&issuer_dn_der);
    let key_hash = Sha1::digest(issuer_key_bytes);

    let sha1_alg = wrap_tlv(0x30, &[der_oid("1.3.14.3.2.26"), vec![0x05, 0x00]].concat());
    let target_parsed = x509_cert::Certificate::from_der(target_cert_der).unwrap();
    let serial_der = target_parsed
        .tbs_certificate
        .serial_number
        .to_der()
        .unwrap();
    let cert_id = wrap_tlv(
        0x30,
        &[
            sha1_alg,
            OctetString::new(name_hash.as_slice())
                .unwrap()
                .to_der()
                .unwrap(),
            OctetString::new(key_hash.as_slice())
                .unwrap()
                .to_der()
                .unwrap(),
            serial_der,
        ]
        .concat(),
    );

    let status_der = match status_tag {
        0 => vec![0x80, 0x00],
        1 => {
            let mut body = GeneralizedTime::from_system_time(this_update)
                .unwrap()
                .to_der()
                .unwrap();
            if let Some(code) = rev_reason {
                body.extend_from_slice(&wrap_tlv(0xA0, &[0x0A, 0x01, code]));
            }
            wrap_tlv(0xA1, &body)
        }
        _ => vec![0x82, 0x00],
    };

    let mut sr_body = Vec::new();
    sr_body.extend_from_slice(&cert_id);
    sr_body.extend_from_slice(&status_der);
    sr_body.extend_from_slice(
        &GeneralizedTime::from_system_time(this_update)
            .unwrap()
            .to_der()
            .unwrap(),
    );
    if let Some(nu) = next_update {
        sr_body.extend_from_slice(&wrap_tlv(
            0xA0,
            &GeneralizedTime::from_system_time(nu)
                .unwrap()
                .to_der()
                .unwrap(),
        ));
    }
    let mut sr_exts = Vec::new();
    if let Some(ac) = archive_cutoff {
        let gt = GeneralizedTime::from_system_time(ac)
            .unwrap()
            .to_der()
            .unwrap();
        sr_exts.extend_from_slice(&der_ext("1.3.6.1.5.5.7.48.1.6", false, &gt));
    }
    if let Some(ch) = cert_hash_bytes {
        let sha256_alg = wrap_tlv(
            0x30,
            &[der_oid("2.16.840.1.101.3.4.2.1"), vec![0x05, 0x00]].concat(),
        );
        let ch_seq = wrap_tlv(
            0x30,
            &[sha256_alg, OctetString::new(ch).unwrap().to_der().unwrap()].concat(),
        );
        sr_exts.extend_from_slice(&der_ext("1.3.36.8.3.13", false, &ch_seq));
    }
    if !sr_exts.is_empty() {
        sr_body.extend_from_slice(&wrap_tlv(0xA1, &wrap_tlv(0x30, &sr_exts)));
    }
    let single_resp = wrap_tlv(0x30, &sr_body);
    let responses = wrap_tlv(0x30, &single_resp);

    let responder_dn = responder_cert.subject_name().to_der().unwrap();
    let responder_id = wrap_tlv(0xA1, &responder_dn);
    let prod = GeneralizedTime::from_system_time(produced_at)
        .unwrap()
        .to_der()
        .unwrap();

    let mut rd_body = Vec::new();
    rd_body.extend_from_slice(&responder_id);
    rd_body.extend_from_slice(&prod);
    rd_body.extend_from_slice(&responses);
    if let Some(n) = nonce {
        let inner = OctetString::new(n).unwrap().to_der().unwrap();
        let n_ext = der_ext("1.3.6.1.5.5.7.48.1.2", false, &inner);
        rd_body.extend_from_slice(&wrap_tlv(0xA1, &wrap_tlv(0x30, &n_ext)));
    }
    let response_data = wrap_tlv(0x30, &rd_body);

    let sig_alg = wrap_tlv(
        0x30,
        &[der_oid("1.2.840.113549.1.1.11"), vec![0x05, 0x00]].concat(),
    );
    let mut signer = Signer::new(MessageDigest::sha256(), responder_key).unwrap();
    signer.update(&response_data).unwrap();
    let sig = signer.sign_to_vec().unwrap();
    let mut bit_str = vec![0x00];
    bit_str.extend_from_slice(&sig);
    let sig_bits = wrap_tlv(0x03, &bit_str);

    let mut basic_body = [response_data, sig_alg, sig_bits].concat();
    if !embed_certs.is_empty() {
        let joined: Vec<u8> = embed_certs.concat();
        basic_body.extend_from_slice(&wrap_tlv(0xA0, &wrap_tlv(0x30, &joined)));
    }
    let basic_ocsp = wrap_tlv(0x30, &basic_body);

    let resp_bytes = wrap_tlv(
        0x30,
        &[
            der_oid("1.3.6.1.5.5.7.48.1.1"),
            OctetString::new(basic_ocsp).unwrap().to_der().unwrap(),
        ]
        .concat(),
    );
    let _ = target_x509;
    wrap_tlv(
        0x30,
        &[vec![0x0A, 0x01, 0x00], wrap_tlv(0xA0, &resp_bytes)].concat(),
    )
}

#[test]
fn validation_models_shell_chain_hybrid_and_backtracking_bridge_ca() {
    let now = SystemTime::now();
    let t0 = now - Duration::from_secs(86_400 * 30);
    let root_key = gen_rsa();
    let inter_key = gen_rsa();
    let leaf_key = gen_rsa();

    // Root valid [t0, t0+60d], Intermediate valid [t0, t0+20d] (EXPIRED at `now`),
    // Leaf issued at t0+5d (when Intermediate was valid) and valid until t0+60d (VALID at `now`)!
    let (root_x, root_der) = make_cert(
        "Model Root CA",
        1,
        &root_key,
        None,
        true,
        t0,
        t0 + Duration::from_secs(86_400 * 60),
        &[],
    );
    let (inter_x, inter_der) = make_cert(
        "Model Short-Lived Intermediate",
        2,
        &inter_key,
        Some((&root_x, &root_key)),
        true,
        t0,
        t0 + Duration::from_secs(86_400 * 20),
        &[],
    );
    let (_, leaf_der) = make_cert(
        "Model Leaf",
        3,
        &leaf_key,
        Some((&inter_x, &inter_key)),
        false,
        t0 + Duration::from_secs(86_400 * 5),
        t0 + Duration::from_secs(86_400 * 60),
        &[],
    );

    let anchor = TrustAnchor::from_der(root_der).unwrap();

    // Shell model: intermediate expired at `now` -> ExpiredOrNotYetValid.
    let shell = verify_certificate_chain_with_model(
        &leaf_der,
        std::slice::from_ref(&inter_der),
        std::slice::from_ref(&anchor),
        now,
        ValidationModel::Shell,
    );
    assert_eq!(shell.status, ChainStatus::ExpiredOrNotYetValid);

    // Chain & Hybrid models: leaf valid at `now`, intermediate valid at leaf.notBefore -> Trusted!
    for model in [ValidationModel::Chain, ValidationModel::Hybrid] {
        let res = verify_certificate_chain_with_model(
            &leaf_der,
            std::slice::from_ref(&inter_der),
            std::slice::from_ref(&anchor),
            now,
            model,
        );
        assert!(
            matches!(res.status, ChainStatus::Trusted { chain_len: 3, .. }),
            "{model:?}: {:?}",
            res.status
        );
    }

    // Backtracking across cross-certified intermediate CA:
    // Two intermediates with identical subject DN & public key: one signed by Rogue Root (listed FIRST),
    // one signed by Trusted Root (listed SECOND). Backtracking must find the Trusted path!
    let rogue_key = gen_rsa();
    let (rogue_x, _) = make_cert(
        "Rogue Root",
        99,
        &rogue_key,
        None,
        true,
        t0,
        t0 + Duration::from_secs(86_400 * 60),
        &[],
    );
    let (_, inter_via_rogue) = make_cert(
        "Cross-Certified Bridge CA",
        10,
        &inter_key,
        Some((&rogue_x, &rogue_key)),
        true,
        t0,
        t0 + Duration::from_secs(86_400 * 60),
        &[],
    );
    let (inter_via_trusted_x, inter_via_trusted) = make_cert(
        "Cross-Certified Bridge CA",
        11,
        &inter_key,
        Some((&root_x, &root_key)),
        true,
        t0,
        t0 + Duration::from_secs(86_400 * 60),
        &[],
    );
    let (_, bridge_leaf_der) = make_cert(
        "Bridge Leaf",
        12,
        &leaf_key,
        Some((&inter_via_trusted_x, &inter_key)),
        false,
        t0,
        t0 + Duration::from_secs(86_400 * 60),
        &[],
    );
    let bt = verify_certificate_chain_with_model(
        &bridge_leaf_der,
        &[inter_via_rogue, inter_via_trusted],
        std::slice::from_ref(&anchor),
        now,
        ValidationModel::Shell,
    );
    assert!(matches!(
        bt.status,
        ChainStatus::Trusted { chain_len: 3, .. }
    ));
}

#[test]
fn rfc5280_name_constraints_policy_constraints_mappings_and_critical_ca_ext() {
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(3600);
    let na = now + Duration::from_secs(86_400 * 30);
    let root_key = gen_rsa();
    let inter_key = gen_rsa();
    let leaf_key = gen_rsa();

    // 1. NameConstraints: permit `.example.com`, exclude `blocked.example.com`.
    let perm_sub = wrap_tlv(0x30, &wrap_tlv(0x82, b"example.com"));
    let excl_sub = wrap_tlv(0x30, &wrap_tlv(0x82, b"blocked.example.com"));
    let nc_der = wrap_tlv(
        0x30,
        &[wrap_tlv(0xA0, &perm_sub), wrap_tlv(0xA1, &excl_sub)].concat(),
    );
    let (root_x, root_der) = make_cert(
        "NC Root",
        1,
        &root_key,
        None,
        true,
        nb,
        na,
        &[("2.5.29.30", true, nc_der)],
    );
    let anchor = TrustAnchor::from_der(root_der).unwrap();

    let san_good = wrap_tlv(0x30, &wrap_tlv(0x82, b"alice.example.com"));
    let (_, good_leaf) = make_cert(
        "Good Leaf",
        2,
        &leaf_key,
        Some((&root_x, &root_key)),
        false,
        nb,
        na,
        &[("2.5.29.17", false, san_good)],
    );
    assert!(matches!(
        verify_certificate_chain_with_model(
            &good_leaf,
            &[],
            std::slice::from_ref(&anchor),
            now,
            ValidationModel::Shell
        )
        .status,
        ChainStatus::Trusted { .. }
    ));

    let san_bad = wrap_tlv(0x30, &wrap_tlv(0x82, b"evil.org"));
    let (_, bad_leaf) = make_cert(
        "Bad Leaf",
        3,
        &leaf_key,
        Some((&root_x, &root_key)),
        false,
        nb,
        na,
        &[("2.5.29.17", false, san_bad)],
    );
    assert_eq!(
        verify_certificate_chain_with_model(
            &bad_leaf,
            &[],
            std::slice::from_ref(&anchor),
            now,
            ValidationModel::Shell
        )
        .status,
        ChainStatus::ConstraintViolation
    );

    let san_excl = wrap_tlv(0x30, &wrap_tlv(0x82, b"blocked.example.com"));
    let (_, excl_leaf) = make_cert(
        "Excl Leaf",
        4,
        &leaf_key,
        Some((&root_x, &root_key)),
        false,
        nb,
        na,
        &[("2.5.29.17", false, san_excl)],
    );
    assert_eq!(
        verify_certificate_chain_with_model(
            &excl_leaf,
            &[],
            std::slice::from_ref(&anchor),
            now,
            ValidationModel::Shell
        )
        .status,
        ChainStatus::ConstraintViolation
    );

    // 2. PolicyConstraints (requireExplicitPolicy = 0) + PolicyMappings (1.2.3.4 -> 1.2.5.6.7.8).
    let pol_1234 = wrap_tlv(0x30, &wrap_tlv(0x30, &der_oid("1.2.3.4")));
    let pol_5678 = wrap_tlv(0x30, &wrap_tlv(0x30, &der_oid("1.2.5.6.7.8")));
    let pol_9999 = wrap_tlv(0x30, &wrap_tlv(0x30, &der_oid("1.2.99.99")));
    let pc_req0 = wrap_tlv(0x30, &[0x80, 0x01, 0x00]); // requireExplicitPolicy [0] = 0
    let pm_map = wrap_tlv(
        0x30,
        &wrap_tlv(0x30, &[der_oid("1.2.3.4"), der_oid("1.2.5.6.7.8")].concat()),
    );

    let (p_root_x, p_root_der) = make_cert(
        "Pol Root",
        20,
        &root_key,
        None,
        true,
        nb,
        na,
        &[("2.5.29.36", true, pc_req0)],
    );
    let (p_inter_x, p_inter_der) = make_cert(
        "Pol Inter",
        21,
        &inter_key,
        Some((&p_root_x, &root_key)),
        true,
        nb,
        na,
        &[("2.5.29.32", false, pol_1234), ("2.5.29.33", false, pm_map)],
    );
    let (_, p_leaf_ok) = make_cert(
        "Pol Leaf OK",
        22,
        &leaf_key,
        Some((&p_inter_x, &inter_key)),
        false,
        nb,
        na,
        &[("2.5.29.32", false, pol_5678)],
    );
    let (_, p_leaf_bad) = make_cert(
        "Pol Leaf Bad",
        23,
        &leaf_key,
        Some((&p_inter_x, &inter_key)),
        false,
        nb,
        na,
        &[("2.5.29.32", false, pol_9999)],
    );
    let p_anchor = TrustAnchor::from_der(p_root_der).unwrap();

    assert!(matches!(
        verify_certificate_chain_with_model(
            &p_leaf_ok,
            std::slice::from_ref(&p_inter_der),
            std::slice::from_ref(&p_anchor),
            now,
            ValidationModel::Shell
        )
        .status,
        ChainStatus::Trusted { .. }
    ));
    assert_eq!(
        verify_certificate_chain_with_model(
            &p_leaf_bad,
            std::slice::from_ref(&p_inter_der),
            std::slice::from_ref(&p_anchor),
            now,
            ValidationModel::Shell
        )
        .status,
        ChainStatus::ConstraintViolation
    );

    // 3. Unrecognized critical extension on intermediate CA fails closed.
    let (c_root_x, c_root_der) = make_cert("Crit Root", 30, &root_key, None, true, nb, na, &[]);
    let (c_inter_x, c_inter_der) = make_cert(
        "Crit Inter",
        31,
        &inter_key,
        Some((&c_root_x, &root_key)),
        true,
        nb,
        na,
        &[("1.2.3.4.5.6.7.8", true, vec![0x05, 0x00])],
    );
    let (_, c_leaf) = make_cert(
        "Crit Leaf",
        32,
        &leaf_key,
        Some((&c_inter_x, &inter_key)),
        false,
        nb,
        na,
        &[],
    );
    let c_anchor = TrustAnchor::from_der(c_root_der).unwrap();
    assert_eq!(
        verify_certificate_chain_with_model(
            &c_leaf,
            &[c_inter_der],
            &[c_anchor],
            now,
            ValidationModel::Shell
        )
        .status,
        ChainStatus::ConstraintViolation
    );
}

#[test]
fn revocation_ocsp_nonce_certhash_nocheck_onhold_and_crl_delta_indirect_partitioned() {
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(3600);
    let na = now + Duration::from_secs(86_400 * 30);
    let ca_key = gen_rsa();
    let leaf_key = gen_rsa();
    let resp_key = gen_rsa();
    let indirect_crl_key = gen_rsa();

    let (ca_x, ca_der) = make_cert("Rev CA", 1, &ca_key, None, true, nb, na, &[]);
    let (_, leaf_der) = make_cert(
        "Rev Leaf",
        100,
        &leaf_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[],
    );

    // Delegated OCSP responder WITHOUT ocsp-nocheck vs WITH ocsp-nocheck.
    let eku_ocsp = wrap_tlv(0x30, &der_oid("1.3.6.1.5.5.7.3.9"));
    let (resp_no_nocheck_x, resp_no_nocheck_der) = make_cert(
        "OCSP Responder NoNocheck",
        50,
        &resp_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[("2.5.29.37", false, eku_ocsp.clone())],
    );
    let (resp_nocheck_x, resp_nocheck_der) = make_cert(
        "OCSP Responder Nocheck",
        51,
        &resp_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[
            ("2.5.29.37", false, eku_ocsp),
            ("1.3.6.1.5.5.7.48.1.5", false, vec![0x05, 0x00]),
        ],
    );

    // 1. OCSP with Nonce + CertHash + ArchiveCutoff + ocsp-nocheck.
    let nonce = b"nonce-12345678";
    let req_with_nonce =
        build_ocsp_request_with_nonce(&leaf_der, &ca_der, DigestAlgorithm::Sha256, Some(nonce))
            .unwrap();
    assert!(req_with_nonce.windows(nonce.len()).any(|w| w == nonce));

    let cert_hash = DigestAlgorithm::Sha256.digest(&leaf_der);
    let cutoff = now - Duration::from_secs(86_400);
    let ocsp_ok = build_der_ocsp_response(
        &leaf_der,
        &ca_x,
        &resp_nocheck_x,
        &resp_key,
        std::slice::from_ref(&resp_nocheck_der),
        0,
        None,
        now,
        now - Duration::from_secs(60),
        Some(now + Duration::from_secs(3600)),
        Some(nonce),
        Some(&cert_hash),
        Some(cutoff),
    );
    let details = verify_ocsp_response_detailed(
        &ocsp_ok,
        &leaf_der,
        &ca_der,
        now,
        &RevocationCheckOptions {
            expected_nonce: Some(nonce.to_vec()),
            require_cert_hash: true,
            ..Default::default()
        },
    );
    assert!(matches!(
        details.status,
        RevocationStatus::Good {
            source: RevocationSource::Ocsp,
            ..
        }
    ));
    assert!(details.responder_has_ocsp_nocheck);
    assert_eq!(details.nonce_matched, Some(true));
    assert_eq!(details.cert_hash_matched, Some(true));
    assert!(details.archive_cutoff.is_some());

    // Wrong expected nonce fails closed.
    let bad_nonce = verify_ocsp_response_detailed(
        &ocsp_ok,
        &leaf_der,
        &ca_der,
        now,
        &RevocationCheckOptions {
            expected_nonce: Some(b"wrong".to_vec()),
            ..Default::default()
        },
    );
    assert_eq!(bad_nonce.status, RevocationStatus::Invalid);
    assert_eq!(bad_nonce.nonce_matched, Some(false));

    // 2. Delegated OCSP responder WITHOUT ocsp-nocheck is rejected when its own CRL marks it revoked!
    let ocsp_from_revoked_resp = build_der_ocsp_response(
        &leaf_der,
        &ca_x,
        &resp_no_nocheck_x,
        &resp_key,
        std::slice::from_ref(&resp_no_nocheck_der),
        0,
        None,
        now,
        now - Duration::from_secs(60),
        Some(now + Duration::from_secs(3600)),
        None,
        None,
        None,
    );
    let crl_revoking_responder = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(120),
        now + Duration::from_secs(3600),
        &[(50, now - Duration::from_secs(180), Some(1), None)],
        &[],
    );
    let resp_rev_check = verify_ocsp_response_detailed(
        &ocsp_from_revoked_resp,
        &leaf_der,
        &ca_der,
        now,
        &RevocationCheckOptions {
            responder_crls_der: vec![crl_revoking_responder],
            ..Default::default()
        },
    );
    assert_eq!(resp_rev_check.status, RevocationStatus::Invalid);

    // 3. OCSP certificateHold (reason 6) maps cleanly to RevocationStatus::OnHold!
    let ocsp_hold = build_der_ocsp_response(
        &leaf_der,
        &ca_x,
        &ca_x,
        &ca_key,
        &[],
        1,
        Some(6),
        now,
        now - Duration::from_secs(60),
        Some(now + Duration::from_secs(3600)),
        None,
        None,
        None,
    );
    assert!(matches!(
        verify_ocsp_response_detailed(&ocsp_hold, &leaf_der, &ca_der, now, &Default::default())
            .status,
        RevocationStatus::OnHold {
            source: RevocationSource::Ocsp,
            ..
        }
    ));

    // 4. Base CRL (serial 100 onHold, cRLNumber=5, ExpiredCertsOnCRL) + Delta CRL (DeltaCRLIndicator=5,
    //    cRLNumber=6, serial 100 removeFromCRL=8) -> merged status becomes Good!
    let crl_num_5 = der_ext("2.5.29.20", false, &[0x02, 0x01, 0x05]);
    let exp_on_crl = der_ext(
        "2.5.29.60",
        false,
        &GeneralizedTime::from_system_time(nb)
            .unwrap()
            .to_der()
            .unwrap(),
    );
    let base_crl = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(120),
        now + Duration::from_secs(3600),
        &[(100, now - Duration::from_secs(180), Some(6), None)],
        &[crl_num_5, exp_on_crl],
    );
    let base_only = verify_crl_detailed(&base_crl, &leaf_der, &ca_der, now, &Default::default());
    assert!(matches!(
        base_only.status,
        RevocationStatus::OnHold {
            source: RevocationSource::Crl,
            ..
        }
    ));
    assert!(base_only.expired_certs_on_crl.is_some());
    assert_eq!(base_only.crl_number, Some(vec![5]));

    let crl_num_6 = der_ext("2.5.29.20", false, &[0x02, 0x01, 0x06]);
    let delta_ind_5 = der_ext("2.5.29.27", true, &[0x02, 0x01, 0x05]);
    let delta_crl = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(30),
        now + Duration::from_secs(3600),
        &[(100, now - Duration::from_secs(60), Some(8), None)], // removeFromCRL!
        &[crl_num_6, delta_ind_5],
    );
    let merged = verify_crl_detailed(
        &base_crl,
        &leaf_der,
        &ca_der,
        now,
        &RevocationCheckOptions {
            delta_crls_der: vec![delta_crl],
            ..Default::default()
        },
    );
    assert!(matches!(
        merged.status,
        RevocationStatus::Good {
            source: RevocationSource::Crl,
            ..
        }
    ));

    // 5. Indirect CRL (`IssuingDistributionPoint.indirectCRL = TRUE` + `certificateIssuer` entry ext).
    let (ind_issuer_x, ind_issuer_der) = make_cert(
        "Indirect CRL Signer",
        77,
        &indirect_crl_key,
        None,
        true,
        nb,
        na,
        &[],
    );
    let idp_indirect = der_ext("2.5.29.28", true, &wrap_tlv(0x30, &[0x84, 0x01, 0xFF]));
    let indirect_crl = build_der_crl(
        &ind_issuer_x,
        &indirect_crl_key,
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
        &[(100, now - Duration::from_secs(120), Some(1), Some(&ca_x))],
        &[idp_indirect],
    );
    let ind_res = verify_crl_detailed(
        &indirect_crl,
        &leaf_der,
        &ca_der,
        now,
        &RevocationCheckOptions {
            trusted_crl_issuers_der: vec![ind_issuer_der],
            ..Default::default()
        },
    );
    assert!(matches!(
        ind_res.status,
        RevocationStatus::Revoked {
            source: RevocationSource::Crl,
            ..
        }
    ));
    assert!(ind_res.is_indirect_crl);

    // 6. Partitioned CRL (`onlyContainsCACerts = TRUE`) rejects end-entity user certificate!
    let idp_ca_only = der_ext("2.5.29.28", true, &wrap_tlv(0x30, &[0x82, 0x01, 0xFF]));
    let ca_only_crl = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
        &[],
        &[idp_ca_only],
    );
    assert_eq!(
        verify_crl_detailed(&ca_only_crl, &leaf_der, &ca_der, now, &Default::default()).status,
        RevocationStatus::Invalid
    );

    // 7. Unrecognized critical CRL extension fails closed.
    let crit_unknown = der_ext("1.2.3.4.9.9.9", true, &[0x05, 0x00]);
    let bad_crit_crl = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
        &[],
        &[crit_unknown],
    );
    assert_eq!(
        verify_crl_detailed(&bad_crit_crl, &leaf_der, &ca_der, now, &Default::default()).status,
        RevocationStatus::Invalid
    );
}

#[test]
fn ers_poe_chain_renewal_and_revocation_freshness_in_etsi_engine() {
    let now = SystemTime::now();
    // Leaf was valid 2020..2022 (expired at `now`), CA valid 2019..2035, TSA valid 2019..2035.
    let t_2019 = UNIX_EPOCH + Duration::from_secs(1_546_300_800); // 2019-01-01
    let t_2021 = UNIX_EPOCH + Duration::from_secs(1_609_459_200); // 2021-01-01
    let t_2022 = UNIX_EPOCH + Duration::from_secs(1_640_995_200); // 2022-01-01
    let t_2035 = UNIX_EPOCH + Duration::from_secs(2_051_222_400); // 2035-01-01

    let ca_key = gen_rsa();
    let leaf_key = gen_rsa();
    let tsa_key = gen_rsa();
    let (ca_x, ca_der) = make_cert("ERS Root CA", 1, &ca_key, None, true, t_2019, t_2035, &[]);
    let (_, leaf_der) = make_cert(
        "Expired Leaf",
        2,
        &leaf_key,
        Some((&ca_x, &ca_key)),
        false,
        t_2019,
        t_2022,
        &[],
    );
    let eku_tsa = wrap_tlv(0x30, &der_oid("1.3.6.1.5.5.7.3.8"));
    let (_, tsa_der) = make_cert(
        "ERS TSA",
        3,
        &tsa_key,
        Some((&ca_x, &ca_key)),
        false,
        t_2019,
        t_2035,
        &[("2.5.29.37", true, eku_tsa)],
    );

    let good_crl = build_der_crl(
        &ca_x,
        &ca_key,
        t_2021 + Duration::from_secs(60),
        t_2035,
        &[],
        &[],
    );

    let sig_check = SignatureCheck {
        subject: Some("CN=Expired Leaf".into()),
        issuer: Some("CN=ERS Root CA".into()),
        status: Integrity::Valid,
        algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        claimed_signing_time: None,
        policy: None,
        claimed_roles: Vec::new(),
        production_place: None,
        is_countersignature: false,
        is_document_timestamp: false,
        certificate_der: Some(leaf_der.clone()),
        timestamp: None,
    };

    // Without ERS POE, expired leaf fails with OutOfBoundsNoPoe.
    let anchor = TrustAnchor::from_der(ca_der.clone()).unwrap();
    let policy = EtsiValidationPolicy {
        validation_time: now,
        trust_anchors: anchor.clone().into(),
        require_revocation_check: true,
        ..Default::default()
    };
    let no_er = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: sig_check.clone(),
            embedded_certificates_der: vec![leaf_der.clone(), ca_der.clone(), tsa_der.clone()],
            embedded_crls_der: vec![good_crl.clone()],
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(no_er.indication, ValidationIndication::Indeterminate);

    // With ERS POE from 2021-01-01 (covered by renewed 2025 SHA-256 ER archive timestamp) -> TotalPassed!
    let t_2025 = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
    let er_input = EvidenceRecordValidationInput {
        format_label: "ERS-ASN1".into(),
        hash_chain_valid: true,
        covers_signature: true,
        archive_timestamps: vec![
            TimestampCheck {
                status: Integrity::Valid,
                gen_time: Some(format_iso8601_time(t_2021)),
                tsa_subject: Some("CN=ERS TSA".into()),
                tsa_issuer: Some("CN=ERS Root CA".into()),
                policy_oid: Some("1.2.3.4".into()),
                hash_algorithm: Some(DigestAlgorithm::Sha256),
                certificate_der: Some(tsa_der.clone()),
            },
            TimestampCheck {
                status: Integrity::Valid,
                gen_time: Some(format_iso8601_time(t_2025)),
                tsa_subject: Some("CN=ERS TSA".into()),
                tsa_issuer: Some("CN=ERS Root CA".into()),
                policy_oid: Some("1.2.3.4".into()),
                hash_algorithm: Some(DigestAlgorithm::Sha256),
                certificate_der: Some(tsa_der.clone()),
            },
        ],
    };
    let with_er = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: sig_check.clone(),
            embedded_certificates_der: vec![leaf_der.clone(), ca_der.clone(), tsa_der.clone()],
            embedded_crls_der: vec![good_crl.clone()],
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: vec![er_input],
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(with_er.indication, ValidationIndication::TotalPassed);
    assert_eq!(with_er.best_signature_time, t_2021);
    assert!(with_er
        .poes
        .iter()
        .any(|p| p.kind == PoeKind::EvidenceRecord));

    // Revocation freshness + post-BST check: CRL issued BEFORE best_signature_time is rejected
    // when `require_revocation_after_best_signature_time = true`!
    let pre_bst_crl = build_der_crl(
        &ca_x,
        &ca_key,
        t_2019 + Duration::from_secs(60),
        t_2035,
        &[],
        &[],
    );
    let strict_policy = EtsiValidationPolicy {
        validation_time: t_2021 + Duration::from_secs(3600),
        trust_anchors: anchor.into(),
        require_revocation_check: true,
        require_revocation_after_best_signature_time: true,
        tsa_revocation_level: ConstraintLevel::Fail,
        ..Default::default()
    };
    let rejected_pre_bst = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: sig_check,
            embedded_certificates_der: vec![leaf_der, ca_der, tsa_der],
            embedded_crls_der: vec![pre_bst_crl],
            embedded_ocsps_der: Vec::new(),
            timestamps: vec![TimestampValidationInput {
                kind: PoeKind::SignatureTimestamp,
                check: TimestampCheck {
                    status: Integrity::Valid,
                    gen_time: Some(format_iso8601_time(t_2021)),
                    tsa_subject: Some("CN=ERS TSA".into()),
                    tsa_issuer: Some("CN=ERS Root CA".into()),
                    policy_oid: Some("1.2.3.4".into()),
                    hash_algorithm: Some(DigestAlgorithm::Sha256),
                    certificate_der: None,
                },
            }],
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &strict_policy,
    );
    assert_eq!(
        rejected_pre_bst.indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        rejected_pre_bst.sub_indication,
        Some(ValidationSubIndication::CertificateChainGeneralFailure)
    );
}

#[test]
fn mra_equivalence_full_tsl_metadata_ecri_and_qualification_extensions() {
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(3600);
    let na = now + Duration::from_secs(86_400 * 30);
    let ca_key = gen_rsa();
    let leaf_key = gen_rsa();
    let (ca_x, ca_der) = make_cert("Third-Country CA", 1, &ca_key, None, true, nb, na, &[]);

    // Leaf with QcCompliance (`0.4.0.1862.1.1`) + QcType esign (`0.4.0.1862.1.6.1`), NO QcSSCD.
    let qc_compliance = wrap_tlv(0x30, &der_oid("0.4.0.1862.1.1"));
    let qc_type_esig = wrap_tlv(
        0x30,
        &[
            der_oid("0.4.0.1862.1.6"),
            wrap_tlv(0x30, &der_oid("0.4.0.1862.1.6.1")),
        ]
        .concat(),
    );
    let qc_ext = wrap_tlv(0x30, &[qc_compliance, qc_type_esig].concat());
    let (_, leaf_der) = make_cert(
        "MRA Qualified Signer",
        2,
        &leaf_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[("1.3.6.1.5.5.7.1.3", false, qc_ext)],
    );
    let leaf_assess = assess_document_signing(&leaf_der, now).unwrap();

    // 1. Parse LOTL containing <mra:MutualRecognitionAgreementInformation> + full SchemeInformation metadata.
    let lotl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#" xmlns:mra="http://ec.europa.eu/tools/lotl/mra#">
  <SchemeInformation>
    <TSLVersionIdentifier>6</TSLVersionIdentifier>
    <TSLSequenceNumber>355</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_LOTL}</TSLType>
    <SchemeOperatorName><Name xml:lang="en">European Commission</Name></SchemeOperatorName>
    <SchemeName><Name xml:lang="en">EU LOTL</Name></SchemeName>
    <SchemeInformationURI><URI xml:lang="en">https://ec.europa.eu/tools/lotl/pivot-350.xml</URI></SchemeInformationURI>
    <StatusDeterminationApproach>http://uri.etsi.org/TrstSvc/TrustedList/TSLType/StatusDetn/EUlistofthelists</StatusDeterminationApproach>
    <HistoricalInformationPeriod>65535</HistoricalInformationPeriod>
    <SchemeTerritory>EU</SchemeTerritory>
    <PointersToOtherTSL>
      <OtherTSLPointer>
        <TSLLocation>https://tc.example.org/tsl.xml</TSLLocation>
        <AdditionalInformation>
          <OtherInformation><SchemeTerritory>TC</SchemeTerritory></OtherInformation>
          <OtherInformation><TSLType>{TSL_TYPE_EU_GENERIC}</TSLType></OtherInformation>
          <OtherInformation>
            <mra:MutualRecognitionAgreementInformation>
              <mra:PointingContractingPartyLegislation>eIDAS</mra:PointingContractingPartyLegislation>
              <mra:PointedContractingPartyLegislation>TC-Law</mra:PointedContractingPartyLegislation>
              <mra:TrustServiceEquivalenceInformation>
                <mra:TrustServiceLegalIdentifier>MRA-TC-01</mra:TrustServiceLegalIdentifier>
                <mra:TrustServiceEquivalenceStatus>{MRA_EQUIVALENCE_ENACTED}</mra:TrustServiceEquivalenceStatus>
                <mra:TrustServiceEquivalenceStatusStartingTime>2020-01-01T00:00:00Z</mra:TrustServiceEquivalenceStatusStartingTime>
                <mra:TrustServiceTSLTypeEquivalence>
                  <mra:TrustServiceTSLTypePointingParty>
                    <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
                  </mra:TrustServiceTSLTypePointingParty>
                  <mra:TrustServiceTSLTypePointedParty>
                    <ServiceTypeIdentifier>https://tc.example.org/svctype/TC-CA-QC</ServiceTypeIdentifier>
                  </mra:TrustServiceTSLTypePointedParty>
                </mra:TrustServiceTSLTypeEquivalence>
                <mra:TrustServiceTSLStatusEquivalence>
                  <mra:TrustServiceStatusPointingParty>
                    <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
                  </mra:TrustServiceStatusPointingParty>
                  <mra:TrustServiceStatusPointedParty>
                    <ServiceStatus>https://tc.example.org/status/accredited</ServiceStatus>
                  </mra:TrustServiceStatusPointedParty>
                </mra:TrustServiceTSLStatusEquivalence>
                <mra:QualifierEquivalence>
                  <mra:QualifierPointingParty>{QUALIFIER_QC_QSCD_MANAGED_ON_BEHALF}</mra:QualifierPointingParty>
                  <mra:QualifierPointedParty>https://tc.example.org/qual/remote-qscd</mra:QualifierPointedParty>
                </mra:QualifierEquivalence>
              </mra:TrustServiceEquivalenceInformation>
            </mra:MutualRecognitionAgreementInformation>
          </OtherInformation>
        </AdditionalInformation>
      </OtherTSLPointer>
    </PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#
    );
    let lotl = parse_trusted_list(lotl_xml.as_bytes()).unwrap();
    assert_eq!(lotl.tsl_version_identifier, Some(6));
    assert_eq!(lotl.historical_information_period, Some(65535));
    assert_eq!(
        lotl.scheme_operator_name.get("en").map(String::as_str),
        Some("European Commission")
    );
    let tc_ptr = lotl.pointer_for_territory("TC").unwrap();
    let mra = tc_ptr.mra.as_ref().unwrap();
    assert_eq!(mra.equivalences.len(), 1);

    // 2. Parse Third-Country TSL with ExpiredCertsRevocationInfo + CertSubjectDNAttribute + third-country qualifier.
    let tc_tsl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>10</TSLSequenceNumber>
    <SchemeTerritory>TC</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList><TrustServiceProvider>
    <TSPInformation>
      <TSPName><Name xml:lang="en">TC Provider</Name></TSPName>
      <TSPTradeName><Name xml:lang="en">TC Trade</Name></TSPTradeName>
    </TSPInformation>
    <TSPServices><TSPService><ServiceInformation>
      <ServiceTypeIdentifier>https://tc.example.org/svctype/TC-CA-QC</ServiceTypeIdentifier>
      <ServiceName><Name xml:lang="en">TC Qualified CA</Name></ServiceName>
      <ServiceDigitalIdentity><DigitalId>
        <X509Certificate>{ca_b64}</X509Certificate>
        <X509SubjectName>CN=Third-Country CA</X509SubjectName>
      </DigitalId></ServiceDigitalIdentity>
      <ServiceStatus>https://tc.example.org/status/accredited</ServiceStatus>
      <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
      <ServiceSupplyPoints><ServiceSupplyPoint>https://tc.example.org/ocsp</ServiceSupplyPoint></ServiceSupplyPoints>
      <ServiceInformationExtensions>
        <Extension Critical="false">
          <ExpiredCertsRevocationInfo>2020-01-01T00:00:00Z</ExpiredCertsRevocationInfo>
        </Extension>
        <Extension Critical="true">
          <Qualifications><QualificationElement>
            <Qualifiers><Qualifier uri="https://tc.example.org/qual/remote-qscd"/></Qualifiers>
            <CriteriaList assert="all">
              <OtherCriteriaList>
                <CertSubjectDNAttribute>
                  <AttributeOID><Identifier>urn:oid:2.5.4.3</Identifier></AttributeOID>
                </CertSubjectDNAttribute>
              </OtherCriteriaList>
            </CriteriaList>
          </QualificationElement></Qualifications>
        </Extension>
      </ServiceInformationExtensions>
    </ServiceInformation></TSPService></TSPServices>
  </TrustServiceProvider></TrustServiceProviderList>
</TrustServiceStatusList>"#,
        ca_b64 = B64.encode(&ca_der)
    );
    let tc_tsl = parse_trusted_list(tc_tsl_xml.as_bytes()).unwrap();
    assert_eq!(
        tc_tsl.services[0].service_supply_points,
        vec!["https://tc.example.org/ocsp"]
    );
    assert!(tc_tsl.services[0]
        .current
        .expired_certs_revocation_info
        .is_some());

    // Translate via MRA -> EU CA/QC + granted + QCQSCDManagedOnBehalf!
    let eu_equiv = tc_tsl.apply_mra(mra, now);
    assert_eq!(eu_equiv.anchors.len(), 1);
    let svc = eu_equiv.find_service_for_anchor(&ca_der).unwrap();
    let cert_qual = evaluate_certificate_qualification(&leaf_assess, Some(svc), now);
    assert_eq!(
        cert_qual,
        CertificateQualification::CertForEsigQualifiedWithQscd
    );

    // Annex B isAdES gating: is_ades = true -> QESig, is_ades = false -> NotApplicable!
    assert_eq!(
        evaluate_signature_qualification_with_ades(
            ValidationIndication::TotalPassed,
            cert_qual,
            true
        ),
        SignatureQualification::Qes
    );
    assert_eq!(
        evaluate_signature_qualification_with_ades(
            ValidationIndication::TotalPassed,
            cert_qual,
            false
        ),
        SignatureQualification::NotApplicable
    );

    // QCQSCDStatusAsInCert defers strictly to cert's QcSSCD (false on our leaf) -> CertForEsigQualified.
    let mut svc_as_in_cert = svc.clone();
    svc_as_in_cert.current.qualifications[0].qualifiers =
        vec![QUALIFIER_QC_QSCD_STATUS_AS_IN_CERT.to_owned()];
    assert_eq!(
        evaluate_certificate_qualification(&leaf_assess, Some(&svc_as_in_cert), now),
        CertificateQualification::CertForEsigQualified
    );

    // TimestampQualification: granted TSA/QTST -> QTSA, other service -> TSA.
    let mut qtsa_svc = svc.clone();
    qtsa_svc.current.service_type = SERVICE_TYPE_QTST.to_owned();
    assert_eq!(
        evaluate_timestamp_qualification(Some(&qtsa_svc), now),
        TimestampQualification::Qtsa
    );
    assert_eq!(
        evaluate_timestamp_qualification(Some(svc), now),
        TimestampQualification::Tsa
    );
}

#[test]
fn tsl_freshness_and_signer_revocation_enforcement() {
    let now = SystemTime::now();
    let nb = now - Duration::from_secs(86_400 * 10);
    let na = now + Duration::from_secs(86_400 * 30);
    let ca_key = gen_rsa();
    let signer_key = gen_rsa();
    let (ca_x, ca_der) = make_cert("TSL Root", 1, &ca_key, None, true, nb, na, &[]);
    let (_, signer_der) = make_cert(
        "TSL Signer",
        2,
        &signer_key,
        Some((&ca_x, &ca_key)),
        false,
        nb,
        na,
        &[],
    );

    let issued_long_ago = format_iso8601_time(now - Duration::from_secs(86_400 * 5));
    let next_up = format_iso8601_time(now + Duration::from_secs(86_400 * 5));
    let unsigned = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>1</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
    <ListIssueDateTime>{issued_long_ago}</ListIssueDateTime>
    <NextUpdate><dateTime>{next_up}</dateTime></NextUpdate>
  </SchemeInformation>
</TrustServiceStatusList>"#
    );
    let root_c14n = bergshamra_c14n::canonicalize::<&str>(
        &unsigned,
        bergshamra_c14n::C14nMode::Exclusive,
        None,
        &[],
    )
    .unwrap();
    let root_digest = B64.encode(DigestAlgorithm::Sha256.digest(&root_c14n));
    let si = format!(
        r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{root_digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#
    );
    let si_c14n =
        bergshamra_c14n::canonicalize::<&str>(&si, bergshamra_c14n::C14nMode::Exclusive, None, &[])
            .unwrap();
    let mut s = Signer::new(MessageDigest::sha256(), &signer_key).unwrap();
    s.update(&si_c14n).unwrap();
    let sig_val = B64.encode(s.sign_to_vec().unwrap());
    let sig_block = format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{si}<ds:SignatureValue>{sig_val}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"#,
        cert = B64.encode(&signer_der)
    );
    let signed_xml = unsigned.replace(
        "</TrustServiceStatusList>",
        &format!("{sig_block}</TrustServiceStatusList>"),
    );

    let ca_anchor = TrustAnchor::from_der(ca_der).unwrap();

    // 1. TLFreshness: max_freshness = 24h rejects 5-day-old TSL with TslError::Stale!
    let stale_res = parse_verified_trusted_list_with_policy(
        signed_xml.as_bytes(),
        std::slice::from_ref(&ca_anchor),
        now,
        &TslVerificationPolicy {
            max_freshness: Some(Duration::from_secs(86_400)),
            ..Default::default()
        },
    );
    assert_eq!(stale_res, Err(TslError::Stale));

    // 2. TSL Signer Revocation: CRL revoking serial 2 rejects TSL with TslError::SignerRevoked!
    let revoking_crl = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
        &[(2, now - Duration::from_secs(120), Some(1), None)],
        &[],
    );
    let rev_res = parse_verified_trusted_list_with_policy(
        signed_xml.as_bytes(),
        std::slice::from_ref(&ca_anchor),
        now,
        &TslVerificationPolicy {
            signer_crls_der: vec![revoking_crl],
            ..Default::default()
        },
    );
    assert_eq!(rev_res, Err(TslError::SignerRevoked));

    // 3. With clean CRL & 10-day freshness window -> succeeds!
    let clean_crl = build_der_crl(
        &ca_x,
        &ca_key,
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
        &[],
        &[],
    );
    let ok = parse_verified_trusted_list_with_policy(
        signed_xml.as_bytes(),
        &[ca_anchor],
        now,
        &TslVerificationPolicy {
            max_freshness: Some(Duration::from_secs(86_400 * 10)),
            signer_crls_der: vec![clean_crl],
            require_signer_revocation: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(ok.signature_verified);
}
