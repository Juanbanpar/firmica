use firmica_net::{
    build_authorization_url, build_credential_rar, generate_pkce_pair, validate_csc_base_url,
    CscAuthorizeRequest, CscError, CscOAuthConfig, CscOAuthTokenResponse, CscSignHashRequest,
    CscSignatureActivation,
};
use secrecy::SecretString;
use std::time::{Duration, SystemTime};

#[test]
fn csc_url_validation_enforces_public_https_ssrf_boundaries() {
    assert!(validate_csc_base_url("https://qtsp.example.eu/csc").is_ok());

    for bad in [
        "",
        "http://qtsp.example.eu",
        "https://localhost/csc",
        "https://127.0.0.1/csc",
        "https://10.0.0.1/csc",
        "https://169.254.169.254/latest",
        "https://[::1]/csc",
        "https://user:pass@qtsp.example.eu",
        "https://qtsp.example.eu#frag",
        "https://qtsp.local/csc",
    ] {
        assert_eq!(
            validate_csc_base_url(bad),
            Err(CscError::InvalidUrl),
            "expected InvalidUrl for {bad}"
        );
    }
}

#[test]
fn csc_oauth_pkce_rar_scal2_and_secret_redaction() {
    let pkce = generate_pkce_pair([0x11u8; 32]);
    let pkce_dbg = format!("{pkce:?}");
    assert!(!pkce_dbg.contains(pkce.expose_verifier()));
    assert!(pkce_dbg.contains("[REDACTED]"));

    let digest = vec![0xABu8; 32];
    let rar = build_credential_rar(
        Some("cred-1".into()),
        Some("eu_eidas_qes".into()),
        "2.16.840.1.101.3.4.2.1",
        &[(&digest, "invoice.pdf")],
    );
    assert_eq!(rar.detail_type, "credential");
    assert_eq!(rar.num_signatures, Some(1));
    assert_eq!(rar.document_digests.len(), 1);
    assert_eq!(rar.document_digests[0].label, "invoice.pdf");

    let oauth = CscOAuthConfig {
        client_id: "firmica".into(),
        redirect_uri: "http://127.0.0.1:49999/cb".into(),
        authorization_endpoint: "https://auth.qtsp.example.eu/authorize".into(),
        token_endpoint: "https://auth.qtsp.example.eu/token".into(),
        par_endpoint: Some("https://auth.qtsp.example.eu/par".into()),
        scope: "credential".into(),
    };
    let url = build_authorization_url(&oauth, "st-1", &pkce, Some(&[rar]), None).unwrap();
    let qs = url.query().unwrap();
    assert!(qs.contains("code_challenge_method=S256"));
    assert!(qs.contains("authorization_details="));

    // Secret redaction checks on Debug
    let auth_req = CscAuthorizeRequest {
        credential_id: "cred-1".into(),
        num_signatures: 1,
        hashes: vec![digest.clone()],
        hash_algorithm_oid: "2.16.840.1.101.3.4.2.1".into(),
        pin: Some(SecretString::from("SUPER_SECRET_PIN")),
        otp: Some(SecretString::from("SUPER_SECRET_OTP")),
        description: None,
    };
    let auth_dbg = format!("{auth_req:?}");
    assert!(!auth_dbg.contains("SUPER_SECRET_PIN"));
    assert!(!auth_dbg.contains("SUPER_SECRET_OTP"));

    let sign_req = CscSignHashRequest {
        credential_id: "cred-1".into(),
        sad: SecretString::from("SUPER_SECRET_SAD"),
        hashes: vec![digest.clone()],
        hash_algorithm_oid: "2.16.840.1.101.3.4.2.1".into(),
        sign_algo_oid: "1.2.840.10045.4.3.2".into(),
        sign_algo_params: None,
    };
    assert!(!format!("{sign_req:?}").contains("SUPER_SECRET_SAD"));

    let tok = CscOAuthTokenResponse {
        access_token: SecretString::from("SUPER_SECRET_ACCESS"),
        token_type: "Bearer".into(),
        expires_in: Some(300),
        refresh_token: Some(SecretString::from("SUPER_SECRET_REFRESH")),
        scope: Some("credential".into()),
    };
    let tok_dbg = format!("{tok:?}");
    assert!(!tok_dbg.contains("SUPER_SECRET_ACCESS"));
    assert!(!tok_dbg.contains("SUPER_SECRET_REFRESH"));

    // SCAL2 digest binding + expiration enforcement
    let now = SystemTime::now();
    let activation = CscSignatureActivation::new(
        "cred-1",
        SecretString::from("SUPER_SECRET_SAD"),
        "2.16.840.1.101.3.4.2.1",
        vec![digest.clone()],
        now,
        60,
    );
    assert!(!format!("{activation:?}").contains("SUPER_SECRET_SAD"));
    assert!(activation
        .verify_scal2_binding("2.16.840.1.101.3.4.2.1", &digest, now)
        .is_ok());
    assert_eq!(
        activation.verify_scal2_binding("2.16.840.1.101.3.4.2.1", &[0x00u8; 32], now),
        Err(CscError::ActivationMismatch)
    );
    assert_eq!(
        activation.verify_scal2_binding("2.16.840.1.101.3.4.2.2", &digest, now),
        Err(CscError::ActivationMismatch)
    );
    assert_eq!(
        activation.verify_scal2_binding(
            "2.16.840.1.101.3.4.2.1",
            &digest,
            now + Duration::from_secs(120)
        ),
        Err(CscError::ActivationMismatch)
    );
}
