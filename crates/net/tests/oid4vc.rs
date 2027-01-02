use firmica_eaa::{CredentialRequest, VpTokenResponse};
use firmica_net::{validate_oid4vc_url, Oid4vcClient, Oid4vcNetError};
use secrecy::SecretString;

#[test]
fn oid4vc_url_validation_enforces_public_https_ssrf_boundaries() {
    assert!(
        validate_oid4vc_url("https://issuer.example.eu/.well-known/openid-credential-issuer")
            .is_ok()
    );
    assert!(validate_oid4vc_url("https://1.1.1.1/credential").is_ok());

    for bad in [
        "",
        "http://issuer.example.eu/offer",
        "https://localhost/offer",
        "https://sub.localhost/offer",
        "https://issuer.local/offer",
        "https://issuer.internal/offer",
        "https://127.0.0.1/offer",
        "https://10.0.0.1/offer",
        "https://172.16.0.1/offer",
        "https://192.168.1.1/offer",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/offer",
        "https://[::1]/offer",
        "https://[fd00::1]/offer",
        "https://[fe80::1]/offer",
        "https://user:pass@issuer.example.eu/offer",
        "https://issuer.example.eu/offer#fragment",
        "https://issuer.example.eu/offer\r\n",
    ] {
        assert_eq!(
            validate_oid4vc_url(bad),
            Err(Oid4vcNetError::InvalidUrl),
            "expected InvalidUrl for {bad}"
        );
    }
}

#[tokio::test]
async fn oid4vc_async_helpers_reject_private_and_loopback_urls_before_network() {
    let token = SecretString::from("bearer-secret");
    let cred_req = CredentialRequest {
        credential_configuration_id: Some("eu_pid".into()),
        ..Default::default()
    };
    let mut vp_resp = VpTokenResponse::new(Some("st".into()));
    vp_resp.add_sd_jwt("pid", "a.b.c~".into());

    let client = Oid4vcClient::new(None);

    assert_eq!(
        client
            .fetch_credential_offer("https://127.0.0.1/offer")
            .await,
        Err(Oid4vcNetError::InvalidUrl)
    );
    assert_eq!(
        client
            .fetch_issuer_metadata("https://localhost/issuer")
            .await,
        Err(Oid4vcNetError::InvalidUrl)
    );
    assert_eq!(
        client
            .request_c_nonce("http://issuer.example.eu/nonce")
            .await,
        Err(Oid4vcNetError::InvalidUrl)
    );
    assert_eq!(
        client
            .request_credential("https://169.254.169.254/credential", &token, &cred_req)
            .await,
        Err(Oid4vcNetError::InvalidUrl)
    );
    assert_eq!(
        client
            .fetch_vp_request_object(
                "https://10.0.0.1/req",
                "x509_san_dns:rp.example.eu",
                None,
                None,
                None,
            )
            .await,
        Err(Oid4vcNetError::InvalidUrl)
    );
    assert_eq!(
        client
            .post_vp_response("https://[::1]/vp/post", &vp_resp)
            .await,
        Err(Oid4vcNetError::InvalidUrl)
    );
}
