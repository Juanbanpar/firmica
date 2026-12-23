use firmica_net::{validate_status_list_url, StatusListFetchError};

#[test]
fn status_list_url_enforces_public_https_ssrf_boundaries() {
    assert!(validate_status_list_url("https://status.example.eu/lists/1").is_ok());

    for rejected in [
        "",
        "http://status.example.eu/lists/1",
        "https://localhost/lists/1",
        "https://127.0.0.1/lists/1",
        "https://10.0.0.1/lists/1",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/lists/1",
        "https://user:pass@status.example.eu/lists/1",
        "https://status.example.eu/lists/1#frag",
        "https://internal.local/lists/1",
    ] {
        assert_eq!(
            validate_status_list_url(rejected),
            Err(StatusListFetchError::InvalidUrl),
            "expected InvalidUrl for {rejected}"
        );
    }
}
