use std::process::Command;

pub(super) fn ephemeral_tls(
    directory: &std::path::Path,
    subject_alt_name: &str,
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let certificate = directory.join("tls.pem");
    let key = directory.join("tls.key");
    let authority = directory.join("ca.pem");
    let authority_key = directory.join("ca.key");
    let request = directory.join("tls.csr");
    let extensions = directory.join("tls.ext");
    std::fs::write(
        &extensions,
        format!(
            "subjectAltName={subject_alt_name}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
        ),
    )
    .unwrap();
    for command in [
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=Firmica synthetic net CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
            ])
            .arg(&authority_key)
            .arg("-out")
            .arg(&authority),
        Command::new("openssl")
            .args([
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=Firmica synthetic net test",
                "-keyout",
            ])
            .arg(&key)
            .arg("-out")
            .arg(&request),
        Command::new("openssl")
            .args(["x509", "-req", "-days", "1", "-in"])
            .arg(&request)
            .arg("-CA")
            .arg(&authority)
            .arg("-CAkey")
            .arg(&authority_key)
            .arg("-CAcreateserial")
            .arg("-extfile")
            .arg(&extensions)
            .arg("-out")
            .arg(&certificate),
    ] {
        assert!(
            command
                .output()
                .expect("OpenSSL CLI is required for TLS tests")
                .status
                .success(),
            "cannot generate synthetic TLS credentials"
        );
    }
    (certificate, key, authority)
}
