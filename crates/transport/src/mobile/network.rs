use super::Error;
use firmica_net::{is_public_ip, ProxyConfig};
use reqwest::{redirect::Policy, Client};
use std::{net::SocketAddr, time::Duration};
use url::Url;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) async fn exchange(
    endpoint: &Url,
    fields: &[(&str, &str)],
    maximum: usize,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, Error> {
    let host = endpoint.host_str().ok_or(Error::Endpoint)?;
    let client = if let Some(proxy) = proxy.filter(|cfg| !cfg.bypasses_host(host)) {
        let reqwest_proxy = reqwest_proxy_from_config(proxy)?;
        Client::builder()
            .no_proxy()
            .proxy(reqwest_proxy)
            .https_only(true)
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|_| Error::Connection)?
    } else {
        let port = endpoint.port_or_known_default().ok_or(Error::Endpoint)?;
        let resolved = tokio::net::lookup_host((host, port))
            .await
            .map_err(|_| Error::Connection)?;
        let mut addresses = Vec::new();
        for address in resolved {
            if !is_public_ip(address.ip()) {
                return Err(Error::Address);
            }
            if addresses.contains(&address) {
                continue;
            }
            if addresses.len() >= MAX_ADDRESSES {
                return Err(Error::Address);
            }
            addresses.push(address);
        }
        if addresses.is_empty() {
            return Err(Error::Connection);
        }
        client(host, &addresses)
            .build()
            .map_err(|_| Error::Connection)?
    };
    post(&client, endpoint, fields, maximum).await
}

fn client(host: &str, addresses: &[SocketAddr]) -> reqwest::ClientBuilder {
    // Pin the addresses checked above while retaining the URL host for TLS.
    Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .resolve_to_addrs(host, addresses)
}

async fn post(
    client: &Client,
    endpoint: &Url,
    fields: &[(&str, &str)],
    maximum: usize,
) -> Result<Vec<u8>, Error> {
    let mut response = client
        .post(endpoint.clone())
        .form(fields)
        .send()
        .await
        .map_err(request_error)?;
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|length| length > maximum as u64)
    {
        return Err(Error::Response);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(request_error)? {
        if chunk.len() > maximum - body.len() {
            return Err(Error::Response);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn reqwest_proxy_from_config(proxy: &ProxyConfig) -> Result<reqwest::Proxy, Error> {
    let mut base = proxy.url().clone();
    let username = (!base.username().is_empty())
        .then(|| percent_decode_utf8(base.username()))
        .transpose()?;
    let password = base.password().map(percent_decode_utf8).transpose()?;
    let _ = base.set_username("");
    let _ = base.set_password(None);
    let mut reqwest_proxy = reqwest::Proxy::https(base.as_str()).map_err(|_| Error::Connection)?;
    if let Some(user) = username {
        reqwest_proxy = reqwest_proxy.basic_auth(&user, password.as_deref().unwrap_or(""));
    }
    Ok(reqwest_proxy)
}

fn percent_decode_utf8(input: &str) -> Result<String, Error> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(Error::Connection);
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| Error::Connection)?;
            let value = u8::from_str_radix(hex, 16).map_err(|_| Error::Connection)?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| Error::Connection)
}

fn request_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Connection
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, sync::Arc};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    use tokio_rustls::{
        rustls::{
            self,
            pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        },
        TlsAcceptor,
    };

    #[test]
    fn dns_policy_rejects_nonpublic_destinations() {
        for local in [
            "127.0.0.1",
            "10.1.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.1.1",
            "198.18.0.1",
            "192.0.2.1",
            "224.1.1.1",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "2002::1",
        ] {
            assert!(!is_public_ip(local.parse().unwrap()), "{local}");
        }
        for public in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_public_ip(public.parse().unwrap()), "{public}");
        }
    }

    #[tokio::test]
    async fn servlet_post_checks_tls_redirects_and_response_bounds() {
        let directory = tempfile::tempdir().unwrap();
        let (cert, key, ca) =
            crate::test_tls::ephemeral_tls(directory.path(), "DNS:signature.example");
        let certs = CertificateDer::pem_file_iter(cert)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(key).unwrap();
        #[allow(deprecated)]
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let ca = reqwest::Certificate::from_pem(&std::fs::read(ca).unwrap()).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = url::Url::parse(&format!(
            "https://signature.example:{}/store",
            address.port()
        ))
        .unwrap();
        // Loopback is only used by this fixture. Production calls exchange, which
        // rejects loopback answers before constructing the pinned client.
        let client = client("signature.example", &[address])
            .add_root_certificate(ca)
            .build()
            .unwrap();
        let responses = [
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK\n",
        "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nLocation: https://other.example/\r\nConnection: close\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nabc123\r\n0\r\n\r\n",
    ];
        let server = tokio::spawn(async move {
            for response in responses {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls = BufReader::new(acceptor.accept(stream).await.unwrap());
                let mut line = String::new();
                tls.read_line(&mut line).await.unwrap();
                assert_eq!(line, "POST /store HTTP/1.1\r\n");
                let mut length = None;
                loop {
                    line.clear();
                    assert_ne!(tls.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length: ")
                    {
                        length = Some(value.trim_end().parse::<usize>().unwrap());
                    }
                }
                let mut body = vec![0; length.unwrap()];
                tls.read_exact(&mut body).await.unwrap();
                assert_eq!(&body, b"op=put&v=1_0&id=first123&dat=QQ%3D%3D%7CQg%3D%3D");
                tls.get_mut().write_all(response.as_bytes()).await.unwrap();
                tls.get_mut().shutdown().await.unwrap();
            }
        });
        let fields = [
            ("op", "put"),
            ("v", "1_0"),
            ("id", "first123"),
            ("dat", "QQ==|Qg=="),
        ];
        assert_eq!(post(&client, &url, &fields, 5).await.unwrap(), b"OK\n");
        for _ in 0..2 {
            assert_eq!(post(&client, &url, &fields, 5).await, Err(Error::Response));
        }
        server.await.unwrap();
    }
}
