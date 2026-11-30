use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;

fn invocation(session: &str) -> MobileInvocation {
    let cipher = STANDARD.encode(
        serde_json::json!({
            "algo": "AES",
            "key": STANDARD.encode([1u8; 32]),
            "iv": STANDARD.encode([2u8; 16])
        })
        .to_string(),
    );
    let mut url = url::Url::parse("afirma://sign").unwrap();
    url.query_pairs_mut()
        .append_pair("jvc", "4")
        .append_pair("stservlet", "https://signature.example/store")
        .append_pair("rtservlet", "https://signature.example/read")
        .append_pair("fileid", "document123")
        .append_pair("rid", session)
        .append_pair("cipher", &cipher);
    MobileInvocation::parse(url.as_str()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn authorization_binds_destinations_session_cancellation_and_expiry() {
    let storage = Servlet::parse("https://signature.example/store").unwrap();
    let accepted = Servlet::parse("https://signature.example/read").unwrap();
    let wrong = Servlet::parse("https://signature.example/different").unwrap();
    let received = Instant::now().into_std();
    assert!(matches!(
        MobileSession::authorize(
            invocation("first123"),
            &EndpointPair::new(storage.clone(), wrong),
            received
        ),
        Err(Error::Endpoint)
    ));
    let pair = EndpointPair::new(storage, accepted);
    let session = MobileSession::authorize(invocation("first123"), &pair, received).unwrap();
    let foreign = invocation("other123").encode_cancellation();
    assert_eq!(
        session.deliver(Arc::new(foreign)).await,
        Err(Error::Binding)
    );

    let cancellation = session.invocation().encode_cancellation();
    session.cancel();
    assert_eq!(
        session.deliver(Arc::new(cancellation)).await,
        Err(Error::Cancelled)
    );

    tokio::time::advance(SESSION_LIFETIME).await;
    assert!(matches!(
        MobileSession::authorize(invocation("first123"), &pair, received),
        Err(Error::Expired)
    ));
}

#[tokio::test]
async fn a_failed_delivery_can_retry_only_the_original_result() {
    let pair = EndpointPair::new(
        Servlet::parse("https://signature.example/store").unwrap(),
        Servlet::parse("https://signature.example/read").unwrap(),
    );
    let active =
        MobileSession::authorize(invocation("first123"), &pair, Instant::now().into_std()).unwrap();
    let original = Arc::new(
        active
            .invocation()
            .encode_signature(b"synthetic certificate", b"signature")
            .unwrap(),
    );
    let other = Arc::new(active.invocation().encode_cancellation());
    assert_eq!(
        active
            .deliver_with(original.clone(), |_| async { Err(Error::Connection) })
            .await,
        Err(Error::Connection)
    );
    assert_eq!(
        active
            .deliver_with(other, |_| async {
                panic!("a different result reached the network")
            })
            .await,
        Err(Error::Binding)
    );
    active
        .deliver_with(original.clone(), |message| async move {
            assert!(message.message().contains('|'));
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(
        active
            .deliver_with(original, |_| async {
                panic!("an acknowledged result reached the network")
            })
            .await,
        Err(Error::Completed)
    );
}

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
        assert!(!network::is_public(local.parse().unwrap()), "{local}");
    }
    for public in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
        assert!(network::is_public(public.parse().unwrap()), "{public}");
    }
}

#[tokio::test]
async fn servlet_post_checks_tls_redirects_and_response_bounds() {
    let directory = tempfile::tempdir().unwrap();
    let (cert, key, ca) =
        crate::transfer_tests::ephemeral_tls(directory.path(), "DNS:signature.example");
    let acceptor = TlsAcceptor::from(crate::load_tls(&cert, &key).unwrap());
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
    let client = network::client("signature.example", &[address])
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
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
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
    assert_eq!(
        network::post(&client, &url, &fields, 5).await.unwrap(),
        b"OK\n"
    );
    for _ in 0..2 {
        assert_eq!(
            network::post(&client, &url, &fields, 5).await,
            Err(Error::Response)
        );
    }
    server.await.unwrap();
}
