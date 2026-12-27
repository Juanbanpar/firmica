#![cfg(feature = "desktop")]

#[cfg(target_os = "linux")]
#[path = "websocket/browser.rs"]
mod browser;
mod support;

use firmica_protocol::{
    signing::{
        SaveRequest, SelectCertRequest, SelectCertResponse, SignAndSaveRequest, SignResponse,
    },
    Operation, MAX_URI_BYTES, MAX_WEBSOCKET_REQUEST_BYTES,
};
use firmica_transport::{Decision, TransportError};
use futures_util::{SinkExt, StreamExt};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use support::websocket::{Client, Peer, ORIGIN, SESSION};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};
use tokio_rustls::{rustls, TlsConnector};
use tokio_tungstenite::tungstenite::protocol::{
    frame::{
        coding::{CloseCode, Data, OpCode},
        Frame,
    },
    Message,
};

async fn received(socket: &mut Client) -> Message {
    timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

// Keep real time active during TLS and WebSocket I/O so the clock only jumps
// when the test explicitly advances it.
async fn elapse(seconds: u64) {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::time::resume();
}

#[tokio::test]
async fn synchronous_review_expires_without_a_decision() {
    let mut peer = Peer::with_origins("4", 3, &[ORIGIN]).await;
    let mut socket = peer.connect().await;
    socket
        .send(Message::Text(
            format!("afirma://cosign?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();

    elapse(59).await;
    assert!(!pending.reply.is_closed());
    elapse(2).await;
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "CANCEL");
    assert!(pending.reply.send(Decision::Reject).is_err());
}

#[tokio::test]
async fn asynchronous_review_survives_reconnect_until_listener_expires() {
    let mut peer = Peer::start().await;
    let mut socket = peer.connect().await;
    let sign = Message::Text(format!("afirma://sign?idsession={SESSION}&dat=AA==").into());
    socket.send(sign.clone()).await.unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    let mut pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    socket.close(None).await.unwrap();
    drop(socket);

    elapse(119).await;
    let mut socket = peer.connect().await;
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    socket.send(sign).await.unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
    assert!(peer.requests.try_recv().is_err());

    elapse(2).await;
    timeout(Duration::from_secs(5), pending.reply.closed())
        .await
        .unwrap();
    assert!(pending
        .reply
        .send(Decision::Signed(SignResponse::new(b"A", b"B").unwrap()))
        .is_err());
    timeout(Duration::from_secs(5), &mut peer.task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn concurrent_connections_admit_and_deliver_only_once() {
    async fn exchange(socket: &mut Client, message: &str) -> String {
        socket.send(Message::Text(message.into())).await.unwrap();
        received(socket).await.into_text().unwrap().to_string()
    }

    let mut peer = Peer::start().await;
    let mut first = peer.connect().await;
    let mut second = peer.connect().await;
    let sign = format!("afirma://sign?idsession={SESSION}&dat=AA==");
    let (left, right) = tokio::join!(exchange(&mut first, &sign), exchange(&mut second, &sign));
    let unsupported = "err-00:=AF600002 - Operation not supported";
    let mut replies = [left.as_str(), right.as_str()];
    replies.sort_unstable();
    assert_eq!(replies, ["#wait", unsupported]);

    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.request.parameter("dat"), Some("AA=="));
    assert!(peer.requests.try_recv().is_err());
    pending
        .reply
        .send(Decision::Signed(SignResponse::new(b"A", b"B").unwrap()))
        .unwrap();

    let poll = format!("getresult?idsession={SESSION}");
    let (left, right) = tokio::join!(exchange(&mut first, &poll), exchange(&mut second, &poll));
    let mut replies = [left.as_str(), right.as_str()];
    replies.sort_unstable();
    assert_eq!(replies, ["QQ==|Qg==", unsupported]);
}

#[tokio::test]
async fn listener_certificate_requires_explicit_trust() {
    let peer = Peer::start().await;
    #[allow(deprecated)]
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let stream = TcpStream::connect(peer.address).await.unwrap();
    let error = TlsConnector::from(Arc::new(client))
        .connect("127.0.0.1".try_into().unwrap(), stream)
        .await
        .unwrap_err();
    assert!(matches!(
        error.get_ref().and_then(|error| error.downcast_ref()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    ));
    peer.connect().await;
}

#[tokio::test]
async fn exact_origin_authorization_binds_a_session_and_its_result() {
    const OTHER: &str = "https://other.invalid:8443";
    const INVALID_SESSION: &str = "err-00:=AF620010 - Invalid WebSocket session";
    let mut peer = Peer::with_origins("4", 4, &[ORIGIN, OTHER]).await;
    for headers in [
        &[][..],
        &["https://example.invalid:443"],
        &["https://other.invalid"],
        &["https://sub.example.invalid"],
        &[ORIGIN, OTHER],
        &[ORIGIN, ORIGIN],
    ] {
        let error = peer.connect_with_origins(headers).await.unwrap_err();
        assert!(matches!(
            error,
            tokio_tungstenite::tungstenite::Error::Http(response)
                if response.status() == 403
        ));
    }

    let mut first = peer.connect().await;
    first
        .send(Message::Text("echo=-idsession=wrong@EOF".into()))
        .await
        .unwrap();
    assert_eq!(
        received(&mut first).await.to_text().unwrap(),
        INVALID_SESSION
    );

    let mut owner = peer.connect_with_origins(&[OTHER]).await.unwrap();
    let echo = format!("echo=-idsession={SESSION}@EOF");
    owner
        .send(Message::Text(echo.clone().into()))
        .await
        .unwrap();
    assert_eq!(received(&mut owner).await.to_text().unwrap(), "OK");
    first.send(Message::Text(echo.into())).await.unwrap();
    assert_eq!(
        received(&mut first).await.to_text().unwrap(),
        INVALID_SESSION
    );

    owner
        .send(Message::Text(
            format!("afirma://sign?idsession={SESSION}&dat=AA==").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut owner).await.to_text().unwrap(), "#wait");
    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.browser_origin, OTHER);
    pending.reply.send(Decision::Reject).unwrap();
    owner.close(None).await.unwrap();
    let poll = format!("getresult?idsession={SESSION}");
    first
        .send(Message::Text(poll.clone().into()))
        .await
        .unwrap();
    assert_eq!(
        received(&mut first).await.to_text().unwrap(),
        INVALID_SESSION
    );
    let mut owner = peer.connect_with_origins(&[OTHER]).await.unwrap();
    owner
        .send(Message::Text(poll.clone().into()))
        .await
        .unwrap();
    assert_eq!(
        received(&mut owner).await.to_text().unwrap(),
        "err-11:=AF500001 - Operation cancelled by user"
    );
    owner.send(Message::Text(poll.into())).await.unwrap();
    assert_eq!(
        received(&mut owner).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
}

#[tokio::test]
async fn large_requests_authenticate_and_work_with_whole_or_fragmented_messages() {
    let mut peer = Peer::start().await;
    let mut socket = peer.connect().await;
    let data = "A".repeat(1024 * 1024);
    let wrong = format!("afirma://sign?idsession=wrong&dat={data}");
    socket.send(Message::Text(wrong.into())).await.unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF620010 - Invalid WebSocket session"
    );
    assert!(peer.requests.try_recv().is_err());
    socket.close(None).await.unwrap();
    for fragmented in [false, true] {
        // Each bootstrap permits one operation, so use a fresh server after the first.
        if fragmented {
            peer = Peer::start().await;
        }
        let mut socket = peer.connect().await;
        let uri = format!("afirma://sign?idsession={SESSION}&dat={data}");
        if fragmented {
            let middle = uri.len() / 2;
            socket
                .send(Message::Frame(Frame::message(
                    uri.as_bytes()[..middle].to_vec(),
                    OpCode::Data(Data::Text),
                    false,
                )))
                .await
                .unwrap();
            assert!(peer.requests.try_recv().is_err());
            socket
                .send(Message::Frame(Frame::message(
                    uri.as_bytes()[middle..].to_vec(),
                    OpCode::Data(Data::Continue),
                    true,
                )))
                .await
                .unwrap();
        } else {
            socket.send(Message::Text(uri.into())).await.unwrap();
        }
        assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
        let pending = timeout(Duration::from_secs(5), peer.requests.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pending.request.parameter("dat"), Some(data.as_str()));
        pending.reply.send(Decision::Reject).unwrap();
        socket
            .send(Message::Text(
                format!("getresult?idsession={SESSION}&extra=unexpected").into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            received(&mut socket).await.to_text().unwrap(),
            "err-00:=AF620010 - Invalid WebSocket session",
        );
        socket
            .send(Message::Text(
                format!("getresult?idsession={SESSION}").into(),
            ))
            .await
            .unwrap();
        assert_eq!(
            received(&mut socket).await.to_text().unwrap(),
            "err-11:=AF500001 - Operation cancelled by user"
        );
    }
}

#[tokio::test]
async fn oversized_metadata_and_frames_never_reach_the_application() {
    let mut peer = Peer::start().await;
    let mut socket = peer.connect().await;
    socket
        .send(Message::Text(
            format!(
                "afirma://sign?idsession={SESSION}&unknown={}",
                "x".repeat(MAX_URI_BYTES)
            )
            .into(),
        ))
        .await
        .unwrap();
    assert!(
        matches!(received(&mut socket).await, Message::Close(Some(frame)) if frame.code == CloseCode::Size)
    );
    assert!(peer.requests.try_recv().is_err());
    let mut socket = peer.connect().await;
    // A masked text frame header declaring too much payload must be rejected
    // before the server receives or allocates the advertised body.
    let mut header = vec![0x81, 0xff];
    header.extend_from_slice(&((MAX_WEBSOCKET_REQUEST_BYTES + 1) as u64).to_be_bytes());
    header.extend_from_slice(&[0; 4]);
    socket.get_mut().write_all(&header).await.unwrap();
    socket.get_mut().flush().await.unwrap();
    let response = timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap();
    assert!(matches!(
        response,
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    assert!(peer.requests.try_recv().is_err());
    let mut socket = peer.connect().await;
    let chunk_bytes = 1024 * 1024;
    let fragments = MAX_WEBSOCKET_REQUEST_BYTES / chunk_bytes + 1;
    for index in 0..fragments {
        socket
            .send(Message::Frame(Frame::message(
                vec![b'A'; chunk_bytes],
                OpCode::Data(if index == 0 {
                    Data::Text
                } else {
                    Data::Continue
                }),
                index + 1 == fragments,
            )))
            .await
            .unwrap();
    }
    // Individually valid frames must not bypass the aggregate message limit.
    let response = timeout(Duration::from_secs(5), socket.next())
        .await
        .unwrap();
    assert!(matches!(
        response,
        None | Some(Err(_)) | Some(Ok(Message::Close(_)))
    ));
    assert!(peer.requests.try_recv().is_err());
    // Invalid connections must not consume the one permitted operation.
    let mut socket = peer.connect().await;
    socket
        .send(Message::Text(
            format!("afirma://sign?idsession={SESSION}&dat=AA==").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    assert!(timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn managed_listener_reports_only_canonical_rejected_origins_with_403() {
    let (mut peer, mut rejected_rx) = Peer::managed(&[]).await;

    // Non-canonical, duplicate, and wrong-path origins get 403 and are not reported.
    assert!(peer.connect_with_origins(&["null"]).await.is_err());
    assert!(peer.connect_with_origins(&["file:///tmp"]).await.is_err());
    assert!(peer
        .connect_path("/other", &["https://sede.example.gob.es"])
        .await
        .is_err());
    assert!(peer
        .connect_with_origins(&["https://a.example.invalid", "https://b.example.invalid"])
        .await
        .is_err());
    assert!(rejected_rx.try_recv().is_err());

    // Canonical unauthorized origin gets 403 and is reported to the observer.
    let err = peer
        .connect_with_origins(&["https://sede.example.gob.es"])
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        tokio_tungstenite::tungstenite::Error::Http(response) if response.status() == 403
    ));
    assert_eq!(
        timeout(Duration::from_secs(5), rejected_rx.recv())
            .await
            .unwrap()
            .as_deref(),
        Some("https://sede.example.gob.es")
    );
    assert!(peer.requests.try_recv().is_err());
}

#[tokio::test]
async fn select_cert_delivers_certificate_and_rejects_replay() {
    let mut peer = Peer::start().await;
    let mut socket = peer.connect().await;
    let uri = format!("afirma://selectcert?op=selectcert&idsession={SESSION}&sticky=false");
    socket
        .send(Message::Text(uri.clone().into()))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");

    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.request.operation, Operation::SelectCert);
    assert!(SelectCertRequest::decode(&pending.request).is_ok());

    pending
        .reply
        .send(Decision::SelectedCertificate(
            SelectCertResponse::new(&[0x30, 0xfb, 0xff]).unwrap(),
        ))
        .unwrap();

    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "MPv_");

    // Replaying getresult after delivery must fail closed.
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
    // A sequential second operation on the same authenticated, origin-pinned
    // session is admitted for fresh review, while a concurrent third while
    // in-flight is rejected.
    socket
        .send(Message::Text(uri.clone().into()))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    let second = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    socket.send(Message::Text(uri.into())).await.unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
    assert!(peer.requests.try_recv().is_err());
    second.reply.send(Decision::Reject).unwrap();
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-11:=AF500001 - Operation cancelled by user"
    );
}

#[tokio::test]
async fn save_and_sign_and_save_deliver_results_and_reject_replay() {
    // 1. afirma://save -> Decision::Saved -> "OK", then sequential afirma://signandsave
    //    on the same authenticated WSS session -> "<cert>|<sig>".
    let mut peer = Peer::start().await;
    let mut socket = peer.connect().await;
    let save_uri =
        format!("afirma://save?op=save&idsession={SESSION}&filename=receipt.bin&dat=AA==");
    socket
        .send(Message::Text(save_uri.clone().into()))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.request.operation, Operation::Save);
    assert_eq!(
        SaveRequest::decode(&pending.request).unwrap().filename(),
        Some("receipt.bin")
    );
    // Concurrent operation while save is pending must fail closed.
    socket.send(Message::Text(save_uri.into())).await.unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
    pending.reply.send(Decision::Saved).unwrap();
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "OK");
    // Replaying getresult after delivery must fail closed.
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
    assert!(peer.requests.try_recv().is_err());

    // 2. Sequential afirma://signandsave on the same session -> "<cert>|<sig>".
    let sign_and_save_uri = format!(
        "afirma://signandsave?op=signandsave&cop=sign&idsession={SESSION}&format=CAdES&algorithm=SHA256withRSA&filename=signed.csig&dat=AA=="
    );
    socket
        .send(Message::Text(sign_and_save_uri.into()))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.request.operation, Operation::SignAndSave);
    assert_eq!(
        SignAndSaveRequest::decode(&pending.request)
            .unwrap()
            .filename(),
        Some("signed.csig")
    );
    pending
        .reply
        .send(Decision::Signed(SignResponse::new(b"A", b"B").unwrap()))
        .unwrap();
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "QQ==|Qg==");
    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF600002 - Operation not supported"
    );
    assert!(peer.requests.try_recv().is_err());
}

#[tokio::test]
async fn managed_listener_live_origin_update_busy_tracking_and_shutdown() {
    const PORTAL: &str = "https://sede.example.gob.es";
    let (mut peer, mut rejected_rx) = Peer::managed(&[]).await;
    assert!(!peer.control.is_busy());

    // Unauthorized portal gets 403 and is reported.
    assert!(peer.connect_with_origins(&[PORTAL]).await.is_err());
    assert_eq!(
        timeout(Duration::from_secs(5), rejected_rx.recv())
            .await
            .unwrap()
            .as_deref(),
        Some(PORTAL)
    );

    // Invalid origins are rejected by update_origins.
    assert!(matches!(
        peer.control
            .update_origins(BTreeSet::from(["https://*.gob.es".into()])),
        Err(TransportError::Origin)
    ));

    // Authorizing the portal takes effect immediately on the running listener.
    peer.control
        .update_origins(BTreeSet::from([PORTAL.into()]))
        .unwrap();
    let mut socket = peer.connect_with_origins(&[PORTAL]).await.unwrap();
    socket
        .send(Message::Text(
            format!("afirma://selectcert?op=selectcert&idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "#wait");
    assert!(peer.control.is_busy());

    let pending = timeout(Duration::from_secs(5), peer.requests.recv())
        .await
        .unwrap()
        .unwrap();
    pending
        .reply
        .send(Decision::SelectedCertificate(
            SelectCertResponse::new(&[0x30, 0x00]).unwrap(),
        ))
        .unwrap();
    // Still busy until the browser retrieves the result via getresult?.
    assert!(peer.control.is_busy());

    socket
        .send(Message::Text(
            format!("getresult?idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(received(&mut socket).await.to_text().unwrap(), "MAA=");
    assert!(!peer.control.is_busy());

    // Revoking the origin immediately blocks further operations on the open socket.
    peer.control.update_origins(BTreeSet::new()).unwrap();
    socket
        .send(Message::Text(
            format!("afirma://selectcert?op=selectcert&idsession={SESSION}").into(),
        ))
        .await
        .unwrap();
    assert_eq!(
        received(&mut socket).await.to_text().unwrap(),
        "err-00:=AF620010 - Invalid WebSocket session"
    );
    assert!(peer.requests.try_recv().is_err());

    // Explicit shutdown terminates an idle listener immediately.
    peer.control.shutdown();
    timeout(Duration::from_secs(2), &mut peer.task)
        .await
        .unwrap()
        .unwrap();

    // Immutable Server::bind_origins listeners must reject live origin updates.
    let immutable = Peer::start().await;
    assert!(matches!(
        immutable
            .control
            .update_origins(BTreeSet::from([PORTAL.into()])),
        Err(TransportError::Origin)
    ));
}
