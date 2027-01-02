use super::{
    session::Session, wire::decision_wire, Decision, PendingRequest, ProtocolError, TransportError,
};
use firmica_protocol::{
    Operation, ParseError, ProtocolRequest, MAX_URI_BYTES, MAX_WEBSOCKET_REQUEST_BYTES,
};
use futures_util::{SinkExt, StreamExt};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, watch, Mutex, Notify},
    time::timeout,
};
use tokio_rustls::{rustls, TlsAcceptor};
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        self,
        handshake::server::{Request, Response},
        protocol::{frame::coding::CloseCode, CloseFrame, Message, WebSocketConfig},
    },
};

pub(super) async fn handle(
    stream: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    origins: watch::Receiver<Arc<BTreeSet<String>>>,
    rejected_origins: Option<mpsc::Sender<String>>,
    session: Arc<Mutex<Session>>,
    activity_reset: Arc<Notify>,
    requests: mpsc::Sender<PendingRequest>,
) -> Result<(), TransportError> {
    let local_addr = stream.local_addr()?;
    let expected_ip_host = local_addr.to_string();
    let expected_localhost_host = format!("localhost:{}", local_addr.port());
    let acceptor = TlsAcceptor::from(tls);
    let stream = timeout(Duration::from_secs(5), acceptor.accept(stream))
        .await
        .map_err(|_| TransportError::Timeout)??;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WEBSOCKET_REQUEST_BYTES))
        .max_frame_size(Some(MAX_WEBSOCKET_REQUEST_BYTES))
        .max_write_buffer_size(
            firmica_protocol::signing::MAX_WEBSOCKET_RESPONSE_BYTES + 128 * 1024 + 14,
        );
    let mut origin = None;
    // Tungstenite requires its concrete HTTP ErrorResponse as the callback error type.
    #[allow(clippy::result_large_err)]
    let callback = |request: &Request, response: Response| {
        let mut headers = request.headers().get_all("origin").iter();
        let single_origin = headers
            .next()
            .and_then(|value| value.to_str().ok())
            .filter(|_| headers.next().is_none());
        let mut host_headers = request.headers().get_all("host").iter();
        let host_ok = host_headers
            .next()
            .and_then(|v| v.to_str().ok())
            .filter(|_| host_headers.next().is_none())
            .is_some_and(|h| {
                h == expected_ip_host.as_str()
                    || h.eq_ignore_ascii_case(expected_localhost_host.as_str())
            });
        let valid_target = host_ok && request.uri().path() == "/";
        let allowed = origins.borrow();
        if let Some(authorized) = single_origin
            .filter(|_| valid_target)
            .and_then(|value| allowed.get(value).cloned())
        {
            origin = Some(authorized);
            Ok(response)
        } else {
            if valid_target {
                if let (Some(observer), Some(candidate)) = (&rejected_origins, single_origin) {
                    if super::validate_origin(candidate).is_ok() {
                        let _ = observer.try_send(candidate.to_owned());
                    }
                }
            }
            Err(tungstenite::http::Response::builder()
                .status(403)
                .body(Some("Forbidden".into()))
                .unwrap())
        }
    };
    let mut socket = timeout(
        Duration::from_secs(5),
        accept_hdr_async_with_config(stream, callback, Some(config)),
    )
    .await
    .map_err(|_| TransportError::Timeout)??;
    let origin = origin.ok_or(TransportError::Origin)?;
    while let Some(message) = timeout(Duration::from_secs(60), socket.next())
        .await
        .map_err(|_| TransportError::Timeout)?
    {
        let message = message?;
        let Message::Text(message) = message else {
            if matches!(message, Message::Close(_)) {
                break;
            }
            if matches!(message, Message::Ping(_) | Message::Pong(_)) {
                continue;
            }
            break;
        };
        let mut state = session.lock().await;
        let version = state.bootstrap.version;
        // Parse document-bearing requests once. Authentication must not allocate
        // and decode a second copy of a large document merely to find its session.
        let request = message
            .starts_with("afirma://")
            .then(|| ProtocolRequest::parse_websocket(&message));
        if message.len() > MAX_URI_BYTES && !matches!(&request, Some(Ok(_))) {
            drop(state);
            socket
                .close(Some(CloseFrame {
                    code: CloseCode::Size,
                    reason: "invalid or oversized request".into(),
                }))
                .await?;
            break;
        }
        let authenticated = match &request {
            Some(Ok(request)) => request.parameter("idsession") == Some(state.bootstrap.session()),
            _ => state.authenticated(&message),
        };
        let origin_allowed = origins.borrow().contains(origin.as_str());
        let response = if !authenticated || !origin_allowed || !state.accept_origin(&origin) {
            ProtocolError::Session.wire(version)
        } else if message.starts_with("echo=-idsession=") {
            "OK".into()
        } else if message.starts_with("getresult?") {
            match state.result.as_mut().map(oneshot::Receiver::try_recv) {
                Some(Ok(decision)) => {
                    state.finish_operation();
                    decision_wire(decision, version)
                }
                Some(Err(oneshot::error::TryRecvError::Empty)) => "#wait".into(),
                Some(Err(oneshot::error::TryRecvError::Closed)) => {
                    state.finish_operation();
                    ProtocolError::Cancelled.wire(version)
                }
                None => ProtocolError::Unsupported.wire(version),
            }
        } else if !state.can_admit() {
            ProtocolError::Unsupported.wire(version)
        } else {
            match request.unwrap_or(Err(ParseError::Scheme)) {
                Ok(mut request)
                    if !matches!(request.operation, Operation::WebSocket | Operation::Service) =>
                {
                    // Operation URIs sent over WSS inherit the negotiated channel version.
                    request.version = version;
                    let (reply, result) = oneshot::channel();
                    if requests
                        .try_send(PendingRequest {
                            request,
                            browser_origin: origin.clone(),
                            reply,
                        })
                        .is_err()
                    {
                        ProtocolError::Unsupported.wire(version)
                    } else if state.bootstrap.asynchronous {
                        state.begin_operation(Some(result));
                        activity_reset.notify_one();
                        "#wait".into()
                    } else {
                        state.begin_operation(None);
                        activity_reset.notify_one();
                        drop(state);
                        let decision = timeout(Duration::from_secs(60), result)
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .unwrap_or(Decision::Reject);
                        session.lock().await.finish_operation();
                        socket
                            .send(Message::Text(decision_wire(decision, version).into()))
                            .await?;
                        continue;
                    }
                }
                Err(ParseError::Operation) => ProtocolError::Unsupported.wire(version),
                _ => ProtocolError::Parameters.wire(version),
            }
        };
        drop(state);
        socket.send(Message::Text(response.into())).await?;
    }
    Ok(())
}
