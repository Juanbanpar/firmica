//! In-memory protocol boundary for the repository fuzz targets.

use super::session::Session;
use firmica_protocol::{ProtocolRequest, WebSocketBootstrap};
use std::sync::{atomic::AtomicBool, Arc, LazyLock};

/// Exercises control-message authentication and parsing of document-bearing messages.
pub fn authenticates_message(message: &str) -> bool {
    static BOOTSTRAP: LazyLock<WebSocketBootstrap> = LazyLock::new(|| {
        let request = ProtocolRequest::parse(
            "afirma://websocket?v=4&jvc=4&ports=49152&idsession=syntheticSession",
        )
        .unwrap();
        WebSocketBootstrap::from_request(&request).unwrap()
    });
    let session = Session::new(BOOTSTRAP.clone(), Arc::new(AtomicBool::new(false)));
    let parsed = message
        .starts_with("afirma://")
        .then(|| ProtocolRequest::parse_websocket(message));
    match parsed {
        Some(Ok(request)) => request.parameter("idsession") == Some(session.bootstrap.session()),
        _ => session.authenticated(message),
    }
}
