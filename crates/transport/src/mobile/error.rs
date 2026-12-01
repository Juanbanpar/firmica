use firmica_protocol::mobile::MobileError;
use thiserror::Error;

/// Static exchange failures. Remote response bodies and URLs are excluded from diagnostics.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// The destinations do not match the locally approved pair.
    #[error("intermediate-server destination was not authorized")]
    Endpoint,
    /// A resolved address is local, private or otherwise unsuitable.
    #[error("intermediate-server address is not public")]
    Address,
    /// The request or result belongs to a different session.
    #[error("intermediate-server session did not match")]
    Binding,
    /// The storage servlet already acknowledged this session.
    #[error("mobile signing result was already acknowledged")]
    Completed,
    /// The original local invocation deadline elapsed.
    #[error("mobile signing session expired")]
    Expired,
    /// Local cancellation invalidated the session.
    #[error("mobile signing session was cancelled")]
    Cancelled,
    /// A single exchange timed out before the session expired.
    #[error("intermediate-server operation timed out")]
    Timeout,
    /// DNS, TLS or I/O failed.
    #[error("cannot connect to the intermediate server")]
    Connection,
    /// The server returned an unexpected HTTP status, body or acknowledgement.
    #[error("invalid intermediate-server response")]
    Response,
    /// The encrypted signing parameters did not pass protocol validation.
    #[error(transparent)]
    Protocol(#[from] MobileError),
}
