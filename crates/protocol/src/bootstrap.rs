use crate::{Operation, ParseError, ProtocolRequest, ProtocolVersion};
use std::fmt;

/// Validated channel bootstrap for protocol 4.x local WebSocket sessions.
/// Debug output never includes the session identifier.
#[derive(Clone)]
pub struct WebSocketBootstrap {
    pub version: ProtocolVersion,
    pub ports: Vec<u16>,
    session: String,
    pub asynchronous: bool,
}

impl fmt::Debug for WebSocketBootstrap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebSocketBootstrap")
            .field("version", &self.version)
            .field("ports", &self.ports)
            .field("asynchronous", &self.asynchronous)
            .finish_non_exhaustive()
    }
}

impl WebSocketBootstrap {
    /// Construct and validate a [`WebSocketBootstrap`] directly without synthesizing an
    /// `afirma://` URI (useful for embedders and integration tests).
    ///
    /// Enforces protocol 4.x, 1–3 unprivileged ports (`>= 1024`), and a 16–128 byte
    /// ASCII alphanumeric session identifier.
    pub fn new(
        version: ProtocolVersion,
        ports: Vec<u16>,
        session: impl Into<String>,
        asynchronous: bool,
    ) -> Result<Self, ParseError> {
        if version.major != 4 || version.minor > 1 {
            return Err(ParseError::Version);
        }
        let session = session.into();
        if !(16..=128).contains(&session.len())
            || !session.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(ParseError::Session);
        }
        if ports.is_empty() || ports.len() > 3 || ports.iter().any(|p| *p < 1024) {
            return Err(ParseError::Ports);
        }
        // Match `from_request`: asynchronous protocol always uses at least version 4.1.
        let version = if asynchronous && version.minor == 0 {
            ProtocolVersion { major: 4, minor: 1 }
        } else {
            version
        };
        Ok(Self {
            version,
            ports,
            session,
            asynchronous,
        })
    }

    /// Requires protocol 4/4.1, an ASCII alphanumeric session and 1–3 unprivileged ports.
    /// AutoScript compatibility codes above 3 use asynchronous protocol 4.1, even
    /// when the bootstrap advertises 4. The pinned client uses this form so it can
    /// still launch AutoFirma releases that predate minor protocol versions.
    pub fn from_request(request: &ProtocolRequest) -> Result<Self, ParseError> {
        if request.operation != Operation::WebSocket || request.version.major != 4 {
            return Err(ParseError::Version);
        }
        let session = request.parameter("idsession").ok_or(ParseError::Session)?;
        if !(16..=128).contains(&session.len())
            || !session.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(ParseError::Session);
        }
        let ports: Vec<u16> = request
            .parameter("ports")
            .ok_or(ParseError::Ports)?
            .split(',')
            .map(|v| v.parse().map_err(|_| ParseError::Ports))
            .collect::<Result<_, _>>()?;
        if ports.is_empty() || ports.len() > 3 || ports.iter().any(|p| *p < 1024) {
            return Err(ParseError::Ports);
        }
        let jvc = request.parameter("jvc").unwrap_or("1");
        if !jvc.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(ParseError::Version);
        }
        let jvc: i32 = jvc.parse().map_err(|_| ParseError::Version)?;
        if jvc == 0 {
            return Err(ParseError::Version);
        }
        let asynchronous = jvc > 3;
        Ok(Self {
            version: if asynchronous {
                ProtocolVersion { major: 4, minor: 1 }
            } else {
                request.version
            },
            ports,
            session: session.to_owned(),
            asynchronous,
        })
    }

    /// Session secret for exact comparison at the transport boundary.
    pub fn session(&self) -> &str {
        &self.session
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_new_validates_version_ports_session_and_async_upgrade() {
        let session = "AbCdEf0123456789";
        let sync = WebSocketBootstrap::new(
            ProtocolVersion { major: 4, minor: 0 },
            vec![63117],
            session,
            false,
        )
        .unwrap();
        assert_eq!(sync.version, ProtocolVersion { major: 4, minor: 0 });
        assert!(!sync.asynchronous);

        // Asynchronous 4.0 upgrades to 4.1 (matching `from_request`).
        let async_boot = WebSocketBootstrap::new(
            ProtocolVersion { major: 4, minor: 0 },
            vec![63117, 63118],
            session,
            true,
        )
        .unwrap();
        assert_eq!(async_boot.version, ProtocolVersion { major: 4, minor: 1 });
        assert!(async_boot.asynchronous);

        // Reject unsupported minor versions (`4.2+`), bad ports, and short sessions.
        assert_eq!(
            WebSocketBootstrap::new(
                ProtocolVersion { major: 4, minor: 2 },
                vec![63117],
                session,
                false,
            )
            .unwrap_err(),
            ParseError::Version
        );
        assert_eq!(
            WebSocketBootstrap::new(
                ProtocolVersion { major: 4, minor: 1 },
                vec![443],
                session,
                false,
            )
            .unwrap_err(),
            ParseError::Ports
        );
        assert_eq!(
            WebSocketBootstrap::new(
                ProtocolVersion { major: 4, minor: 1 },
                vec![63117],
                "too-short",
                false,
            )
            .unwrap_err(),
            ParseError::Session
        );
    }
}
