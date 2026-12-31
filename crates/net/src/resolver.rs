//! SSRF-hardened [`reqwest::dns::Resolve`] implementation that rejects any
//! hostname resolving to loopback, RFC 1918 private, link-local, CGNAT, ULA,
//! documentation, or multicast IP addresses.
//!
//! Attach `Arc::new(PublicIpResolver)` to a pooled [`reqwest::ClientBuilder::dns_resolver`]
//! to preserve HTTP/2 keep-alive and TLS session reuse while defending against
//! DNS-rebinding SSRF attacks on every connection attempt.

use crate::public_ip::is_public;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{error::Error, fmt, net::SocketAddr};

const MAX_RESOLVED_ADDRS: usize = 16;

/// Marker error emitted by [`PublicIpResolver`] when a hostname resolves to a
/// non-public IP address (or returns no addresses).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NonPublicIpError;

impl fmt::Display for NonPublicIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("host resolved to a non-public IP address")
    }
}

impl Error for NonPublicIpError {}

/// Return `true` if `err` (or any source in its chain) was caused by
/// [`PublicIpResolver`] rejecting a non-public IP address.
#[allow(dead_code)]
pub(crate) fn is_non_public_ip_error(err: &(dyn Error + 'static)) -> bool {
    let mut current: Option<&(dyn Error + 'static)> = Some(err);
    while let Some(source) = current {
        if source.is::<NonPublicIpError>() {
            return true;
        }
        current = source.source();
    }
    false
}

/// [`reqwest::dns::Resolve`] implementation that fails closed if any returned
/// address fails [`crate::is_public_ip`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicIpResolver;

impl Resolve for PublicIpResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn Error + Send + Sync>)?
                .take(MAX_RESOLVED_ADDRS)
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !is_public(addr.ip())) {
                return Err(Box::new(NonPublicIpError) as Box<dyn Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[tokio::test]
    async fn rejects_localhost_resolution() {
        let resolver = PublicIpResolver;
        let name = Name::from_str("localhost").expect("valid DNS name");
        let err = resolver
            .resolve(name)
            .await
            .err()
            .expect("localhost must be rejected by PublicIpResolver");
        assert!(is_non_public_ip_error(err.as_ref()));
    }
}
