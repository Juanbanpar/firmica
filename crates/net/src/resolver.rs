//! SSRF-hardened [`reqwest::dns::Resolve`] implementation that rejects any
//! hostname resolving to loopback, RFC 1918 private, link-local, CGNAT, ULA,
//! documentation, or multicast IP addresses.
//!
//! Attach `Arc::new(PublicIpResolver)` to a pooled [`reqwest::ClientBuilder::dns_resolver`]
//! to preserve HTTP/2 keep-alive and TLS session reuse while defending against
//! DNS-rebinding SSRF attacks on every connection attempt.

use crate::public_ip::is_public;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::{io, net::SocketAddr};

const MAX_RESOLVED_ADDRS: usize = 16;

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
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .take(MAX_RESOLVED_ADDRS)
                .collect();
            if addrs.is_empty() || addrs.iter().any(|addr| !is_public(addr.ip())) {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "host resolved to a non-public IP address",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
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
        let res = resolver.resolve(name).await;
        assert!(
            res.is_err(),
            "localhost must be rejected by PublicIpResolver"
        );
    }
}
