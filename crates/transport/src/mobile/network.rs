use super::Error;
use reqwest::{redirect::Policy, Client};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use url::Url;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(8);

pub(super) async fn exchange(
    endpoint: &Url,
    fields: &[(&str, &str)],
    maximum: usize,
) -> Result<Vec<u8>, Error> {
    let host = endpoint.host_str().ok_or(Error::Endpoint)?;
    let port = endpoint.port_or_known_default().ok_or(Error::Endpoint)?;
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Error::Connection)?;
    let mut addresses = Vec::new();
    for address in resolved {
        if !is_public(address.ip()) || addresses.len() >= MAX_ADDRESSES {
            return Err(Error::Address);
        }
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if addresses.is_empty() {
        return Err(Error::Connection);
    }
    let client = client(host, &addresses)
        .build()
        .map_err(|_| Error::Connection)?;
    post(&client, endpoint, fields, maximum).await
}

pub(super) fn client(host: &str, addresses: &[SocketAddr]) -> reqwest::ClientBuilder {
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

pub(super) async fn post(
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

fn request_error(error: reqwest::Error) -> Error {
    if error.is_timeout() {
        Error::Timeout
    } else {
        Error::Connection
    }
}

pub(super) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002, ..] | [0x3fff, 0..=0x0fff, ..]
                )
        }
    }
}
