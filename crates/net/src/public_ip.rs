use std::net::IpAddr;

/// Returns `true` only for globally routable unicast IP addresses, rejecting
/// loopback, RFC 1918 private, link-local, CGNAT, documentation, ULA, and
/// multicast ranges to prevent SSRF against local or intranet services.
pub fn is_public(ip: IpAddr) -> bool {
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

/// Returns `true` only for globally routable multi-label domain names, rejecting
/// empty names, single-label intranet hostnames (e.g. `intranet`, `localhost`), and
/// reserved local/internal suffixes (`.localhost`, `.local`, `.localdomain`, `.internal`).
#[allow(dead_code)]
pub(crate) fn is_public_domain(domain: &str) -> bool {
    let lowered = domain.trim_end_matches('.').to_ascii_lowercase();
    !lowered.is_empty()
        && lowered.contains('.')
        && lowered != "localhost"
        && !lowered.ends_with(".localhost")
        && !lowered.ends_with(".local")
        && !lowered.ends_with(".localdomain")
        && !lowered.ends_with(".internal")
}

#[cfg(test)]
mod tests {
    use super::is_public;

    #[test]
    fn classifies_public_and_non_public_addresses() {
        for non_public in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.1.1",
            "198.18.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.1.1.1",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "2002::1",
            "3fff::1",
        ] {
            assert!(!is_public(non_public.parse().unwrap()), "{non_public}");
        }
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700::1111",
            "2001:4860:4860::8888",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }
}
