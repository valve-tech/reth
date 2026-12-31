//! The host of a beacon source's URL, folded so that two URLs on one host compare equal. The
//! light-client crate and reth-lite both decide whether two sources are independent by it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

/// The host of `url` spelled one way, for telling sources apart and for the config's duplicate
/// check: lower case, with every trailing dot dropped. Every loopback name (`localhost` and names
/// under it, RFC 6761) and every loopback or unspecified address (`127.0.0.0/8`, `0.0.0.0`, `::1`,
/// `::`, and an IPv4-mapped form of those) is `localhost`, since each reaches this machine. An IPv6
/// address that carries an IPv4 address (see [`embedded_ipv4`]) is that IPv4 address. `None` when
/// the URL has no host.
pub fn folded_host(url: &Url) -> Option<String> {
    let ip = match url.host()? {
        url::Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            let loopback = d == "localhost" || d.ends_with(".localhost");
            return Some(if loopback { "localhost".to_owned() } else { d });
        }
        url::Host::Ipv4(ip) => IpAddr::V4(ip),
        url::Host::Ipv6(ip) => {
            embedded_ipv4(ip).map_or_else(|| IpAddr::V6(ip).to_canonical(), IpAddr::V4)
        }
    };
    Some(if ip.is_loopback() || ip.is_unspecified() {
        "localhost".to_owned()
    } else {
        ip.to_string()
    })
}

/// The IPv4 address an IPv6 address carries, in the two forms a host can use: IPv4-compatible
/// (`::a.b.c.d`, the first 96 bits zero) and the NAT64 well-known prefix (`64:ff9b::a.b.c.d`). The
/// unspecified and loopback addresses `::` and `::1` carry nothing: they are addresses of this
/// machine. IPv4-mapped addresses are left to `to_canonical`.
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if ip.is_loopback() || ip.is_unspecified() {
        return None
    }
    let octets = ip.octets();
    let compatible = octets[..12].iter().all(|&byte| byte == 0);
    let nat64 = octets[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];
    (compatible || nat64).then(|| Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]))
}

/// The host key of `url`, which decides whether two sources are one host: [`folded_host`], and for
/// a name, its last two labels with a `*.` in front, so that a domain and each of its subdomains
/// are one host (`example.com` and `beacon.example.com` both key `*.example.com`).
pub fn host_key(url: &Url) -> String {
    let Some(host) = folded_host(url) else { return "unknown".to_owned() };
    let is_name = matches!(url.host(), Some(url::Host::Domain(_))) && host != "localhost";
    if !is_name {
        return host;
    }
    match host.rmatch_indices('.').nth(1) {
        Some((i, _)) => format!("*{}", &host[i..]),
        None if host.contains('.') => format!("*.{host}"),
        None => host,
    }
}

/// Whether `a` and `b` are one host, by [`host_key`]. Two sources on one host are not independent.
pub fn same_host(a: &Url, b: &Url) -> bool {
    host_key(a) == host_key(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(url: &str) -> Url {
        Url::parse(url).unwrap()
    }

    /// The folded host of `url`, which must have one.
    fn folded(url: &str) -> String {
        folded_host(&parsed(url)).unwrap()
    }

    #[test]
    fn an_apex_and_its_subdomain_are_one_host() {
        let apex = host_key(&parsed("https://example.com"));
        assert_eq!(apex, "*.example.com");
        assert_eq!(host_key(&parsed("https://beacon.example.com")), apex);
        assert_eq!(host_key(&parsed("https://example.com.")), apex);
    }

    #[test]
    fn a_name_without_a_dot_keys_as_itself() {
        assert_eq!(host_key(&parsed("https://sigp")), "sigp");
    }

    #[test]
    fn every_trailing_dot_is_dropped() {
        assert_eq!(folded("https://example.com.."), "example.com");
        assert_eq!(folded("https://EXAMPLE.com..."), "example.com");
    }

    #[test]
    fn the_unspecified_addresses_are_localhost() {
        assert_eq!(folded("http://0.0.0.0:8545"), "localhost");
        assert_eq!(folded("http://[::]:8545"), "localhost");
        assert_eq!(folded("http://[::ffff:0.0.0.0]"), "localhost");
    }

    #[test]
    fn the_loopback_addresses_are_localhost() {
        assert_eq!(folded("http://127.9.8.7"), "localhost");
        assert_eq!(folded("http://[::1]"), "localhost");
        assert_eq!(folded("http://[::ffff:127.0.0.1]"), "localhost");
    }

    #[test]
    fn an_ipv4_compatible_address_folds_to_its_ipv4_address() {
        assert_eq!(folded("http://[::1.2.3.4]"), "1.2.3.4");
        assert_eq!(folded("http://[::203.0.113.9]"), "203.0.113.9");
    }

    #[test]
    fn a_nat64_address_folds_to_its_ipv4_address() {
        assert_eq!(folded("http://[64:ff9b::1.2.3.4]"), "1.2.3.4");
    }

    #[test]
    fn an_ipv4_mapped_address_folds_to_its_ipv4_address() {
        assert_eq!(folded("http://[::ffff:1.2.3.4]"), "1.2.3.4");
    }

    #[test]
    fn an_ordinary_ipv6_address_is_unchanged() {
        assert_eq!(folded("http://[2001:db8::1]"), "2001:db8::1");
    }

    #[test]
    fn an_address_and_its_embedded_form_are_one_host() {
        assert_eq!(
            host_key(&parsed("http://[::198.51.100.7]")),
            host_key(&parsed("http://198.51.100.7"))
        );
    }
}
