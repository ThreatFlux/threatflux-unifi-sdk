//! Values that can be written in more than one way.

use std::net::IpAddr;

use crate::config::convert::normal_mac;

// These say which record a config means, not whether it needs an update.

/// Whether two addresses, networks or host names are the same.
pub fn is_same_host(one: &str, other: &str) -> bool {
    one == other || canonical_host(one) == canonical_host(other)
}

/// Whether two lists have the same addresses, networks or ports, in any order.
pub fn are_same_hosts(one: &[String], other: &[String]) -> bool {
    canonical_list(&one.join(",")) == canonical_list(&other.join(","))
}

/// Like [`are_same_hosts`], for lists with commas.
pub fn is_same_list(one: &str, other: &str) -> bool {
    canonical_list(one) == canonical_list(other)
}

pub fn is_same_mac(one: &str, other: &str) -> bool {
    one == other || normal_mac(one).is_some_and(|mac| normal_mac(other) == Some(mac))
}

/// Compare a value that the config may leave out, which gives `None`.
pub fn if_set(
    desired: Option<&str>,
    current: Option<&str>,
    is_same: impl Fn(&str, &str) -> bool,
) -> Option<bool> {
    let desired = desired.filter(|desired| !desired.is_empty())?;
    Some(current.is_some_and(|current| is_same(desired, current)))
}

fn canonical_list(list: &str) -> Vec<String> {
    let mut parts: Vec<String> = list.split(',').map(canonical_host).collect();
    parts.sort_unstable();
    parts.dedup();
    parts
}

fn canonical_host(host: &str) -> String {
    let host = host.trim();
    let (address, prefix) = host.split_once('/').unwrap_or((host, ""));
    let network = address.parse().ok().and_then(|address| canonical_network(address, prefix));
    network.unwrap_or_else(|| host.trim_end_matches('.').to_lowercase())
}

/// The network that an address is in, or the address itself if it is alone in it.
fn canonical_network(address: IpAddr, prefix: &str) -> Option<String> {
    let bits: u32 = if address.is_ipv4() { 32 } else { 128 };
    let prefix = if prefix.is_empty() { bits } else { prefix.parse().ok()? };
    let host_bits = bits.checked_sub(prefix)?;
    if host_bits == 0 {
        return Some(address.to_string());
    }
    let network: IpAddr = match address {
        IpAddr::V4(address) => {
            IpAddr::V4((address.to_bits() & u32::MAX.checked_shl(host_bits).unwrap_or(0)).into())
        }
        IpAddr::V6(address) => {
            IpAddr::V6((address.to_bits() & u128::MAX.checked_shl(host_bits).unwrap_or(0)).into())
        }
    };
    Some(format!("{network}/{prefix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_value_in_another_spelling() {
        for (one, other) in [
            ("10.9.0.2", "10.9.0.2/32"),
            ("2001:db8::1", "2001:DB8:0::1/128"),
            ("10.0.0.1/24", "10.0.0.0/24"),
            ("fd00::1/64", "FD00::/64"),
            ("0.0.0.0/0", "10.0.0.1/0"),
            ("::/0", "fd00::1/0"),
            ("VPN.example.com.", "vpn.example.com"),
            ("any", "any"),
        ] {
            assert!(is_same_host(one, other), "{one} {other}");
        }
        for (one, other) in [
            ("10.9.0.2", "10.9.0.3"),
            ("10.0.0.1/24", "10.0.0.1/25"),
            ("10.0.0.1/24", "10.0.0.1"),
            ("10.0.0.1/33", "10.0.0.1/34"),
            ("80", "80-90"),
            ("80,443", "443,80"),
        ] {
            assert!(!is_same_host(one, other), "{one} {other}");
        }
        let lists = [["10.1.0.0/24", "10.2.0.0/24"], ["10.2.0.0/24", "10.1.0.0/24"]];
        let [one, other] = lists.map(|list| list.map(str::to_string));
        assert!(are_same_hosts(&one, &other));
        assert!(is_same_list("443, 80", "80,443"));
        assert!(!is_same_list("443, 80", "80"));
        assert!(is_same_mac("AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f"));
        assert!(!is_same_mac("no", "NO"));
        assert_eq!(if_set(None, Some("a"), is_same_host), None);
        assert_eq!(if_set(Some(""), Some("a"), is_same_host), None);
        assert_eq!(if_set(Some("a"), None, is_same_host), Some(false));
        assert_eq!(if_set(Some("a"), Some("A"), is_same_host), Some(true));
    }
}
