//! Values that can be written in more than one way.

use std::net::IpAddr;

use crate::config::convert::normal_mac;

/// Whether two values stand for the same thing, such as an address, a network, a
/// host name, a MAC address or a list of ports. Says which record a config means,
/// not whether it needs an update.
pub fn is_same(one: &str, other: &str) -> bool {
    one == other || canonical(one) == canonical(other)
}

/// Like [`is_same`], for a value that the config may leave out.
pub fn is_same_if_set(desired: Option<&str>, current: Option<&str>) -> Option<bool> {
    let desired = desired.filter(|desired| !desired.is_empty())?;
    Some(current.is_some_and(|current| is_same(desired, current)))
}

/// Like [`is_same`], for lists in any order.
pub fn are_same(one: &[String], other: &[String]) -> bool {
    is_same(&one.join(","), &other.join(","))
}

fn canonical(value: &str) -> Vec<String> {
    let mut parts: Vec<String> = value.split(',').map(|part| canonical_part(part.trim())).collect();
    parts.sort_unstable();
    parts.dedup();
    parts
}

fn canonical_part(part: &str) -> String {
    let network = || {
        let (address, prefix) = part.split_once('/').unwrap_or((part, ""));
        canonical_network(address.parse().ok()?, prefix)
    };
    normal_mac(part).or_else(network).unwrap_or_else(|| part.trim_end_matches('.').to_lowercase())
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
            ("AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f"),
            ("443, 80", "80,443"),
            ("any", "any"),
        ] {
            assert!(is_same(one, other), "{one} {other}");
        }
        for (one, other) in [
            ("10.9.0.2", "10.9.0.3"),
            ("10.0.0.1/24", "10.0.0.1/25"),
            ("10.0.0.1/24", "10.0.0.1"),
            ("10.0.0.1/33", "10.0.0.1/34"),
            ("80", "80-90"),
            ("80,443", "80"),
        ] {
            assert!(!is_same(one, other), "{one} {other}");
        }
        assert_eq!(is_same_if_set(None, Some("a")), None);
        assert_eq!(is_same_if_set(Some(""), Some("a")), None);
        assert_eq!(is_same_if_set(Some("a"), None), Some(false));
        assert_eq!(is_same_if_set(Some("a"), Some("A")), Some(true));
        let lists = [["10.1.0.0/24", "10.2.0.0/24"], ["10.2.0.0/24", "10.1.0.0/24"]];
        let [one, other] = lists.map(|list| list.map(str::to_string));
        assert!(are_same(&one, &other));
    }
}
