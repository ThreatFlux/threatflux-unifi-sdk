//! WireGuard servers and peers.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::redact::{REDACTED, without_secrets};

use super::{Record, VpnRecord, default_true, set_fields};
use crate::error::{Result, UnifiError};

/// WireGuard VPN server configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct WireGuardServer {
    /// Unique identifier.
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// Server name.
    pub name: String,

    /// Whether enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Interface address (CIDR).
    #[serde(rename = "interface_address")]
    pub address: String,

    /// Listen port.
    #[serde(default = "default_wg_port")]
    pub port: u16,

    /// Server private key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,

    /// Server public key (derived from private key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,

    /// DNS servers for clients. Empty if the server gives them none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,

    /// Networks that clients reach through the VPN.
    ///
    /// The controller does not store them, so they are empty in a server that
    /// was read from it. They are used by
    /// `VpnService::wireguard_client_config`, which routes all traffic through
    /// the VPN if there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_networks: Vec<String>,

    /// Site ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

const fn default_wg_port() -> u16 {
    51820
}

impl WireGuardServer {
    /// Create a new WireGuard server.
    #[must_use]
    pub fn new(name: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            enabled: true,
            address: address.into(),
            port: 51820,
            private_key: None,
            public_key: None,
            dns_servers: vec![],
            allowed_networks: vec![],
            site_id: None,
            extra: Map::new(),
        }
    }

    /// Set the listen port.
    #[must_use]
    pub const fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Set DNS servers.
    #[must_use]
    pub fn with_dns(mut self, dns: Vec<String>) -> Self {
        self.dns_servers = dns;
        self
    }

    /// Set allowed networks.
    #[must_use]
    pub fn with_allowed_networks(mut self, networks: Vec<String>) -> Self {
        self.allowed_networks = networks;
        self
    }
}

/// DNS servers that a network record has fields for.
const DNS_FIELDS: [&str; 4] = ["dhcpd_dns_1", "dhcpd_dns_2", "dhcpd_dns_3", "dhcpd_dns_4"];

/// The DNS servers that a network record gives to clients.
fn dns_servers(record: &Map<String, Value>) -> Vec<String> {
    if record.get("dhcpd_dns_enabled").and_then(Value::as_bool) != Some(true) {
        return Vec::new();
    }
    DNS_FIELDS
        .iter()
        .filter_map(|field| record.get(*field)?.as_str())
        .filter(|server| !server.is_empty())
        .map(str::to_string)
        .collect()
}

impl fmt::Debug for WireGuardServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardServer")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("private_key", &self.private_key.as_ref().map(|_| REDACTED))
            .field("public_key", &self.public_key)
            .field("dns_servers", &self.dns_servers)
            .field("allowed_networks", &self.allowed_networks)
            .field("site_id", &self.site_id)
            .field("extra", &without_secrets(&self.extra))
            .finish()
    }
}

impl VpnRecord for WireGuardServer {
    fn to_record(&self) -> Result<Value> {
        if self.dns_servers.len() > DNS_FIELDS.len() {
            return Err(UnifiError::InvalidInput(format!(
                "a WireGuard server takes at most {} DNS servers",
                DNS_FIELDS.len()
            )));
        }
        let mut record = self.extra.clone();
        set_fields(
            &mut record,
            [
                ("_id", self.id.clone().map(Value::from)),
                ("site_id", self.site_id.clone().map(Value::from)),
                ("name", Some(self.name.as_str().into())),
                ("enabled", Some(self.enabled.into())),
                ("purpose", Some("remote-user-vpn".into())),
                ("vpn_type", Some("wireguard-server".into())),
                ("ip_subnet", Some(self.address.as_str().into())),
                ("local_port", Some(self.port.into())),
                ("x_wireguard_private_key", self.private_key.clone().map(Value::from)),
                ("wireguard_public_key", self.public_key.clone().map(Value::from)),
            ],
        );
        // Servers that are stored but turned off stay as they are.
        if self.dns_servers != dns_servers(&self.extra) {
            record.insert("dhcpd_dns_enabled".to_string(), (!self.dns_servers.is_empty()).into());
            let mut servers = self.dns_servers.iter();
            for field in DNS_FIELDS {
                let server = servers.next().map_or("", String::as_str);
                record.insert(field.to_string(), server.into());
            }
        }
        Ok(Value::Object(record))
    }

    fn from_record(record: Value) -> Result<Self> {
        let mut record = Record::new(record)?;
        record.0.remove("purpose");
        record.0.remove("vpn_type");
        Ok(Self {
            id: record.text("_id"),
            name: record.text("name").unwrap_or_default(),
            enabled: record.flag("enabled").unwrap_or(true),
            address: record.text("ip_subnet").unwrap_or_default(),
            port: record
                .text("local_port")
                .and_then(|port| port.parse().ok())
                .unwrap_or_else(default_wg_port),
            private_key: record.text("x_wireguard_private_key"),
            public_key: record.text("wireguard_public_key"),
            // Kept in `extra` too, which shows whether the caller changed them.
            dns_servers: dns_servers(&record.0),
            allowed_networks: Vec::new(),
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

/// WireGuard VPN peer/client.
#[derive(Clone, Serialize, Deserialize)]
pub struct WireGuardPeer {
    /// Unique identifier.
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// Peer name.
    pub name: String,

    /// Whether enabled.
    ///
    /// Only `true` is accepted where the controller's record has no such
    /// switch.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Peer public key.
    pub public_key: String,

    /// Peer private key, if the controller made the key pair.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,

    /// The peer's IPv4 address in the tunnel.
    ///
    /// A new peer without an address here or in `interface_ipv6` gets the
    /// first single address of each kind in `allowed_ips`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_ip: Option<String>,

    /// The peer's IPv6 address in the tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface_ipv6: Option<String>,

    /// Preshared key (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,

    /// Networks behind this peer, besides its own address.
    #[serde(default)]
    pub allowed_ips: Vec<String>,

    /// Persistent keepalive interval.
    ///
    /// The controller does not store it, so it is `None` in a peer that was
    /// read from it. It is used by `VpnService::wireguard_client_config`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,

    /// Server ID this peer belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,

    /// Site ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

impl WireGuardPeer {
    /// Create a new WireGuard peer.
    #[must_use]
    pub fn new(name: impl Into<String>, public_key: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            enabled: true,
            public_key: public_key.into(),
            private_key: None,
            interface_ip: None,
            interface_ipv6: None,
            preshared_key: None,
            allowed_ips: vec![],
            persistent_keepalive: Some(25),
            server_id: None,
            site_id: None,
            extra: Map::new(),
        }
    }

    /// Set allowed IPs.
    #[must_use]
    pub fn with_allowed_ips(mut self, ips: Vec<String>) -> Self {
        self.allowed_ips = ips;
        self
    }

    /// Set preshared key.
    #[must_use]
    pub fn with_preshared_key(mut self, key: impl Into<String>) -> Self {
        self.preshared_key = Some(key.into());
        self
    }

    /// The peer's IPv4 and IPv6 address in the tunnel.
    pub(crate) fn tunnel_addresses(&self) -> Result<[Option<IpAddr>; 2]> {
        // Callers may give a new peer's tunnel addresses as allowed networks.
        let infer =
            self.id.is_none() && self.interface_ip.is_none() && self.interface_ipv6.is_none();
        let own_address = |ipv4: bool, address: Option<&String>| match address {
            Some(address) => single_address(address)
                .filter(|address| address.is_ipv4() == ipv4)
                .map(Some)
                .ok_or_else(|| {
                    let family = if ipv4 { "IPv4" } else { "IPv6" };
                    UnifiError::InvalidInput(format!(
                        "tunnel address {address:?} of WireGuard peer {:?} is not a single \
                             {family} address",
                        self.name
                    ))
                }),
            None if infer => Ok(self
                .allowed_ips
                .iter()
                .filter_map(|network| single_address(network))
                .find(|address| address.is_ipv4() == ipv4)),
            None => Ok(None),
        };
        Ok([
            own_address(true, self.interface_ip.as_ref())?,
            own_address(false, self.interface_ipv6.as_ref())?,
        ])
    }
}

impl fmt::Debug for WireGuardPeer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardPeer")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("public_key", &self.public_key)
            .field("private_key", &self.private_key.as_ref().map(|_| REDACTED))
            .field("interface_ip", &self.interface_ip)
            .field("interface_ipv6", &self.interface_ipv6)
            .field("preshared_key", &self.preshared_key.as_ref().map(|_| REDACTED))
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("server_id", &self.server_id)
            .field("site_id", &self.site_id)
            .field("extra", &without_secrets(&self.extra))
            .finish()
    }
}

/// The address of a network that holds a single one, such as `10.0.0.2/32`.
fn single_address(network: &str) -> Option<IpAddr> {
    let (address, prefix) = network.split_once('/').unwrap_or((network, ""));
    let address: IpAddr = address.parse().ok()?;
    let full = if address.is_ipv4() { "32" } else { "128" };
    (prefix.is_empty() || prefix == full).then_some(address)
}

impl VpnRecord for WireGuardPeer {
    fn to_record(&self) -> Result<Value> {
        let mut record = self.extra.clone();
        if record.contains_key("enabled") {
            record.insert("enabled".to_string(), self.enabled.into());
        } else if !self.enabled {
            return Err(UnifiError::NotSupported(
                "this controller can't disable a WireGuard peer; delete the peer instead"
                    .to_string(),
            ));
        }

        let [ipv4, ipv6] = self.tunnel_addresses()?;
        let allowed_ips: Vec<String> = self
            .allowed_ips
            .iter()
            .filter(|network| {
                single_address(network)
                    .is_none_or(|address| Some(address) != ipv4 && Some(address) != ipv6)
            })
            .cloned()
            .collect();

        set_fields(
            &mut record,
            [
                ("_id", self.id.clone().map(Value::from)),
                ("site_id", self.site_id.clone().map(Value::from)),
                ("networkId", self.server_id.clone().map(Value::from)),
                ("name", Some(self.name.as_str().into())),
                ("interface_ip", ipv4.map(|address| address.to_string().into())),
                ("interface_ipv6", ipv6.map(|address| address.to_string().into())),
                ("public_key", Some(self.public_key.as_str().into())),
                ("private_key", self.private_key.clone().map(Value::from)),
                ("preshared_key", self.preshared_key.clone().map(Value::from)),
                ("allowed_ips", Some(allowed_ips.into())),
            ],
        );
        Ok(Value::Object(record))
    }

    fn from_record(record: Value) -> Result<Self> {
        let mut record = Record::new(record)?;
        // Kept in `extra` too, which shows that the controller has the switch.
        let enabled = record.0.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        Ok(Self {
            id: record.text("_id"),
            name: record.text("name").unwrap_or_default(),
            enabled,
            public_key: record.text("public_key").unwrap_or_default(),
            private_key: record.text("private_key"),
            interface_ip: record.text("interface_ip"),
            interface_ipv6: record.text("interface_ipv6"),
            preshared_key: record.text("preshared_key"),
            allowed_ips: record.list("allowed_ips")?,
            persistent_keepalive: None,
            server_id: record.text("networkId"),
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::rewrite;
    use super::*;
    use serde_json::json;

    #[test]
    fn test_wireguard_server() {
        let server = WireGuardServer::new("Home VPN", "10.10.0.1/24")
            .with_port(51821)
            .with_dns(vec!["1.1.1.1".to_string()]);

        assert_eq!(server.name, "Home VPN");
        assert_eq!(server.port, 51821);
        assert_eq!(server.dns_servers, vec!["1.1.1.1"]);
        assert!(server.enabled);
        assert!(server.id.is_none());
    }

    #[test]
    fn test_wireguard_server_with_networks() {
        let server = WireGuardServer::new("VPN", "10.0.0.1/24")
            .with_allowed_networks(vec!["192.168.1.0/24".to_string(), "10.0.0.0/8".to_string()]);

        assert_eq!(server.allowed_networks.len(), 2);
    }

    #[test]
    fn test_wireguard_peer() {
        let peer = WireGuardPeer::new("Phone", "abc123pubkey")
            .with_allowed_ips(vec!["10.10.0.2/32".to_string()]);

        assert_eq!(peer.name, "Phone");
        assert_eq!(peer.public_key, "abc123pubkey");
        assert!(peer.enabled);
        assert_eq!(peer.persistent_keepalive, Some(25));
    }

    #[test]
    fn test_wireguard_peer_with_psk() {
        let peer = WireGuardPeer::new("Laptop", "xyz789pubkey").with_preshared_key("secretpsk");

        assert_eq!(peer.preshared_key, Some("secretpsk".to_string()));
    }

    #[test]
    fn test_wireguard_server_serialization() {
        let server = WireGuardServer::new("Test", "10.0.0.1/24");
        let json = serde_json::to_string(&server).unwrap();
        assert!(json.contains("Test"));
        assert!(json.contains("10.0.0.1/24"));
    }

    #[test]
    fn test_wireguard_peer_serialization() {
        let peer = WireGuardPeer::new("Test Peer", "pubkey123");
        let json = serde_json::to_string(&peer).unwrap();
        assert!(json.contains("Test Peer"));
        assert!(json.contains("pubkey123"));
    }

    #[test]
    fn networks_behind_a_peer_stay_there() {
        let record = json!({
            "_id": "p1", "networkId": "wg", "name": "Router", "public_key": "k",
            "interface_ip": "10.9.0.2", "allowed_ips": ["10.7.0.5/32", "fd00:7::5/128"]
        });
        assert_eq!(rewrite::<WireGuardPeer>(&record, |_| ()).unwrap(), record);

        // A new peer with an address of its own keeps them too.
        let mut peer = WireGuardPeer::new("Router", "k").with_allowed_ips(vec![
            "10.9.0.2/32".to_string(),
            "fd00:7::5/128".to_string(),
            "10.7.0.0/24".to_string(),
        ]);
        peer.interface_ip = Some("10.9.0.2".to_string());
        let written = peer.to_record().unwrap();
        assert_eq!(written["allowed_ips"], json!(["fd00:7::5/128", "10.7.0.0/24"]));
        assert_eq!(written.get("interface_ipv6"), None);

        peer.interface_ip = None;
        let written = peer.to_record().unwrap();
        assert_eq!(written["interface_ip"], "10.9.0.2");
        assert_eq!(written["interface_ipv6"], "fd00:7::5");
        assert_eq!(written["allowed_ips"], json!(["10.7.0.0/24"]));
    }

    #[test]
    fn an_invalid_tunnel_address_is_refused() {
        let peer = |ipv4: Option<&str>, ipv6: Option<&str>| {
            let mut peer = WireGuardPeer::new("Phone", "k");
            peer.interface_ip = ipv4.map(str::to_string);
            peer.interface_ipv6 = ipv6.map(str::to_string);
            peer.to_record()
        };
        assert_eq!(peer(Some("10.9.0.2/32"), None).unwrap()["interface_ip"], "10.9.0.2");
        for address in ["10.9.0.2/24", "10.9.0", "", "fd00::2"] {
            let err = peer(Some(address), None).unwrap_err();
            assert!(matches!(err, UnifiError::InvalidInput(_)), "{address}: {err}");
        }
        for address in ["fd00::2/64", "10.9.0.2"] {
            let err = peer(None, Some(address)).unwrap_err();
            assert!(matches!(err, UnifiError::InvalidInput(_)), "{address}: {err}");
        }
    }

    #[test]
    fn unreadable_networks_are_an_error() {
        let peer = |networks: Value| {
            let record = json!({ "name": "Phone", "public_key": "k", "allowed_ips": networks });
            WireGuardPeer::from_record(record)
        };
        for networks in [json!(null), json!(""), json!([])] {
            assert_eq!(peer(networks).unwrap().allowed_ips, Vec::<String>::new());
        }
        for networks in [json!("10.0.0.0/8"), json!(["10.0.0.0/8", 1])] {
            assert!(matches!(peer(networks).unwrap_err(), UnifiError::InvalidResponse(_)));
        }
    }

    #[test]
    fn dns_servers_that_are_turned_off_stay_stored() {
        let stored = json!({
            "_id": "wg", "name": "VPN", "enabled": true, "purpose": "remote-user-vpn",
            "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24", "local_port": 51820,
            "dhcpd_dns_enabled": false, "dhcpd_dns_1": "1.1.1.1", "dhcpd_dns_2": ""
        });
        assert_eq!(rewrite::<WireGuardServer>(&stored, |_| ()).unwrap(), stored);

        let set = |record: &Value, servers: &[&str]| {
            rewrite::<WireGuardServer>(record, |server| {
                assert!(server.dns_servers.is_empty() || record["dhcpd_dns_enabled"] == true);
                server.dns_servers = servers.iter().map(ToString::to_string).collect();
            })
            .unwrap()
        };
        let on = set(&stored, &["9.9.9.9"]);
        assert_eq!(
            (&on["dhcpd_dns_enabled"], &on["dhcpd_dns_1"]),
            (&json!(true), &json!("9.9.9.9"))
        );
        assert_eq!(set(&on, &["9.9.9.9"]), on);
        let off = set(&on, &[]);
        assert_eq!((&off["dhcpd_dns_enabled"], &off["dhcpd_dns_1"]), (&json!(false), &json!("")));
    }
}
