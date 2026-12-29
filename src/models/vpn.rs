//! VPN configuration models.
//!
//! # Example
//!
//! ```rust
//! use threatflux_unifi_sdk::models::vpn::{WireGuardServer, WireGuardPeer, SiteVpn};
//!
//! // Create a WireGuard server
//! let server = WireGuardServer::new("Home VPN", "10.10.0.1/24")
//!     .with_port(51821)
//!     .with_dns(vec!["1.1.1.1".to_string()]);
//!
//! assert_eq!(server.name, "Home VPN");
//! assert_eq!(server.port, 51821);
//!
//! // Create a WireGuard peer
//! let peer = WireGuardPeer::new("Phone", "abc123pubkey")
//!     .with_allowed_ips(vec!["10.10.0.2/32".to_string()]);
//!
//! assert_eq!(peer.name, "Phone");
//! ```

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::{Result, UnifiError};
use crate::types::SiteVpnType;

/// A VPN resource and the record that the controller stores for it.
///
/// Controllers keep servers and tunnels in the network collection, with field
/// names that differ from these models.
pub(crate) trait VpnRecord: Sized {
    fn to_record(&self) -> Result<Value>;
    fn from_record(record: Value) -> Result<Self>;
}

/// Reads the fields that a model has and leaves the rest for `extra`.
struct Record(Map<String, Value>);

impl Record {
    fn new(record: Value) -> Result<Self> {
        match record {
            Value::Object(fields) => Ok(Self(fields)),
            _ => Err(UnifiError::InvalidResponse("VPN record is not an object".to_string())),
        }
    }

    fn text(&mut self, field: &str) -> Option<String> {
        match self.0.remove(field)? {
            Value::String(text) if !text.is_empty() => Some(text),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        }
    }

    fn list(&mut self, field: &str) -> Vec<String> {
        match self.0.remove(field) {
            Some(Value::Array(items)) => {
                items.iter().filter_map(Value::as_str).map(str::to_string).collect()
            }
            _ => Vec::new(),
        }
    }

    fn flag(&mut self, field: &str) -> Option<bool> {
        self.0.remove(field)?.as_bool()
    }
}

/// Add the fields that have a value to a record.
fn set_fields<const N: usize>(record: &mut Map<String, Value>, fields: [(&str, Option<Value>); N]) {
    for (field, value) in fields {
        if let Some(value) = value {
            record.insert(field.to_string(), value);
        }
    }
}

/// WireGuard VPN server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

    /// DNS servers for clients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_servers: Vec<String>,

    /// Networks that clients reach through the VPN.
    ///
    /// The controller does not store them. They are used by
    /// `VpnService::wireguard_client_config`.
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

const fn default_true() -> bool {
    true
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
                ("dhcpd_dns_enabled", Some((!self.dns_servers.is_empty()).into())),
            ],
        );
        let mut servers = self.dns_servers.iter();
        for field in DNS_FIELDS {
            let server = servers.next().map_or("", String::as_str);
            record.insert(field.to_string(), server.into());
        }
        Ok(Value::Object(record))
    }

    fn from_record(record: Value) -> Result<Self> {
        let mut record = Record::new(record)?;
        record.0.remove("purpose");
        record.0.remove("vpn_type");
        let use_dns = record.flag("dhcpd_dns_enabled").unwrap_or(false);
        let mut dns_servers: Vec<String> =
            DNS_FIELDS.iter().filter_map(|field| record.text(field)).collect();
        if !use_dns {
            dns_servers.clear();
        }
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
            dns_servers,
            allowed_networks: Vec::new(),
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

/// WireGuard VPN peer/client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardPeer {
    /// Unique identifier.
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// Peer name.
    pub name: String,

    /// Whether enabled.
    ///
    /// Current controllers have no switch for a peer and reject `false`.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Peer public key.
    pub public_key: String,

    /// Peer private key, if the controller made the key pair.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,

    /// The peer's IPv4 address in the tunnel.
    ///
    /// If this is not set, the first single address in `allowed_ips` is used.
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
    /// The controller does not store it. It is used by
    /// `VpnService::wireguard_client_config`.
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

        // Callers may give the tunnel address as the first allowed network.
        let own_address = |ipv4: bool, address: Option<&String>| {
            address.and_then(|address| single_address(address)).or_else(|| {
                self.allowed_ips
                    .iter()
                    .filter_map(|network| single_address(network))
                    .find(|address| address.is_ipv4() == ipv4)
            })
        };
        let ipv4 = own_address(true, self.interface_ip.as_ref());
        let ipv6 = own_address(false, self.interface_ipv6.as_ref());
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
            allowed_ips: record.list("allowed_ips"),
            persistent_keepalive: None,
            server_id: record.text("networkId"),
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

/// Site-to-site VPN configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteVpn {
    /// Unique identifier.
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// VPN name.
    pub name: String,

    /// Whether enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// VPN type.
    #[serde(rename = "vpn_type", default)]
    pub vpn_type: SiteVpnType,

    /// Remote host/IP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,

    /// Remote subnets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_subnets: Vec<String>,

    /// Local subnets.
    ///
    /// No controller field is known for them, so a VPN that sets them is
    /// rejected rather than created without the restriction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_subnets: Vec<String>,

    /// Pre-shared key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,

    /// IKE version (1 or 2).
    #[serde(default = "default_ike_version")]
    pub ike_version: u8,

    /// Site ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

const fn default_ike_version() -> u8 {
    2
}

impl SiteVpn {
    /// Create a new `IPsec` site-to-site VPN.
    #[must_use]
    pub fn new(name: impl Into<String>, remote_host: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            enabled: true,
            vpn_type: SiteVpnType::Manual,
            remote_host: Some(remote_host.into()),
            remote_subnets: vec![],
            local_subnets: vec![],
            psk: None,
            ike_version: 2,
            site_id: None,
            extra: Map::new(),
        }
    }

    /// Set remote subnets.
    #[must_use]
    pub fn with_remote_subnets(mut self, subnets: Vec<String>) -> Self {
        self.remote_subnets = subnets;
        self
    }

    /// Set local subnets.
    #[must_use]
    pub fn with_local_subnets(mut self, subnets: Vec<String>) -> Self {
        self.local_subnets = subnets;
        self
    }

    /// Set pre-shared key.
    #[must_use]
    pub fn with_psk(mut self, psk: impl Into<String>) -> Self {
        self.psk = Some(psk.into());
        self
    }
}

impl VpnRecord for SiteVpn {
    fn to_record(&self) -> Result<Value> {
        if !self.local_subnets.is_empty() {
            return Err(UnifiError::NotSupported(format!(
                "local subnets of site-to-site VPN {:?} can't be set through the API",
                self.name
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
                ("purpose", Some("site-vpn".into())),
                ("vpn_type", Some(self.vpn_type.as_str().into())),
                ("ipsec_peer_ip", self.remote_host.clone().map(Value::from)),
                ("remote_vpn_subnets", Some(self.remote_subnets.clone().into())),
                ("x_ipsec_pre_shared_key", self.psk.clone().map(Value::from)),
            ],
        );
        if self.vpn_type == SiteVpnType::Manual {
            let version = format!("ikev{}", self.ike_version);
            record.insert("ipsec_key_exchange".to_string(), version.into());
        }
        Ok(Value::Object(record))
    }

    fn from_record(record: Value) -> Result<Self> {
        let mut record = Record::new(record)?;
        record.0.remove("purpose");
        let ike_version = record
            .0
            .get("ipsec_key_exchange")
            .and_then(Value::as_str)
            .and_then(|version| version.strip_prefix("ikev")?.parse().ok())
            .unwrap_or_else(default_ike_version);
        Ok(Self {
            id: record.text("_id"),
            name: record.text("name").unwrap_or_default(),
            enabled: record.flag("enabled").unwrap_or(true),
            vpn_type: record.text("vpn_type").unwrap_or_default().parse()?,
            remote_host: record.text("ipsec_peer_ip"),
            remote_subnets: record.list("remote_vpn_subnets"),
            local_subnets: Vec::new(),
            psk: record.text("x_ipsec_pre_shared_key"),
            ike_version,
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_site_vpn() {
        let vpn = SiteVpn::new("Office Link", "vpn.office.com")
            .with_remote_subnets(vec!["192.168.100.0/24".to_string()])
            .with_psk("supersecret");

        assert_eq!(vpn.name, "Office Link");
        assert!(vpn.psk.is_some());
        assert_eq!(vpn.ike_version, 2);
        assert!(vpn.enabled);
    }

    #[test]
    fn test_site_vpn_with_local_subnets() {
        let vpn = SiteVpn::new("Branch", "branch.example.com")
            .with_local_subnets(vec!["10.0.0.0/24".to_string()])
            .with_remote_subnets(vec!["10.1.0.0/24".to_string()]);

        assert_eq!(vpn.local_subnets.len(), 1);
        assert_eq!(vpn.remote_subnets.len(), 1);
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
    fn test_site_vpn_serialization() {
        let vpn = SiteVpn::new("Test VPN", "remote.host");
        let json = serde_json::to_string(&vpn).unwrap();
        assert!(json.contains("Test VPN"));
        assert!(json.contains("remote.host"));
    }
}
