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

use std::fmt;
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

/// Stands in for a secret in `Debug` output.
const REDACTED: &str = "[redacted]";

/// Copy controller fields without the secrets, for `Debug` output.
///
/// Controllers start the names of secret fields with `x_`.
fn without_secrets(fields: &Map<String, Value>) -> Map<String, Value> {
    fn clean(value: &Value) -> Value {
        match value {
            Value::Object(fields) => without_secrets(fields).into(),
            Value::Array(items) => items.iter().map(clean).collect(),
            other => other.clone(),
        }
    }
    let is_secret = |field: &str| {
        let field = field.to_ascii_lowercase();
        field.starts_with("x_")
            || ["private_key", "privatekey", "shared", "secret", "passw", "passphrase", "psk"]
                .iter()
                .any(|word| field.contains(word))
    };
    fields
        .iter()
        .map(|(field, value)| {
            (field.clone(), if is_secret(field) { REDACTED.into() } else { clean(value) })
        })
        .collect()
}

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
        let ipv4 = own_address(true, self.interface_ip.as_ref())?;
        let ipv6 = own_address(false, self.interface_ipv6.as_ref())?;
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
#[derive(Clone, Serialize, Deserialize)]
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

    /// Remote host/IP of an `IPsec` VPN.
    ///
    /// The controller's field for `OpenVPN` is not known, so it can't be set
    /// for one, and one that was read has it in `extra`.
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

    /// Pre-shared key of an `IPsec` VPN. For `OpenVPN` it has the same limit as
    /// `remote_host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,

    /// IKE version (1 or 2).
    ///
    /// It is 2 if the controller's record has none or one that the SDK doesn't
    /// know. Such a record keeps its value unless this field is changed.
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
    /// Refuse a new VPN that would be incomplete. The names of the settings that
    /// an `OpenVPN` record needs are not known.
    pub(crate) fn check_new(&self) -> Result<()> {
        if self.vpn_type == SiteVpnType::OpenVpn {
            return Err(UnifiError::NotSupported(format!(
                "OpenVPN site-to-site VPN {:?} can't be created through the API",
                self.name
            )));
        }
        Ok(())
    }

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

impl fmt::Debug for SiteVpn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteVpn")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("vpn_type", &self.vpn_type)
            .field("remote_host", &self.remote_host)
            .field("remote_subnets", &self.remote_subnets)
            .field("local_subnets", &self.local_subnets)
            .field("psk", &self.psk.as_ref().map(|_| REDACTED))
            .field("ike_version", &self.ike_version)
            .field("site_id", &self.site_id)
            .field("extra", &without_secrets(&self.extra))
            .finish()
    }
}

/// The VPN type in a record, which is empty if there is none.
fn site_vpn_type(record: &Map<String, Value>) -> Result<SiteVpnType> {
    record.get("vpn_type").and_then(Value::as_str).unwrap_or_default().parse()
}

/// The IKE version in a record.
fn ike_version(record: &Map<String, Value>) -> Option<u8> {
    record.get("ipsec_key_exchange")?.as_str()?.strip_prefix("ikev")?.parse().ok()
}

impl VpnRecord for SiteVpn {
    fn to_record(&self) -> Result<Value> {
        if !self.local_subnets.is_empty() {
            return Err(UnifiError::NotSupported(format!(
                "local subnets of site-to-site VPN {:?} can't be set through the API",
                self.name
            )));
        }
        let mut remote_host = self.remote_host.as_ref();
        if self.vpn_type == SiteVpnType::OpenVpn {
            remote_host = remote_host.filter(|host| !host.is_empty());
            if remote_host.is_some() || self.psk.is_some() {
                return Err(UnifiError::NotSupported(format!(
                    "remote host and key of OpenVPN site-to-site VPN {:?} can't be set through \
                     the API",
                    self.name
                )));
            }
        }

        // The type and IKE version stay as stored unless the caller changed
        // them, because the stored values may be missing or unknown.
        let new_type = site_vpn_type(&self.extra)? != self.vpn_type;
        let new_version = ike_version(&self.extra).unwrap_or_else(default_ike_version)
            != self.ike_version
            || (new_type
                && self.vpn_type == SiteVpnType::Manual
                && !self.extra.contains_key("ipsec_key_exchange"));

        let mut record = self.extra.clone();
        set_fields(
            &mut record,
            [
                ("_id", self.id.clone().map(Value::from)),
                ("site_id", self.site_id.clone().map(Value::from)),
                ("name", Some(self.name.as_str().into())),
                ("enabled", Some(self.enabled.into())),
                ("purpose", Some("site-vpn".into())),
                ("vpn_type", new_type.then(|| self.vpn_type.as_str().into())),
                ("ipsec_peer_ip", remote_host.cloned().map(Value::from)),
                ("remote_vpn_subnets", Some(self.remote_subnets.clone().into())),
                ("x_ipsec_pre_shared_key", self.psk.clone().map(Value::from)),
                (
                    "ipsec_key_exchange",
                    new_version.then(|| format!("ikev{}", self.ike_version).into()),
                ),
            ],
        );
        Ok(Value::Object(record))
    }

    fn from_record(record: Value) -> Result<Self> {
        let mut record = Record::new(record)?;
        record.0.remove("purpose");
        let vpn_type = site_vpn_type(&record.0)?;
        // These are IPsec settings, so an OpenVPN record keeps them in `extra`.
        let (remote_host, psk) = if vpn_type == SiteVpnType::OpenVpn {
            (None, None)
        } else {
            (record.text("ipsec_peer_ip"), record.text("x_ipsec_pre_shared_key"))
        };
        Ok(Self {
            id: record.text("_id"),
            name: record.text("name").unwrap_or_default(),
            enabled: record.flag("enabled").unwrap_or(true),
            vpn_type,
            remote_host,
            remote_subnets: record.list("remote_vpn_subnets"),
            local_subnets: Vec::new(),
            psk,
            ike_version: ike_version(&record.0).unwrap_or_else(default_ike_version),
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

#[cfg(test)]
mod tests {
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

    /// Read a record, change the model and write it back.
    fn rewrite<T: VpnRecord>(record: &Value, change: impl FnOnce(&mut T)) -> Result<Value> {
        let mut model = T::from_record(record.clone())?;
        change(&mut model);
        model.to_record()
    }

    /// A copy of a record with some fields replaced.
    fn with(record: &Value, fields: &Value) -> Value {
        let mut record = record.clone();
        for (field, value) in fields.as_object().unwrap() {
            record[field] = value.clone();
        }
        record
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
    fn a_missing_or_unknown_type_and_ike_version_stay() {
        let record = |fields: Value| {
            let base = json!({
                "_id": "s2s", "name": "Office", "enabled": true, "purpose": "site-vpn",
                "ipsec_peer_ip": "203.0.113.1", "remote_vpn_subnets": []
            });
            with(&base, &fields)
        };
        for fields in [
            json!({}),
            json!({ "vpn_type": "ipsec-vpn" }),
            json!({ "vpn_type": "", "ipsec_key_exchange": "" }),
            json!({ "vpn_type": "new-type", "ipsec_key_exchange": "auto" }),
            json!({ "vpn_type": "ipsec-vpn", "ipsec_key_exchange": "ikev1" }),
        ] {
            let stored = record(fields);
            let written = rewrite::<SiteVpn>(&stored, |vpn| vpn.enabled = false).unwrap();
            assert_eq!(written, with(&stored, &json!({ "enabled": false })));
        }

        let stored = record(json!({ "vpn_type": "ipsec-vpn" }));
        let written = rewrite::<SiteVpn>(&stored, |vpn| vpn.ike_version = 1).unwrap();
        assert_eq!(written["ipsec_key_exchange"], "ikev1");
        let written =
            rewrite::<SiteVpn>(&record(json!({})), |vpn| vpn.vpn_type = SiteVpnType::Manual)
                .unwrap();
        assert_eq!(written["vpn_type"], "ipsec-vpn");
        assert_eq!(written["ipsec_key_exchange"], "ikev2");
        let new = SiteVpn::new("Office", "203.0.113.1").to_record().unwrap();
        assert_eq!(
            (&new["vpn_type"], &new["ipsec_key_exchange"]),
            (&json!("ipsec-vpn"), &json!("ikev2"))
        );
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

    #[test]
    fn openvpn_tunnels_take_no_ipsec_settings() {
        let stored = json!({
            "_id": "ovpn", "name": "Branch", "enabled": true, "purpose": "site-vpn",
            "vpn_type": "openvpn-vpn", "remote_vpn_subnets": ["10.2.0.0/24"],
            "ipsec_peer_ip": "", "openvpn_unknown": "kept", "x_openvpn_shared_secret_key": "key"
        });
        let written = rewrite::<SiteVpn>(&stored, |vpn| vpn.enabled = false).unwrap();
        assert_eq!(written, with(&stored, &json!({ "enabled": false })));

        let changes: [fn(&mut SiteVpn); 2] = [
            |vpn| vpn.remote_host = Some("203.0.113.1".to_string()),
            |vpn| vpn.psk = Some("key".to_string()),
        ];
        for change in changes {
            let err = rewrite::<SiteVpn>(&stored, change).unwrap_err();
            assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
        }
        let mut new = SiteVpn::new("Branch", "203.0.113.1");
        new.vpn_type = SiteVpnType::OpenVpn;
        assert!(matches!(new.to_record().unwrap_err(), UnifiError::NotSupported(_)));
    }

    #[test]
    fn debug_output_has_no_secrets() {
        let server = WireGuardServer::from_record(json!({
            "name": "VPN", "x_wireguard_private_key": "hidden-1", "wireguard_public_key": "shown",
            "nested": [{ "x_key": "hidden-2", "port": 1194 }]
        }))
        .unwrap();
        let peer = WireGuardPeer::from_record(json!({
            "name": "Phone", "public_key": "shown", "private_key": "hidden-3",
            "preshared_key": "hidden-4", "client_secret": "hidden-5"
        }))
        .unwrap();
        let vpn = SiteVpn::from_record(json!({
            "name": "shown", "x_ipsec_pre_shared_key": "hidden-6",
            "x_openvpn_shared_secret_key": "hidden-7"
        }))
        .unwrap();
        for text in [format!("{server:?}"), format!("{peer:#?}"), format!("{vpn:?}")] {
            assert!(!text.contains("hidden"), "{text}");
            assert!(text.contains("shown") && text.contains("[redacted]"), "{text}");
        }
        assert!(format!("{server:?}").contains("1194"));
    }
}
