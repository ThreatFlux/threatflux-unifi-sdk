//! Networks and WiFi.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::Overview;
use crate::official::{
    DeviceFilter, DhcpConfiguration, Extra, Resource, Spec, WifiNetwork, WifiSecurity,
};

/// Resources that use a network.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkReferences {
    /// Resources by type.
    #[serde(default)]
    pub reference_resources: Vec<NetworkReference>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Resources of one type that use a network.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkReference {
    /// Type, such as `WIFI` or `DEVICE`.
    pub resource_type: String,

    /// Number of resources.
    pub reference_count: u32,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Settings of a network.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSpec {
    /// `GATEWAY`, `SWITCH` or `UNMANAGED` (a VLAN without routing).
    pub management: String,

    /// Name.
    pub name: String,

    /// Whether it is enabled.
    pub enabled: bool,

    /// VLAN ID, from 1 to 4009.
    pub vlan_id: u16,

    /// ID of the firewall zone, for a gateway network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,

    /// ID of the switch that routes a switch network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,

    /// Keep the network apart from the others.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation_enabled: Option<bool>,

    /// Let the network reach the internet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internet_access_enabled: Option<bool>,

    /// Let the network use a cellular backup connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cellular_backup_enabled: Option<bool>,

    /// Forward mDNS to and from the network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mdns_forwarding_enabled: Option<bool>,

    /// IPv4 settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_configuration: Option<Ipv4Configuration>,

    /// IPv6 settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_configuration: Option<Value>,

    /// DHCP servers that are allowed on the network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dhcp_guarding: Option<Value>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A network with its settings.
pub type NetworkDetails = Resource<NetworkSpec>;

impl Spec for NetworkSpec {
    type Listed = Overview;
    const READ_ONLY: &'static [&'static str] = &["default"];
}

impl NetworkSpec {
    /// A VLAN without routing or DHCP.
    #[must_use]
    pub fn unmanaged(name: impl Into<String>, vlan_id: u16) -> Self {
        Self {
            management: "UNMANAGED".to_string(),
            name: name.into(),
            enabled: true,
            vlan_id,
            zone_id: None,
            device_id: None,
            isolation_enabled: None,
            internet_access_enabled: None,
            cellular_backup_enabled: None,
            mdns_forwarding_enabled: None,
            ipv4_configuration: None,
            ipv6_configuration: None,
            dhcp_guarding: None,
            extra: Map::new(),
        }
    }

    /// A network that the gateway routes, with internet access.
    #[must_use]
    pub fn gateway(name: impl Into<String>, vlan_id: u16, ipv4: Ipv4Configuration) -> Self {
        Self {
            management: "GATEWAY".to_string(),
            isolation_enabled: Some(false),
            internet_access_enabled: Some(true),
            cellular_backup_enabled: Some(false),
            mdns_forwarding_enabled: Some(false),
            ipv4_configuration: Some(ipv4),
            ..Self::unmanaged(name, vlan_id)
        }
    }
}

/// IPv4 settings of a network.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ipv4Configuration {
    /// Address of the gateway.
    pub host_ip_address: String,

    /// Prefix length, from 8 to 30.
    pub prefix_length: u8,

    /// Enlarge the subnet when it runs out of addresses.
    pub auto_scale_enabled: bool,

    /// DHCP settings. Without them, there is no DHCP.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dhcp_configuration: Option<DhcpConfiguration>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

impl Ipv4Configuration {
    /// Use this gateway address and prefix length.
    #[must_use]
    pub fn new(host_ip_address: impl Into<String>, prefix_length: u8) -> Self {
        Self {
            host_ip_address: host_ip_address.into(),
            prefix_length,
            auto_scale_enabled: false,
            dhcp_configuration: None,
            extra: Map::new(),
        }
    }

    /// Set the DHCP settings.
    #[must_use]
    pub fn with_dhcp(mut self, dhcp: DhcpConfiguration) -> Self {
        self.dhcp_configuration = Some(dhcp);
        self
    }
}

/// Settings of a WiFi network.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiSpec {
    /// `STANDARD` or `IOT_OPTIMIZED`.
    #[serde(rename = "type")]
    pub kind: String,

    /// Name (SSID).
    pub name: String,

    /// Whether it is enabled.
    pub enabled: bool,

    /// Network that clients join.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<WifiNetwork>,

    /// How clients sign in.
    pub security_configuration: WifiSecurity,

    /// Access points that broadcast it. Without a filter, all do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broadcasting_device_filter: Option<DeviceFilter>,

    /// Keep clients from reaching each other.
    pub client_isolation_enabled: bool,

    /// Hide the name.
    pub hide_name: bool,

    /// Let clients save power with U-APSD.
    pub uapsd_enabled: bool,

    /// Send multicast traffic to each client on its own.
    pub multicast_to_unicast_conversion_enabled: bool,

    /// Frequencies in GHz: 2.4, 5 and 6. For a standard WiFi.
    #[serde(rename = "broadcastingFrequenciesGHz", skip_serializing_if = "Option::is_none")]
    pub broadcasting_frequencies: Option<Vec<f64>>,

    /// Answer ARP requests for clients. For a standard WiFi.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arp_proxy_enabled: Option<bool>,

    /// Help clients to roam. For a standard WiFi.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bss_transition_enabled: Option<bool>,

    /// Broadcast the access point's name. For a standard WiFi.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advertise_device_name: Option<bool>,

    /// Move clients to a better frequency. For a standard WiFi.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band_steering_enabled: Option<bool>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A WiFi network with its settings.
pub type WifiBroadcast = Resource<WifiSpec>;

impl Spec for WifiSpec {
    type Listed = Overview;
}

impl WifiSpec {
    /// A WiFi network on 2.4 and 5 GHz that every access point broadcasts.
    #[must_use]
    pub fn new(name: impl Into<String>, security: WifiSecurity, network: WifiNetwork) -> Self {
        Self {
            kind: "STANDARD".to_string(),
            name: name.into(),
            enabled: true,
            network: Some(network),
            security_configuration: security,
            broadcasting_device_filter: None,
            client_isolation_enabled: false,
            hide_name: false,
            uapsd_enabled: false,
            multicast_to_unicast_conversion_enabled: false,
            broadcasting_frequencies: Some(vec![2.4, 5.0]),
            arp_proxy_enabled: Some(false),
            bss_transition_enabled: Some(true),
            advertise_device_name: Some(false),
            band_steering_enabled: None,
            extra: Map::new(),
        }
    }
}

crate::redact::redacted_debug!(
    NetworkReferences,
    NetworkReference,
    NetworkSpec,
    Ipv4Configuration,
    WifiSpec
);
