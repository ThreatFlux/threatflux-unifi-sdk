//! Resources of the official API.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{
    AclEndpoint, DeviceFilter, DhcpConfiguration, Extra, FirewallAction, FirewallSchedule,
    IpProtocolScope, MatchItem, Resource, Spec, TrafficFilter, WifiNetwork, WifiSecurity,
};

/// Where a resource comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// `USER_DEFINED`, `SYSTEM_DEFINED`, `DERIVED` or `ORCHESTRATED`.
    pub origin: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// The Network application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationInfo {
    /// Version, such as `11.1.65`.
    pub application_version: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteOverview {
    /// ID.
    pub id: String,

    /// Name of the site in the private API, such as `default`.
    pub internal_reference: String,

    /// Display name.
    pub name: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A resource as it stands in a list.
///
/// Lists of networks, WiFi and traffic matching lists leave settings out. Get
/// the resource by ID before you change it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    /// ID.
    pub id: String,

    /// Name.
    pub name: String,

    /// Whether it is enabled, for resources that can be switched off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    /// Where it comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A resource that this API only lists, such as a WAN or a VPN server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Reference {
    /// ID.
    pub id: String,

    /// Name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Kind, for lists that hold more than one.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,

    /// Whether it is enabled, for resources that can be switched off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    /// Where it comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A country.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Country {
    /// Two-letter code.
    pub code: String,

    /// Name.
    pub name: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// An application, or a category of them, that traffic inspection knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DpiEntry {
    /// ID.
    pub id: u32,

    /// Name.
    pub name: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A device of a site.
///
/// `features` and `interfaces` are lists of names in a list of devices, and
/// objects with details for a single device. Both are in `extra`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdoptedDevice {
    /// ID.
    pub id: String,

    /// Name.
    pub name: String,

    /// MAC address.
    pub mac_address: String,

    /// IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,

    /// Model.
    pub model: String,

    /// State, such as `ONLINE` or `OFFLINE`.
    pub state: String,

    /// Whether the application supports the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported: Option<bool>,

    /// Firmware version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_version: Option<String>,

    /// Whether newer firmware is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_updatable: Option<bool>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A device that waits for adoption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingDevice {
    /// MAC address.
    pub mac_address: String,

    /// IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,

    /// Model.
    pub model: String,

    /// State, such as `ONLINE` or `OFFLINE`.
    pub state: String,

    /// Whether the application supports the device.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supported: Option<bool>,

    /// Firmware version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_version: Option<String>,

    /// Whether newer firmware is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_updatable: Option<bool>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Latest statistics of a device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceStatistics {
    /// Seconds since the device started.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_sec: Option<u64>,

    /// When the device last reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_heartbeat_at: Option<String>,

    /// CPU use in percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_utilization_pct: Option<f64>,

    /// Memory use in percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_utilization_pct: Option<f64>,

    /// Traffic of the uplink.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink: Option<UplinkStatistics>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Traffic of a device's uplink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UplinkStatistics {
    /// Bits per second sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_bps: Option<u64>,

    /// Bits per second received.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_bps: Option<u64>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A connected client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedClient {
    /// ID.
    pub id: String,

    /// `WIRED`, `WIRELESS`, `VPN` or `TELEPORT`.
    #[serde(rename = "type")]
    pub kind: String,

    /// Name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// When the client connected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<String>,

    /// IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,

    /// MAC address, for wired and wireless clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac_address: Option<String>,

    /// ID of the switch or access point that the client is connected to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink_device_id: Option<String>,

    /// How the client was let in, with the authorization of a guest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<Value>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Limits for a guest. Without one, the site's own limit applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuestAccess {
    /// Minutes of access.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_limit_minutes: Option<u64>,

    /// Megabytes of traffic.
    #[serde(rename = "dataUsageLimitMBytes", skip_serializing_if = "Option::is_none")]
    pub data_usage_limit_mbytes: Option<u64>,

    /// Download rate in kbit/s.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limit_kbps: Option<u64>,

    /// Upload rate in kbit/s.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limit_kbps: Option<u64>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A guest of the hotspot portal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HotspotGuest {
    /// ID.
    pub id: String,

    /// MAC address.
    pub mac_address: String,

    /// When and how the guest was let in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<Value>,

    /// What the guest entered on the portal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest_details: Option<Value>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Vouchers to create.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoucherRequest {
    /// Number of vouchers, up to 1000. The default is 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,

    /// Note on the vouchers.
    pub name: String,

    /// Minutes of access after the first use.
    pub time_limit_minutes: u64,

    /// Number of guests that can use each voucher.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_guest_limit: Option<u64>,

    /// Megabytes of traffic.
    #[serde(rename = "dataUsageLimitMBytes", skip_serializing_if = "Option::is_none")]
    pub data_usage_limit_mbytes: Option<u64>,

    /// Download rate in kbit/s.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_rate_limit_kbps: Option<u64>,

    /// Upload rate in kbit/s.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_rate_limit_kbps: Option<u64>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A voucher of the hotspot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Voucher {
    /// ID.
    pub id: String,

    /// Note on the voucher.
    pub name: String,

    /// Code that the guest enters.
    pub code: String,

    /// When it was created.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,

    /// Whether it can no longer be used.
    pub expired: bool,

    /// Minutes of access after the first use.
    pub time_limit_minutes: u64,

    /// Number of guests that used it.
    pub authorized_guest_count: u64,

    /// Number of guests that can use it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorized_guest_limit: Option<u64>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Resources that use a network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A tag for devices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceTag {
    /// ID.
    pub id: String,

    /// Name.
    pub name: String,

    /// IDs of the devices with this tag.
    #[serde(default)]
    pub device_ids: Vec<String>,

    /// Where it comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Settings of a network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// IPv4 settings of a network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Settings of a WiFi network.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

/// Settings of a firewall zone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallZoneSpec {
    /// Name.
    pub name: String,

    /// IDs of the networks in the zone. A network is in one zone.
    #[serde(default)]
    pub network_ids: Vec<String>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Settings of a firewall policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallPolicySpec {
    /// Name.
    pub name: String,

    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Whether it is enabled.
    pub enabled: bool,

    /// What to do with matching traffic.
    pub action: FirewallAction,

    /// Where the traffic comes from.
    pub source: PolicyEndpoint,

    /// Where the traffic goes.
    pub destination: PolicyEndpoint,

    /// IP version and protocol.
    pub ip_protocol_scope: IpProtocolScope,

    /// Connection states: `NEW`, `ESTABLISHED`, `RELATED` and `INVALID`. Without
    /// them, all match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_state_filter: Option<Vec<String>>,

    /// `MATCH_ENCRYPTED` or `MATCH_NOT_ENCRYPTED`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipsec_filter: Option<String>,

    /// Log matching traffic.
    pub logging_enabled: bool,

    /// Report matching traffic in the flow list. Since release 11.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_flow_enabled: Option<bool>,

    /// When it applies. Without a schedule, always.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<FirewallSchedule>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Source or destination of a firewall policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEndpoint {
    /// ID of the zone.
    pub zone_id: String,

    /// Further condition.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub traffic_filter: Option<TrafficFilter>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Settings of an access control rule for switches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AclRuleSpec {
    /// `IPV4` or `MAC`.
    #[serde(rename = "type")]
    pub kind: String,

    /// Name.
    pub name: String,

    /// Description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Whether it is enabled.
    pub enabled: bool,

    /// `ALLOW` or `BLOCK`.
    pub action: String,

    /// Place in the order of rules, as the API reports it.
    ///
    /// Deprecated in the API, which ignores it in a create or update. Change
    /// the order with `set_order` of [`SiteApi::acl_rules`](super::SiteApi::acl_rules).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,

    /// Condition on the source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_filter: Option<AclEndpoint>,

    /// Condition on the destination.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_filter: Option<AclEndpoint>,

    /// `TCP` and `UDP`. For an IPv4 rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_filter: Option<Vec<String>>,

    /// ID of the network. For a MAC rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_id_filter: Option<String>,

    /// Switches that apply the rule. Without a filter, all do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcing_device_filter: Option<DeviceFilter>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Settings of a DNS policy: a local record, or a domain to forward.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsPolicySpec {
    /// Type, such as `A_RECORD`.
    #[serde(rename = "type")]
    pub kind: String,

    /// Whether it is enabled.
    pub enabled: bool,

    /// Domain name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,

    /// Address of an A record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv4_address: Option<String>,

    /// Address of an AAAA record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_address: Option<String>,

    /// Target of a CNAME record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_domain: Option<String>,

    /// Mail server of an MX record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mail_server_domain: Option<String>,

    /// Server of an SRV record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_domain: Option<String>,

    /// Service of an SRV record, such as `_sip`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,

    /// Protocol of an SRV record, such as `_tcp`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,

    /// Port of an SRV record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,

    /// Priority of an MX or SRV record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,

    /// Weight of an SRV record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,

    /// Text of a TXT record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,

    /// DNS server that a domain is forwarded to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,

    /// Time to live of an A, AAAA or CNAME record.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u32>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Settings of a list of addresses or ports for firewall policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficMatchingListSpec {
    /// `PORTS`, `IPV4_ADDRESSES` or `IPV6_ADDRESSES`.
    #[serde(rename = "type")]
    pub kind: String,

    /// Name.
    pub name: String,

    /// Addresses or ports.
    pub items: Vec<MatchItem>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// Order of the user-defined firewall policies between two zones.
///
/// The system's own policies stay between the two lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyOrder {
    /// IDs of the policies that apply first.
    #[serde(default)]
    pub before_system_defined: Vec<String>,

    /// IDs of the policies that apply last.
    #[serde(default)]
    pub after_system_defined: Vec<String>,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A network with its settings.
pub type NetworkDetails = Resource<NetworkSpec>;
/// A WiFi network with its settings.
pub type WifiBroadcast = Resource<WifiSpec>;
/// A firewall zone.
pub type FirewallZone = Resource<FirewallZoneSpec>;
/// A firewall policy.
pub type FirewallPolicy = Resource<FirewallPolicySpec>;
/// An access control rule.
pub type AclRule = Resource<AclRuleSpec>;
/// A DNS policy.
pub type DnsPolicy = Resource<DnsPolicySpec>;
/// A traffic matching list with its items.
pub type TrafficMatchingList = Resource<TrafficMatchingListSpec>;

impl Spec for NetworkSpec {
    type Listed = Overview;
    const READ_ONLY: &'static [&'static str] = &["default"];
}

impl Spec for WifiSpec {
    type Listed = Overview;
}

impl Spec for FirewallZoneSpec {
    type Listed = FirewallZone;
}

impl Spec for FirewallPolicySpec {
    type Listed = FirewallPolicy;
    const READ_ONLY: &'static [&'static str] = &["index"];
}

impl Spec for AclRuleSpec {
    type Listed = AclRule;
}

impl Spec for DnsPolicySpec {
    type Listed = DnsPolicy;
}

impl Spec for TrafficMatchingListSpec {
    type Listed = Overview;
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

impl FirewallZoneSpec {
    /// A zone with these networks.
    #[must_use]
    pub fn new(name: impl Into<String>, network_ids: Vec<String>) -> Self {
        Self { name: name.into(), network_ids, extra: Map::new() }
    }
}

impl PolicyEndpoint {
    /// All traffic of a zone.
    #[must_use]
    pub fn zone(zone_id: impl Into<String>) -> Self {
        Self { zone_id: zone_id.into(), traffic_filter: None, extra: Map::new() }
    }

    /// Match only some of the zone's traffic.
    #[must_use]
    pub fn with_filter(mut self, filter: TrafficFilter) -> Self {
        self.traffic_filter = Some(filter);
        self
    }
}

impl FirewallPolicySpec {
    /// A policy for all traffic from one zone to another, by zone ID.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        action: FirewallAction,
        source_zone_id: impl Into<String>,
        destination_zone_id: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            description: None,
            enabled: true,
            action,
            source: PolicyEndpoint::zone(source_zone_id),
            destination: PolicyEndpoint::zone(destination_zone_id),
            ip_protocol_scope: IpProtocolScope::any(),
            connection_state_filter: None,
            ipsec_filter: None,
            logging_enabled: false,
            report_flow_enabled: None,
            schedule: None,
            extra: Map::new(),
        }
    }
}

impl AclRuleSpec {
    /// A rule for IPv4 traffic. `action` is `ALLOW` or `BLOCK`.
    #[must_use]
    pub fn ipv4(name: impl Into<String>, action: impl Into<String>) -> Self {
        Self {
            kind: "IPV4".to_string(),
            name: name.into(),
            description: None,
            enabled: true,
            action: action.into(),
            index: None,
            source_filter: None,
            destination_filter: None,
            protocol_filter: None,
            network_id_filter: None,
            enforcing_device_filter: None,
            extra: Map::new(),
        }
    }

    /// A rule for MAC addresses on one network.
    #[must_use]
    pub fn mac(
        name: impl Into<String>,
        action: impl Into<String>,
        network_id: impl Into<String>,
    ) -> Self {
        Self {
            kind: "MAC".to_string(),
            network_id_filter: Some(network_id.into()),
            ..Self::ipv4(name, action)
        }
    }
}

impl DnsPolicySpec {
    fn of(kind: &str, domain: &str) -> Self {
        Self {
            kind: kind.to_string(),
            enabled: true,
            domain: Some(domain.to_string()),
            ipv4_address: None,
            ipv6_address: None,
            target_domain: None,
            mail_server_domain: None,
            server_domain: None,
            service: None,
            protocol: None,
            port: None,
            priority: None,
            weight: None,
            text: None,
            ip_address: None,
            ttl_seconds: None,
            extra: Map::new(),
        }
    }

    /// An A record.
    #[must_use]
    pub fn a(domain: &str, address: &str, ttl_seconds: u32) -> Self {
        Self {
            ipv4_address: Some(address.to_string()),
            ttl_seconds: Some(ttl_seconds),
            ..Self::of("A_RECORD", domain)
        }
    }

    /// An AAAA record.
    #[must_use]
    pub fn aaaa(domain: &str, address: &str, ttl_seconds: u32) -> Self {
        Self {
            ipv6_address: Some(address.to_string()),
            ttl_seconds: Some(ttl_seconds),
            ..Self::of("AAAA_RECORD", domain)
        }
    }

    /// A CNAME record.
    #[must_use]
    pub fn cname(domain: &str, target: &str, ttl_seconds: u32) -> Self {
        Self {
            target_domain: Some(target.to_string()),
            ttl_seconds: Some(ttl_seconds),
            ..Self::of("CNAME_RECORD", domain)
        }
    }

    /// An MX record.
    #[must_use]
    pub fn mx(domain: &str, mail_server: &str, priority: u16) -> Self {
        Self {
            mail_server_domain: Some(mail_server.to_string()),
            priority: Some(priority),
            ..Self::of("MX_RECORD", domain)
        }
    }

    /// A TXT record.
    #[must_use]
    pub fn txt(domain: &str, text: &str) -> Self {
        Self { text: Some(text.to_string()), ..Self::of("TXT_RECORD", domain) }
    }

    /// An SRV record with priority and weight 0. `service` and `protocol` have
    /// a leading underscore, as in `_sip` and `_tcp`.
    #[must_use]
    pub fn srv(domain: &str, service: &str, protocol: &str, server: &str, port: u16) -> Self {
        Self {
            service: Some(service.to_string()),
            protocol: Some(protocol.to_string()),
            server_domain: Some(server.to_string()),
            port: Some(port),
            priority: Some(0),
            weight: Some(0),
            ..Self::of("SRV_RECORD", domain)
        }
    }

    /// Ask another DNS server for a domain.
    #[must_use]
    pub fn forward(domain: &str, server: &str) -> Self {
        Self { ip_address: Some(server.to_string()), ..Self::of("FORWARD_DOMAIN", domain) }
    }
}

impl TrafficMatchingListSpec {
    fn of(kind: &str, name: impl Into<String>, items: Vec<MatchItem>) -> Self {
        Self { kind: kind.to_string(), name: name.into(), items, extra: Map::new() }
    }

    /// A list of ports.
    #[must_use]
    pub fn ports(name: impl Into<String>, items: Vec<MatchItem>) -> Self {
        Self::of("PORTS", name, items)
    }

    /// A list of IPv4 addresses.
    #[must_use]
    pub fn ipv4(name: impl Into<String>, items: Vec<MatchItem>) -> Self {
        Self::of("IPV4_ADDRESSES", name, items)
    }

    /// A list of IPv6 addresses.
    #[must_use]
    pub fn ipv6(name: impl Into<String>, items: Vec<MatchItem>) -> Self {
        Self::of("IPV6_ADDRESSES", name, items)
    }
}

impl VoucherRequest {
    /// One voucher that lets a guest in for some minutes.
    #[must_use]
    pub fn new(name: impl Into<String>, time_limit_minutes: u64) -> Self {
        Self {
            count: None,
            name: name.into(),
            time_limit_minutes,
            authorized_guest_limit: None,
            data_usage_limit_mbytes: None,
            rx_rate_limit_kbps: None,
            tx_rate_limit_kbps: None,
            extra: Map::new(),
        }
    }
}
