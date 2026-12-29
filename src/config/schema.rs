//! Declarative configuration schema for UniFi automation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{Result, UnifiError};
use crate::models::{
    ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network, PortForward,
    SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::types::{
    DayOfWeek, DnsFilterLevel, FirewallAction, FirewallGroupType, FirewallRuleset, NetworkPurpose,
    OpenEnum, Protocol, SiteVpnType,
};

fn default_site() -> String {
    "default".to_string()
}

fn default_timeout() -> u64 {
    30
}

/// Deserialize a `u64` from an integer or from a string holding one.
fn u64_from_int_or_str<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct U64Visitor;

    impl serde::de::Visitor<'_> for U64Visitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a non-negative integer or a string holding one")
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> std::result::Result<u64, E> {
            Ok(value)
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> std::result::Result<u64, E> {
            u64::try_from(value)
                .map_err(|_| E::invalid_value(serde::de::Unexpected::Signed(value), &self))
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> std::result::Result<u64, E> {
            value
                .trim()
                .parse()
                .map_err(|_| E::invalid_value(serde::de::Unexpected::Str(value), &self))
        }
    }

    deserializer.deserialize_any(U64Visitor)
}

/// Read a value that this SDK has a name for.
///
/// Values from a controller may be unknown, but one in a config file is more
/// likely a typing error, which must not reach the controller.
fn known<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + OpenEnum + std::fmt::Display,
{
    let value = T::deserialize(deserializer)?;
    if value.is_known() {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(format!("unknown value `{value}`")))
    }
}

fn known_days<'de, D>(deserializer: D) -> std::result::Result<Vec<DayOfWeek>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct Day(#[serde(deserialize_with = "known")] DayOfWeek);
    Ok(Vec::<Day>::deserialize(deserializer)?.into_iter().map(|day| day.0).collect())
}

/// Like [`known`], for a field that may be left out.
fn known_if_set<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + OpenEnum + std::fmt::Display,
{
    known(deserializer).map(Some)
}

/// A MAC address in the form that controllers store: lowercase, with colons.
///
/// Accepts six pairs of digits separated by `:` or `-`, and returns `None` for
/// anything else.
pub(crate) fn normal_mac(mac: &str) -> Option<String> {
    let separator = if mac.contains('-') { '-' } else { ':' };
    let pairs: Vec<&str> = mac.split(separator).collect();
    let valid = pairs.len() == 6
        && pairs
            .iter()
            .all(|pair| pair.len() == 2 && pair.bytes().all(|digit| digit.is_ascii_hexdigit()));
    valid.then(|| pairs.join(":").to_ascii_lowercase())
}

/// Read a MAC address of a config, or fail if it is none.
pub(crate) fn checked_mac(mac: &str) -> Result<String> {
    normal_mac(mac)
        .ok_or_else(|| UnifiError::InvalidInput(format!("{mac:?} is not a valid MAC address")))
}

/// Connection configuration for the UniFi controller.
///
/// # Security
///
/// Deserialization defaults `verify_ssl` to `false` for compatibility.
/// Production configuration should set it to `true` and use a trusted
/// controller certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiConnectionConfig {
    /// Controller URL, hostname, or IP address.
    pub host: String,
    /// Controller username. Not needed with an API key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    /// Controller password. Not needed with an API key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// API key, used instead of the username and password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Active site name.
    #[serde(default = "default_site")]
    pub site: String,
    /// Whether to verify the controller's TLS certificate.
    #[serde(default)]
    pub verify_ssl: bool,
    /// Request timeout in seconds.
    ///
    /// Also accepts the number as a string, which keeps legacy configs that
    /// tag it with the local `!int` alias (dropped in serde-saphyr 3) loading.
    #[serde(default = "default_timeout", deserialize_with = "u64_from_int_or_str")]
    pub timeout_secs: u64,
}

impl UnifiConnectionConfig {
    /// Convert to SDK client config.
    #[must_use]
    pub fn to_client_config(&self) -> crate::client::UnifiConfig {
        crate::client::UnifiConfig::new(&self.host, &self.username, &self.password)
            .with_site(self.site.clone())
            .with_verify_ssl(self.verify_ssl)
            .with_timeout(self.timeout_secs)
    }

    /// Connect with the API key, or else with the username and password.
    pub async fn connect(&self) -> Result<crate::client::UnifiClient> {
        let config = self.to_client_config();
        // An empty key comes from a variable that is set to nothing.
        match self.api_key.as_deref().filter(|key| !key.is_empty()) {
            Some(api_key) => {
                crate::client::UnifiClient::connect_with_api_key(config, api_key).await
            }
            None if self.username.is_empty() => Err(UnifiError::InvalidInput(
                "the config needs an api_key, or a username and password".to_string(),
            )),
            None => crate::client::UnifiClient::connect(config).await,
        }
    }
}

/// Top-level declarative configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiDeclarativeConfig {
    pub unifi: UnifiConnectionConfig,

    #[serde(default)]
    pub networks: Vec<NetworkConfig>,

    #[serde(default)]
    pub firewall_groups: Vec<FirewallGroupConfig>,

    #[serde(default)]
    pub firewall: FirewallConfig,

    #[serde(default)]
    pub port_forward: Vec<PortForwardConfig>,

    #[serde(default)]
    pub traffic_rules: Vec<TrafficRuleConfig>,

    #[serde(default)]
    pub vpn: Option<VpnConfig>,

    #[serde(default)]
    pub dhcp_reservations: Vec<DhcpReservationConfig>,

    #[serde(default)]
    pub dns: Option<DnsConfig>,

    #[serde(default)]
    pub clients: Option<ClientsConfig>,
}

/// Network/VLAN configuration in declarative format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub name: String,

    #[serde(default, deserialize_with = "known")]
    pub purpose: NetworkPurpose,

    /// Whether the network is tagged. By default it is if `vlan` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan_enabled: Option<bool>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp: Option<DhcpConfig>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,

    #[serde(default)]
    pub igmp_snooping: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub networkgroup: Option<String>,

    /// Other fields of the controller's network record, by the controller's
    /// name. They take precedence over the fields above.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

impl NetworkConfig {
    /// Convert to SDK network model.
    ///
    /// Fails on more DNS servers than a network can have, and on an extra field
    /// whose value has the wrong type.
    pub fn to_model(&self) -> Result<Network> {
        let mut network =
            Network::new_corporate(self.name.clone(), self.subnet.clone().unwrap_or_default());
        network.name.clone_from(&self.name);
        network.purpose = self.purpose;
        network.vlan_enabled = self.vlan_enabled.unwrap_or_else(|| self.vlan.is_some());
        network.vlan = self.vlan;
        network.subnet.clone_from(&self.subnet);
        network.gateway.clone_from(&self.gateway);
        network.domain_name.clone_from(&self.domain);
        network.igmp_snooping = self.igmp_snooping;
        if let Some(group) = &self.networkgroup {
            network.networkgroup.clone_from(group);
        }

        if let Some(dhcp) = &self.dhcp {
            network.dhcp_enabled = dhcp.enabled;
            network.dhcp_start.clone_from(&dhcp.start);
            network.dhcp_stop.clone_from(&dhcp.stop);
            network.dhcp_lease = dhcp.lease;
        }

        // Merged as a record, because an extra field may be one that the model
        // has a field for.
        let mut record = serde_json::to_value(network)?;
        if let Some(dns) = self.dhcp.as_ref().and_then(|dhcp| dhcp.dns.as_ref()) {
            if dns.len() > DHCP_DNS_FIELDS.len() {
                return Err(self.invalid(&format!(
                    "DHCP takes at most {} DNS servers",
                    DHCP_DNS_FIELDS.len()
                )));
            }
            record["dhcpd_dns_enabled"] = (!dns.is_empty()).into();
            for (field, server) in DHCP_DNS_FIELDS.iter().zip(dns) {
                record[field] = server.as_str().into();
            }
        }
        for (field, value) in &self.extra {
            record[field] = value.clone();
        }
        serde_json::from_value(record).map_err(|error| self.invalid(&error.to_string()))
    }

    fn invalid(&self, reason: &str) -> UnifiError {
        UnifiError::InvalidInput(format!("network {:?}: {reason}", self.name))
    }
}

/// Fields of a network record for the DNS servers that DHCP hands out.
pub(crate) const DHCP_DNS_FIELDS: [&str; 4] =
    ["dhcpd_dns_1", "dhcpd_dns_2", "dhcpd_dns_3", "dhcpd_dns_4"];

/// DHCP settings for a network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<u32>,
    /// Up to four DNS servers. An empty list means the gateway.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<Vec<String>>,
}

/// Firewall group config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallGroupConfig {
    pub name: String,
    #[serde(rename = "type", deserialize_with = "known")]
    pub group_type: FirewallGroupType,
    #[serde(default)]
    pub members: Vec<String>,
}

impl FirewallGroupConfig {
    /// Convert to SDK firewall group model.
    #[must_use]
    pub fn to_model(&self) -> FirewallGroup {
        let mut group = FirewallGroup::address_group(self.name.clone(), self.members.clone());
        group.group_type = self.group_type;
        group
    }
}

/// Firewall rules by ruleset.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct FirewallConfig {
    #[serde(default)]
    pub wan_in: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub wan_out: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub wan_local: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub lan_in: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub lan_out: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub lan_local: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub guest_in: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub guest_out: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub guest_local: Vec<FirewallRuleConfig>,
    #[serde(default)]
    pub inter_vlan: Vec<FirewallRuleConfig>,
}

impl FirewallConfig {
    /// Iterate over all rules with their ruleset.
    pub fn all_rules(&self) -> Vec<(FirewallRuleset, &FirewallRuleConfig)> {
        let mut rules = Vec::new();
        rules.extend(self.wan_in.iter().map(|r| (FirewallRuleset::WanIn, r)));
        rules.extend(self.wan_out.iter().map(|r| (FirewallRuleset::WanOut, r)));
        rules.extend(self.wan_local.iter().map(|r| (FirewallRuleset::WanLocal, r)));
        rules.extend(self.lan_in.iter().map(|r| (FirewallRuleset::LanIn, r)));
        rules.extend(self.lan_out.iter().map(|r| (FirewallRuleset::LanOut, r)));
        rules.extend(self.lan_local.iter().map(|r| (FirewallRuleset::LanLocal, r)));
        rules.extend(self.guest_in.iter().map(|r| (FirewallRuleset::GuestIn, r)));
        rules.extend(self.guest_out.iter().map(|r| (FirewallRuleset::GuestOut, r)));
        rules.extend(self.guest_local.iter().map(|r| (FirewallRuleset::GuestLocal, r)));
        rules.extend(self.inter_vlan.iter().map(|r| (FirewallRuleset::InterVlan, r)));
        rules
    }
}

/// Firewall rule configuration (name-based references).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallRuleConfig {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rule_index: Option<i32>,
    #[serde(default, deserialize_with = "known")]
    pub action: FirewallAction,
    #[serde(default)]
    pub protocol: Protocol,

    #[serde(default)]
    pub logging: bool,
    #[serde(default)]
    pub state_new: bool,
    #[serde(default)]
    pub state_established: bool,
    #[serde(default)]
    pub state_invalid: bool,
    #[serde(default)]
    pub state_related: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_network: Option<String>,
    #[serde(default)]
    pub src_firewallgroup: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_mac_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_network: Option<String>,
    #[serde(default)]
    pub dst_firewallgroup: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<String>,
}

/// Port forwarding configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortForwardConfig {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<PortForwardSourceConfig>,
    pub dst_port: String,
    pub fwd: String,
    pub fwd_port: String,
    #[serde(default)]
    pub proto: Protocol,
    #[serde(default)]
    pub log: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pfwd_interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PortForwardSourceConfig {
    #[serde(rename = "any")]
    Any,
    /// Only `src_ip`, which must be set.
    #[serde(rename = "limited")]
    Limited {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src_ip: Option<String>,
        /// Refused, because no controller field is known for it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        src_firewallgroup: Option<String>,
    },
}

/// Traffic rule configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficRuleConfig {
    pub description: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub action: TrafficActionConfig,
    #[serde(default)]
    pub matching_target: MatchingTargetConfig,
    #[serde(default)]
    pub target_devices: TargetDevicesConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<ScheduleConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_limit: Option<BandwidthLimitConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TrafficActionConfig {
    #[default]
    Block,
    Allow,
    Limit,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum MatchingTargetConfig {
    #[default]
    AllTraffic,
    App {
        app_id: String,
    },
    AppCategory {
        category_id: String,
    },
    Domain {
        domains: Vec<String>,
    },
    IpAddress {
        addresses: Vec<String>,
    },
    Region {
        regions: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TargetDevicesConfig {
    #[default]
    AllClients,
    Network {
        network: String,
    },
    Client {
        mac: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    #[serde(deserialize_with = "known_days")]
    pub days: Vec<DayOfWeek>,
    pub start_time: String,
    pub end_time: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BandwidthLimitConfig {
    pub download_kbps: Option<u32>,
    pub upload_kbps: Option<u32>,
}

/// VPN configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<WireGuardConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub site_to_site: Vec<SiteToSiteConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardConfig {
    pub name: Option<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub network: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<WireGuardClientConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardClientConfig {
    pub name: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteToSiteConfig {
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    /// By default, `ipsec-vpn` with a `remote_ip` and `auto` without one.
    #[serde(default, deserialize_with = "known_if_set", skip_serializing_if = "Option::is_none")]
    pub vpn_type: Option<SiteVpnType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,
}

/// DHCP reservation config with name-based network reference.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpReservationConfig {
    pub mac: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// DNS configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    #[serde(default)]
    pub records: Vec<DnsRecordConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtering: Option<DnsFilteringConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecordConfig {
    pub key: String,
    pub value: String,
    #[serde(default, deserialize_with = "known")]
    pub record_type: crate::types::DnsRecordType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Priority of an MX or SRV record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Weight of an SRV record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<u16>,
    /// Port of an SRV record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsFilteringConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub level: DnsFilterLevel,
}

/// Client policies (blocked list, groups).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientsConfig {
    #[serde(default)]
    pub blocked: Vec<BlockedClientConfig>,
    #[serde(default)]
    pub groups: Vec<ClientGroupConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedClientConfig {
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientGroupConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_rate_max_down: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_rate_max_up: Option<i32>,
}

impl ClientGroupConfig {
    #[must_use]
    pub fn to_model(&self) -> ClientGroup {
        let mut group = ClientGroup::new(self.name.clone());
        group.qos_rate_max_down = self.qos_rate_max_down;
        group.qos_rate_max_up = self.qos_rate_max_up;
        group
    }
}

fn default_true() -> bool {
    true
}

impl PortForwardConfig {
    /// Convert to SDK port forward model.
    ///
    /// Fails if the source is limited to nothing or to a firewall group, because
    /// the forward would be open to everyone.
    pub fn to_model(&self) -> Result<PortForward> {
        let mut model = PortForward::new(
            self.name.clone(),
            self.dst_port.clone(),
            self.fwd.clone(),
            self.fwd_port.clone(),
        )
        .with_protocol(self.proto);

        model.enabled = self.enabled;
        model.log = self.log;
        if let Some(interface) = &self.pfwd_interface {
            model.interface.clone_from(interface);
        }

        let invalid = |reason| {
            Err(UnifiError::InvalidInput(format!("port forward {:?}: {reason}", self.name)))
        };
        match &self.src {
            None => {}
            Some(PortForwardSourceConfig::Any) => model.src = Some("any".to_string()),
            Some(PortForwardSourceConfig::Limited { src_firewallgroup: Some(_), .. }) => {
                return invalid(
                    "a firewall group can't be set as the source through this API; use src_ip",
                );
            }
            Some(PortForwardSourceConfig::Limited { src_ip, .. }) => {
                match src_ip.as_deref().map(str::trim) {
                    None | Some("") => return invalid("a limited source needs src_ip"),
                    Some(ip) => model.src = Some(ip.to_string()),
                }
            }
        }

        Ok(model)
    }
}

impl TrafficRuleConfig {
    /// Convert to SDK traffic rule model.
    ///
    /// A target network is kept as it is written, as a name or an ID. Fails on
    /// a limit without a rate and on an invalid MAC address.
    pub fn to_model(&self) -> Result<TrafficRule> {
        let description = self.description.clone();
        let mut rule = match self.action {
            TrafficActionConfig::Block => TrafficRule::block(description),
            TrafficActionConfig::Allow => TrafficRule::allow(description),
            TrafficActionConfig::Limit => {
                let (down, up) = self
                    .bandwidth_limit
                    .as_ref()
                    .map_or((None, None), |limit| (limit.download_kbps, limit.upload_kbps));
                if down.is_none() && up.is_none() {
                    return Err(UnifiError::InvalidInput(format!(
                        "traffic rule {:?}: a limit needs download_kbps or upload_kbps",
                        self.description
                    )));
                }
                let mut rule = TrafficRule::rate_limit(description, 0, 0);
                if let Some(limit) = &mut rule.bandwidth_limit {
                    limit.download_kbps = down;
                    limit.upload_kbps = up;
                }
                rule
            }
        };

        rule.enabled = self.enabled;

        rule = match &self.target_devices {
            TargetDevicesConfig::AllClients => rule.for_all_clients(),
            TargetDevicesConfig::Network { network } => rule.for_network(network.clone()),
            TargetDevicesConfig::Client { mac } => rule.for_client(checked_mac(mac)?),
        };

        rule = match &self.matching_target {
            MatchingTargetConfig::AllTraffic => rule,
            MatchingTargetConfig::App { app_id } => rule.blocking_apps(vec![app_id.clone()]),
            MatchingTargetConfig::AppCategory { category_id } => {
                rule.blocking_categories(vec![category_id.clone()])
            }
            MatchingTargetConfig::Domain { domains } => rule.blocking_domains(domains.clone()),
            MatchingTargetConfig::IpAddress { addresses } => rule.blocking_ips(addresses.clone()),
            MatchingTargetConfig::Region { regions } => rule.blocking_regions(regions.clone()),
        };

        if let Some(schedule) = &self.schedule {
            rule =
                rule.with_schedule(schedule.days.clone(), &schedule.start_time, &schedule.end_time);
        }

        Ok(rule)
    }
}

impl WireGuardConfig {
    #[must_use]
    pub fn to_server(&self) -> WireGuardServer {
        let mut server = WireGuardServer::new(
            self.name.clone().unwrap_or_else(|| "WireGuard".to_string()),
            self.network.clone(),
        );
        server.enabled = self.enabled;
        if let Some(port) = self.port {
            server.port = port;
        }
        server.dns_servers.clone_from(&self.dns);
        server.allowed_networks.clone_from(&self.allowed_networks);
        server
    }

    #[must_use]
    pub fn peers(&self) -> Vec<WireGuardPeer> {
        self.clients
            .iter()
            .map(|client| {
                let mut peer = WireGuardPeer::new(client.name.clone(), client.public_key.clone());
                peer.preshared_key.clone_from(&client.preshared_key);
                peer.interface_ip.clone_from(&client.assigned_ip);
                peer.allowed_ips.clone_from(&client.allowed_ips);
                peer.enabled = client.enabled;
                peer
            })
            .collect()
    }
}

impl SiteToSiteConfig {
    #[must_use]
    pub fn to_model(&self) -> SiteVpn {
        let mut vpn = SiteVpn::new(self.name.clone(), self.remote_ip.clone().unwrap_or_default());
        vpn.enabled = self.enabled;
        // A tunnel to a given address is an IPsec one; `auto` links two sites
        // of the same controller.
        let default_type =
            if self.remote_ip.is_some() { SiteVpnType::Manual } else { SiteVpnType::Auto };
        vpn.vpn_type = self.vpn_type.unwrap_or(default_type);
        vpn.remote_subnets.clone_from(&self.remote_subnets);
        vpn.local_subnets.clone_from(&self.local_subnets);
        vpn.psk.clone_from(&self.psk);
        vpn
    }
}

impl DhcpReservationConfig {
    /// Convert to SDK reservation model. Fails on an invalid MAC address.
    pub fn to_model(&self, network_id: Option<String>) -> Result<DhcpReservation> {
        let mut reservation = DhcpReservation::new(checked_mac(&self.mac)?, self.ip.clone());
        if let Some(name) = &self.name {
            reservation = reservation.with_name(name.clone());
        }
        if let Some(network_id) = network_id {
            reservation = reservation.with_network(network_id);
        }
        Ok(reservation)
    }
}

impl DnsRecordConfig {
    #[must_use]
    pub fn to_model(&self) -> DnsRecord {
        let mut record = DnsRecord::a_record(self.key.clone(), self.value.clone());
        record.record_type = self.record_type;
        record.ttl = self.ttl;
        record.priority = self.priority;
        record.weight = self.weight;
        record.port = self.port;
        record
    }
}

impl FirewallRuleConfig {
    /// Convert to SDK firewall rule model.
    ///
    /// The maps hold the ID for each network and group name. Fails on a name
    /// that they don't have, because the rule would apply to everything without
    /// it, and on an invalid MAC address.
    pub fn to_model(
        &self,
        ruleset: FirewallRuleset,
        network_ids: &HashMap<String, String>,
        group_ids: &HashMap<String, String>,
    ) -> Result<FirewallRule> {
        let id = |ids: &HashMap<String, String>, name: &String| {
            ids.get(name).cloned().ok_or_else(|| {
                UnifiError::InvalidInput(format!(
                    "firewall rule {:?} refers to {name:?}, which is unknown",
                    self.name
                ))
            })
        };
        let mut rule = FirewallRule::new(self.name.clone(), ruleset, self.action);
        rule.enabled = self.enabled;
        if let Some(index) = self.rule_index {
            rule.rule_index = index;
        }
        rule.protocol = self.protocol;
        rule.logging = self.logging;
        rule.state_new = self.state_new;
        rule.state_established = self.state_established;
        rule.state_invalid = self.state_invalid;
        rule.state_related = self.state_related;
        rule.src_address.clone_from(&self.src_address);
        rule.src_mac_address = match self.src_mac_address.as_deref() {
            Some(mac) if !mac.is_empty() => Some(checked_mac(mac)?),
            unset => unset.map(str::to_string),
        };
        rule.src_port.clone_from(&self.src_port);
        rule.dst_address.clone_from(&self.dst_address);
        rule.dst_port.clone_from(&self.dst_port);

        if let Some(network) = &self.src_network {
            rule = rule.with_src_network(id(network_ids, network)?);
        }
        if let Some(network) = &self.dst_network {
            rule = rule.with_dst_network(id(network_ids, network)?);
        }
        for group in &self.src_firewallgroup {
            rule = rule.with_src_group(id(group_ids, group)?);
        }
        for group in &self.dst_firewallgroup {
            rule = rule.with_dst_group(id(group_ids, group)?);
        }

        Ok(rule)
    }
}
