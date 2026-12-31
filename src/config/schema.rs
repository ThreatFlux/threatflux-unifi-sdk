//! Declarative configuration schema for UniFi automation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{Result, UnifiError};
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

/// Connection configuration for the UniFi controller.
///
/// # Security
///
/// Deserialization defaults `verify_ssl` to `false` for compatibility.
/// Production configuration should set it to `true` and use a trusted
/// controller certificate.
#[derive(Clone, Serialize, Deserialize)]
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
#[derive(Clone, Serialize, Deserialize)]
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

/// A direction without a rate has no limit.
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardClientConfig {
    pub name: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// The peer's IPv4 address in the tunnel. Without it, a new peer gets the
    /// first single address in `allowed_ips`, and an existing one keeps its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_ips: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Clone, Serialize, Deserialize)]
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecordConfig {
    pub key: String,
    pub value: String,
    #[serde(default, deserialize_with = "known")]
    pub record_type: crate::types::DnsRecordType,
    /// Whether the record is in force. Without it, a new one is, and one that
    /// exists stays as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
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
    /// In kbps, or -1 for no limit. An existing group keeps its limit if this
    /// is left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_rate_max_down: Option<i32>,
    /// Like `qos_rate_max_down`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos_rate_max_up: Option<i32>,
}

fn default_true() -> bool {
    true
}

crate::redact::redacted_debug!(
    UnifiConnectionConfig,
    NetworkConfig,
    WireGuardClientConfig,
    SiteToSiteConfig,
    DnsRecordConfig
);
