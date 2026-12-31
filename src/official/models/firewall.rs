//! Firewall zones and policies, access control rules and traffic matching lists.

use serde::{Deserialize, Serialize};
use serde_json::Map;

use super::Overview;
use crate::official::{
    AclEndpoint, DeviceFilter, Extra, FirewallAction, FirewallSchedule, IpProtocolScope, MatchItem,
    Resource, Spec, TrafficFilter,
};

/// Settings of a firewall zone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A firewall zone.
pub type FirewallZone = Resource<FirewallZoneSpec>;

impl Spec for FirewallZoneSpec {
    type Listed = FirewallZone;
}

impl FirewallZoneSpec {
    /// A zone with these networks.
    #[must_use]
    pub fn new(name: impl Into<String>, network_ids: Vec<String>) -> Self {
        Self { name: name.into(), network_ids, extra: Map::new() }
    }
}

/// Settings of a firewall policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A firewall policy.
pub type FirewallPolicy = Resource<FirewallPolicySpec>;

impl Spec for FirewallPolicySpec {
    type Listed = FirewallPolicy;
    const READ_ONLY: &'static [&'static str] = &["index"];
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

/// Source or destination of a firewall policy.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Order of the user-defined firewall policies between two zones.
///
/// The system's own policies stay between the two lists.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

/// Settings of an access control rule for switches.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// the order with `set_order` of [`SiteApi::acl_rules`](crate::official::SiteApi::acl_rules).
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

/// An access control rule.
pub type AclRule = Resource<AclRuleSpec>;

impl Spec for AclRuleSpec {
    type Listed = AclRule;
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

/// Settings of a list of addresses or ports for firewall policies.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A traffic matching list with its items.
pub type TrafficMatchingList = Resource<TrafficMatchingListSpec>;

impl Spec for TrafficMatchingListSpec {
    type Listed = Overview;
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

crate::redact::redacted_debug!(
    FirewallZoneSpec,
    FirewallPolicySpec,
    PolicyEndpoint,
    PolicyOrder,
    AclRuleSpec,
    TrafficMatchingListSpec
);
