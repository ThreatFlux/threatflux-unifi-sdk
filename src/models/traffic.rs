//! Traffic rule models.
//!
//! # Example
//!
//! ```rust
//! use threatflux_unifi_sdk::models::traffic::TrafficRule;
//!
//! // Create a blocking rule for all clients
//! let rule = TrafficRule::block("Block social media")
//!     .for_all_clients()
//!     .blocking_categories(vec!["social".to_string()]);
//!
//! assert_eq!(rule.description, "Block social media");
//! assert_eq!(rule.action, "BLOCK");
//!
//! // Create a rate limiting rule
//! let limit = TrafficRule::rate_limit("Limit streaming", 10000, 5000)
//!     .for_network("net123");
//!
//! assert_eq!(limit.action, "RATE_LIMIT");
//! ```

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::models::de::lenient_int;
use crate::types::DayOfWeek;

/// Traffic management rule.
///
/// The API is not documented by Ubiquiti. If a controller rejects a rule,
/// compare it with one made in the UniFi console and read back with
/// `TrafficService::list`.
#[derive(Clone, Serialize, Deserialize)]
pub struct TrafficRule {
    /// Unique identifier.
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// Rule name/description.
    #[serde(default)]
    pub description: String,

    /// Whether the rule is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Action (`BLOCK` or `ALLOW`; `RATE_LIMIT` for a bandwidth limit).
    pub action: String,

    /// What the rule applies to.
    #[serde(default)]
    pub target_devices: Vec<TargetDevice>,

    /// What traffic to match: `INTERNET` (all of it), `APP`, `APP_CATEGORY`,
    /// `DOMAIN`, `IP` or `REGION`.
    #[serde(default)]
    pub matching_target: String,

    /// Application categories to match.
    #[serde(default)]
    pub app_category_ids: Vec<TrafficAppId>,

    /// Specific applications to match.
    #[serde(default)]
    pub app_ids: Vec<TrafficAppId>,

    /// Domains to match.
    #[serde(default)]
    pub domains: Vec<TrafficDomain>,

    /// IP addresses/CIDRs to match.
    #[serde(default)]
    pub ip_addresses: Vec<TrafficAddress>,

    /// Regions to match (two-letter country codes).
    #[serde(default)]
    pub regions: Vec<String>,

    /// When the rule applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<TrafficSchedule>,

    /// Bandwidth limit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bandwidth_limit: Option<BandwidthLimit>,

    /// Site ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

const fn default_true() -> bool {
    true
}

/// ID of an application or application category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TrafficAppId {
    /// Numeric ID.
    Number(u64),
    /// ID sent as text.
    Text(String),
}

impl From<String> for TrafficAppId {
    /// Text such as `007` is not the same ID as the number, so it stays text.
    fn from(id: String) -> Self {
        match id.parse::<u64>() {
            Ok(number) if number.to_string() == id => Self::Number(number),
            _ => Self::Text(id),
        }
    }
}

impl From<&str> for TrafficAppId {
    fn from(id: &str) -> Self {
        id.to_string().into()
    }
}

impl std::fmt::Display for TrafficAppId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(id) => write!(f, "{id}"),
            Self::Text(id) => f.write_str(id),
        }
    }
}

/// Domain that a rule matches.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficDomain {
    /// Domain name.
    pub domain: String,

    /// Ports, for matching only some of the domain's traffic.
    #[serde(default)]
    pub ports: Vec<serde_json::Value>,

    /// Port ranges.
    #[serde(default)]
    pub port_ranges: Vec<serde_json::Value>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TrafficDomain {
    /// Match all traffic of a domain.
    #[must_use]
    pub fn new(domain: impl Into<String>) -> Self {
        Self { domain: domain.into(), ports: vec![], port_ranges: vec![], extra: HashMap::new() }
    }
}

/// IP address or subnet that a rule matches.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficAddress {
    /// IP address or subnet in CIDR notation.
    pub ip_or_subnet: String,

    /// `v4` or `v6`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<String>,

    /// Ports, for matching only some of the address's traffic.
    #[serde(default)]
    pub ports: Vec<serde_json::Value>,

    /// Port ranges.
    #[serde(default)]
    pub port_ranges: Vec<serde_json::Value>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TrafficAddress {
    /// Match all traffic of an address or subnet.
    #[must_use]
    pub fn new(ip_or_subnet: impl Into<String>) -> Self {
        let ip_or_subnet = ip_or_subnet.into();
        let address = ip_or_subnet.split('/').next().unwrap_or_default().parse::<IpAddr>();
        let version = if matches!(address, Ok(IpAddr::V6(_))) { "v6" } else { "v4" };
        Self {
            ip_or_subnet,
            ip_version: Some(version.to_string()),
            ports: vec![],
            port_ranges: vec![],
            extra: HashMap::new(),
        }
    }
}

/// When a rule applies.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSchedule {
    /// `ALWAYS`, `EVERY_DAY`, `EVERY_WEEK`, `ONE_TIME_ONLY` or `CUSTOM`.
    pub mode: String,

    /// Days of the week.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repeat_on_days: Vec<DayOfWeek>,

    /// Whether the rule applies for the whole day.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_all_day: Option<bool>,

    /// Start time (HH:MM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_range_start: Option<String>,

    /// End time (HH:MM).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_range_end: Option<String>,

    /// First date (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_start: Option<String>,

    /// Last date (YYYY-MM-DD).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date_end: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TrafficSchedule {
    /// Apply at all times.
    #[must_use]
    pub fn always() -> Self {
        Self {
            mode: "ALWAYS".to_string(),
            repeat_on_days: vec![],
            time_all_day: None,
            time_range_start: None,
            time_range_end: None,
            date_start: None,
            date_end: None,
            extra: HashMap::new(),
        }
    }

    /// Apply between two times of day (HH:MM) on some days of each week.
    #[must_use]
    pub fn weekly(days: Vec<DayOfWeek>, start: impl Into<String>, end: impl Into<String>) -> Self {
        Self {
            mode: "EVERY_WEEK".to_string(),
            repeat_on_days: days,
            time_all_day: Some(false),
            time_range_start: Some(start.into()),
            time_range_end: Some(end.into()),
            ..Self::always()
        }
    }
}

/// Target device specification.
#[derive(Clone, Serialize, Deserialize)]
pub struct TargetDevice {
    /// Target type (CLIENT, NETWORK, ALL_CLIENTS).
    #[serde(rename = "type")]
    pub target_type: String,

    /// Client MAC address (for CLIENT type).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_mac: Option<String>,

    /// Network ID (for NETWORK type).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

/// Bandwidth limit configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct BandwidthLimit {
    /// Whether the limit applies. Controllers send a limit that is turned off
    /// with every other rule.
    #[serde(default)]
    pub enabled: bool,

    /// Download limit in kbps.
    #[serde(
        rename = "download_limit_kbps",
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub download_kbps: Option<u32>,

    /// Upload limit in kbps.
    #[serde(
        rename = "upload_limit_kbps",
        default,
        deserialize_with = "lenient_int",
        skip_serializing_if = "Option::is_none"
    )]
    pub upload_kbps: Option<u32>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(flatten, default, skip_serializing_if = "HashMap::is_empty")]
    pub extra: HashMap<String, serde_json::Value>,
}

impl TrafficRule {
    /// Create a rule that matches all internet traffic.
    fn new(description: impl Into<String>, action: &str) -> Self {
        Self {
            id: None,
            description: description.into(),
            enabled: true,
            action: action.to_string(),
            target_devices: vec![],
            matching_target: "INTERNET".to_string(),
            app_category_ids: vec![],
            app_ids: vec![],
            domains: vec![],
            ip_addresses: vec![],
            regions: vec![],
            schedule: Some(TrafficSchedule::always()),
            bandwidth_limit: None,
            site_id: None,
            extra: HashMap::new(),
        }
    }

    /// Create a new blocking rule.
    ///
    /// It blocks all internet traffic until a method such as
    /// [`Self::blocking_domains`] narrows it down.
    #[must_use]
    pub fn block(description: impl Into<String>) -> Self {
        Self::new(description, "BLOCK")
    }

    /// Create a rate limiting rule.
    #[must_use]
    pub fn rate_limit(
        description: impl Into<String>,
        download_kbps: u32,
        upload_kbps: u32,
    ) -> Self {
        let mut rule = Self::new(description, "RATE_LIMIT");
        rule.bandwidth_limit = Some(BandwidthLimit {
            enabled: true,
            download_kbps: Some(download_kbps),
            upload_kbps: Some(upload_kbps),
            extra: HashMap::new(),
        });
        rule
    }

    /// Create an allow rule.
    #[must_use]
    pub fn allow(description: impl Into<String>) -> Self {
        Self::new(description, "ALLOW")
    }

    /// Target all clients.
    #[must_use]
    pub fn for_all_clients(mut self) -> Self {
        self.target_devices.push(TargetDevice {
            target_type: "ALL_CLIENTS".to_string(),
            client_mac: None,
            network_id: None,
            extra: HashMap::new(),
        });
        self
    }

    /// Target a specific client.
    #[must_use]
    pub fn for_client(mut self, mac: impl Into<String>) -> Self {
        self.target_devices.push(TargetDevice {
            target_type: "CLIENT".to_string(),
            client_mac: Some(mac.into()),
            network_id: None,
            extra: HashMap::new(),
        });
        self
    }

    /// Target a network.
    #[must_use]
    pub fn for_network(mut self, network_id: impl Into<String>) -> Self {
        self.target_devices.push(TargetDevice {
            target_type: "NETWORK".to_string(),
            client_mac: None,
            network_id: Some(network_id.into()),
            extra: HashMap::new(),
        });
        self
    }

    /// Block specific domains.
    #[must_use]
    pub fn blocking_domains(mut self, domains: Vec<String>) -> Self {
        self.matching_target = "DOMAIN".to_string();
        self.domains = domains.into_iter().map(TrafficDomain::new).collect();
        self
    }

    /// Block specific IP addresses.
    #[must_use]
    pub fn blocking_ips(mut self, ips: Vec<String>) -> Self {
        self.matching_target = "IP".to_string();
        self.ip_addresses = ips.into_iter().map(TrafficAddress::new).collect();
        self
    }

    /// Block specific app categories.
    #[must_use]
    pub fn blocking_categories(mut self, categories: Vec<String>) -> Self {
        self.matching_target = "APP_CATEGORY".to_string();
        self.app_category_ids = categories.into_iter().map(TrafficAppId::from).collect();
        self
    }

    /// Block specific applications.
    #[must_use]
    pub fn blocking_apps(mut self, apps: Vec<String>) -> Self {
        self.matching_target = "APP".to_string();
        self.app_ids = apps.into_iter().map(TrafficAppId::from).collect();
        self
    }

    /// Block specific regions, by two-letter country code.
    #[must_use]
    pub fn blocking_regions(mut self, regions: Vec<String>) -> Self {
        self.matching_target = "REGION".to_string();
        self.regions = regions;
        self
    }

    /// Set schedule.
    #[must_use]
    pub fn with_schedule(mut self, days: Vec<DayOfWeek>, start: &str, end: &str) -> Self {
        self.schedule = Some(TrafficSchedule::weekly(days, start, end));
        self
    }
}

crate::redact::redacted_debug!(
    TrafficRule,
    TrafficDomain,
    TrafficAddress,
    TrafficSchedule,
    TargetDevice,
    BandwidthLimit
);

#[cfg(test)]
mod tests {
    use super::*;

    /// The builder preserves the blocked application category and enabled state.
    #[test]
    fn test_block_rule() {
        let rule = TrafficRule::block("Block social media")
            .for_all_clients()
            .blocking_categories(vec!["social".to_string()]);

        assert_eq!(rule.description, "Block social media");
        assert_eq!(rule.action, "BLOCK");
        assert_eq!(rule.app_category_ids, vec![TrafficAppId::from("social")]);
        for id in ["0", "7", "18446744073709551615"] {
            assert!(matches!(TrafficAppId::from(id), TrafficAppId::Number(_)), "{id}");
        }
        for id in ["", "007", "+7", " 7", "-7", "18446744073709551616"] {
            assert_eq!(TrafficAppId::from(id), TrafficAppId::Text(id.to_string()));
        }
        assert!(rule.enabled);
    }

    #[test]
    fn test_rate_limit_rule() {
        let rule = TrafficRule::rate_limit("Limit streaming", 10000, 5000).for_network("net123");

        assert_eq!(rule.action, "RATE_LIMIT");
        assert!(rule.bandwidth_limit.is_some());
        let limit = rule.bandwidth_limit.unwrap();
        assert_eq!(limit.download_kbps, Some(10000));
        assert_eq!(limit.upload_kbps, Some(5000));
    }

    #[test]
    fn test_block_rule_for_client() {
        let rule = TrafficRule::block("Block client").for_client("aa:bb:cc:dd:ee:ff");

        assert_eq!(rule.target_devices.len(), 1);
        assert_eq!(rule.target_devices[0].target_type, "CLIENT");
        assert_eq!(rule.target_devices[0].client_mac, Some("aa:bb:cc:dd:ee:ff".to_string()));
    }

    #[test]
    fn test_block_domains() {
        let rule = TrafficRule::block("Block sites")
            .blocking_domains(vec!["example.com".to_string(), "test.com".to_string()]);

        assert_eq!(rule.domains.len(), 2);
        assert_eq!(rule.domains[0].domain, "example.com");
        assert_eq!(rule.matching_target, "DOMAIN");
    }

    #[test]
    fn test_block_ips() {
        let rule = TrafficRule::block("Block IPs").blocking_ips(vec!["1.2.3.4".to_string()]);

        assert_eq!(rule.ip_addresses, vec![TrafficAddress::new("1.2.3.4")]);
        assert_eq!(TrafficAddress::new("fd00::/8").ip_version.as_deref(), Some("v6"));
    }

    #[test]
    fn test_rule_with_schedule() {
        let rule = TrafficRule::block("Scheduled block").with_schedule(
            vec![DayOfWeek::Mon, DayOfWeek::Tue],
            "09:00",
            "17:00",
        );

        let schedule = rule.schedule.unwrap();
        assert_eq!(schedule.mode, "EVERY_WEEK");
        assert_eq!(schedule.repeat_on_days, vec![DayOfWeek::Mon, DayOfWeek::Tue]);
        assert_eq!(schedule.time_range_start.as_deref(), Some("09:00"));
        assert_eq!(schedule.time_range_end.as_deref(), Some("17:00"));
    }

    #[test]
    fn test_target_device() {
        let target = TargetDevice {
            target_type: "CLIENT".to_string(),
            client_mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
            network_id: None,
            extra: HashMap::new(),
        };

        assert_eq!(target.target_type, "CLIENT");
    }

    #[test]
    fn test_bandwidth_limit() {
        let limit = BandwidthLimit {
            enabled: true,
            download_kbps: Some(50000),
            upload_kbps: Some(10000),
            extra: HashMap::new(),
        };

        assert_eq!(limit.download_kbps, Some(50000));
        assert_eq!(limit.upload_kbps, Some(10000));
    }

    #[test]
    fn test_traffic_rule_serialization() {
        let rule = TrafficRule::block("Test rule").for_all_clients();

        let json = serde_json::to_string(&rule).unwrap();
        assert!(json.contains("Test rule"));
        assert!(json.contains("BLOCK"));
    }
}
