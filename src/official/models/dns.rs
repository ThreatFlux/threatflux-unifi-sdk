//! DNS policies.

use serde::{Deserialize, Serialize};
use serde_json::Map;

use crate::official::{Extra, Resource, Spec};

/// Settings of a DNS policy: a local record, or a domain to forward.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A DNS policy.
pub type DnsPolicy = Resource<DnsPolicySpec>;

impl Spec for DnsPolicySpec {
    type Listed = DnsPolicy;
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

crate::redact::redacted_debug!(DnsPolicySpec);
