//! Resources of the official API.

mod devices;
mod dns;
mod firewall;
mod hotspot;
mod networks;

use serde::{Deserialize, Serialize};

use super::Extra;

pub use devices::*;
pub use dns::*;
pub use firewall::*;
pub use hotspot::*;
pub use networks::*;

/// Where a resource comes from.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// `USER_DEFINED`, `SYSTEM_DEFINED`, `DERIVED` or `ORCHESTRATED`.
    pub origin: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// The Network application.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationInfo {
    /// Version, such as `11.1.65`.
    pub application_version: String,

    /// Fields that have no field here.
    #[serde(flatten)]
    pub extra: Extra,
}

/// A site.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

crate::redact::redacted_debug!(
    Metadata,
    ApplicationInfo,
    SiteOverview,
    Overview,
    Reference,
    Country,
    DpiEntry
);
