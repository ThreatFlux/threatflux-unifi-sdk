//! Devices and connected clients.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Metadata;
use crate::official::Extra;

/// A device of a site.
///
/// `features` and `interfaces` are lists of names in a list of devices, and
/// objects with details for a single device. Both are in `extra`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A tag for devices.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A connected client.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

crate::redact::redacted_debug!(
    AdoptedDevice,
    PendingDevice,
    DeviceStatistics,
    UplinkStatistics,
    DeviceTag,
    ConnectedClient
);
