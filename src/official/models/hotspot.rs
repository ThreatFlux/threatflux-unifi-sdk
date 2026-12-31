//! Guests and vouchers of the hotspot.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::official::Extra;

/// Limits for a guest. Without one, the site's own limit applies.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// A voucher of the hotspot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

crate::redact::redacted_debug!(GuestAccess, HotspotGuest, VoucherRequest);

// The code gives access to the guest network.
impl std::fmt::Debug for Voucher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = Self { code: crate::redact::REDACTED.to_string(), ..self.clone() };
        crate::redact::debug("Voucher", &shown, f)
    }
}
