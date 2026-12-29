//! VPN configuration models.
//!
//! # Example
//!
//! ```rust
//! use threatflux_unifi_sdk::models::vpn::{WireGuardServer, WireGuardPeer, SiteVpn};
//!
//! // Create a WireGuard server
//! let server = WireGuardServer::new("Home VPN", "10.10.0.1/24")
//!     .with_port(51821)
//!     .with_dns(vec!["1.1.1.1".to_string()]);
//!
//! assert_eq!(server.name, "Home VPN");
//! assert_eq!(server.port, 51821);
//!
//! // Create a WireGuard peer
//! let peer = WireGuardPeer::new("Phone", "abc123pubkey")
//!     .with_allowed_ips(vec!["10.10.0.2/32".to_string()]);
//!
//! assert_eq!(peer.name, "Phone");
//! ```

mod site;
mod wireguard;

use serde_json::{Map, Value};

use crate::error::{Result, UnifiError};

pub use site::SiteVpn;
pub use wireguard::{WireGuardPeer, WireGuardServer};

/// A VPN resource and the record that the controller stores for it.
///
/// Controllers keep servers and tunnels in the network collection, with field
/// names that differ from these models.
pub(crate) trait VpnRecord: Sized {
    fn to_record(&self) -> Result<Value>;
    fn from_record(record: Value) -> Result<Self>;
}

/// Reads the fields that a model has and leaves the rest for `extra`.
struct Record(Map<String, Value>);

impl Record {
    fn new(record: Value) -> Result<Self> {
        match record {
            Value::Object(fields) => Ok(Self(fields)),
            _ => Err(UnifiError::InvalidResponse("VPN record is not an object".to_string())),
        }
    }

    /// Take a text. An empty one stays in the record, so that it is written
    /// back as it was.
    fn text(&mut self, field: &str) -> Option<String> {
        if self.0.get(field)?.as_str() == Some("") {
            return None;
        }
        match self.0.remove(field)? {
            Value::String(text) => Some(text),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        }
    }

    /// Take a list of texts. Fails on anything else, because a list that is
    /// written back shorter would lose routes.
    fn list(&mut self, field: &str) -> Result<Vec<String>> {
        match self.0.remove(field) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(text)) if text.is_empty() => Ok(Vec::new()),
            Some(items) => serde_json::from_value(items).map_err(|error| {
                UnifiError::InvalidResponse(format!("{field} of a VPN record: {error}"))
            }),
        }
    }

    fn flag(&mut self, field: &str) -> Option<bool> {
        self.0.remove(field)?.as_bool()
    }
}

/// Add the fields that have a value to a record.
fn set_fields<const N: usize>(record: &mut Map<String, Value>, fields: [(&str, Option<Value>); N]) {
    for (field, value) in fields {
        if let Some(value) = value {
            record.insert(field.to_string(), value);
        }
    }
}

/// Stands in for a secret in `Debug` output.
const REDACTED: &str = "[redacted]";

/// Copy controller fields without the secrets, for `Debug` output.
///
/// Controllers start the names of secret fields with `x_`.
fn without_secrets(fields: &Map<String, Value>) -> Map<String, Value> {
    fn clean(value: &Value) -> Value {
        match value {
            Value::Object(fields) => without_secrets(fields).into(),
            Value::Array(items) => items.iter().map(clean).collect(),
            other => other.clone(),
        }
    }
    let is_secret = |field: &str| {
        let field = field.to_ascii_lowercase();
        field.starts_with("x_")
            || ["private_key", "privatekey", "shared", "secret", "passw", "passphrase", "psk"]
                .iter()
                .any(|word| field.contains(word))
    };
    fields
        .iter()
        .map(|(field, value)| {
            (field.clone(), if is_secret(field) { REDACTED.into() } else { clean(value) })
        })
        .collect()
}

const fn default_true() -> bool {
    true
}

/// Read a record, change the model and write it back.
#[cfg(test)]
fn rewrite<T: VpnRecord>(record: &Value, change: impl FnOnce(&mut T)) -> Result<Value> {
    let mut model = T::from_record(record.clone())?;
    change(&mut model);
    model.to_record()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn debug_output_has_no_secrets() {
        let server = WireGuardServer::from_record(json!({
            "name": "VPN", "x_wireguard_private_key": "hidden-1", "wireguard_public_key": "shown",
            "nested": [{ "x_key": "hidden-2", "port": 1194 }]
        }))
        .unwrap();
        let peer = WireGuardPeer::from_record(json!({
            "name": "Phone", "public_key": "shown", "private_key": "hidden-3",
            "preshared_key": "hidden-4", "client_secret": "hidden-5"
        }))
        .unwrap();
        let vpn = SiteVpn::from_record(json!({
            "name": "shown", "x_ipsec_pre_shared_key": "hidden-6",
            "x_openvpn_shared_secret_key": "hidden-7"
        }))
        .unwrap();
        for text in [format!("{server:?}"), format!("{peer:#?}"), format!("{vpn:?}")] {
            assert!(!text.contains("hidden"), "{text}");
            assert!(text.contains("shown") && text.contains("[redacted]"), "{text}");
        }
        assert!(format!("{server:?}").contains("1194"));
    }
}
