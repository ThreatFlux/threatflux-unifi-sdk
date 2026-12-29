//! Keeping secrets out of `Debug` output.

use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};

/// Stands in for a secret in `Debug` output.
pub const REDACTED: &str = "[redacted]";

/// Copy controller fields without the secrets, for `Debug` output.
///
/// Controllers start the names of secret fields with `x_`.
pub fn without_secrets(fields: &Map<String, Value>) -> Map<String, Value> {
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
            || [
                "private_key",
                "privatekey",
                "shared",
                "secret",
                "passw",
                "passphrase",
                "psk",
                "api_key",
            ]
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

/// Print a value without its secrets, with the field names that it is stored
/// with.
pub fn debug<T: Serialize>(name: &str, value: &T, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let fields = match serde_json::to_value(value) {
        Ok(Value::Object(fields)) => without_secrets(&fields),
        _ => return f.debug_struct(name).finish_non_exhaustive(),
    };
    let mut output = f.debug_struct(name);
    for (field, value) in &fields {
        output.field(field, value);
    }
    output.finish()
}

/// Implement `Debug` with [`debug`].
macro_rules! redacted_debug {
    ($($type:ident),+) => {$(
        impl std::fmt::Debug for $type {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                crate::redact::debug(stringify!($type), self, f)
            }
        }
    )+};
}
pub(crate) use redacted_debug;

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::config::UnifiConnectionConfig;
    use crate::models::Network;

    #[test]
    fn debug_output_hides_secrets() {
        let network: Network = serde_json::from_value(json!({
            "name": "VPN", "purpose": "remote-user-vpn", "x_wireguard_private_key": "sentinel"
        }))
        .unwrap();
        let connection: UnifiConnectionConfig = serde_json::from_value(json!({
            "host": "VPN", "password": "sentinel", "api_key": "sentinel"
        }))
        .unwrap();
        for output in [format!("{network:?}"), format!("{connection:?}")] {
            assert!(output.contains("VPN") && !output.contains("sentinel"), "{output}");
        }
    }
}
