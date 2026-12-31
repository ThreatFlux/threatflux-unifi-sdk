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

/// Leave the value out of an error about its type, which quotes it.
pub fn without_value(error: serde_json::Error) -> serde_json::Error {
    let message = error.to_string();
    let shorter = without_quoted_value(&message);
    // A new error reads the position out of its message.
    if shorter == message { error } else { serde::de::Error::custom(shorter) }
}

/// Leave the value out of the message of such an error.
pub fn without_quoted_value(message: &str) -> String {
    let quoted = ["invalid type: ", "invalid value: "].iter().find_map(|kind| {
        let start = message.find(kind)? + kind.len();
        let end = start + message.get(start..)?.rfind(", expected ")?;
        // The kind of the value comes first, as in: string "abc", integer `1`.
        let quote = start + message.get(start..end)?.find(['"', '`'])?;
        Some((message.get(..quote)?.trim_end(), message.get(end..)?))
    });
    quoted.map_or_else(|| message.to_string(), |(before, after)| format!("{before}{after}"))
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
    use serde_json::{Value, json};

    use super::without_value;
    use crate::config::UnifiConnectionConfig;
    use crate::error::UnifiError;
    use crate::models::Network;

    #[test]
    fn errors_name_the_type_but_not_the_value() {
        let text = r#"pw", expected `pw`"#;
        for (value, kind) in [
            (json!(text), "string"),
            (json!([text]), "string"),
            (json!(1234), "integer"),
            (json!([12.34]), "floating point"),
        ] {
            let error = match &value {
                Value::Array(_) => serde_json::from_value::<Vec<bool>>(value).unwrap_err(),
                _ => serde_json::from_value::<bool>(value).unwrap_err(),
            };
            assert!(error.to_string().contains("12") || error.to_string().contains("pw"));
            let error = UnifiError::from(error);
            let expected = format!("JSON error: invalid type: {kind}, expected a boolean");
            assert_eq!(error.to_string(), expected);
            // The parts of the error have it neither.
            let output = format!("{error:?} {:?}", std::error::Error::source(&error));
            assert!(!output.contains("pw") && !output.contains("12"), "{output}");
        }
        let error = serde_json::from_str::<bool>("{\n\"a\": 1}").unwrap_err();
        let expected = error.to_string();
        assert_eq!(without_value(error).to_string(), expected);
        let error = serde_json::from_str::<Vec<bool>>("[true,\n\"pw\"]").unwrap_err();
        let error = without_value(error);
        assert_eq!((error.line(), error.column()), (2, 4));
    }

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
