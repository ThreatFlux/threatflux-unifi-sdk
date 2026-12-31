//! Keeping secrets out of `Debug` output.

use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::types::DnsRecordType;

/// Stands in for a secret in `Debug` output.
pub const REDACTED: &str = "[redacted]";

/// What the names of secret fields contain, in small letters and without
/// separators.
const SECRET_WORDS: [&str; 15] = [
    "accesskey",
    "apikey",
    "authkey",
    "cookie",
    "credential",
    "csrf",
    "encryptionkey",
    "passphrase",
    "passw",
    "privatekey",
    "psk",
    "secret",
    "shared",
    "signingkey",
    "token",
];

/// Whether the name of a field shows that it holds a secret, however its words
/// are separated.
fn is_secret(field: &str) -> bool {
    let letters = field.chars().filter(|letter| letter.is_alphanumeric());
    let name: String = letters.flat_map(char::to_lowercase).collect();
    field.to_lowercase().starts_with("x_") || SECRET_WORDS.iter().any(|word| name.contains(word))
}

/// Copy controller fields without the secrets, for `Debug` output.
///
/// Controllers start the names of secret fields with `x_`. The text of a DNS
/// record can be a token too.
pub fn without_secrets(fields: &Map<String, Value>) -> Map<String, Value> {
    fn clean(value: &Value) -> Value {
        match value {
            Value::Object(fields) => without_secrets(fields).into(),
            Value::Array(items) => items.iter().map(clean).collect(),
            other => other.clone(),
        }
    }
    let is_text = |field: &str| {
        (field == "value" && fields.get("record_type").is_some_and(|kind| !names_host(kind)))
            || (field == "text" && fields.get("type").is_some_and(|kind| kind == "TXT_RECORD"))
    };
    fields
        .iter()
        .map(|(field, value)| {
            (
                field.clone(),
                if is_secret(field) || is_text(field) { REDACTED.into() } else { clean(value) },
            )
        })
        .collect()
}

/// Whether the value of a DNS record of this type is a host name or an address.
fn names_host(record_type: &Value) -> bool {
    serde_json::from_value(record_type.clone()).is_ok_and(DnsRecordType::has_host)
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
    use std::fmt::Debug;

    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::{REDACTED, without_value};
    use crate::config::{DnsRecordConfig, UnifiConnectionConfig};
    use crate::error::UnifiError;
    use crate::models::backup::SiteConfig;
    use crate::models::{ClientGroup, DnsRecord, FirewallGroup, Network, PortOverride};
    use crate::official::{DnsPolicySpec, PortMatch, Voucher};
    use crate::site_manager::{Host, HostDevices, ManagedSite, SdWanConfig};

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

    /// The `Debug` output of a type that is read from a record.
    fn output_of<T: DeserializeOwned + Debug>(record: &Value) -> String {
        format!("{:?}", serde_json::from_value::<T>(record.clone()).unwrap())
    }

    #[test]
    fn debug_output_hides_secrets_in_fields_that_a_type_does_not_know() {
        let record = json!({
            "id": "shown", "name": "shown", "hostId": "h", "siteId": "s", "type": "t", "key": "k",
            "value": "10.0.0.1", "ruleset": "LAN_IN", "action": "accept", "group_type": "t",
            "port_idx": 1, "devices": [{ "x_authkey": "sentinel" }], "x_password": "sentinel",
            "nested": [{ "apiSecret": "sentinel", "adoptionToken": "sentinel" }]
        });
        for output in [
            output_of::<ClientGroup>(&record),
            output_of::<DnsRecord>(&record),
            output_of::<FirewallGroup>(&record),
            output_of::<PortOverride>(&record),
            output_of::<SiteConfig>(&record),
            output_of::<Host>(&record),
            output_of::<HostDevices>(&record),
            output_of::<ManagedSite>(&record),
            output_of::<SdWanConfig>(&record),
            output_of::<PortMatch>(&record),
        ] {
            assert!(output.contains(REDACTED) && !output.contains("sentinel"), "{output}");
        }
    }

    #[test]
    fn debug_output_hides_secrets_however_their_names_are_spelled() {
        let names = [
            "auth_key",
            "api-key",
            "Api Key",
            "API_KEY",
            "authKey",
            "access.key",
            "private-key",
            "pre_shared_key",
            "pass-phrase",
            "PassWord",
            "csrf-token",
            "client_secret",
            "X_other",
        ];
        for name in names {
            let output = output_of::<SiteConfig>(&json!({
                "setting": { "key": "shown-1", "items": [{ name: "sentinel", "port": "shown-2" }] }
            }));
            for shown in ["shown-1", "shown-2", name, REDACTED] {
                assert!(output.contains(shown), "{shown}: {output}");
            }
            assert!(!output.contains("sentinel"), "{output}");
        }
        for name in ["key", "public_key", "authorization", "extra", "max_keys"] {
            assert!(output_of::<SiteConfig>(&json!({ name: "shown" })).contains("shown"), "{name}");
        }
    }

    #[test]
    fn debug_output_hides_texts_of_dns_records_and_voucher_codes() {
        let record =
            |kind: &str| json!({ "key": "shown", "value": "sentinel", "record_type": kind });
        for kind in ["TXT", "SPF"] {
            for output in [
                output_of::<DnsRecord>(&record(kind)),
                output_of::<DnsRecordConfig>(&json!({
                    "key": "shown", "value": "sentinel", "record_type": "TXT"
                })),
            ] {
                assert!(output.contains("shown") && !output.contains("sentinel"), "{output}");
            }
        }
        assert!(output_of::<DnsRecord>(&record("CNAME")).contains("sentinel"));

        let policy = DnsPolicySpec::txt("shown", "sentinel");
        let voucher = output_of::<Voucher>(&json!({
            "id": "v", "name": "shown", "code": "sentinel", "expired": false,
            "timeLimitMinutes": 60, "authorizedGuestCount": 0
        }));
        for output in [format!("{policy:?}"), voucher] {
            assert!(output.contains("shown") && !output.contains("sentinel"), "{output}");
        }
    }
}
