//! Config parser with environment substitution.

use std::fs;
use std::path::Path;

use serde_json::Value as JsonValue;

use crate::error::{Result, UnifiError};
use crate::redact::{without_quoted_value, without_value};

use super::schema::UnifiDeclarativeConfig;

/// Load configuration from a file path.
pub fn load_config(path: impl AsRef<Path>) -> Result<UnifiDeclarativeConfig> {
    let path = path.as_ref();
    let raw = fs::read_to_string(path)
        .map_err(|e| UnifiError::ConfigError(format!("failed to read config: {e}")))?;

    match path.extension().and_then(|ext| ext.to_str()).unwrap_or("yaml") {
        "json" => parse_json(&raw),
        _ => parse_yaml(&raw),
    }
}

/// Parse YAML config.
///
/// The YAML is deserialized straight into the typed config, so each field's
/// type decides how a scalar is read. Going through an untyped value first
/// would let serde-saphyr infer types on its own, turning a plain
/// `password: 0XFF` into the integer 255. `${NAME}` placeholders in string
/// values are substituted afterwards.
pub fn parse_yaml(contents: &str) -> Result<UnifiDeclarativeConfig> {
    // The lines around an error can hold a password.
    let options = serde_saphyr::options! { with_snippet: false };
    let config: UnifiDeclarativeConfig = serde_saphyr::from_str_with_options(contents, options)
        .map_err(|e| UnifiError::ConfigError(without_quoted_value(&e.to_string())))?;
    let value = serde_json::to_value(config).map_err(|e| UnifiError::ConfigError(e.to_string()))?;
    parse_json_value(value)
}

/// Parse JSON config.
pub fn parse_json(contents: &str) -> Result<UnifiDeclarativeConfig> {
    let value: JsonValue =
        serde_json::from_str(contents).map_err(|e| UnifiError::ConfigError(e.to_string()))?;
    parse_json_value(value).map_err(|error| locate(error, contents))
}

/// Add the line and column to an error about a JSON file.
///
/// The values were read without them. The file itself is only read again for
/// the position, because its placeholders are not substituted.
fn locate(error: UnifiError, contents: &str) -> UnifiError {
    let UnifiError::ConfigError(message) = &error else { return error };
    match serde_json::from_str::<UnifiDeclarativeConfig>(contents).map_err(without_value) {
        Err(located) if located.to_string().starts_with(&format!("{message} at line ")) => {
            UnifiError::ConfigError(located.to_string())
        }
        _ => error,
    }
}

fn parse_json_value(value: JsonValue) -> Result<UnifiDeclarativeConfig> {
    let resolved = resolve_env(value);
    serde_json::from_value(resolved)
        .map_err(|e| UnifiError::ConfigError(without_value(e).to_string()))
}

fn resolve_env(value: JsonValue) -> JsonValue {
    match value {
        JsonValue::String(input) => JsonValue::String(substitute_env(&input)),
        JsonValue::Array(items) => JsonValue::Array(items.into_iter().map(resolve_env).collect()),
        JsonValue::Object(map) => {
            JsonValue::Object(map.into_iter().map(|(k, v)| (k, resolve_env(v))).collect())
        }
        other => other,
    }
}

/// Replace each `${NAME}` whose variable is set. Everything else stays as it is.
fn substitute_env(input: &str) -> String {
    let mut output = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        let Some(length) = rest[start..].find('}') else {
            break;
        };
        let end = start + length;
        output.push_str(&rest[..start]);
        match std::env::var(&rest[start + 2..end]) {
            Ok(value) => output.push_str(&value),
            Err(_) => output.push_str(&rest[start..=end]),
        }
        rest = &rest[end + 1..];
    }
    output + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Preserve YAML types and unresolved variables through export and reparse.
    #[test]
    fn yaml_config_preserves_typed_values_and_export_roundtrip() {
        let config = parse_yaml(
            r"unifi:
  host: https://controller.invalid
  username: fixture-user
  password: '${TF_ROLLUP_UNSET_CONFIG_VALUE}'
  verify_ssl: true
  timeout_secs: 17
networks:
  - name: 'Lab: #1'
    vlan_enabled: true
    vlan: 42
",
        )
        .expect("valid YAML config");
        assert!(config.unifi.verify_ssl);
        assert_eq!(config.unifi.timeout_secs, 17);
        assert_eq!(config.unifi.site, "default");
        assert_eq!(config.unifi.password, "${TF_ROLLUP_UNSET_CONFIG_VALUE}");
        assert_eq!(config.networks[0].name, "Lab: #1");
        assert_eq!(config.networks[0].vlan, Some(42));
        let exported = serde_saphyr::to_string(&config).expect("YAML export");
        let restored = parse_yaml(&exported).expect("exported YAML config");
        assert_eq!(
            serde_json::to_value(config).expect("JSON config"),
            serde_json::to_value(restored).expect("JSON roundtrip")
        );
    }

    #[test]
    fn yaml_preserves_legacy_tagged_timeouts_and_plain_passwords() {
        for timeout in ["0x11", "!!int 0X11", "!int '17'", "!!int '17'"] {
            let yaml = format!(
                "unifi: {{host: https://controller.invalid, username: fixture, password: 0XFF, timeout_secs: {timeout}}}"
            );
            let config = parse_yaml(&yaml).unwrap_or_else(|error| panic!("{timeout}: {error}"));
            assert_eq!(config.unifi.password, "0XFF");
            assert_eq!(config.unifi.timeout_secs, 17, "{timeout}");
        }
    }

    /// Substitute set variables in string values after the typed YAML parse.
    #[test]
    fn yaml_config_substitutes_set_env_in_strings() {
        let Ok(path) = std::env::var("PATH") else {
            return;
        };
        let config = parse_yaml(
            "unifi: {host: https://controller.invalid, username: fixture, password: '${PATH}'}",
        )
        .expect("valid YAML config");
        assert_eq!(config.unifi.password, path);
        assert_eq!(config.unifi.timeout_secs, 30);
    }

    /// Reject duplicate keys and malformed YAML before schema validation.
    #[test]
    fn yaml_config_rejects_duplicate_keys_and_malformed_input() {
        assert!(parse_yaml("unifi: {host: one, host: two, username: u, password: p}").is_err());
        assert!(parse_yaml("unifi: [").is_err());
    }

    #[test]
    fn text_that_is_no_variable_stays_as_it_is() {
        for text in ["", "ps${k", "${", "a${}b", "$PATH}", "é${é", "${TF_ROLLUP_UNSET}${"] {
            assert_eq!(substitute_env(text), text);
        }
        if let Ok(path) = std::env::var("PATH") {
            assert_eq!(substitute_env("a${PATH}b${"), format!("a{path}b${{"));
        }
    }

    /// A misspelled condition or section must not be read as one left out.
    #[test]
    fn unknown_keys_are_refused() {
        let load = |sections: &str| {
            parse_yaml(&format!("unifi: {{host: h, username: u, password: p}}\n{sections}"))
        };
        for (sections, key) in [
            ("firewall: {lan_in: [{name: r, action: accept, src_netwrok: LAN}]}", "src_netwrok"),
            ("firewall: {lan_inn: []}", "lan_inn"),
            ("portforward: []", "portforward"),
            ("networks: [{name: LAN, dhcp: {enabled: true, dsn: []}}]", "dsn"),
            (
                "port_forward: [{name: a, dst_port: '1', fwd: b, fwd_port: '1', \
                 src: {limited: {ip: 1.2.3.4}}}]",
                "ip",
            ),
            ("traffic_rules: [{description: d, target_devices: {client: {mca: a}}}]", "mca"),
            ("dns: {upstraem: []}", "upstraem"),
        ] {
            let error = load(sections).unwrap_err().to_string();
            assert!(error.contains(&format!("`{key}`")), "{sections}: {error}");
        }
        assert!(parse_json(r#"{"unifi": {"host": "h", "apikey": "k"}}"#).is_err());
        // Networks take any field of the controller's record.
        let config = load("networks: [{name: LAN, x_other: 1}]").unwrap();
        assert_eq!(config.networks[0].extra["x_other"], 1);
    }

    #[test]
    fn substitute_env_keeps_unknown() {
        // SAFETY: This test runs in isolation; no other thread reads TF_TEST_ENV.
        unsafe { std::env::remove_var("TF_TEST_ENV") };
        let result = substitute_env("${TF_TEST_ENV}");
        assert_eq!(result, "${TF_TEST_ENV}");
    }

    #[test]
    fn errors_do_not_print_the_file() {
        for line in ["verify_ssl: yess", "timeout_secs: pw", "sites: a"] {
            let yaml = format!("unifi:\n  host: h\n  password: pw\n  {line}\n");
            let error = parse_yaml(&yaml).unwrap_err().to_string();
            assert!(error.contains("line 4") && !error.contains("pw"), "{error}");
        }
        for (fields, expected) in [
            ("\"password\": \"pw\",\n\"verify_ssl\": \"pw\"", "expected a boolean at line 2"),
            ("\"password\": \"pw\"\n\"verify_ssl\": true", "expected `,` or `}` at line 2"),
        ] {
            let json = format!("{{ \"unifi\": {{ \"host\": \"h\", {fields} }} }}");
            let error = parse_json(&json).unwrap_err().to_string();
            assert!(error.contains(expected) && !error.contains("pw"), "{error}");
        }
    }
}
