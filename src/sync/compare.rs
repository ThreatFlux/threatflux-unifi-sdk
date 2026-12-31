//! Comparison of a desired resource with the one on the controller.
//!
//! Controllers return many fields that a config file does not mention, and
//! send the same value in more than one form. A resource counts as changed
//! only when a field that the config sets differs, and an update starts from
//! the controller's own record so that the other fields keep their values.

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::config::convert::normal_mac;
use crate::error::Result;

/// Fields that identify a record and are never compared or changed.
pub const IDENTITY_FIELDS: [&str; 4] = ["_id", "id", "site_id", "site"];

/// Fields of a resource that a config file asks for.
pub struct Desired(Map<String, Value>);

impl Desired {
    pub fn new<T: Serialize>(model: &T) -> Result<Self> {
        let Value::Object(mut fields) = serde_json::to_value(model)? else {
            return Ok(Self(Map::new()));
        };
        for field in IDENTITY_FIELDS {
            fields.remove(field);
        }
        Ok(Self(fields))
    }

    /// Leave these fields as they are on the controller.
    pub fn without(mut self, fields: &[&str]) -> Self {
        for field in fields {
            self.0.remove(*field);
        }
        self
    }

    /// Clear these fields on the controller where the config does not set
    /// them, because leaving a match condition in place would change what the
    /// resource does.
    pub fn clearing(mut self, fields: &[&str]) -> Self {
        for field in fields {
            self.0.entry(*field).or_insert(Value::Null);
        }
        self
    }

    /// Like [`Self::clearing`], for fields of an object that the config sets.
    pub fn clearing_in(mut self, object: &str, fields: &[&str]) -> Self {
        if let Some(Value::Object(object)) = self.0.get_mut(object) {
            for field in fields {
                object.entry(*field).or_insert(Value::Null);
            }
        }
        self
    }

    /// The record to send, or `None` if the controller already matches.
    pub fn update<T: Serialize + DeserializeOwned>(self, current: &T) -> Result<Option<T>> {
        let mut record = serde_json::to_value(current)?;
        let desired = Value::Object(self.0);
        if covers(&desired, &record) {
            return Ok(None);
        }
        overlay(&mut record, desired);
        Ok(Some(serde_json::from_value(record)?))
    }
}

/// Whether a value means "not set". Controllers leave such fields out or send
/// them empty.
fn is_unset(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(fields) => fields.values().all(is_unset),
        Value::Bool(true) | Value::Number(_) => false,
    }
}

/// Whether `current` already has everything that `desired` asks for.
fn covers(desired: &Value, current: &Value) -> bool {
    match (desired, current) {
        _ if is_unset(desired) => is_unset(current),
        (Value::Object(desired), Value::Object(current)) => {
            desired.iter().all(|(field, value)| covers_field(field, value, current.get(field)))
        }
        (Value::Array(desired), Value::Array(current)) => {
            desired.len() == current.len()
                && desired.iter().zip(current).all(|(desired, current)| covers(desired, current))
        }
        (Value::Number(number), Value::String(text))
        | (Value::String(text), Value::Number(number)) => number.to_string() == *text,
        _ => desired == current,
    }
}

/// Like [`covers`], for a field that may hold a MAC address in another
/// spelling.
fn covers_field(field: &str, desired: &Value, current: Option<&Value>) -> bool {
    let current = current.unwrap_or(&Value::Null);
    let mac = |value: &Value| value.as_str().and_then(normal_mac);
    covers(desired, current)
        || (field.contains("mac")
            && mac(desired).is_some_and(|desired| mac(current) == Some(desired)))
}

/// Write what `desired` asks for into `current`, and leave what already matches
/// as it is, with any fields that the SDK does not know.
fn overlay(current: &mut Value, desired: Value) {
    if covers(&desired, current) {
        return;
    }
    match (current, desired) {
        (Value::Object(current), Value::Object(desired)) => {
            for (field, value) in desired {
                match current.get_mut(&field) {
                    Some(existing) if covers_field(&field, &value, Some(existing)) => {}
                    Some(existing) => overlay(existing, value),
                    None if value.is_null() => {}
                    None => {
                        current.insert(field, value);
                    }
                }
            }
        }
        (Value::Array(items), Value::Array(desired)) => {
            let old = std::mem::take(items);
            items.extend(
                desired
                    .into_iter()
                    .map(|item| old.iter().find(|old| covers(&item, old)).cloned().unwrap_or(item)),
            );
        }
        // Clear a field with the empty value of its own type.
        (Value::String(text), Value::Null) => text.clear(),
        (Value::Array(items), Value::Null) => items.clear(),
        (current, desired) => *current = desired,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn update(desired: &Value, current: &Value) -> Option<Value> {
        Desired::new(desired).unwrap().update(current).unwrap()
    }

    #[test]
    fn controller_only_fields_are_not_a_change() {
        let current = json!({
            "_id": "n1", "name": "LAN", "vlan": "20", "enabled": true, "domain": "", "x_extra": 1
        });
        let desired = json!({ "name": "LAN", "vlan": 20, "domain": null, "igmp": false });
        assert_eq!(update(&desired, &current), None);
    }

    #[test]
    fn updates_keep_controller_only_fields() {
        let current = json!({ "_id": "r1", "limit": { "down": 1, "burst": 9 }, "x_extra": 1 });
        let desired = json!({ "limit": { "down": 2 } });
        assert_eq!(
            update(&desired, &current).unwrap(),
            json!({ "_id": "r1", "limit": { "down": 2, "burst": 9 }, "x_extra": 1 })
        );
    }

    #[test]
    fn list_entries_that_stay_keep_unknown_fields() {
        let current = json!({
            "on": true, "domains": [{ "domain": "a", "x": 1 }, { "domain": "b", "x": 2 }]
        });
        let desired = json!({ "on": false, "domains": [{ "domain": "a" }, { "domain": "b" }] });
        assert_eq!(update(&desired, &current).unwrap()["domains"], current["domains"]);
        let desired = json!({ "domains": [{ "domain": "c" }, { "domain": "b" }] });
        assert_eq!(
            update(&desired, &current).unwrap()["domains"],
            json!([{ "domain": "c" }, { "domain": "b", "x": 2 }])
        );
    }

    #[test]
    fn a_mac_address_is_the_same_in_every_form() {
        let current = json!({ "mac": "AA:BB:CC:DD:EE:0F" });
        assert_eq!(update(&json!({ "mac": "aa:bb:cc:dd:ee:0f" }), &current), None);
        assert!(update(&json!({ "mac": "aa:bb:cc:dd:ee:0e" }), &current).is_some());
    }

    #[test]
    fn clearing_removes_a_match_condition() {
        let current = json!({ "name": "r", "src": "10.0.0.1", "groups": ["g1"], "index": 1 });
        let desired = || Desired::new(&json!({ "name": "r" })).unwrap();
        assert!(desired().update(&current).unwrap().is_none());
        assert_eq!(
            desired().clearing(&["src", "groups", "absent"]).update(&current).unwrap().unwrap(),
            json!({ "name": "r", "src": "", "groups": [], "index": 1 })
        );
    }
}
