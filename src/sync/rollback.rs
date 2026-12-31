//! Undoing the changes of a sync.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use crate::client::UnifiClient;
use crate::client::attempt::watch;
use crate::error::{Result, UnifiError};
use crate::models::{
    ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network, PortForward,
    SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::services::{ClientService, DnsService};

use super::records::Record;
use super::{ResourceKind, RollbackAction};

/// Fields that are left out of an undo where the update added them. An empty
/// value may be refused there, and the other fields make them meaningless.
const NOT_EMPTIED: [&str; 2] = ["src_networkconf_type", "dst_networkconf_type"];

/// The limits of a client group, where -1 is none.
const LIMITS: [&str; 2] = ["qos_rate_max_down", "qos_rate_max_up"];

/// The record that takes an update back.
///
/// A controller may keep a field that a request leaves out, so the fields that
/// the update added are sent empty. Other numbers than limits have no value
/// that is known to mean this, and are left out.
pub(super) fn undo_payload(mut payload: Value, update: Value) -> Value {
    if let (Value::Object(fields), Value::Object(updated)) = (&mut payload, update) {
        for (field, value) in updated {
            if !fields.contains_key(&field)
                && !NOT_EMPTIED.contains(&field.as_str())
                && let Some(empty) = if LIMITS.contains(&field.as_str()) {
                    Some((-1).into())
                } else {
                    emptied(value)
                }
            {
                fields.insert(field, empty);
            }
        }
    }
    payload
}

/// The empty value of the same type. Numbers have none.
fn emptied(value: Value) -> Option<Value> {
    match value {
        Value::Null | Value::Number(_) => None,
        Value::Bool(_) => Some(false.into()),
        Value::String(_) => Some("".into()),
        Value::Array(_) => Some(Value::Array(Vec::new())),
        Value::Object(fields) => {
            let fields: Map<String, Value> = fields
                .into_iter()
                .filter_map(|(field, value)| Some((field, emptied(value)?)))
                .collect();
            Some(fields.into())
        }
    }
}

/// Undo one change.
///
/// `new_ids` maps the IDs of deleted records to those of the records that took
/// their place, because records restored later may refer to them.
pub(super) async fn undo(
    client: &UnifiClient,
    action: &RollbackAction,
    new_ids: &mut HashMap<String, String>,
) -> Result<()> {
    match action {
        RollbackAction::Delete { resource, id } => {
            let id = new_ids.get(id).unwrap_or(id);
            Undo::Delete(id).write(client, *resource).await.map(drop)
        }
        RollbackAction::DeleteCreated { resource, payload } => {
            let mut payload = payload.clone();
            replace_ids(&mut payload, new_ids);
            Undo::DeleteCreated(&payload).write(client, *resource).await.map(drop)
        }
        RollbackAction::Upsert { resource, payload } => {
            let mut payload = payload.clone();
            replace_ids(&mut payload, new_ids);
            let new_id = Undo::Restore(&payload).write(client, *resource).await?;
            if let (Some(old_id), Some(new_id)) = (record_id(&payload), new_id) {
                new_ids.insert(old_id.to_string(), new_id);
            }
            Ok(())
        }
        RollbackAction::SetClientBlocked { mac, blocked } => {
            let service = ClientService::new(client);
            if *blocked { service.block(mac).await } else { service.unblock(mac).await }
        }
    }
}

fn record_id(payload: &Value) -> Option<&str> {
    payload.get("_id").and_then(Value::as_str)
}

/// Whether a field holds the ID of a record, as in `_id`, `network_id`,
/// `src_firewallgroup_ids` or `networkId`.
fn is_reference(field: &str) -> bool {
    ["_id", "_ids", "Id", "Ids"].iter().any(|end| field.ends_with(end))
}

/// Visit the IDs in a record. Other texts, such as names, are left alone.
fn for_each_id(value: &mut Value, visit: &mut impl FnMut(&mut String)) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(|item| for_each_id(item, visit)),
        Value::Object(fields) => {
            for (field, value) in fields {
                match value {
                    Value::String(id) if is_reference(field) => visit(id),
                    Value::Array(items) if is_reference(field) => {
                        for item in items {
                            if let Value::String(id) = item {
                                visit(id);
                            }
                        }
                    }
                    value => for_each_id(value, visit),
                }
            }
        }
        _ => {}
    }
}

fn replace_ids(record: &mut Value, new_ids: &HashMap<String, String>) {
    for_each_id(record, &mut |id| {
        if let Some(new_id) = new_ids.get(id) {
            id.clone_from(new_id);
        }
    });
}

/// Add the IDs that a record refers to.
pub(super) fn collect_references(mut record: Value, ids: &mut HashSet<String>) {
    for_each_id(&mut record, &mut |id| {
        ids.insert(std::mem::take(id));
    });
}

/// The write that undoes a change.
#[derive(Clone, Copy)]
enum Undo<'a> {
    Delete(&'a str),
    DeleteCreated(&'a Value),
    Restore(&'a Value),
}

impl Undo<'_> {
    /// Returns the ID of a record that was created again.
    async fn write(self, client: &UnifiClient, resource: ResourceKind) -> Result<Option<String>> {
        match resource {
            ResourceKind::Network => self.write_record::<Network>(client).await,
            ResourceKind::FirewallGroup => self.write_record::<FirewallGroup>(client).await,
            ResourceKind::FirewallRule => self.write_record::<FirewallRule>(client).await,
            ResourceKind::PortForward => self.write_record::<PortForward>(client).await,
            ResourceKind::TrafficRule => self.write_record::<TrafficRule>(client).await,
            ResourceKind::WireGuardServer => self.write_record::<WireGuardServer>(client).await,
            ResourceKind::WireGuardPeer => self.write_record::<WireGuardPeer>(client).await,
            ResourceKind::SiteVpn => self.write_record::<SiteVpn>(client).await,
            ResourceKind::DhcpReservation => self.write_record::<DhcpReservation>(client).await,
            ResourceKind::DnsRecord => self.write_record::<DnsRecord>(client).await,
            ResourceKind::ClientGroup => self.write_record::<ClientGroup>(client).await,
            ResourceKind::DnsSettings => self.write_dns_settings(client).await,
            ResourceKind::BlockedClient => Ok(None),
        }
    }

    async fn write_record<T: Record>(self, client: &UnifiClient) -> Result<Option<String>> {
        match self {
            Self::Delete(id) => T::delete(client, id).await.map(|()| None),
            Self::DeleteCreated(payload) => T::delete_created(client, payload).await.map(|()| None),
            Self::Restore(payload) => T::restore(client, payload).await,
        }
    }

    async fn write_dns_settings(self, client: &UnifiClient) -> Result<Option<String>> {
        if let Self::Restore(payload) = self {
            DnsService::new(client).update_settings(payload).await?;
        }
        Ok(None)
    }
}

/// Update a record, or create it if there is none to update. Any other failure
/// is returned, because creating a record that still exists would duplicate it.
pub(super) async fn write_back<T: Record>(
    client: &UnifiClient,
    payload: &Value,
) -> Result<Option<String>> {
    if let Some(id) = record_id(payload) {
        let record = T::from_stored(payload.clone())?;
        // A server error can quote the same code, but doesn't tell for sure.
        let (result, may_exist) = watch(record.update(client, id)).await;
        match result {
            Ok(()) => return Ok(None),
            Err(error) if !may_exist && is_missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    T::recreate(client, payload).await
}

/// Whether the controller says that it has no such record.
pub(super) fn is_missing(error: &UnifiError) -> bool {
    matches!(error, UnifiError::NotFound(_))
        || matches!(error, UnifiError::ApiError { code, message }
        if [code, message].iter().any(|text| {
            text.contains("api.err.IdInvalid") || text.contains("api.err.NotFound")
        }))
}
