//! Undoing the changes of a sync.

use std::collections::HashMap;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::client::UnifiClient;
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
const NOT_EMPTIED: [&str; 3] = ["src_networkconf_type", "dst_networkconf_type", "extra"];

/// The record that takes an update back.
///
/// A controller may keep a field that a request leaves out, so the fields that
/// the update added are sent empty.
pub(super) fn undo_payload<T: Serialize>(current: &T, update: &T) -> Result<Value> {
    let mut payload = serde_json::to_value(current)?;
    if let (Value::Object(fields), Value::Object(updated)) =
        (&mut payload, serde_json::to_value(update)?)
    {
        for (field, value) in updated {
            if !fields.contains_key(&field)
                && !NOT_EMPTIED.contains(&field.as_str())
                && let Some(empty) = emptied(value)
            {
                fields.insert(field, empty);
            }
        }
    }
    Ok(payload)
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

fn replace_ids(value: &mut Value, new_ids: &HashMap<String, String>) {
    match value {
        Value::String(text) => {
            if let Some(id) = new_ids.get(text) {
                text.clone_from(id);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| replace_ids(item, new_ids)),
        Value::Object(fields) => {
            fields.values_mut().for_each(|value| replace_ids(value, new_ids));
        }
        _ => {}
    }
}

/// The write that undoes a change.
#[derive(Clone, Copy)]
enum Undo<'a> {
    Delete(&'a str),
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
    let old: T = serde_json::from_value(payload.clone())?;
    let mut new = payload.clone();
    if let Some(fields) = new.as_object_mut() {
        fields.remove("_id");
    }
    let new: T = serde_json::from_value(new)?;
    if let Some(id) = record_id(payload) {
        match old.update(client, id).await {
            Ok(()) => return Ok(None),
            Err(error) if is_missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    new.create(client).await
}

/// Whether the controller says that it has no such record.
pub(super) fn is_missing(error: &UnifiError) -> bool {
    matches!(error, UnifiError::NotFound(_))
        || matches!(error, UnifiError::ApiError { code, message }
        if [code, message].iter().any(|text| {
            text.contains("api.err.IdInvalid") || text.contains("api.err.NotFound")
        }))
}
