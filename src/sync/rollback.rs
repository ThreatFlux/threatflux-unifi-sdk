//! Undoing the changes of a sync.

use std::collections::HashMap;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::client::UnifiClient;
use crate::error::{Result, UnifiError};
use crate::models::{
    ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network, PortForward,
    SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::services::{
    ClientService, DhcpService, DnsService, FirewallService, NetworkService, PortForwardService,
    TrafficService, VpnService,
};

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
            delete(client, *resource, new_ids.get(id).unwrap_or(id)).await
        }
        RollbackAction::Upsert { resource, payload } => {
            let mut payload = payload.clone();
            replace_ids(&mut payload, new_ids);
            let new_id = upsert(client, *resource, &payload).await?;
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

async fn delete(client: &UnifiClient, resource: ResourceKind, id: &str) -> Result<()> {
    match resource {
        ResourceKind::Network => NetworkService::new(client).delete(id).await,
        ResourceKind::FirewallGroup => FirewallService::new(client).delete_group(id).await,
        ResourceKind::FirewallRule => FirewallService::new(client).delete_rule(id).await,
        ResourceKind::PortForward => PortForwardService::new(client).delete(id).await,
        ResourceKind::TrafficRule => TrafficService::new(client).delete(id).await,
        ResourceKind::WireGuardServer => VpnService::new(client).delete_wireguard_server(id).await,
        ResourceKind::WireGuardPeer => VpnService::new(client).delete_wireguard_peer(id).await,
        ResourceKind::SiteVpn => VpnService::new(client).delete_site_vpn(id).await,
        ResourceKind::DnsRecord => DnsService::new(client).delete(id).await,
        ResourceKind::ClientGroup => ClientService::new(client).delete_group(id).await,
        ResourceKind::DhcpReservation => DhcpService::new(client).delete_reservation(id).await,
        ResourceKind::DnsSettings | ResourceKind::BlockedClient => Ok(()),
    }
}

/// Write a record back, or create it again if it is gone. Returns the ID of a
/// record that was created again.
async fn upsert(
    client: &UnifiClient,
    resource: ResourceKind,
    payload: &Value,
) -> Result<Option<String>> {
    let id = record_id(payload);
    Ok(match resource {
        ResourceKind::Network => {
            let service = NetworkService::new(client);
            let (old, new) = models::<Network>(payload)?;
            write_back(id.map(|id| service.update(id, &old)), service.create(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::FirewallGroup => {
            let service = FirewallService::new(client);
            let (old, new) = models::<FirewallGroup>(payload)?;
            write_back(id.map(|id| service.update_group(id, &old)), service.create_group(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::FirewallRule => {
            let service = FirewallService::new(client);
            let (old, new) = models::<FirewallRule>(payload)?;
            write_back(id.map(|id| service.update_rule(id, &old)), service.create_rule(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::PortForward => {
            let service = PortForwardService::new(client);
            let (old, new) = models::<PortForward>(payload)?;
            write_back(id.map(|id| service.update(id, &old)), service.create(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::TrafficRule => {
            let service = TrafficService::new(client);
            let (old, new) = models::<TrafficRule>(payload)?;
            write_back(id.map(|id| service.update(id, &old)), service.create(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::WireGuardServer => {
            let service = VpnService::new(client);
            let (old, new) = models::<WireGuardServer>(payload)?;
            write_back(
                id.map(|id| service.update_wireguard_server(id, &old)),
                service.create_wireguard_server(&new),
            )
            .await?
            .and_then(|record| record.id)
        }
        ResourceKind::WireGuardPeer => {
            let service = VpnService::new(client);
            let (old, new) = models::<WireGuardPeer>(payload)?;
            write_back(
                id.map(|id| service.update_wireguard_peer(id, &old)),
                service.create_wireguard_peer(&new),
            )
            .await?
            .and_then(|record| record.id)
        }
        ResourceKind::SiteVpn => {
            let service = VpnService::new(client);
            let (old, new) = models::<SiteVpn>(payload)?;
            write_back(
                id.map(|id| service.update_site_vpn(id, &old)),
                service.create_site_vpn(&new),
            )
            .await?
            .and_then(|record| record.id)
        }
        ResourceKind::DnsRecord => {
            let service = DnsService::new(client);
            let (old, new) = models::<DnsRecord>(payload)?;
            write_back(id.map(|id| service.update(id, &old)), service.create(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::ClientGroup => {
            let service = ClientService::new(client);
            let (old, new) = models::<ClientGroup>(payload)?;
            write_back(id.map(|id| service.update_group(id, &old)), service.create_group(&new))
                .await?
                .and_then(|record| record.id)
        }
        ResourceKind::DhcpReservation => {
            let reservation: DhcpReservation = serde_json::from_value(payload.clone())?;
            DhcpService::new(client).create_reservation(&reservation).await?;
            None
        }
        ResourceKind::DnsSettings => {
            DnsService::new(client).update_settings(payload).await?;
            None
        }
        ResourceKind::BlockedClient => None,
    })
}

/// Read a record as it was, and as a new one without its ID.
fn models<T: DeserializeOwned>(payload: &Value) -> Result<(T, T)> {
    let mut new = payload.clone();
    if let Some(fields) = new.as_object_mut() {
        fields.remove("_id");
    }
    Ok((serde_json::from_value(payload.clone())?, serde_json::from_value(new)?))
}

/// Update a record, or create it if there is none to update. Any other failure
/// is returned, because creating a record that still exists would duplicate it.
async fn write_back<T: Send>(
    update: Option<impl Future<Output = Result<T>> + Send>,
    create: impl Future<Output = Result<T>> + Send,
) -> Result<Option<T>> {
    if let Some(update) = update {
        match update.await {
            Ok(_) => return Ok(None),
            Err(error) if is_missing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    create.await.map(Some)
}

/// Whether the controller says that it has no such record.
pub(super) fn is_missing(error: &UnifiError) -> bool {
    matches!(error, UnifiError::NotFound(_))
        || matches!(error, UnifiError::ApiError { code, message }
        if [code, message].iter().any(|text| {
            text.contains("api.err.IdInvalid") || text.contains("api.err.NotFound")
        }))
}
