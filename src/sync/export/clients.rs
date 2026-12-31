//! Describing DHCP reservations and blocked clients, which are both parts of the
//! records of clients.

use futures::stream::{self, StreamExt, TryStreamExt};
use serde_json::Value;

use crate::client::UnifiClient;
use crate::error::{Result, UnifiError};
use crate::models::{Client, DhcpReservation};
use crate::services::clients::shared_mac;
use crate::services::dhcp::has_reservation;
use crate::services::{ClientService, DhcpService};
use crate::sync::clients::{common_value, may_be_reserved};

/// How many clients are looked up at a time.
const LOOKUPS: usize = 8;

/// What an export has of the clients.
#[derive(Default)]
pub(super) struct ExportedClients {
    pub(super) reservations: Vec<DhcpReservation>,
    pub(super) blocked: Vec<Client>,
}

/// Read the reservations and the blocked clients.
///
/// A client without a reservation has no field that says so, and one that isn't
/// blocked may have none either. The list can also leave out the fields of one
/// that is, and a later prune would then release or unblock it. So the clients
/// that the list tells too little of are looked up. This fails if one isn't
/// found, if the list and the lookup differ, if a field has a value of another
/// kind than usual, or if a reservation is still told only in part.
pub(super) async fn exported_clients(client: &UnifiClient) -> Result<ExportedClients> {
    let listed = DhcpService::new(client).client_records().await?;
    let mut clients = stream::iter(listed)
        .map(async |listed| {
            let mut records =
                if is_told(&listed) { Vec::new() } else { look_up(client, &listed).await? };
            records.push(listed);
            Ok::<_, UnifiError>(records)
        })
        .buffered(LOOKUPS);
    let mut exported = ExportedClients::default();
    while let Some(records) = clients.try_next().await? {
        if let Some(client) = blocked_client(&records)? {
            exported.blocked.push(serde_json::from_value(client)?);
        }
        if let Some(reservation) = whole_reservation(&records)? {
            exported.reservations.push(serde_json::from_value(reservation)?);
        }
    }
    Ok(exported)
}

/// Whether the record of a client tells all that an export needs.
fn is_told(listed: &Value) -> bool {
    listed["blocked"].is_boolean() && (has_reservation(listed) || listed["use_fixedip"] == false)
}

/// Look up a listed client by its MAC address. Fails if it isn't found, or if
/// another client has the address too.
async fn look_up(client: &UnifiClient, listed: &Value) -> Result<Vec<Value>> {
    let mac = listed["mac"].as_str().unwrap_or_default();
    let found =
        if mac.is_empty() { Vec::new() } else { ClientService::new(client).look_up(mac).await? };
    if found.is_empty() {
        return Err(UnifiError::InvalidResponse(format!(
            "can't export the client {mac:?}, because the controller lists it without saying \
             whether it has a DHCP reservation and is blocked, and doesn't find it by its MAC \
             address"
        )));
    }
    if found.iter().any(|record| record["_id"] != listed["_id"]) {
        return Err(shared_mac(mac));
    }
    Ok(found)
}

/// The value that the records of a client have in a field. Fails if they
/// differ, or if one isn't of the kind that the field has. Not knowing how to
/// read it isn't the same as the client not having it.
fn exported_value<'a>(records: &'a [Value], field: &'a str) -> Result<&'a Value> {
    let is_flag = ["blocked", "use_fixedip"].contains(&field);
    let is_usual = |value: &Value| if is_flag { value.is_boolean() } else { value.is_string() };
    let sent = records.iter().filter_map(|record| record.get(field));
    // Only a text may be null, like one that was never set.
    if sent.into_iter().any(|value| !is_usual(value) && (is_flag || !value.is_null())) {
        return Err(UnifiError::InvalidResponse(format!(
            "can't export the client {}, because the {field} that the controller gives isn't {}",
            listed(records)["mac"],
            if is_flag { "true or false" } else { "a text" }
        )));
    }
    common_value(records, field).map_err(|field| {
        UnifiError::InvalidResponse(format!(
            "can't export the client {}, because the controller gives more than one {field} for it",
            listed(records)["mac"]
        ))
    })
}

/// The record that the list has. It comes last.
fn listed(records: &[Value]) -> &Value {
    records.last().unwrap_or(&Value::Null)
}

/// The first text that a record has in a field.
fn text_of<'a>(records: &'a [Value], field: &str) -> Option<&'a Value> {
    records.iter().map(|record| &record[field]).find(|value| value.is_string())
}

/// The record of a client if that is blocked, with its note.
fn blocked_client(records: &[Value]) -> Result<Option<Value>> {
    if exported_value(records, "blocked")? != true {
        return Ok(None);
    }
    let mut client = listed(records).clone();
    client["blocked"] = true.into();
    if let Some(note) = text_of(records, "note") {
        client["note"] = note.clone();
    }
    Ok(Some(client))
}

/// The record of a client with its whole reservation, or none if it has none.
fn whole_reservation(records: &[Value]) -> Result<Option<Value>> {
    exported_value(records, "use_fixedip")?;
    if !may_be_reserved(records) {
        return Ok(None);
    }
    let mut client = listed(records).clone();
    for field in ["use_fixedip", "fixed_ip", "network_id"] {
        client[field] = exported_value(records, field)?.clone();
    }
    if has_reservation(listed(records)) {
        // As `sync` will compare it, without what only the lookup has.
        return Ok(Some(listed(records).clone()));
    }
    if let Some(name) = text_of(records, "name") {
        client["name"] = name.clone();
    }
    if client["use_fixedip"] == false || client["fixed_ip"] == "" {
        return Ok(None);
    }
    if has_reservation(&client) {
        return Ok(Some(client));
    }
    Err(UnifiError::InvalidResponse(format!(
        "can't export the DHCP reservation of the client {}, because the controller sends only a \
         part of it",
        client["mac"]
    )))
}
