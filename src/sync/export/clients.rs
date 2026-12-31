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
/// that the list tells too little of are looked up. This fails if a reservation
/// is still told only in part.
pub(super) async fn exported_clients(client: &UnifiClient) -> Result<ExportedClients> {
    let listed = DhcpService::new(client).client_records().await?;
    let mut records = stream::iter(listed)
        .map(async |listed| {
            let found = if is_told(&listed) { None } else { Some(look_up(client, &listed).await?) };
            Ok::<_, UnifiError>((listed, found))
        })
        .buffered(LOOKUPS);
    let mut exported = ExportedClients::default();
    while let Some((listed, found)) = records.try_next().await? {
        let found = found.unwrap_or_default();
        if is_blocked(&listed) || found.iter().any(is_blocked) {
            let mut blocked: Client = serde_json::from_value(listed.clone())?;
            blocked.note = blocked.note.or_else(|| note_of(&found));
            exported.blocked.push(blocked);
        }
        if let Some(reservation) = whole_reservation(listed, found)? {
            exported.reservations.push(serde_json::from_value(reservation)?);
        }
    }
    Ok(exported)
}

/// Whether the record of a client tells all that an export needs.
fn is_told(listed: &Value) -> bool {
    listed["blocked"].is_boolean() && (has_reservation(listed) || listed["use_fixedip"] == false)
}

fn is_blocked(record: &Value) -> bool {
    record["blocked"] == true
}

fn note_of(records: &[Value]) -> Option<String> {
    records.iter().find_map(|record| record["note"].as_str()).map(str::to_string)
}

/// Look up a listed client by its MAC address. Fails if another client has the
/// address too.
async fn look_up(client: &UnifiClient, listed: &Value) -> Result<Vec<Value>> {
    let Some(mac) = listed["mac"].as_str().filter(|mac| !mac.is_empty()) else {
        return Ok(Vec::new());
    };
    let found = ClientService::new(client).look_up(mac).await?;
    if found.iter().any(|record| record["_id"] != listed["_id"]) {
        return Err(shared_mac(mac));
    }
    Ok(found)
}

/// The record of a reservation with what the lookup `found` of it, or none if
/// there is no reservation.
///
/// Fails if the controller tells only a part of one, or if it lists a client
/// that it doesn't find and doesn't say that this has no reservation.
fn whole_reservation(listed: Value, found: Vec<Value>) -> Result<Option<Value>> {
    if has_reservation(&listed) {
        return Ok(Some(listed));
    }
    if listed["use_fixedip"] == false {
        return Ok(None);
    }
    let mac = listed["mac"].as_str().unwrap_or_default().to_string();
    let incomplete = |_: &str| {
        UnifiError::InvalidResponse(format!(
            "can't export the DHCP reservation of the client {mac:?}, because the controller \
             sends only a part of it or different ones"
        ))
    };
    if found.is_empty() {
        return Err(UnifiError::InvalidResponse(format!(
            "can't tell whether the client {mac:?} has a DHCP reservation, because the controller \
             lists it without one and doesn't find it by its MAC address"
        )));
    }
    let mut completed = listed.clone();
    let mut records = found;
    records.push(listed);
    if !may_be_reserved(&records) {
        return Ok(None);
    }
    for field in ["use_fixedip", "fixed_ip", "network_id"] {
        completed[field] = common_value(&records, field).map_err(incomplete)?.clone();
    }
    if let Some(name) = records.iter().map(|record| &record["name"]).find(|it| it.is_string()) {
        completed["name"] = name.clone();
    }
    if completed["use_fixedip"] == false || completed["fixed_ip"] == "" {
        return Ok(None);
    }
    if !has_reservation(&completed) {
        return Err(incomplete("fixed_ip"));
    }
    Ok(Some(completed))
}
