//! The DHCP reservations and clients sections.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::client::UnifiClient;
use crate::config::convert::{checked_mac, is_same_mac, normal_mac};
use crate::config::schema::DhcpReservationConfig;
use crate::error::{Result, UnifiError};
use crate::models::DhcpReservation;
use crate::services::clients::{client_id, shared_mac};
use crate::services::dhcp::has_reservation;
use crate::services::{ClientService, DhcpService};

use super::compare::Desired;
use super::pairing::{Fit, Found, match_records};
use super::records::Record;
use super::references::References;
use super::rollback::collect_references;
use super::{ResourceKind, RollbackAction, Run, SyncAction, change, record_change};

pub(super) async fn sync_dhcp_reservations(run: &mut Run<'_>, known: &References) -> Result<()> {
    let reservations = &run.config.dhcp_reservations;
    if reservations.is_empty() && !run.options.prune {
        return Ok(());
    }
    let existing = existing_reservations(run.client).await?;
    let models = reservation_models(reservations, known)?;
    existing.check_shared(&models, run.options.prune)?;
    let Existing { reservations: existing, protected, networks, mut unclear, .. } = existing;
    unclear
        .retain(|(mac, _)| !models.iter().any(|(_, model)| is_same_mac(&model.mac_address, mac)));
    run.in_use.extend(networks);
    run.unclear_clients = unclear;
    let deletes =
        run.deletes(|reservation: &DhcpReservation| !protected.contains(&reservation.name()));
    let (found, rest) = match_records(
        &models,
        existing,
        &deletes,
        |_| None,
        |(_, desired), current| {
            is_same_mac(&desired.mac_address, &current.mac_address).then(Fit::default)
        },
        |(_, desired), current| Desired::new(desired)?.without(&["mac"]).update(current),
    )?;
    for ((_, desired), found) in models.into_iter().zip(found) {
        sync_reservation(run, desired, found).await?;
    }
    for reservation in rest {
        if deletes(&reservation) {
            release_reservation(run, reservation).await?;
        } else {
            spare_network(run, &reservation).await?;
        }
    }
    Ok(())
}

/// What the controller has.
#[derive(Default)]
struct Existing {
    reservations: Vec<DhcpReservation>,
    /// The MAC addresses of reservations that are marked as not deletable.
    protected: HashSet<String>,
    /// The MAC addresses that several clients have, with a reservation or not.
    /// A write finds a client by its address, so it could change the wrong one.
    shared: HashSet<String>,
    /// The networks of clients that are protected, or have a reservation that
    /// lacks its address, and so is none that a sync could release.
    networks: Vec<String>,
    /// See [`Run::unclear_clients`].
    unclear: Vec<(String, bool)>,
}

impl Existing {
    /// Fail if a sync may change the reservation of a client that is there more
    /// than once.
    fn check_shared<C>(&self, models: &[(C, DhcpReservation)], prune: bool) -> Result<()> {
        let wanted = models.iter().map(|(_, model)| model.name());
        let pruned = self.reservations.iter().filter(|_| prune).map(Record::name);
        let mut changed = wanted.chain(pruned.filter(|mac| !self.protected.contains(mac)));
        let shared = changed.find(|mac| self.shared.contains(mac));
        shared.map_or(Ok(()), |mac| Err(shared_mac(&mac)))
    }
}

async fn existing_reservations(client: &UnifiClient) -> Result<Existing> {
    let mut existing = Existing::default();
    let mut macs = HashSet::new();
    for record in DhcpService::new(client).client_records().await? {
        if let Some(mac) = record["mac"].as_str() {
            let mac = normal_mac(mac).unwrap_or_else(|| mac.to_lowercase());
            if let Some(mac) = macs.replace(mac) {
                existing.shared.insert(mac);
            }
        }
        if !has_reservation(&record) {
            let is_kept = is_kept(&record);
            if is_kept {
                existing.networks.extend(known_network(&record));
            }
            if (is_kept || record["use_fixedip"] != false)
                && let Some(mac) = record["mac"].as_str()
            {
                existing.unclear.push((mac.to_string(), is_kept));
            }
            continue;
        }
        let is_protected = record["attr_no_delete"] == true;
        let reservation: DhcpReservation = serde_json::from_value(record)?;
        if is_protected {
            existing.protected.insert(reservation.name());
        }
        existing.reservations.push(reservation);
    }
    Ok(existing)
}

fn reservation_models<'a>(
    reservations: &'a [DhcpReservationConfig],
    networks: &References,
) -> Result<Vec<(&'a DhcpReservationConfig, DhcpReservation)>> {
    let mut models = Vec::new();
    let mut macs = HashSet::new();
    for desired in reservations {
        let owner = format!("DHCP reservation {}", desired.mac);
        let network = desired.network.as_ref();
        let network_id = network.map(|network| networks.id_of(&owner, network)).transpose()?;
        let model = desired.to_model(network_id)?;
        // The second would replace the first, which an undo can't tell apart.
        if !macs.insert(model.mac_address.clone()) {
            return Err(UnifiError::InvalidInput(format!(
                "more than one DHCP reservation has the MAC address {}",
                model.mac_address
            )));
        }
        models.push((desired, model));
    }
    Ok(models)
}

async fn sync_reservation(
    run: &mut Run<'_>,
    desired: DhcpReservation,
    found: Found<DhcpReservation>,
) -> Result<()> {
    match found {
        Found::Unchanged(current) => spare_network(run, &current).await,
        // Not what the list's record would become, because that has the network
        // and name of a moment ago in the fields that the config leaves out.
        Found::Changed { .. } => change_client(run, SyncAction::Update, desired).await,
        Found::Missing => change_client(run, SyncAction::Create, desired).await,
    }
}

/// Reserve an address for a client, or change the reservation it has.
///
/// The client's records are read once. The write, its undo and the network that a
/// prune spares all follow from that, whatever happens to the client meanwhile.
async fn change_client(
    run: &mut Run<'_>,
    action: SyncAction,
    mut desired: DhcpReservation,
) -> Result<()> {
    let records = ClientService::new(run.client).find_to_change(&desired.mac_address).await?;
    let Some(record) = records.first() else {
        return write_reservation(run, action, &desired, None, None).await;
    };
    let id = client_id(record)?;
    let known = known_fields(&desired, &records)?;
    if desired.network_id.is_none() {
        // Sent although it stays the same, so that it is the one spared.
        desired.network_id = known_network(&known);
    }
    let undo = previous_fields(&desired, &known);
    write_reservation(run, action, &desired, Some(id), Some(undo)).await
}

/// Release a reservation that the config doesn't have, or plan it.
///
/// As for a change, all follows from records that are read once. The controller
/// may say in only one of them that the client is protected, and then nothing
/// of it is touched.
async fn release_reservation(run: &mut Run<'_>, reservation: DhcpReservation) -> Result<()> {
    let clients = ClientService::new(run.client);
    let records = clients.find_to_change(&reservation.mac_address).await?;
    if records.iter().any(|record| record["attr_no_delete"] == true) {
        spare_networks(run, &reservation, &records);
        return Ok(());
    }
    let change = record_change(SyncAction::Delete, &reservation);
    // The name stays, so the undo has none.
    let mut released = DhcpReservation { name: None, ..reservation };
    let known = known_fields(&released, &records)?;
    let Some(record) = records.first().filter(|_| has_reservation(&known)) else {
        // Someone else released it since the list was read.
        return Ok(());
    };
    let id = client_id(record)?;
    released.network_id = known_network(&known);
    let payload = previous_fields(&released, &known);
    let undo = RollbackAction::Upsert { resource: ResourceKind::DhcpReservation, payload };
    let fields = json!({ "use_fixedip": false });
    run.make(change, undo, clients.update_record(&id, &fields)).await.map(drop)
}

/// Keep the network of a reservation that stays as it is from being pruned.
async fn spare_network(run: &mut Run<'_>, reservation: &DhcpReservation) -> Result<()> {
    if run.options.prune {
        let clients = ClientService::new(run.client);
        let records = clients.records(&reservation.mac_address).await?;
        spare_networks(run, reservation, &records);
    }
    Ok(())
}

/// The records may name a network that the list left out or didn't have yet.
fn spare_networks(run: &mut Run<'_>, reservation: &DhcpReservation, records: &[Value]) {
    run.in_use.extend(reservation.network_id.clone());
    run.in_use.extend(records.iter().filter_map(known_network));
}

/// Keep the networks of clients that have a reservation or a protection from
/// being pruned, if the list left out one of these or the network.
pub(super) async fn spare_unclear_clients(run: &mut Run<'_>) -> Result<()> {
    let clients = ClientService::new(run.client);
    for (mac, listed_as_kept) in std::mem::take(&mut run.unclear_clients) {
        let records = clients.look_up(&mac).await?;
        if listed_as_kept || records.iter().any(is_kept) {
            run.in_use.extend(records.iter().filter_map(known_network));
        }
    }
    Ok(())
}

/// Whether a client is protected or marked as having a reservation.
fn is_kept(record: &Value) -> bool {
    record["attr_no_delete"] == true || record["use_fixedip"] == true
}

/// The network of a client, if it has one.
fn known_network(client: &Value) -> Option<String> {
    client["network_id"].as_str().filter(|id| !id.is_empty()).map(ToString::to_string)
}

/// What a client has in the fields that a reservation changes.
///
/// The controller may leave a field out of one record and not of another. Fails
/// if two records differ, because an undo could then set the wrong value.
fn known_fields(desired: &DhcpReservation, records: &[Value]) -> Result<Value> {
    let mut known = json!({});
    for field in ["name", "network_id", "use_fixedip", "fixed_ip"] {
        if field == "name" && desired.name.is_none() {
            continue;
        }
        let mut values = records.iter().map(|record| &record[field]).filter(|it| !it.is_null());
        let Some(value) = values.next() else {
            continue;
        };
        if values.any(|other| other != value) {
            return Err(UnifiError::InvalidInput(format!(
                "the controller gives more than one {field} for the client {}, so a change to it \
                 couldn't be undone safely",
                desired.name()
            )));
        }
        known[field] = value.clone();
    }
    Ok(known)
}

/// The fields that give a known client back what a reservation changes.
fn previous_fields(desired: &DhcpReservation, known: &Value) -> Value {
    // It may have got a reservation since the list was read.
    let mut fields = json!({ "mac": desired.name(), "use_fixedip": has_reservation(known) });
    for (field, changes) in
        [("name", desired.name.is_some()), ("network_id", desired.network_id.is_some())]
    {
        if changes {
            fields[field] = known[field].as_str().unwrap_or_default().into();
        }
    }
    if let Some(ip) = known["fixed_ip"].as_str() {
        fields["fixed_ip"] = ip.into();
    }
    fields
}

/// Plan a reservation, or write it to the record of the client `id`. Without
/// `undo`, the client is new, and the undo finds it by its MAC address.
async fn write_reservation(
    run: &mut Run<'_>,
    action: SyncAction,
    reservation: &DhcpReservation,
    id: Option<String>,
    undo: Option<Value>,
) -> Result<()> {
    let resource = ResourceKind::DhcpReservation;
    let undo = undo.map_or_else(
        || RollbackAction::Delete { resource, id: reservation.name() },
        |payload| RollbackAction::Upsert { resource, payload },
    );
    collect_references(reservation.to_stored()?, &mut run.in_use);
    let service = DhcpService::new(run.client);
    let write = service.write_reservation(reservation, id.as_deref());
    let result = run.make(record_change(action, reservation), undo, write).await;
    // The controller may have put the client in a network that wasn't asked for.
    let assigned = match &result {
        Ok(Some(stored)) => stored.network_id.as_ref().is_some_and(|id| !id.is_empty()),
        Err(error) => matches!(error, UnifiError::UnreadableReply(_)),
        Ok(None) => false,
    };
    if assigned && let Some(undo) = run.report.rollback.last_mut() {
        restore_unset_network(undo);
    }
    if let Some(stored) = result? {
        collect_references(stored.to_stored()?, &mut run.in_use);
    }
    Ok(())
}

/// Take the client out of its network again, if the undo names none because it
/// had none.
fn restore_unset_network(undo: &mut RollbackAction) {
    if let RollbackAction::Upsert { payload: Value::Object(fields), .. } = undo {
        fields.entry("network_id").or_insert_with(|| "".into());
    }
}

pub(super) async fn sync_client_groups(run: &mut Run<'_>) -> Result<()> {
    let Some(clients) = &run.config.clients else {
        return Ok(());
    };
    let existing = ClientService::new(run.client).list_groups().await?;
    let models: Vec<_> = clients.groups.iter().map(|group| (group, group.to_model())).collect();
    let (found, rest) = match_records(
        &models,
        existing,
        run.deletes(|_| true),
        |group| group.id.clone(),
        |(_, desired), current| (desired.name == current.name).then(Fit::default),
        |(_, desired), current| Desired::new(desired)?.update(current),
    )?;
    run.write(&models, found).await?;

    run.prune(rest).await
}

pub(super) async fn sync_blocked_clients(run: &mut Run<'_>) -> Result<()> {
    let Some(clients) = &run.config.clients else {
        return Ok(());
    };

    let service = ClientService::new(run.client);
    let desired = clients
        .blocked
        .iter()
        .map(|entry| checked_mac(&entry.mac))
        .collect::<Result<HashSet<_>>>()?;
    let existing: HashSet<String> = service
        .list_blocked()
        .await?
        .into_iter()
        .map(|client| normal_mac(&client.mac_address).unwrap_or(client.mac_address))
        .collect();

    for mac in desired.difference(&existing) {
        let change = change(ResourceKind::BlockedClient, SyncAction::Block, mac.clone());
        let undo = RollbackAction::SetClientBlocked { mac: mac.clone(), blocked: false };
        run.make(change, undo, service.block(mac)).await?;
    }

    if run.options.prune {
        for mac in existing.difference(&desired) {
            let change = change(ResourceKind::BlockedClient, SyncAction::Unblock, mac.clone());
            let undo = RollbackAction::SetClientBlocked { mac: mac.clone(), blocked: true };
            run.make(change, undo, service.unblock(mac)).await?;
        }
    }

    Ok(())
}
