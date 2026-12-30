//! The DHCP reservations and clients sections.

use std::collections::HashSet;

use serde_json::{Value, json};

use crate::client::UnifiClient;
use crate::config::convert::{checked_mac, is_same_mac, normal_mac};
use crate::config::schema::DhcpReservationConfig;
use crate::error::{Result, UnifiError};
use crate::models::DhcpReservation;
use crate::services::dhcp::has_reservation;
use crate::services::{ClientService, DhcpService};

use super::compare::Desired;
use super::pairing::{Fit, Found, match_records};
use super::records::Record;
use super::references::References;
use super::rollback::{collect_references, undo_payload};
use super::{ResourceKind, RollbackAction, Run, SyncAction, change, record_change};

pub(super) async fn sync_dhcp_reservations(run: &mut Run<'_>, networks: &References) -> Result<()> {
    let reservations = &run.config.dhcp_reservations;
    if reservations.is_empty() && !run.options.prune {
        return Ok(());
    }
    let existing = existing_reservations(run.client).await?;
    let models = reservation_models(reservations, networks)?;
    existing.check_shared(&models, run.options.prune)?;
    let Existing { reservations: existing, protected, .. } = existing;
    let deletes =
        run.deletes(|reservation: &DhcpReservation| !protected.contains(&reservation.name()));
    let (found, mut rest) = match_records(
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
    run.spare(&mut rest, &deletes)?;
    run.prune(rest).await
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
}

impl Existing {
    /// Fail if a sync may change the reservation of a client that is there more
    /// than once.
    fn check_shared<C>(&self, models: &[(C, DhcpReservation)], prune: bool) -> Result<()> {
        let wanted = models.iter().map(|(_, model)| model.name());
        let pruned = self.reservations.iter().filter(|_| prune).map(Record::name);
        let mut changed = wanted.chain(pruned.filter(|mac| !self.protected.contains(mac)));
        changed.find(|mac| self.shared.contains(mac)).map_or(Ok(()), |mac| {
            Err(UnifiError::InvalidInput(format!(
                "more than one client on the controller has the MAC address {mac}, so its \
                 reservation can't be changed safely; remove the others there first"
            )))
        })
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
        Found::Unchanged(current) => {
            collect_references(current.to_stored()?, &mut run.in_use);
            Ok(())
        }
        Found::Changed { current, update } => {
            update_reservation(run, current.to_stored()?, &update).await
        }
        Found::Missing => create_reservation(run, desired).await,
    }
}

async fn update_reservation(
    run: &mut Run<'_>,
    current: Value,
    update: &DhcpReservation,
) -> Result<()> {
    let id = client_id(&current)?;
    let undo = undo_payload(current, update.to_stored()?);
    write_reservation(run, SyncAction::Update, update, Some(id), Some(undo)).await
}

/// Reserve an address for a client that has none.
///
/// The client's record is read once. The write, its undo and the network that a
/// prune spares all follow from that, whatever happens to the client meanwhile.
async fn create_reservation(run: &mut Run<'_>, mut desired: DhcpReservation) -> Result<()> {
    let known = ClientService::new(run.client).find::<Value>(&desired.mac_address).await?;
    let id = known.as_ref().map(client_id).transpose()?;
    if desired.network_id.is_none() {
        // Sent although it stays the same, so that it is the one spared.
        let network = known.as_ref().and_then(|known| known["network_id"].as_str());
        desired.network_id = network.filter(|id| !id.is_empty()).map(ToString::to_string);
    }
    let undo = known.map(|known| without_reservation(&desired, &known));
    write_reservation(run, SyncAction::Create, &desired, id, undo).await
}

fn client_id(record: &Value) -> Result<String> {
    record["_id"].as_str().map(ToString::to_string).ok_or_else(|| {
        UnifiError::InvalidResponse(format!("client {} was returned without an ID", record["mac"]))
    })
}

/// The fields that give a known client back what a new reservation changes.
fn without_reservation(desired: &DhcpReservation, known: &Value) -> Value {
    // It may have got a reservation since the list was read.
    let reserved =
        known["use_fixedip"] == true && known["fixed_ip"].as_str().is_some_and(|ip| !ip.is_empty());
    let mut fields = json!({ "mac": desired.name(), "use_fixedip": reserved });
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
