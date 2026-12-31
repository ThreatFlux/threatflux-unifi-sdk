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
    let mut existing = existing_reservations(run).await?;
    compare_with_seen(run, &mut existing);
    let models = reservation_models(reservations, known)?;
    existing.check_shared(&models, run.options.prune)?;
    let Existing { reservations: existing, protected, mut unreserved, .. } = existing;
    unreserved.retain(|record| {
        let has_mac = |mac: &str| record["mac"].as_str().is_some_and(|it| is_same_mac(it, mac));
        !models.iter().any(|(_, model)| has_mac(&model.mac_address))
    });
    run.unreserved_clients = unreserved;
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
            run.warn_kept(&reservation, PROTECTED_CLIENT);
            spare_network(run, &reservation).await?;
        }
    }
    Ok(())
}

const PROTECTED_CLIENT: &str = "the controller marks the client as not deletable";

const PARTLY_TOLD: &str = "the controller sends only a part of it";

/// What the controller has.
#[derive(Default)]
struct Existing {
    /// The MAC addresses of all clients.
    macs: HashSet<String>,
    reservations: Vec<DhcpReservation>,
    /// The MAC addresses of reservations that are marked as not deletable.
    protected: HashSet<String>,
    /// The MAC addresses that several clients have, with a reservation or not.
    /// A write finds a client by its address, so it could change the wrong one.
    shared: HashSet<String>,
    /// The records of clients without a full reservation.
    unreserved: Vec<Value>,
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

async fn existing_reservations(run: &mut Run<'_>) -> Result<Existing> {
    let mut existing = Existing::default();
    for record in DhcpService::new(run.client).client_records().await? {
        note_client(run, mac_of(&record).unwrap_or_default(), std::slice::from_ref(&record));
        if let Some(mac) = mac_of(&record)
            && let Some(mac) = existing.macs.replace(mac)
        {
            existing.shared.insert(mac);
        }
        if !has_reservation(&record) {
            existing.unreserved.push(record);
            continue;
        }
        let is_protected = is_protected(&record);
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
    let known = known_fields(&desired, &records)?;
    note_client(run, desired.name(), &records);
    check_undoable(run, &desired, &known)?;
    let Some(record) = records.first() else {
        return write_reservation(run, action, &desired, None, None).await;
    };
    let id = client_id(record)?;
    if desired.network_id.is_none() {
        // Sent although it stays the same, so that it is the one spared.
        desired.network_id = known_network(&known);
    }
    let undo = previous_fields(&desired, &known);
    write_reservation(run, action, &desired, Some(id), Some(undo)).await
}

/// Fail if the controller leaves out what a client has in the fields that a
/// reservation changes, because an undo would then clear them. An earlier read
/// may have told it.
fn check_undoable(run: &Run<'_>, desired: &DhcpReservation, known: &Value) -> Result<()> {
    let mac = desired.name();
    let Some(seen) = run.seen.clients.get(&mac) else {
        return Ok(());
    };
    let is_told = has_reservation(known)
        || known["use_fixedip"] == false
        || (known["use_fixedip"] == true && known["fixed_ip"] == "");
    let field = if seen.is_reserved && !is_told {
        "reservation"
    } else if !seen.networks.is_empty() && known["network_id"].is_null() {
        "network"
    } else if desired.name.is_some() && seen.has_name && known["name"].is_null() {
        "name"
    } else {
        return Ok(());
    };
    Err(UnifiError::InvalidResponse(format!(
        "the controller doesn't always send the whole {field} of the client {mac}, so a change to \
         its DHCP reservation couldn't be undone safely"
    )))
}

/// Release a reservation that the config doesn't have, or plan it.
///
/// As for a change, all follows from records that are read once. The controller
/// may say in only one of them that the client is protected, and then nothing
/// of it is touched.
async fn release_reservation(run: &mut Run<'_>, reservation: DhcpReservation) -> Result<()> {
    let clients = ClientService::new(run.client);
    let records = clients.find_to_change(&reservation.mac_address).await?;
    note_client(run, reservation.name(), &records);
    if records.iter().any(is_protected) {
        run.warn_kept(&reservation, PROTECTED_CLIENT);
        spare_networks(run, &reservation, &records);
        return Ok(());
    }
    let change = record_change(SyncAction::Delete, &reservation);
    // The name stays, so the undo has none.
    let mut released = DhcpReservation { name: None, ..reservation };
    let known = known_fields(&released, &records)?;
    let Some(record) = records.first().filter(|_| has_reservation(&known)) else {
        // Only a record that says so shows that someone else released it since
        // the list was read. Others may just leave a part of it out.
        if known["use_fixedip"] != false {
            run.warn_kept(&released, PARTLY_TOLD);
            spare_networks(run, &released, &records);
        }
        return Ok(());
    };
    let id = client_id(record)?;
    if let Err(error) = check_undoable(run, &released, &known) {
        run.warn_kept(&released, &error.to_string());
        spare_networks(run, &released, &records);
        return Ok(());
    }
    released.network_id = known_network(&known);
    // An undo couldn't refer to the network if that was created again.
    run.has_unknown_network |= known["network_id"].is_null();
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
    let mac = reservation.name();
    note_client(run, mac.clone(), records);
    let listed = reservation.network_id.clone().filter(|id| !id.is_empty());
    let named = listed.into_iter().chain(records.iter().filter_map(known_network));
    spare_networks_of(run, &mac, named.collect());
}

/// Keep the networks that a client is in now, or else those it was seen in
/// before.
fn spare_networks_of(run: &mut Run<'_>, mac: &str, mut networks: HashSet<String>) {
    if networks.is_empty() {
        networks = run.seen.clients.get(mac).map(|it| it.networks.clone()).unwrap_or_default();
    }
    run.has_unknown_network |= networks.is_empty();
    run.in_use.extend(networks);
}

/// Note what a read told about a client, for what a later one leaves out.
fn note_client(run: &mut Run<'_>, mac: String, records: &[Value]) {
    let seen = run.seen.clients.entry(mac).or_default();
    seen.networks.extend(records.iter().filter_map(known_network));
    seen.has_name |= records.iter().any(|it| it["name"].as_str().is_some_and(|it| !it.is_empty()));
    seen.is_protected |= records.iter().any(is_protected);
    seen.is_reserved |= may_be_reserved(records);
}

/// Carry over what an earlier read told about clients.
///
/// A client that had a reservation and isn't listed any more may still have it,
/// so it is looked up like one without a full reservation.
fn compare_with_seen(run: &Run<'_>, existing: &mut Existing) {
    for (mac, seen) in &run.seen.clients {
        if seen.is_protected {
            existing.protected.insert(mac.clone());
        }
        if (seen.is_protected || seen.is_reserved) && !existing.macs.contains(mac) {
            existing.unreserved.push(json!({ "mac": mac }));
        }
    }
}

/// Keep the networks of clients from being pruned that are protected, or have a
/// reservation that the list didn't tell.
///
/// The list and the lookup may each have a part of it, or differ, so all
/// networks that either names are kept if either shows a reason. A reason from
/// an earlier read holds until a record says that there is no reservation.
///
/// Without `look_up`, no network is pruned anyway. Then the list tells whether
/// to warn that a reservation stays.
pub(super) async fn spare_unreserved_clients(run: &mut Run<'_>, look_up: bool) -> Result<()> {
    let clients = ClientService::new(run.client);
    for listed in std::mem::take(&mut run.unreserved_clients) {
        let mac = mac_of(&listed).unwrap_or_default();
        let mut records =
            if look_up && !mac.is_empty() { clients.look_up(&mac).await? } else { Vec::new() };
        records.push(listed);
        note_client(run, mac.clone(), &records);
        let seen = &run.seen.clients[&mac];
        let is_released = || records.iter().any(|record| record["use_fixedip"] == false);
        let is_reserved = may_be_reserved(&records) || (seen.is_reserved && !is_released());
        let is_spared = seen.is_protected || is_reserved;
        if is_reserved {
            run.warn_kept(&DhcpReservation::new(&mac, ""), PARTLY_TOLD);
        }
        if is_spared {
            let named = records.iter().filter_map(known_network).collect();
            spare_networks_of(run, &mac, named);
        }
    }
    Ok(())
}

fn is_protected(client: &Value) -> bool {
    is_marked(client, "attr_no_delete")
}

/// Whether the records of a client show a reservation or a part of one. An
/// address alone is a part, unless a record says that it isn't in use.
fn may_be_reserved(records: &[Value]) -> bool {
    let is_denied = || records.iter().any(|record| record["use_fixedip"] == false);
    let has_address =
        || records.iter().any(|record| !record["fixed_ip"].is_null() && record["fixed_ip"] != "");
    records.iter().any(|record| is_marked(record, "use_fixedip")) || (!is_denied() && has_address())
}

/// Whether a field is there and not off. Any other value than a flag is taken as
/// on, because that changes less.
fn is_marked(record: &Value, field: &str) -> bool {
    !record[field].is_null() && record[field] != false
}

/// The reservations for an export.
///
/// Fails if the controller tells only a part of one. If the export left it out,
/// a later prune would release it.
pub(super) async fn exported_reservations(client: &UnifiClient) -> Result<Vec<DhcpReservation>> {
    let mut reservations = Vec::new();
    for listed in DhcpService::new(client).client_records().await? {
        let record = if has_reservation(&listed) {
            Some(listed)
        } else if may_be_reserved(std::slice::from_ref(&listed)) {
            completed_reservation(client, listed).await?
        } else {
            None
        };
        reservations.extend(record.map(serde_json::from_value::<DhcpReservation>).transpose()?);
    }
    Ok(reservations)
}

/// Look up what the list left out of a reservation. Returns none if there is no
/// reservation after all.
async fn completed_reservation(client: &UnifiClient, listed: Value) -> Result<Option<Value>> {
    let mac = listed["mac"].as_str().unwrap_or_default().to_string();
    let incomplete = |_: &str| {
        UnifiError::InvalidResponse(format!(
            "can't export the DHCP reservation of the client {mac:?}, because the controller \
             sends only a part of it or different ones"
        ))
    };
    if mac.is_empty() {
        return Err(incomplete("mac"));
    }
    let mut records = ClientService::new(client).look_up(&mac).await?;
    let mut completed = listed.clone();
    records.push(listed);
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

/// The MAC address of a client in its usual spelling.
fn mac_of(client: &Value) -> Option<String> {
    client["mac"].as_str().map(|mac| normal_mac(mac).unwrap_or_else(|| mac.to_lowercase()))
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
        let value = common_value(records, field).map_err(|field| {
            UnifiError::InvalidInput(format!(
                "the controller gives more than one {field} for the client {}, so a change to it \
                 couldn't be undone safely",
                desired.name()
            ))
        })?;
        // An undo couldn't send back what isn't of the usual kind.
        let is_usual = if field == "use_fixedip" { value.is_boolean() } else { value.is_string() };
        if !is_usual && !value.is_null() {
            return Err(UnifiError::InvalidResponse(format!(
                "the controller gives {value} as {field} of the client {}, so a change to it \
                 couldn't be undone safely",
                desired.name()
            )));
        }
        if is_usual {
            known[field] = value.clone();
        }
    }
    Ok(known)
}

/// What the records that have a field have in it, or null if none has it. Fails
/// with the name of the field if they differ.
fn common_value<'a>(
    records: &'a [Value],
    field: &'a str,
) -> std::result::Result<&'a Value, &'a str> {
    let mut values = records.iter().map(|record| &record[field]).filter(|it| !it.is_null());
    let value = values.next().unwrap_or(&Value::Null);
    if values.any(|other| other != value) { Err(field) } else { Ok(value) }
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
        let named = [&stored.network_id, &reservation.network_id].map(Clone::clone);
        let named = named.into_iter().flatten().filter(|id| !id.is_empty());
        spare_networks_of(run, &reservation.name(), named.collect());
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
