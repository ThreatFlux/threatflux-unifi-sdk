//! Declarative sync engine for UniFi configuration.

mod clients;
mod compare;
mod dns;
mod export;
mod firewall;
mod networks;
mod pairing;
mod records;
mod references;
mod rollback;
mod skipped;
mod spelling;
mod vpn;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use tracing::warn;

use crate::client::UnifiClient;
use crate::client::attempt::watch;
use crate::config::UnifiDeclarativeConfig;
use crate::error::{Result, UnifiError};
use crate::models::Network;
use crate::redact::without_secrets;
use crate::services::FirewallService;

use self::clients::{
    spare_unreserved_clients, sync_blocked_clients, sync_client_groups, sync_dhcp_reservations,
};
use self::dns::sync_dns;
pub use self::export::{export_config, export_with_warnings};
use self::firewall::sync_firewall;
use self::networks::sync_networks;
use self::pairing::Found;
use self::records::Record;
use self::rollback::{collect_references, undo, undo_payload};
use self::skipped::{IN_USE, UNKNOWN_NETWORK, deletable};
use self::vpn::{sync_site_vpns, sync_wireguard};

/// Sync action types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SyncAction {
    Create,
    Update,
    Delete,
    Block,
    Unblock,
    Noop,
}

/// Resource kinds supported by sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResourceKind {
    Network,
    FirewallGroup,
    FirewallRule,
    PortForward,
    TrafficRule,
    WireGuardServer,
    WireGuardPeer,
    SiteVpn,
    DhcpReservation,
    DnsRecord,
    /// The site's upstream DNS servers and DNS filtering.
    DnsSettings,
    ClientGroup,
    BlockedClient,
}

/// Change record produced by diff or apply.
#[derive(Debug, Clone)]
pub struct SyncChange {
    pub resource: ResourceKind,
    pub name: String,
    pub action: SyncAction,
    /// What tells the record from others that may have the same name, or which
    /// settings change. That is the ruleset of a firewall rule, for example, and
    /// the ID of a record that is on the controller. New records that nothing
    /// else tells apart have their place in the config.
    pub details: Option<String>,
}

impl SyncChange {
    /// The details in brackets, with a space before them.
    fn details_after_name(&self) -> String {
        self.details.as_ref().map(|details| format!(" ({details})")).unwrap_or_default()
    }
}

/// As in `Create FirewallRule: Block cameras (LAN_IN)`.
impl fmt::Display for SyncChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let details = self.details_after_name();
        write!(f, "{:?} {:?}: {}{details}", self.action, self.resource, self.name)
    }
}

/// Sync plan (diff output).
#[derive(Debug, Clone, Default)]
pub struct SyncPlan {
    pub changes: Vec<SyncChange>,
}

/// Sync options.
#[derive(Debug, Clone, Copy, Default)]
pub struct SyncOptions {
    pub dry_run: bool,
    pub prune: bool,
}

/// Rollback action for applied changes.
///
/// The payload of an `Upsert` can hold keys and passwords. `Debug` hides them.
#[derive(Clone)]
#[non_exhaustive]
pub enum RollbackAction {
    Delete {
        resource: ResourceKind,
        id: String,
    },
    /// Delete a new record that its ID alone doesn't identify: a `WireGuard`
    /// peer, or any record whose ID the controller didn't send. Without an ID,
    /// a peer is found by its server, key and name. For other records this
    /// fails, so that the rollback reports what it may leave behind. The
    /// payload holds only what identifies the record.
    DeleteCreated {
        resource: ResourceKind,
        payload: serde_json::Value,
    },
    Upsert {
        resource: ResourceKind,
        payload: serde_json::Value,
    },
    SetClientBlocked {
        mac: String,
        blocked: bool,
    },
}

impl fmt::Debug for RollbackAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, resource, payload) = match self {
            Self::Delete { resource, id } => {
                return f
                    .debug_struct("Delete")
                    .field("resource", resource)
                    .field("id", id)
                    .finish();
            }
            Self::SetClientBlocked { mac, blocked } => {
                return f
                    .debug_struct("SetClientBlocked")
                    .field("mac", mac)
                    .field("blocked", blocked)
                    .finish();
            }
            Self::DeleteCreated { resource, payload } => ("DeleteCreated", resource, payload),
            Self::Upsert { resource, payload } => ("Upsert", resource, payload),
        };
        let payload = payload.as_object().map(without_secrets);
        f.debug_struct(name).field("resource", resource).field("payload", &payload).finish()
    }
}

/// Sync report containing changes and rollback info.
///
/// After an apply, `changes` holds only what the controller confirmed.
/// `rollback` also covers a change whose reply couldn't be read, because the
/// controller may have made it.
///
/// `warnings` has a line for each record that a prune leaves in place although
/// its section of the config doesn't have it, with the reason. If there is one,
/// the site still differs from the config, even without any changes.
///
/// `uncertain` is the change that an apply failed at, if the controller may have
/// made it all the same: it was sent, and its reply couldn't be read, never came
/// or was a server error such as 502. Look at that record on the controller
/// before the next apply.
#[derive(Debug, Default)]
pub struct SyncReport {
    pub changes: Vec<SyncChange>,
    pub rollback: Vec<RollbackAction>,
    pub warnings: Vec<String>,
    pub uncertain: Option<SyncChange>,
}

impl SyncReport {
    const fn is_empty(&self) -> bool {
        self.changes.is_empty()
            && self.rollback.is_empty()
            && self.warnings.is_empty()
            && self.uncertain.is_none()
    }

    /// Roll back applied changes (best-effort).
    ///
    /// A step that fails does not stop the others. The first error is returned.
    /// A record that was deleted gets a new ID, which replaces the old one in
    /// the records restored after it.
    pub async fn rollback(&self, client: &UnifiClient) -> Result<()> {
        let mut result = Ok(());
        let mut new_ids = HashMap::new();
        for action in self.rollback.iter().rev() {
            if let Err(error) = undo(client, action, &mut new_ids).await {
                warn!("Could not undo a change: {error}");
                result = result.and(Err(error));
            }
        }
        result
    }
}

/// Compute a diff plan without applying changes.
pub async fn diff(client: &UnifiClient, config: &UnifiDeclarativeConfig) -> Result<SyncPlan> {
    let mut report = SyncReport::default();
    let plan = SyncOptions { dry_run: true, prune: false };
    apply_all(client, config, plan, &mut report, &mut Seen::default()).await?;
    Ok(SyncPlan { changes: report.changes })
}

/// Apply configuration changes.
///
/// If a change fails, the changes made before it stay in place and this
/// returns only the error. Use [`apply_into`] to be able to undo them.
pub async fn apply(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
) -> Result<SyncReport> {
    let mut report = SyncReport::default();
    apply_into(client, config, options, &mut report).await?;
    Ok(report)
}

/// Apply configuration changes, recording them in `report` as they are made.
///
/// If this fails, `report` still holds what was changed and how to undo it. The
/// change that failed is not in it, except after an
/// [`UnreadableReply`](UnifiError::UnreadableReply): then the last entry of
/// `rollback` undoes it. If the request got no reply, for example because
/// of a timeout, the controller may have made the change all the same. In both
/// cases it is in `uncertain`. In a dry run, `changes` are only planned.
///
/// Every section is planned first, so a section that can't be read or is
/// invalid fails before anything is written.
///
/// `report` has to be empty, so each call takes a new [`SyncReport`], also after
/// a dry run or a failed call. One that has something in it is refused with
/// [`InvalidInput`](UnifiError::InvalidInput) and left as it is, before any
/// request. Keep the report of a failed call to roll it back.
pub async fn apply_into(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    if !report.is_empty() {
        return Err(UnifiError::InvalidInput(
            "the report already has entries of another sync; use a new one".to_string(),
        ));
    }
    let mut seen = Seen::default();
    if !options.dry_run {
        let plan = SyncOptions { dry_run: true, ..options };
        apply_all(client, config, plan, &mut SyncReport::default(), &mut seen).await?;
    }
    apply_all(client, config, options, report, &mut seen).await
}

async fn apply_all(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
    seen: &mut Seen,
) -> Result<()> {
    if !config.firewall.all_rules().is_empty() {
        // Before anything is written: these rules would not take effect.
        FirewallService::new(client).require_legacy_firewall().await?;
    }
    let run = &mut Run {
        client,
        config,
        options,
        report,
        in_use: seen.in_use.clone(),
        seen,
        has_unknown_network: false,
        unreserved_clients: Vec::new(),
    };
    let (mut networks, old_networks) = sync_networks(run).await?;
    // VPNs are networks too, so rules can refer to them.
    let old_site_vpns = sync_site_vpns(run, &mut networks).await?;
    sync_wireguard(run, &mut networks).await?;
    let old_groups = sync_firewall(run, &networks).await?;
    // The networks of clients are left out, because a client may move.
    run.seen.in_use.clone_from(&run.in_use);
    sync_dhcp_reservations(run, &networks).await?;
    sync_dns(run).await?;
    sync_client_groups(run).await?;
    sync_blocked_clients(run).await?;
    // Last, because records changed above may have referred to them.
    let look_up = run.may_prune_unused(&old_networks);
    spare_unreserved_clients(run, look_up).await?;
    run.prune_unused(old_groups).await?;
    run.prune_unused(old_site_vpns).await?;
    run.prune_networks(old_networks).await
}

/// What was read so far, in the plan or the sync itself, because a later read
/// may have only a part of it.
#[derive(Default)]
struct Seen {
    /// IDs that records other than clients refer to.
    in_use: HashSet<String>,
    /// What any read told about a client, by MAC address.
    clients: HashMap<String, SeenClient>,
    /// The WireGuard peers that any list so far had, because one may lag behind
    /// another. A new peer whose ID is unknown is told from them by not being
    /// in here. An empty ID stands for a peer that was listed without one.
    peer_ids: BTreeSet<String>,
}

#[derive(Default)]
struct SeenClient {
    networks: HashSet<String>,
    has_name: bool,
    is_protected: bool,
    /// Whether it had a reservation or a part of one.
    is_reserved: bool,
}

/// One pass over all sections, which plans the changes or makes them.
struct Run<'a> {
    client: &'a UnifiClient,
    config: &'a UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &'a mut SyncReport,
    seen: &'a mut Seen,
    /// IDs that records refer to which a prune leaves alone.
    in_use: HashSet<String>,
    /// Whether a client keeps its network without the controller saying which
    /// one that is. It could be any, so none is pruned.
    has_unknown_network: bool,
    /// The clients that have no full reservation in the list and aren't in the
    /// config. A lookup of one may tell more, but takes a request for each, so
    /// this is left until a network may be pruned.
    unreserved_clients: Vec<serde_json::Value>,
}

impl Run<'_> {
    /// Keep only the records that a prune may delete, and note what the others
    /// refer to.
    fn spare<T: Record>(
        &mut self,
        records: &mut Vec<T>,
        may_delete: impl Fn(&T) -> bool,
    ) -> Result<()> {
        for record in self.take_kept(records, may_delete) {
            collect_references(record.to_stored()?, &mut self.in_use);
        }
        Ok(())
    }

    /// Picks the records that this sync deletes if the config doesn't have them.
    fn deletes<T: Record, F: Fn(&T) -> bool>(
        &self,
        is_managed: F,
    ) -> impl Fn(&T) -> bool + use<T, F> {
        let prune = self.options.prune;
        move |record| prune && is_managed(record) && deletable(record)
    }

    /// Whether [`Self::prune_unused`] may find one to delete.
    fn may_prune_unused<T: Record>(&self, records: &[T]) -> bool {
        let is_unused = |id: String| !self.in_use.contains(&id);
        self.options.prune && records.iter().filter_map(Record::id).any(is_unused)
    }

    /// Prune records that others can refer to, except those still in use.
    async fn prune_unused<T: Record>(&mut self, mut records: Vec<T>) -> Result<()> {
        let is_used = |record: &mut T| record.id().is_some_and(|id| self.in_use.contains(&id));
        let used: Vec<_> = records.extract_if(.., is_used).collect();
        for record in &used {
            self.warn_kept(record, IN_USE);
        }
        self.prune(records).await
    }

    async fn prune_networks(&mut self, records: Vec<Network>) -> Result<()> {
        if self.has_unknown_network && self.may_prune_unused(&records) {
            for network in &records {
                self.warn_kept(network, UNKNOWN_NETWORK);
            }
            return Ok(());
        }
        self.prune_unused(records).await
    }

    /// Plan the updates and new records of a section, or make them. Returns the
    /// ID and name of each new record. One that is only planned has no ID.
    ///
    /// Notes what the records refer to, because they may keep a reference that
    /// the config doesn't mention.
    async fn write<C: Sync, T: Record>(
        &mut self,
        models: &[(C, T)],
        found: Vec<Found<T>>,
    ) -> Result<Vec<(Option<String>, String)>> {
        let mut created = Vec::new();
        for (index, ((_, desired), found)) in models.iter().zip(found).enumerate() {
            let kept = match &found {
                Found::Unchanged(current) => current,
                Found::Changed { update, .. } => update,
                Found::Missing => desired,
            };
            collect_references(kept.to_stored()?, &mut self.in_use);
            match found {
                Found::Unchanged(_) => {}
                Found::Changed { current, update } => self.update(&current, &update).await?,
                Found::Missing => {
                    created.extend(self.create(desired, place(models, index)).await?);
                }
            }
        }
        Ok(created)
    }

    /// Plan the deletion of records that the config doesn't have, or delete
    /// them. Does nothing without the prune option, and never touches a record
    /// that is not [`deletable`].
    async fn prune<T: Record>(&mut self, mut records: Vec<T>) -> Result<()> {
        if !self.options.prune {
            return Ok(());
        }
        self.take_kept(&mut records, |record| deletable(record) && record.id().is_some());
        for current in records {
            if let Some(id) = current.id() {
                let undo =
                    RollbackAction::Upsert { resource: T::KIND, payload: current.to_stored()? };
                let change = record_change(SyncAction::Delete, &current);
                self.make(change, undo, current.prune(self.client, &id)).await?;
            }
        }
        Ok(())
    }

    /// Plan an update, or make it.
    async fn update<T: Record>(&mut self, current: &T, update: &T) -> Result<()> {
        let id = record_id(current)?;
        let undo = RollbackAction::Upsert {
            resource: T::KIND,
            payload: undo_payload(current.to_stored()?, update.to_stored()?),
        };
        let change = record_change(SyncAction::Update, update);
        self.make(change, undo, update.update(self.client, &id)).await.map(drop)
    }

    /// Plan a change, or make it and record it once it succeeded. Returns what
    /// the write did, which is nothing if it is only planned.
    async fn make<R: Send>(
        &mut self,
        change: SyncChange,
        undo: RollbackAction,
        write: impl Future<Output = Result<R>> + Send,
    ) -> Result<Option<R>> {
        let mut written = None;
        if !self.options.dry_run {
            let (result, may_have_changed) = watch(write).await;
            if may_be_made(&result) {
                self.report.rollback.push(undo);
            }
            if may_have_changed && result.is_err() {
                self.report.uncertain = Some(change.clone());
            }
            written = Some(result?);
        }
        self.report.changes.push(change);
        Ok(written)
    }

    /// Plan a new record, or create it. Returns its ID and name, for others to
    /// refer to. One that is only planned has no ID.
    async fn create<T: Record>(
        &mut self,
        desired: &T,
        place: Option<String>,
    ) -> Result<Option<(Option<String>, String)>> {
        desired.check_new()?;
        let details = join_details([desired.details(), place]);
        let change = SyncChange { details, ..change(T::KIND, SyncAction::Create, desired.name()) };
        let created = if self.options.dry_run {
            None
        } else {
            let write = desired.create_beside(self.client, &mut self.seen.peer_ids);
            let (result, may_have_changed) = watch(write).await;
            if may_be_made(&result) {
                let id = result.as_ref().ok().cloned().flatten();
                self.report.rollback.push(desired.undo_create(id.clone(), &self.seen.peer_ids));
                self.seen.peer_ids.extend(id.filter(|_| T::KIND == ResourceKind::WireGuardPeer));
            }
            if may_have_changed && result.is_err() {
                self.report.uncertain = Some(change.clone());
            }
            result?
        };
        self.report.changes.push(change);
        let known = created.is_some() || self.options.dry_run;
        Ok(known.then(|| (created, desired.name())))
    }
}

/// Whether the controller made a change, or accepted it with a reply that
/// doesn't tell. An unreadable reply to a read before the change is neither.
const fn may_be_made<R>(result: &Result<R>) -> bool {
    matches!(result, Ok(_) | Err(UnifiError::UnreadableReply(_)))
}

const fn change(resource: ResourceKind, action: SyncAction, name: String) -> SyncChange {
    SyncChange { resource, name, action, details: None }
}

/// A change to a record that is on the controller, with its ID.
fn record_change<T: Record>(action: SyncAction, record: &T) -> SyncChange {
    let name = record.name();
    let id = record.id().filter(|id| *id != name).map(|id| format!("ID {id}"));
    SyncChange { details: join_details([record.details(), id]), ..change(T::KIND, action, name) }
}

fn join_details(details: [Option<String>; 2]) -> Option<String> {
    details.into_iter().flatten().reduce(|all, next| format!("{all}, {next}"))
}

/// Where a record is in the config among those that read the same in a report,
/// or `None` if no other one does.
fn place<C, T: Record>(models: &[(C, T)], index: usize) -> Option<String> {
    let text = |(_, record): &(C, T)| (record.name(), record.details());
    let wanted = text(&models[index]);
    let same: Vec<_> = (0..models.len()).filter(|at| text(&models[*at]) == wanted).collect();
    let place = same.iter().position(|at| *at == index)? + 1;
    (same.len() > 1).then(|| format!("{place} of {} in the config", same.len()))
}

/// The ID that a write needs.
fn record_id<T: Record>(record: &T) -> Result<String> {
    record.id().ok_or_else(|| {
        let name = record.name();
        UnifiError::InvalidResponse(format!("the controller sent {name:?} without an ID"))
    })
}

/// Read a list that not every controller has. One that is missing is empty if
/// the config wants nothing in it.
fn list_if_wanted<T>(records: Result<Vec<T>>, wanted: bool) -> Result<Vec<T>> {
    match records {
        Err(UnifiError::NotFound(_)) if !wanted => Ok(Vec::new()),
        records => records,
    }
}
