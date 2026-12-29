//! Declarative sync engine for UniFi configuration.

mod compare;
mod export;
mod rollback;

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use serde_json::{Map, Value, json};
use tracing::warn;

use crate::client::UnifiClient;
use crate::config::convert::{DHCP_DNS_FIELDS, checked_mac, normal_mac};
use crate::config::schema::{
    ClientGroupConfig, ClientsConfig, DnsConfig, DnsRecordConfig, FirewallGroupConfig,
    FirewallRuleConfig, NetworkConfig, PortForwardConfig, TrafficRuleConfig,
    UnifiDeclarativeConfig, WireGuardConfig,
};
use crate::error::{Result, UnifiError};
use crate::models::traffic::TrafficSchedule;
use crate::models::vpn::VpnRecord;
use crate::models::{
    ClientGroup, DnsRecord, FirewallGroup, FirewallRule, Network, PortForward, TrafficRule,
};
use crate::services::firewall::current_rule_index;
use crate::services::{
    ClientService, DhcpService, DnsService, FirewallService, NetworkService, PortForwardService,
    TrafficService, VpnService,
};
use crate::types::{FirewallRuleset, NetworkPurpose, OpenEnum};

use self::compare::{Desired, Found, match_records};
use self::export::{describes_port_forward, describes_rule, describes_traffic_rule};
pub use self::export::{export_config, export_with_warnings};
use self::rollback::{is_missing, undo, undo_payload};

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
    pub details: Option<String>,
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
#[derive(Debug, Clone)]
pub enum RollbackAction {
    Delete { resource: ResourceKind, id: String },
    Upsert { resource: ResourceKind, payload: serde_json::Value },
    SetClientBlocked { mac: String, blocked: bool },
}

/// Sync report containing changes and rollback info.
///
/// After an apply, both lists hold only changes that the controller confirmed.
#[derive(Debug, Default)]
pub struct SyncReport {
    pub changes: Vec<SyncChange>,
    pub rollback: Vec<RollbackAction>,
}

impl SyncReport {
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

    /// Plan an update, or make it and record it once it succeeded.
    async fn update<T: Serialize + Sync, R: Send>(
        &mut self,
        options: SyncOptions,
        change: SyncChange,
        (current, update): (&T, &T),
        write: impl Future<Output = Result<R>> + Send,
    ) -> Result<()> {
        let payload = undo_payload(current, update)?;
        let undo = RollbackAction::Upsert { resource: change.resource, payload };
        self.make(options, change, undo, write).await
    }

    /// Plan a deletion, or make it and record it once it succeeded.
    async fn delete<T: Serialize + Sync>(
        &mut self,
        options: SyncOptions,
        change: SyncChange,
        current: &T,
        write: impl Future<Output = Result<()>> + Send,
    ) -> Result<()> {
        let payload = serde_json::to_value(current)?;
        let undo = RollbackAction::Upsert { resource: change.resource, payload };
        self.make(options, change, undo, write).await
    }

    async fn make<R: Send>(
        &mut self,
        options: SyncOptions,
        change: SyncChange,
        undo: RollbackAction,
        write: impl Future<Output = Result<R>> + Send,
    ) -> Result<()> {
        if !options.dry_run {
            write.await?;
            self.rollback.push(undo);
        }
        self.changes.push(change);
        Ok(())
    }

    /// Plan a new record, or create it and return its ID.
    async fn create(
        &mut self,
        options: SyncOptions,
        change: SyncChange,
        write: impl Future<Output = Result<Option<String>>> + Send,
    ) -> Result<Option<String>> {
        let mut created = None;
        if !options.dry_run {
            created = write.await?;
            if let Some(id) = created.clone() {
                self.rollback.push(RollbackAction::Delete { resource: change.resource, id });
            }
        }
        self.changes.push(change);
        Ok(created)
    }
}

fn change(resource: ResourceKind, action: SyncAction, name: &str) -> SyncChange {
    SyncChange { resource, name: name.to_string(), action, details: None }
}

/// The ID that a write needs.
fn record_id<'a>(id: Option<&'a String>, name: &str) -> Result<&'a str> {
    id.map(String::as_str).ok_or_else(|| {
        UnifiError::InvalidResponse(format!("the controller sent {name:?} without an ID"))
    })
}

/// Compute a diff plan without applying changes.
pub async fn diff(client: &UnifiClient, config: &UnifiDeclarativeConfig) -> Result<SyncPlan> {
    let mut report = SyncReport::default();
    apply_all(client, config, SyncOptions { dry_run: true, prune: false }, &mut report).await?;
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
/// change that failed is not in it. If that request got no reply, for example
/// because of a timeout, the controller may have made the change all the same.
///
/// Every section is planned first, so a section that can't be read or is
/// invalid fails before anything is written.
pub async fn apply_into(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    if !options.dry_run {
        let plan = SyncOptions { dry_run: true, ..options };
        apply_all(client, config, plan, &mut SyncReport::default()).await?;
    }
    apply_all(client, config, options, report).await
}

async fn apply_all(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    if !config.firewall.all_rules().is_empty() {
        // Before anything is written: these rules would not take effect.
        FirewallService::new(client).require_legacy_firewall().await?;
    }
    let (networks, old_networks) = sync_networks(client, config, options, report).await?;
    let (firewall_groups, old_groups) =
        sync_firewall_groups(client, config, options, report).await?;
    sync_firewall_rules(client, config, options, report, &networks, &firewall_groups).await?;
    sync_port_forwards(client, config, options, report).await?;
    sync_traffic_rules(client, config, options, report, &networks).await?;
    sync_vpn(client, config, options, report).await?;
    sync_dhcp_reservations(client, config, options, report, &networks).await?;
    sync_dns(client, config, options, report).await?;
    sync_client_groups(client, config, options, report).await?;
    sync_blocked_clients(client, config.clients.as_ref(), options, report).await?;
    // Last, because records changed above may have referred to them.
    prune_firewall_groups(client, old_groups, options, report).await?;
    prune_networks(client, old_networks, options, report).await?;
    Ok(())
}

/// Networks or firewall groups, which other records refer to by name or ID.
struct References {
    kind: &'static str,
    /// ID and name of each record. One that a plan only creates has no ID.
    records: Vec<(Option<String>, String)>,
}

impl References {
    fn to_networks(networks: &[Network]) -> Self {
        let records = networks.iter().map(|network| (network.id.clone(), network.name.clone()));
        Self { kind: "network", records: records.filter(|(id, _)| id.is_some()).collect() }
    }

    fn to_groups(groups: &[FirewallGroup]) -> Self {
        let records = groups.iter().map(|group| (group.id.clone(), group.name.clone()));
        Self { kind: "firewall group", records: records.filter(|(id, _)| id.is_some()).collect() }
    }

    fn add(&mut self, id: Option<String>, name: &str) {
        self.records.push((id, name.to_string()));
    }

    /// Leave out records that are about to be deleted.
    fn remove<'a>(&mut self, ids: impl Iterator<Item = &'a Option<String>>) {
        let ids: HashSet<_> = ids.collect();
        self.records.retain(|(id, _)| !ids.contains(id));
    }

    /// The ID for a name or an ID.
    ///
    /// Fails on a name that does not exist, instead of leaving the condition
    /// out, which would make a rule apply to everything, and on one that more
    /// than one record has.
    fn id_of(&self, owner: &str, reference: &str) -> Result<String> {
        if self.records.iter().any(|(id, _)| id.as_deref() == Some(reference)) {
            return Ok(reference.to_string());
        }
        let kind = self.kind;
        let mut named = self.records.iter().filter(|(_, name)| name == reference);
        match (named.next(), named.next()) {
            (Some((id, name)), None) => Ok(id.as_ref().unwrap_or(name).clone()),
            (None, _) => Err(UnifiError::InvalidInput(format!(
                "{owner} refers to {kind} {reference:?}, which does not exist or would be deleted"
            ))),
            _ => Err(UnifiError::InvalidInput(format!(
                "{owner} refers to {kind} {reference:?}, but more than one record has that name; \
                 use the ID instead"
            ))),
        }
    }

    /// The IDs for some names or IDs.
    fn ids_of<'a>(
        &self,
        owner: &str,
        references: impl Iterator<Item = &'a String>,
    ) -> Result<HashMap<String, String>> {
        references.map(|reference| Ok((reference.clone(), self.id_of(owner, reference)?))).collect()
    }

    /// The name for an ID, or the ID itself if the name would be ambiguous or
    /// the record is unknown.
    fn name_of(&self, id: &str) -> String {
        let mut names = self.records.iter().filter(|(other, _)| other.as_deref() == Some(id));
        match names.next() {
            Some((_, name)) if self.id_of("", name).is_ok_and(|found| found == id) => name.clone(),
            _ => id.to_string(),
        }
    }
}

/// Read a list that not every controller has. One that is missing is empty if
/// the config wants nothing in it.
fn list_if_wanted<T>(records: Result<Vec<T>>, wanted: bool) -> Result<Vec<T>> {
    match records {
        Err(UnifiError::NotFound(_)) if !wanted => Ok(Vec::new()),
        records => records,
    }
}

/// Whether a prune may delete a record. The controller marks those that it
/// needs itself.
fn deletable<T: Serialize>(record: &T) -> bool {
    let record = serde_json::to_value(record).unwrap_or_default();
    record["attr_no_delete"] != true && record["extra"]["attr_no_delete"] != true
}

/// Whether a network is a LAN, the only kind that sync deletes. VPN and WAN
/// records are stored in the same collection.
const fn is_local_network(purpose: NetworkPurpose) -> bool {
    matches!(purpose, NetworkPurpose::Corporate | NetworkPurpose::Guest | NetworkPurpose::VlanOnly)
}

/// The DNS servers that DHCP hands out, or none if it names the gateway.
fn dhcp_dns(network: &Network) -> Vec<String> {
    if !network.dhcp_dns_enabled {
        return Vec::new();
    }
    let others = DHCP_DNS_FIELDS.iter().filter_map(|field| network.extra.get(*field)?.as_str());
    [&network.dhcp_dns_1, &network.dhcp_dns_2]
        .into_iter()
        .filter_map(Option::as_deref)
        .chain(others)
        .filter(|server| !server.is_empty())
        .map(str::to_string)
        .collect()
}

/// The fields of an existing network that the config sets. The model fills the
/// rest with defaults meant for a new network.
fn desired_network(config: &NetworkConfig, model: &Network, current: &Network) -> Result<Desired> {
    let mut defaults = vec![
        "enabled",
        "is_nat",
        "dhcp_relay_enabled",
        "auto_scale_enabled",
        "dhcpd_gateway_enabled",
    ];
    if config.networkgroup.is_none() {
        defaults.push("networkgroup");
    }
    if config.dhcp.is_none() {
        defaults.extend(["dhcpd_enabled", "dhcpd_leasetime"]);
    }
    if config.dhcp.as_ref().is_none_or(|dhcp| dhcp.dns.is_none()) {
        defaults.push("dhcpd_dns_enabled");
    }
    defaults.retain(|field| !config.extra.contains_key(*field));
    let desired = Desired::new(model)?.without(&defaults);
    if config.dhcp.as_ref().is_none_or(|dhcp| dhcp.dns.is_none()) {
        Ok(desired)
    } else if dhcp_dns(model) == dhcp_dns(current) {
        // The same servers may be stored in other fields.
        Ok(desired.without(&DHCP_DNS_FIELDS).without(&["dhcpd_dns_enabled"]))
    } else {
        Ok(desired.clearing(&DHCP_DNS_FIELDS))
    }
}

/// The network that a config describes, if it belongs in the networks section.
fn network_model(config: &NetworkConfig) -> Result<Network> {
    let network = config.to_model()?;
    if is_local_network(network.purpose) || network.purpose == NetworkPurpose::Wan {
        return Ok(network);
    }
    Err(UnifiError::InvalidInput(format!(
        "network {:?} has the purpose {}, which belongs in the vpn section",
        config.name, network.purpose
    )))
}

async fn sync_networks(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<(References, Vec<Network>)> {
    let service = NetworkService::new(client);
    let mut existing = service.list().await?;
    let mut references = References::to_networks(&existing);
    // VPN records may have the name of a LAN.
    existing.retain(|network| {
        is_local_network(network.purpose) || network.purpose == NetworkPurpose::Wan
    });
    let models = config
        .networks
        .iter()
        .map(|network| Ok((network, network_model(network)?)))
        .collect::<Result<Vec<_>>>()?;
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            let is_wan = |network: &Network| network.purpose == NetworkPurpose::Wan;
            u8::from(desired.name == current.name && is_wan(desired) == is_wan(current))
        },
        |(config, desired), current| desired_network(config, desired, current)?.update(current),
    )?;

    for ((_, desired), found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::Network, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(options, change, (&current, &update), service.update(id, &update))
                    .await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::Network, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create(desired).await?.id) };
                let id = report.create(options, change, create).await?;
                if id.is_some() || options.dry_run {
                    references.add(id, &desired.name);
                }
            }
        }
    }

    rest.retain(|network| options.prune && is_local_network(network.purpose) && deletable(network));
    references.remove(rest.iter().map(|network| &network.id));
    Ok((references, rest))
}

async fn prune_networks(
    client: &UnifiClient,
    networks: Vec<Network>,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let service = NetworkService::new(client);
    for current in networks {
        if let Some(id) = &current.id {
            let change = change(ResourceKind::Network, SyncAction::Delete, &current.name);
            report.delete(options, change, &current, service.delete(id)).await?;
        }
    }
    Ok(())
}

async fn sync_firewall_groups(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<(References, Vec<FirewallGroup>)> {
    let service = FirewallService::new(client);
    let existing = service.list_groups().await?;
    let mut references = References::to_groups(&existing);
    let models: Vec<FirewallGroup> =
        config.firewall_groups.iter().map(FirewallGroupConfig::to_model).collect();
    let (found, mut rest) = match_records(
        &models,
        existing,
        |desired, current| u8::from(desired.name == current.name),
        |desired, current| Desired::new(desired)?.update(current),
    )?;

    for (desired, found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::FirewallGroup, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                let write = service.update_group(id, &update);
                report.update(options, change, (&current, &update), write).await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::FirewallGroup, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create_group(desired).await?.id) };
                let id = report.create(options, change, create).await?;
                if id.is_some() || options.dry_run {
                    references.add(id, &desired.name);
                }
            }
        }
    }

    rest.retain(|group| options.prune && group.group_type.is_known() && deletable(group));
    references.remove(rest.iter().map(|group| &group.id));
    Ok((references, rest))
}

async fn prune_firewall_groups(
    client: &UnifiClient,
    groups: Vec<FirewallGroup>,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let service = FirewallService::new(client);
    for current in groups {
        if let Some(id) = &current.id {
            let change = change(ResourceKind::FirewallGroup, SyncAction::Delete, &current.name);
            report.delete(options, change, &current, service.delete_group(id)).await?;
        }
    }
    Ok(())
}

/// Rank a record with the right name. One that a config can describe is the
/// better match, because an export leaves out the others.
const fn closeness(same_name: bool, describable: bool) -> u8 {
    match (same_name, describable) {
        (false, _) => 0,
        (true, false) => 1,
        (true, true) => 2,
    }
}

/// Rulesets that a config file has a list for.
const CONFIG_RULESETS: [FirewallRuleset; 10] = [
    FirewallRuleset::WanIn,
    FirewallRuleset::WanOut,
    FirewallRuleset::WanLocal,
    FirewallRuleset::LanIn,
    FirewallRuleset::LanOut,
    FirewallRuleset::LanLocal,
    FirewallRuleset::GuestIn,
    FirewallRuleset::GuestOut,
    FirewallRuleset::GuestLocal,
    FirewallRuleset::InterVlan,
];

fn desired_rule(
    config: &FirewallRuleConfig,
    mut model: FirewallRule,
    current: &FirewallRule,
) -> Result<Desired> {
    // The same rule has an index ten times as high on current controllers.
    if let Some(index) = current_rule_index(model.rule_index)
        && current.rule_index >= 20_000
    {
        model.rule_index = index;
    }
    // The same network with another type stands for its gateway address only,
    // which is less than what NETv4 would match.
    let mut unmanaged = Vec::new();
    if model.src_networkconf_id == current.src_networkconf_id {
        unmanaged.push("src_networkconf_type");
    }
    if model.dst_networkconf_id == current.dst_networkconf_id {
        unmanaged.push("dst_networkconf_type");
    }
    if config.rule_index.is_none() {
        unmanaged.push("rule_index");
    }
    Ok(Desired::new(&model)?.without(&unmanaged).clearing(&[
        "src_address",
        "src_networkconf_id",
        "src_firewallgroup_ids",
        "src_mac_address",
        "src_port",
        "dst_address",
        "dst_networkconf_id",
        "dst_firewallgroup_ids",
        "dst_port",
    ]))
}

async fn sync_firewall_rules(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
    networks: &References,
    groups: &References,
) -> Result<()> {
    let desired_rules = config.firewall.all_rules();
    if desired_rules.is_empty() && !options.prune {
        return Ok(());
    }
    let service = FirewallService::new(client);
    let existing = match service.list_rules().await {
        Ok(rules) => rules,
        // A zone-based site has no legacy rules to prune.
        Err(UnifiError::NotSupported(_)) if desired_rules.is_empty() => return Ok(()),
        Err(error) => return Err(error),
    };
    // A config can't hold rules of other rulesets, so they are left alone.
    let existing = existing
        .into_iter()
        .filter(|rule| CONFIG_RULESETS.contains(&rule.ruleset))
        .collect::<Vec<_>>();
    let mut models = Vec::new();
    for (ruleset, rule) in desired_rules {
        let owner = format!("firewall rule {:?}", rule.name);
        let networks = networks.ids_of(&owner, rule.src_network.iter().chain(&rule.dst_network))?;
        let rule_groups = rule.src_firewallgroup.iter().chain(&rule.dst_firewallgroup);
        let groups = groups.ids_of(&owner, rule_groups)?;
        models.push((rule, rule.to_model(ruleset, &networks, &groups)?));
    }
    let (found, rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            let same = desired.name == current.name && desired.ruleset == current.ruleset;
            closeness(same, describes_rule(current))
        },
        |(config, desired), current| {
            desired_rule(config, desired.clone(), current)?.update(current)
        },
    )?;
    let change = |action, rule: &FirewallRule| SyncChange {
        details: Some(rule.ruleset.to_string()),
        ..change(ResourceKind::FirewallRule, action, &rule.name)
    };

    for ((_, desired), found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(SyncAction::Update, desired);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(
                        options,
                        change,
                        (&current, &update),
                        service.update_legacy_rule(id, &update),
                    )
                    .await?;
            }
            Found::Missing => {
                let change = change(SyncAction::Create, desired);
                let create = async { Ok(service.create_legacy_rule(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    if options.prune {
        for current in rest.into_iter().filter(|rule| describes_rule(rule) && deletable(rule)) {
            if let Some(id) = &current.id {
                let change = change(SyncAction::Delete, &current);
                report.delete(options, change, &current, service.delete_rule(id)).await?;
            }
        }
    }

    Ok(())
}

async fn sync_port_forwards(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    if config.port_forward.is_empty() && !options.prune {
        return Ok(());
    }
    let service = PortForwardService::new(client);
    let existing = service.list().await?;
    let models = config
        .port_forward
        .iter()
        .map(|forward| Ok((forward, forward.to_model()?)))
        .collect::<Result<Vec<(&PortForwardConfig, PortForward)>>>()?;
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            closeness(desired.name == current.name, describes_port_forward(current))
        },
        |(config, desired), current| {
            let unmanaged: &[&str] =
                if config.pfwd_interface.is_none() { &["pfwd_interface"] } else { &[] };
            Desired::new(desired)?.without(unmanaged).update(current)
        },
    )?;

    for ((_, desired), found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::PortForward, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(options, change, (&current, &update), service.update(id, &update))
                    .await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::PortForward, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    rest.retain(|forward| describes_port_forward(forward) && deletable(forward));
    if options.prune {
        for current in rest {
            if let Some(id) = &current.id {
                let change = change(ResourceKind::PortForward, SyncAction::Delete, &current.name);
                report.delete(options, change, &current, service.delete(id)).await?;
            }
        }
    }

    Ok(())
}

async fn sync_traffic_rules(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
    networks: &References,
) -> Result<()> {
    if config.traffic_rules.is_empty() && !options.prune {
        return Ok(());
    }
    let service = TrafficService::new(client);
    let existing = list_if_wanted(service.list().await, !config.traffic_rules.is_empty())?;
    let models = config
        .traffic_rules
        .iter()
        .map(|rule| Ok((rule, traffic_rule_model(rule, networks)?)))
        .collect::<Result<Vec<_>>>()?;
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            let same = desired.description == current.description;
            closeness(same, describes_traffic_rule(current))
        },
        |(config, desired), current| {
            // Without a schedule, a rule applies at all times.
            let unmanaged: &[&str] = if config.schedule.is_none() && current.schedule.is_none() {
                &["schedule"]
            } else {
                &[]
            };
            Desired::new(desired)?.without(unmanaged).update(current)
        },
    )?;

    for ((_, desired), found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { mut current, update } => {
                if update.schedule.is_some() {
                    // So that an undo takes the new schedule back.
                    current.schedule.get_or_insert_with(TrafficSchedule::always);
                }
                let change =
                    change(ResourceKind::TrafficRule, SyncAction::Update, &desired.description);
                let id = record_id(current.id.as_ref(), &desired.description)?;
                report
                    .update(options, change, (&current, &update), service.update(id, &update))
                    .await?;
            }
            Found::Missing => {
                let change =
                    change(ResourceKind::TrafficRule, SyncAction::Create, &desired.description);
                let create = async { Ok(service.create(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    // Leave rules alone that a config can't hold.
    rest.retain(|rule| describes_traffic_rule(rule) && deletable(rule));
    if options.prune {
        for current in rest {
            if let Some(id) = &current.id {
                let change =
                    change(ResourceKind::TrafficRule, SyncAction::Delete, &current.description);
                report.delete(options, change, &current, service.delete(id)).await?;
            }
        }
    }

    Ok(())
}

fn traffic_rule_model(config: &TrafficRuleConfig, networks: &References) -> Result<TrafficRule> {
    let mut rule = config.to_model()?;
    let owner = format!("traffic rule {:?}", config.description);
    for network in rule.target_devices.iter_mut().filter_map(|target| target.network_id.as_mut()) {
        *network = networks.id_of(&owner, network)?;
    }
    Ok(rule)
}

/// Compare VPN records as the controller stores them.
fn updated_vpn<T: VpnRecord>(desired: &T, current: &T, unmanaged: &[&str]) -> Result<Option<T>> {
    Desired::new(&desired.to_record()?)?
        .without(unmanaged)
        .update(&current.to_record()?)?
        .map(T::from_record)
        .transpose()
}

async fn sync_vpn(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let Some(vpn_config) = &config.vpn else {
        return Ok(());
    };
    let service = VpnService::new(client);

    if let Some(wireguard) = &vpn_config.wireguard {
        sync_wireguard(client, wireguard, options, report).await?;
    }

    if vpn_config.site_to_site.is_empty() && !options.prune {
        return Ok(());
    }
    let existing = service.list_site_vpns().await?;
    let mut models = Vec::new();
    for vpn in &vpn_config.site_to_site {
        let model = vpn.to_model();
        // Reject what the controller can't store before anything is written.
        model.to_record()?;
        models.push((vpn, model));
    }
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| u8::from(desired.name == current.name),
        |(config, desired), current| {
            // A config can't choose the IKE version.
            let mut unmanaged = vec!["ipsec_key_exchange"];
            if config.remote_subnets.is_empty() {
                unmanaged.push("remote_vpn_subnets");
            }
            if config.remote_ip.is_none() {
                unmanaged.push("ipsec_peer_ip");
            }
            if config.vpn_type.is_none() {
                unmanaged.push("vpn_type");
            }
            updated_vpn(desired, current, &unmanaged)
        },
    )?;

    for ((_, desired), found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::SiteVpn, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(
                        options,
                        change,
                        (&current, &update),
                        service.update_site_vpn(id, &update),
                    )
                    .await?;
            }
            Found::Missing => {
                desired.check_new()?;
                let change = change(ResourceKind::SiteVpn, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create_site_vpn(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    rest.retain(|vpn| vpn.vpn_type.is_known() && deletable(vpn));
    if options.prune {
        for current in rest {
            if let Some(id) = &current.id {
                let change = change(ResourceKind::SiteVpn, SyncAction::Delete, &current.name);
                report.delete(options, change, &current, service.delete_site_vpn(id)).await?;
            }
        }
    }

    Ok(())
}

async fn sync_wireguard(
    client: &UnifiClient,
    wireguard: &WireGuardConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let service = VpnService::new(client);
    let server_id = sync_wireguard_server(&service, wireguard, options, report).await?;
    sync_wireguard_peers(&service, wireguard, server_id, options, report).await?;
    Ok(())
}

async fn sync_wireguard_server(
    service: &VpnService<'_>,
    wireguard: &WireGuardConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<Option<String>> {
    let desired = wireguard.to_server();
    desired.to_record()?;
    let existing = service.list_wireguard_servers().await?;

    let Some(current) = existing.iter().find(|server| server.name == desired.name) else {
        let change = change(ResourceKind::WireGuardServer, SyncAction::Create, &desired.name);
        let create = async { Ok(service.create_wireguard_server(&desired).await?.id) };
        return report.create(options, change, create).await;
    };

    // Leave what the config doesn't set as it is on the controller.
    let mut unmanaged = Vec::new();
    if wireguard.dns.is_empty() {
        unmanaged.push("dhcpd_dns_enabled");
        unmanaged.extend(DHCP_DNS_FIELDS);
    }
    if wireguard.port.is_none() {
        unmanaged.push("local_port");
    }
    let id = record_id(current.id.as_ref(), &desired.name)?;
    if let Some(update) = updated_vpn(&desired, current, &unmanaged)? {
        let change = change(ResourceKind::WireGuardServer, SyncAction::Update, &desired.name);
        let write = service.update_wireguard_server(id, &update);
        report.update(options, change, (current, &update), write).await?;
    }
    Ok(Some(id.to_string()))
}

async fn sync_wireguard_peers(
    service: &VpnService<'_>,
    wireguard: &WireGuardConfig,
    server_id: Option<String>,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    // Peers of other servers are not this config's to change. A server that
    // the plan only creates has none.
    let existing = match &server_id {
        Some(server_id) => {
            let peers = service.list_wireguard_peers_for_server(server_id).await;
            list_if_wanted(peers, !wireguard.clients.is_empty())?
        }
        None => Vec::new(),
    };
    let have_switch = existing.iter().any(|peer| peer.extra.contains_key("enabled"));
    let mut models = wireguard.peers();
    for peer in &mut models {
        if have_switch {
            peer.extra.insert("enabled".to_string(), peer.enabled.into());
        }
        if server_id.is_some() {
            peer.server_id.clone_from(&server_id);
        }
        // Reject what the controller can't store before anything is written.
        peer.to_record()?;
    }
    let (found, rest) = match_records(
        &models,
        existing,
        |desired, current| u8::from(desired.name == current.name),
        |desired, current| {
            let unmanaged: &[&str] =
                if desired.allowed_ips.is_empty() { &["allowed_ips"] } else { &[] };
            // A config has no field for this address. Without it, an IPv6
            // address in `allowed_ips` would be taken for it.
            let mut desired = desired.clone();
            desired.interface_ipv6.clone_from(&current.interface_ipv6);
            updated_vpn(&desired, current, unmanaged)
        },
    )?;

    for (desired, found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::WireGuardPeer, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(
                        options,
                        change,
                        (&current, &update),
                        service.update_wireguard_peer(id, &update),
                    )
                    .await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::WireGuardPeer, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create_wireguard_peer(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    if options.prune {
        for current in rest {
            if let Some(id) = &current.id {
                let change = change(ResourceKind::WireGuardPeer, SyncAction::Delete, &current.name);
                report.delete(options, change, &current, service.delete_wireguard_peer(id)).await?;
            }
        }
    }

    Ok(())
}

async fn sync_dhcp_reservations(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
    networks: &References,
) -> Result<()> {
    if config.dhcp_reservations.is_empty() && !options.prune {
        return Ok(());
    }
    let service = DhcpService::new(client);
    let existing = service.list_reservations().await?;
    let mut models = Vec::new();
    for desired in &config.dhcp_reservations {
        let owner = format!("DHCP reservation {}", desired.mac);
        let network = desired.network.as_ref();
        let network_id = network.map(|network| networks.id_of(&owner, network)).transpose()?;
        models.push(desired.to_model(network_id)?);
    }
    let (found, rest) = match_records(
        &models,
        existing,
        |desired, current| u8::from(desired.mac_address.eq_ignore_ascii_case(&current.mac_address)),
        |desired, current| Desired::new(desired)?.without(&["mac"]).update(current),
    )?;

    for (desired, found) in models.iter().zip(found) {
        let mac = &desired.mac_address;
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::DhcpReservation, SyncAction::Update, mac);
                let write = service.create_reservation(&update);
                report.update(options, change, (&current, &update), write).await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::DhcpReservation, SyncAction::Create, mac);
                let create =
                    async { Ok(Some(service.create_reservation(desired).await?.mac_address)) };
                report.create(options, change, create).await?;
            }
        }
    }

    if options.prune {
        for current in rest {
            let mac = current.mac_address.to_lowercase();
            let change = change(ResourceKind::DhcpReservation, SyncAction::Delete, &mac);
            report.delete(options, change, &current, service.delete_reservation(&mac)).await?;
        }
    }

    Ok(())
}

/// How well a record on the controller fits one of the config. A name can have
/// several records of one type.
fn dns_match(desired: &DnsRecord, current: &DnsRecord) -> u8 {
    // Controllers send 0 for what a record type doesn't have.
    let details = |record: &DnsRecord| {
        (
            record.port.unwrap_or_default(),
            record.priority.unwrap_or_default(),
            record.weight.unwrap_or_default(),
        )
    };
    if desired.key != current.key || desired.record_type != current.record_type {
        0
    } else if desired.value != current.value {
        1
    } else if details(desired) != details(current) {
        2
    } else {
        3
    }
}

async fn sync_dns(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let Some(dns) = &config.dns else {
        return Ok(());
    };

    let service = DnsService::new(client);
    let existing = list_if_wanted(service.list().await, !dns.records.is_empty())?;
    let models: Vec<DnsRecord> = dns.records.iter().map(DnsRecordConfig::to_model).collect();
    let (found, rest) = match_records(&models, existing, dns_match, |desired, current| {
        // Config records have no switch, so a disabled record stays so.
        Desired::new(desired)?.without(&["enabled"]).update(current)
    })?;

    for (desired, found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::DnsRecord, SyncAction::Update, &desired.key);
                let id = record_id(current.id.as_ref(), &desired.key)?;
                report
                    .update(options, change, (&current, &update), service.update(id, &update))
                    .await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::DnsRecord, SyncAction::Create, &desired.key);
                let create = async { Ok(service.create(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    if options.prune {
        for current in rest {
            if let Some(id) = &current.id
                && current.record_type.is_known()
                && deletable(&current)
            {
                let change = change(ResourceKind::DnsRecord, SyncAction::Delete, &current.key);
                report.delete(options, change, &current, service.delete(id)).await?;
            }
        }
    }

    sync_dns_settings(client, dns, options, report).await
}

/// The site's DNS settings, or `None` if the controller has none.
async fn dns_settings(client: &UnifiClient) -> Result<Option<Value>> {
    match client.get::<Vec<Map<String, Value>>>("rest/setting/dns").await {
        Ok(settings) => Ok(settings.into_iter().next().map(Value::Object)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The upstream servers of the site's DNS settings.
fn dns_upstream(settings: &Value) -> Vec<String> {
    let servers = settings["upstream_dns"].as_array().into_iter().flatten();
    servers.filter_map(|server| server.as_str().map(str::to_string)).collect()
}

/// Whether the site filters DNS, and at what level.
fn dns_filtering(settings: &Value) -> Option<(bool, &str)> {
    let level = settings["filtering_level"].as_str().filter(|level| !level.is_empty());
    Some((settings["filtering_enabled"].as_bool()?, level.unwrap_or("none")))
}

async fn sync_dns_settings(
    client: &UnifiClient,
    dns: &DnsConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    if dns.upstream.is_empty() && dns.filtering.is_none() {
        return Ok(());
    }
    let current = dns_settings(client).await?.filter(|settings| settings["_id"].is_string());
    let current = current.ok_or_else(|| {
        UnifiError::NotSupported(
            "this controller has no DNS settings to set upstream servers or filtering in"
                .to_string(),
        )
    })?;

    let mut update = current.clone();
    let mut changed = Vec::new();
    if !dns.upstream.is_empty() && dns_upstream(&current) != dns.upstream {
        changed.push("upstream");
        update["upstream_dns"] = json!(dns.upstream);
        for (position, field) in ["dns1", "dns2", "dns3", "dns4"].into_iter().enumerate() {
            match dns.upstream.get(position) {
                Some(server) => update[field] = server.as_str().into(),
                None if update.get(field).is_some() => update[field] = "".into(),
                None => {}
            }
        }
    }
    if let Some(filtering) = &dns.filtering {
        let level = filtering.level.to_string();
        let current = dns_filtering(&current).unwrap_or((false, "none"));
        if current != (filtering.enabled, level.as_str()) {
            changed.push("filtering");
            update["filtering_enabled"] = filtering.enabled.into();
            update["filtering_level"] = level.into();
        }
    }
    if changed.is_empty() {
        return Ok(());
    }
    let change = SyncChange {
        details: Some(changed.join(", ")),
        ..change(ResourceKind::DnsSettings, SyncAction::Update, "DNS settings")
    };
    let write = async { DnsService::new(client).update_settings(&update).await };
    report.update(options, change, (&current, &update), write).await
}

async fn sync_client_groups(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let Some(clients) = &config.clients else {
        return Ok(());
    };

    let service = ClientService::new(client);
    let existing = service.list_groups().await?;
    let models: Vec<ClientGroup> = clients.groups.iter().map(ClientGroupConfig::to_model).collect();
    let (found, rest) = match_records(
        &models,
        existing,
        |desired, current| u8::from(desired.name == current.name),
        |desired, current| Desired::new(desired)?.update(current),
    )?;

    for (desired, found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::ClientGroup, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(options, change, (&current, &update), service.update_group(id, &update))
                    .await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::ClientGroup, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create_group(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    if options.prune {
        for current in rest {
            if let Some(id) = &current.id
                && deletable(&current)
            {
                let change = change(ResourceKind::ClientGroup, SyncAction::Delete, &current.name);
                report.delete(options, change, &current, service.delete_group(id)).await?;
            }
        }
    }

    Ok(())
}

async fn sync_blocked_clients(
    client: &UnifiClient,
    clients: Option<&ClientsConfig>,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<()> {
    let Some(clients) = clients else {
        return Ok(());
    };

    let service = ClientService::new(client);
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
        let change = change(ResourceKind::BlockedClient, SyncAction::Block, mac);
        let undo = RollbackAction::SetClientBlocked { mac: mac.clone(), blocked: false };
        report.make(options, change, undo, service.block(mac)).await?;
    }

    if options.prune {
        for mac in existing.difference(&desired) {
            let change = change(ResourceKind::BlockedClient, SyncAction::Unblock, mac);
            let undo = RollbackAction::SetClientBlocked { mac: mac.clone(), blocked: true };
            report.make(options, change, undo, service.unblock(mac)).await?;
        }
    }

    Ok(())
}
