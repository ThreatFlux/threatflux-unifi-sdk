//! Declarative sync engine for UniFi configuration.

mod compare;

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use tracing::warn;

use crate::client::UnifiClient;
use crate::config::schema::{
    ClientGroupConfig, ClientsConfig, DnsConfig, DnsRecordConfig, FirewallGroupConfig,
    FirewallRuleConfig, NetworkConfig, PortForwardConfig, TrafficRuleConfig,
    UnifiDeclarativeConfig, WireGuardConfig,
};
use crate::error::{Result, UnifiError};
use crate::models::vpn::VpnRecord;
use crate::models::{
    Client, ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network,
    PortForward, SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::services::firewall::current_rule_index;
use crate::services::{
    ClientService, DhcpService, DnsService, FirewallService, NetworkService, PortForwardService,
    TrafficService, VpnService,
};
use crate::types::{FirewallRuleset, NetworkPurpose};

use self::compare::{Desired, Found, match_records};

/// Sync action types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub async fn rollback(&self, client: &UnifiClient) -> Result<()> {
        let mut result = Ok(());
        for action in self.rollback.iter().rev() {
            if let Err(error) = apply_rollback_action(client, action).await {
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
        current: &T,
        write: impl Future<Output = Result<R>> + Send,
    ) -> Result<()> {
        let undo = RollbackAction::Upsert {
            resource: change.resource,
            payload: serde_json::to_value(current)?,
        };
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
        self.update(options, change, current, write).await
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

/// Map names to IDs. IDs map to themselves, because configs exported by
/// earlier versions refer to networks and groups by ID.
fn reference_ids<'a>(
    records: impl Iterator<Item = (&'a String, Option<&'a String>)>,
) -> HashMap<String, String> {
    records
        .filter_map(|(name, id)| id.map(|id| (name, id)))
        .flat_map(|(name, id)| [(id.clone(), id.clone()), (name.clone(), id.clone())])
        .collect()
}

/// Fail on a name that does not exist, instead of leaving the condition out,
/// which would make a rule apply to everything.
fn check_reference(
    owner: &str,
    kind: &str,
    name: &str,
    ids: &HashMap<String, String>,
) -> Result<()> {
    if ids.contains_key(name) {
        return Ok(());
    }
    Err(UnifiError::InvalidInput(format!(
        "{owner} refers to {kind} {name:?}, which does not exist or would be deleted"
    )))
}

/// Whether a network is a LAN, the only kind that sync deletes. VPN and WAN
/// records are stored in the same collection.
const fn is_local_network(purpose: NetworkPurpose) -> bool {
    matches!(purpose, NetworkPurpose::Corporate | NetworkPurpose::Guest | NetworkPurpose::VlanOnly)
}

/// The fields of an existing network that the config sets. The model fills the
/// rest with defaults meant for a new network.
fn desired_network(config: &NetworkConfig, model: &Network) -> Result<Desired> {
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
    Ok(Desired::new(model)?.without(&defaults))
}

/// Names and IDs that a rule can refer to, and records to prune in the end.
type References<T> = (HashMap<String, String>, Vec<T>);

/// Leave out records that are about to be deleted.
fn drop_references<'a>(
    ids: &mut HashMap<String, String>,
    pruned: impl Iterator<Item = Option<&'a String>>,
) {
    let pruned: HashSet<&String> = pruned.flatten().collect();
    ids.retain(|_, id| !pruned.contains(id));
}

async fn sync_networks(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
) -> Result<References<Network>> {
    let service = NetworkService::new(client);
    let existing = service.list().await?;
    let mut ids =
        reference_ids(existing.iter().map(|network| (&network.name, network.id.as_ref())));
    let models: Vec<(&NetworkConfig, Network)> =
        config.networks.iter().map(|network| (network, network.to_model())).collect();
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| u8::from(desired.name == current.name),
        |(config, desired), current| desired_network(config, desired)?.update(current),
    )?;

    for ((_, desired), found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::Network, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report.update(options, change, &current, service.update(id, &update)).await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::Network, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create(desired).await?.id) };
                let id = report.create(options, change, create).await?;
                // A plan has no ID yet; later sections only check the name.
                if let Some(id) = id.or_else(|| options.dry_run.then(|| desired.name.clone())) {
                    ids.insert(desired.name.clone(), id);
                }
            }
        }
    }

    rest.retain(|network| options.prune && is_local_network(network.purpose));
    drop_references(&mut ids, rest.iter().map(|network| network.id.as_ref()));
    Ok((ids, rest))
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
) -> Result<References<FirewallGroup>> {
    let service = FirewallService::new(client);
    let existing = service.list_groups().await?;
    let mut ids = reference_ids(existing.iter().map(|group| (&group.name, group.id.as_ref())));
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
                report.update(options, change, &current, write).await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::FirewallGroup, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create_group(desired).await?.id) };
                let id = report.create(options, change, create).await?;
                // A plan has no ID yet; later sections only check the name.
                if let Some(id) = id.or_else(|| options.dry_run.then(|| desired.name.clone())) {
                    ids.insert(desired.name.clone(), id);
                }
            }
        }
    }

    rest.retain(|_| options.prune);
    drop_references(&mut ids, rest.iter().map(|group| group.id.as_ref()));
    Ok((ids, rest))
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

fn check_rule_references(
    rule: &FirewallRuleConfig,
    network_ids: &HashMap<String, String>,
    group_ids: &HashMap<String, String>,
) -> Result<()> {
    let owner = format!("firewall rule {:?}", rule.name);
    for network in rule.src_network.iter().chain(&rule.dst_network) {
        check_reference(&owner, "network", network, network_ids)?;
    }
    for group in rule.src_firewallgroup.iter().chain(&rule.dst_firewallgroup) {
        check_reference(&owner, "firewall group", group, group_ids)?;
    }
    Ok(())
}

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
    let mut desired = Desired::new(&model)?.clearing(&[
        "src_address",
        "src_networkconf_id",
        "src_firewallgroup_ids",
        "src_mac_address",
        "src_port",
        "dst_address",
        "dst_networkconf_id",
        "dst_firewallgroup_ids",
        "dst_port",
    ]);
    if config.rule_index.is_none() {
        desired = desired.without(&["rule_index"]);
    }
    Ok(desired)
}

async fn sync_firewall_rules(
    client: &UnifiClient,
    config: &UnifiDeclarativeConfig,
    options: SyncOptions,
    report: &mut SyncReport,
    network_ids: &HashMap<String, String>,
    group_ids: &HashMap<String, String>,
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
        check_rule_references(rule, network_ids, group_ids)?;
        models.push((rule, rule.to_model(ruleset, network_ids, group_ids)));
    }
    let (found, rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            u8::from(desired.name == current.name && desired.ruleset == current.ruleset)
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
                report.update(options, change, &current, service.update_rule(id, &update)).await?;
            }
            Found::Missing => {
                let change = change(SyncAction::Create, desired);
                let create = async { Ok(service.create_legacy_rule(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

    if options.prune {
        for current in rest {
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
    let models: Vec<(&PortForwardConfig, PortForward)> =
        config.port_forward.iter().map(|forward| (forward, forward.to_model())).collect();
    let (found, rest) = match_records(
        &models,
        existing,
        |(_, desired), current| u8::from(desired.name == current.name),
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
                report.update(options, change, &current, service.update(id, &update)).await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::PortForward, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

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
    network_ids: &HashMap<String, String>,
) -> Result<()> {
    if config.traffic_rules.is_empty() && !options.prune {
        return Ok(());
    }
    let service = TrafficService::new(client);
    let existing = service.list().await?;
    let models = config
        .traffic_rules
        .iter()
        .map(|rule| traffic_rule_model(rule, network_ids))
        .collect::<Result<Vec<_>>>()?;
    let (found, mut rest) = match_records(
        &models,
        existing,
        |desired, current| u8::from(desired.description == current.description),
        |desired, current| Desired::new(desired)?.update(current),
    )?;

    for (desired, found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change =
                    change(ResourceKind::TrafficRule, SyncAction::Update, &desired.description);
                let id = record_id(current.id.as_ref(), &desired.description)?;
                report.update(options, change, &current, service.update(id, &update)).await?;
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
    rest.retain(|rule| traffic_rule_config(rule, &HashMap::new()).is_some());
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

fn traffic_rule_model(
    config: &TrafficRuleConfig,
    network_ids: &HashMap<String, String>,
) -> Result<TrafficRule> {
    let mut rule = config.to_model();
    let owner = format!("traffic rule {:?}", config.description);
    for network in rule.target_devices.iter_mut().filter_map(|target| target.network_id.as_mut()) {
        check_reference(&owner, "network", network, network_ids)?;
        if let Some(id) = network_ids.get(network) {
            network.clone_from(id);
        }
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
    let (found, rest) = match_records(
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
                unmanaged.extend(["ipsec_peer_ip", "vpn_type"]);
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
                    .update(options, change, &current, service.update_site_vpn(id, &update))
                    .await?;
            }
            Found::Missing => {
                let change = change(ResourceKind::SiteVpn, SyncAction::Create, &desired.name);
                let create = async { Ok(service.create_site_vpn(desired).await?.id) };
                report.create(options, change, create).await?;
            }
        }
    }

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
        unmanaged.extend([
            "dhcpd_dns_enabled",
            "dhcpd_dns_1",
            "dhcpd_dns_2",
            "dhcpd_dns_3",
            "dhcpd_dns_4",
        ]);
    }
    if wireguard.port.is_none() {
        unmanaged.push("local_port");
    }
    let id = record_id(current.id.as_ref(), &desired.name)?;
    if let Some(update) = updated_vpn(&desired, current, &unmanaged)? {
        let change = change(ResourceKind::WireGuardServer, SyncAction::Update, &desired.name);
        let write = service.update_wireguard_server(id, &update);
        report.update(options, change, current, write).await?;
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
        Some(server_id) => service.list_wireguard_peers_for_server(server_id).await?,
        None => Vec::new(),
    };
    let mut models = wireguard.peers();
    for peer in &mut models {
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
            updated_vpn(desired, current, unmanaged)
        },
    )?;

    for (desired, found) in models.iter().zip(found) {
        match found {
            Found::Unchanged(_) => {}
            Found::Changed { current, update } => {
                let change = change(ResourceKind::WireGuardPeer, SyncAction::Update, &desired.name);
                let id = record_id(current.id.as_ref(), &desired.name)?;
                report
                    .update(options, change, &current, service.update_wireguard_peer(id, &update))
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
    network_ids: &HashMap<String, String>,
) -> Result<()> {
    if config.dhcp_reservations.is_empty() && !options.prune {
        return Ok(());
    }
    let service = DhcpService::new(client);
    let existing = service.list_reservations().await?;
    let mut models = Vec::new();
    for desired in &config.dhcp_reservations {
        if let Some(network) = &desired.network {
            let owner = format!("DHCP reservation {}", desired.mac);
            check_reference(&owner, "network", network, network_ids)?;
        }
        let network_id = desired.network.as_ref().and_then(|name| network_ids.get(name).cloned());
        models.push(desired.to_model(network_id));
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
                report.update(options, change, &current, write).await?;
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
    let existing = service.list().await?;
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
                report.update(options, change, &current, service.update(id, &update)).await?;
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
            if let Some(id) = &current.id {
                let change = change(ResourceKind::DnsRecord, SyncAction::Delete, &current.key);
                report.delete(options, change, &current, service.delete(id)).await?;
            }
        }
    }

    if options.dry_run && (!dns.upstream.is_empty() || dns.filtering.is_some()) {
        // Fail in the plan if the settings can't be read.
        service.get_settings().await?;
    }

    if !dns.upstream.is_empty() && !options.dry_run {
        service.set_upstream_dns(&dns.upstream).await?;
    }

    if let Some(filtering) = &dns.filtering
        && !options.dry_run
    {
        service.set_dns_filtering(filtering.enabled, filtering.level).await?;
    }

    Ok(())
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
                report.update(options, change, &current, service.update_group(id, &update)).await?;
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
            if let Some(id) = &current.id {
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
    let desired: HashSet<String> =
        clients.blocked.iter().map(|entry| entry.mac.to_lowercase()).collect();
    let existing: HashSet<String> = service
        .list_blocked()
        .await?
        .into_iter()
        .map(|client| client.mac_address.to_lowercase())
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

async fn apply_rollback_action(client: &UnifiClient, action: &RollbackAction) -> Result<()> {
    match action {
        RollbackAction::Delete { resource, id } => match resource {
            ResourceKind::Network => NetworkService::new(client).delete(id).await,
            ResourceKind::FirewallGroup => FirewallService::new(client).delete_group(id).await,
            ResourceKind::FirewallRule => FirewallService::new(client).delete_rule(id).await,
            ResourceKind::PortForward => PortForwardService::new(client).delete(id).await,
            ResourceKind::TrafficRule => TrafficService::new(client).delete(id).await,
            ResourceKind::WireGuardServer => {
                VpnService::new(client).delete_wireguard_server(id).await
            }
            ResourceKind::WireGuardPeer => VpnService::new(client).delete_wireguard_peer(id).await,
            ResourceKind::SiteVpn => VpnService::new(client).delete_site_vpn(id).await,
            ResourceKind::DhcpReservation => DhcpService::new(client).delete_reservation(id).await,
            ResourceKind::DnsRecord => DnsService::new(client).delete(id).await,
            ResourceKind::ClientGroup => ClientService::new(client).delete_group(id).await,
            ResourceKind::BlockedClient => Ok(()),
        },
        RollbackAction::Upsert { resource, payload } => match resource {
            ResourceKind::Network => upsert_network(client, payload).await,
            ResourceKind::FirewallGroup => upsert_firewall_group(client, payload).await,
            ResourceKind::FirewallRule => upsert_firewall_rule(client, payload).await,
            ResourceKind::PortForward => upsert_port_forward(client, payload).await,
            ResourceKind::TrafficRule => upsert_traffic_rule(client, payload).await,
            ResourceKind::WireGuardServer => upsert_wireguard_server(client, payload).await,
            ResourceKind::WireGuardPeer => upsert_wireguard_peer(client, payload).await,
            ResourceKind::SiteVpn => upsert_site_vpn(client, payload).await,
            ResourceKind::DhcpReservation => upsert_dhcp_reservation(client, payload).await,
            ResourceKind::DnsRecord => upsert_dns_record(client, payload).await,
            ResourceKind::ClientGroup => upsert_client_group(client, payload).await,
            ResourceKind::BlockedClient => Ok(()),
        },
        RollbackAction::SetClientBlocked { mac, blocked } => {
            let service = ClientService::new(client);
            if *blocked { service.block(mac).await } else { service.unblock(mac).await }
        }
    }
}

fn extract_id(payload: &serde_json::Value) -> Option<String> {
    payload.get("_id").and_then(|value| value.as_str()).map(str::to_string)
}

/// Whether an update restored a record. `false` means that the record is gone
/// and has to be created again. Any other failure is returned, because creating
/// a record that still exists would duplicate it.
fn restored<T>(result: Result<T>) -> Result<bool> {
    match result {
        Ok(_) => Ok(true),
        Err(error) if is_missing(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

fn is_missing(error: &UnifiError) -> bool {
    matches!(error, UnifiError::NotFound(_))
        || matches!(error, UnifiError::ApiError { code, message }
        if [code, message].iter().any(|text| {
            text.contains("api.err.IdInvalid") || text.contains("api.err.NotFound")
        }))
}

fn without_id(mut payload: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("_id");
    }
    payload
}

async fn upsert_network(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = NetworkService::new(client);
    let model: Network = serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update(&id, &model).await)?
    {
        return Ok(());
    }
    let model =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: Network = service.create(&model).await?;
    Ok(())
}

async fn upsert_firewall_group(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = FirewallService::new(client);
    let model: FirewallGroup =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update_group(&id, &model).await)?
    {
        return Ok(());
    }
    let model: FirewallGroup =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: FirewallGroup = service.create_group(&model).await?;
    Ok(())
}

async fn upsert_firewall_rule(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = FirewallService::new(client);
    let model: FirewallRule =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update_rule(&id, &model).await)?
    {
        return Ok(());
    }
    let model: FirewallRule =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: FirewallRule = service.create_rule(&model).await?;
    Ok(())
}

async fn upsert_port_forward(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = PortForwardService::new(client);
    let model: PortForward =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update(&id, &model).await)?
    {
        return Ok(());
    }
    let model: PortForward =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: PortForward = service.create(&model).await?;
    Ok(())
}

async fn upsert_traffic_rule(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = TrafficService::new(client);
    let model: TrafficRule =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update(&id, &model).await)?
    {
        return Ok(());
    }
    let model: TrafficRule =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: TrafficRule = service.create(&model).await?;
    Ok(())
}

async fn upsert_wireguard_server(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = VpnService::new(client);
    let model: WireGuardServer =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update_wireguard_server(&id, &model).await)?
    {
        return Ok(());
    }
    let model: WireGuardServer =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: WireGuardServer = service.create_wireguard_server(&model).await?;
    Ok(())
}

async fn upsert_wireguard_peer(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = VpnService::new(client);
    let model: WireGuardPeer =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update_wireguard_peer(&id, &model).await)?
    {
        return Ok(());
    }
    let model: WireGuardPeer =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: WireGuardPeer = service.create_wireguard_peer(&model).await?;
    Ok(())
}

async fn upsert_site_vpn(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = VpnService::new(client);
    let model: SiteVpn = serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update_site_vpn(&id, &model).await)?
    {
        return Ok(());
    }
    let model: SiteVpn =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: SiteVpn = service.create_site_vpn(&model).await?;
    Ok(())
}

async fn upsert_dhcp_reservation(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = DhcpService::new(client);
    let model: DhcpReservation =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    let _: DhcpReservation = service.create_reservation(&model).await?;
    Ok(())
}

async fn upsert_dns_record(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = DnsService::new(client);
    let model: DnsRecord =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update(&id, &model).await)?
    {
        return Ok(());
    }
    let model: DnsRecord =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: DnsRecord = service.create(&model).await?;
    Ok(())
}

async fn upsert_client_group(client: &UnifiClient, payload: &serde_json::Value) -> Result<()> {
    let service = ClientService::new(client);
    let model: ClientGroup =
        serde_json::from_value(payload.clone()).map_err(UnifiError::JsonError)?;
    if let Some(id) = extract_id(payload)
        && restored(service.update_group(&id, &model).await)?
    {
        return Ok(());
    }
    let model: ClientGroup =
        serde_json::from_value(without_id(payload.clone())).map_err(UnifiError::JsonError)?;
    let _: ClientGroup = service.create_group(&model).await?;
    Ok(())
}

fn export_unifi_config(client: &UnifiClient) -> crate::config::schema::UnifiConnectionConfig {
    let config = client.config();
    let with_key = client.uses_api_key();
    let login = |variable: &str| if with_key { String::new() } else { variable.to_string() };
    crate::config::schema::UnifiConnectionConfig {
        host: config.host.clone(),
        username: login("${UNIFI_USERNAME}"),
        password: login("${UNIFI_PASSWORD}"),
        api_key: with_key.then(|| "${UNIFI_API_KEY}".to_string()),
        site: config.site.clone(),
        verify_ssl: config.verify_ssl,
        timeout_secs: config.timeout_secs,
    }
}

/// Map IDs back to the names that a config file refers to.
fn reference_names<'a>(
    records: impl Iterator<Item = (&'a String, Option<&'a String>)>,
) -> HashMap<String, String> {
    records.filter_map(|(name, id)| id.map(|id| (id.clone(), name.clone()))).collect()
}

/// The name for an ID, or the ID itself where the record is unknown.
fn name_of(id: String, names: &HashMap<String, String>) -> String {
    names.get(&id).cloned().unwrap_or(id)
}

fn export_networks(networks: Vec<Network>) -> Vec<crate::config::schema::NetworkConfig> {
    networks
        .into_iter()
        // VPN records have their own section and hold private keys.
        .filter(|net| is_local_network(net.purpose) || net.purpose == NetworkPurpose::Wan)
        .map(|net| crate::config::schema::NetworkConfig {
            name: net.name,
            purpose: net.purpose,
            vlan_enabled: net.vlan_enabled,
            vlan: net.vlan,
            subnet: net.subnet,
            gateway: net.gateway,
            dhcp: Some(crate::config::schema::DhcpConfig {
                enabled: net.dhcp_enabled,
                start: net.dhcp_start,
                stop: net.dhcp_stop,
                lease: net.dhcp_lease,
                dns: if net.dhcp_dns_enabled {
                    Some(vec![net.dhcp_dns_1, net.dhcp_dns_2].into_iter().flatten().collect())
                } else {
                    None
                },
            }),
            domain: net.domain_name,
            igmp_snooping: net.igmp_snooping,
            networkgroup: Some(net.networkgroup),
            extra: net.extra,
        })
        .collect()
}

fn export_firewall_groups(
    firewall_groups: Vec<FirewallGroup>,
) -> Vec<crate::config::schema::FirewallGroupConfig> {
    firewall_groups
        .into_iter()
        .map(|group| crate::config::schema::FirewallGroupConfig {
            name: group.name,
            group_type: group.group_type,
            members: group.group_members,
        })
        .collect()
}

fn export_firewall_config(
    firewall_rules: Vec<FirewallRule>,
    networks: &HashMap<String, String>,
    groups: &HashMap<String, String>,
) -> crate::config::schema::FirewallConfig {
    let network =
        |id: Option<String>| id.filter(|id| !id.is_empty()).map(|id| name_of(id, networks));
    let group_names =
        |ids: Vec<String>| ids.into_iter().map(|id| name_of(id, groups)).collect::<Vec<_>>();
    let mut firewall_config = crate::config::schema::FirewallConfig::default();
    for rule in firewall_rules {
        let ruleset = rule.ruleset;
        let entry = FirewallRuleConfig {
            name: rule.name,
            enabled: rule.enabled,
            rule_index: Some(rule.rule_index),
            action: rule.action,
            protocol: rule.protocol,
            logging: rule.logging,
            state_new: rule.state_new,
            state_established: rule.state_established,
            state_invalid: rule.state_invalid,
            state_related: rule.state_related,
            src_address: rule.src_address,
            src_network: network(rule.src_networkconf_id),
            src_firewallgroup: group_names(rule.src_firewallgroup_ids),
            src_mac_address: rule.src_mac_address,
            src_port: rule.src_port,
            dst_address: rule.dst_address,
            dst_network: network(rule.dst_networkconf_id),
            dst_firewallgroup: group_names(rule.dst_firewallgroup_ids),
            dst_port: rule.dst_port,
        };
        match ruleset {
            FirewallRuleset::WanIn => firewall_config.wan_in.push(entry),
            FirewallRuleset::WanOut => firewall_config.wan_out.push(entry),
            FirewallRuleset::WanLocal => firewall_config.wan_local.push(entry),
            FirewallRuleset::LanIn => firewall_config.lan_in.push(entry),
            FirewallRuleset::LanOut => firewall_config.lan_out.push(entry),
            FirewallRuleset::LanLocal => firewall_config.lan_local.push(entry),
            FirewallRuleset::GuestIn => firewall_config.guest_in.push(entry),
            FirewallRuleset::GuestOut => firewall_config.guest_out.push(entry),
            FirewallRuleset::GuestLocal => firewall_config.guest_local.push(entry),
            FirewallRuleset::InterVlan => firewall_config.inter_vlan.push(entry),
            _ => warn!("Not exporting firewall rule {:?} of ruleset {ruleset}", entry.name),
        }
    }
    firewall_config
}

fn export_port_forwards(
    port_forwards: Vec<PortForward>,
) -> Vec<crate::config::schema::PortForwardConfig> {
    port_forwards
        .into_iter()
        .map(|pf| crate::config::schema::PortForwardConfig {
            name: pf.name,
            enabled: pf.enabled,
            src: pf.src.map(|src| crate::config::schema::PortForwardSourceConfig::Limited {
                src_ip: Some(src),
                src_firewallgroup: None,
            }),
            dst_port: pf.dst_port,
            fwd: pf.forward_ip,
            fwd_port: pf.forward_port,
            proto: pf.protocol,
            log: pf.log,
            pfwd_interface: Some(pf.interface),
        })
        .collect()
}

fn export_traffic_rules(
    traffic_rules: &[TrafficRule],
    networks: &HashMap<String, String>,
) -> Vec<TrafficRuleConfig> {
    traffic_rules
        .iter()
        .filter_map(|rule| {
            let config = traffic_rule_config(rule, networks);
            if config.is_none() {
                warn!("Not exporting traffic rule {:?}: a config can't hold it", rule.description);
            }
            config
        })
        .collect()
}

/// Describe a traffic rule in a config, or return `None` if the config could
/// only describe a different rule.
fn traffic_rule_config(
    rule: &TrafficRule,
    networks: &HashMap<String, String>,
) -> Option<TrafficRuleConfig> {
    use crate::config::schema::{
        BandwidthLimitConfig, MatchingTargetConfig, ScheduleConfig, TargetDevicesConfig,
        TrafficActionConfig,
    };

    let limit = rule.bandwidth_limit.as_ref().filter(|limit| limit.enabled);
    let action = match (rule.action.as_str(), limit) {
        ("BLOCK", None) => TrafficActionConfig::Block,
        ("ALLOW", None) => TrafficActionConfig::Allow,
        ("RATE_LIMIT", Some(_)) => TrafficActionConfig::Limit,
        _ => return None,
    };
    let [target] = rule.target_devices.as_slice() else {
        return None;
    };
    let target_devices = match (target.target_type.as_str(), &target.network_id, &target.client_mac)
    {
        ("ALL_CLIENTS", _, _) => TargetDevicesConfig::AllClients,
        ("NETWORK", Some(id), _) => {
            TargetDevicesConfig::Network { network: name_of(id.clone(), networks) }
        }
        ("CLIENT", _, Some(mac)) => TargetDevicesConfig::Client { mac: mac.clone() },
        _ => return None,
    };
    let matching_target = match rule.matching_target.as_str() {
        "INTERNET" => MatchingTargetConfig::AllTraffic,
        "APP" => {
            let [app] = rule.app_ids.as_slice() else { return None };
            MatchingTargetConfig::App { app_id: app.to_string() }
        }
        "APP_CATEGORY" => {
            let [category] = rule.app_category_ids.as_slice() else { return None };
            MatchingTargetConfig::AppCategory { category_id: category.to_string() }
        }
        "DOMAIN" if rule.domains.iter().all(|d| d.ports.is_empty() && d.port_ranges.is_empty()) => {
            MatchingTargetConfig::Domain {
                domains: rule.domains.iter().map(|domain| domain.domain.clone()).collect(),
            }
        }
        "IP" if rule
            .ip_addresses
            .iter()
            .all(|address| address.ports.is_empty() && address.port_ranges.is_empty())
            && rule
                .extra
                .get("ip_ranges")
                .and_then(|ranges| ranges.as_array())
                .is_none_or(Vec::is_empty) =>
        {
            MatchingTargetConfig::IpAddress {
                addresses: rule.ip_addresses.iter().map(|ip| ip.ip_or_subnet.clone()).collect(),
            }
        }
        "REGION" => MatchingTargetConfig::Region { regions: rule.regions.clone() },
        _ => return None,
    };
    let schedule = match &rule.schedule {
        None => None,
        Some(schedule) if schedule.mode == "ALWAYS" => None,
        Some(schedule) if schedule.mode == "EVERY_WEEK" && schedule.time_all_day != Some(true) => {
            Some(ScheduleConfig {
                days: schedule.repeat_on_days.clone(),
                start_time: schedule.time_range_start.clone()?,
                end_time: schedule.time_range_end.clone()?,
            })
        }
        Some(_) => return None,
    };
    Some(TrafficRuleConfig {
        description: rule.description.clone(),
        enabled: rule.enabled,
        action,
        matching_target,
        target_devices,
        schedule,
        bandwidth_limit: limit.map(|limit| BandwidthLimitConfig {
            download_kbps: limit.download_kbps,
            upload_kbps: limit.upload_kbps,
        }),
    })
}

fn export_vpn(
    wireguard_servers: &[WireGuardServer],
    wireguard_peers: &[WireGuardPeer],
    site_vpns: Vec<SiteVpn>,
) -> crate::config::schema::VpnConfig {
    if wireguard_servers.len() > 1 {
        warn!("Exporting only the first of {} WireGuard servers", wireguard_servers.len());
    }
    let wireguard = wireguard_servers.first().map(|server| {
        let allowed_ips = wireguard_peers
            .iter()
            .filter(|peer| peer.server_id == server.id)
            .map(|peer| crate::config::schema::WireGuardClientConfig {
                name: peer.name.clone(),
                public_key: peer.public_key.clone(),
                preshared_key: peer.preshared_key.clone(),
                assigned_ip: peer.interface_ip.clone(),
                allowed_ips: peer.allowed_ips.clone(),
                enabled: peer.enabled,
            })
            .collect();
        crate::config::schema::WireGuardConfig {
            name: Some(server.name.clone()),
            enabled: server.enabled,
            port: Some(server.port),
            network: server.address.clone(),
            dns: server.dns_servers.clone(),
            allowed_networks: server.allowed_networks.clone(),
            clients: allowed_ips,
        }
    });

    crate::config::schema::VpnConfig {
        wireguard,
        site_to_site: site_vpns
            .into_iter()
            .map(|vpn| crate::config::schema::SiteToSiteConfig {
                name: vpn.name,
                enabled: vpn.enabled,
                vpn_type: vpn.vpn_type,
                remote_ip: vpn.remote_host,
                remote_subnets: vpn.remote_subnets,
                local_subnets: vpn.local_subnets,
                psk: vpn.psk,
            })
            .collect(),
    }
}

fn export_dhcp_reservations(
    dhcp_reservations: Vec<DhcpReservation>,
    networks: &HashMap<String, String>,
) -> Vec<crate::config::schema::DhcpReservationConfig> {
    dhcp_reservations
        .into_iter()
        .map(|reservation| crate::config::schema::DhcpReservationConfig {
            mac: reservation.mac_address,
            ip: reservation.ip_address,
            name: reservation.name,
            network: reservation.network_id.map(|id| name_of(id, networks)),
        })
        .collect()
}

fn export_clients(client_groups: Vec<ClientGroup>, blocked_clients: Vec<Client>) -> ClientsConfig {
    ClientsConfig {
        blocked: blocked_clients
            .into_iter()
            .map(|client| crate::config::schema::BlockedClientConfig {
                mac: client.mac_address,
                note: client.note,
            })
            .collect(),
        groups: client_groups
            .into_iter()
            .map(|group| crate::config::schema::ClientGroupConfig {
                name: group.name,
                qos_rate_max_down: group.qos_rate_max_down,
                qos_rate_max_up: group.qos_rate_max_up,
            })
            .collect(),
    }
}

async fn export_dns_config(
    dns_service: &DnsService<'_>,
    dns_records: Vec<DnsRecord>,
) -> Option<DnsConfig> {
    dns_service.get_settings().await.map_or(None, move |settings| {
        let upstream = settings
            .get("upstream_dns")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let filtering = settings.get("filtering_enabled").and_then(|value| value.as_bool());
        let level = settings
            .get("filtering_level")
            .and_then(|value| value.as_str())
            .and_then(|value| serde_json::from_str(&format!("\"{value}\"")).ok())
            .unwrap_or(crate::types::DnsFilterLevel::None);
        Some(DnsConfig {
            records: dns_records
                .into_iter()
                .map(|record| crate::config::schema::DnsRecordConfig {
                    key: record.key,
                    value: record.value,
                    record_type: record.record_type,
                    ttl: record.ttl,
                    priority: record.priority,
                    weight: record.weight,
                    port: record.port,
                })
                .collect(),
            upstream,
            filtering: filtering
                .map(|enabled| crate::config::schema::DnsFilteringConfig { enabled, level }),
        })
    })
}

/// Leave out a section that the controller's release does not have.
fn exported<T>(section: &str, records: Result<Vec<T>>) -> Result<Vec<T>> {
    match records {
        Err(UnifiError::NotFound(_)) => {
            warn!("Exporting no {section}: this controller has no such list");
            Ok(Vec::new())
        }
        records => records,
    }
}

/// Export current configuration into a declarative config object.
pub async fn export_config(client: &UnifiClient) -> Result<UnifiDeclarativeConfig> {
    let network_service = NetworkService::new(client);
    let firewall_service = FirewallService::new(client);
    let port_forward_service = PortForwardService::new(client);
    let traffic_service = TrafficService::new(client);
    let vpn_service = VpnService::new(client);
    let dhcp_service = DhcpService::new(client);
    let dns_service = DnsService::new(client);
    let client_service = ClientService::new(client);

    let networks = network_service.list().await?;
    let firewall_groups = firewall_service.list_groups().await?;
    let firewall_rules = match firewall_service.list_rules().await {
        Ok(rules) => rules,
        Err(UnifiError::NotSupported(reason)) => {
            warn!("Exporting no firewall rules: {reason}");
            Vec::new()
        }
        Err(error) => return Err(error),
    };
    let port_forwards = port_forward_service.list().await?;
    let traffic_rules = exported("traffic rules", traffic_service.list().await)?;
    let wireguard_servers = vpn_service.list_wireguard_servers().await?;
    let wireguard_peers = exported("WireGuard clients", vpn_service.list_wireguard_peers().await)?;
    let site_vpns = vpn_service.list_site_vpns().await?;
    let dhcp_reservations = dhcp_service.list_reservations().await?;
    let dns_records = exported("DNS records", dns_service.list().await)?;
    let client_groups = client_service.list_groups().await?;
    let blocked_clients = client_service.list_blocked().await?;

    let network_names =
        reference_names(networks.iter().map(|network| (&network.name, network.id.as_ref())));
    let group_names =
        reference_names(firewall_groups.iter().map(|group| (&group.name, group.id.as_ref())));
    let firewall_config = export_firewall_config(firewall_rules, &network_names, &group_names);
    let dns_settings = export_dns_config(&dns_service, dns_records).await;
    let clients = export_clients(client_groups, blocked_clients);

    Ok(UnifiDeclarativeConfig {
        unifi: export_unifi_config(client),
        networks: export_networks(networks),
        firewall_groups: export_firewall_groups(firewall_groups),
        firewall: firewall_config,
        port_forward: export_port_forwards(port_forwards),
        traffic_rules: export_traffic_rules(&traffic_rules, &network_names),
        vpn: Some(export_vpn(&wireguard_servers, &wireguard_peers, site_vpns)),
        dhcp_reservations: export_dhcp_reservations(dhcp_reservations, &network_names),
        dns: dns_settings,
        clients: Some(clients),
    })
}
