//! The firewall groups, firewall rules, port forwards and traffic rules sections.

use crate::config::{FirewallRuleConfig, PortForwardConfig, TrafficRuleConfig};
use crate::error::{Result, UnifiError};
use crate::models::traffic::{TrafficAddress, TrafficSchedule};
use crate::models::{FirewallGroup, FirewallRule, PortForward, TrafficRule};
use crate::services::firewall::current_rule_index;
use crate::services::{FirewallService, PortForwardService, TrafficService};
use crate::types::{FirewallRuleset, OpenEnum};

use super::compare::Desired;
use super::export::{
    describes_conditions, describes_port_forward, describes_rule, describes_traffic_rule,
    has_same_devices, has_same_targets, is_set, limits_by_address,
};
use super::pairing::{Fit, Found, match_records};
use super::references::References;
use super::spelling::{if_set, is_same_list, is_same_mac};
use super::{Run, list_if_wanted};

/// Returns the groups to delete once nothing refers to them.
pub(super) async fn sync_firewall(
    run: &mut Run<'_>,
    networks: &References,
) -> Result<Vec<FirewallGroup>> {
    let (groups, old_groups) = sync_firewall_groups(run).await?;
    sync_firewall_rules(run, networks, &groups).await?;
    sync_port_forwards(run).await?;
    sync_traffic_rules(run, networks).await?;
    Ok(old_groups)
}

/// Returns all groups, and those to delete once nothing refers to them.
async fn sync_firewall_groups(run: &mut Run<'_>) -> Result<(References, Vec<FirewallGroup>)> {
    let existing = FirewallService::new(run.client).list_groups().await?;
    let mut references = References::to_groups(&existing);
    let groups = run.config.firewall_groups.iter();
    let models: Vec<_> = groups.map(|group| (group, group.to_model())).collect();
    let deletes = run.deletes(|group: &FirewallGroup| group.group_type.is_known());
    let (found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |group| group.id.clone(),
        |(_, desired), current| {
            let same_type = desired.group_type == current.group_type;
            (desired.name == current.name).then(|| Fit::named([Some(same_type)]))
        },
        |(_, desired), current| Desired::new(desired)?.update(current),
    )?;
    references.add(run.write(&models, found).await?);

    run.take_kept(&mut rest, &deletes);
    references.remove(rest.iter().map(|group| &group.id));
    Ok((references, rest))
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
    // It turns the match around, so the rule would do the opposite.
    let excepted = "protocol_match_excepted";
    if is_set(current.extra.get(excepted)) {
        model.extra.insert(excepted.to_string(), false.into());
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

/// Fails if the rule would keep a condition that a config can't hold, because it
/// would match less than the config says.
fn updated_rule(
    config: &FirewallRuleConfig,
    desired: &FirewallRule,
    current: &FirewallRule,
) -> Result<Option<FirewallRule>> {
    let update = desired_rule(config, desired.clone(), current)?.update(current)?;
    if describes_conditions(update.as_ref().unwrap_or(current)) {
        return Ok(update);
    }
    Err(UnifiError::InvalidInput(format!(
        "firewall rule {:?} has a condition on the controller that a config can't hold, such as an \
         ICMP type, IPsec or a gateway address; remove it there or use another name",
        config.name
    )))
}

async fn sync_firewall_rules(
    run: &mut Run<'_>,
    networks: &References,
    groups: &References,
) -> Result<()> {
    let desired_rules = run.config.firewall.all_rules();
    if desired_rules.is_empty() && !run.options.prune {
        return Ok(());
    }
    let mut existing = match FirewallService::new(run.client).list_rules().await {
        Ok(rules) => rules,
        // A zone-based site has no legacy rules to prune.
        Err(UnifiError::NotSupported(_)) if desired_rules.is_empty() => return Ok(()),
        Err(error) => return Err(error),
    };
    // A config can't hold rules of other rulesets, so they are left alone.
    run.spare(&mut existing, |rule| CONFIG_RULESETS.contains(&rule.ruleset))?;
    let models = rule_models(desired_rules, networks, groups)?;
    let deletes = run.deletes(describes_rule);
    let (found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |_| None,
        // An export leaves out what a config can't describe, so the others are
        // the better match here and below.
        |(config, desired), current| {
            let same = desired.name == current.name && desired.ruleset == current.ruleset;
            let same_index = config.rule_index.map(|index| {
                index == current.rule_index || current_rule_index(index) == Some(current.rule_index)
            });
            let [mac, current_mac] = [desired, current].map(|rule| rule.src_mac_address.as_deref());
            let same_source = if_set(mac, current_mac, is_same_mac);
            let same_traffic = matches_same_traffic(desired, current);
            let fit = Fit::named([same_index, same_source, Some(same_traffic)]);
            same.then(|| fit.likely(describes_rule(current)))
        },
        |(config, desired), current| updated_rule(config, desired, current),
    )?;
    run.write(&models, found).await?;

    run.spare(&mut rest, &deletes)?;
    run.prune(rest).await
}

/// Whether a firewall rule matches the traffic that the config's rule names,
/// apart from the MAC address that it comes from.
fn matches_same_traffic(desired: &FirewallRule, current: &FirewallRule) -> bool {
    let conditions = |rule: &FirewallRule| {
        let groups = [&rule.src_firewallgroup_ids, &rule.dst_firewallgroup_ids].map(|ids| {
            let mut ids = ids.clone();
            ids.sort_unstable();
            ids
        });
        let networks = [&rule.src_networkconf_id, &rule.dst_networkconf_id]
            .map(|id| id.clone().unwrap_or_default());
        let states =
            [rule.state_new, rule.state_established, rule.state_invalid, rule.state_related];
        (rule.protocol, groups, networks, states)
    };
    let values = |rule: &FirewallRule| {
        [&rule.src_address, &rule.src_port, &rule.dst_address, &rule.dst_port]
            .map(|value| value.clone().unwrap_or_default())
    };
    let values = values(desired).into_iter().zip(values(current));
    describes_conditions(current)
        && conditions(desired) == conditions(current)
        && values.into_iter().all(|(one, other)| is_same_list(&one, &other))
}

fn rule_models<'a>(
    rules: Vec<(FirewallRuleset, &'a FirewallRuleConfig)>,
    networks: &References,
    groups: &References,
) -> Result<Vec<(&'a FirewallRuleConfig, FirewallRule)>> {
    let mut models = Vec::new();
    for (ruleset, rule) in rules {
        let owner = format!("firewall rule {:?}", rule.name);
        let networks = networks.ids_of(&owner, rule.src_network.iter().chain(&rule.dst_network))?;
        let rule_groups = rule.src_firewallgroup.iter().chain(&rule.dst_firewallgroup);
        let groups = groups.ids_of(&owner, rule_groups)?;
        models.push((rule, rule.to_model(ruleset, &networks, &groups)?));
    }
    Ok(models)
}

async fn sync_port_forwards(run: &mut Run<'_>) -> Result<()> {
    let forwards = &run.config.port_forward;
    if forwards.is_empty() && !run.options.prune {
        return Ok(());
    }
    let existing = PortForwardService::new(run.client).list().await?;
    let models = forwards
        .iter()
        .map(|forward| Ok((forward, forward.to_model()?)))
        .collect::<Result<Vec<_>>>()?;
    let deletes = run.deletes(describes_port_forward);
    let (found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |_| None,
        |(config, desired), current| {
            let fit = Fit::named([
                Some(is_same_list(&desired.dst_port, &current.dst_port)),
                Some(desired.protocol == current.protocol),
                config.pfwd_interface.as_ref().map(|interface| *interface == current.interface),
                if_set(desired.src.as_deref(), source_in_force(current), is_same_list),
            ]);
            (desired.name == current.name).then(|| fit.likely(describes_port_forward(current)))
        },
        |(config, desired), current| updated_port_forward(config, desired, current),
    )?;
    run.write(&models, found).await?;

    run.spare(&mut rest, &deletes)?;
    run.prune(rest).await
}

/// Fails if the source that the config names would not be in force.
fn updated_port_forward(
    config: &PortForwardConfig,
    desired: &PortForward,
    current: &PortForward,
) -> Result<Option<PortForward>> {
    let unmanaged: &[&str] =
        if config.pfwd_interface.is_none() { &["pfwd_interface"] } else { &[] };
    let desired = with_source_limit(desired.clone(), current);
    let update = Desired::new(&desired)?.without(unmanaged).update(current)?;
    let source = source_in_force(update.as_ref().unwrap_or(current));
    if if_set(desired.src.as_deref(), source, is_same_list) == Some(false) {
        return Err(UnifiError::InvalidInput(format!(
            "port forward {:?} has a firewall group as its source, which this API can't take away; \
             remove it on the controller first",
            config.name
        )));
    }
    Ok(update)
}

/// The source that a port forward takes connections from, as a config has it, or
/// `None` if a firewall group limits it. What is stored may not be in force.
fn source_in_force(forward: &PortForward) -> Option<&str> {
    let field = |name| forward.extra.get(name);
    if field("src_limiting_enabled").is_some_and(|enabled| enabled == false) {
        return Some("any");
    }
    let has_type = is_set(field("src_limiting_type"));
    let has_group = is_set(field("src_firewallgroup_id"));
    if !limits_by_address(forward) || (has_group && !has_type) {
        return None;
    }
    forward.src.as_deref().filter(|source| !source.is_empty()).or(Some("any"))
}

/// Set the switches that newer controllers have beside the source, so that they
/// agree with it. A stored address does nothing while they are off.
fn with_source_limit(mut desired: PortForward, current: &PortForward) -> PortForward {
    let Some(source) = &desired.src else {
        return desired;
    };
    let limited = source != "any";
    if current.extra.contains_key("src_limiting_enabled") {
        desired.extra.insert("src_limiting_enabled".to_string(), limited.into());
    }
    if limited && !limits_by_address(current) {
        desired.extra.insert("src_limiting_type".to_string(), "ip".into());
    }
    desired
}

async fn sync_traffic_rules(run: &mut Run<'_>, networks: &References) -> Result<()> {
    let rules = &run.config.traffic_rules;
    if rules.is_empty() && !run.options.prune {
        return Ok(());
    }
    let existing = TrafficService::new(run.client).list().await;
    let existing = list_if_wanted(existing, !rules.is_empty())?;
    let models = rules
        .iter()
        .map(|rule| Ok((rule, traffic_rule_model(rule, networks)?)))
        .collect::<Result<Vec<_>>>()?;
    let deletes = run.deletes(describes_traffic_rule);
    let (mut found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |_| None,
        |(_, desired), current| {
            let fit = Fit::named([
                Some(desired.matching_target == current.matching_target),
                has_same_targets(desired, current),
                Some(has_same_devices(desired, current)),
            ]);
            let is_match = desired.description == current.description;
            is_match.then(|| fit.likely(describes_traffic_rule(current)))
        },
        |(config, desired), current| traffic_rule_update(config, desired, current),
    )?;
    for found in &mut found {
        if let Found::Changed { current, update } = found
            && update.schedule.is_some()
        {
            // So that an undo takes the new schedule back.
            current.schedule.get_or_insert_with(TrafficSchedule::always);
        }
    }
    run.write(&models, found).await?;

    // Leave rules alone that a config can't hold.
    run.spare(&mut rest, &deletes)?;
    run.prune(rest).await
}

/// The targets of a traffic rule that have a list, with its field.
const TARGET_LISTS: [(&str, &str); 5] = [
    ("APP", "app_ids"),
    ("APP_CATEGORY", "app_category_ids"),
    ("DOMAIN", "domains"),
    ("IP", "ip_addresses"),
    ("REGION", "regions"),
];

/// Leave the IP version of an address as it is stored, which may be not at all,
/// because the address says which it is.
fn keep_address_versions(desired: &mut TrafficRule, current: &TrafficRule) {
    let stored = &current.ip_addresses;
    for (index, address) in desired.ip_addresses.iter_mut().enumerate() {
        let is_same = |other: &&TrafficAddress| {
            let version = other.ip_version.as_deref().unwrap_or_default();
            let given = address.ip_version.as_deref().unwrap_or_default();
            other.ip_or_subnet == address.ip_or_subnet
                && (version.is_empty() || version.eq_ignore_ascii_case(given))
        };
        let same = stored.get(index).filter(is_same).or_else(|| stored.iter().find(is_same));
        if let Some(same) = same {
            address.ip_version.clone_from(&same.ip_version);
        }
    }
}

fn traffic_rule_update(
    config: &TrafficRuleConfig,
    desired: &TrafficRule,
    current: &TrafficRule,
) -> Result<Option<TrafficRule>> {
    let mut unmanaged = Vec::new();
    // Without a schedule, a rule applies at all times.
    if config.schedule.is_none() && current.schedule.is_none() {
        unmanaged.push("schedule");
    }
    // Only the list for the rule's target counts. A controller may have kept
    // the lists for earlier ones.
    if desired.matching_target == current.matching_target {
        let others = TARGET_LISTS.iter().filter(|(target, _)| *target != desired.matching_target);
        unmanaged.extend(others.map(|(_, list)| list));
    }
    // A config can't hold ranges, so they would match more than it says.
    let cleared: &[&str] = if desired.matching_target == "IP" { &["ip_ranges"] } else { &[] };
    let mut desired = desired.clone();
    keep_address_versions(&mut desired, current);
    if desired.bandwidth_limit.is_none() {
        // A limit that stays on would contradict the new action.
        desired.bandwidth_limit = current.bandwidth_limit.clone().filter(|limit| limit.enabled);
        if let Some(limit) = &mut desired.bandwidth_limit {
            limit.enabled = false;
        }
    }
    // Dates belong to the schedule that had them.
    let mode = |rule: &TrafficRule| rule.schedule.as_ref().map(|schedule| schedule.mode.clone());
    let dates: &[&str] =
        if mode(&desired) == mode(current) { &[] } else { &["date_start", "date_end"] };
    // A direction that the config doesn't limit has no limit.
    Desired::new(&desired)?
        .without(&unmanaged)
        .clearing(cleared)
        .clearing_in("schedule", dates)
        .clearing_in("bandwidth_limit", &["download_limit_kbps", "upload_limit_kbps"])
        .update(current)
}

fn traffic_rule_model(config: &TrafficRuleConfig, networks: &References) -> Result<TrafficRule> {
    let mut rule = config.to_model()?;
    let owner = format!("traffic rule {:?}", config.description);
    for network in rule.target_devices.iter_mut().filter_map(|target| target.network_id.as_mut()) {
        *network = networks.id_of(&owner, network)?;
    }
    Ok(rule)
}
