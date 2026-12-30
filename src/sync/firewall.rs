//! The firewall groups, firewall rules, port forwards and traffic rules sections.

use crate::config::{FirewallRuleConfig, TrafficRuleConfig};
use crate::error::{Result, UnifiError};
use crate::models::traffic::TrafficSchedule;
use crate::models::{FirewallGroup, FirewallRule, PortForward, TrafficRule};
use crate::services::firewall::current_rule_index;
use crate::services::{FirewallService, PortForwardService, TrafficService};
use crate::types::{FirewallRuleset, OpenEnum};

use super::compare::Desired;
use super::export::{
    describes_port_forward, describes_rule, describes_traffic_rule, limits_by_address,
};
use super::pairing::{Found, match_records};
use super::references::References;
use super::{Run, deletable, list_if_wanted};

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
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| u8::from(desired.name == current.name),
        |(_, desired), current| Desired::new(desired)?.update(current),
    )?;
    references.add(run.write(&models, found).await?);

    rest.retain(|group| run.options.prune && group.group_type.is_known() && deletable(group));
    references.remove(rest.iter().map(|group| &group.id));
    Ok((references, rest))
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
    // It turns the match around, so it can't stay with another protocol.
    let excepted = "protocol_match_excepted";
    if model.protocol != current.protocol && current.extra.contains_key(excepted) {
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
    let (found, mut rest) = match_records(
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
    run.write(&models, found).await?;

    run.spare(&mut rest, |rule| describes_rule(rule) && deletable(rule))?;
    run.prune(rest).await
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
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            closeness(desired.name == current.name, describes_port_forward(current))
        },
        |(config, desired), current| {
            let unmanaged: &[&str] =
                if config.pfwd_interface.is_none() { &["pfwd_interface"] } else { &[] };
            let desired = with_source_limit(desired.clone(), current);
            Desired::new(&desired)?.without(unmanaged).update(current)
        },
    )?;
    run.write(&models, found).await?;

    run.spare(&mut rest, |forward| describes_port_forward(forward) && deletable(forward))?;
    run.prune(rest).await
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
    let (mut found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            let same = desired.description == current.description;
            closeness(same, describes_traffic_rule(current))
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
    run.spare(&mut rest, |rule| describes_traffic_rule(rule) && deletable(rule))?;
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
