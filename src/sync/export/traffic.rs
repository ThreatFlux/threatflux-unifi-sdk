//! Describing traffic rules in a config file.

use serde_json::Value;

use crate::config::{
    BandwidthLimitConfig, MatchingTargetConfig, ScheduleConfig, TargetDevicesConfig,
    TrafficActionConfig, TrafficRuleConfig,
};
use crate::models::TrafficRule;
use crate::models::traffic::{TrafficDomain, TrafficSchedule};
use crate::types::OpenEnum;

use super::{References, skipped};
use crate::sync::spelling::{are_same_hosts, is_same_mac};

pub(super) fn export_traffic_rules(
    rules: &[TrafficRule],
    networks: &References,
    warnings: &mut Vec<String>,
) -> Vec<TrafficRuleConfig> {
    let mut configs = Vec::new();
    for rule in rules {
        match traffic_rule_config(rule, networks) {
            Some(config) => configs.push(config),
            None => warnings.push(skipped("traffic rule", &rule.description)),
        }
    }
    configs
}

/// Whether a config can describe a traffic rule.
pub(in crate::sync) fn describes_traffic_rule(rule: &TrafficRule) -> bool {
    traffic_rule_config(rule, &References::to_networks(&[])).is_some()
}

/// Describe a traffic rule in a config, or return `None` if the config could
/// only describe a different rule.
fn traffic_rule_config(rule: &TrafficRule, networks: &References) -> Option<TrafficRuleConfig> {
    let limit = rule.bandwidth_limit.as_ref().filter(|limit| limit.enabled);
    let action = match (rule.action.as_str(), limit) {
        ("BLOCK", None) => TrafficActionConfig::Block,
        ("ALLOW", None) => TrafficActionConfig::Allow,
        ("RATE_LIMIT", Some(limit))
            if limit.download_kbps.is_some() || limit.upload_kbps.is_some() =>
        {
            TrafficActionConfig::Limit
        }
        _ => return None,
    };
    let schedule = rule.schedule.as_ref().filter(|schedule| schedule.mode != "ALWAYS");
    Some(TrafficRuleConfig {
        description: rule.description.clone(),
        enabled: rule.enabled,
        action,
        matching_target: matching_target_config(rule)?,
        target_devices: target_devices_config(rule, networks)?,
        schedule: match schedule {
            Some(schedule) => Some(schedule_config(schedule)?),
            None => None,
        },
        bandwidth_limit: limit.map(|limit| BandwidthLimitConfig {
            download_kbps: limit.download_kbps,
            upload_kbps: limit.upload_kbps,
        }),
    })
}

fn target_devices_config(rule: &TrafficRule, networks: &References) -> Option<TargetDevicesConfig> {
    let [target] = rule.target_devices.as_slice() else {
        return None;
    };
    match (target.target_type.as_str(), &target.network_id, &target.client_mac) {
        ("ALL_CLIENTS", _, _) => Some(TargetDevicesConfig::AllClients),
        ("NETWORK", Some(id), _) => {
            Some(TargetDevicesConfig::Network { network: networks.name_of(id) })
        }
        ("CLIENT", _, Some(mac)) => Some(TargetDevicesConfig::Client { mac: mac.clone() }),
        _ => None,
    }
}

/// Whether a traffic rule is for the devices that the config's rule names. Only
/// the fields for the type of its target count.
pub(in crate::sync) fn has_same_devices(desired: &TrafficRule, rule: &TrafficRule) -> bool {
    use TargetDevicesConfig::{AllClients, Client, Network};

    let devices = |rule| target_devices_config(rule, &References::to_networks(&[]));
    match (devices(desired), devices(rule)) {
        (Some(AllClients), Some(AllClients)) => true,
        (Some(Network { network: id }), Some(Network { network: other })) => id == other,
        (Some(Client { mac }), Some(Client { mac: other })) => is_same_mac(&mac, &other),
        _ => false,
    }
}

fn matching_target_config(rule: &TrafficRule) -> Option<MatchingTargetConfig> {
    Some(match rule.matching_target.as_str() {
        "INTERNET" => MatchingTargetConfig::AllTraffic,
        "APP" => {
            let [app] = rule.app_ids.as_slice() else { return None };
            MatchingTargetConfig::App { app_id: app.to_string() }
        }
        "APP_CATEGORY" => {
            let [category] = rule.app_category_ids.as_slice() else { return None };
            MatchingTargetConfig::AppCategory { category_id: category.to_string() }
        }
        "DOMAIN" if has_only_domains(rule) => MatchingTargetConfig::Domain {
            domains: rule.domains.iter().map(|domain| domain.domain.clone()).collect(),
        },
        "IP" if has_only_addresses(rule) => MatchingTargetConfig::IpAddress {
            addresses: rule.ip_addresses.iter().map(|ip| ip.ip_or_subnet.clone()).collect(),
        },
        "REGION" if !rule.regions.is_empty() => {
            MatchingTargetConfig::Region { regions: rule.regions.clone() }
        }
        _ => return None,
    })
}

/// Whether a traffic rule is for what the config's rule names, or `None` if that
/// is all traffic.
pub(in crate::sync) fn has_same_targets(desired: &TrafficRule, rule: &TrafficRule) -> Option<bool> {
    use MatchingTargetConfig::{AllTraffic, App, AppCategory, Domain, IpAddress, Region};

    let desired = matching_target_config(desired).filter(|target| !matches!(target, AllTraffic))?;
    Some(match (&desired, matching_target_config(rule)) {
        (App { app_id: id }, Some(App { app_id: other }))
        | (AppCategory { category_id: id }, Some(AppCategory { category_id: other })) => {
            *id == other
        }
        (Domain { domains: names }, Some(Domain { domains: others }))
        | (IpAddress { addresses: names }, Some(IpAddress { addresses: others }))
        | (Region { regions: names }, Some(Region { regions: others })) => {
            are_same_hosts(names, &others)
        }
        _ => false,
    })
}

/// Whether a rule for domains has any and no ports.
fn has_only_domains(rule: &TrafficRule) -> bool {
    let has_no_ports =
        |domain: &TrafficDomain| domain.ports.is_empty() && domain.port_ranges.is_empty();
    !rule.domains.is_empty() && rule.domains.iter().all(has_no_ports)
}

/// Whether a rule for IP addresses has any, no ports and no address ranges.
fn has_only_addresses(rule: &TrafficRule) -> bool {
    // Ranges in a shape that isn't known count too.
    let has_no_ranges = |ranges: &Value| ranges.is_null() || *ranges == Value::Array(Vec::new());
    !rule.ip_addresses.is_empty()
        && rule.extra.get("ip_ranges").is_none_or(has_no_ranges)
        && rule.ip_addresses.iter().all(|ip| ip.ports.is_empty() && ip.port_ranges.is_empty())
}

fn schedule_config(schedule: &TrafficSchedule) -> Option<ScheduleConfig> {
    let describable = schedule.mode == "EVERY_WEEK"
        && schedule.time_all_day != Some(true)
        && !schedule.repeat_on_days.is_empty()
        && schedule.repeat_on_days.iter().all(OpenEnum::is_known);
    if !describable {
        return None;
    }
    Some(ScheduleConfig {
        days: schedule.repeat_on_days.clone(),
        start_time: schedule.time_range_start.clone()?,
        end_time: schedule.time_range_end.clone()?,
    })
}
