//! Describing a site in a config file.
//!
//! A record that a config can't describe is left out, because the config would
//! describe a different one. Such records are not pruned either.

use serde_json::Value;
use tracing::warn;

use crate::client::UnifiClient;
use crate::config::convert::DHCP_DNS_FIELDS;
use crate::config::schema::{
    BandwidthLimitConfig, BlockedClientConfig, ClientGroupConfig, ClientsConfig, DhcpConfig,
    DhcpReservationConfig, DnsConfig, DnsFilteringConfig, DnsRecordConfig, FirewallConfig,
    FirewallGroupConfig, FirewallRuleConfig, MatchingTargetConfig, NetworkConfig,
    PortForwardConfig, PortForwardSourceConfig, ScheduleConfig, SiteToSiteConfig,
    TargetDevicesConfig, TrafficActionConfig, TrafficRuleConfig, UnifiConnectionConfig,
    UnifiDeclarativeConfig, VpnConfig, WireGuardClientConfig, WireGuardConfig,
};
use crate::error::{Result, UnifiError};
use crate::models::{
    Client, ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network,
    PortForward, SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::services::{
    ClientService, DhcpService, DnsService, FirewallService, NetworkService, PortForwardService,
    TrafficService, VpnService,
};
use crate::types::{DnsFilterLevel, FirewallRuleset, NetworkPurpose, OpenEnum};

use super::{References, dhcp_dns, dns_filtering, dns_settings, dns_upstream, is_local_network};

/// Export current configuration into a declarative config object.
///
/// What a config can't describe is left out with a logged warning. Use
/// [`export_with_warnings`] to get the warnings.
pub async fn export_config(client: &UnifiClient) -> Result<UnifiDeclarativeConfig> {
    let (config, warnings) = export_with_warnings(client).await?;
    for warning in warnings {
        warn!("{warning}");
    }
    Ok(config)
}

/// Export current configuration, with a line for everything that is left out.
pub async fn export_with_warnings(
    client: &UnifiClient,
) -> Result<(UnifiDeclarativeConfig, Vec<String>)> {
    let firewall_service = FirewallService::new(client);
    let vpn_service = VpnService::new(client);
    let client_service = ClientService::new(client);
    let mut warnings = Vec::new();

    let networks = NetworkService::new(client).list().await?;
    let firewall_groups = firewall_service.list_groups().await?;
    let firewall_rules = match firewall_service.list_rules().await {
        Err(UnifiError::NotSupported(reason)) => {
            warnings.push(format!("no firewall rules exported: {reason}"));
            Vec::new()
        }
        rules => rules?,
    };
    let port_forwards = PortForwardService::new(client).list().await?;
    let traffic_rules = TrafficService::new(client).list().await;
    let traffic_rules = exported("traffic rules", traffic_rules)?;
    let wireguard_servers = vpn_service.list_wireguard_servers().await?;
    let wireguard_peers = vpn_service.list_wireguard_peers().await;
    let wireguard_peers = exported("WireGuard clients", wireguard_peers)?;
    let site_vpns = vpn_service.list_site_vpns().await?;
    let dhcp_reservations = DhcpService::new(client).list_reservations().await?;
    let dns_records = DnsService::new(client).list().await;
    let dns_records = exported("DNS records", dns_records)?;
    let dns_settings = dns_settings(client).await?;
    let client_groups = client_service.list_groups().await?;
    let blocked_clients = client_service.list_blocked().await?;

    let network_names = References::to_networks(&networks);
    let group_names = References::to_groups(&firewall_groups);

    let config = UnifiDeclarativeConfig {
        unifi: export_connection(client),
        networks: export_networks(networks),
        firewall_groups: export_firewall_groups(firewall_groups, &mut warnings),
        firewall: export_firewall(firewall_rules, &network_names, &group_names, &mut warnings),
        port_forward: export_port_forwards(port_forwards, &mut warnings),
        traffic_rules: export_traffic_rules(&traffic_rules, &network_names, &mut warnings),
        vpn: Some(VpnConfig {
            wireguard: export_wireguard(&wireguard_servers, &wireguard_peers, &mut warnings),
            site_to_site: export_site_vpns(site_vpns, &mut warnings),
        }),
        dhcp_reservations: export_dhcp_reservations(dhcp_reservations, &network_names),
        dns: Some(export_dns(dns_records, dns_settings.as_ref(), &mut warnings)),
        clients: Some(export_clients(client_groups, blocked_clients)),
    };
    Ok((config, warnings))
}

/// Name the section if the controller has no such list. An empty section would
/// say that there are no records, and a later prune could delete them.
fn exported<T>(section: &str, records: Result<Vec<T>>) -> Result<Vec<T>> {
    records.map_err(|error| match error {
        UnifiError::NotFound(reason) => UnifiError::NotFound(format!(
            "can't export {section}, because the controller has no such list: {reason}"
        )),
        error => error,
    })
}

fn skipped(kind: &str, name: &str) -> String {
    format!("{kind} {name:?} not exported: a config can't describe it")
}

fn export_connection(client: &UnifiClient) -> UnifiConnectionConfig {
    let config = client.config();
    let with_key = client.uses_api_key();
    let login = |variable: &str| if with_key { String::new() } else { variable.to_string() };
    UnifiConnectionConfig {
        host: config.host.clone(),
        username: login("${UNIFI_USERNAME}"),
        password: login("${UNIFI_PASSWORD}"),
        api_key: with_key.then(|| "${UNIFI_API_KEY}".to_string()),
        site: config.site.clone(),
        verify_ssl: config.verify_ssl,
        timeout_secs: config.timeout_secs,
    }
}

fn export_networks(networks: Vec<Network>) -> Vec<NetworkConfig> {
    networks
        .into_iter()
        // VPN records have their own section and hold private keys.
        .filter(|net| is_local_network(net.purpose) || net.purpose == NetworkPurpose::Wan)
        .map(|mut net| {
            // Without servers, leave the list out: an empty one turns DNS off.
            let dns = Some(dhcp_dns(&net)).filter(|servers| !servers.is_empty());
            if dns.is_some() {
                net.extra.retain(|field, _| !DHCP_DNS_FIELDS.contains(&field.as_str()));
            }
            NetworkConfig {
                name: net.name,
                purpose: net.purpose,
                vlan_enabled: Some(net.vlan_enabled),
                vlan: net.vlan,
                subnet: net.subnet,
                gateway: net.gateway,
                dhcp: Some(DhcpConfig {
                    enabled: net.dhcp_enabled,
                    start: net.dhcp_start,
                    stop: net.dhcp_stop,
                    lease: net.dhcp_lease,
                    dns,
                }),
                domain: net.domain_name,
                igmp_snooping: net.igmp_snooping,
                networkgroup: Some(net.networkgroup),
                extra: net.extra,
            }
        })
        .collect()
}

fn export_firewall_groups(
    groups: Vec<FirewallGroup>,
    warnings: &mut Vec<String>,
) -> Vec<FirewallGroupConfig> {
    let mut configs = Vec::new();
    for group in groups {
        if group.group_type.is_known() {
            configs.push(FirewallGroupConfig {
                name: group.name,
                group_type: group.group_type,
                members: group.group_members,
            });
        } else {
            warnings.push(skipped("firewall group", &group.name));
        }
    }
    configs
}

/// Whether a field of a record that the model doesn't know has a value.
fn is_set(value: Option<&Value>) -> bool {
    !matches!(value, None | Some(Value::Null | Value::Bool(false)))
        && value.and_then(Value::as_str) != Some("")
}

/// Whether a config can describe a rule. It can't hold every condition, and
/// without one the rule would apply to more traffic.
pub(super) fn describes_rule(rule: &FirewallRule) -> bool {
    let whole_network = |id: &Option<String>, kind: &Option<String>| {
        id.as_deref().unwrap_or_default().is_empty()
            || matches!(kind.as_deref(), None | Some("" | "NETv4"))
    };
    rule.action.is_known()
        && rule.icmp_typename.as_deref().unwrap_or_default().is_empty()
        && rule.ipsec.is_none_or(|ipsec| ipsec.as_str().is_empty())
        && whole_network(&rule.src_networkconf_id, &rule.src_networkconf_type)
        && whole_network(&rule.dst_networkconf_id, &rule.dst_networkconf_type)
        && !is_set(rule.extra.get("protocol_match_excepted"))
}

fn export_firewall(
    rules: Vec<FirewallRule>,
    networks: &References,
    groups: &References,
    warnings: &mut Vec<String>,
) -> FirewallConfig {
    let network =
        |id: Option<String>| id.filter(|id| !id.is_empty()).map(|id| networks.name_of(&id));
    let group_names =
        |ids: Vec<String>| ids.iter().map(|id| groups.name_of(id)).collect::<Vec<_>>();
    let mut config = FirewallConfig::default();
    for rule in rules {
        let list = match rule.ruleset {
            FirewallRuleset::WanIn => &mut config.wan_in,
            FirewallRuleset::WanOut => &mut config.wan_out,
            FirewallRuleset::WanLocal => &mut config.wan_local,
            FirewallRuleset::LanIn => &mut config.lan_in,
            FirewallRuleset::LanOut => &mut config.lan_out,
            FirewallRuleset::LanLocal => &mut config.lan_local,
            FirewallRuleset::GuestIn => &mut config.guest_in,
            FirewallRuleset::GuestOut => &mut config.guest_out,
            FirewallRuleset::GuestLocal => &mut config.guest_local,
            FirewallRuleset::InterVlan => &mut config.inter_vlan,
            _ => {
                warnings.push(skipped(&format!("{} firewall rule", rule.ruleset), &rule.name));
                continue;
            }
        };
        if !describes_rule(&rule) {
            warnings.push(skipped(&format!("{} firewall rule", rule.ruleset), &rule.name));
            continue;
        }
        list.push(FirewallRuleConfig {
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
        });
    }
    config
}

/// Whether a config can describe a port forward. It can't if a firewall group
/// limits the source, which the forward would lose.
pub(super) fn describes_port_forward(forward: &PortForward) -> bool {
    let has_source = !matches!(forward.src.as_deref(), None | Some("" | "any"));
    let limits = |field| is_set(forward.extra.get(field));
    let by_address = matches!(
        forward.extra.get("src_limiting_type").and_then(Value::as_str),
        None | Some("" | "ip")
    );
    let has_group = forward
        .extra
        .iter()
        .any(|(field, value)| field.starts_with("src_firewall") && is_set(Some(value)));
    !has_group && by_address && (has_source || !limits("src_limiting_enabled"))
}

fn export_port_forwards(
    forwards: Vec<PortForward>,
    warnings: &mut Vec<String>,
) -> Vec<PortForwardConfig> {
    let mut configs = Vec::new();
    for forward in forwards {
        if !describes_port_forward(&forward) {
            warnings.push(skipped("port forward", &forward.name));
            continue;
        }
        configs.push(PortForwardConfig {
            name: forward.name,
            enabled: forward.enabled,
            src: match forward.src {
                Some(src) if src == "any" => Some(PortForwardSourceConfig::Any),
                Some(src) if !src.is_empty() => Some(PortForwardSourceConfig::Limited {
                    src_ip: Some(src),
                    src_firewallgroup: None,
                }),
                _ => None,
            },
            dst_port: forward.dst_port,
            fwd: forward.forward_ip,
            fwd_port: forward.forward_port,
            proto: forward.protocol,
            log: forward.log,
            pfwd_interface: Some(forward.interface),
        });
    }
    configs
}

fn export_traffic_rules(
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

pub(super) fn describes_traffic_rule(rule: &TrafficRule) -> bool {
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
    let [target] = rule.target_devices.as_slice() else {
        return None;
    };
    let target_devices = match (target.target_type.as_str(), &target.network_id, &target.client_mac)
    {
        ("ALL_CLIENTS", _, _) => TargetDevicesConfig::AllClients,
        ("NETWORK", Some(id), _) => TargetDevicesConfig::Network { network: networks.name_of(id) },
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
        Some(schedule)
            if schedule.mode == "EVERY_WEEK"
                && schedule.time_all_day != Some(true)
                && schedule.repeat_on_days.iter().all(OpenEnum::is_known) =>
        {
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

fn export_wireguard(
    servers: &[WireGuardServer],
    peers: &[WireGuardPeer],
    warnings: &mut Vec<String>,
) -> Option<WireGuardConfig> {
    let (server, others) = servers.split_first()?;
    for other in others {
        warnings.push(format!(
            "WireGuard server {:?} not exported: a config can describe only one",
            other.name
        ));
    }
    Some(WireGuardConfig {
        name: Some(server.name.clone()),
        enabled: server.enabled,
        port: Some(server.port),
        network: server.address.clone(),
        dns: server.dns_servers.clone(),
        allowed_networks: server.allowed_networks.clone(),
        clients: peers
            .iter()
            .filter(|peer| peer.server_id == server.id)
            .map(|peer| WireGuardClientConfig {
                name: peer.name.clone(),
                public_key: peer.public_key.clone(),
                preshared_key: peer.preshared_key.clone(),
                assigned_ip: peer.interface_ip.clone(),
                allowed_ips: peer.allowed_ips.clone(),
                enabled: peer.enabled,
            })
            .collect(),
    })
}

fn export_site_vpns(vpns: Vec<SiteVpn>, warnings: &mut Vec<String>) -> Vec<SiteToSiteConfig> {
    let mut configs = Vec::new();
    for vpn in vpns {
        if vpn.vpn_type.is_known() {
            configs.push(SiteToSiteConfig {
                name: vpn.name,
                enabled: vpn.enabled,
                vpn_type: Some(vpn.vpn_type),
                remote_ip: vpn.remote_host,
                remote_subnets: vpn.remote_subnets,
                local_subnets: vpn.local_subnets,
                psk: vpn.psk,
            });
        } else {
            warnings.push(skipped("site-to-site VPN", &vpn.name));
        }
    }
    configs
}

fn export_dhcp_reservations(
    reservations: Vec<DhcpReservation>,
    networks: &References,
) -> Vec<DhcpReservationConfig> {
    reservations
        .into_iter()
        .map(|reservation| DhcpReservationConfig {
            mac: reservation.mac_address,
            ip: reservation.ip_address,
            name: reservation.name,
            network: reservation
                .network_id
                .filter(|id| !id.is_empty())
                .map(|id| networks.name_of(&id)),
        })
        .collect()
}

fn export_dns(
    records: Vec<DnsRecord>,
    settings: Option<&Value>,
    warnings: &mut Vec<String>,
) -> DnsConfig {
    let mut configs = Vec::new();
    for record in records {
        if record.record_type.is_known() {
            configs.push(DnsRecordConfig {
                key: record.key,
                value: record.value,
                record_type: record.record_type,
                ttl: record.ttl,
                priority: record.priority,
                weight: record.weight,
                port: record.port,
            });
        } else {
            warnings.push(skipped("DNS record", &record.key));
        }
    }
    let filtering = settings.and_then(dns_filtering).and_then(|(enabled, level)| {
        let known = serde_json::from_value::<DnsFilterLevel>(level.into());
        if known.is_err() {
            warnings.push(format!(
                "DNS filtering not exported: a config can't hold the level {level:?}"
            ));
        }
        Some(DnsFilteringConfig { enabled, level: known.ok()? })
    });
    DnsConfig {
        records: configs,
        upstream: settings.map(dns_upstream).unwrap_or_default(),
        filtering,
    }
}

fn export_clients(groups: Vec<ClientGroup>, blocked: Vec<Client>) -> ClientsConfig {
    ClientsConfig {
        blocked: blocked
            .into_iter()
            .map(|client| BlockedClientConfig { mac: client.mac_address, note: client.note })
            .collect(),
        groups: groups
            .into_iter()
            .map(|group| ClientGroupConfig {
                name: group.name,
                qos_rate_max_down: group.qos_rate_max_down,
                qos_rate_max_up: group.qos_rate_max_up,
            })
            .collect(),
    }
}
