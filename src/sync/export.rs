//! Describing a site in a config file.
//!
//! A record that a config can't describe is left out, because the config would
//! describe a different one. Such records are not pruned either.

mod networks;
mod traffic;

use serde_json::Value;
use tracing::warn;

use crate::client::UnifiClient;
use crate::config::{
    BlockedClientConfig, ClientGroupConfig, ClientsConfig, DhcpReservationConfig, DnsConfig,
    DnsFilteringConfig, DnsRecordConfig, FirewallConfig, FirewallGroupConfig, FirewallRuleConfig,
    PortForwardConfig, PortForwardSourceConfig, SiteToSiteConfig, UnifiConnectionConfig,
    UnifiDeclarativeConfig, VpnConfig, WireGuardClientConfig, WireGuardConfig,
};
use crate::error::{Result, UnifiError};
use crate::models::{
    Client, ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, PortForward,
    SiteVpn,
};
use crate::services::{
    ClientService, DnsService, FirewallService, PortForwardService, TrafficService, VpnService,
};
use crate::types::{DnsFilterLevel, FirewallRuleset, OpenEnum};

use self::networks::export_networks;
use self::traffic::export_traffic_rules;
pub(super) use self::traffic::{describes_traffic_rule, has_same_devices, has_same_targets};
use super::clients::exported_reservations;
use super::dns::{dns_filtering, dns_settings, dns_upstream};
use super::record_id;
use super::references::References;
use super::vpn::server_named;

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

    let (networks, network_configs) = export_networks(client).await?;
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
    let wireguard = export_wireguard(&vpn_service, &mut warnings).await?;
    let site_vpns = vpn_service.list_site_vpns().await?;
    let dhcp_reservations = exported_reservations(client).await?;
    let dns_records = DnsService::new(client).list().await;
    let dns_records = exported("DNS records", dns_records)?;
    let dns_settings = dns_settings(client).await?;
    let client_groups = client_service.list_groups().await?;
    let blocked_clients = client_service.list_blocked().await?;

    let network_names = References::to_networks(&networks);
    let group_names = References::to_groups(&firewall_groups);

    let config = UnifiDeclarativeConfig {
        unifi: export_connection(client),
        networks: network_configs,
        firewall_groups: export_firewall_groups(firewall_groups, &mut warnings),
        firewall: export_firewall(firewall_rules, &network_names, &group_names, &mut warnings),
        port_forward: export_port_forwards(port_forwards, &mut warnings),
        traffic_rules: export_traffic_rules(&traffic_rules, &network_names, &mut warnings),
        vpn: Some(VpnConfig {
            wireguard,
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
pub(super) fn is_set(value: Option<&Value>) -> bool {
    !matches!(value, None | Some(Value::Null | Value::Bool(false)))
        && value.and_then(Value::as_str) != Some("")
}

/// Whether a config can describe a rule. It can't hold every condition, and
/// without one the rule would apply to more traffic.
pub(super) fn describes_rule(rule: &FirewallRule) -> bool {
    rule.action.is_known() && describes_conditions(rule)
}

/// Whether a config can describe what a rule matches.
pub(super) fn describes_conditions(rule: &FirewallRule) -> bool {
    let whole_network = |id: &Option<String>, kind: &Option<String>| {
        id.as_deref().unwrap_or_default().is_empty()
            || matches!(kind.as_deref(), None | Some("" | "NETv4"))
    };
    rule.icmp_typename.as_deref().unwrap_or_default().is_empty()
        && rule.ipsec.is_none_or(|ipsec| ipsec.as_str().is_empty())
        && whole_network(&rule.src_networkconf_id, &rule.src_networkconf_type)
        && whole_network(&rule.dst_networkconf_id, &rule.dst_networkconf_type)
        && !is_set(rule.extra.get("protocol_match_excepted"))
}

/// The list for a ruleset, or `None` if a config has none.
const fn rules_of(
    config: &mut FirewallConfig,
    ruleset: FirewallRuleset,
) -> Option<&mut Vec<FirewallRuleConfig>> {
    Some(match ruleset {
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
        _ => return None,
    })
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
        let list = rules_of(&mut config, rule.ruleset).filter(|_| describes_rule(&rule));
        let Some(list) = list else {
            warnings.push(skipped(&format!("{} firewall rule", rule.ruleset), &rule.name));
            continue;
        };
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
/// limits the source, which the forward would lose, if the source is stored but
/// not in force, or if it is only for some of the site's addresses. A value that
/// isn't what is known for its field may be any of these.
pub(super) fn describes_port_forward(forward: &PortForward) -> bool {
    let has_source = !matches!(forward.src.as_deref(), None | Some("" | "any"));
    // An address that is stored but not in force can't be told from a limit.
    let agrees = match forward.extra.get("src_limiting_enabled") {
        None | Some(Value::Null) => true,
        Some(limits) => *limits == has_source,
    };
    let has_group = forward
        .extra
        .iter()
        .any(|(field, value)| field.starts_with("src_firewall") && is_set(Some(value)));
    !has_group && limits_by_address(forward) && agrees && is_for_all_addresses(forward)
}

/// Whether a field is missing, empty or has the text that sets no limit.
fn is_unlimited(value: Option<&Value>, text: &str) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(value)) => value.is_empty() || value == text,
        Some(_) => false,
    }
}

/// Whether the source of a port forward, if it has one, is an address.
pub(super) fn limits_by_address(forward: &PortForward) -> bool {
    is_unlimited(forward.extra.get("src_limiting_type"), "ip")
}

/// Whether a port forward is for all of the site's internet addresses. There can
/// be one address, or a list with one for each connection.
fn is_for_all_addresses(forward: &PortForward) -> bool {
    let lists_any = match forward.extra.get("destination_ips") {
        None | Some(Value::Null) => true,
        Some(Value::Array(entries)) => entries.iter().all(is_any_address),
        Some(_) => false,
    };
    lists_any && is_unlimited(forward.extra.get("destination_ip"), "any")
}

/// Whether an entry in the list of addresses says that it is for any. One that
/// doesn't, or has a field that isn't known, may be a limit.
fn is_any_address(entry: &Value) -> bool {
    entry.get("destination_ip").is_some_and(|address| address == "any" || address == "")
        && entry.as_object().is_some_and(|fields| {
            fields.keys().all(|field| ["destination_ip", "interface"].contains(&field.as_str()))
        })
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

async fn export_wireguard(
    service: &VpnService<'_>,
    warnings: &mut Vec<String>,
) -> Result<Option<WireGuardConfig>> {
    let servers = service.list_wireguard_servers().await?;
    // `sync` finds a server by its name, so it refuses one that several have.
    let server = servers.iter().find(|server| server_named(&servers, &server.name).is_ok());
    for other in &servers {
        let reason = if server_named(&servers, &other.name).is_err() {
            "another server has the same name"
        } else if server.is_some_and(|server| !std::ptr::eq(server, other)) {
            "a config can describe only one"
        } else {
            continue;
        };
        warnings.push(format!("WireGuard server {:?} not exported: {reason}", other.name));
    }
    let Some(server) = server else {
        return Ok(None);
    };
    // Read as `sync` does, so that a peer which it would prune isn't missing.
    let peers = service.list_wireguard_peers_for_server(&record_id(server)?).await;
    let peers = exported("WireGuard clients", peers)?;
    Ok(Some(WireGuardConfig {
        name: Some(server.name.clone()),
        enabled: server.enabled,
        port: Some(server.port),
        network: server.address.clone(),
        dns: server.dns_servers.clone(),
        allowed_networks: server.allowed_networks.clone(),
        clients: peers
            .iter()
            .map(|peer| WireGuardClientConfig {
                name: peer.name.clone(),
                public_key: peer.public_key.clone(),
                preshared_key: peer.preshared_key.clone(),
                assigned_ip: peer.interface_ip.clone(),
                allowed_ips: peer.allowed_ips.clone(),
                enabled: peer.enabled,
            })
            .collect(),
    }))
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
            // One that was deleted can't be referred to. Without it, `sync`
            // leaves the reservation as it is.
            network: reservation
                .network_id
                .filter(|id| networks.has(id))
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
                enabled: Some(record.enabled),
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
