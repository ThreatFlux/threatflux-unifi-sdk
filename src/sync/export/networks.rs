//! Describing networks.

use serde_json::{Map, Value};

use crate::client::UnifiClient;
use crate::config::{DhcpConfig, NetworkConfig};
use crate::error::Result;
use crate::models::{DHCP_DNS_FIELDS, Network};
use crate::sync::networks::{dhcp_dns, in_section};

/// Read all networks, and describe those that belong in the section. VPN records
/// have their own and hold private keys.
pub(super) async fn export_networks(
    client: &UnifiClient,
) -> Result<(Vec<Network>, Vec<NetworkConfig>)> {
    let records: Vec<Value> = client.get("rest/networkconf").await?;
    let mut networks = Vec::new();
    let mut configs = Vec::new();
    for record in records {
        let network = serde_json::from_value(record.clone())?;
        if in_section(&network) {
            configs.push(export_network(&network, &record)?);
        }
        networks.push(network);
    }
    Ok((networks, configs))
}

fn export_network(network: &Network, record: &Value) -> Result<NetworkConfig> {
    let mut net = network.clone();
    // Without servers, leave the list out: an empty one turns DNS off.
    let dns = Some(dhcp_dns(&net)).filter(|servers| !servers.is_empty());
    if dns.is_some() {
        net.extra.retain(|field, _| !DHCP_DNS_FIELDS.contains(&field.as_str()));
    }
    let mut config = NetworkConfig {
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
    };
    let others = fields_without_a_setting(&config, network, record)?;
    config.extra.extend(others);
    Ok(config)
}

/// The fields that a network created from the config would get another value
/// for, such as the one that switches it off.
fn fields_without_a_setting(
    config: &NetworkConfig,
    network: &Network,
    record: &Value,
) -> Result<Map<String, Value>> {
    let created = serde_json::to_value(config.to_model()?)?;
    let mut fields: Map<String, Value> = serde_json::from_value(serde_json::to_value(network)?)?;
    fields.retain(|field, value| {
        let is_own = matches!(field.as_str(), "_id" | "site_id");
        // The servers are in `dhcp.dns`, unless they are turned off.
        let is_server = DHCP_DNS_FIELDS.contains(&field.as_str());
        // The model has a value for some that the controller didn't send.
        !is_own && !is_server && record.get(field).is_some() && created.get(field) != Some(value)
    });
    Ok(fields)
}
