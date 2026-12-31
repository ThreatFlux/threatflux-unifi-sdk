//! The networks section.

use crate::config::NetworkConfig;
use crate::error::{Result, UnifiError};
use crate::models::{DHCP_DNS_FIELDS, Network};
use crate::services::NetworkService;
use crate::types::NetworkPurpose;

use super::Run;
use super::compare::Desired;
use super::pairing::{Fit, match_records};
use super::references::References;
use super::spelling::{if_set, is_same_host};

/// Whether a network is a LAN, the only kind that sync deletes. VPN and WAN
/// records are stored in the same collection.
pub(super) const fn is_local_network(purpose: NetworkPurpose) -> bool {
    matches!(purpose, NetworkPurpose::Corporate | NetworkPurpose::Guest | NetworkPurpose::VlanOnly)
}

/// Whether a network belongs in the networks section.
pub(super) fn in_section(network: &Network) -> bool {
    is_local_network(network.purpose) || network.purpose == NetworkPurpose::Wan
}

/// The DNS servers that DHCP hands out, or none if it names the gateway.
pub(super) fn dhcp_dns(network: &Network) -> Vec<String> {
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
    } else if model.dhcp_dns_enabled == current.dhcp_dns_enabled
        && dhcp_dns(model) == dhcp_dns(current)
    {
        // The same servers may be stored in other fields.
        Ok(desired.without(&DHCP_DNS_FIELDS).without(&["dhcpd_dns_enabled"]))
    } else {
        Ok(desired.clearing(&DHCP_DNS_FIELDS))
    }
}

/// The network that a config describes, if it belongs in the networks section.
fn network_model(config: &NetworkConfig) -> Result<Network> {
    let network = config.to_model()?;
    if in_section(&network) {
        return Ok(network);
    }
    Err(UnifiError::InvalidInput(format!(
        "network {:?} has the purpose {}, which belongs in the vpn section",
        config.name, network.purpose
    )))
}

/// Returns all networks, and those to delete once nothing refers to them.
pub(super) async fn sync_networks(run: &mut Run<'_>) -> Result<(References, Vec<Network>)> {
    let mut existing = NetworkService::new(run.client).list().await?;
    let mut references = References::to_networks(&existing);
    // VPN records may have the name of a LAN.
    existing.retain(in_section);
    let models = run
        .config
        .networks
        .iter()
        .map(|network| Ok((network, network_model(network)?)))
        .collect::<Result<Vec<_>>>()?;
    let deletes = run.deletes(|network: &Network| is_local_network(network.purpose));
    let (found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |network| network.id.clone(),
        |(config, desired), current| {
            let is_wan = |network: &Network| network.purpose == NetworkPurpose::Wan;
            let fit = Fit::named([
                // One that is stored may be switched off.
                desired.vlan.map(|_| {
                    (desired.vlan, desired.vlan_enabled) == (current.vlan, current.vlan_enabled)
                }),
                if_set(desired.subnet.as_deref(), current.subnet.as_deref(), is_same_host),
                config.networkgroup.as_ref().map(|group| *group == current.networkgroup),
            ]);
            let same = desired.name == current.name && is_wan(desired) == is_wan(current);
            same.then_some(fit)
        },
        |(config, desired), current| desired_network(config, desired, current)?.update(current),
    )?;
    references.add(run.write(&models, found).await?);

    run.take_kept(&mut rest, &deletes);
    references.remove(rest.iter().map(|network| &network.id));
    Ok((references, rest))
}
