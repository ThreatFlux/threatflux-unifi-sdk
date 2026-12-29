//! The VPN section.

use crate::config::convert::DHCP_DNS_FIELDS;
use crate::config::{SiteToSiteConfig, WireGuardConfig};
use crate::error::Result;
use crate::models::SiteVpn;
use crate::models::vpn::VpnRecord;
use crate::services::VpnService;
use crate::types::OpenEnum;

use super::compare::{Desired, Found, match_records};
use super::{Run, deletable, list_if_wanted, record_id};

/// Compare VPN records as the controller stores them.
fn updated_vpn<T: VpnRecord>(desired: &T, current: &T, unmanaged: &[&str]) -> Result<Option<T>> {
    Desired::new(&desired.to_record()?)?
        .without(unmanaged)
        .update(&current.to_record()?)?
        .map(T::from_record)
        .transpose()
}

pub(super) async fn sync_wireguard(run: &mut Run<'_>) -> Result<()> {
    let Some(wireguard) = run.config.vpn.as_ref().and_then(|vpn| vpn.wireguard.as_ref()) else {
        return Ok(());
    };
    let server_id = sync_wireguard_server(run, wireguard).await?;
    sync_wireguard_peers(run, wireguard, server_id).await
}

/// The site-to-site VPNs of the config, with what the controller has for each.
#[derive(Default)]
pub(super) struct SiteVpns<'a> {
    pub(super) models: Vec<(&'a SiteToSiteConfig, SiteVpn)>,
    pub(super) found: Vec<Found<SiteVpn>>,
}

/// Returns the site-to-site VPNs to write, and those to delete once nothing
/// refers to them. A rule can refer to them, because they are networks too.
pub(super) async fn plan_site_vpns<'a>(run: &Run<'a>) -> Result<(SiteVpns<'a>, Vec<SiteVpn>)> {
    let config = run.config;
    let configs = config.vpn.as_ref().map(|vpn| vpn.site_to_site.as_slice());
    let Some(configs) = configs.filter(|configs| !configs.is_empty() || run.options.prune) else {
        return Ok((SiteVpns::default(), Vec::new()));
    };
    let existing = VpnService::new(run.client).list_site_vpns().await?;
    let mut models = Vec::new();
    for vpn in configs {
        let model = vpn.to_model();
        // Reject what the controller can't store before anything is written.
        model.to_record()?;
        models.push((vpn, model));
    }
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| u8::from(desired.name == current.name),
        |(config, desired), current| updated_site_vpn(config, desired, current),
    )?;
    rest.retain(|vpn| run.options.prune && vpn.vpn_type.is_known() && deletable(vpn));
    Ok((SiteVpns { models, found }, rest))
}

fn updated_site_vpn(
    config: &SiteToSiteConfig,
    desired: &SiteVpn,
    current: &SiteVpn,
) -> Result<Option<SiteVpn>> {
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
}

/// Returns the server's ID, which a plan that only creates it doesn't have.
async fn sync_wireguard_server(
    run: &mut Run<'_>,
    wireguard: &WireGuardConfig,
) -> Result<Option<String>> {
    let desired = wireguard.to_server();
    desired.to_record()?;
    let existing = VpnService::new(run.client).list_wireguard_servers().await?;
    let Some(current) = existing.iter().find(|server| server.name == desired.name) else {
        return run.create(&desired).await;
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
    let id = record_id(current)?;
    if let Some(update) = updated_vpn(&desired, current, &unmanaged)? {
        run.update(current, &update).await?;
    }
    Ok(Some(id))
}

async fn sync_wireguard_peers(
    run: &mut Run<'_>,
    wireguard: &WireGuardConfig,
    server_id: Option<String>,
) -> Result<()> {
    // Peers of other servers are not this config's to change. A server that
    // the plan only creates has none.
    let existing = match &server_id {
        Some(server_id) => {
            let service = VpnService::new(run.client);
            let peers = service.list_wireguard_peers_for_server(server_id).await;
            list_if_wanted(peers, !wireguard.clients.is_empty())?
        }
        None => Vec::new(),
    };
    let have_switch = existing.iter().any(|peer| peer.extra.contains_key("enabled"));
    let mut models: Vec<_> = wireguard.clients.iter().zip(wireguard.peers()).collect();
    for (_, peer) in &mut models {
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
        |(_, desired), current| u8::from(desired.name == current.name),
        |(config, desired), current| {
            let unmanaged: &[&str] =
                if config.allowed_ips.is_empty() { &["allowed_ips"] } else { &[] };
            // Only a new peer's addresses are taken from `allowed_ips`. One
            // that exists keeps those that the config leaves out.
            let mut desired = desired.clone();
            desired.id.clone_from(&current.id);
            desired.interface_ipv6.clone_from(&current.interface_ipv6);
            if desired.interface_ip.is_none() {
                desired.interface_ip.clone_from(&current.interface_ip);
            }
            updated_vpn(&desired, current, unmanaged)
        },
    )?;
    run.write(&models, found).await?;
    run.prune(rest).await
}
