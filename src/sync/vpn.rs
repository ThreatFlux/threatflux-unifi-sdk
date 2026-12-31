//! The VPN section.

use crate::config::{SiteToSiteConfig, WireGuardConfig};
use crate::error::{Result, UnifiError};
use crate::models::vpn::VpnRecord;
use crate::models::{DHCP_DNS_FIELDS, SiteVpn, WireGuardPeer, WireGuardServer};
use crate::services::VpnService;
use crate::types::OpenEnum;

use super::compare::Desired;
use super::pairing::{Fit, match_records};
use super::references::References;
use super::spelling::{are_same_hosts, if_set, is_same_host};
use super::{Run, list_if_wanted, record_id};

/// Compare VPN records as the controller stores them.
fn updated_vpn<T: VpnRecord>(desired: &T, current: &T, unmanaged: &[&str]) -> Result<Option<T>> {
    Desired::new(&desired.to_record()?)?
        .without(unmanaged)
        .update(&current.to_record()?)?
        .map(T::from_record)
        .transpose()
}

/// Adds a new server to `networks`.
pub(super) async fn sync_wireguard(run: &mut Run<'_>, networks: &mut References) -> Result<()> {
    let Some(vpn) = &run.config.vpn else {
        return Ok(());
    };
    let Some(wireguard) = &vpn.wireguard else {
        if run.options.prune {
            let servers = VpnService::new(run.client).list_wireguard_servers().await?;
            warn_kept_servers(run, &servers);
        }
        return Ok(());
    };
    let server_id = sync_wireguard_server(run, wireguard, networks).await?;
    sync_wireguard_peers(run, wireguard, server_id).await
}

/// Adds new site-to-site VPNs to `networks`. Returns those to delete once
/// nothing refers to them, which are no longer in it.
pub(super) async fn sync_site_vpns(
    run: &mut Run<'_>,
    networks: &mut References,
) -> Result<Vec<SiteVpn>> {
    let config = run.config;
    let configs = config.vpn.as_ref().map(|vpn| vpn.site_to_site.as_slice());
    let Some(configs) = configs.filter(|configs| !configs.is_empty() || run.options.prune) else {
        return Ok(Vec::new());
    };
    let existing = VpnService::new(run.client).list_site_vpns().await?;
    let mut models = Vec::new();
    for vpn in configs {
        let model = vpn.to_model();
        // Reject what the controller can't store before anything is written.
        model.to_record()?;
        models.push((vpn, model));
    }
    let deletes = run.deletes(|vpn: &SiteVpn| vpn.vpn_type.is_known());
    let (found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |vpn| vpn.id.clone(),
        |(config, desired), current| {
            let same_type = desired.vpn_type == current.vpn_type;
            // A type that the config doesn't name is only a guess.
            let fit = Fit::named([
                config.vpn_type.map(|_| same_type),
                if_set(config.remote_ip.as_deref(), current.remote_host.as_deref(), is_same_host),
                (!config.remote_subnets.is_empty())
                    .then(|| are_same_hosts(&desired.remote_subnets, &current.remote_subnets)),
                config.psk.as_ref().map(|_| desired.psk == current.psk),
            ]);
            (desired.name == current.name).then(|| fit.likely(same_type))
        },
        |(config, desired), current| updated_site_vpn(config, desired, current),
    )?;
    networks.add(run.write(&models, found).await?);

    run.take_kept(&mut rest, &deletes);
    networks.remove(rest.iter().map(|vpn| &vpn.id));
    Ok(rest)
}

fn updated_site_vpn(
    config: &SiteToSiteConfig,
    desired: &SiteVpn,
    current: &SiteVpn,
) -> Result<Option<SiteVpn>> {
    let mut desired = desired.clone();
    if config.vpn_type.is_none() {
        desired.vpn_type = current.vpn_type;
        // Not every type can store what the config sets.
        desired.to_record()?;
    } else if desired.vpn_type != current.vpn_type {
        desired.check_new()?;
    }
    // A config can't choose the IKE version.
    let mut unmanaged = vec!["ipsec_key_exchange"];
    if config.remote_subnets.is_empty() {
        unmanaged.push("remote_vpn_subnets");
    }
    if config.remote_ip.is_none() {
        unmanaged.push("ipsec_peer_ip");
    }
    // The same type may be stored in another spelling.
    if desired.vpn_type == current.vpn_type {
        unmanaged.push("vpn_type");
    }
    updated_vpn(&desired, current, &unmanaged)
}

/// The server that a config means by a name, which only one may have.
pub(super) fn server_named<'a>(
    servers: &'a [WireGuardServer],
    name: &str,
) -> Result<Option<&'a WireGuardServer>> {
    let mut named = servers.iter().filter(|server| server.name == name);
    let server = named.next();
    if named.next().is_some() {
        return Err(UnifiError::InvalidInput(format!(
            "more than one WireGuard server has the name {name:?}"
        )));
    }
    Ok(server)
}

fn warn_kept_servers<'a>(
    run: &mut Run<'_>,
    servers: impl IntoIterator<Item = &'a WireGuardServer>,
) {
    for server in servers {
        run.warn_kept(server, "sync doesn't delete WireGuard servers");
    }
}

/// Returns the server's ID, which a plan that only creates it doesn't have.
async fn sync_wireguard_server(
    run: &mut Run<'_>,
    wireguard: &WireGuardConfig,
    networks: &mut References,
) -> Result<Option<String>> {
    let desired = wireguard.to_server();
    desired.to_record()?;
    let existing = VpnService::new(run.client).list_wireguard_servers().await?;
    let current = server_named(&existing, &desired.name)?;
    warn_kept_servers(run, existing.iter().filter(|server| server.name != desired.name));
    let Some(current) = current else {
        let created = run.create(&desired, None).await?;
        let id = created.as_ref().and_then(|(id, _)| id.clone());
        networks.add(created);
        return Ok(id);
    };

    // Leave what the config doesn't set as it is on the controller.
    let mut unmanaged = Vec::new();
    // The same DNS servers may be stored in other fields.
    let given = desired.dns_servers.iter().filter(|server| !server.is_empty());
    if wireguard.dns.is_empty() || given.eq(&current.dns_servers) {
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

/// How a peer on the controller fits one of the config. Names need not be unique,
/// but the key is.
fn peer_fit(desired: &WireGuardPeer, current: &WireGuardPeer) -> Option<Fit> {
    let addresses = |peer: &WireGuardPeer| peer.tunnel_addresses().unwrap_or_default();
    let ([ipv4, ipv6], [current_ipv4, current_ipv6]) = (addresses(desired), addresses(current));
    let fit = Fit::named([
        Some(desired.public_key == current.public_key),
        ipv4.map(|_| ipv4 == current_ipv4),
        ipv6.map(|_| ipv6 == current_ipv6),
    ]);
    // That one can't be disabled is no sign that another one is meant.
    let is_refused = !desired.enabled && !current.extra.contains_key("enabled");
    (desired.name == current.name).then(|| fit.likely(is_refused))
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
    run.seen.peer_ids.extend(existing.iter().map(|peer| peer.id.clone().unwrap_or_default()));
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
        run.deletes(|_| true),
        |_| None,
        |(_, desired), current| peer_fit(desired, current),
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
            // A peer without the switch is on and can't be disabled, even if
            // others have one.
            if !current.extra.contains_key("enabled") {
                desired.extra.remove("enabled");
            }
            updated_vpn(&desired, current, unmanaged)
        },
    )?;
    run.write(&models, found).await?;
    run.prune(rest).await
}
