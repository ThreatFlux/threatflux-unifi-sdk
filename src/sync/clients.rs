//! The DHCP reservations and clients sections.

use std::collections::HashSet;

use crate::config::convert::{checked_mac, normal_mac};
use crate::error::Result;
use crate::services::{ClientService, DhcpService};

use super::compare::{Desired, match_records};
use super::references::References;
use super::{ResourceKind, RollbackAction, Run, SyncAction, change, deletable};

pub(super) async fn sync_dhcp_reservations(run: &mut Run<'_>, networks: &References) -> Result<()> {
    let reservations = &run.config.dhcp_reservations;
    if reservations.is_empty() && !run.options.prune {
        return Ok(());
    }
    let existing = DhcpService::new(run.client).list_reservations().await?;
    let mut models = Vec::new();
    for desired in reservations {
        let owner = format!("DHCP reservation {}", desired.mac);
        let network = desired.network.as_ref();
        let network_id = network.map(|network| networks.id_of(&owner, network)).transpose()?;
        models.push((desired, desired.to_model(network_id)?));
    }
    let (found, rest) = match_records(
        &models,
        existing,
        |(_, desired), current| {
            u8::from(desired.mac_address.eq_ignore_ascii_case(&current.mac_address))
        },
        |(_, desired), current| Desired::new(desired)?.without(&["mac"]).update(current),
    )?;
    run.write(&models, found).await?;
    run.prune(rest).await
}

pub(super) async fn sync_client_groups(run: &mut Run<'_>) -> Result<()> {
    let Some(clients) = &run.config.clients else {
        return Ok(());
    };
    let existing = ClientService::new(run.client).list_groups().await?;
    let models: Vec<_> = clients.groups.iter().map(|group| (group, group.to_model())).collect();
    let (found, mut rest) = match_records(
        &models,
        existing,
        |(_, desired), current| u8::from(desired.name == current.name),
        |(_, desired), current| Desired::new(desired)?.update(current),
    )?;
    run.write(&models, found).await?;

    rest.retain(deletable);
    run.prune(rest).await
}

pub(super) async fn sync_blocked_clients(run: &mut Run<'_>) -> Result<()> {
    let Some(clients) = &run.config.clients else {
        return Ok(());
    };

    let service = ClientService::new(run.client);
    let desired = clients
        .blocked
        .iter()
        .map(|entry| checked_mac(&entry.mac))
        .collect::<Result<HashSet<_>>>()?;
    let existing: HashSet<String> = service
        .list_blocked()
        .await?
        .into_iter()
        .map(|client| normal_mac(&client.mac_address).unwrap_or(client.mac_address))
        .collect();

    for mac in desired.difference(&existing) {
        let change = change(ResourceKind::BlockedClient, SyncAction::Block, mac.clone());
        let undo = RollbackAction::SetClientBlocked { mac: mac.clone(), blocked: false };
        run.make(change, undo, service.block(mac)).await?;
    }

    if run.options.prune {
        for mac in existing.difference(&desired) {
            let change = change(ResourceKind::BlockedClient, SyncAction::Unblock, mac.clone());
            let undo = RollbackAction::SetClientBlocked { mac: mac.clone(), blocked: true };
            run.make(change, undo, service.unblock(mac)).await?;
        }
    }

    Ok(())
}
