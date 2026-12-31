mod cli;

use clap::Parser;
use serde::Serialize;

use threatflux_unifi_sdk::config::load_config;
use threatflux_unifi_sdk::official::{NetworkApi, SiteApi};
use threatflux_unifi_sdk::sync::{
    SyncChange, SyncOptions, SyncReport, apply, apply_into, export_with_warnings,
};
use threatflux_unifi_sdk::types::Timeframe;
use threatflux_unifi_sdk::{
    ClientService, DeviceService, FirewallRule, FirewallService, PortForward, PortForwardService,
    SiteService, TrafficService, UnifiClient, VpnService, WireGuardPeer,
};

use cli::{
    Cli, ClientArgs, ClientCommand, ConnectionArgs, DeviceArgs, DeviceCommand, ExportArgs,
    FirewallArgs, FirewallCommand, PortForwardArgs, PortForwardCommand, SyncArgs, TrafficArgs,
    TrafficCommand, TunnelMode, UnifiCommand, VpnArgs, VpnCommand, WifiArgs, WifiCommand,
    WireGuardCommand,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        UnifiCommand::Sync(args) => handle_sync(args).await,
        UnifiCommand::Diff(args) => handle_diff(args).await,
        UnifiCommand::Export(args) => handle_export(&cli.connection, args).await,
        UnifiCommand::Status => handle_status(&cli.connection).await,
        UnifiCommand::Clients(args) => handle_clients(&cli.connection, args).await,
        UnifiCommand::Devices(args) => handle_devices(&cli.connection, args).await,
        UnifiCommand::Vpn(args) => handle_vpn(&cli.connection, args).await,
        UnifiCommand::Firewall(args) => handle_firewall(&cli.connection, args).await,
        UnifiCommand::Wifi(args) => handle_wifi(&cli.connection, args).await,
        UnifiCommand::PortForward(args) => handle_port_forward(&cli.connection, args).await,
        UnifiCommand::Traffic(args) => handle_traffic(&cli.connection, args).await,
    }
}

fn print_json(value: &impl Serialize) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Print what was left out or left in place on standard error.
fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

async fn handle_sync(args: SyncArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config)?;
    let client = config.unifi.connect().await?;
    let options = SyncOptions { dry_run: args.dry_run, prune: args.prune };
    let mut report = SyncReport::default();
    let result = apply_into(&client, &config, options, &mut report).await;
    print_warnings(&report.warnings);
    if let Err(error) = result {
        print_unfinished(&report, args.dry_run);
        return Err(error.into());
    }
    println!("{} changes (dry_run={})", report.changes.len(), args.dry_run);
    for change in &report.changes {
        println!("{}", describe(change));
    }
    Ok(())
}

fn describe(change: &SyncChange) -> String {
    format!("{:?} {:?}: {}", change.action, change.resource, change.name)
}

/// Say on standard error what a sync that failed had done by then. Changes that
/// were made stay in place.
fn print_unfinished(report: &SyncReport, dry_run: bool) {
    let state = if dry_run { "planned, not applied" } else { "applied before the error" };
    for change in &report.changes {
        eprintln!("{state}: {}", describe(change));
    }
    if let Some(change) = &report.uncertain {
        eprintln!(
            "uncertain: {}: the controller may have applied this, so check it there before you \
             run sync again",
            describe(change)
        );
    } else if dry_run || report.changes.is_empty() {
        eprintln!("nothing was applied");
    }
}

async fn handle_diff(args: SyncArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config)?;
    let client = config.unifi.connect().await?;
    let options = SyncOptions { dry_run: true, prune: args.prune };
    let plan = apply(&client, &config, options).await?;
    print_warnings(&plan.warnings);
    for change in &plan.changes {
        println!("{}", describe(change));
    }
    Ok(())
}

/// Fetch controller configuration and print it in the requested JSON or YAML format.
async fn handle_export(connection: &ConnectionArgs, args: ExportArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let (export, warnings) = export_with_warnings(&client).await?;
    print_warnings(&warnings);
    match args.format.as_str() {
        "json" => print_json(&export)?,
        _ => println!("{}", serde_saphyr::to_string(&export)?),
    }
    Ok(())
}

async fn handle_status(connection: &ConnectionArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let site = SiteService::new(&client).get_health().await?;
    let info = SiteService::new(&client).get_system_info().await?;
    print_json(&(site, info))?;
    Ok(())
}

async fn handle_clients(connection: &ConnectionArgs, args: ClientArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = ClientService::new(&client);
    match args.command {
        ClientCommand::List => {
            let clients = service.list_all().await?;
            print_json(&clients)?;
        }
        ClientCommand::Active => {
            let clients = service.list_online().await?;
            print_json(&clients)?;
        }
        ClientCommand::Block { mac } => {
            service.block(&mac).await?;
            println!("blocked {mac}");
        }
        ClientCommand::Unblock { mac } => {
            service.unblock(&mac).await?;
            println!("unblocked {mac}");
        }
    }
    Ok(())
}

async fn handle_devices(connection: &ConnectionArgs, args: DeviceArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = DeviceService::new(&client);
    match args.command {
        DeviceCommand::List => {
            let devices = service.list().await?;
            print_json(&devices)?;
        }
        DeviceCommand::Restart { mac } => {
            service.restart(&mac).await?;
            println!("restarted {mac}");
        }
        DeviceCommand::UpgradeAll => {
            let devices = service.list_upgradable().await?;
            for device in devices {
                service.upgrade(&device.mac_address).await?;
                println!("upgrade requested for {}", device.mac_address);
            }
        }
    }
    Ok(())
}

async fn handle_vpn(connection: &ConnectionArgs, args: VpnArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = VpnService::new(&client);
    match args.command {
        VpnCommand::Status => {
            let status = service.get_status().await?;
            print_json(&status)?;
        }
        VpnCommand::Wireguard(wg) => match wg.command {
            WireGuardCommand::ListClients => {
                let peers = service.list_wireguard_peers().await?;
                print_json(&peers)?;
            }
            WireGuardCommand::AddClient { name, public_key, server_id, address, tunnel } => {
                if matches!(tunnel, TunnelMode::Full) {
                    eprintln!("set AllowedIPs = 0.0.0.0/0, ::/0 on the client for a full tunnel");
                }
                let mut peer = WireGuardPeer::new(name, public_key);
                peer.server_id = Some(match server_id {
                    Some(server_id) => server_id,
                    None => only_wireguard_server(&service).await?,
                });
                peer.allowed_ips = address.into_iter().collect();
                let created = service.create_wireguard_peer(&peer).await?;
                print_json(&created)?;
            }
        },
    }
    Ok(())
}

async fn only_wireguard_server(service: &VpnService<'_>) -> anyhow::Result<String> {
    let servers = service.list_wireguard_servers().await?;
    match servers.as_slice() {
        [server] => {
            server.id.clone().ok_or_else(|| anyhow::anyhow!("the WireGuard server has no ID"))
        }
        servers => anyhow::bail!("{} WireGuard servers found, use --server-id", servers.len()),
    }
}

async fn handle_firewall(connection: &ConnectionArgs, args: FirewallArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = FirewallService::new(&client);
    match args.command {
        FirewallCommand::ListZones => {
            print_json(&official_site(&client).await?.firewall_zones().list_all(None).await?)
        }
        FirewallCommand::ListPolicies => {
            print_json(&official_site(&client).await?.firewall_policies().list_all(None).await?)
        }
        FirewallCommand::ListRules { ruleset: Some(ruleset) } => {
            print_json(&service.list_rules_by_ruleset(ruleset.into()).await?)
        }
        FirewallCommand::ListRules { ruleset: None } => print_json(&service.list_rules().await?),
        FirewallCommand::AddRule { name, ruleset, action, src, dst } => {
            let mut rule = FirewallRule::new(name, ruleset.into(), action.into());
            rule.src_address = src;
            rule.dst_address = dst;
            print_json(&service.create_rule(&rule).await?)
        }
    }
}

async fn handle_wifi(connection: &ConnectionArgs, args: WifiArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    match args.command {
        WifiCommand::List => {
            print_json(&official_site(&client).await?.wifi().list_all(None).await?)
        }
    }
}

/// The connected site in the official API.
async fn official_site(client: &UnifiClient) -> anyhow::Result<SiteApi<'_>> {
    Ok(NetworkApi::new(client).site_by_name(client.site()).await?)
}

async fn handle_port_forward(
    connection: &ConnectionArgs,
    args: PortForwardArgs,
) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = PortForwardService::new(&client);
    match args.command {
        PortForwardCommand::List => {
            let forwards = service.list().await?;
            print_json(&forwards)?;
        }
        PortForwardCommand::Add { name, port, fwd, fwd_port, protocol } => {
            let forward = PortForward::new(name, port.to_string(), fwd, fwd_port.to_string())
                .with_protocol(protocol.into());
            let created = service.create(&forward).await?;
            print_json(&created)?;
        }
    }
    Ok(())
}

async fn handle_traffic(connection: &ConnectionArgs, args: TrafficArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = TrafficService::new(&client);
    match args.command {
        TrafficCommand::Stats { hours } => {
            let end = time::OffsetDateTime::now_utc().unix_timestamp();
            let start = end - (i64::from(hours) * 3600);
            let stats = service.get_stats(Timeframe::Custom(start, end)).await?;
            print_json(&stats)?;
        }
    }
    Ok(())
}
