use clap::builder::FalseyValueParser;
use clap::{Args, Parser, Subcommand, ValueEnum};

use threatflux_unifi_sdk::config::load_config;
use threatflux_unifi_sdk::official::NetworkApi;
use threatflux_unifi_sdk::sync::{
    SyncOptions, SyncReport, apply, apply_into, export_with_warnings,
};
use threatflux_unifi_sdk::types::{FirewallAction, FirewallRuleset, Protocol, Timeframe};
use threatflux_unifi_sdk::{
    ClientService, FirewallService, PortForward, PortForwardService, SiteService, TrafficService,
    UnifiClient, UnifiConfig, VpnService,
};

#[derive(Debug, Parser)]
#[command(name = "unifi-cli")]
#[command(about = "UniFi automation CLI for UDM Pro and UniFi OS devices", version)]
struct Cli {
    #[command(flatten)]
    connection: ConnectionArgs,

    #[command(subcommand)]
    command: UnifiCommand,
}

#[derive(Debug, Args, Clone)]
struct ConnectionArgs {
    /// `UniFi` controller host (IP or hostname)
    #[arg(long, env = "UNIFI_HOST")]
    host: Option<String>,

    /// `UniFi` username
    #[arg(long, env = "UNIFI_USERNAME")]
    username: Option<String>,

    /// `UniFi` password
    #[arg(long, env = "UNIFI_PASSWORD", hide_env_values = true)]
    password: Option<String>,

    /// API key, used instead of a username and password
    #[arg(long, env = "UNIFI_API_KEY", hide_env_values = true)]
    api_key: Option<String>,

    /// Two-factor code, if the account needs one
    #[arg(long)]
    two_factor_code: Option<String>,

    /// `UniFi` site (default: default)
    #[arg(long, env = "UNIFI_SITE", default_value = "default")]
    site: String,

    /// Verify SSL certificates (default: only with an API key)
    #[arg(
        long,
        env = "UNIFI_VERIFY_SSL",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = FalseyValueParser::new()
    )]
    verify_ssl: Option<bool>,

    /// Request timeout seconds
    #[arg(long, env = "UNIFI_TIMEOUT", default_value_t = 30)]
    timeout_secs: u64,
}

impl ConnectionArgs {
    /// The API key, if there is one. An empty variable counts as unset.
    fn api_key(&self) -> Option<&str> {
        self.api_key.as_deref().filter(|key| !key.is_empty())
    }

    fn to_config(&self) -> anyhow::Result<UnifiConfig> {
        let host =
            self.host.clone().ok_or_else(|| anyhow::anyhow!("UNIFI_HOST or --host is required"))?;
        let config = if self.api_key().is_some() {
            UnifiConfig::for_api_key(host)
        } else {
            let username = self.username.clone().ok_or_else(|| {
                anyhow::anyhow!("UNIFI_USERNAME or --username is required without an API key")
            })?;
            let password = self.password.clone().ok_or_else(|| {
                anyhow::anyhow!("UNIFI_PASSWORD or --password is required without an API key")
            })?;
            UnifiConfig::new(host, username, password)
        };
        let verify_ssl = self.verify_ssl.unwrap_or(config.verify_ssl);
        Ok(config
            .with_site(self.site.clone())
            .with_verify_ssl(verify_ssl)
            .with_timeout(self.timeout_secs))
    }

    async fn connect(&self) -> anyhow::Result<UnifiClient> {
        let config = self.to_config()?;
        let client = match (self.api_key(), &self.two_factor_code) {
            (Some(_), Some(_)) => {
                anyhow::bail!("--two-factor-code can't be used with an API key")
            }
            (Some(api_key), None) => UnifiClient::connect_with_api_key(config, api_key).await?,
            (None, Some(code)) => UnifiClient::connect_with_two_factor(config, code).await?,
            (None, None) => UnifiClient::connect(config).await?,
        };
        Ok(client)
    }
}

#[derive(Debug, Subcommand)]
enum UnifiCommand {
    /// Sync `UniFi` configuration from YAML
    Sync(SyncArgs),

    /// Show diff between desired config and controller
    Diff(SyncArgs),

    /// Export current controller configuration
    Export(ExportArgs),

    /// Show controller status and health
    Status,

    /// Client management
    Clients(ClientArgs),

    /// Device management
    Devices(DeviceArgs),

    /// VPN management
    Vpn(VpnArgs),

    /// Firewall management
    Firewall(FirewallArgs),

    /// `WiFi` networks (needs an API key)
    Wifi(WifiArgs),

    /// Port forwarding management
    PortForward(PortForwardArgs),

    /// Traffic statistics
    Traffic(TrafficArgs),
}

#[derive(Debug, Args)]
struct SyncArgs {
    /// Config file path
    #[arg(long)]
    config: String,

    /// Dry-run (no changes)
    #[arg(long)]
    dry_run: bool,

    /// Remove resources not in config
    #[arg(long)]
    prune: bool,
}

#[derive(Debug, Args)]
struct ExportArgs {
    /// Output format (yaml or json)
    #[arg(long, default_value = "yaml")]
    format: String,
}

#[derive(Debug, Args)]
struct ClientArgs {
    #[command(subcommand)]
    command: ClientCommand,
}

#[derive(Debug, Subcommand)]
enum ClientCommand {
    List,
    Active,
    Block { mac: String },
    Unblock { mac: String },
}

#[derive(Debug, Args)]
struct DeviceArgs {
    #[command(subcommand)]
    command: DeviceCommand,
}

#[derive(Debug, Subcommand)]
enum DeviceCommand {
    List,
    Restart { mac: String },
    UpgradeAll,
}

#[derive(Debug, Args)]
struct VpnArgs {
    #[command(subcommand)]
    command: VpnCommand,
}

#[derive(Debug, Subcommand)]
enum VpnCommand {
    Status,
    Wireguard(WireGuardArgs),
}

#[derive(Debug, Args)]
struct WireGuardArgs {
    #[command(subcommand)]
    command: WireGuardCommand,
}

#[derive(Debug, Subcommand)]
enum WireGuardCommand {
    ListClients,
    AddClient {
        name: String,
        #[arg(long)]
        public_key: String,
        /// Server ID (default: the only server)
        #[arg(long)]
        server_id: Option<String>,
        /// Address of the client in the tunnel
        #[arg(long)]
        address: Option<String>,
        /// Not sent: what a client routes through the tunnel is a setting of
        /// the client
        #[arg(long, default_value = "split")]
        tunnel: TunnelMode,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TunnelMode {
    Split,
    Full,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FirewallRulesetArg {
    WanIn,
    WanOut,
    WanLocal,
    LanIn,
    LanOut,
    LanLocal,
    GuestIn,
    GuestOut,
    GuestLocal,
    InterVlan,
}

impl From<FirewallRulesetArg> for FirewallRuleset {
    fn from(value: FirewallRulesetArg) -> Self {
        match value {
            FirewallRulesetArg::WanIn => Self::WanIn,
            FirewallRulesetArg::WanOut => Self::WanOut,
            FirewallRulesetArg::WanLocal => Self::WanLocal,
            FirewallRulesetArg::LanIn => Self::LanIn,
            FirewallRulesetArg::LanOut => Self::LanOut,
            FirewallRulesetArg::LanLocal => Self::LanLocal,
            FirewallRulesetArg::GuestIn => Self::GuestIn,
            FirewallRulesetArg::GuestOut => Self::GuestOut,
            FirewallRulesetArg::GuestLocal => Self::GuestLocal,
            FirewallRulesetArg::InterVlan => Self::InterVlan,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FirewallActionArg {
    Accept,
    Drop,
    Reject,
}

impl From<FirewallActionArg> for FirewallAction {
    fn from(value: FirewallActionArg) -> Self {
        match value {
            FirewallActionArg::Accept => Self::Accept,
            FirewallActionArg::Drop => Self::Drop,
            FirewallActionArg::Reject => Self::Reject,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProtocolArg {
    Tcp,
    Udp,
    TcpUdp,
}

impl From<ProtocolArg> for Protocol {
    fn from(value: ProtocolArg) -> Self {
        match value {
            ProtocolArg::Tcp => Self::Tcp,
            ProtocolArg::Udp => Self::Udp,
            ProtocolArg::TcpUdp => Self::TcpUdp,
        }
    }
}

#[derive(Debug, Args)]
struct FirewallArgs {
    #[command(subcommand)]
    command: FirewallCommand,
}

#[derive(Debug, Subcommand)]
enum FirewallCommand {
    /// List zones of the zone-based firewall (needs an API key)
    ListZones,
    /// List policies of the zone-based firewall (needs an API key)
    ListPolicies,
    /// List legacy rules
    ListRules {
        #[arg(long)]
        ruleset: Option<FirewallRulesetArg>,
    },
    /// Add a legacy rule
    AddRule {
        name: String,
        #[arg(long)]
        ruleset: FirewallRulesetArg,
        #[arg(long, default_value = "drop")]
        action: FirewallActionArg,
        #[arg(long)]
        src: Option<String>,
        #[arg(long)]
        dst: Option<String>,
    },
}

#[derive(Debug, Args)]
struct WifiArgs {
    #[command(subcommand)]
    command: WifiCommand,
}

#[derive(Debug, Subcommand)]
enum WifiCommand {
    /// List `WiFi` networks
    List,
}

#[derive(Debug, Args)]
struct PortForwardArgs {
    #[command(subcommand)]
    command: PortForwardCommand,
}

#[derive(Debug, Subcommand)]
enum PortForwardCommand {
    List,
    Add {
        name: String,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        fwd: String,
        #[arg(long = "fwd-port")]
        fwd_port: u16,
        #[arg(long, default_value = "tcp")]
        protocol: ProtocolArg,
    },
}

#[derive(Debug, Args)]
struct TrafficArgs {
    #[command(subcommand)]
    command: TrafficCommand,
}

#[derive(Debug, Subcommand)]
enum TrafficCommand {
    Stats { hours: u32 },
}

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

async fn handle_sync(args: SyncArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config)?;
    let client = config.unifi.connect().await?;
    let options = SyncOptions { dry_run: args.dry_run, prune: args.prune };
    let mut report = SyncReport::default();
    if let Err(error) = apply_into(&client, &config, options, &mut report).await {
        // These stay in place, so say what they are.
        for change in &report.changes {
            eprintln!(
                "before the error: {:?} {:?}: {}",
                change.action, change.resource, change.name
            );
        }
        return Err(error.into());
    }
    println!("{} changes (dry_run={})", report.changes.len(), args.dry_run);
    for change in report.changes {
        println!("{:?} {:?}: {}", change.action, change.resource, change.name);
    }
    Ok(())
}

async fn handle_diff(args: SyncArgs) -> anyhow::Result<()> {
    let config = load_config(&args.config)?;
    let client = config.unifi.connect().await?;
    let options = SyncOptions { dry_run: true, prune: args.prune };
    let plan = apply(&client, &config, options).await?;
    for change in plan.changes {
        println!("{:?} {:?}: {}", change.action, change.resource, change.name);
    }
    Ok(())
}

/// Fetch controller configuration and print it in the requested JSON or YAML format.
async fn handle_export(connection: &ConnectionArgs, args: ExportArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let (export, warnings) = export_with_warnings(&client).await?;
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
    match args.format.as_str() {
        "json" => println!("{}", serde_json::to_string_pretty(&export)?),
        _ => println!("{}", serde_saphyr::to_string(&export)?),
    }
    Ok(())
}

async fn handle_status(connection: &ConnectionArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let site = SiteService::new(&client).get_health().await?;
    let info = SiteService::new(&client).get_system_info().await?;
    println!("{}", serde_json::to_string_pretty(&(site, info))?);
    Ok(())
}

async fn handle_clients(connection: &ConnectionArgs, args: ClientArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    let service = ClientService::new(&client);
    match args.command {
        ClientCommand::List => {
            let clients = service.list_all().await?;
            println!("{}", serde_json::to_string_pretty(&clients)?);
        }
        ClientCommand::Active => {
            let clients = service.list_online().await?;
            println!("{}", serde_json::to_string_pretty(&clients)?);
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
    let service = threatflux_unifi_sdk::DeviceService::new(&client);
    match args.command {
        DeviceCommand::List => {
            let devices = service.list().await?;
            println!("{}", serde_json::to_string_pretty(&devices)?);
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
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        VpnCommand::Wireguard(wg) => match wg.command {
            WireGuardCommand::ListClients => {
                let peers = service.list_wireguard_peers().await?;
                println!("{}", serde_json::to_string_pretty(&peers)?);
            }
            WireGuardCommand::AddClient { name, public_key, server_id, address, tunnel } => {
                if matches!(tunnel, TunnelMode::Full) {
                    eprintln!("set AllowedIPs = 0.0.0.0/0, ::/0 on the client for a full tunnel");
                }
                let mut peer = threatflux_unifi_sdk::WireGuardPeer::new(name, public_key);
                peer.server_id = Some(match server_id {
                    Some(server_id) => server_id,
                    None => only_wireguard_server(&service).await?,
                });
                peer.allowed_ips = address.into_iter().collect();
                let created = service.create_wireguard_peer(&peer).await?;
                println!("{}", serde_json::to_string_pretty(&created)?);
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
            let site = NetworkApi::new(&client).site_by_name(client.site()).await?;
            let zones = site.firewall_zones().list_all(None).await?;
            println!("{}", serde_json::to_string_pretty(&zones)?);
        }
        FirewallCommand::ListPolicies => {
            let site = NetworkApi::new(&client).site_by_name(client.site()).await?;
            let policies = site.firewall_policies().list_all(None).await?;
            println!("{}", serde_json::to_string_pretty(&policies)?);
        }
        FirewallCommand::ListRules { ruleset } => {
            let rules = if let Some(ruleset) = ruleset {
                service.list_rules_by_ruleset(ruleset.into()).await?
            } else {
                service.list_rules().await?
            };
            println!("{}", serde_json::to_string_pretty(&rules)?);
        }
        FirewallCommand::AddRule { name, ruleset, action, src, dst } => {
            let mut rule =
                threatflux_unifi_sdk::FirewallRule::new(name, ruleset.into(), action.into());
            if let Some(src) = src {
                rule = rule.with_src_address(src);
            }
            if let Some(dst) = dst {
                rule = rule.with_dst_address(dst);
            }
            let created = service.create_rule(&rule).await?;
            println!("{}", serde_json::to_string_pretty(&created)?);
        }
    }
    Ok(())
}

async fn handle_wifi(connection: &ConnectionArgs, args: WifiArgs) -> anyhow::Result<()> {
    let client = connection.connect().await?;
    match args.command {
        WifiCommand::List => {
            let site = NetworkApi::new(&client).site_by_name(client.site()).await?;
            let networks = site.wifi().list_all(None).await?;
            println!("{}", serde_json::to_string_pretty(&networks)?);
        }
    }
    Ok(())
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
            println!("{}", serde_json::to_string_pretty(&forwards)?);
        }
        PortForwardCommand::Add { name, port, fwd, fwd_port, protocol } => {
            let forward = PortForward::new(name, port.to_string(), fwd, fwd_port.to_string())
                .with_protocol(protocol.into());
            let created = service.create(&forward).await?;
            println!("{}", serde_json::to_string_pretty(&created)?);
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
            println!("{}", serde_json::to_string_pretty(&stats)?);
        }
    }
    Ok(())
}
