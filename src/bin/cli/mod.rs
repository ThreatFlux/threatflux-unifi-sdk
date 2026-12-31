//! Command-line arguments.

mod verify_ssl;

use clap::{Args, Parser, Subcommand, ValueEnum};

use threatflux_unifi_sdk::types::{FirewallAction, FirewallRuleset, Protocol};
use threatflux_unifi_sdk::{UnifiClient, UnifiConfig};

use self::verify_ssl::{VerifySsl, VerifySslParser};

// No `Debug`, because the arguments hold credentials.
#[derive(Parser)]
#[command(name = "unifi-cli")]
#[command(about = "UniFi automation CLI for UDM Pro and UniFi OS devices", version)]
pub struct Cli {
    #[command(flatten)]
    pub connection: ConnectionArgs,

    #[command(subcommand)]
    pub command: UnifiCommand,
}

#[derive(Args, Clone)]
pub struct ConnectionArgs {
    /// `UniFi` controller host (IP or hostname)
    #[arg(long, env = "UNIFI_HOST")]
    pub host: Option<String>,

    /// `UniFi` username
    #[arg(long, env = "UNIFI_USERNAME")]
    pub username: Option<String>,

    /// `UniFi` password
    #[arg(long, env = "UNIFI_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,

    /// API key, used instead of a username and password
    #[arg(long, env = "UNIFI_API_KEY", hide_env_values = true)]
    pub api_key: Option<String>,

    /// Two-factor code, if the account needs one
    #[arg(long)]
    pub two_factor_code: Option<String>,

    /// `UniFi` site (default: default)
    #[arg(long, env = "UNIFI_SITE", default_value = "default")]
    pub site: String,

    /// Verify SSL certificates (default: only with an API key)
    #[arg(
        long,
        env = "UNIFI_VERIFY_SSL",
        value_name = "BOOL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = VerifySslParser
    )]
    pub verify_ssl: Option<VerifySsl>,

    /// Request timeout seconds
    #[arg(long, env = "UNIFI_TIMEOUT", default_value_t = 30)]
    pub timeout_secs: u64,
}

impl ConnectionArgs {
    /// The API key, if there is one.
    fn api_key(&self) -> Option<&str> {
        given(self.api_key.as_ref())
    }

    /// The settings, with those of the kind of sign-in where none is given.
    fn to_config(&self) -> anyhow::Result<UnifiConfig> {
        let host = required(self.host.as_ref(), "UNIFI_HOST or --host is required")?;
        let config = if self.api_key().is_some() {
            UnifiConfig::for_api_key(host)
        } else {
            let username = required(
                self.username.as_ref(),
                "UNIFI_USERNAME or --username is required without an API key",
            )?;
            let password = required(
                self.password.as_ref(),
                "UNIFI_PASSWORD or --password is required without an API key",
            )?;
            UnifiConfig::new(host, username, password)
        };
        let site = given(Some(&self.site)).unwrap_or("default");
        let verify_ssl = self.verify_ssl.and_then(|value| value.0).unwrap_or(config.verify_ssl);
        Ok(config.with_site(site).with_verify_ssl(verify_ssl).with_timeout(self.timeout_secs))
    }

    pub async fn connect(&self) -> anyhow::Result<UnifiClient> {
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

/// A setting that isn't empty. An empty variable counts as unset.
fn given(value: Option<&String>) -> Option<&str> {
    value.map(String::as_str).filter(|value| !value.is_empty())
}

fn required<'a>(value: Option<&'a String>, missing: &'static str) -> anyhow::Result<&'a str> {
    given(value).ok_or_else(|| anyhow::anyhow!(missing))
}

#[derive(Debug, Subcommand)]
pub enum UnifiCommand {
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
pub struct SyncArgs {
    /// Config file path
    #[arg(long)]
    pub config: String,

    /// Dry-run (no changes)
    #[arg(long)]
    pub dry_run: bool,

    /// Remove resources not in config
    #[arg(long)]
    pub prune: bool,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Output format (yaml or json)
    #[arg(long, default_value = "yaml")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct ClientArgs {
    #[command(subcommand)]
    pub command: ClientCommand,
}

#[derive(Debug, Subcommand)]
pub enum ClientCommand {
    List,
    Active,
    Block { mac: String },
    Unblock { mac: String },
}

#[derive(Debug, Args)]
pub struct DeviceArgs {
    #[command(subcommand)]
    pub command: DeviceCommand,
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    List,
    Restart { mac: String },
    UpgradeAll,
}

#[derive(Debug, Args)]
pub struct VpnArgs {
    #[command(subcommand)]
    pub command: VpnCommand,
}

#[derive(Debug, Subcommand)]
pub enum VpnCommand {
    Status,
    Wireguard(WireGuardArgs),
}

#[derive(Debug, Args)]
pub struct WireGuardArgs {
    #[command(subcommand)]
    pub command: WireGuardCommand,
}

#[derive(Debug, Subcommand)]
pub enum WireGuardCommand {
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
pub enum TunnelMode {
    Split,
    Full,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum FirewallRulesetArg {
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
pub enum FirewallActionArg {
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
pub enum ProtocolArg {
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
pub struct FirewallArgs {
    #[command(subcommand)]
    pub command: FirewallCommand,
}

#[derive(Debug, Subcommand)]
pub enum FirewallCommand {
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
pub struct WifiArgs {
    #[command(subcommand)]
    pub command: WifiCommand,
}

#[derive(Debug, Subcommand)]
pub enum WifiCommand {
    /// List `WiFi` networks
    List,
}

#[derive(Debug, Args)]
pub struct PortForwardArgs {
    #[command(subcommand)]
    pub command: PortForwardCommand,
}

#[derive(Debug, Subcommand)]
pub enum PortForwardCommand {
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
pub struct TrafficArgs {
    #[command(subcommand)]
    pub command: TrafficCommand,
}

#[derive(Debug, Subcommand)]
pub enum TrafficCommand {
    Stats { hours: u32 },
}
