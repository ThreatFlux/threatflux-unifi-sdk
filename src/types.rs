//! Common types used throughout the UniFi SDK.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::UnifiError;

/// A controller value that this SDK has no name for.
///
/// The enums in this module keep unknown values in an `Other` variant, so one
/// new value does not make a whole list unreadable, and writing the record
/// back sends the value the controller sent. It is stored inline to keep the
/// enums `Copy`, which limits it to 47 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OtherValue {
    len: u8,
    bytes: [u8; Self::MAX_LEN],
}

impl OtherValue {
    const MAX_LEN: usize = 47;

    /// The value as the controller sent it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or_default()
    }
}

impl FromStr for OtherValue {
    type Err = UnifiError;

    fn from_str(value: &str) -> Result<Self, UnifiError> {
        let too_long = || UnifiError::InvalidInput(format!("value is too long: {value:?}"));
        let mut bytes = [0; Self::MAX_LEN];
        bytes.get_mut(..value.len()).ok_or_else(too_long)?.copy_from_slice(value.as_bytes());
        let len = u8::try_from(value.len()).map_err(|_| too_long())?;
        Ok(Self { len, bytes })
    }
}

impl fmt::Debug for OtherValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for OtherValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An enum that keeps values it has no variant for.
pub(crate) trait OpenEnum {
    fn is_known(&self) -> bool;
}

/// Define a string enum with an [`OtherValue`] fallback.
///
/// Each variant names its wire value, then any older spellings that are still
/// read.
macro_rules! open_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $($(#[$variant_meta:meta])* $variant:ident = $wire:literal $(| $alias:literal)*,)+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
            /// A value this SDK has no name for.
            Other(OtherValue),
        }

        impl $name {
            /// The value as the controller spells it.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $wire,)+
                    Self::Other(value) => value.as_str(),
                }
            }
        }

        impl FromStr for $name {
            type Err = UnifiError;

            /// Accepts any value of up to 47 bytes; unknown ones become
            /// `Other`.
            fn from_str(value: &str) -> Result<Self, UnifiError> {
                match value {
                    $($wire $(| $alias)* => Ok(Self::$variant),)+
                    _ => value.parse().map(Self::Other),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = String::deserialize(deserializer)?;
                value.parse().map_err(serde::de::Error::custom)
            }
        }

        impl OpenEnum for $name {
            fn is_known(&self) -> bool {
                !matches!(self, Self::Other(_))
            }
        }
    };
}

/// Network protocol for firewall rules, port forwarding, etc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Protocol {
    /// All protocols.
    #[default]
    All,
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
    /// TCP and UDP.
    TcpUdp,
    /// ICMP.
    Icmp,
    /// ICMPv6.
    Icmpv6,
    /// GRE tunneling protocol.
    Gre,
    /// ESP (IPsec).
    Esp,
    /// AH (IPsec).
    Ah,
    /// SCTP.
    Sctp,
    /// Protocol by number.
    Number(u8),
    /// A protocol this SDK has no name for, such as `ospf`.
    Other(OtherValue),
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("all"),
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
            Self::TcpUdp => f.write_str("tcp_udp"),
            Self::Icmp => f.write_str("icmp"),
            Self::Icmpv6 => f.write_str("icmpv6"),
            Self::Gre => f.write_str("gre"),
            Self::Esp => f.write_str("esp"),
            Self::Ah => f.write_str("ah"),
            Self::Sctp => f.write_str("sctp"),
            Self::Number(number) => write!(f, "{number}"),
            Self::Other(value) => f.write_str(value.as_str()),
        }
    }
}

impl FromStr for Protocol {
    type Err = UnifiError;

    /// Accepts any value of up to 47 bytes; unknown ones become `Other`.
    fn from_str(value: &str) -> Result<Self, UnifiError> {
        Ok(match value {
            "all" => Self::All,
            "tcp" => Self::Tcp,
            "udp" => Self::Udp,
            "tcp_udp" => Self::TcpUdp,
            "icmp" => Self::Icmp,
            "icmpv6" => Self::Icmpv6,
            "gre" => Self::Gre,
            "esp" => Self::Esp,
            "ah" => Self::Ah,
            "sctp" => Self::Sctp,
            _ => match value.parse::<u8>() {
                // A spelling such as `006` is kept, so that it is written back.
                Ok(number) if number.to_string() == value => Self::Number(number),
                _ => Self::Other(value.parse()?),
            },
        })
    }
}

impl Serialize for Protocol {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Protocol {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum NumberOrName {
            Number(u8),
            Name(String),
        }
        match NumberOrName::deserialize(deserializer)? {
            NumberOrName::Number(number) => Ok(Self::Number(number)),
            NumberOrName::Name(name) => name.parse().map_err(serde::de::Error::custom),
        }
    }
}

open_enum! {
    /// Firewall action for rules.
    #[derive(Default)]
    FirewallAction {
        /// Accept the packet.
        #[default]
        Accept = "accept",
        /// Drop the packet silently.
        Drop = "drop",
        /// Reject the packet with ICMP response.
        Reject = "reject",
    }
}

open_enum! {
    /// Firewall ruleset types.
    FirewallRuleset {
        /// WAN inbound rules.
        WanIn = "WAN_IN",
        /// WAN outbound rules.
        WanOut = "WAN_OUT",
        /// WAN local rules (to the router itself).
        WanLocal = "WAN_LOCAL",
        /// LAN inbound rules.
        LanIn = "LAN_IN",
        /// LAN outbound rules.
        LanOut = "LAN_OUT",
        /// LAN local rules.
        LanLocal = "LAN_LOCAL",
        /// Guest inbound rules.
        GuestIn = "GUEST_IN",
        /// Guest outbound rules.
        GuestOut = "GUEST_OUT",
        /// Guest local rules.
        GuestLocal = "GUEST_LOCAL",
        /// Inter-VLAN rules.
        InterVlan = "INTER_VLAN",
        /// IPv6 WAN inbound rules.
        Wanv6In = "WANv6_IN",
        /// IPv6 WAN outbound rules.
        Wanv6Out = "WANv6_OUT",
        /// IPv6 WAN local rules.
        Wanv6Local = "WANv6_LOCAL",
        /// IPv6 LAN inbound rules.
        Lanv6In = "LANv6_IN",
        /// IPv6 LAN outbound rules.
        Lanv6Out = "LANv6_OUT",
        /// IPv6 LAN local rules.
        Lanv6Local = "LANv6_LOCAL",
        /// IPv6 guest inbound rules.
        Guestv6In = "GUESTv6_IN",
        /// IPv6 guest outbound rules.
        Guestv6Out = "GUESTv6_OUT",
        /// IPv6 guest local rules.
        Guestv6Local = "GUESTv6_LOCAL",
    }
}

open_enum! {
    /// Firewall group types.
    FirewallGroupType {
        /// IPv4 address group.
        AddressGroup = "address-group",
        /// IPv6 address group.
        Ipv6AddressGroup = "ipv6-address-group",
        /// Port group.
        PortGroup = "port-group",
    }
}

open_enum! {
    /// Network purpose types.
    #[derive(Default)]
    NetworkPurpose {
        /// Corporate network (standard LAN).
        #[default]
        Corporate = "corporate",
        /// Guest network with isolation.
        Guest = "guest",
        /// WAN interface.
        Wan = "wan",
        /// VLAN-only (no DHCP/routing).
        VlanOnly = "vlan-only",
        /// Remote user VPN network.
        RemoteUserVpn = "remote-user-vpn",
        /// Site-to-site VPN network.
        SiteVpn = "site-vpn",
        /// Connection to a VPN provider or remote VPN server.
        VpnClient = "vpn-client",
    }
}

/// Device types in UniFi ecosystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DeviceType {
    /// Unknown device type (default).
    #[default]
    Unknown,
    /// UniFi Dream Machine.
    Udm,
    /// UniFi Dream Machine Pro.
    UdmPro,
    /// UniFi Dream Machine SE.
    UdmSe,
    /// UniFi Dream Router.
    Udr,
    /// UniFi Switch.
    Usw,
    /// UniFi Access Point.
    Uap,
    /// UniFi Cloud Key.
    Uck,
    /// UniFi Security Gateway.
    Usg,
    /// UniFi Express.
    Uxg,
    /// Other/unknown device type.
    #[serde(untagged)]
    Other(String),
}

impl fmt::Display for DeviceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown => write!(f, "unknown"),
            Self::Udm => write!(f, "udm"),
            Self::UdmPro => write!(f, "udmpro"),
            Self::UdmSe => write!(f, "udmse"),
            Self::Udr => write!(f, "udr"),
            Self::Usw => write!(f, "usw"),
            Self::Uap => write!(f, "uap"),
            Self::Uck => write!(f, "uck"),
            Self::Usg => write!(f, "usg"),
            Self::Uxg => write!(f, "uxg"),
            Self::Other(s) => write!(f, "{s}"),
        }
    }
}

/// Device state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DeviceState {
    /// Device is online and connected.
    #[serde(rename = "1")]
    Connected,
    /// Device is offline/disconnected.
    #[serde(rename = "0")]
    #[default]
    Disconnected,
    /// Device is pending adoption.
    #[serde(rename = "2")]
    PendingAdoption,
    /// Device is upgrading firmware.
    #[serde(rename = "4")]
    Upgrading,
    /// Device is provisioning.
    #[serde(rename = "5")]
    Provisioning,
    /// Device heartbeat missed.
    #[serde(rename = "6")]
    HeartbeatMissed,
    /// Device is adopting.
    #[serde(rename = "7")]
    Adopting,
    /// Device adoption failed.
    #[serde(rename = "9")]
    AdoptionFailed,
    /// Device is isolated.
    #[serde(rename = "10")]
    Isolated,
}

open_enum! {
    /// `PoE` mode for switch ports.
    #[derive(Default)]
    PoeMode {
        /// `PoE` disabled.
        #[default]
        Off = "off",
        /// Auto `PoE` (802.3af/at).
        Auto = "auto",
        /// Passive 24V `PoE`.
        Passive24v = "pasv24" | "passive24v",
        /// Passthrough `PoE`.
        Passthrough = "passthrough",
    }
}

/// Time frame for statistics queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Timeframe {
    /// Last hour.
    Hour,
    /// Last 24 hours.
    #[default]
    Day,
    /// Last 7 days.
    Week,
    /// Last 30 days.
    Month,
    /// Last 365 days.
    Year,
    /// Custom range (start timestamp, end timestamp).
    Custom(i64, i64),
}

impl Timeframe {
    /// Get the start timestamp for this timeframe.
    #[must_use]
    pub fn start_timestamp(&self) -> i64 {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        match self {
            Self::Hour => now - 3600,
            Self::Day => now - 86400,
            Self::Week => now - 604_800,
            Self::Month => now - 2_592_000,
            Self::Year => now - 31_536_000,
            Self::Custom(start, _) => *start,
        }
    }

    /// Get the end timestamp for this timeframe.
    #[must_use]
    pub fn end_timestamp(&self) -> i64 {
        match self {
            Self::Custom(_, end) => *end,
            _ => time::OffsetDateTime::now_utc().unix_timestamp(),
        }
    }
}

open_enum! {
    /// Day of week for schedules.
    DayOfWeek {
        /// Monday.
        Mon = "mon",
        /// Tuesday.
        Tue = "tue",
        /// Wednesday.
        Wed = "wed",
        /// Thursday.
        Thu = "thu",
        /// Friday.
        Fri = "fri",
        /// Saturday.
        Sat = "sat",
        /// Sunday.
        Sun = "sun",
    }
}

open_enum! {
    /// `IPsec` match type for firewall rules.
    IpsecMatch {
        /// Match `IPsec` traffic.
        MatchIpsec = "match-ipsec",
        /// Match non-`IPsec` traffic.
        MatchNone = "match-none",
    }
}

/// DNS filtering level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsFilterLevel {
    /// No filtering.
    #[default]
    None,
    /// Work-appropriate filtering.
    Work,
    /// Family-safe filtering.
    Family,
}

impl fmt::Display for DnsFilterLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Work => write!(f, "work"),
            Self::Family => write!(f, "family"),
        }
    }
}

open_enum! {
    /// DNS record type.
    #[derive(Default)]
    DnsRecordType {
        /// A record (IPv4).
        #[default]
        A = "A" | "a",
        /// AAAA record (IPv6).
        Aaaa = "AAAA" | "Aaaa" | "aaaa",
        /// CNAME record.
        Cname = "CNAME" | "Cname" | "cname",
        /// MX record.
        Mx = "MX",
        /// NS record.
        Ns = "NS",
        /// PTR record.
        Ptr = "PTR",
        /// SOA record.
        Soa = "SOA",
        /// SRV record.
        Srv = "SRV",
        /// TXT record.
        Txt = "TXT",
    }
}

impl DnsRecordType {
    /// Whether the value is a host name or an address, and not a text.
    pub(crate) const fn has_host(self) -> bool {
        matches!(self, Self::A | Self::Aaaa | Self::Cname | Self::Mx | Self::Ns | Self::Srv)
    }
}

open_enum! {
    /// Site-to-site VPN type.
    #[derive(Default)]
    SiteVpnType {
        /// Auto-configured VPN.
        #[default]
        Auto = "auto",
        /// Manually configured `IPsec` VPN.
        Manual = "ipsec-vpn" | "manual",
        /// `OpenVPN` tunnel.
        OpenVpn = "openvpn-vpn",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_display() {
        assert_eq!(Protocol::All.to_string(), "all");
        assert_eq!(Protocol::Tcp.to_string(), "tcp");
        assert_eq!(Protocol::TcpUdp.to_string(), "tcp_udp");
        assert_eq!(Protocol::Number(47).to_string(), "47");
    }

    #[test]
    fn test_firewall_action_display() {
        assert_eq!(FirewallAction::Accept.to_string(), "accept");
        assert_eq!(FirewallAction::Drop.to_string(), "drop");
        assert_eq!(FirewallAction::Reject.to_string(), "reject");
    }

    #[test]
    fn test_firewall_ruleset_display() {
        assert_eq!(FirewallRuleset::WanIn.to_string(), "WAN_IN");
        assert_eq!(FirewallRuleset::LanOut.to_string(), "LAN_OUT");
        assert_eq!(FirewallRuleset::InterVlan.to_string(), "INTER_VLAN");
    }

    #[test]
    fn test_timeframe_timestamps() {
        let day = Timeframe::Day;
        let before = time::OffsetDateTime::now_utc().unix_timestamp();
        let start = day.start_timestamp();
        let end = day.end_timestamp();
        let after = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!((before..=after).contains(&(start + 86_400)));
        assert!((before..=after).contains(&end));

        let custom = Timeframe::Custom(-60, 60);
        assert_eq!(custom.start_timestamp(), -60);
        assert_eq!(custom.end_timestamp(), 60);
        let full_range = Timeframe::Custom(i64::MIN, i64::MAX);
        assert_eq!(full_range.start_timestamp(), i64::MIN);
        assert_eq!(full_range.end_timestamp(), i64::MAX);
    }

    #[test]
    fn test_protocol_serialize() {
        let tcp = Protocol::Tcp;
        let json = serde_json::to_string(&tcp).unwrap();
        assert_eq!(json, r#""tcp""#);

        let parsed: Protocol = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, Protocol::Tcp);
    }

    #[test]
    fn protocol_reads_every_form_a_controller_sends() {
        for (json, expected) in [("47", "\"47\""), ("\"47\"", "\"47\"")] {
            let protocol: Protocol = serde_json::from_str(json).unwrap();
            assert_eq!(protocol, Protocol::Number(47));
            assert_eq!(serde_json::to_string(&protocol).unwrap(), expected);
        }
        for name in ["", "ospf", "ipv6-icmp", "006", "+6", "256"] {
            let protocol: Protocol = name.parse().unwrap();
            assert!(matches!(protocol, Protocol::Other(_)));
            assert_eq!(serde_json::to_value(protocol).unwrap(), name);
        }
    }

    #[test]
    fn unknown_values_survive_a_round_trip() {
        fn round_trip<T: Serialize + for<'de> Deserialize<'de> + OpenEnum>(wire: &str) -> bool {
            let value: T = serde_json::from_value(wire.into()).unwrap();
            assert_eq!(serde_json::to_value(&value).unwrap(), wire);
            value.is_known()
        }
        assert!(round_trip::<NetworkPurpose>("vpn-client"));
        assert!(!round_trip::<NetworkPurpose>("new-purpose"));
        assert!(round_trip::<FirewallRuleset>("GUESTv6_LOCAL"));
        assert!(!round_trip::<IpsecMatch>(""));
        assert!(round_trip::<DnsRecordType>("AAAA"));
        assert!(round_trip::<PoeMode>("pasv24"));
        assert!("x".repeat(47).parse::<OtherValue>().is_ok());
        assert!("x".repeat(48).parse::<OtherValue>().is_err());
    }

    #[test]
    fn earlier_spellings_are_still_read() {
        assert_eq!("Cname".parse::<DnsRecordType>().unwrap(), DnsRecordType::Cname);
        assert_eq!("passive24v".parse::<PoeMode>().unwrap(), PoeMode::Passive24v);
    }
}
