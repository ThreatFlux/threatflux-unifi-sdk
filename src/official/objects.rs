//! Nested objects whose fields depend on a `type`, `mode` or similar field.
//!
//! Each is held as the JSON object that the API sent, so that writing it back
//! never loses a setting. The constructors build the documented forms.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::{Result, UnifiError};

macro_rules! object {
    ($(#[$meta:meta])* $name:ident by $kind:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Map<String, Value>);

        impl $name {
            /// Build the object from its kind and other fields.
            fn of<const N: usize>(kind: &str, fields: [(&str, Value); N]) -> Self {
                let mut object = Map::new();
                object.insert($kind.to_string(), kind.into());
                object.extend(fields.map(|(field, value)| (field.to_string(), value)));
                Self(object)
            }

            /// The field that tells which form the object has.
            #[must_use]
            pub fn kind(&self) -> &str {
                self.get($kind).and_then(Value::as_str).unwrap_or_default()
            }

            /// Get a field.
            #[must_use]
            pub fn get(&self, field: &str) -> Option<&Value> {
                self.0.get(field)
            }

            /// Set a field that has no method of its own.
            #[must_use]
            pub fn with(mut self, field: &str, value: impl Into<Value>) -> Self {
                self.0.insert(field.to_string(), value.into());
                self
            }
        }
    };
    ($(#[$meta:meta])* debug $name:ident by $kind:literal) => {
        object! { $(#[$meta])* $name by $kind }
        crate::redact::redacted_debug!($name);
    };
}

object! {
    /// What a firewall policy does with matching traffic.
    debug FirewallAction by "type"
}

impl FirewallAction {
    /// Allow the traffic, and optionally the replies to it.
    #[must_use]
    pub fn allow(return_traffic: bool) -> Self {
        Self::of("ALLOW", [("allowReturnTraffic", return_traffic.into())])
    }

    /// Drop the traffic.
    #[must_use]
    pub fn block() -> Self {
        Self::of("BLOCK", [])
    }

    /// Refuse the traffic with a reply to the sender.
    #[must_use]
    pub fn reject() -> Self {
        Self::of("REJECT", [])
    }
}

object! {
    /// Port or range of ports.
    debug PortMatch by "type"
}

impl PortMatch {
    /// Match one port.
    #[must_use]
    pub fn port(port: u16) -> Self {
        Self::of("PORT_NUMBER", [("value", port.into())])
    }

    /// Match all ports from `start` to `stop`.
    #[must_use]
    pub fn range(start: u16, stop: u16) -> Self {
        Self::of("PORT_NUMBER_RANGE", [("start", start.into()), ("stop", stop.into())])
    }
}

object! {
    /// Ports that a firewall policy matches.
    debug PortFilter by "type"
}

impl PortFilter {
    /// Match these ports.
    #[must_use]
    pub fn ports(ports: Vec<PortMatch>) -> Self {
        let items: Vec<Value> = ports.into_iter().map(|port| Value::Object(port.0)).collect();
        Self::of("PORTS", [("items", items.into()), ("matchOpposite", false.into())])
    }

    /// Match the ports of a traffic matching list.
    #[must_use]
    pub fn matching_list(list_id: impl Into<String>) -> Self {
        Self::of(
            "TRAFFIC_MATCHING_LIST",
            [("trafficMatchingListId", list_id.into().into()), ("matchOpposite", false.into())],
        )
    }

    /// Match everything except these ports.
    #[must_use]
    pub fn inverted(self) -> Self {
        self.with("matchOpposite", true)
    }
}

object! {
    /// Condition on the source or destination of a firewall policy, besides
    /// its zone.
    ///
    /// Every form can also be limited to ports with [`Self::with_ports`].
    debug TrafficFilter by "type"
}

impl TrafficFilter {
    /// Match networks by ID.
    #[must_use]
    pub fn networks(network_ids: &[&str]) -> Self {
        let filter = json!({ "networkIds": network_ids, "matchOpposite": false });
        Self::of("NETWORK", [("networkFilter", filter)])
    }

    /// Match IP addresses, subnets (`10.0.0.0/24`) and ranges
    /// (`10.0.0.1-10.0.0.9`).
    pub fn ip_addresses(addresses: &[&str]) -> Result<Self> {
        let items = addresses
            .iter()
            .map(|address| ip_match(address, "RANGE"))
            .collect::<Result<Vec<Value>>>()?;
        let filter = json!({ "type": "IP_ADDRESSES", "items": items, "matchOpposite": false });
        Ok(Self::of("IP_ADDRESS", [("ipAddressFilter", filter)]))
    }

    /// Match the addresses of a traffic matching list.
    #[must_use]
    pub fn ip_matching_list(list_id: &str) -> Self {
        let filter = json!({
            "type": "TRAFFIC_MATCHING_LIST",
            "trafficMatchingListId": list_id,
            "matchOpposite": false,
        });
        Self::of("IP_ADDRESS", [("ipAddressFilter", filter)])
    }

    /// Match only ports.
    #[must_use]
    pub fn ports(ports: PortFilter) -> Self {
        Self::of("PORT", [("portFilter", Value::Object(ports.0))])
    }

    /// Match devices by MAC address. Only for a source.
    #[must_use]
    pub fn mac_addresses(mac_addresses: &[&str]) -> Self {
        let filter = json!({ "macAddresses": mac_addresses });
        Self::of("MAC_ADDRESS", [("macAddressFilter", filter)])
    }

    /// Match domain names. Only for a destination.
    #[must_use]
    pub fn domains(domains: &[&str]) -> Self {
        let filter = json!({ "type": "SPECIFIC", "domains": domains });
        Self::of("DOMAIN", [("domainFilter", filter)])
    }

    /// Match applications by ID, see `NetworkApi::dpi_applications`. Only for a
    /// destination.
    #[must_use]
    pub fn applications(application_ids: &[u32]) -> Self {
        let filter = json!({ "applicationIds": application_ids });
        Self::of("APPLICATION", [("applicationFilter", filter)])
    }

    /// Match application categories by ID, see `NetworkApi::dpi_categories`.
    /// Only for a destination.
    #[must_use]
    pub fn application_categories(category_ids: &[u32]) -> Self {
        let filter = json!({ "applicationCategoryIds": category_ids });
        Self::of("APPLICATION_CATEGORY", [("applicationCategoryFilter", filter)])
    }

    /// Match regions by two-letter country code.
    #[must_use]
    pub fn regions(regions: &[&str]) -> Self {
        Self::of("REGION", [("regionFilter", json!({ "regions": regions }))])
    }

    /// Match clients of VPN servers, by server ID.
    #[must_use]
    pub fn vpn_servers(server_ids: &[&str]) -> Self {
        let filter = json!({ "vpnServerIds": server_ids, "matchOpposite": false });
        Self::of("VPN_SERVER", [("vpnServerFilter", filter)])
    }

    /// Match a site-to-site VPN tunnel by ID.
    #[must_use]
    pub fn vpn_tunnel(tunnel_id: &str) -> Self {
        let filter = json!({ "siteToSiteVpnTunnelId": tunnel_id });
        Self::of("SITE_TO_SITE_VPN_TUNNEL", [("siteToSiteVpnTunnelFilter", filter)])
    }

    /// Match only these ports as well.
    #[must_use]
    pub fn with_ports(self, ports: PortFilter) -> Self {
        self.with("portFilter", ports.0)
    }
}

object! {
    /// IP version and protocol that a firewall policy matches.
    debug IpProtocolScope by "ipVersion"
}

impl IpProtocolScope {
    /// Match IPv4 and IPv6.
    #[must_use]
    pub fn any() -> Self {
        Self::of("IPV4_AND_IPV6", [])
    }

    /// Match only IPv4.
    #[must_use]
    pub fn ipv4() -> Self {
        Self::of("IPV4", [])
    }

    /// Match only IPv6.
    #[must_use]
    pub fn ipv6() -> Self {
        Self::of("IPV6", [])
    }

    /// Match TCP and UDP.
    #[must_use]
    pub fn with_tcp_and_udp(self) -> Self {
        self.with("protocolFilter", json!({ "type": "PRESET", "preset": { "name": "TCP_UDP" } }))
    }

    /// Match one protocol by its name in lower case, such as `tcp` or `icmp`.
    #[must_use]
    pub fn with_protocol(self, name: &str) -> Self {
        let filter = json!({
            "type": "NAMED_PROTOCOL", "protocol": { "name": name }, "matchOpposite": false
        });
        self.with("protocolFilter", filter)
    }

    /// Match one protocol by its number.
    #[must_use]
    pub fn with_protocol_number(self, number: u8) -> Self {
        let filter = json!({
            "type": "PROTOCOL_NUMBER", "protocolNumber": number, "matchOpposite": false
        });
        self.with("protocolFilter", filter)
    }
}

object! {
    /// When a firewall policy applies. Times are `HH:MM`, dates `YYYY-MM-DD`
    /// and days in the form `MONDAY`.
    debug FirewallSchedule by "mode"
}

impl FirewallSchedule {
    /// Apply every day between two times.
    #[must_use]
    pub fn every_day(start: &str, stop: &str) -> Self {
        Self::of("EVERY_DAY", [("timeFilter", time_filter(start, stop))])
    }

    /// Apply on some days of each week, between two times or for the whole day.
    #[must_use]
    pub fn every_week(days: &[&str], times: Option<(&str, &str)>) -> Self {
        let schedule = Self::of("EVERY_WEEK", [("repeatOnDays", days.into())]);
        match times {
            Some((start, stop)) => schedule.with("timeFilter", time_filter(start, stop)),
            None => schedule,
        }
    }

    /// Apply on one date between two times.
    #[must_use]
    pub fn once(date: &str, start: &str, stop: &str) -> Self {
        let fields = [("date", date.into()), ("timeFilter", time_filter(start, stop))];
        Self::of("ONE_TIME_ONLY", fields)
    }
}

fn time_filter(start: &str, stop: &str) -> Value {
    json!({ "startTime": start, "stopTime": stop })
}

object! {
    /// Address or port of a traffic matching list.
    debug MatchItem by "type"
}

impl MatchItem {
    /// Match one port.
    #[must_use]
    pub fn port(port: u16) -> Self {
        Self::of("PORT_NUMBER", [("value", port.into())])
    }

    /// Match all ports from `start` to `stop`.
    #[must_use]
    pub fn port_range(start: u16, stop: u16) -> Self {
        Self::of("PORT_NUMBER_RANGE", [("start", start.into()), ("stop", stop.into())])
    }

    /// Match an IP address, a subnet (`10.0.0.0/24`) or a range
    /// (`10.0.0.1-10.0.0.9`).
    pub fn ip(address: &str) -> Result<Self> {
        match ip_match(address, "IP_ADDRESS_RANGE")? {
            Value::Object(item) => Ok(Self(item)),
            _ => Err(UnifiError::InvalidInput(format!("not an IP address: {address:?}"))),
        }
    }
}

/// Describe an address, subnet or range. The kinds of list differ in the name
/// they have for a range.
fn ip_match(address: &str, range: &str) -> Result<Value> {
    let ip = |text: &str| text.parse::<IpAddr>().ok();
    if ip(address).is_some() {
        return Ok(json!({ "type": "IP_ADDRESS", "value": address }));
    }
    if let Some((network, prefix)) = address.split_once('/')
        && let Some(network) = ip(network)
        && prefix.parse::<u8>().is_ok_and(|bits| bits <= if network.is_ipv4() { 32 } else { 128 })
    {
        return Ok(json!({ "type": "SUBNET", "value": address }));
    }
    if let Some((start, stop)) = address.split_once('-')
        && let (Some(first), Some(last)) = (ip(start), ip(stop))
        && first.is_ipv4() == last.is_ipv4()
        && first <= last
    {
        return Ok(json!({ "type": range, "start": start, "stop": stop }));
    }
    Err(UnifiError::InvalidInput(format!("not an IP address, subnet or range: {address:?}")))
}

object! {
    /// Condition on the source or destination of an ACL rule.
    debug AclEndpoint by "type"
}

impl AclEndpoint {
    /// Match IP addresses and subnets. Only for an IPv4 rule.
    #[must_use]
    pub fn ip_addresses(addresses: &[&str]) -> Self {
        Self::of("IP_ADDRESSES_OR_SUBNETS", [("ipAddressesOrSubnets", addresses.into())])
    }

    /// Match networks by ID. Only for an IPv4 rule.
    #[must_use]
    pub fn networks(network_ids: &[&str]) -> Self {
        Self::of("NETWORKS", [("networkIds", network_ids.into())])
    }

    /// Match ports. Only for an IPv4 rule.
    #[must_use]
    pub fn ports(ports: &[u16]) -> Self {
        Self::of("PORTS", [("portFilter", ports.into())])
    }

    /// Match MAC addresses. Only for a MAC rule.
    #[must_use]
    pub fn mac_addresses(mac_addresses: &[&str]) -> Self {
        Self::of("MAC_ADDRESSES", [("macAddresses", mac_addresses.into())])
    }

    /// Match only these ports as well.
    #[must_use]
    pub fn with_ports(self, ports: &[u16]) -> Self {
        self.with("portFilter", ports)
    }
}

object! {
    /// Devices that a setting applies to.
    debug DeviceFilter by "type"
}

impl DeviceFilter {
    /// Choose devices by ID.
    #[must_use]
    pub fn devices(device_ids: &[&str]) -> Self {
        Self::of("DEVICES", [("deviceIds", device_ids.into())])
    }

    /// Choose devices by the ID of their tags. Only for WiFi.
    #[must_use]
    pub fn tags(tag_ids: &[&str]) -> Self {
        Self::of("DEVICE_TAGS", [("deviceTagIds", tag_ids.into())])
    }
}

object! {
    /// Network that WiFi clients join.
    debug WifiNetwork by "type"
}

impl WifiNetwork {
    /// The network without a VLAN that the access point is on.
    #[must_use]
    pub fn native() -> Self {
        Self::of("NATIVE", [])
    }

    /// A network by ID.
    #[must_use]
    pub fn specific(network_id: &str) -> Self {
        Self::of("SPECIFIC", [("networkId", network_id.into())])
    }
}

object! {
    /// How WiFi clients sign in. Not shown by `Debug`, because it holds the
    /// passphrase.
    WifiSecurity by "type"
}

impl std::fmt::Debug for WifiSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WifiSecurity").field("type", &self.kind()).finish_non_exhaustive()
    }
}

impl WifiSecurity {
    /// No encryption.
    #[must_use]
    pub fn open() -> Self {
        Self::of("OPEN", [])
    }

    /// WPA2 with a passphrase.
    #[must_use]
    pub fn wpa2(passphrase: &str) -> Self {
        Self::of("WPA2_PERSONAL", [("passphrase", passphrase.into())])
    }

    /// WPA3 with a passphrase.
    #[must_use]
    pub fn wpa3(passphrase: &str) -> Self {
        let fields = [("passphrase", passphrase.into()), ("saeConfiguration", sae())];
        Self::of("WPA3_PERSONAL", fields)
    }

    /// WPA3 with a passphrase, and WPA2 for clients without WPA3.
    #[must_use]
    pub fn wpa2_and_wpa3(passphrase: &str) -> Self {
        Self::of(
            "WPA2_WPA3_PERSONAL",
            [
                ("passphrase", passphrase.into()),
                ("pmfMode", "OPTIONAL".into()),
                ("saeConfiguration", sae()),
                ("wpa3FastRoamingEnabled", false.into()),
            ],
        )
    }
}

/// WPA3 settings that the API requires, with the usual values.
fn sae() -> Value {
    json!({ "anticloggingThresholdSeconds": 5, "syncTimeSeconds": 5 })
}

object! {
    /// DHCP settings of a network.
    debug DhcpConfiguration by "mode"
}

impl DhcpConfiguration {
    /// Hand out addresses from `start` to `stop`.
    #[must_use]
    pub fn server(start: &str, stop: &str, lease_seconds: u32) -> Self {
        Self::of(
            "SERVER",
            [
                ("ipAddressRange", json!({ "start": start, "stop": stop })),
                ("leaseTimeSeconds", lease_seconds.into()),
                ("pingConflictDetectionEnabled", true.into()),
            ],
        )
    }

    /// Pass requests on to other DHCP servers.
    #[must_use]
    pub fn relay(server_addresses: &[&str]) -> Self {
        Self::of("RELAY", [("dhcpServerIpAddresses", server_addresses.into())])
    }
}

#[cfg(test)]
mod tests {
    use super::MatchItem;

    #[test]
    fn addresses_are_checked() {
        for address in ["10.0.0.1", "10.0.0.0/32", "fd00::/128", "10.0.0.1-10.0.0.1", "::1-::2"] {
            assert!(MatchItem::ip(address).is_ok(), "{address}");
        }
        for address in [
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.0/",
            "10.0.0.9-10.0.0.1",
            "10.0.0.1-fd00::1",
            "10.0.0.1-",
            "host",
        ] {
            assert!(MatchItem::ip(address).is_err(), "{address}");
        }
    }
}
