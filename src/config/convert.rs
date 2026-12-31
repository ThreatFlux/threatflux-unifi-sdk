//! Conversion of a config to the records of a controller.

use std::collections::HashMap;

use super::schema::{
    ClientGroupConfig, DhcpReservationConfig, DnsRecordConfig, FirewallGroupConfig,
    FirewallRuleConfig, MatchingTargetConfig, NetworkConfig, PortForwardConfig,
    PortForwardSourceConfig, SiteToSiteConfig, TargetDevicesConfig, TrafficActionConfig,
    TrafficRuleConfig, WireGuardConfig,
};
use crate::error::{Result, UnifiError};
use crate::models::{
    ClientGroup, DHCP_DNS_FIELDS, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network,
    PortForward, SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::redact::without_value;
use crate::types::{FirewallRuleset, SiteVpnType};

/// A MAC address in the form that controllers store: lowercase, with colons.
///
/// Accepts six pairs of digits separated by `:` or `-`, and returns `None` for
/// anything else.
pub fn normal_mac(mac: &str) -> Option<String> {
    let separator = if mac.contains('-') { '-' } else { ':' };
    let pairs: Vec<&str> = mac.split(separator).collect();
    let valid = pairs.len() == 6
        && pairs
            .iter()
            .all(|pair| pair.len() == 2 && pair.bytes().all(|digit| digit.is_ascii_hexdigit()));
    valid.then(|| pairs.join(":").to_ascii_lowercase())
}

/// Whether two MAC addresses are the same, in whatever spelling.
pub fn is_same_mac(one: &str, other: &str) -> bool {
    one == other || normal_mac(one).is_some_and(|mac| normal_mac(other) == Some(mac))
}

/// Read a MAC address of a config, or fail if it is none.
pub fn checked_mac(mac: &str) -> Result<String> {
    normal_mac(mac)
        .ok_or_else(|| UnifiError::InvalidInput(format!("{mac:?} is not a valid MAC address")))
}

impl NetworkConfig {
    /// Convert to SDK network model.
    ///
    /// Fails on more DNS servers than a network can have, and on an extra field
    /// whose value has the wrong type.
    pub fn to_model(&self) -> Result<Network> {
        let mut network =
            Network::new_corporate(self.name.clone(), self.subnet.clone().unwrap_or_default());
        network.name.clone_from(&self.name);
        network.purpose = self.purpose;
        network.vlan_enabled = self.vlan_enabled.unwrap_or_else(|| self.vlan.is_some());
        network.vlan = self.vlan;
        network.subnet.clone_from(&self.subnet);
        network.gateway.clone_from(&self.gateway);
        network.domain_name.clone_from(&self.domain);
        network.igmp_snooping = self.igmp_snooping;
        if let Some(group) = &self.networkgroup {
            network.networkgroup.clone_from(group);
        }

        if let Some(dhcp) = &self.dhcp {
            network.dhcp_enabled = dhcp.enabled;
            network.dhcp_start.clone_from(&dhcp.start);
            network.dhcp_stop.clone_from(&dhcp.stop);
            network.dhcp_lease = dhcp.lease;
        }

        // Merged as a record, because an extra field may be one that the model
        // has a field for.
        let mut record = serde_json::to_value(network)?;
        if let Some(dns) = self.dhcp.as_ref().and_then(|dhcp| dhcp.dns.as_ref()) {
            if dns.len() > DHCP_DNS_FIELDS.len() {
                return Err(self.invalid(&format!(
                    "DHCP takes at most {} DNS servers",
                    DHCP_DNS_FIELDS.len()
                )));
            }
            record["dhcpd_dns_enabled"] = (!dns.is_empty()).into();
            for (field, server) in DHCP_DNS_FIELDS.iter().zip(dns) {
                record[field] = server.as_str().into();
            }
        }
        for (field, value) in &self.extra {
            record[field] = value.clone();
        }
        serde_json::from_value(record)
            .map_err(|error| self.invalid(&without_value(error).to_string()))
    }

    fn invalid(&self, reason: &str) -> UnifiError {
        UnifiError::InvalidInput(format!("network {:?}: {reason}", self.name))
    }
}

impl FirewallGroupConfig {
    /// Convert to SDK firewall group model.
    #[must_use]
    pub fn to_model(&self) -> FirewallGroup {
        let mut group = FirewallGroup::address_group(self.name.clone(), self.members.clone());
        group.group_type = self.group_type;
        group
    }
}

impl ClientGroupConfig {
    #[must_use]
    pub fn to_model(&self) -> ClientGroup {
        let mut group = ClientGroup::new(self.name.clone());
        group.qos_rate_max_down = self.qos_rate_max_down;
        group.qos_rate_max_up = self.qos_rate_max_up;
        group
    }
}

impl PortForwardConfig {
    /// Convert to SDK port forward model.
    ///
    /// Fails if the source is limited to nothing or to a firewall group, because
    /// the forward would be open to everyone.
    pub fn to_model(&self) -> Result<PortForward> {
        let mut model = PortForward::new(
            self.name.clone(),
            self.dst_port.clone(),
            self.fwd.clone(),
            self.fwd_port.clone(),
        )
        .with_protocol(self.proto);

        model.enabled = self.enabled;
        model.log = self.log;
        if let Some(interface) = &self.pfwd_interface {
            model.interface.clone_from(interface);
        }

        let invalid = |reason| {
            Err(UnifiError::InvalidInput(format!("port forward {:?}: {reason}", self.name)))
        };
        match &self.src {
            None => {}
            Some(PortForwardSourceConfig::Any) => model.src = Some("any".to_string()),
            Some(PortForwardSourceConfig::Limited { src_firewallgroup: Some(_), .. }) => {
                return invalid(
                    "a firewall group can't be set as the source through this API; use src_ip",
                );
            }
            Some(PortForwardSourceConfig::Limited { src_ip, .. }) => {
                match src_ip.as_deref().map(str::trim) {
                    None | Some("") => return invalid("a limited source needs src_ip"),
                    Some(ip) if ip.eq_ignore_ascii_case("any") => {
                        return invalid(
                            "src_ip can't be \"any\" in a limited source; use src: any",
                        );
                    }
                    Some(ip) => model.src = Some(ip.to_string()),
                }
            }
        }

        Ok(model)
    }
}

impl TrafficRuleConfig {
    /// Refuse what would make a rule that does something else than it says.
    fn check(&self) -> Result<()> {
        let has_no_rate = self
            .bandwidth_limit
            .as_ref()
            .is_none_or(|limit| limit.download_kbps.is_none() && limit.upload_kbps.is_none());
        let has_no_target = match &self.matching_target {
            MatchingTargetConfig::Domain { domains: targets }
            | MatchingTargetConfig::IpAddress { addresses: targets }
            | MatchingTargetConfig::Region { regions: targets } => targets.is_empty(),
            _ => false,
        };
        let reason = if matches!(self.action, TrafficActionConfig::Limit) && has_no_rate {
            "a limit needs download_kbps or upload_kbps"
        } else if self.schedule.as_ref().is_some_and(|schedule| schedule.days.is_empty()) {
            "a schedule needs at least one day"
        } else if has_no_target {
            "its matching_target has an empty list"
        } else {
            return Ok(());
        };
        Err(UnifiError::InvalidInput(format!("traffic rule {:?}: {reason}", self.description)))
    }

    /// Convert to SDK traffic rule model.
    ///
    /// A target network is kept as it is written, as a name or an ID. Fails on
    /// a limit without a rate, a schedule without a day, an empty list of targets
    /// and an invalid MAC address.
    pub fn to_model(&self) -> Result<TrafficRule> {
        let description = self.description.clone();
        self.check()?;
        let mut rule = match self.action {
            TrafficActionConfig::Block => TrafficRule::block(description),
            TrafficActionConfig::Allow => TrafficRule::allow(description),
            TrafficActionConfig::Limit => {
                let (down, up) = self
                    .bandwidth_limit
                    .as_ref()
                    .map_or((None, None), |limit| (limit.download_kbps, limit.upload_kbps));
                let mut rule = TrafficRule::rate_limit(description, 0, 0);
                if let Some(limit) = &mut rule.bandwidth_limit {
                    limit.download_kbps = down;
                    limit.upload_kbps = up;
                }
                rule
            }
        };

        rule.enabled = self.enabled;

        rule = match &self.target_devices {
            TargetDevicesConfig::AllClients => rule.for_all_clients(),
            TargetDevicesConfig::Network { network } => rule.for_network(network.clone()),
            TargetDevicesConfig::Client { mac } => rule.for_client(checked_mac(mac)?),
        };

        rule = match &self.matching_target {
            MatchingTargetConfig::AllTraffic => rule,
            MatchingTargetConfig::App { app_id } => rule.blocking_apps(vec![app_id.clone()]),
            MatchingTargetConfig::AppCategory { category_id } => {
                rule.blocking_categories(vec![category_id.clone()])
            }
            MatchingTargetConfig::Domain { domains } => rule.blocking_domains(domains.clone()),
            MatchingTargetConfig::IpAddress { addresses } => rule.blocking_ips(addresses.clone()),
            MatchingTargetConfig::Region { regions } => rule.blocking_regions(regions.clone()),
        };

        if let Some(schedule) = &self.schedule {
            rule =
                rule.with_schedule(schedule.days.clone(), &schedule.start_time, &schedule.end_time);
        }

        Ok(rule)
    }
}

impl WireGuardConfig {
    #[must_use]
    pub fn to_server(&self) -> WireGuardServer {
        let mut server = WireGuardServer::new(
            self.name.clone().unwrap_or_else(|| "WireGuard".to_string()),
            self.network.clone(),
        );
        server.enabled = self.enabled;
        if let Some(port) = self.port {
            server.port = port;
        }
        server.dns_servers.clone_from(&self.dns);
        server.allowed_networks.clone_from(&self.allowed_networks);
        server
    }

    #[must_use]
    pub fn peers(&self) -> Vec<WireGuardPeer> {
        self.clients
            .iter()
            .map(|client| {
                let mut peer = WireGuardPeer::new(client.name.clone(), client.public_key.clone());
                peer.preshared_key.clone_from(&client.preshared_key);
                peer.interface_ip.clone_from(&client.assigned_ip);
                peer.allowed_ips.clone_from(&client.allowed_ips);
                peer.enabled = client.enabled;
                peer
            })
            .collect()
    }
}

impl SiteToSiteConfig {
    #[must_use]
    pub fn to_model(&self) -> SiteVpn {
        let mut vpn = SiteVpn::new(self.name.clone(), self.remote_ip.clone().unwrap_or_default());
        vpn.enabled = self.enabled;
        // A tunnel to a given address is an IPsec one; `auto` links two sites
        // of the same controller.
        let default_type =
            if self.remote_ip.is_some() { SiteVpnType::Manual } else { SiteVpnType::Auto };
        vpn.vpn_type = self.vpn_type.unwrap_or(default_type);
        vpn.remote_subnets.clone_from(&self.remote_subnets);
        vpn.local_subnets.clone_from(&self.local_subnets);
        vpn.psk.clone_from(&self.psk);
        vpn
    }
}

impl DhcpReservationConfig {
    /// Convert to SDK reservation model. Fails on an invalid MAC address.
    pub fn to_model(&self, network_id: Option<String>) -> Result<DhcpReservation> {
        let mut reservation = DhcpReservation::new(checked_mac(&self.mac)?, self.ip.clone());
        if let Some(name) = &self.name {
            reservation = reservation.with_name(name.clone());
        }
        if let Some(network_id) = network_id {
            reservation = reservation.with_network(network_id);
        }
        Ok(reservation)
    }
}

impl DnsRecordConfig {
    #[must_use]
    pub fn to_model(&self) -> DnsRecord {
        let mut record = DnsRecord::a_record(self.key.clone(), self.value.clone());
        record.record_type = self.record_type;
        record.enabled = self.enabled.unwrap_or(true);
        record.ttl = self.ttl;
        record.priority = self.priority;
        record.weight = self.weight;
        record.port = self.port;
        record
    }
}

impl FirewallRuleConfig {
    /// Convert to SDK firewall rule model.
    ///
    /// The maps hold the ID for each network and group name. Fails on a name
    /// that they don't have, because the rule would apply to everything without
    /// it, and on an invalid MAC address.
    pub fn to_model(
        &self,
        ruleset: FirewallRuleset,
        network_ids: &HashMap<String, String>,
        group_ids: &HashMap<String, String>,
    ) -> Result<FirewallRule> {
        let id = |ids: &HashMap<String, String>, name: &String| {
            ids.get(name).cloned().ok_or_else(|| {
                UnifiError::InvalidInput(format!(
                    "firewall rule {:?} refers to {name:?}, which is unknown",
                    self.name
                ))
            })
        };
        let mut rule = FirewallRule::new(self.name.clone(), ruleset, self.action);
        rule.enabled = self.enabled;
        if let Some(index) = self.rule_index {
            rule.rule_index = index;
        }
        rule.protocol = self.protocol;
        rule.logging = self.logging;
        rule.state_new = self.state_new;
        rule.state_established = self.state_established;
        rule.state_invalid = self.state_invalid;
        rule.state_related = self.state_related;
        rule.src_address.clone_from(&self.src_address);
        rule.src_mac_address = match self.src_mac_address.as_deref() {
            Some(mac) if !mac.is_empty() => Some(checked_mac(mac)?),
            unset => unset.map(str::to_string),
        };
        rule.src_port.clone_from(&self.src_port);
        rule.dst_address.clone_from(&self.dst_address);
        rule.dst_port.clone_from(&self.dst_port);

        if let Some(network) = &self.src_network {
            rule = rule.with_src_network(id(network_ids, network)?);
        }
        if let Some(network) = &self.dst_network {
            rule = rule.with_dst_network(id(network_ids, network)?);
        }
        for group in &self.src_firewallgroup {
            rule = rule.with_src_group(id(group_ids, group)?);
        }
        for group in &self.dst_firewallgroup {
            rule = rule.with_dst_group(id(group_ids, group)?);
        }

        Ok(rule)
    }
}
