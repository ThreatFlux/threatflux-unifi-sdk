//! Applying configs, exported ones above all, to a site that records writes.

use super::*;
use std::sync::{Arc, Mutex};
use threatflux_unifi_sdk::UnifiError;
use threatflux_unifi_sdk::config::{UnifiDeclarativeConfig, parse_yaml};
use threatflux_unifi_sdk::sync::{
    ResourceKind, SyncAction, SyncOptions, SyncReport, apply, apply_into, export_with_warnings,
};

const APPLY: SyncOptions = SyncOptions { dry_run: false, prune: false };
const PRUNE: SyncOptions = SyncOptions { dry_run: false, prune: true };

struct Site {
    server: MockServer,
    writes: Arc<Mutex<Vec<String>>>,
}

impl Site {
    /// Serve collections by name. One that is missing is empty, and a number
    /// is sent as a status.
    ///
    /// Writes succeed, except for updates of an ID that starts with `gone`,
    /// which get the reply for a record that no longer exists.
    async fn new(collections: Value) -> Self {
        let server = unifi_os().await;
        let get = |path: String, body: Value| {
            server.mock_async(move |when, then| {
                when.method(GET).path(path);
                match body.as_u64() {
                    Some(status) => then.status(u16::try_from(status).unwrap()),
                    None => then.status(200).json_body(body),
                };
            })
        };
        let data = |name: &str| collections.get(name).cloned().unwrap_or_else(|| json!([]));
        for name in [
            "networkconf",
            "firewallgroup",
            "firewallrule",
            "portforward",
            "user",
            "usergroup",
            "setting/dns",
        ] {
            let body = data(name);
            let body = if body.is_number() { body } else { envelope(body) };
            get(format!("{SITE}/rest/{name}"), body).await;
        }
        for name in ["trafficrules", "static-dns", "wireguard/users"] {
            get(format!("{SITE_V2}/{name}"), data(name)).await;
        }
        get(format!("{SITE_V2}/wireguard/wg/users"), data("wireguard/users")).await;
        get(format!("{SITE}/stat/sysinfo"), envelope(json!([{ "version": "8.6.9" }]))).await;
        get(format!("{SITE}/stat/user/{MAC}"), envelope(json!([{ "_id": "u1", "mac": MAC }])))
            .await;

        let writes = Arc::<Mutex<Vec<String>>>::default();
        let log = Arc::clone(&writes);
        let gone = |method: &str, uri: &str| method == "PUT" && uri.contains("/gone");
        server
            .mock_async(move |when, then| {
                when.is_true(move |request| gone(request.method_str(), request.uri_str()));
                then.status(200).json_body(json!({
                    "meta": { "rc": "error", "msg": "api.err.IdInvalid" }, "data": []
                }));
            })
            .await;
        server
            .mock_async(move |when, then| {
                when.is_true(move |request| {
                    let (method, uri) = (request.method_str(), request.uri_str());
                    if method == "GET" || uri.contains("/auth/") || gone(method, uri) {
                        return false;
                    }
                    let path = uri.split("/default/").nth(1).unwrap_or_default();
                    let write = format!("{method} {path} {}", request.body_string());
                    let mut log = log.lock().unwrap();
                    // The mock server may ask more than once for a request.
                    if log.last() != Some(&write) {
                        log.push(write);
                    }
                    true
                });
                // Has what every kind of record needs.
                then.status(200).json_body(envelope(json!([{
                    "_id": "new-id", "name": "n", "ruleset": "LAN_IN", "action": "drop",
                    "group_type": "address-group", "dst_port": "1", "fwd": "h", "fwd_port": "1",
                    "mac": MAC, "fixed_ip": "10.0.0.4"
                }])));
            })
            .await;
        Self { server, writes }
    }

    /// The writes since the last call, as method, path and body.
    fn writes(&self) -> Vec<(String, Value)> {
        let writes = std::mem::take(&mut *self.writes.lock().unwrap());
        writes
            .into_iter()
            .map(|write| {
                let split = write.match_indices(' ').nth(1).unwrap().0;
                let body = serde_json::from_str(&write[split + 1..]).unwrap_or_default();
                (write[..split].to_string(), body)
            })
            .collect()
    }
}

const MAC: &str = "aa:bb:cc:dd:ee:ff";

/// Load a config the way a file is loaded.
fn load(mut sections: Value) -> threatflux_unifi_sdk::Result<UnifiDeclarativeConfig> {
    sections["unifi"] = json!({ "host": "unused", "username": "u", "password": "p" });
    parse_yaml(&sections.to_string())
}

/// Export a site, load the YAML and apply it with prune. Nothing may change.
async fn round_trip(label: &str, collections: Value) -> (UnifiDeclarativeConfig, Vec<String>) {
    let site = Site::new(collections).await;
    let client = connect(&site.server).await;
    let (config, warnings) = export_with_warnings(&client).await.unwrap();
    let yaml = serde_saphyr::to_string(&config).unwrap();
    let loaded = parse_yaml(&yaml).unwrap_or_else(|error| panic!("{label}: {error}\n{yaml}"));
    let report = apply(&client, &loaded, PRUNE)
        .await
        .unwrap_or_else(|error| panic!("{label}: {error}\n{yaml}"));
    assert!(report.changes.is_empty(), "{label}: {:?}\n{yaml}", report.changes);
    assert_eq!(site.writes(), [], "{label}");
    (config, warnings)
}

/// Apply a config to a site and return what it wrote.
async fn write(collections: Value, sections: Value, options: SyncOptions) -> Vec<(String, Value)> {
    let site = Site::new(collections).await;
    let client = connect(&site.server).await;
    apply(&client, &load(sections).unwrap(), options).await.unwrap();
    site.writes()
}

/// Apply a config that must be refused before anything is written.
async fn refuse(collections: Value, sections: Value) -> String {
    let site = Site::new(collections).await;
    let client = connect(&site.server).await;
    let error = apply(&client, &load(sections).unwrap(), PRUNE).await.unwrap_err();
    assert!(matches!(error, UnifiError::InvalidInput(_)), "{error}");
    assert_eq!(site.writes(), []);
    error.to_string()
}

fn lan() -> Value {
    json!({ "_id": "lan", "name": "LAN", "purpose": "corporate", "ip_subnet": "10.0.0.1/24" })
}

fn rule(fields: Value) -> Value {
    let mut rule = json!({ "_id": "r1", "name": "r", "ruleset": "LAN_IN", "action": "accept", "enabled": true });
    rule.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    rule
}

fn traffic_rule(fields: Value) -> Value {
    let mut rule = json!({
        "_id": "t1", "description": "t", "enabled": true, "action": "BLOCK",
        "matching_target": "INTERNET", "target_devices": [{ "type": "ALL_CLIENTS" }],
        "schedule": { "mode": "ALWAYS" }
    });
    rule.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    rule
}

#[tokio::test]
async fn an_exported_network_applies_without_a_change() {
    for (label, fields) in [
        ("leftover VLAN", json!({ "vlan_enabled": false, "vlan": 20 })),
        ("DNS without servers", json!({ "dhcpd_dns_enabled": true })),
        ("only the second server", json!({ "dhcpd_dns_enabled": true, "dhcpd_dns_2": "1.1.1.2" })),
        ("servers turned off", json!({ "dhcpd_dns_enabled": false, "dhcpd_dns_1": "1.1.1.1" })),
        (
            "four servers",
            json!({ "dhcpd_dns_enabled": true, "dhcpd_dns_1": "1.1.1.1", "dhcpd_dns_2": "1.1.1.2",
                    "dhcpd_dns_3": "1.1.1.3", "dhcpd_dns_4": "1.1.1.4" }),
        ),
        (
            "text that looks like something else",
            json!({ "x_a": "0123", "x_b": "null", "x_c": "ps${k", "x_d": "a: b #c", "x_e": null }),
        ),
    ] {
        let mut network = lan();
        network.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        round_trip(label, json!({ "networkconf": [network] })).await;
    }
}

#[tokio::test]
async fn an_exported_vpn_applies_without_a_change() {
    let site_vpn = |fields: Value| {
        let mut vpn = json!({ "_id": "s1", "name": "Office", "enabled": true,
                              "purpose": "site-vpn", "vpn_type": "ipsec-vpn" });
        vpn.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        json!({ "networkconf": [vpn] })
    };
    let psk = json!({ "ipsec_peer_ip": "203.0.113.1", "x_ipsec_pre_shared_key": "ps${k" });
    round_trip("key with an unclosed brace", site_vpn(psk)).await;
    let auto = json!({ "vpn_type": "auto", "ipsec_peer_ip": "203.0.113.1" });
    round_trip("auto with a peer address", site_vpn(auto)).await;
    let (config, warnings) =
        round_trip("unknown type", site_vpn(json!({ "vpn_type": "magic" }))).await;
    assert!(config.vpn.unwrap().site_to_site.is_empty());
    assert!(warnings.iter().any(|warning| warning.contains("Office")), "{warnings:?}");

    let server = json!({ "_id": "wg", "name": "VPN", "enabled": true, "purpose": "remote-user-vpn",
                         "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24" });
    for (label, fields) in [
        ("peer that is turned off", json!({ "enabled": false })),
        (
            "network with one IPv6 address",
            json!({ "interface_ipv6": "fd00::2", "allowed_ips": ["fd00::5/128"] }),
        ),
    ] {
        let mut peer = json!({ "_id": "p1", "name": "Phone", "public_key": "k", "networkId": "wg",
                               "interface_ip": "10.9.0.2", "allowed_ips": [] });
        peer.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        round_trip(label, json!({ "networkconf": [server], "wireguard/users": [peer] })).await;
    }
}

#[tokio::test]
async fn exported_rules_and_dns_apply_without_a_change() {
    let limit = json!({ "enabled": true, "download_limit_kbps": 5000 });
    let one_way = traffic_rule(json!({ "action": "RATE_LIMIT", "bandwidth_limit": limit }));
    let (config, _) = round_trip("one-way limit", json!({ "trafficrules": [one_way] })).await;
    assert_eq!(config.traffic_rules[0].bandwidth_limit.as_ref().unwrap().upload_kbps, None);
    let mut no_schedule = traffic_rule(json!({}));
    no_schedule.as_object_mut().unwrap().remove("schedule");
    round_trip("no schedule", json!({ "trafficrules": [no_schedule] })).await;

    let forward = |id: &str, src: &str| {
        json!({ "_id": id, "name": id, "src": src, "dst_port": "80", "fwd": "10.0.0.2",
                "fwd_port": "80", "proto": "tcp", "pfwd_interface": "wan" })
    };
    let forwards = ["any", "", "192.0.2.0/24"].map(|src| forward("p", src));
    round_trip("port forward sources", json!({ "portforward": forwards })).await;

    let settings = json!([{ "_id": "d", "upstream_dns": ["9.9.9.9"], "dns1": "9.9.9.9",
                            "filtering_enabled": true, "filtering_level": "family" }]);
    let records = json!([{ "_id": "d1", "key": "a.lan", "value": "10.0.0.1", "record_type": "A" }]);
    round_trip("DNS settings", json!({ "static-dns": records, "setting/dns": settings })).await;

    // Records are exported also where the settings are missing.
    for settings in [json!([]), json!(404)] {
        let site = json!({ "static-dns": records, "setting/dns": settings });
        let (config, _) = round_trip("no DNS settings", site).await;
        assert_eq!(config.dns.unwrap().records.len(), 1);
    }
    let settings = json!([{ "_id": "d", "filtering_enabled": true, "filtering_level": "strict" }]);
    let (config, warnings) = round_trip("filter level", json!({ "setting/dns": settings })).await;
    assert!(config.dns.unwrap().filtering.is_none());
    assert!(warnings.iter().any(|warning| warning.contains("strict")), "{warnings:?}");
}

#[tokio::test]
async fn an_unreadable_section_fails_the_export() {
    let site = Site::new(json!({ "setting/dns": 500 })).await;
    let client = connect(&site.server).await;
    export_with_warnings(&client).await.unwrap_err();

    // An empty section would let a later prune delete the records.
    let server = json!({ "_id": "wg", "name": "VPN", "purpose": "remote-user-vpn",
                         "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24" });
    for (list, section) in [
        ("trafficrules", "traffic rules"),
        ("static-dns", "DNS records"),
        ("wireguard/users", "WireGuard clients"),
    ] {
        let site = Site::new(json!({ "networkconf": [server], list: 404 })).await;
        let client = connect(&site.server).await;
        let error = export_with_warnings(&client).await.unwrap_err();
        assert!(matches!(error, UnifiError::NotFound(_)), "{error}");
        assert!(error.to_string().contains(section), "{error}");
    }
}

#[tokio::test]
async fn a_missing_list_is_an_error_if_the_config_needs_it() {
    let site = Site::new(json!({ "trafficrules": 404, "static-dns": 404 })).await;
    let client = connect(&site.server).await;
    for sections in [
        json!({ "traffic_rules": [{ "description": "t" }] }),
        json!({ "dns": { "records": [{ "key": "a.lan", "value": "10.0.0.1" }] } }),
    ] {
        let error = apply(&client, &load(sections).unwrap(), APPLY).await.unwrap_err();
        assert!(matches!(error, UnifiError::NotFound(_)), "{error}");
    }
    assert_eq!(site.writes(), []);
}

#[tokio::test]
async fn records_that_a_config_would_widen_are_left_out_and_not_pruned() {
    for fields in [
        json!({ "protocol": "icmp", "icmp_typename": "echo-request" }),
        json!({ "ipsec": "match-ipsec" }),
        json!({ "protocol": "tcp", "protocol_match_excepted": true }),
        json!({ "dst_networkconf_id": "lan", "dst_networkconf_type": "ADDRv4" }),
        json!({ "src_networkconf_id": "lan", "src_networkconf_type": "ADDRv4" }),
    ] {
        // The plain rule has the same name, and must not be taken for the other.
        let mut plain = rule(json!({ "ipsec": "", "icmp_typename": "" }));
        plain["_id"] = "r2".into();
        let site = json!({ "networkconf": [lan()], "firewallrule": [rule(fields.clone()), plain] });
        let (config, warnings) = round_trip(&fields.to_string(), site).await;
        assert_eq!(config.firewall.lan_in.len(), 1, "{fields}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("LAN_IN firewall rule \"r\""), "{warnings:?}");
    }
    for fields in [
        json!({ "src_limiting_enabled": true, "src_limiting_type": "firewall_group" }),
        json!({ "src": "any", "src_firewallgroup_id": "g1" }),
        json!({ "src": "any", "src_limiting_enabled": true }),
    ] {
        let mut forward = json!({ "_id": "p1", "name": "ssh", "dst_port": "22",
                                  "fwd": "10.0.0.2", "fwd_port": "22" });
        forward.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        let site = json!({ "portforward": [forward] });
        let (config, warnings) = round_trip(&fields.to_string(), site).await;
        assert!(config.port_forward.is_empty(), "{fields}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
    }
    let other = json!({
        "firewallgroup": [{ "_id": "g", "name": "G", "group_type": "new", "group_members": [] }],
        "firewallrule": [rule(json!({ "action": "new" }))],
        "static-dns": [{ "_id": "d", "key": "a.lan", "value": "v", "record_type": "NEW" }],
        "trafficrules": [traffic_rule(json!({
            "action": "RATE_LIMIT", "bandwidth_limit": { "enabled": true }
        }))]
    });
    let (_, warnings) = round_trip("unknown values", other).await;
    assert_eq!(warnings.len(), 4, "{warnings:?}");
}

#[tokio::test]
async fn a_name_that_two_records_have_is_exported_as_an_id() {
    let twins = [
        json!({ "_id": "other", "name": "LAN", "purpose": "guest", "ip_subnet": "10.2.0.1/24" }),
        json!({ "_id": "other", "name": "LAN", "purpose": "site-vpn", "vpn_type": "ipsec-vpn" }),
    ];
    for twin in twins {
        let group = |id: &str| json!({ "_id": id, "name": "G", "group_type": "address-group", "group_members": [id] });
        let site = json!({
            "networkconf": [lan(), twin],
            "firewallgroup": [group("g1"), group("g2")],
            "firewallrule": [rule(json!({ "src_networkconf_id": "lan",
                "src_networkconf_type": "NETv4", "dst_firewallgroup_ids": ["g1"] }))],
            "trafficrules": [traffic_rule(json!({
                "target_devices": [{ "type": "NETWORK", "network_id": "lan" }]
            }))],
            "user": [{ "_id": "u1", "mac": MAC, "use_fixedip": true, "fixed_ip": "10.0.0.4",
                       "network_id": "lan" }]
        });
        let (config, _) = round_trip("shared names", site.clone()).await;
        let rule = &config.firewall.lan_in[0];
        assert_eq!(rule.src_network.as_deref(), Some("lan"));
        assert_eq!(rule.dst_firewallgroup, ["g1"]);

        for (condition, value) in
            [("src_network", json!("LAN")), ("dst_firewallgroup", json!(["G"]))]
        {
            let mut rule = json!({ "name": "r", "enabled": true });
            rule[condition] = value;
            let mut sections = serde_json::to_value(&config).unwrap();
            sections["firewall"] = json!({ "lan_in": [rule] });
            let error = refuse(site.clone(), sections).await;
            assert!(error.contains("more than one"), "{error}");
        }
    }
}

#[tokio::test]
async fn a_new_network_that_makes_a_name_ambiguous_is_refused_in_the_plan() {
    let vpn = json!({ "_id": "v", "name": "Office", "purpose": "site-vpn", "vpn_type": "auto" });
    let sections = json!({
        "networks": [{ "name": "Office", "subnet": "10.5.0.1/24" }],
        "firewall": { "lan_in": [{ "name": "r", "src_network": "Office" }] }
    });
    let error = refuse(json!({ "networkconf": [vpn] }), sections).await;
    assert!(error.contains("more than one"), "{error}");
}

#[tokio::test]
async fn a_network_is_not_matched_with_a_vpn_or_a_wan() {
    for purpose in ["site-vpn", "remote-user-vpn", "vpn-client", "wan"] {
        let other = json!({ "_id": "v", "name": "Office", "purpose": purpose });
        let sections = json!({ "networks": [{ "name": "Office", "subnet": "10.5.0.1/24" }] });
        let writes = write(json!({ "networkconf": [other] }), sections, APPLY).await;
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].0, "POST rest/networkconf", "{purpose}");
    }
    let sections = json!({ "networks": [{ "name": "Office", "purpose": "site-vpn" }] });
    let error = refuse(json!({}), sections).await;
    assert!(error.contains("vpn section"), "{error}");
}

#[tokio::test]
async fn a_rule_for_a_gateway_address_stays_one() {
    let site = json!({
        "networkconf": [lan(), { "_id": "iot", "name": "IoT", "purpose": "corporate" }],
        "firewallrule": [rule(json!({
            "src_networkconf_id": "lan", "src_networkconf_type": "ADDRv4",
            "dst_networkconf_id": "lan", "dst_networkconf_type": "ADDRv4"
        }))]
    });
    let sections = json!({ "firewall": { "lan_in": [{
        "name": "r", "enabled": true, "logging": true, "src_network": "LAN", "dst_network": "IoT"
    }] } });
    let writes = write(site, sections, APPLY).await;
    let body = &writes[0].1;
    assert_eq!(
        (&body["src_networkconf_id"], &body["src_networkconf_type"]),
        (&json!("lan"), &json!("ADDRv4"))
    );
    assert_eq!(
        (&body["dst_networkconf_id"], &body["dst_networkconf_type"]),
        (&json!("iot"), &json!("NETv4"))
    );
}

#[tokio::test]
async fn a_mac_address_may_be_written_with_dashes() {
    let site = json!({
        "user": [{ "_id": "u1", "mac": MAC, "blocked": true, "use_fixedip": true,
                   "fixed_ip": "10.0.0.4" }],
        "trafficrules": [traffic_rule(json!({
            "target_devices": [{ "type": "CLIENT", "client_mac": MAC }]
        }))]
    });
    let sections = |mac: &str| {
        json!({
            "clients": { "blocked": [{ "mac": mac }] },
            "dhcp_reservations": [{ "mac": mac, "ip": "10.0.0.4" }],
            "traffic_rules": [{ "description": "t", "enabled": true,
                                "target_devices": { "client": { "mac": mac } } }]
        })
    };
    assert_eq!(write(site.clone(), sections("AA-BB-CC-DD-EE-FF"), PRUNE).await, []);
    let sections_of = sections("aa:bb:cc:dd:ee");
    for section in ["clients", "dhcp_reservations", "traffic_rules"] {
        let error = refuse(json!({}), json!({ section: sections_of[section] })).await;
        assert!(error.contains("MAC address"), "{section}: {error}");
    }
}

#[tokio::test]
async fn a_source_that_would_be_open_to_everyone_is_refused() {
    for source in [json!({}), json!({ "src_ip": "" }), json!({ "src_firewallgroup": "Admins" })] {
        let forward = json!({ "name": "ssh", "src": { "limited": source }, "dst_port": "22",
                              "fwd": "10.0.0.2", "fwd_port": "22" });
        let error = refuse(json!({}), json!({ "port_forward": [forward] })).await;
        assert!(error.contains("src_ip"), "{error}");
    }
}

#[tokio::test]
async fn a_limit_without_a_rate_is_refused() {
    for limit in [Value::Null, json!({})] {
        let rule = json!({ "description": "slow", "action": "limit", "bandwidth_limit": limit });
        let error = refuse(json!({}), json!({ "traffic_rules": [rule] })).await;
        assert!(error.contains("download_kbps"), "{error}");
    }
}

#[tokio::test]
async fn dhcp_takes_up_to_four_dns_servers() {
    let dns = |servers: &[&str]| {
        json!({ "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24",
                               "dhcp": { "enabled": true, "dns": servers } }] })
    };
    let fields = |writes: &[(String, Value)]| {
        let body = &writes[0].1;
        ["dhcpd_dns_1", "dhcpd_dns_2", "dhcpd_dns_3", "dhcpd_dns_4"]
            .map(|field| body[field].as_str().unwrap_or_default().to_string())
    };
    let mut network = lan();
    network["dhcpd_enabled"] = true.into();
    network["dhcpd_dns_enabled"] = true.into();
    for (position, field) in ["dhcpd_dns_1", "dhcpd_dns_2", "dhcpd_dns_3"].iter().enumerate() {
        network[field] = format!("1.1.1.{}", position + 1).into();
    }
    let site = json!({ "networkconf": [network] });
    let writes = write(site.clone(), dns(&["1.1.1.1"]), APPLY).await;
    assert_eq!(fields(&writes), ["1.1.1.1", "", "", ""]);
    let writes = write(site.clone(), dns(&[]), APPLY).await;
    assert_eq!(writes[0].1["dhcpd_dns_enabled"], false);
    let writes = write(json!({}), dns(&["1", "2", "3", "4"]), APPLY).await;
    assert_eq!(fields(&writes), ["1", "2", "3", "4"]);
    let error = refuse(site, dns(&["1", "2", "3", "4", "5"])).await;
    assert!(error.contains("at most 4"), "{error}");
}

#[tokio::test]
async fn an_extra_field_that_the_sdk_knows_is_sent_once() {
    let site = Site::new(json!({})).await;
    let client = connect(&site.server).await;
    let network = json!({ "name": "New", "subnet": "10.1.0.1/24", "enabled": false, "x_y": 1 });
    apply(&client, &load(json!({ "networks": [network] })).unwrap(), APPLY).await.unwrap();
    let write = site.writes.lock().unwrap()[0].clone();
    assert_eq!(write.matches("\"enabled\":").count(), 1, "{write}");
    assert!(write.contains("\"enabled\":false") && write.contains("\"x_y\":1"), "{write}");
    let network = json!({ "name": "New", "enabled": "off" });
    let error = refuse(json!({}), json!({ "networks": [network] })).await;
    assert!(error.contains("New"), "{error}");
}

#[tokio::test]
async fn records_that_the_controller_protects_are_not_pruned() {
    let mut network = lan();
    network["attr_no_delete"] = true.into();
    let site = json!({
        "networkconf": [network, { "_id": "iot", "name": "IoT", "purpose": "corporate" }],
        "firewallrule": [rule(json!({ "attr_no_delete": true }))]
    });
    // A rule may still refer to what stays.
    let sections =
        json!({ "dhcp_reservations": [{ "mac": MAC, "ip": "10.0.0.4", "network": "LAN" }] });
    let writes = write(site, sections, PRUNE).await;
    let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["PUT rest/user/u1", "DELETE rest/networkconf/iot"]);
}

#[tokio::test]
async fn an_undo_refers_to_the_records_that_it_created_again() {
    let site = Site::new(json!({
        "networkconf": [{ "_id": "gone-n", "name": "N", "purpose": "corporate" }],
        "firewallgroup": [{ "_id": "gone-g", "name": "G", "group_type": "address-group",
                            "group_members": ["192.0.2.1"] }],
        "firewallrule": [rule(json!({ "_id": "gone-r", "src_firewallgroup_ids": ["gone-g"],
            "dst_networkconf_id": "gone-n", "dst_networkconf_type": "NETv4" }))]
    }))
    .await;
    let client = connect(&site.server).await;
    let report = apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    assert_eq!(report.changes.len(), 3);
    site.writes();

    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        ["POST rest/networkconf", "POST rest/firewallgroup", "POST rest/firewallrule"]
    );
    assert_eq!(writes[2].1["src_firewallgroup_ids"], json!(["new-id"]));
    assert_eq!(writes[2].1["dst_networkconf_id"], "new-id");
}

#[tokio::test]
async fn an_undo_empties_the_fields_that_the_update_added() {
    let site = Site::new(json!({
        "networkconf": [lan()],
        "firewallgroup": [{ "_id": "g1", "name": "G", "group_type": "address-group" }],
        "firewallrule": [rule(json!({}))]
    }))
    .await;
    let client = connect(&site.server).await;
    let config = load(json!({
        "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24", "domain": "new.lan" }],
        "firewall": { "lan_in": [{ "name": "r", "enabled": true, "src_address": "10.0.0.7",
                                   "src_firewallgroup": ["G"], "dst_network": "LAN" }] }
    }))
    .unwrap();
    let report = apply(&client, &config, APPLY).await.unwrap();
    site.writes();
    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    let rule = &writes[0].1;
    assert_eq!(rule["src_address"], "");
    assert_eq!(rule["src_firewallgroup_ids"], json!([]));
    assert_eq!(rule["dst_networkconf_id"], "");
    assert_eq!(rule.get("dst_networkconf_type"), None);
    assert_eq!(writes[1].1["domain_name"], "");
}

#[tokio::test]
async fn dns_settings_are_compared_reported_and_undone() {
    let settings = json!({ "_id": "d", "dns1": "1.1.1.1", "dns2": "1.0.0.1",
                           "upstream_dns": ["1.1.1.1", "1.0.0.1"], "x_other": 1 });
    let site = Site::new(json!({ "setting/dns": [settings] })).await;
    let client = connect(&site.server).await;
    let dns = |upstream: &[&str]| {
        load(json!({ "dns": { "upstream": upstream,
                              "filtering": { "enabled": true, "level": "work" } } }))
        .unwrap()
    };
    let same = load(json!({ "dns": { "upstream": ["1.1.1.1", "1.0.0.1"] } })).unwrap();
    assert!(apply(&client, &same, APPLY).await.unwrap().changes.is_empty());
    assert_eq!(site.writes(), []);

    let plan = SyncOptions { dry_run: true, prune: false };
    let mut report = SyncReport::default();
    apply_into(&client, &dns(&["9.9.9.9"]), plan, &mut report).await.unwrap();
    assert_eq!(report.changes.len(), 1);
    assert_eq!(report.changes[0].resource, ResourceKind::DnsSettings);
    assert_eq!(report.changes[0].action, SyncAction::Update);
    assert_eq!(report.changes[0].details.as_deref(), Some("upstream, filtering"));
    assert_eq!(site.writes(), []);

    let report = apply(&client, &dns(&["9.9.9.9"]), APPLY).await.unwrap();
    let update = json!({ "_id": "d", "dns1": "9.9.9.9", "dns2": "", "upstream_dns": ["9.9.9.9"],
                         "filtering_enabled": true, "filtering_level": "work", "x_other": 1 });
    assert_eq!(site.writes(), [("PUT rest/setting/dns/d".to_string(), update)]);
    report.rollback(&client).await.unwrap();
    let mut undo = settings;
    undo["filtering_enabled"] = false.into();
    undo["filtering_level"] = "".into();
    assert_eq!(site.writes(), [("PUT rest/setting/dns/d".to_string(), undo)]);

    // Without settings, there is nothing to write to.
    let site = Site::new(json!({})).await;
    let client = connect(&site.server).await;
    let error = apply(&client, &dns(&["9.9.9.9"]), plan).await.unwrap_err();
    assert!(matches!(error, UnifiError::NotSupported(_)), "{error}");
}
