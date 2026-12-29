use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use threatflux_unifi_sdk::sync::RollbackAction;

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
async fn a_new_network_that_makes_a_name_ambiguous_is_refused_in_the_plan() {
    let vpn = json!({ "_id": "v", "name": "Office", "purpose": "site-vpn", "vpn_type": "auto" });
    let sections = json!({
        "networks": [{ "name": "Office", "subnet": "10.5.0.1/24" }],
        "firewall": { "lan_in": [{ "name": "r", "src_network": "Office" }] }
    });
    let error = refuse(json!({ "networkconf": [vpn] }), sections).await;
    assert!(error.contains("more than one"), "{error}");
}

/// VPN sections that add a network named Office.
fn new_vpns() -> [Value; 2] {
    [
        json!({ "site_to_site": [{ "name": "Office", "remote_ip": "203.0.113.1", "psk": "k" }] }),
        json!({ "wireguard": { "name": "Office", "network": "10.9.0.1/24" } }),
    ]
}

#[tokio::test]
async fn a_new_vpn_that_makes_a_name_ambiguous_is_refused_in_the_plan() {
    let office = json!({ "_id": "o", "name": "Office", "purpose": "corporate" });
    let rules = [
        json!({ "firewall": { "lan_in": [{ "name": "r", "dst_network": "Office" }] } }),
        json!({ "traffic_rules": [{ "description": "t",
                                    "target_devices": { "network": { "network": "Office" } } }] }),
    ];
    for vpn in new_vpns() {
        for sections in &rules {
            let sections = with(sections.clone(), &json!({ "vpn": vpn }));
            for options in [APPLY, SyncOptions { dry_run: true, prune: false }] {
                let site = Site::new(json!({ "networkconf": [office] })).await;
                let client = connect(&site.server).await;
                let config = load(sections.clone()).unwrap();
                let error = apply(&client, &config, options).await.unwrap_err();
                assert!(error.to_string().contains("more than one"), "{error}");
                assert_eq!(site.writes(), []);
            }
        }
    }
}

#[tokio::test]
async fn a_rule_can_refer_to_a_new_vpn() {
    for vpn in new_vpns() {
        let firewall = json!({ "lan_in": [{ "name": "r", "dst_network": "Office" }] });
        let writes = write(json!({}), json!({ "vpn": vpn, "firewall": firewall }), APPLY).await;
        let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, ["POST rest/networkconf", "POST rest/firewallrule"]);
        assert_eq!(writes[1].1["dst_networkconf_id"], "new-1");
    }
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
    for source in [
        json!({}),
        json!({ "src_ip": "" }),
        json!({ "src_ip": "Any" }),
        json!({ "src_firewallgroup": "Admins" }),
    ] {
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
async fn a_prune_spares_what_a_rule_that_it_leaves_alone_refers_to() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let group = |id: &str| json!({ "_id": id, "name": id, "group_type": "address-group", "group_members": [] });
    // A config can't describe this rule, and the other is of no config list.
    let icmp = rule(json!({ "icmp_typename": "echo-request", "src_networkconf_id": "n1",
                            "src_networkconf_type": "NETv4" }));
    let ipv6 = rule(json!({ "_id": "r6", "ruleset": "WANv6_IN", "src_firewallgroup_ids": ["g1"] }));
    let site = Site::new(json!({
        "networkconf": [network("n1"), network("n2")],
        "firewallgroup": [group("g1"), group("g2")],
        "firewallrule": [icmp, ipv6]
    }))
    .await;
    let client = connect(&site.server).await;
    apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    let paths: Vec<String> = site.writes().into_iter().map(|(path, _)| path).collect();
    assert_eq!(paths, ["DELETE rest/firewallgroup/g2", "DELETE rest/networkconf/n2"]);
}

#[tokio::test]
async fn an_address_rule_keeps_no_ranges_and_a_txt_record_is_compared_as_text() {
    let traffic = json!({ "_id": "t1", "description": "t", "action": "BLOCK", "enabled": true,
        "matching_target": "IP", "target_devices": [{ "type": "ALL_CLIENTS" }],
        "ip_addresses": [{ "ip_or_subnet": "192.0.2.1" }],
        "ip_ranges": [{ "ip_start": "198.51.100.1", "ip_stop": "198.51.100.9" }] });
    let txt = json!({ "_id": "d1", "key": "a.lan", "record_type": "TXT",
                      "value": "AA-BB-CC-DD-EE-FF", "enabled": true });
    let site = Site::new(json!({ "trafficrules": [traffic], "static-dns": [txt] })).await;
    let client = connect(&site.server).await;
    let config = load(json!({
        "traffic_rules": [{ "description": "t", "enabled": true, "action": "block",
            "target_devices": "all_clients",
            "matching_target": { "ip_address": { "addresses": ["192.0.2.1"] } } }],
        "dns": { "records": [{ "key": "a.lan", "record_type": "TXT", "value": MAC }] }
    }))
    .unwrap();
    apply(&client, &config, APPLY).await.unwrap();
    let writes = site.writes();
    assert_eq!(writes[0].0, "PUT trafficrules/t1");
    assert_eq!(writes[0].1["ip_ranges"], json!([]));
    assert_eq!(writes[1].0, "PUT static-dns/d1");
    assert_eq!(writes[1].1["value"], MAC);
}

#[tokio::test]
async fn a_peer_keeps_its_tunnel_address_if_the_config_has_none() {
    let peer = |address: &str, allowed: Value| {
        json!({
            "networkconf": [{ "_id": "wg", "name": "WireGuard", "purpose": "remote-user-vpn",
                "vpn_type": "wireguard-server", "enabled": true, "ip_subnet": "10.9.0.1/24",
                "local_port": 51820 }],
            "wireguard/users": [{ "_id": "p1", "networkId": "wg", "name": "phone",
                "public_key": "k", "interface_ip": address, "allowed_ips": allowed }]
        })
    };
    let config = |network: &str| {
        json!({ "vpn": { "wireguard": { "enabled": true, "network": "10.9.0.1/24", "clients": [
            { "name": "phone", "public_key": "k", "allowed_ips": [network] }] } } })
    };
    // The address that a new peer took from the list is no change later.
    assert_eq!(write(peer("10.9.0.2", json!([])), config("10.9.0.2/32"), APPLY).await, []);

    // A route to a single host is not the address of a peer that has one.
    let writes = write(peer("10.9.0.2", json!([])), config("192.168.7.5/32"), APPLY).await;
    assert_eq!(writes.len(), 1);
    let update = writes[0].1.as_array().map_or(&writes[0].1, |peers| &peers[0]);
    assert_eq!(update["interface_ip"], "10.9.0.2");
    assert_eq!(update["allowed_ips"], json!(["192.168.7.5/32"]));
}

#[tokio::test]
async fn a_rule_that_no_longer_limits_turns_its_limit_off() {
    let limited = traffic_rule(json!({ "description": "t", "action": "RATE_LIMIT",
        "bandwidth_limit": { "enabled": true, "download_limit_kbps": 5, "x": 1 } }));
    let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
        "action": "block", "target_devices": "all_clients", "matching_target": "all_traffic" }] });
    let writes = write(json!({ "trafficrules": [limited] }), config.clone(), APPLY).await;
    assert_eq!(writes[0].1["action"], "BLOCK");
    let limit = json!({ "enabled": false, "download_limit_kbps": 5, "x": 1 });
    assert_eq!(writes[0].1["bandwidth_limit"], limit);

    // The rule that was written is what the config asks for.
    let written = writes[0].1.clone();
    assert_eq!(write(json!({ "trafficrules": [written] }), config, APPLY).await, []);
}

#[tokio::test]
async fn a_direction_that_the_config_does_not_limit_has_no_limit() {
    let site = |limit: Value| {
        let rule = json!({ "action": "RATE_LIMIT", "bandwidth_limit": limit });
        json!({ "trafficrules": [traffic_rule(rule)] })
    };
    let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
        "action": "limit", "target_devices": "all_clients", "matching_target": "all_traffic",
        "bandwidth_limit": { "download_kbps": 5 } }] });
    let both = json!({ "enabled": true, "download_limit_kbps": 5, "upload_limit_kbps": 2, "x": 1 });
    let writes = write(site(both), config.clone(), APPLY).await;
    let limit = json!({ "enabled": true, "download_limit_kbps": 5, "x": 1 });
    assert_eq!(writes[0].1["bandwidth_limit"], limit);
    assert_eq!(write(site(limit), config, APPLY).await, []);
}

#[tokio::test]
async fn an_update_leaves_no_condition_that_would_change_its_meaning() {
    let old = rule(json!({ "protocol": "tcp", "protocol_match_excepted": true }));
    let config = json!({ "firewall": { "lan_in": [{ "name": "r", "action": "accept",
        "protocol": "udp", "enabled": true }] } });
    let writes = write(json!({ "firewallrule": [old] }), config, APPLY).await;
    assert_eq!(writes[0].1["protocol"], "udp");
    assert_eq!(writes[0].1["protocol_match_excepted"], false);

    let weekly = json!({ "mode": "CUSTOM", "date_start": "2026-01-01", "date_end": "2026-01-02",
        "repeat_on_days": ["mon"], "time_range_start": "08:00", "time_range_end": "09:00" });
    let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
        "action": "block", "target_devices": "all_clients", "matching_target": "all_traffic",
        "schedule": { "days": ["mon"], "start_time": "08:00", "end_time": "09:00" } }] });
    let site = json!({ "trafficrules": [traffic_rule(json!({ "schedule": weekly }))] });
    let schedule = write(site, config, APPLY).await[0].1["schedule"].clone();
    assert_eq!(schedule["mode"], "EVERY_WEEK");
    assert!(schedule["date_start"].as_str().unwrap_or_default().is_empty(), "{schedule}");
}

#[tokio::test]
async fn a_new_source_of_a_port_forward_is_in_force() {
    let forward = |fields: Value| {
        let forward = json!({ "_id": "f1", "name": "web", "enabled": true, "dst_port": "80",
            "fwd": "10.0.0.2", "fwd_port": "80", "proto": "tcp", "pfwd_interface": "wan" });
        json!({ "portforward": [with(forward, &fields)] })
    };
    let config = |source: Value| {
        json!({ "port_forward": [{ "name": "web", "enabled": true, "dst_port": "80",
            "fwd": "10.0.0.2", "fwd_port": "80", "proto": "tcp", "src": source }] })
    };
    let limited = json!({ "limited": { "src_ip": "192.0.2.1" } });
    let open = json!({ "src": "any", "src_limiting_enabled": false, "src_limiting_type": "ip" });
    let writes = write(forward(open), config(limited.clone()), APPLY).await;
    assert_eq!(writes[0].1["src"], "192.0.2.1");
    assert_eq!(writes[0].1["src_limiting_enabled"], true);

    // The address may be stored already, but not in force.
    for fields in [
        json!({ "src": "192.0.2.1", "src_limiting_enabled": false }),
        json!({ "src": "192.0.2.1", "src_limiting_enabled": true,
                "src_limiting_type": "firewall_group" }),
    ] {
        let writes = write(forward(fields), config(limited.clone()), APPLY).await;
        let written = writes[0].1.clone();
        assert_eq!(written["src_limiting_enabled"], true);
        assert_ne!(written["src_limiting_type"], "firewall_group");
        assert_eq!(write(forward(written), config(limited.clone()), APPLY).await, []);
    }

    let closed = json!({ "src": "192.0.2.1", "src_limiting_enabled": true });
    let writes = write(forward(closed), config(json!("any")), APPLY).await;
    assert_eq!(writes[0].1["src_limiting_enabled"], false);

    // Controllers without the switches are not sent any.
    let writes = write(forward(json!({ "src": "any" })), config(limited), APPLY).await;
    assert_eq!(writes[0].1.get("src_limiting_enabled"), None);
}

/// A site-to-site VPN with a firewall rule for it.
fn site_vpn(rule_fields: &Value) -> Value {
    let to_vpn = rule(json!({ "dst_networkconf_id": "s1", "dst_networkconf_type": "NETv4" }));
    json!({
        "networkconf": [lan(), { "_id": "s1", "name": "Office", "enabled": true,
            "purpose": "site-vpn", "vpn_type": "ipsec-vpn", "ipsec_peer_ip": "203.0.113.1" }],
        "firewallrule": [with(to_vpn, rule_fields)]
    })
}

#[tokio::test]
async fn a_rule_cannot_refer_to_a_vpn_that_a_prune_deletes() {
    let network = json!([{ "name": "LAN", "subnet": "10.0.0.1/24" }]);
    for reference in ["Office", "s1"] {
        let firewall = json!({ "lan_in": [{ "name": "r", "action": "accept", "enabled": true,
                                            "dst_network": reference }] });
        let sections = json!({ "networks": network, "firewall": firewall, "vpn": {} });
        let error = refuse(site_vpn(&json!({})), sections.clone()).await;
        assert!(error.contains(reference), "{error}");
        // Without a prune, the VPN stays.
        assert_eq!(write(site_vpn(&json!({})), sections, APPLY).await, []);
    }

    // A rule that no config can hold keeps the VPN that it needs, and one that
    // is pruned goes first.
    let sections = json!({ "networks": network, "vpn": {} });
    let spared = site_vpn(&json!({ "protocol": "icmp", "icmp_typename": "echo-request" }));
    assert_eq!(write(spared, sections.clone(), PRUNE).await, []);
    let writes = write(site_vpn(&json!({})), sections, PRUNE).await;
    let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["DELETE rest/firewallrule/r1", "DELETE rest/networkconf/s1"]);
}

#[tokio::test]
async fn a_protected_peer_or_one_of_another_server_is_not_pruned() {
    let peer = |id: &str, fields: Value| {
        let peer = json!({ "_id": id, "networkId": "wg", "name": id, "public_key": id,
                           "interface_ip": "10.9.0.2", "allowed_ips": [] });
        with(peer, &fields)
    };
    let site = json!({
        "networkconf": [{ "_id": "wg", "name": "WireGuard", "purpose": "remote-user-vpn",
            "vpn_type": "wireguard-server", "enabled": true, "ip_subnet": "10.9.0.1/24" }],
        "wireguard/users": [
            peer("kept", json!({ "attr_no_delete": true })),
            peer("other", json!({ "networkId": "wg2" })),
            peer("old", json!({ "networkId": "" })),
        ]
    });
    let config = json!({ "vpn": { "wireguard": { "enabled": true, "network": "10.9.0.1/24" } } });
    let writes = write(site, config, PRUNE).await;
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert_eq!(writes[0].0, "POST wireguard/wg/users/batch_delete");
    assert_eq!(writes[0].1, json!(["old"]));
}

#[tokio::test]
async fn a_prune_spares_the_network_that_a_reservation_keeps() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let new = "aa:bb:cc:00:00:01";
    let client = |fields: Value| with(json!({ "_id": "u1", "network_id": "used" }), &fields);
    let reserved = client(json!({ "mac": MAC, "use_fixedip": true, "fixed_ip": "10.0.0.4" }));
    let known = client(json!({ "mac": new }));
    // Unchanged, with another address, and new for a client that is known.
    for (mac, ip, write) in [
        (MAC, "10.0.0.4", None),
        (MAC, "10.0.0.5", Some("PUT rest/user/u1")),
        (new, "10.0.0.4", Some("PUT rest/user/u1")),
    ] {
        let user = if mac == MAC { json!([reserved]) } else { json!([]) };
        let site =
            Site::new(json!({ "networkconf": [network("used"), network("unused")], "user": user }))
                .await;
        reply(&site.server, GET, format!("{SITE}/stat/user/{new}"), envelope(json!([known]))).await;
        let config = load(json!({ "dhcp_reservations": [{ "mac": mac, "ip": ip }] })).unwrap();
        apply(&connect(&site.server).await, &config, PRUNE).await.unwrap();
        let paths: Vec<String> = site.writes().into_iter().map(|(path, _)| path).collect();
        let expected: Vec<_> =
            write.into_iter().chain(["DELETE rest/networkconf/unused"]).collect();
        assert_eq!(paths, expected, "{mac} {ip}");
    }
}

#[tokio::test]
async fn two_reservations_for_one_client_are_refused() {
    let site = json!({ "user": [{ "_id": "u1", "mac": MAC, "use_fixedip": true,
                                  "fixed_ip": "10.0.0.4" }] });
    for other in [MAC, "AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "AA-bb-CC-dd-EE-ff"] {
        let sections = json!({ "dhcp_reservations": [
            { "mac": MAC, "ip": "10.0.0.4" }, { "mac": other, "ip": "10.0.0.5" }
        ] });
        let error = refuse(site.clone(), sections).await;
        assert!(error.contains(MAC), "{other}: {error}");
    }
}

#[tokio::test]
async fn a_prune_spares_the_network_that_a_client_moves_to_meanwhile() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let mac = "aa:bb:cc:00:00:01";
    // The client is read `before` times in the one network, then in the other.
    for before in 0..5 {
        let site = Site::new(json!({ "networkconf": [network("a"), network("b")] })).await;
        let reads = AtomicUsize::new(0);
        site.server
            .mock_async(move |when, then| {
                when.method(GET).path(format!("{SITE}/stat/user/{mac}"));
                then.respond_with(move |_| {
                    let moved = reads.fetch_add(1, Ordering::SeqCst) >= before;
                    let network = if moved { "b" } else { "a" };
                    let client = json!([{ "_id": "u1", "mac": mac, "network_id": network }]);
                    let body = envelope(client).to_string();
                    HttpMockResponse::builder().status(200).body(body).build()
                });
            })
            .await;
        let config = load(json!({ "dhcp_reservations": [{ "mac": mac, "ip": "10.0.0.4" }] }));
        let client = connect(&site.server).await;
        let report = apply(&client, &config.unwrap(), PRUNE).await.unwrap();
        let writes = site.writes();
        assert_eq!(writes[0].0, "PUT rest/user/u1");
        let (kept, other) = if writes[0].1["network_id"] == "a" { ("a", "b") } else { ("b", "a") };
        assert_eq!(writes[0].1["network_id"], kept);
        let deleted: Vec<&str> = writes[1..].iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(deleted, [format!("DELETE rest/networkconf/{other}")], "{before}");
        // The undo comes from the same record.
        let RollbackAction::Upsert { payload, .. } = &report.rollback[0] else {
            panic!("{report:?}");
        };
        assert_eq!(payload, &json!({ "mac": mac, "use_fixedip": false }), "{before}");
    }
}

#[tokio::test]
async fn a_prune_spares_the_network_in_the_reply_to_a_reservation() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let reserved = json!([{ "_id": "u1", "mac": MAC, "use_fixedip": true, "fixed_ip": "10.0.0.9",
                            "network_id": "old" }]);
    for user in [json!([]), reserved] {
        let site = json!({ "networkconf": [network("moved"), network("old")], "user": user });
        let sections =
            json!({ "dhcp_reservations": [{ "mac": MAC, "ip": "10.0.0.4", "name": "moved" }] });
        let writes = write(site, sections, PRUNE).await;
        assert_eq!(writes[0].0, "PUT rest/user/u1");
        assert!(writes.iter().all(|(path, _)| !path.contains("networkconf/moved")), "{writes:?}");
    }
}
