use super::*;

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
        round_trip(label, json!({ "networkconf": [with(lan(), &fields)] })).await;
    }
}

#[tokio::test]
async fn dns_servers_of_a_vpn_may_be_in_any_field() {
    let server = json!({ "_id": "wg", "name": "VPN", "enabled": true, "purpose": "remote-user-vpn",
                         "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24",
                         "dhcpd_dns_enabled": true, "dhcpd_dns_1": "", "dhcpd_dns_2": "1.1.1.1" });
    let site = json!({ "networkconf": [server] });
    let (config, _) = round_trip("only the second server", site.clone()).await;
    assert_eq!(config.vpn.unwrap().wireguard.unwrap().dns, ["1.1.1.1"]);

    let vpn = |dns: Value| {
        json!({ "vpn": { "wireguard": { "name": "VPN", "enabled": true,
                                        "network": "10.9.0.1/24", "dns": dns } } })
    };
    assert_eq!(write(site.clone(), vpn(json!(["1.1.1.1"])), PRUNE).await, []);
    let writes = write(site, vpn(json!(["9.9.9.9"])), PRUNE).await;
    let [(path, body)] = writes.as_slice() else { panic!("{writes:?}") };
    assert_eq!(path, "PUT rest/networkconf/wg");
    assert_eq!((&body["dhcpd_dns_1"], &body["dhcpd_dns_2"]), (&json!("9.9.9.9"), &json!("")));
}

#[tokio::test]
async fn an_exported_vpn_applies_without_a_change() {
    let site_vpn = |fields: Value| {
        let vpn = json!({ "_id": "s1", "name": "Office", "enabled": true,
                              "purpose": "site-vpn", "vpn_type": "ipsec-vpn" });
        json!({ "networkconf": [with(vpn, &fields)] })
    };
    let psk = json!({ "ipsec_peer_ip": "203.0.113.1", "x_ipsec_pre_shared_key": "ps${k" });
    round_trip("key with an unclosed brace", site_vpn(psk)).await;
    let auto = json!({ "vpn_type": "auto", "ipsec_peer_ip": "203.0.113.1" });
    round_trip("auto with a peer address", site_vpn(auto)).await;
    let manual = json!({ "vpn_type": "manual", "ipsec_peer_ip": "203.0.113.1" });
    round_trip("another spelling of the type", site_vpn(manual)).await;
    let (config, warnings) =
        round_trip("unknown type", site_vpn(json!({ "vpn_type": "magic" }))).await;
    assert!(config.vpn.unwrap().site_to_site.is_empty());
    assert!(warnings.iter().any(|warning| warning.contains("Office")), "{warnings:?}");
}

#[tokio::test]
async fn exported_wireguard_peers_apply_without_a_change() {
    let server = json!({ "_id": "wg", "name": "VPN", "enabled": true, "purpose": "remote-user-vpn",
                         "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24" });
    for (label, fields) in [
        ("peer that is turned off", json!({ "enabled": false })),
        (
            "network with one IPv6 address",
            json!({ "interface_ipv6": "fd00::2", "allowed_ips": ["fd00::5/128"] }),
        ),
    ] {
        let peer = json!({ "_id": "p1", "name": "Phone", "public_key": "k", "networkId": "wg",
                               "interface_ip": "10.9.0.2", "allowed_ips": [] });
        let peer = with(peer, &fields);
        round_trip(label, json!({ "networkconf": [server], "wireguard/users": [peer] })).await;
    }

    // A listed peer belongs to the server unless it names another one.
    let peers = [json!({}), json!({ "networkId": "" }), json!({ "networkId": "wg2" })];
    let peers: Vec<Value> = (0..)
        .zip(&peers)
        .map(|(number, fields)| {
            let peer = json!({ "_id": format!("p{number}"), "name": format!("peer {number}"),
                               "public_key": format!("k{number}"), "allowed_ips": [],
                               "interface_ip": format!("10.9.0.{}", number + 2) });
            with(peer, fields)
        })
        .collect();
    let site = json!({ "networkconf": [server], "wireguard/users": peers });
    let (config, _) = round_trip("peers that don't name their server", site).await;
    let clients = config.vpn.unwrap().wireguard.unwrap().clients;
    let names: Vec<&str> = clients.iter().map(|client| client.name.as_str()).collect();
    assert_eq!(names, ["peer 0", "peer 1"]);
}

#[tokio::test]
async fn a_peer_may_have_no_switch_where_another_has() {
    let server = json!({ "_id": "wg", "name": "VPN", "enabled": true, "purpose": "remote-user-vpn",
                         "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24" });
    let peer = |id: &str, fields: Value| {
        let peer = json!({ "_id": id, "name": id, "public_key": id, "networkId": "wg",
                           "interface_ip": "10.9.0.2", "allowed_ips": [] });
        with(peer, &fields)
    };
    let peers = [peer("p1", json!({ "enabled": false })), peer("p2", json!({}))];
    let site = json!({ "networkconf": [server], "wireguard/users": peers });
    round_trip("a peer without the switch that another has", site.clone()).await;
    // Turning it off is refused, and turning the other one on is not.
    let site = Site::new(site).await;
    let client = connect(&site.server).await;
    let (config, _) = export_with_warnings(&client).await.unwrap();
    let with_enabled = |enabled: [bool; 2]| {
        let mut config = config.clone();
        let clients = &mut config.vpn.as_mut().unwrap().wireguard.as_mut().unwrap().clients;
        for (client, enabled) in clients.iter_mut().zip(enabled) {
            client.enabled = enabled;
        }
        config
    };
    let error = apply(&client, &with_enabled([false, false]), PRUNE).await.unwrap_err();
    assert!(matches!(error, UnifiError::NotSupported(_)), "{error}");
    assert_eq!(site.writes(), []);
    apply(&client, &with_enabled([true, true]), PRUNE).await.unwrap();
    let writes = site.writes();
    let [(_, body)] = writes.as_slice() else { panic!("{writes:?}") };
    assert_eq!((&body[0]["_id"], &body[0]["enabled"]), (&json!("p1"), &json!(true)));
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

    let kept = json!({ "matching_target": "DOMAIN", "domains": [{ "domain": "example.com" }],
                       "app_ids": [1], "regions": ["US"] });
    let site = json!({ "trafficrules": [traffic_rule(kept)] });
    round_trip("lists for earlier targets", site.clone()).await;
    let region = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
        "action": "block", "matching_target": { "region": { "regions": ["DE"] } } }] });
    let writes = write(site, region, APPLY).await;
    let rule = &writes[0].1;
    assert_eq!(rule["regions"], json!(["DE"]));
    assert_eq!((&rule["domains"], &rule["app_ids"]), (&json!([]), &json!([])));

    let forward = |id: &str, src: &str| {
        json!({ "_id": id, "name": id, "src": src, "dst_port": "80", "fwd": "10.0.0.2",
                "fwd_port": "80", "proto": "tcp", "pfwd_interface": "wan" })
    };
    let forwards = ["any", "", "192.0.2.0/24"].map(|src| forward("p", src));
    round_trip("port forward sources", json!({ "portforward": forwards })).await;
    let forwards = [
        json!({ "destination_ip": "any", "destination_ips": [] }),
        json!({ "destination_ip": "", "destination_ips": null }),
        json!({ "destination_ip": null, "src_limiting_type": null, "src_limiting_enabled": null }),
        json!({ "destination_ips": [{ "destination_ip": "any", "interface": "wan" }] }),
    ];
    let forwards = forwards.map(|fields| with(forward(&fields.to_string(), "any"), &fields));
    let site = json!({ "portforward": forwards });
    let (config, warnings) = round_trip("port forwards for every address", site).await;
    assert_eq!((config.port_forward.len(), warnings.len()), (4, 0));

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
async fn a_port_forward_with_another_limit_is_left_out_and_not_pruned() {
    for fields in [
        json!({ "src_limiting_enabled": true, "src_limiting_type": "firewall_group" }),
        json!({ "src": "any", "src_firewallgroup_id": "g1" }),
        json!({ "src": "any", "src_limiting_enabled": true }),
        json!({ "src": "192.0.2.1", "src_limiting_enabled": false }),
        json!({ "src": "any", "destination_ip": "198.51.100.7" }),
        json!({ "src": "any", "destination_ips": [{ "destination_ip": "198.51.100.7" }] }),
        // A value of another shape may be a limit.
        json!({ "destination_ip": ["198.51.100.7"] }),
        json!({ "destination_ip": { "address": "198.51.100.7" } }),
        json!({ "destination_ips": "198.51.100.7" }),
        json!({ "destination_ips": ["198.51.100.7"] }),
        json!({ "src": "any", "destination_ips": [{ "address": "198.51.100.7" }] }),
        json!({ "destination_ips": [{ "destination_ip": "any", "address": "198.51.100.7" }] }),
        json!({ "destination_ips": [{ "destination_ip": "any" }, { "interface": "wan2" }] }),
        json!({ "destination_ips": [{ "destination_ip": null }] }),
        json!({ "src_limiting_type": ["firewall_group"] }),
        json!({ "src_limiting_enabled": "true" }),
    ] {
        let forward = json!({ "_id": "p1", "name": "ssh", "dst_port": "22",
                                  "fwd": "10.0.0.2", "fwd_port": "22" });
        let site = json!({ "portforward": [with(forward, &fields)] });
        let (config, warnings) = round_trip(&fields.to_string(), site.clone()).await;
        assert!(config.port_forward.is_empty(), "{fields}");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("port forward \"ssh\" not exported"), "{warnings:?}");
        // A prune says so too, and deletes nothing.
        let site = Site::new(site).await;
        let client = connect(&site.server).await;
        let report = apply(&client, &config, PRUNE).await.unwrap();
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        assert!(
            report.warnings[0].contains("\"ssh\" (22/tcp, ID p1) not deleted"),
            "{:?}",
            report.warnings
        );
        assert_eq!(site.writes(), []);
    }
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
async fn an_exported_traffic_rule_is_not_taken_for_one_that_was_left_out() {
    let devices = |id: &str, target: &str, network: &str, mac: &str| {
        let target = json!({ "type": target, "network_id": network, "client_mac": mac });
        json!({ "_id": id, "target_devices": [target] })
    };
    for (stored, plain) in [
        (devices("a", "ALL_CLIENTS", "", ""), devices("b", "ALL_CLIENTS", "", "")),
        (devices("a", "ALL_CLIENTS", "old", MAC), json!({ "_id": "b" })),
        (devices("a", "NETWORK", "lan", MAC), devices("b", "NETWORK", "lan", "")),
        (devices("a", "CLIENT", "old", MAC), devices("b", "CLIENT", "", "AA-BB-CC-DD-EE-FF")),
    ] {
        // A config can't hold this schedule, so only the first is exported.
        let schedule = json!({ "schedule": { "mode": "CUSTOM", "date_start": "2026-01-01" } });
        let rules = [traffic_rule(stored.clone()), traffic_rule(with(plain, &schedule))];
        for rules in [[&rules[0], &rules[1]], [&rules[1], &rules[0]]] {
            let site = json!({ "networkconf": [lan()], "trafficrules": rules });
            let (config, warnings) = round_trip(&stored.to_string(), site).await;
            assert_eq!((config.traffic_rules.len(), warnings.len()), (1, 1), "{stored}");
        }
    }
}

#[tokio::test]
async fn an_address_without_an_ip_version_applies_without_a_change() {
    let address = |address: &str, version: Value| json!({ "ip_or_subnet": address, "ip_version": version, "label": "kept" });
    for version in [json!(null), json!(""), json!("V4"), json!("v4")] {
        let bare = json!({ "ip_or_subnet": "10.0.0.2", "label": "kept" });
        let addresses = json!([address("10.0.0.1", version), bare]);
        let rule = traffic_rule(json!({ "matching_target": "IP", "ip_addresses": addresses }));
        let site = json!({ "trafficrules": [rule] });
        let (config, _) = round_trip(&addresses.to_string(), site.clone()).await;
        assert_eq!(config.traffic_rules.len(), 1);

        // They also stay as they are if the rule has another change.
        let config = json!({ "traffic_rules": [{ "description": "t", "enabled": false,
            "action": "block", "target_devices": "all_clients",
            "matching_target": { "ip_address": { "addresses": ["10.0.0.3", "10.0.0.2"] } } }] });
        let writes = write(site, config, APPLY).await;
        let written = &writes[0].1["ip_addresses"];
        assert_eq!(written[0]["ip_version"], "v4");
        assert_eq!(written[1]["label"], "kept");
    }
}

#[tokio::test]
async fn an_app_id_with_leading_zeros_is_not_a_number() {
    for (target, list) in [("APP", "app_ids"), ("APP_CATEGORY", "app_category_ids")] {
        let text = traffic_rule(json!({ "_id": "a", "matching_target": target, list: ["007"] }));
        let schedule = json!({ "mode": "CUSTOM", "date_start": "2026-01-01" });
        let number = traffic_rule(json!({ "_id": "b", "matching_target": target, list: [7],
                                          "schedule": schedule }));
        for rules in [vec![&text], vec![&text, &number], vec![&number, &text]] {
            let site = json!({ "trafficrules": rules });
            let (config, warnings) = round_trip(target, site).await;
            assert_eq!((config.traffic_rules.len(), warnings.len()), (1, rules.len() - 1));
        }
    }
}

#[tokio::test]
async fn a_traffic_rule_without_a_day_or_target_is_refused_and_not_exported() {
    let site = |days: Value| {
        let schedule = json!({ "mode": "EVERY_WEEK", "repeat_on_days": days,
                               "time_range_start": "08:00", "time_range_end": "09:00" });
        json!({ "trafficrules": [traffic_rule(json!({ "schedule": schedule }))] })
    };
    let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
        "action": "block", "target_devices": "all_clients", "matching_target": "all_traffic",
        "schedule": { "days": [], "start_time": "08:00", "end_time": "09:00" } }] });
    for days in [json!(["mon"]), json!([])] {
        let error = refuse_with(site(days), config.clone(), APPLY).await;
        assert!(error.contains("at least one day"), "{error}");
    }
    let (config, warnings) = round_trip("no days", site(json!([]))).await;
    assert_eq!((config.traffic_rules.len(), warnings.len()), (0, 1));

    // Nor is a rule for a list of targets that has none.
    for (target, wanted) in [
        ("DOMAIN", json!({ "domain": { "domains": [] } })),
        ("IP", json!({ "ip_address": { "addresses": [] } })),
        ("REGION", json!({ "region": { "regions": [] } })),
    ] {
        let rule = traffic_rule(json!({ "matching_target": target }));
        let site = json!({ "trafficrules": [rule] });
        let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
            "action": "block", "target_devices": "all_clients", "matching_target": wanted }] });
        let error = refuse_with(site.clone(), config, APPLY).await;
        assert!(error.contains("empty list"), "{error}");
        let (config, warnings) = round_trip(target, site).await;
        assert_eq!((config.traffic_rules.len(), warnings.len()), (0, 1));
    }
}

/// Export a site and apply the config to one that has nothing.
async fn restore(label: &str, collections: Value) -> Vec<Value> {
    let (config, warnings) = round_trip(label, collections).await;
    assert_eq!(warnings, [""; 0], "{label}");
    let empty = Site::new(json!({})).await;
    apply(&connect(&empty.server).await, &config, APPLY).await.unwrap();
    empty.writes().into_iter().map(|(_, record)| record).collect()
}

#[tokio::test]
async fn a_restored_dns_record_is_in_force_only_if_it_was() {
    for enabled in [true, false] {
        let record = json!({ "_id": "d1", "key": "a.lan", "value": "10.0.0.1", "record_type": "A",
                             "enabled": enabled });
        // Two that differ in nothing else are told apart.
        let twin = with(record.clone(), &json!({ "_id": "d2", "enabled": !enabled }));
        let restored = restore("DNS records", json!({ "static-dns": [record, twin] })).await;
        let states: Vec<_> = restored.iter().map(|record| record["enabled"].as_bool()).collect();
        assert_eq!(states, [Some(enabled), Some(!enabled)]);
    }

    // Without the switch in the config, a record that is off stays off.
    let record = json!({ "_id": "d1", "key": "a.lan", "value": "10.0.0.1", "record_type": "A",
                         "enabled": false });
    let site = json!({ "static-dns": [record] });
    let config = |fields: Value| {
        let record = json!({ "key": "a.lan", "value": "10.0.0.1" });
        json!({ "dns": { "records": [with(record, &fields)] } })
    };
    assert_eq!(write(site.clone(), config(json!({})), APPLY).await, []);
    let writes = write(site, config(json!({ "enabled": true })), APPLY).await;
    assert_eq!(writes.len(), 1);
    assert_eq!(writes[0].1["enabled"], true);
}

/// The two entries make the same new record, so it doesn't matter which of them
/// is the one that exists. If that is off, one of them would turn it on.
#[tokio::test]
async fn entries_that_create_the_same_dns_record_can_share_one() {
    let record = json!({ "key": "a.lan", "value": "10.0.0.1" });
    let on = with(record.clone(), &json!({ "enabled": true }));
    for records in [json!([record, on]), json!([on, record])] {
        let stored = |enabled: bool| {
            let fields = json!({ "_id": "d1", "record_type": "A", "enabled": enabled });
            json!({ "static-dns": [with(record.clone(), &fields)] })
        };
        let config = json!({ "dns": { "records": records } });
        let writes = write(stored(true), config.clone(), APPLY).await;
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert_eq!(writes[0].0, "POST static-dns");
        assert_eq!(writes[0].1["enabled"], true);

        // The entry without the switch needs no update, so it takes the record.
        let writes = write(stored(false), config, APPLY).await;
        assert_eq!(writes.len(), 1, "{writes:?}");
        assert_eq!((&*writes[0].0, &writes[0].1["enabled"]), ("POST static-dns", &json!(true)));
    }
}

#[tokio::test]
async fn a_restored_network_keeps_what_has_no_setting_of_its_own() {
    for fields in [
        json!({ "enabled": false, "is_nat": false, "ipv6_interface_type": "none" }),
        json!({ "dhcpd_gateway_enabled": true, "dhcpd_gateway": "10.0.0.2" }),
        json!({ "dhcp_relay_enabled": true, "auto_scale_enabled": true }),
        json!({ "dhcpd_dns_enabled": true }),
    ] {
        let restored = restore("a network", json!({ "networkconf": [with(lan(), &fields)] })).await;
        for (field, value) in fields.as_object().unwrap() {
            assert_eq!(restored[0][field], *value, "{field}");
        }
    }
    // What the controller didn't send isn't made up.
    let (config, _) = round_trip("a plain network", json!({ "networkconf": [lan()] })).await;
    assert!(config.networks[0].extra.is_empty(), "{:?}", config.networks[0].extra.keys());
}

#[tokio::test]
async fn an_empty_server_list_turns_the_dns_setting_off() {
    let config = json!({ "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24",
                                        "dhcp": { "enabled": false, "dns": [] } }] });
    for servers in [json!({}), json!({ "dhcpd_dns_1": "" }), json!({ "dhcpd_dns_1": "1.1.1.1" })] {
        let network = with(with(lan(), &json!({ "dhcpd_dns_enabled": true })), &servers);
        let writes = write(json!({ "networkconf": [network] }), config.clone(), APPLY).await;
        let [(path, stored)] = writes.as_slice() else { panic!("{writes:?}") };
        assert_eq!(path, "PUT rest/networkconf/lan");
        assert_eq!(stored["dhcpd_dns_enabled"], false);
        let again = write(json!({ "networkconf": [stored] }), config.clone(), APPLY).await;
        assert_eq!(again, []);
    }
}
