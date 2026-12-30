//! Which of several records of one name a config means.

use super::*;

/// Change one of two records of a name with either listed first. The one that
/// has the ID `b` must be the only one written.
async fn changes_the_second(collection: &str, path: &str, records: [Value; 2], config: Value) {
    let [first, second] = &records;
    for records in [[first, second], [second, first]] {
        let mut site = json!({ "networkconf": [
            { "_id": "n1", "name": "one", "purpose": "corporate" },
            { "_id": "n2", "name": "two", "purpose": "corporate" }
        ] });
        site[collection] = json!(records);
        let writes = write(site, config.clone(), APPLY).await;
        let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, [format!("PUT {path}/b")]);
    }
}

#[tokio::test]
async fn of_several_records_of_one_name_the_one_that_is_meant_is_updated() {
    let forward = |id: &str, port: &str, host: &str| {
        json!({ "_id": id, "name": "web", "enabled": true, "proto": "tcp", "dst_port": port,
                "fwd": host, "fwd_port": port, "pfwd_interface": "wan" })
    };
    let forwards = [forward("a", "80", "10.0.0.2"), forward("b", "443", "10.0.0.3")];
    let config = json!({ "port_forward": [{ "name": "web", "enabled": false, "proto": "tcp",
        "dst_port": "443", "fwd": "10.0.0.2", "fwd_port": "80" }] });
    changes_the_second("portforward", "rest/portforward", forwards, config).await;

    let network = |id: &str, vlan: u16| {
        json!({ "_id": id, "name": "IoT", "purpose": "corporate", "vlan_enabled": true,
                "vlan": vlan, "ip_subnet": format!("10.{vlan}.0.1/24") })
    };
    let config = json!({ "networks": [{ "name": "IoT", "purpose": "corporate", "vlan": 30,
        "subnet": "10.20.0.1/24", "igmp_snooping": true }] });
    let networks = [network("a", 20), network("b", 30)];
    changes_the_second("networkconf", "rest/networkconf", networks, config).await;

    let traffic = |id: &str, network: &str| {
        let devices = json!([{ "type": "NETWORK", "network_id": network }]);
        traffic_rule(json!({ "_id": id, "target_devices": devices }))
    };
    let config = json!({ "traffic_rules": [{ "description": "t", "enabled": false,
        "action": "allow", "target_devices": { "network": { "network": "two" } } }] });
    let rules = [traffic("a", "n1"), traffic("b", "n2")];
    changes_the_second("trafficrules", "trafficrules", rules, config).await;

    let rules = [("a", 20_000), ("b", 20_010)]
        .map(|(id, index)| rule(json!({ "_id": id, "rule_index": index })));
    let config = json!({ "firewall": { "lan_in": [
        { "name": "r", "action": "drop", "rule_index": 2001, "enabled": false }
    ] } });
    changes_the_second("firewallrule", "rest/firewallrule", rules, config).await;
}

#[tokio::test]
async fn it_does_not_matter_which_of_two_equal_rules_is_changed() {
    let rules = ["a", "b"].map(|id| rule(json!({ "_id": id, "rule_index": 20_000 })));
    let site = json!({ "firewallrule": rules });
    for (enabled, options, writes) in [(false, APPLY, 1), (false, PRUNE, 2), (true, PRUNE, 1)] {
        let rule = json!({ "name": "r", "action": "accept", "enabled": enabled });
        let config = json!({ "firewall": { "lan_in": [rule] } });
        assert_eq!(write(site.clone(), config, options).await.len(), writes);
    }
}

#[tokio::test]
async fn a_named_network_goes_before_one_that_fits_as_it_is() {
    let network = |id: &str, vlan: u16| {
        json!({ "_id": id, "name": "IoT", "purpose": "corporate", "vlan_enabled": true,
                "vlan": vlan, "igmp_snooping": vlan == 30 })
    };
    let any = json!({ "name": "IoT", "purpose": "corporate", "igmp_snooping": true });
    let named = json!({ "name": "IoT", "purpose": "corporate", "vlan": 30 });
    let (first, second) = (network("a", 20), network("b", 30));
    for networks in [[&first, &second], [&second, &first]] {
        for config in [[&any, &named], [&named, &any]] {
            let site = json!({ "networkconf": networks });
            let writes = write(site, json!({ "networks": config }), APPLY).await;
            assert_eq!(writes.len(), 2);
            for (path, body) in writes {
                let vlan = if path == "PUT rest/networkconf/a" { 20 } else { 30 };
                assert_eq!(
                    (&body["vlan"], &body["igmp_snooping"]),
                    (&json!(vlan), &json!(vlan == 20))
                );
            }
        }
    }
}

#[tokio::test]
async fn a_rule_that_matches_in_another_spelling_is_left_alone() {
    let rule = |id: &str, action: &str, port: &str, mac: &str| {
        rule(json!({ "_id": id, "rule_index": 20_000, "action": action, "protocol": "tcp",
                     "dst_port": port, "src_mac_address": mac }))
    };
    let allow = rule("a", "accept", "80", "AA:BB:CC:DD:EE:0F");
    let deny = rule("b", "drop", "443", "aa:bb:cc:dd:ee:0f");
    for mac in ["AA:BB:CC:DD:EE:0F", "aa:bb:cc:dd:ee:0f", "aa-bb-cc-dd-ee-0f"] {
        let config = json!({ "name": "r", "enabled": true, "action": "accept",
                             "protocol": "tcp", "dst_port": "80", "src_mac_address": mac });
        for rules in [[&allow, &deny], [&deny, &allow]] {
            let site = json!({ "firewallrule": rules });
            let config = json!({ "firewall": { "lan_in": [config] } });
            assert_eq!(write(site.clone(), config.clone(), APPLY).await, []);
            let writes = write(site, config, PRUNE).await;
            assert_eq!(writes, [("DELETE rest/firewallrule/b".to_string(), json!(null))]);
        }
    }
}

#[tokio::test]
async fn dns_texts_that_differ_in_case_or_order_are_not_the_same() {
    for (on, off) in [("Token", "token"), ("b,a", "a,b"), ("host.", "host")] {
        let text = |id: &str, value: &str, enabled: bool, ttl: u32| {
            json!({ "_id": id, "key": "x.lan", "record_type": "TXT", "value": value,
                    "enabled": enabled, "ttl": ttl })
        };
        let (first, second) = (text("a", on, true, 60), text("b", off, false, 120));
        let wanted = |value: &str, ttl: u32| json!({ "key": "x.lan", "record_type": "TXT", "value": value, "ttl": ttl });
        let config = json!({ "dns": { "records": [wanted(on, 120), wanted("Fresh", 60)] } });
        for records in [[&first, &second], [&second, &first]] {
            let site = json!({ "static-dns": records });
            let writes = write(site, config.clone(), APPLY).await;
            assert_eq!(writes.len(), 2);
            for (path, body) in writes {
                let is_first = path == "PUT static-dns/a";
                let value = if is_first { on } else { "Fresh" };
                assert_eq!((&body["value"], &body["enabled"]), (&json!(value), &json!(is_first)));
            }
        }
    }
}

#[tokio::test]
async fn a_source_or_vlan_that_is_not_in_force_says_nothing() {
    let forward = |id: &str, fields: Value| {
        let forward = json!({ "_id": id, "name": "web", "enabled": true, "proto": "tcp",
                              "dst_port": "80", "fwd": "10.0.0.2", "fwd_port": "80",
                              "pfwd_interface": "wan" });
        with(forward, &fields)
    };
    let config = |source: Value| {
        json!({ "port_forward": [{ "name": "web", "enabled": true, "proto": "tcp",
            "dst_port": "80", "fwd": "10.0.0.9", "fwd_port": "80", "src": source }] })
    };
    let group = |source: &str| {
        json!({ "src": source, "src_limiting_enabled": true,
                "src_limiting_type": "firewall_group", "src_firewallgroup_id": "g1" })
    };
    let old_group = json!({ "src": "any", "src_firewallgroup_id": "g1" });
    let address = "203.0.113.1";
    let limited = json!({ "limited": { "src_ip": address } });
    let on = json!({ "src": address, "src_limiting_enabled": true, "src_limiting_type": "ip" });
    for (other, meant, source) in [
        (group("any"), json!({ "src": "", "src_limiting_enabled": false }), json!("any")),
        (group("any"), json!({}), json!("any")),
        (old_group, json!({}), json!("any")),
        (on.clone(), json!({ "src": address, "src_limiting_enabled": false }), json!("any")),
        (group(address), on.clone(), limited.clone()),
        (json!({ "src": address, "src_limiting_enabled": false }), on, limited),
    ] {
        let forwards = [forward("a", other), forward("b", meant)];
        changes_the_second("portforward", "rest/portforward", forwards, config(source)).await;
    }

    let network = |id: &str, enabled: bool| {
        json!({ "_id": id, "name": "IoT", "purpose": "corporate", "vlan": 30,
                "vlan_enabled": enabled, "igmp_snooping": enabled })
    };
    let config = json!({ "networks": [{ "name": "IoT", "purpose": "corporate", "vlan": 30 }] });
    let networks = [network("a", false), network("b", true)];
    changes_the_second("networkconf", "rest/networkconf", networks, config).await;
}

#[tokio::test]
async fn a_traffic_rule_is_found_by_its_targets_and_not_by_what_it_does() {
    let domain = |name: &str| json!([{ "domain": name, "port_ranges": [], "ports": [] }]);
    let address = |address: &str| json!([{ "ip_or_subnet": address, "ip_version": "v4", "port_ranges": [], "ports": [] }]);
    for (target, list, other, meant, wanted) in [
        ("APP", "app_ids", json!([202]), json!([101]), json!({ "app": { "app_id": "101" } })),
        ("APP", "app_ids", json!(["202"]), json!(["101"]), json!({ "app": { "app_id": "101" } })),
        (
            "APP_CATEGORY",
            "app_category_ids",
            json!([5]),
            json!([4]),
            json!({ "app_category": { "category_id": "4" } }),
        ),
        (
            "DOMAIN",
            "domains",
            domain("b.example"),
            domain("a.example"),
            json!({ "domain": { "domains": ["A.example"] } }),
        ),
        (
            "IP",
            "ip_addresses",
            address("192.0.2.2"),
            address("192.0.2.1"),
            json!({ "ip_address": { "addresses": ["192.0.2.1"] } }),
        ),
        (
            "REGION",
            "regions",
            json!(["FR"]),
            json!(["DE", "NL"]),
            json!({ "region": { "regions": ["NL", "DE"] } }),
        ),
    ] {
        // The other one already does what the config says, for other traffic.
        let blocks = json!({ "_id": "a", "matching_target": target, list: other });
        let allows = json!({ "_id": "b", "matching_target": target, list: meant,
                             "enabled": false, "action": "ALLOW" });
        let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true,
            "action": "block", "matching_target": wanted, "target_devices": "all_clients" }] });
        let rules = [blocks, allows].map(traffic_rule);
        changes_the_second("trafficrules", "trafficrules", rules, config).await;
    }
}

#[tokio::test]
async fn a_firewall_rule_is_found_by_what_it_matches_and_not_by_what_it_does() {
    for (field, other, meant, wanted) in [
        ("dst_port", "443", "80", "80"),
        ("src_address", "192.0.2.2", "192.0.2.1", "192.0.2.1/32"),
        ("protocol", "udp", "tcp", "tcp"),
    ] {
        let mut config = json!({ "name": "r", "enabled": true, "action": "drop" });
        config[field] = json!(wanted);
        let drops = json!({ "_id": "a", "rule_index": 20_000, "action": "drop", field: other });
        let accepts = json!({ "_id": "b", "rule_index": 20_010, "enabled": false, field: meant });
        let config = json!({ "firewall": { "lan_in": [config] } });
        let rules = [drops, accepts].map(rule);
        changes_the_second("firewallrule", "rest/firewallrule", rules, config).await;
    }
}

#[tokio::test]
async fn how_much_would_change_does_not_say_which_rule_is_meant() {
    // Neither is for the app or port that the config has now.
    let app = |id: &str, app: u32, action: &str| {
        traffic_rule(json!({ "_id": id, "matching_target": "APP", "app_ids": [app],
                             "action": action }))
    };
    let site = json!({ "trafficrules": [app("a", 101, "ALLOW"), app("b", 202, "BLOCK")] });
    let config = json!({ "traffic_rules": [{ "description": "t", "enabled": true, "action": "block",
        "matching_target": { "app": { "app_id": "303" } }, "target_devices": "all_clients" }] });
    assert!(refuse_with(site, config, APPLY).await.contains("is meant"));

    let port = |id: &str, port: &str, action: &str| {
        rule(json!({ "_id": id, "rule_index": 20_000, "action": action, "protocol": "tcp",
                     "dst_port": port }))
    };
    let site = json!({ "firewallrule": [port("a", "80", "accept"), port("b", "443", "drop")] });
    let config = json!({ "firewall": { "lan_in": [{ "name": "r", "enabled": true, "action": "drop",
        "protocol": "tcp", "dst_port": "8080" }] } });
    assert!(refuse_with(site, config, APPLY).await.contains("is meant"));
}

#[tokio::test]
async fn a_rule_with_a_condition_that_the_config_does_not_have_is_not_the_one_that_is_meant() {
    for (protocol, condition) in [
        ("tcp", json!({ "protocol_match_excepted": true })),
        ("icmp", json!({ "icmp_typename": "echo-request" })),
        ("tcp", json!({ "ipsec": "match-ipsec" })),
        ("tcp", json!({ "src_networkconf_type": "ADDRv4" })),
    ] {
        // The first would need no update, or hardly one.
        let fields = |id: &str, action: &str| {
            rule(json!({ "_id": id, "rule_index": 20_000, "action": action, "protocol": protocol,
                         "src_networkconf_id": "n1", "src_networkconf_type": "NETv4" }))
        };
        let (drops, accepts) = (with(fields("a", "drop"), &condition), fields("b", "accept"));
        let config = json!({ "firewall": { "lan_in": [{ "name": "r", "enabled": true,
            "action": "drop", "protocol": protocol, "src_network": "one" }] } });
        for rules in [[&drops, &accepts], [&accepts, &drops]] {
            for options in [APPLY, PRUNE] {
                let network = json!({ "_id": "n1", "name": "one", "purpose": "wan" });
                let site = json!({ "networkconf": [network], "firewallrule": rules });
                let writes = write(site, config.clone(), options).await;
                let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
                assert_eq!(paths, ["PUT rest/firewallrule/b"], "{condition}");
                assert_eq!(writes[0].1["action"], "drop");
            }
        }
    }

    let forward = |id: &str, enabled: bool| {
        json!({ "_id": id, "name": "web", "enabled": enabled, "proto": "tcp", "dst_port": "80",
                "fwd": "10.0.0.2", "fwd_port": "80", "pfwd_interface": "wan", "src": "any" })
    };
    let limited = with(forward("a", true), &json!({ "src_firewallgroup_id": "g1" }));
    let config = json!({ "port_forward": [{ "name": "web", "enabled": true, "proto": "tcp",
        "dst_port": "80", "fwd": "10.0.0.2", "fwd_port": "80", "src": "any" }] });
    let forwards = [limited, forward("b", false)];
    changes_the_second("portforward", "rest/portforward", forwards, config).await;
}
