use super::*;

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
