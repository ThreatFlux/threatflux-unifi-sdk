use super::*;

#[tokio::test]
async fn an_undo_refers_to_the_records_that_it_created_again() {
    let site = Site::new(json!({
        "networkconf": [{ "_id": "gone-n", "name": "N", "purpose": "corporate" }],
        "firewallgroup": [{ "_id": "gone-g", "name": "G", "group_type": "address-group",
                            "group_members": ["192.0.2.1"] }],
        // The rule's name is no reference.
        "firewallrule": [rule(json!({ "_id": "gone-r", "name": "gone-g",
            "src_firewallgroup_ids": ["gone-g"],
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
    assert_eq!(writes[2].1["name"], "gone-g");
    assert_eq!(writes[2].1["src_firewallgroup_ids"], json!(["new-2"]));
    assert_eq!(writes[2].1["dst_networkconf_id"], "new-1");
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

#[tokio::test]
async fn an_undo_of_a_vpn_empties_the_fields_of_its_record() {
    let server = json!({ "_id": "wg", "name": "VPN", "enabled": true,
        "purpose": "remote-user-vpn", "vpn_type": "wireguard-server",
        "ip_subnet": "10.9.0.1/24", "local_port": 51820,
        "dhcpd_dns_enabled": true, "dhcpd_dns_1": "10.9.0.1" });
    let peer = json!({ "_id": "p1", "name": "Phone", "public_key": "k", "networkId": "wg",
        "interface_ip": "10.9.0.2", "allowed_ips": [] });
    let site = Site::new(json!({ "networkconf": [server], "wireguard/users": [peer] })).await;
    let client = connect(&site.server).await;
    let config = load(json!({ "vpn": { "wireguard": {
        "name": "VPN", "enabled": true, "network": "10.9.0.1/24",
        "dns": ["10.9.0.1", "9.9.9.9"],
        "clients": [{ "name": "Phone", "public_key": "k", "preshared_key": "new" }]
    } } }))
    .unwrap();
    let report = apply(&client, &config, APPLY).await.unwrap();
    assert_eq!(report.changes.len(), 2, "{:?}", report.changes);
    let writes = site.writes();
    assert_eq!(writes[0].1["dhcpd_dns_2"], "9.9.9.9");

    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    assert!(writes[0].1.to_string().contains(r#""preshared_key":"""#), "{}", writes[0].1);
    let mut undo = server;
    for field in ["dhcpd_dns_2", "dhcpd_dns_3", "dhcpd_dns_4"] {
        undo[field] = "".into();
    }
    assert_eq!(writes[1], ("PUT rest/networkconf/wg".to_string(), undo));
}

#[tokio::test]
async fn an_undo_of_a_reservation_gives_a_known_client_its_name_back() {
    let site = Site::new(json!({ "networkconf": [lan()] })).await;
    let client = connect(&site.server).await;
    let config = load(json!({ "dhcp_reservations": [
        { "mac": MAC, "ip": "10.0.0.4", "name": "New", "network": "LAN" }
    ] }))
    .unwrap();
    let report = apply(&client, &config, APPLY).await.unwrap();
    let fields = json!({ "fixed_ip": "10.0.0.4", "use_fixedip": true, "name": "New",
                         "network_id": "lan" });
    assert_eq!(site.writes(), [("PUT rest/user/u1".to_string(), fields)]);
    report.rollback(&client).await.unwrap();
    let undo = json!({ "mac": MAC, "use_fixedip": false, "name": "Old", "network_id": "" });
    assert_eq!(site.writes(), [("PUT rest/user/u1".to_string(), undo)]);
}

#[tokio::test]
async fn a_prune_deletes_only_vpns_that_an_undo_can_create_again() {
    let vpn = |id: &str, kind: &str| {
        json!({ "_id": id, "name": id, "enabled": true, "purpose": "site-vpn", "vpn_type": kind,
                "ipsec_peer_ip": "203.0.113.1", "x_ipsec_pre_shared_key": "psk" })
    };
    let vpns = json!([vpn("gone-ipsec", "ipsec-vpn"), vpn("gone-open", "openvpn-vpn")]);
    let site = Site::new(json!({ "networkconf": vpns })).await;
    let client = connect(&site.server).await;
    let report = apply(&client, &load(json!({ "vpn": {} })).unwrap(), PRUNE).await.unwrap();
    let paths = |writes: Vec<(String, Value)>| -> Vec<String> {
        writes.into_iter().map(|(path, _)| path).collect()
    };
    assert_eq!(paths(site.writes()), ["DELETE rest/networkconf/gone-ipsec"]);

    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    assert_eq!(writes[0].1["x_ipsec_pre_shared_key"], "psk");
    assert_eq!(paths(writes), ["POST rest/networkconf"]);
}
