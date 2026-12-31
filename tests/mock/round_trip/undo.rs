use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use threatflux_unifi_sdk::UnifiClient;
use threatflux_unifi_sdk::sync::RollbackAction;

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

fn silent_server() -> Value {
    json!({ "_id": "silent", "name": "WireGuard", "purpose": "remote-user-vpn",
            "vpn_type": "wireguard-server", "enabled": true, "ip_subnet": "10.9.0.1/24" })
}

/// A site with a WireGuard server whose peers are written without a reply.
/// Each read gets one list of `before`, or an empty one. After the first write `listed` if `readable` is set, and fails to
/// list them otherwise. The list of all peers doesn't name their server.
async fn site_with_silent_peers(
    readable: Arc<AtomicBool>,
    before: Vec<Value>,
    listed: Value,
) -> Site {
    let site =
        Site::new(json!({ "networkconf": [silent_server()], "wireguard/users": listed })).await;
    let writes = Arc::clone(&site.writes);
    let written = AtomicBool::new(false);
    let reads = AtomicUsize::new(0);
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/silent/users"));
            then.respond_with(move |_| {
                written.fetch_or(!writes.lock().unwrap().is_empty(), Ordering::SeqCst);
                let (status, body) = if !written.load(Ordering::SeqCst) {
                    let list = before.get(reads.fetch_add(1, Ordering::SeqCst)).cloned();
                    // Null stands for a read that fails.
                    let status = if list == Some(Value::Null) { 500 } else { 200 };
                    (status, list.unwrap_or_else(|| json!([])))
                } else if readable.load(Ordering::SeqCst) {
                    (200, listed.clone())
                } else {
                    (500, json!({}))
                };
                HttpMockResponse::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(body.to_string())
                    .build()
            });
        })
        .await;
    site
}

/// Sync a peer "Phone" for each address. One must be new and reported.
async fn create_silent_peer(site: &Site, client: &UnifiClient, addresses: &[&str]) -> SyncReport {
    let peer = |address: &&str| {
        json!({ "name": "Phone", "public_key": "k", "assigned_ip": address,
                "preshared_key": "sentinel" })
    };
    let peers: Vec<Value> = addresses.iter().map(peer).collect();
    let config = load(json!({ "vpn": { "wireguard": {
        "enabled": true, "network": "10.9.0.1/24", "clients": peers
    } } }))
    .unwrap();
    let mut report = SyncReport::default();
    apply_into(client, &config, APPLY, &mut report).await.unwrap();
    assert_eq!(report.changes.len(), 1);
    assert_eq!(report.changes[0].action, SyncAction::Create);
    let writes = site.writes();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert_eq!(writes[0].0, "POST wireguard/silent/users/batch");
    report
}

fn deletes_silent_peer(id: &str) -> Vec<(String, Value)> {
    vec![("POST wireguard/silent/users/batch_delete".to_string(), json!([id]))]
}

#[tokio::test]
async fn an_undo_finds_a_new_peer_whose_id_is_unknown() {
    let peer = |id: &str, name: &str| json!({ "_id": id, "name": name, "public_key": "k" });
    for (listed, deleted) in [
        // The other has the same key, but was there before.
        (json!([peer("old", "Tablet"), peer("new", "Phone")]), Some("new")),
        (json!([{ "_id": "old", "public_key": "k" }]), None),
        (json!([peer("one", "Phone"), peer("two", "Phone")]), None),
        (json!([]), None),
    ] {
        let readable = Arc::new(AtomicBool::new(false));
        let site = site_with_silent_peers(Arc::clone(&readable), vec![], listed).await;
        let client = connect(&site.server).await;
        let report = create_silent_peer(&site, &client, &["10.9.0.2"]).await;

        // A rollback that can't find the peer says so and deletes nothing.
        report.rollback(&client).await.unwrap_err();
        assert_eq!(site.writes(), []);

        readable.store(true, Ordering::SeqCst);
        let undone = report.rollback(&client).await;
        assert_eq!(site.writes(), deleted.map(deletes_silent_peer).unwrap_or_default());
        assert_eq!(undone.is_ok(), deleted.is_some(), "{undone:?}");
    }
}

#[tokio::test]
async fn an_undo_never_takes_an_older_peer_for_the_new_one() {
    let peer = |id: &Value, address: &str| {
        json!({ "_id": id, "networkId": "silent", "name": "Phone", "public_key": "k",
                "interface_ip": address, "preshared_key": "sentinel" })
    };
    // The ID of the old peer before and after the creation. Without one, it
    // can't be recognized, so nothing is deleted.
    let ids = [
        (json!("old"), json!("old"), true),
        (json!(7), json!("7"), true),
        (json!("7"), json!(7), true),
        (json!(7), json!(7), true),
        (json!(null), json!("7"), false),
        (json!({ "id": 7 }), json!(7), false),
    ];
    for (id, later_id, is_known) in ids {
        let old = json!([peer(&id, "10.9.0.2")]);
        let old_later = peer(&later_id, "10.9.0.2");
        let new = peer(&json!("new"), "10.9.0.3");
        for listed in [json!([old_later]), json!([old_later, new])] {
            let deleted = (is_known && listed.as_array().unwrap().len() == 2).then_some("new");
            undo_beside_an_older_peer(&old, &listed, deleted).await;
        }
    }
}

/// Create a peer beside the `old` one and undo that, which must delete
/// `deleted`. The peers are listed as `listed` after the creation.
async fn undo_beside_an_older_peer(old: &Value, listed: &Value, deleted: Option<&str>) {
    let none = &json!([]);
    // The plan, the sync and the creation each read a list, which may lag.
    let mut reads = vec![
        ([old, old, old], &["10.9.0.2", "10.9.0.3"][..]),
        ([old, old, none], &["10.9.0.2", "10.9.0.3"]),
        ([old, none, none], &["10.9.0.3"]),
        ([none, none, old], &["10.9.0.3"]),
    ];
    if old[0]["_id"].is_null() || old[0]["_id"].is_object() {
        // A plan refuses to change it.
        reads.drain(..3);
    }
    for (before, addresses) in reads {
        for at_once in [true, false] {
            let readable = Arc::new(AtomicBool::new(at_once));
            let before = before.map(Value::clone).to_vec();
            let site = site_with_silent_peers(Arc::clone(&readable), before, listed.clone()).await;
            let client = connect(&site.server).await;
            let report = create_silent_peer(&site, &client, addresses).await;

            readable.store(true, Ordering::SeqCst);
            let undone = report.rollback(&client).await;
            let expected = deleted.map(deletes_silent_peer).unwrap_or_default();
            assert_eq!(site.writes(), expected, "{old} {listed}");
            assert_eq!(undone.is_ok(), deleted.is_some(), "{undone:?}");
        }
    }
}

#[tokio::test]
async fn an_undo_without_a_list_from_before_deletes_nothing() {
    let old = json!([{ "_id": "old", "name": "Phone", "public_key": "k" }]);
    let before = vec![json!([]), json!([]), json!(null), old.clone()];
    let site = site_with_silent_peers(Arc::new(AtomicBool::new(true)), before, old).await;
    let client = connect(&site.server).await;
    let report = create_silent_peer(&site, &client, &["10.9.0.3"]).await;
    report.rollback(&client).await.unwrap_err();
    assert_eq!(site.writes(), []);
}

#[tokio::test]
async fn an_undo_spares_a_peer_that_it_created_again() {
    let site = Site::new(json!({ "networkconf": [silent_server()] })).await;
    let phone =
        |id: &str| json!({ "_id": id, "networkId": "silent", "name": "Phone", "public_key": "k" });
    // The peer is only listed after the undo looked for its new ID.
    let (back, reads) = (phone("back"), AtomicUsize::new(0));
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/silent/users"));
            then.respond_with(move |_| {
                let late = reads.fetch_add(1, Ordering::SeqCst) >= 3;
                let body = if late { json!([back]) } else { json!([]) };
                HttpMockResponse::builder().status(200).body(body.to_string()).build()
            });
        })
        .await;
    let resource = ResourceKind::WireGuardPeer;
    let created = with(phone(""), &json!({ "_id": null, "older_ids": ["old"] }));
    let rollback = vec![
        RollbackAction::DeleteCreated { resource, payload: created },
        RollbackAction::Upsert { resource, payload: phone("old") },
    ];
    let client = connect(&site.server).await;
    SyncReport { rollback, ..SyncReport::default() }.rollback(&client).await.unwrap_err();
    let writes = site.writes();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert_eq!(writes[0].0, "POST wireguard/silent/users/batch");
}

#[tokio::test]
async fn an_undo_refuses_the_id_of_an_older_peer() {
    let site = Site::new(json!({ "networkconf": [silent_server()] })).await;
    let client = connect(&site.server).await;
    for (id, writes) in [("old", vec![]), ("new", deletes_silent_peer("new"))] {
        let payload = json!({ "_id": id, "older_ids": ["old"], "networkId": "silent",
                              "name": "Phone", "public_key": "k" });
        let resource = ResourceKind::WireGuardPeer;
        let rollback = vec![RollbackAction::DeleteCreated { resource, payload }];
        let undone = SyncReport { rollback, ..SyncReport::default() }.rollback(&client).await;
        assert_eq!(undone.is_ok(), id == "new", "{undone:?}");
        assert_eq!(site.writes(), writes);
    }
}

#[tokio::test]
async fn an_undo_deletes_a_new_peer_from_the_server_it_was_created_on() {
    for fields in [json!({}), json!({ "networkId": "" }), json!({ "allowed_ips": 5 })] {
        let peer = with(json!({ "_id": "new", "name": "Phone", "public_key": "k" }), &fields);
        let site =
            site_with_silent_peers(Arc::new(AtomicBool::new(true)), vec![], json!([peer])).await;
        let client = connect(&site.server).await;
        let report = create_silent_peer(&site, &client, &["10.9.0.2"]).await;
        // The undo has no use for the peer's key.
        let RollbackAction::DeleteCreated { payload, .. } = &report.rollback[0] else {
            panic!("{report:?}");
        };
        assert!(!payload.to_string().contains("sentinel"), "{payload}");
        report.rollback(&client).await.unwrap();
        assert_eq!(site.writes(), deletes_silent_peer("new"), "{fields}");
    }
}

#[tokio::test]
async fn a_change_with_an_unreadable_reply_can_be_undone_or_is_reported() {
    let config = load(json!({
        "networks": [{ "name": "unread", "subnet": "10.5.0.1/24", "domain": "new.lan" }]
    }))
    .unwrap();
    let old = json!({ "_id": "n", "name": "unread", "purpose": "corporate",
                      "ip_subnet": "10.5.0.1/24", "domain_name": "old.lan" });
    for (networks, undo) in [(json!([]), None), (json!([old]), Some("old.lan"))] {
        let site = Site::new(json!({ "networkconf": networks })).await;
        let client = connect(&site.server).await;
        let mut report = SyncReport::default();
        let error = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
        assert!(matches!(error, UnifiError::UnreadableReply(_)), "{error}");
        assert!(report.changes.is_empty());
        let uncertain = report.uncertain.as_ref().unwrap();
        assert_eq!((uncertain.resource, &*uncertain.name), (ResourceKind::Network, "unread"));
        assert_eq!(site.writes().len(), 1);

        // A new network without an ID can't be deleted, and the undo of an
        // update gets no readable reply either.
        report.rollback(&client).await.unwrap_err();
        let writes = site.writes();
        let domains: Vec<_> = writes.iter().map(|(_, body)| body["domain_name"].as_str()).collect();
        assert_eq!(domains, undo.map(Some).into_iter().collect::<Vec<_>>());
    }
}

/// Change the address of the listed peer `name`, which fails. If `broken_list`
/// is set, the list isn't JSON from the third time on, right before the change.
async fn fail_to_update_a_peer(site: &Site, name: &str, broken_list: bool) -> SyncReport {
    let peer = json!({ "_id": "p1", "name": name, "public_key": "k", "networkId": "silent",
                       "interface_ip": "10.9.0.2", "preshared_key": "sentinel" });
    let reads = AtomicUsize::new(0);
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/silent/users"));
            then.respond_with(move |_| {
                let broken = broken_list && reads.fetch_add(1, Ordering::SeqCst) >= 2;
                let body = if broken { "not JSON".to_string() } else { json!([peer]).to_string() };
                HttpMockResponse::builder().status(200).body(body).build()
            });
        })
        .await;
    let config = load(json!({ "vpn": { "wireguard": {
        "enabled": true, "network": "10.9.0.1/24",
        "clients": [{ "name": name, "public_key": "k", "assigned_ip": "10.9.0.3" }]
    } } }))
    .unwrap();
    let client = connect(&site.server).await;
    let mut report = SyncReport::default();
    let error = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert_eq!(matches!(error, UnifiError::InvalidResponse(_)), broken_list, "{error}");
    assert_eq!(matches!(error, UnifiError::UnreadableReply(_)), !broken_list, "{error}");
    assert!(report.changes.is_empty());
    report
}

#[tokio::test]
async fn only_a_change_that_was_sent_is_undone() {
    let site = Site::new(json!({ "networkconf": [silent_server()] })).await;
    let report = fail_to_update_a_peer(&site, "Phone", true).await;
    assert!(report.rollback.is_empty(), "{report:?}");
    assert_eq!(site.writes(), []);

    let site = Site::new(json!({ "networkconf": [silent_server()] })).await;
    let report = fail_to_update_a_peer(&site, "garbled", false).await;
    assert_eq!(report.rollback.len(), 1);
    assert_eq!(site.writes().len(), 1);
    // The undo holds the key, but doesn't print it.
    for output in [format!("{report:?}"), format!("{:#?}", report.rollback[0])] {
        assert!(output.contains("garbled") && !output.contains("sentinel"), "{output}");
    }
    let client = connect(&site.server).await;
    report.rollback(&client).await.unwrap_err();
    let writes = site.writes();
    assert_eq!(writes[0].0, "PUT wireguard/silent/users/batch");
    assert_eq!(writes[0].1[0]["interface_ip"], "10.9.0.2");
    assert_eq!(writes[0].1[0]["preshared_key"], "sentinel");
}

#[tokio::test]
async fn an_update_without_a_record_in_the_reply_counts_as_made() {
    let record = |key: &str, value: &str| json!({ "key": key, "value": value });
    let listed = |key: &str| {
        with(record(key, "10.0.0.1"), &json!({ "_id": key, "record_type": "A", "enabled": true }))
    };
    let rule = traffic_rule(json!({ "description": "unread", "enabled": false }));
    let site = Site::new(json!({
        "static-dns": [listed("unread.lan"), listed("b.lan")], "trafficrules": [rule]
    }))
    .await;
    let client = connect(&site.server).await;
    let config = load(json!({
        "dns": { "records": [record("unread.lan", "10.0.0.2"), record("b.lan", "10.0.0.2")] },
        "traffic_rules": [{ "description": "unread", "enabled": true }]
    }))
    .unwrap();
    let report = apply(&client, &config, APPLY).await.unwrap();
    assert_eq!((report.changes.len(), report.rollback.len()), (3, 3), "{report:?}");
    let writes = site.writes();
    let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(paths, ["PUT trafficrules/t1", "PUT static-dns/unread.lan", "PUT static-dns/b.lan"]);
}

#[tokio::test]
async fn a_new_peer_with_an_unreadable_reply_stops_the_sync() {
    let site = site_with_silent_peers(Arc::new(AtomicBool::new(true)), vec![], json!([])).await;
    let client = connect(&site.server).await;
    let peer = |name: &str, key: &str| json!({ "name": name, "public_key": key });
    let config = load(json!({ "vpn": { "wireguard": {
        "enabled": true, "network": "10.9.0.1/24",
        "clients": [peer("garbled", "k1"), peer("Phone", "k2")]
    } } }))
    .unwrap();
    let mut report = SyncReport::default();
    let error = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert!(matches!(error, UnifiError::UnreadableReply(_)), "{error}");
    assert_eq!(site.writes().len(), 1);
    assert!(report.changes.is_empty());
    assert!(matches!(report.rollback[..], [RollbackAction::DeleteCreated { .. }]), "{report:?}");
}

#[tokio::test]
async fn an_undo_lifts_a_limit_that_the_update_added() {
    let group = json!({ "_id": "g1", "name": "Slow", "qos_rate_max_up": 500 });
    for (limits, down, up) in [
        (json!({ "qos_rate_max_down": 1000 }), 1000, 500),
        (json!({ "qos_rate_max_down": 1000, "qos_rate_max_up": 800 }), 1000, 800),
    ] {
        let site = Site::new(json!({ "usergroup": [group] })).await;
        let client = connect(&site.server).await;
        let group = with(json!({ "name": "Slow" }), &limits);
        let config = load(json!({ "clients": { "groups": [group] } })).unwrap();
        let report = apply(&client, &config, APPLY).await.unwrap();
        report.rollback(&client).await.unwrap();
        let writes = site.writes();
        let limits: Vec<_> = writes
            .iter()
            .map(|(path, body)| {
                (path.as_str(), &body["qos_rate_max_down"], &body["qos_rate_max_up"])
            })
            .collect();
        let path = "PUT rest/usergroup/g1";
        assert_eq!(limits, [(path, &json!(down), &json!(up)), (path, &json!(-1), &json!(500))]);
    }
}
