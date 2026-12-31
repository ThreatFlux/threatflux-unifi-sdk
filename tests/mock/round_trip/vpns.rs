use super::undo::silent_server;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use threatflux_unifi_sdk::sync::RollbackAction;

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

/// A guess would be written back by a sync with the export.
#[tokio::test]
async fn a_vpn_switch_that_is_neither_on_nor_off_is_refused() {
    let odd = |field: &str| json!({ field: "false" });
    let server = json!({ "_id": "wg", "name": "wg", "purpose": "remote-user-vpn",
        "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24", "local_port": 51820 });
    let tunnel = json!({ "_id": "s", "name": "s", "purpose": "site-vpn", "vpn_type": "ipsec-vpn",
        "ipsec_peer_ip": "198.51.100.1", "remote_vpn_subnets": ["10.8.0.0/24"] });
    let peer = json!({ "_id": "p", "networkId": "wg", "name": "p", "public_key": "p",
        "interface_ip": "10.9.0.2", "allowed_ips": [] });
    for (network, peer) in [
        (with(server.clone(), &odd("enabled")), peer.clone()),
        (with(server.clone(), &odd("dhcpd_dns_enabled")), peer.clone()),
        (with(tunnel, &odd("enabled")), peer.clone()),
        (server, with(peer, &odd("enabled"))),
    ] {
        let site = Site::new(json!({ "networkconf": [network], "wireguard/users": [peer] })).await;
        let error = export_with_warnings(&connect(&site.server).await).await.unwrap_err();
        // A record of a network is read as such first.
        let reasons = ["isn't true or false", "expected a boolean"];
        let error = error.to_string();
        assert!(reasons.iter().any(|it| error.contains(it)), "{network} {peer}: {error}");
    }
}

#[tokio::test]
async fn a_name_that_two_wireguard_servers_have_is_refused_and_not_exported() {
    let server = |id: &str, name: &str| {
        json!({ "_id": id, "name": name, "enabled": true, "purpose": "remote-user-vpn",
                "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24", "local_port": 51820 })
    };
    let peer = |id: &str, server: &str| {
        json!({ "_id": id, "networkId": server, "name": id, "public_key": id,
                "interface_ip": "10.9.0.2", "allowed_ips": [] })
    };
    let peers = json!([peer("p1", "one"), peer("p2", "two"), peer("p3", "wg")]);
    let twins = [server("one", "VPN"), server("two", "VPN")];
    let site = json!({ "networkconf": twins, "wireguard/users": peers });
    let wireguard = json!({ "name": "VPN", "enabled": true, "network": "10.8.0.1/24" });
    let error = refuse(site.clone(), json!({ "vpn": { "wireguard": wireguard } })).await;
    assert!(error.contains("more than one WireGuard server"), "{error}");

    let (config, warnings) = round_trip("two servers of one name", site).await;
    assert!(config.vpn.unwrap().wireguard.is_none());
    let twin = "WireGuard server \"VPN\" not exported: another server has the same name";
    assert_eq!(warnings, [twin, twin]);

    // The next server whose name is its own is exported in their place.
    let [one, two] = twins;
    let servers = [one, two, server("wg", "Home"), server("more", "Guests")];
    let site = json!({ "networkconf": servers, "wireguard/users": peers });
    let (config, warnings) = round_trip("another server beside them", site).await;
    let wireguard = config.vpn.unwrap().wireguard.unwrap();
    assert_eq!(wireguard.name.as_deref(), Some("Home"));
    let names: Vec<&str> = wireguard.clients.iter().map(|peer| peer.name.as_str()).collect();
    assert_eq!(names, ["p3"]);
    let only = "WireGuard server \"Guests\" not exported: a config can describe only one";
    assert_eq!(warnings, [twin, twin, only]);
}

/// A site-to-site VPN on the controller.
fn office(id: &str, vpn_type: &str) -> Value {
    json!({ "_id": id, "name": "Office", "enabled": true, "purpose": "site-vpn",
            "vpn_type": vpn_type })
}

/// A config with site-to-site VPNs of that name.
fn offices(settings: &[&Value]) -> Value {
    let vpn = |fields: &&Value| with(json!({ "name": "Office", "enabled": true }), fields);
    let vpns: Vec<Value> = settings.iter().map(vpn).collect();
    json!({ "vpn": { "site_to_site": vpns } })
}

#[tokio::test]
async fn an_openvpn_tunnel_takes_no_ipsec_settings() {
    let address = json!({ "remote_ip": "203.0.113.1" });
    let key = json!({ "psk": "secret" });
    for (vpn_type, fields) in [
        ("openvpn-vpn", &address),
        ("openvpn-vpn", &key),
        // Nor can an IPsec tunnel be turned into one.
        ("ipsec-vpn", &json!({ "vpn_type": "openvpn-vpn" })),
    ] {
        let site = Site::new(json!({ "networkconf": [office("s1", vpn_type)] })).await;
        let client = connect(&site.server).await;
        let error = apply(&client, &load(offices(&[fields])).unwrap(), PRUNE).await.unwrap_err();
        assert!(matches!(error, UnifiError::NotSupported(_)), "{fields}: {error}");
        assert_eq!(site.writes(), [], "{fields}");
    }

    for (vpn_type, fields, field, value) in [
        ("openvpn-vpn", &json!({ "enabled": false }), "enabled", json!(false)),
        ("ipsec-vpn", &address, "ipsec_peer_ip", json!("203.0.113.1")),
        ("ipsec-vpn", &key, "x_ipsec_pre_shared_key", json!("secret")),
    ] {
        let site = json!({ "networkconf": [office("s1", vpn_type)] });
        let writes = write(site, offices(&[fields]), PRUNE).await;
        let [(path, body)] = writes.as_slice() else { panic!("{writes:?}") };
        assert_eq!(path, "PUT rest/networkconf/s1");
        assert_eq!((&body[field], &body["vpn_type"]), (&value, &json!(vpn_type)));
    }
}

#[tokio::test]
async fn of_two_types_of_one_name_the_one_that_takes_the_settings_is_updated() {
    let [ipsec, openvpn] = [office("s1", "ipsec-vpn"), office("s0", "openvpn-vpn")];
    let address = json!({ "remote_ip": "203.0.113.1" });
    let key = json!({ "psk": "secret" });
    for both in [[&openvpn, &ipsec], [&ipsec, &openvpn]] {
        let both = json!({ "networkconf": both });
        // A row without settings matches either, and leaves the other row the
        // one that it needs.
        for config in [offices(&[&address]), offices(&[&key]), offices(&[&json!({}), &key])] {
            let writes = write(both.clone(), config.clone(), APPLY).await;
            let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
            assert_eq!(paths, ["PUT rest/networkconf/s1"], "{config}");
        }
        round_trip("two types of one name", both).await;
    }
}

#[tokio::test]
async fn of_several_peers_of_one_name_the_key_decides() {
    let peer = |id: &str, fields: Value| {
        let peer = json!({ "_id": id, "name": "Phone", "public_key": id, "networkId": "wg",
                           "interface_ip": "10.9.0.2", "allowed_ips": [] });
        with(peer, &fields)
    };
    let config = |fields: Value| {
        let client = json!({ "name": "Phone", "public_key": "p2", "assigned_ip": "10.9.0.2",
                             "enabled": true });
        json!({ "vpn": { "wireguard": { "enabled": true, "network": "10.9.0.1/24",
                                        "clients": [with(client, &fields)] } } })
    };
    let switched = peer("p1", json!({ "enabled": true }));
    let plain = peer("p2", json!({}));
    for peers in [[&switched, &plain], [&plain, &switched]] {
        let server = json!({ "_id": "wg", "name": "WireGuard", "purpose": "remote-user-vpn",
            "vpn_type": "wireguard-server", "enabled": true, "ip_subnet": "10.9.0.1/24" });
        let collections = json!({ "networkconf": [server], "wireguard/users": peers });
        // One that can't be disabled isn't replaced by another of its name.
        let site = Site::new(collections.clone()).await;
        let client = connect(&site.server).await;
        let off = load(config(json!({ "enabled": false }))).unwrap();
        let error = apply(&client, &off, APPLY).await.unwrap_err();
        assert!(matches!(error, UnifiError::NotSupported(_)), "{error}");
        assert_eq!(site.writes(), []);

        for (fields, id, field, value) in [
            (json!({ "public_key": "p1", "enabled": false }), "p1", "enabled", json!(false)),
            (json!({ "preshared_key": "new" }), "p2", "preshared_key", json!("new")),
        ] {
            let writes = write(collections.clone(), config(fields), APPLY).await;
            let [(path, body)] = writes.as_slice() else { panic!("{writes:?}") };
            assert_eq!(path, "PUT wireguard/wg/users/batch");
            assert_eq!((&body[0]["_id"], &body[0][field]), (&json!(id), &value));
        }
    }
}

#[tokio::test]
async fn of_several_tunnels_of_one_name_the_address_decides() {
    let vpn = |id: &str, address: &str, enabled: bool| {
        let fields = json!({ "ipsec_peer_ip": address, "enabled": enabled });
        with(office(id, "ipsec-vpn"), &fields)
    };
    let key = json!({ "psk": "new" });
    let address = with(key.clone(), &json!({ "remote_ip": "203.0.113.2" }));
    for enabled in [true, false] {
        let [first, second] = [vpn("s1", "203.0.113.1", true), vpn("s2", "203.0.113.2", enabled)];
        for vpns in [[&first, &second], [&second, &first]] {
            let site = json!({ "networkconf": vpns });
            let writes = write(site.clone(), offices(&[&address]), APPLY).await;
            let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
            assert_eq!(paths, ["PUT rest/networkconf/s2"]);

            // Nor does another one get them because a record without an address
            // fits as it is.
            let off = json!({ "enabled": false });
            for config in [[&off, &address], [&address, &off]] {
                let writes = write(site.clone(), offices(&config), APPLY).await;
                assert_eq!(writes.len(), 2);
                for (path, body) in writes {
                    let is_first = path == "PUT rest/networkconf/s1";
                    let address = if is_first { "203.0.113.1" } else { "203.0.113.2" };
                    assert_eq!(body["ipsec_peer_ip"], address);
                    assert_eq!(body["enabled"], !is_first);
                    assert_eq!(body["x_ipsec_pre_shared_key"] == "new", !is_first);
                }
            }
        }
    }
}

#[tokio::test]
async fn a_name_that_could_mean_several_tunnels_is_refused() {
    let vpn = |id: &str, address: &str| {
        with(office(id, "ipsec-vpn"), &json!({ "ipsec_peer_ip": address, "enabled": true }))
    };
    let [one, same, other] =
        [("s1", 1), ("s2", 1), ("s3", 2)].map(|(id, host)| vpn(id, &format!("203.0.113.{host}")));
    let (key, nothing) = (json!({ "psk": "new" }), json!({}));
    // Two that are the same differ in the ID that others may refer to.
    let sites = [
        vec![&one, &other],
        vec![&other, &one],
        vec![&one, &same],
        vec![&same, &one],
        vec![&one, &same, &other],
        vec![&one, &other, &same],
        vec![&other, &one, &same],
        vec![&same, &one, &other],
        vec![&same, &other, &one],
        vec![&other, &same, &one],
    ];
    for vpns in sites {
        let site = json!({ "networkconf": vpns });
        // Either could be the one to change, or the one that stays.
        for (config, options) in [(&key, APPLY), (&key, PRUNE), (&nothing, PRUNE)] {
            let error = refuse_with(site.clone(), offices(&[config]), options).await;
            assert!(error.contains("which one on the controller is meant"), "{error}");
        }
        // Without prune, all stay as they are.
        assert_eq!(write(site, offices(&[&nothing]), APPLY).await, []);
    }
}

#[tokio::test]
async fn a_tunnel_that_a_rule_may_refer_to_is_not_replaced() {
    let vpn = |id: &str, address: &str| {
        with(office(id, "ipsec-vpn"), &json!({ "ipsec_peer_ip": address, "enabled": true }))
    };
    let [first, second] = [vpn("s1", "203.0.113.1"), vpn("s2", "203.0.113.2")];
    let config = |address: &str, network: &str| {
        let mut config = offices(&[&json!({ "remote_ip": address })]);
        let rule = json!({ "name": "r", "action": "accept", "src_network": network });
        config["firewall"] = json!({ "lan_in": [rule] });
        config
    };
    for vpns in [[&first, &second], [&second, &first]] {
        let site = json!({ "networkconf": vpns, "firewallrule": [] });
        // Either could get the new address, and the other would be deleted.
        for network in ["s1", "s2"] {
            let error = refuse(site.clone(), config("203.0.113.3", network)).await;
            assert!(error.contains("which one on the controller is meant"), "{error}");
        }
        let writes = write(site, config("203.0.113.2", "s2"), PRUNE).await;
        let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
        assert_eq!(paths, ["POST rest/firewallrule", "DELETE rest/networkconf/s1"]);
    }
}

#[tokio::test]
async fn a_peer_with_a_new_key_is_found_by_its_address() {
    let peer = |id: &str, address: &str| {
        json!({ "_id": id, "name": "Phone", "public_key": id, "networkId": "wg",
                "interface_ip": address, "allowed_ips": [] })
    };
    let switched = with(peer("p1", "10.9.0.3"), &json!({ "enabled": true }));
    let plain = peer("p2", "10.9.0.2");
    let server = json!({ "_id": "wg", "name": "WireGuard", "purpose": "remote-user-vpn",
        "vpn_type": "wireguard-server", "enabled": true, "ip_subnet": "10.9.0.1/24" });
    for address in [
        json!({ "assigned_ip": "10.9.0.2" }),
        json!({ "assigned_ip": "10.9.0.2/32" }),
        json!({ "allowed_ips": ["10.9.0.2/32"] }),
        // It may be either then.
        json!({}),
    ] {
        let config = |enabled: bool| {
            let client = json!({ "name": "Phone", "public_key": "new", "enabled": enabled });
            json!({ "vpn": { "wireguard": { "enabled": true, "network": "10.9.0.1/24",
                                            "clients": [with(client, &address)] } } })
        };
        for peers in [[&switched, &plain], [&plain, &switched]] {
            let collections = json!({ "networkconf": [server], "wireguard/users": peers });
            // That one can't be disabled, so nothing is written.
            let site = Site::new(collections.clone()).await;
            let client = connect(&site.server).await;
            let off = load(config(false)).unwrap();
            let error = apply(&client, &off, APPLY).await.unwrap_err();
            assert!(matches!(error, UnifiError::NotSupported(_)), "{error}");
            assert_eq!(site.writes(), []);
            if address == json!({}) {
                continue;
            }

            let writes = write(collections, config(true), APPLY).await;
            let [(path, body)] = writes.as_slice() else { panic!("{writes:?}") };
            assert_eq!(path, "PUT wireguard/wg/users/batch");
            assert_eq!((&body[0]["_id"], &body[0]["public_key"]), (&json!("p2"), &json!("new")));
        }
    }
}

#[tokio::test]
async fn a_peer_that_an_undo_creates_again_keeps_its_routes() {
    let peer = |id: &str, fields: Value| {
        let peer = json!({ "_id": id, "networkId": "away", "name": id, "public_key": id });
        with(peer, &fields)
    };
    let peers = [
        peer("ipv4", json!({ "allowed_ips": ["10.7.0.5/32", "10.8.0.0/24"] })),
        peer("ipv6", json!({ "allowed_ips": ["fd00:7::5/128"] })),
        peer("both", json!({ "allowed_ips": ["fd00:7::6/128", "10.7.0.6/32"] })),
        peer("own", json!({ "interface_ip": "10.9.0.2", "allowed_ips": ["fd00:7::7/128"] })),
    ];
    let site = Site::new(json!({ "networkconf": [{ "_id": "away", "name": "WireGuard",
        "purpose": "remote-user-vpn", "vpn_type": "wireguard-server", "enabled": true,
        "ip_subnet": "10.9.0.1/24" }] }))
    .await;
    // The peers are gone after the first write.
    let (listed, writes) = (json!(peers), Arc::clone(&site.writes));
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/away/users"));
            then.respond_with(move |_| {
                let pruned = !writes.lock().unwrap().is_empty();
                let body = if pruned { "[]".to_string() } else { listed.to_string() };
                HttpMockResponse::builder().status(200).body(body).build()
            });
        })
        .await;
    let config = json!({ "vpn": { "wireguard": { "enabled": true, "network": "10.9.0.1/24" } } });
    let client = connect(&site.server).await;
    let report = apply(&client, &load(config).unwrap(), PRUNE).await.unwrap();
    assert_eq!(report.changes.len(), peers.len());

    report.rollback(&client).await.unwrap();
    let mut created: Vec<Value> = site
        .writes()
        .into_iter()
        .filter(|(path, _)| path == "POST wireguard/away/users/batch")
        .map(|(_, body)| body[0].clone())
        .collect();
    created.sort_by_key(|peer| peer["name"].to_string());
    let mut expected = peers.to_vec();
    expected.sort_by_key(|peer| peer["name"].to_string());
    for peer in &mut expected {
        peer.as_object_mut().unwrap().remove("_id");
    }
    assert_eq!(created, expected);
}

/// Change the address of the listed peer `name`, which fails. From the third
/// time on, right before the change, the list is `broken_list`, if that is set.
async fn fail_to_update_a_peer(
    site: &Site,
    name: &str,
    broken_list: Option<(u16, &'static str)>,
) -> (SyncReport, UnifiError) {
    let peer = json!({ "_id": "p1", "name": name, "public_key": "k", "networkId": "silent",
                       "interface_ip": "10.9.0.2", "preshared_key": "sentinel" });
    let reads = AtomicUsize::new(0);
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/silent/users"));
            then.respond_with(move |_| {
                let is_later = reads.fetch_add(1, Ordering::SeqCst) >= 2;
                let (status, body) = match broken_list.filter(|_| is_later) {
                    Some((status, body)) => (status, body.to_string()),
                    None => (200, json!([peer]).to_string()),
                };
                HttpMockResponse::builder().status(status).body(body).build()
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
    assert!(report.changes.is_empty());
    (report, error)
}

#[tokio::test]
async fn only_a_change_that_was_sent_is_undone() {
    let gateway = r#"{ "code": "BAD_GATEWAY", "message": "Bad gateway" }"#;
    for broken_list in [(200, "not JSON"), (502, "Bad gateway"), (502, gateway)] {
        let site = Site::new(json!({ "networkconf": [silent_server()] })).await;
        let (report, error) = fail_to_update_a_peer(&site, "Phone", Some(broken_list)).await;
        assert!(!matches!(error, UnifiError::UnreadableReply(_)), "{error}");
        assert!(report.rollback.is_empty() && report.uncertain.is_none(), "{report:?}");
        assert_eq!(site.writes(), []);
    }

    let site = Site::new(json!({ "networkconf": [silent_server()] })).await;
    let (report, error) = fail_to_update_a_peer(&site, "garbled", None).await;
    assert!(matches!(error, UnifiError::UnreadableReply(_)), "{error}");
    assert_eq!(report.uncertain.as_ref().unwrap().name, "garbled");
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

/// A failed read before the update doesn't tell that the peer is gone.
#[tokio::test]
async fn an_undo_creates_a_peer_only_if_its_server_has_none() {
    let peer = json!({ "_id": "p1", "networkId": "s1", "name": "Phone", "public_key": "k" });
    let missing = json!({ "code": "api.err.IdInvalid", "message": "no such peer" });
    for (status, body, writes) in [
        (200, json!([]), vec!["POST wireguard/s1/users/batch"]),
        (200, json!([peer]), vec!["PUT wireguard/s1/users/batch"]),
        (502, missing, vec![]),
        (502, json!("api.err.NotFound"), vec![]),
    ] {
        let site = Site::new(json!({})).await;
        let resource = ResourceKind::WireGuardPeer;
        let undo = RollbackAction::Upsert { resource, payload: peer.clone() };
        let report = SyncReport { rollback: vec![undo], ..SyncReport::default() };
        site.server
            .mock_async(|when, then| {
                when.method(GET).path(format!("{SITE_V2}/wireguard/s1/users"));
                then.status(status).json_body(body);
            })
            .await;
        let result = report.rollback(&connect(&site.server).await).await;
        assert_eq!(result.is_err(), status == 502, "{result:?}");
        let paths: Vec<_> = site.writes().into_iter().map(|(path, _)| path).collect();
        assert_eq!(paths, writes, "{status}");
    }
}
