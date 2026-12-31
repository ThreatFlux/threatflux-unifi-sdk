use super::*;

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
