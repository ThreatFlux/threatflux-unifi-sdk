use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use threatflux_unifi_sdk::services::{ClientService, DhcpService};
use threatflux_unifi_sdk::sync::RollbackAction;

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
        let undo = json!({ "mac": mac, "use_fixedip": false, "network_id": kept });
        assert_eq!(payload, &undo, "{before}");
    }
}

#[tokio::test]
async fn a_new_address_leaves_a_client_in_the_network_it_moved_to() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let mac = "aa:bb:cc:00:00:01";
    let config = json!({ "dhcp_reservations": [{ "mac": mac, "ip": "10.0.0.4" }] });
    // The plan and the apply each read the list, the client, and the list. The
    // client moves and is renamed before the read of that number.
    for moves_at in 0..=6 {
        let networks = [network("a"), network("b")];
        let site = Site::new(json!({ "networkconf": networks, "user": null })).await;
        let reads = Arc::new(AtomicUsize::new(0));
        for path in [format!("{SITE}/rest/user"), format!("{SITE}/stat/user/{mac}")] {
            let reads = Arc::clone(&reads);
            site.server
                .mock_async(move |when, then| {
                    when.method(GET).path(path);
                    then.respond_with(move |_| {
                        let moved = reads.fetch_add(1, Ordering::SeqCst) >= moves_at;
                        let at = if moved { "b" } else { "a" };
                        let client = json!([{ "_id": "u1", "mac": mac, "name": at, "network_id": at,
                                              "use_fixedip": true, "fixed_ip": "10.0.0.9" }]);
                        let body = envelope(client).to_string();
                        HttpMockResponse::builder().status(200).body(body).build()
                    });
                })
                .await;
        }
        let client = connect(&site.server).await;
        let result = apply(&client, &load(config.clone()).unwrap(), PRUNE).await;
        // It moved between the two reads that the change is based on.
        if [2, 5].contains(&moves_at) {
            let error = result.unwrap_err().to_string();
            assert!(error.contains("more than one network_id"), "{error}");
            assert_eq!(site.writes(), []);
            continue;
        }
        let (kept, other) = if moves_at == 6 { ("a", "b") } else { ("b", "a") };
        let change = json!({ "fixed_ip": "10.0.0.4", "use_fixedip": true, "network_id": kept });
        let delete = format!("DELETE rest/networkconf/{other}");
        let expected = [("PUT rest/user/u1".to_string(), change), (delete, Value::Null)];
        assert_eq!(site.writes(), expected, "{moves_at}");

        result.unwrap().rollback(&client).await.unwrap();
        let writes = site.writes();
        let (_, undo) = writes.iter().find(|(path, _)| path == "PUT rest/user/u1").unwrap();
        assert_eq!((&undo["network_id"], &undo["fixed_ip"]), (&json!(kept), &json!("10.0.0.9")));
    }
}

#[tokio::test]
async fn a_network_that_a_reply_assigns_is_spared_and_undone() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let reserved = |fields: Value| {
        let client = json!({ "_id": "u1", "mac": MAC, "name": "Old", "use_fixedip": true,
                             "fixed_ip": "10.0.0.9" });
        json!([with(client, &fields)])
    };
    for (user, ip, prior) in [
        (json!([]), None, ""),
        (reserved(json!({})), Some("10.0.0.9"), ""),
        (reserved(json!({ "network_id": "old" })), Some("10.0.0.9"), "old"),
    ] {
        // The second reply can't be read, so the network may be another one.
        for name in ["moved", "garbled"] {
            let site = Site::new(json!({
                "networkconf": [network("moved"), network("old")], "user": user
            }))
            .await;
            let client = connect(&site.server).await;
            let config = load(json!({
                "dhcp_reservations": [{ "mac": MAC, "ip": "10.0.0.4", "name": name }]
            }));
            let mut report = SyncReport::default();
            let result = apply_into(&client, &config.unwrap(), PRUNE, &mut report).await;
            assert_eq!(result.is_ok(), name == "moved", "{result:?}");
            let writes = site.writes();
            assert_eq!(writes[0].0, "PUT rest/user/u1");
            assert!(writes.iter().all(|(path, _)| !path.contains("networkconf/moved")));

            report.rollback(&client).await.unwrap();
            let writes = site.writes();
            let (path, undo) = writes.last().unwrap();
            assert_eq!(path, "PUT rest/user/u1");
            assert_eq!(undo["name"], "Old");
            assert_eq!(undo["fixed_ip"].as_str(), ip);
            assert_eq!(undo["use_fixedip"], ip.is_some());
            assert_eq!(undo["network_id"], prior, "{name}");
        }
    }
}

#[tokio::test]
async fn a_new_reservation_with_an_unreadable_reply_is_undone_by_its_address() {
    let mac = "aa:bb:cc:00:00:01";
    let site = Site::new(json!({})).await;
    let client = connect(&site.server).await;
    let config = load(json!({
        "dhcp_reservations": [{ "name": "unread", "mac": mac, "ip": "10.0.0.4" }]
    }))
    .unwrap();
    let mut report = SyncReport::default();
    let error = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert!(matches!(error, UnifiError::UnreadableReply(_)), "{error}");
    assert_eq!(site.writes()[0].0, "POST rest/user");

    let made = envelope(json!([{ "_id": "u1", "mac": mac }]));
    reply(&site.server, GET, format!("{SITE}/stat/user/{mac}"), made).await;
    report.rollback(&client).await.unwrap();
    let undo = json!({ "use_fixedip": false });
    assert_eq!(site.writes(), [("PUT rest/user/u1".to_string(), undo)]);
}

#[tokio::test]
async fn an_undo_keeps_a_reservation_that_was_made_in_the_meantime() {
    let mac = "aa:bb:cc:00:00:01";
    let site = Site::new(json!({})).await;
    let known = json!({ "_id": "u1", "mac": mac, "use_fixedip": true, "fixed_ip": "10.0.0.9" });
    reply(&site.server, GET, format!("{SITE}/stat/user/{mac}"), envelope(json!([known]))).await;
    let client = connect(&site.server).await;
    let config = load(json!({ "dhcp_reservations": [{ "mac": mac, "ip": "10.0.0.4" }] })).unwrap();
    let report = apply(&client, &config, APPLY).await.unwrap();
    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    let addresses: Vec<_> = writes.iter().map(|(_, body)| &body["fixed_ip"]).collect();
    assert_eq!(addresses, ["10.0.0.4", "10.0.0.9"]);
    assert_eq!(writes[1].1["use_fixedip"], true);
}

#[tokio::test]
async fn a_protected_reservation_and_its_network_are_not_pruned() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let reserved = |id: &str, mac: &str, network: &str| {
        json!({ "_id": id, "mac": mac, "use_fixedip": true, "fixed_ip": "10.0.0.4",
                "network_id": network })
    };
    let mut protected = reserved("u2", "AA:bb:cc:00:00:02", "kept");
    protected["attr_no_delete"] = true.into();
    let site = Site::new(json!({
        "networkconf": [network("kept"), network("unused")],
        "user": [reserved("u1", MAC, "unused"), protected]
    }))
    .await;
    let client = connect(&site.server).await;
    apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    assert_eq!(
        site.writes(),
        [
            ("PUT rest/user/u1".to_string(), json!({ "use_fixedip": false })),
            ("DELETE rest/networkconf/unused".to_string(), Value::Null)
        ]
    );
}

#[tokio::test]
async fn a_reservation_that_only_one_record_protects_is_not_pruned() {
    let mac = "aa:bb:cc:00:00:01";
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let reserved = json!({ "_id": "u1", "mac": mac, "use_fixedip": true, "fixed_ip": "10.0.0.4",
                           "network_id": "kept" });
    let marked = |mark: Value| with(reserved.clone(), &json!({ "attr_no_delete": mark }));
    let protected = marked(json!(true));
    for (listed, found) in [
        (reserved.clone(), protected.clone()),
        (marked(json!(false)), protected.clone()),
        (protected.clone(), reserved.clone()),
        (protected, marked(json!(false))),
    ] {
        let networks = [network("kept"), network("unused")];
        let site = Site::new(json!({ "networkconf": networks, "user": [listed] })).await;
        let path = format!("{SITE}/stat/user/{mac}");
        reply(&site.server, GET, path, envelope(json!([found]))).await;
        let client = connect(&site.server).await;
        apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
        assert_eq!(site.writes(), [("DELETE rest/networkconf/unused".to_string(), Value::Null)]);
    }
}

#[tokio::test]
async fn a_prune_spares_a_network_that_only_one_record_names() {
    let mac = "aa:bb:cc:00:00:01";
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let bare = json!({ "_id": "u1", "mac": mac, "use_fixedip": true, "fixed_ip": "10.0.0.4" });
    let named = with(bare.clone(), &json!({ "network_id": "kept" }));
    let protected = |client: &Value| with(client.clone(), &json!({ "attr_no_delete": true }));
    let wanted = json!({ "dhcp_reservations": [{ "mac": mac, "ip": "10.0.0.4" }] });
    // The config has the reservation as it is, or the controller protects it.
    for (listed, found, sections) in [
        (bare.clone(), named.clone(), wanted.clone()),
        (named.clone(), bare.clone(), wanted),
        (protected(&bare), named.clone(), json!({})),
        (bare, protected(&named), json!({})),
    ] {
        let networks = [network("kept"), network("unused")];
        let site = Site::new(json!({ "networkconf": networks, "user": [listed] })).await;
        let path = format!("{SITE}/stat/user/{mac}");
        reply(&site.server, GET, path, envelope(json!([found]))).await;
        let client = connect(&site.server).await;
        apply(&client, &load(sections).unwrap(), PRUNE).await.unwrap();
        assert_eq!(site.writes(), [("DELETE rest/networkconf/unused".to_string(), Value::Null)]);
    }
}

#[tokio::test]
async fn a_prune_spares_the_network_of_a_client_that_the_list_describes_in_part() {
    let mac = "aa:bb:cc:00:00:01";
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let reserved = json!({ "_id": "u1", "mac": mac, "use_fixedip": true, "fixed_ip": "10.0.0.4",
                           "network_id": "kept" });
    let protected = with(reserved.clone(), &json!({ "attr_no_delete": true }));
    let without = |client: &Value, fields: &[&str]| {
        let mut client = client.clone();
        client.as_object_mut().unwrap().retain(|field, _| !fields.contains(&field.as_str()));
        client
    };
    let flags = ["use_fixedip", "attr_no_delete"];
    for (listed, found) in [
        (without(&protected, &["fixed_ip"]), protected.clone()),
        (without(&protected, &["fixed_ip", "network_id"]), protected.clone()),
        (without(&protected, &["fixed_ip", "network_id"]), without(&protected, &flags)),
        (without(&protected, &["fixed_ip", "use_fixedip"]), without(&reserved, &["network_id"])),
        (without(&reserved, &["fixed_ip"]), reserved.clone()),
        (without(&reserved, &["use_fixedip"]), reserved.clone()),
        (json!({ "_id": "u1", "mac": mac }), protected),
    ] {
        let networks = [network("kept"), network("unused")];
        let site = Site::new(json!({ "networkconf": networks, "user": [listed] })).await;
        let path = format!("{SITE}/stat/user/{mac}");
        reply(&site.server, GET, path, envelope(json!([found]))).await;
        let client = connect(&site.server).await;
        apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
        let unused = ("DELETE rest/networkconf/unused".to_string(), Value::Null);
        assert_eq!(site.writes(), [unused], "{listed}");
    }

    // One that is known to have no reservation keeps nothing.
    let user = json!([{ "_id": "u1", "mac": mac, "network_id": "kept" }]);
    let site = json!({ "networkconf": [network("kept")], "user": user });
    let writes = write(site, json!({}), PRUNE).await;
    assert_eq!(writes, [("DELETE rest/networkconf/kept".to_string(), Value::Null)]);
}

#[tokio::test]
async fn an_undo_of_a_prune_restores_what_the_client_had_last() {
    let mac = "aa:bb:cc:00:00:01";
    let client = |fields: Value| with(json!({ "_id": "u1", "mac": mac }), &fields);
    let reserved = json!({ "use_fixedip": true, "fixed_ip": "10.0.0.4", "network_id": "a" });
    // The list lacks the network, and the name is of no concern.
    let listed = client(json!({ "use_fixedip": true, "fixed_ip": "10.0.0.4", "name": "Old" }));
    let site = Site::new(json!({ "user": [listed] })).await;
    let found = with(client(reserved.clone()), &json!({ "name": "New" }));
    let path = format!("{SITE}/stat/user/{mac}");
    reply(&site.server, GET, path, envelope(json!([found]))).await;
    let connected = connect(&site.server).await;
    let report = apply(&connected, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    let path = "PUT rest/user/u1".to_string();
    assert_eq!(site.writes(), [(path.clone(), json!({ "use_fixedip": false }))]);
    report.rollback(&connected).await.unwrap();
    assert_eq!(site.writes(), [(path, reserved)]);
}

#[tokio::test]
async fn a_reservation_in_a_deleted_network_is_exported_without_it() {
    let site = json!({ "user": [{ "_id": "u1", "mac": MAC, "use_fixedip": true,
                                  "fixed_ip": "10.0.0.4", "network_id": "deleted" }] });
    let (config, _) = round_trip("deleted network", site).await;
    assert_eq!(config.dhcp_reservations[0].network, None);
}

#[tokio::test]
async fn a_reservation_with_a_mac_address_in_another_spelling_is_the_same_one() {
    for stored in ["AA-BB-CC-DD-EE-FF", "aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF"] {
        // The controller finds the client by no other spelling.
        let client = json!({ "_id": "u1", "mac": stored, "use_fixedip": true,
                             "fixed_ip": "10.0.0.4", "network_id": "lan" });
        let site = json!({ "networkconf": [lan()], "user": [client] });
        let (config, _) = round_trip(stored, site.clone()).await;
        assert_eq!(config.dhcp_reservations.len(), 1);

        for mac in [stored, MAC] {
            let reservation = json!({ "mac": mac, "ip": "10.0.0.5", "network": "LAN" });
            let sections = json!({ "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24" }],
                                   "dhcp_reservations": [reservation] });
            let live = Site::new(site.clone()).await;
            let connected = connect(&live.server).await;
            let config = load(sections).unwrap();
            let report = apply(&connected, &config, PRUNE).await.unwrap();
            let writes = live.writes();
            assert_eq!(writes.len(), 1, "{writes:?}");
            assert_eq!(writes[0].0, "PUT rest/user/u1");
            assert_eq!(writes[0].1["fixed_ip"], "10.0.0.5");
            report.rollback(&connected).await.unwrap();
            let writes = live.writes();
            assert_eq!(writes.len(), 1, "{writes:?}");
            assert_eq!(
                (&*writes[0].0, &writes[0].1["fixed_ip"]),
                ("PUT rest/user/u1", &json!("10.0.0.4"))
            );
        }

        // A prune releases it, unless the controller protects it.
        let sections = json!({ "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24" }] });
        let writes = write(site.clone(), sections.clone(), PRUNE).await;
        assert_eq!(writes, [("PUT rest/user/u1".to_string(), json!({ "use_fixedip": false }))]);
        let mut protected = site;
        protected["user"][0]["attr_no_delete"] = true.into();
        assert_eq!(write(protected, sections, PRUNE).await, []);
    }
}

#[tokio::test]
async fn a_client_that_the_controller_has_twice_is_not_changed() {
    let client =
        |id: &str, mac: &str, fields: Value| with(json!({ "_id": id, "mac": mac }), &fields);
    let fixed = |ip: &str| json!({ "use_fixedip": true, "fixed_ip": ip });
    let kept = client("u1", MAC, fixed("192.0.2.4"));
    let other = "AA-BB-CC-DD-EE-FF";
    let wanted = |ip: &str| json!({ "dhcp_reservations": [{ "mac": MAC, "ip": ip }] });
    // The second record may have a reservation of its own, or none.
    for second in [client("u2", other, fixed("192.0.2.5")), client("u2", other, json!({}))] {
        for user in [[&kept, &second], [&second, &kept]] {
            let site = json!({ "user": user });
            for (sections, options) in
                [(wanted("192.0.2.4"), PRUNE), (wanted("192.0.2.6"), APPLY), (json!({}), PRUNE)]
            {
                let error = refuse_with(site.clone(), sections, options).await;
                assert!(error.contains("more than one client"), "{error}");
            }
            // It is of no concern to a sync that leaves it alone.
            let new = json!({ "mac": "aa:bb:cc:00:00:01", "ip": "192.0.2.7" });
            let writes = write(site, json!({ "dhcp_reservations": [new] }), APPLY).await;
            assert_eq!(writes.len(), 1);
            assert_eq!(writes[0].0, "POST rest/user");
        }
    }
    let protected = |client: &Value| with(client.clone(), &json!({ "attr_no_delete": true }));
    let second = client("u2", other, json!({}));
    let site = json!({ "user": [protected(&kept), second] });
    assert_eq!(write(site, json!({}), PRUNE).await, []);
}

#[tokio::test]
async fn a_direct_change_of_a_client_that_is_there_twice_is_refused() {
    let (mac, other) = ("aa:bb:cc:00:00:01", "aa-bb-cc-00-00-01");
    let client = |id: &str, mac: &str, ip: &str| json!({ "_id": id, "mac": mac, "use_fixedip": true, "fixed_ip": ip });
    let (first, second) = (client("u1", mac, "192.0.2.4"), client("u2", other, "192.0.2.5"));
    for user in [[&first, &second], [&second, &first]] {
        // What the list has, and what the controller finds by the address. One
        // of the two is enough to see that there are two.
        for (listed, found) in [
            (json!(user), Some(json!([first]))),
            (json!(user), Some(json!([]))),
            (json!(user), None),
            (json!([first]), Some(json!(user))),
            (json!([second]), Some(json!(user))),
            (json!([]), Some(json!(user))),
            (json!([second]), Some(json!([first]))),
        ] {
            let site = Site::new(json!({ "user": listed })).await;
            if let Some(found) = found {
                let path = format!("{SITE}/stat/user/{mac}");
                reply(&site.server, GET, path, envelope(found)).await;
            }
            let connected = connect(&site.server).await;
            let (dhcp, clients) = (DhcpService::new(&connected), ClientService::new(&connected));
            for mac in [mac, other] {
                for result in [
                    dhcp.delete_reservation(mac).await,
                    dhcp.update_reservation(mac, "192.0.2.6").await,
                    dhcp.reserve_ip(mac, "192.0.2.6", None, None).await.map(drop),
                    clients.remove_fixed_ip(mac).await,
                    clients.set_name(mac, "x").await,
                ] {
                    let error = result.unwrap_err().to_string();
                    assert!(error.contains("more than one client"), "{error}");
                }
            }
            assert_eq!(site.writes(), []);
        }
    }

    // One in another spelling is found and changed.
    let site = Site::new(json!({ "user": [second] })).await;
    let connected = connect(&site.server).await;
    DhcpService::new(&connected).delete_reservation(mac).await.unwrap();
    let release = json!({ "use_fixedip": false });
    assert_eq!(site.writes(), [("PUT rest/user/u2".to_string(), release)]);
}

#[tokio::test]
async fn an_undo_restores_what_only_one_record_of_a_client_has() {
    let mac = "aa:bb:cc:00:00:01";
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let bare = json!({ "_id": "u1", "mac": mac });
    let named = with(bare.clone(), &json!({ "name": "Printer", "network_id": "LAN" }));
    let fixed = json!({ "use_fixedip": true, "fixed_ip": "10.0.0.9" });
    let reservation = json!({ "mac": mac, "ip": "10.0.0.4", "name": "New", "network": "Other" });
    // The group after the reservation gets a reply that can't be read.
    let sections = json!({ "dhcp_reservations": [reservation],
                           "clients": { "groups": [{ "name": "garbled" }] } });
    // The client has no reservation, or one that the list knows of.
    for (listed, found, prior) in [
        (named.clone(), bare.clone(), json!({ "use_fixedip": false })),
        (bare.clone(), named.clone(), json!({ "use_fixedip": false })),
        (with(named.clone(), &fixed), bare.clone(), fixed.clone()),
        (with(bare, &fixed), named.clone(), fixed),
    ] {
        let collections =
            json!({ "networkconf": [network("LAN"), network("Other")], "user": [listed] });
        let site = Site::new(collections).await;
        let path = format!("{SITE}/stat/user/{mac}");
        reply(&site.server, GET, path, envelope(json!([found]))).await;
        let client = connect(&site.server).await;
        let mut report = SyncReport::default();
        let config = load(sections.clone()).unwrap();
        apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
        let writes = site.writes();
        assert_eq!((&*writes[0].0, &writes[0].1["name"]), ("PUT rest/user/u1", &json!("New")));

        let _ = report.rollback(&client).await;
        let writes = site.writes();
        let (_, undo) = writes.iter().find(|(path, _)| path == "PUT rest/user/u1").unwrap();
        assert_eq!((&undo["name"], &undo["network_id"]), (&json!("Printer"), &json!("LAN")));
        for (field, value) in prior.as_object().unwrap() {
            assert_eq!(&undo[field], value);
        }
    }
}

#[tokio::test]
async fn a_client_whose_records_differ_is_not_changed() {
    let mac = "aa:bb:cc:00:00:01";
    let record = |fields: &Value| with(json!({ "_id": "u1", "mac": mac }), fields);
    for (field, first, second) in [
        ("name", json!("Printer"), json!("Scanner")),
        ("name", json!("Printer"), json!("")),
        ("network_id", json!("a"), json!("b")),
        ("use_fixedip", json!(false), json!(true)),
        ("fixed_ip", json!("10.0.0.8"), json!("10.0.0.9")),
    ] {
        for (listed, found) in [(&first, &second), (&second, &first)] {
            let site = Site::new(json!({ "user": [record(&json!({ field: listed }))] })).await;
            let path = format!("{SITE}/stat/user/{mac}");
            let found = envelope(json!([record(&json!({ field: found }))]));
            reply(&site.server, GET, path, found).await;
            let client = connect(&site.server).await;
            let reservation = json!({ "mac": mac, "ip": "10.0.0.4", "name": "New" });
            let config = load(json!({ "dhcp_reservations": [reservation] })).unwrap();
            let error = apply(&client, &config, APPLY).await.unwrap_err().to_string();
            assert!(error.contains(&format!("more than one {field}")), "{error}");
            assert_eq!(site.writes(), []);
        }
    }
}
