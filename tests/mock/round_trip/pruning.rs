//! What a prune leaves alone, if the client list and the lookup of one client
//! tell different parts of it.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const NEW: &str = "aa:bb:cc:00:00:01";

/// Prune a site with the networks `kept` and `unused` and one client, which the
/// controller lists as `listed` and finds as `found`. Only `pruned` may go.
async fn check_pruned(listed: &Value, found: &Value, sections: Value, pruned: &[&str]) {
    let networks =
        ["kept", "unused"].map(|id| json!({ "_id": id, "name": id, "purpose": "corporate" }));
    let site = Site::new(json!({ "networkconf": networks, "user": [listed] })).await;
    let path = format!("{SITE}/stat/user/{NEW}");
    reply(&site.server, GET, path, envelope(json!([found]))).await;
    let client = connect(&site.server).await;
    apply(&client, &load(sections).unwrap(), PRUNE).await.unwrap();
    let paths: Vec<_> = site.writes().into_iter().map(|(path, _)| path).collect();
    let expected: Vec<_> =
        pruned.iter().map(|id| format!("DELETE rest/networkconf/{id}")).collect();
    assert_eq!(paths, expected, "{listed} {found}");
}

/// A client with a reservation in the network `kept`.
fn reserved() -> Value {
    json!({ "_id": "u1", "mac": NEW, "use_fixedip": true, "fixed_ip": "10.0.0.4",
            "network_id": "kept" })
}

/// The same, which the controller doesn't let go.
fn protected() -> Value {
    with(reserved(), &json!({ "attr_no_delete": true }))
}

/// A client in the network `kept` that is said to have no reservation.
fn unreserved() -> Value {
    json!({ "_id": "u1", "mac": NEW, "use_fixedip": false, "network_id": "kept" })
}

fn without(mut client: Value, fields: &[&str]) -> Value {
    client.as_object_mut().unwrap().retain(|field, _| !fields.contains(&field.as_str()));
    client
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
    let unmarked = with(reserved(), &json!({ "attr_no_delete": false }));
    for other in [reserved(), unmarked] {
        check_pruned(&other, &protected(), json!({}), &["unused"]).await;
        check_pruned(&protected(), &other, json!({}), &["unused"]).await;
    }
}

#[tokio::test]
async fn a_prune_spares_a_network_that_only_one_record_names() {
    let wanted = json!({ "dhcp_reservations": [{ "mac": NEW, "ip": "10.0.0.4" }] });
    let bare = |client: Value| without(client, &["network_id"]);
    // The config has the reservation as it is, or the controller protects it.
    for (listed, found, sections) in [
        (bare(reserved()), reserved(), wanted.clone()),
        (reserved(), bare(reserved()), wanted),
        (bare(protected()), reserved(), json!({})),
        (bare(reserved()), protected(), json!({})),
    ] {
        check_pruned(&listed, &found, sections, &["unused"]).await;
    }
}

#[tokio::test]
async fn a_prune_spares_the_network_of_a_client_that_the_list_describes_in_part() {
    let unmarked = without(protected(), &["use_fixedip", "attr_no_delete"]);
    for (listed, found) in [
        (without(protected(), &["fixed_ip"]), protected()),
        (without(protected(), &["fixed_ip", "network_id"]), protected()),
        (without(protected(), &["fixed_ip", "use_fixedip"]), protected()),
        (without(reserved(), &["fixed_ip"]), reserved()),
        (without(reserved(), &["use_fixedip"]), reserved()),
        (json!({ "_id": "u1", "mac": NEW }), protected()),
        // One has the network, and the other the reason to keep it.
        (unmarked.clone(), without(protected(), &["network_id"])),
        (unmarked.clone(), without(reserved(), &["network_id"])),
        (without(protected(), &["fixed_ip", "network_id"]), unmarked),
    ] {
        check_pruned(&listed, &found, json!({}), &["unused"]).await;
    }
}

#[tokio::test]
async fn a_prune_spares_the_network_of_a_protected_client_without_a_reservation() {
    let marked = |mark: bool| with(unreserved(), &json!({ "attr_no_delete": mark }));
    for (listed, found) in [
        (unreserved(), marked(true)),
        (marked(true), unreserved()),
        (marked(false), marked(true)),
        (marked(true), marked(false)),
        (marked(false), protected()),
        (unreserved(), without(marked(true), &["network_id"])),
        (without(marked(true), &["network_id"]), unreserved()),
    ] {
        check_pruned(&listed, &found, json!({}), &["unused"]).await;
    }
    // Without a protection or a reservation, a client keeps nothing.
    let unmarked = without(reserved(), &["use_fixedip"]);
    for listed in [unreserved(), marked(false), unmarked] {
        check_pruned(&listed, &unreserved(), json!({}), &["kept", "unused"]).await;
    }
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

/// A site with the networks `kept` and `unused`, whose client list is `first`
/// for so many reads and then `later`. The lookup finds `found`, unless
/// that is null.
async fn site_with_changing_list(
    first: &Value,
    reads: usize,
    later: &Value,
    found: &Value,
) -> Site {
    let networks =
        ["kept", "unused"].map(|id| json!({ "_id": id, "name": id, "purpose": "corporate" }));
    let site = Site::new(json!({ "networkconf": networks, "user": null })).await;
    let lists = [first, later].map(|client| envelope(json!([client])).to_string());
    let count = AtomicUsize::new(0);
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE}/rest/user"));
            then.respond_with(move |_| {
                let is_first = count.fetch_add(1, Ordering::SeqCst) < reads;
                let list = &lists[usize::from(!is_first)];
                HttpMockResponse::builder().status(200).body(list.clone()).build()
            });
        })
        .await;
    let path = format!("{SITE}/stat/user/{NEW}");
    let found = if found.is_null() { json!([]) } else { json!([found]) };
    reply(&site.server, GET, path, envelope(found)).await;
    site
}

/// A reservation of which the controller leaves out a part.
fn partial_reservations() -> [Value; 3] {
    [&["fixed_ip"][..], &["use_fixedip"], &["fixed_ip", "network_id"]]
        .map(|fields| without(reserved(), fields))
}

#[tokio::test]
async fn a_reservation_that_is_later_told_in_part_is_not_taken_for_released() {
    let prunes = async |site: Site, unused: bool, case: &str| {
        let client = connect(&site.server).await;
        apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
        let expected = ("DELETE rest/networkconf/unused".to_string(), Value::Null);
        let expected: Vec<_> = unused.then_some(expected).into_iter().collect();
        assert_eq!(site.writes(), expected, "{case}");
    };
    for part in partial_reservations() {
        let case = part.to_string();
        // The plan and the sync each read the list twice.
        for reads in 1..=3 {
            let site = site_with_changing_list(&reserved(), reads, &part, &part).await;
            prunes(site, true, &case).await;
        }
        let site = site_with_changing_list(&part, 9, &part, &reserved()).await;
        prunes(site, true, &case).await;
        // If none says which network the client is in, it may be any.
        let site = site_with_changing_list(&part, 9, &part, &part).await;
        prunes(site, part.get("network_id").is_some(), &case).await;
    }
}

#[tokio::test]
async fn a_reservation_that_is_told_in_part_is_not_changed() {
    let config = json!({ "dhcp_reservations": [{ "mac": NEW, "ip": "10.0.0.9" }] });
    let bare = without(reserved(), &["use_fixedip", "fixed_ip"]);
    let missing = json!({ "_id": "u2", "mac": "aa:bb:cc:00:00:02" });
    let part = without(reserved(), &["fixed_ip"]);
    let flagless = without(reserved(), &["use_fixedip"]);
    // The client list at first and later, and the lookup.
    for (first, reads, later, found) in [
        (&part, 9, &part, &part),
        (&flagless, 9, &flagless, &flagless),
        (&part, 9, &part, &bare),
        (&reserved(), 1, &bare, &bare),
        (&reserved(), 3, &part, &part),
        (&reserved(), 1, &missing, &json!(null)),
    ] {
        for options in [APPLY, PRUNE] {
            let site = site_with_changing_list(first, reads, later, found).await;
            let client = connect(&site.server).await;
            let config = load(config.clone()).unwrap();
            let error = apply(&client, &config, options).await.unwrap_err();
            assert!(error.to_string().contains("undone safely"), "{error}");
            assert_eq!(site.writes(), [], "{first} {later} {found}");
        }
    }
    // Either read may tell the rest, or that there is no reservation.
    let off = json!({ "_id": "u1", "mac": NEW, "use_fixedip": false });
    let undone = |fields: Value| with(json!({ "use_fixedip": true }), &fields);
    for (listed, found, old) in [
        (&part, &reserved(), undone(json!({ "fixed_ip": "10.0.0.4" }))),
        (&reserved(), &part, undone(json!({ "fixed_ip": "10.0.0.4" }))),
        (&off, &bare, json!({ "use_fixedip": false })),
    ] {
        let site = site_with_changing_list(listed, 9, listed, found).await;
        let client = connect(&site.server).await;
        let config = load(config.clone()).unwrap();
        let report = apply(&client, &config, APPLY).await.unwrap();
        assert_eq!(site.writes().len(), 1);
        report.rollback(&client).await.unwrap();
        let writes = site.writes();
        assert_eq!(writes.len(), 1);
        for (field, value) in old.as_object().unwrap() {
            assert_eq!(&writes[0].1[field], value, "{listed} {found}");
        }
    }
}

#[tokio::test]
async fn what_only_the_first_lookup_tells_is_not_lost_in_a_change() {
    let bare = json!({ "_id": "u1", "mac": NEW });
    let moved = json!([{ "mac": NEW, "ip": "10.0.0.5" }]);
    let renamed = json!([{ "mac": NEW, "ip": "10.0.0.5", "name": "New" }]);
    let off = json!({ "use_fixedip": false });
    for (first, later, reservations) in [
        (reserved(), bare.clone(), &moved),
        (reserved(), with(reserved(), &json!({ "fixed_ip": null })), &moved),
        // A client without a reservation may lose its network or name.
        (with(unreserved(), &json!({})), with(bare.clone(), &off), &moved),
        (with(unreserved(), &json!({})), with(bare.clone(), &off), &renamed),
        (with(bare.clone(), &json!({ "name": "Old" })), bare.clone(), &renamed),
    ] {
        for options in [APPLY, PRUNE] {
            let networks = ["kept", "unused"]
                .map(|id| json!({ "_id": id, "name": id, "purpose": "corporate" }));
            let site = Site::new(json!({ "networkconf": networks, "user": [bare] })).await;
            let lookups = [&first, &later].map(|client| envelope(json!([client])).to_string());
            let count = AtomicUsize::new(0);
            site.server
                .mock_async(move |when, then| {
                    when.method(GET).path(format!("{SITE}/stat/user/{NEW}"));
                    then.respond_with(move |_| {
                        let read = count.fetch_add(1, Ordering::SeqCst).min(1);
                        let found = lookups[read].clone();
                        HttpMockResponse::builder().status(200).body(found).build()
                    });
                })
                .await;
            let client = connect(&site.server).await;
            let config = load(json!({ "dhcp_reservations": reservations })).unwrap();
            let error = apply(&client, &config, options).await.unwrap_err();
            assert!(error.to_string().contains("undone safely"), "{error}");
            assert_eq!(site.writes(), [], "{first} {later}");
        }
    }
}

/// The rollback of a prune creates networks with new IDs, so the undo of a
/// release has to name the one of the client.
#[tokio::test]
async fn a_reservation_is_not_released_without_its_network() {
    let release = ("PUT rest/user/u1".to_string(), json!({ "use_fixedip": false }));
    let delete = ("DELETE rest/networkconf/unused".to_string(), Value::Null);
    let part = without(reserved(), &["network_id"]);
    for (first, reads, expected) in [
        (reserved(), 1, vec![delete.clone()]),
        (reserved(), 2, vec![delete.clone()]),
        (reserved(), 3, vec![delete]),
        // It is released if no read names one, but then no network is deleted.
        (part.clone(), 3, vec![release]),
    ] {
        let site = site_with_changing_list(&first, reads, &part, &part).await;
        let client = connect(&site.server).await;
        apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
        assert_eq!(site.writes(), expected, "{first} {reads}");
    }
}

#[tokio::test]
async fn a_client_with_a_value_of_another_kind_is_not_changed() {
    let bare = json!({ "_id": "u1", "mac": NEW });
    let config = json!({ "dhcp_reservations": [{ "mac": NEW, "ip": "10.0.0.5", "name": "New" }] });
    for fields in [
        json!({ "use_fixedip": true, "fixed_ip": 1234 }),
        json!({ "use_fixedip": "yes", "fixed_ip": "10.0.0.4" }),
        json!({ "network_id": 5 }),
        json!({ "name": ["Old"] }),
    ] {
        let found = with(bare.clone(), &fields);
        for options in [APPLY, PRUNE] {
            let site = site_with_changing_list(&bare, 9, &bare, &found).await;
            let client = connect(&site.server).await;
            let config = load(config.clone()).unwrap();
            let error = apply(&client, &config, options).await.unwrap_err();
            assert!(error.to_string().contains("undone safely"), "{error}");
            assert_eq!(site.writes(), [], "{found}");
        }
    }
    // A prune can't tell the network of such a client.
    for fields in [json!({ "use_fixedip": "yes" }), json!({ "attr_no_delete": 1 })] {
        let site = site_with_changing_list(&bare, 9, &bare, &with(bare.clone(), &fields)).await;
        let client = connect(&site.server).await;
        apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
        assert_eq!(site.writes(), [], "{fields}");
    }
}

/// What the plan read holds in the sync itself, whatever that leaves out.
#[tokio::test]
async fn a_client_that_only_the_plan_saw_keeps_its_network() {
    let missing = json!({ "_id": "u2", "mac": "aa:bb:cc:00:00:02" });
    let bare = without(reserved(), &["use_fixedip", "fixed_ip", "network_id"]);
    let marked = with(unreserved(), &json!({ "attr_no_delete": true }));
    let nowhere = |client: Value| without(client, &["network_id"]);
    for (first, unused) in [
        (reserved(), true),
        (without(reserved(), &["fixed_ip"]), true),
        (without(reserved(), &["use_fixedip"]), true),
        (protected(), true),
        (marked.clone(), true),
        (nowhere(reserved()), false),
        (without(reserved(), &["fixed_ip", "network_id"]), false),
        (nowhere(marked), false),
    ] {
        for (later, found) in [(&missing, &json!(null)), (&bare, &json!(null)), (&bare, &bare)] {
            // A reservation that the plan releases is read twice for that.
            let site = site_with_changing_list(&first, 1, later, found).await;
            let client = connect(&site.server).await;
            apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
            let paths: Vec<_> = site.writes().into_iter().map(|(path, _)| path).collect();
            let expected = if unused { vec!["DELETE rest/networkconf/unused"] } else { vec![] };
            assert_eq!(paths, expected, "{first} {later} {found}");
        }
    }
    // The mark of a reservation holds too.
    let site = site_with_changing_list(&protected(), 1, &reserved(), &reserved()).await;
    let client = connect(&site.server).await;
    apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    let paths: Vec<_> = site.writes().into_iter().map(|(path, _)| path).collect();
    assert_eq!(paths, ["DELETE rest/networkconf/unused"]);
}

#[tokio::test]
async fn a_reservation_that_was_released_meanwhile_keeps_no_network() {
    for first in [reserved(), without(reserved(), &["fixed_ip"])] {
        let site = site_with_changing_list(&first, 1, &unreserved(), &unreserved()).await;
        let client = connect(&site.server).await;
        apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
        let paths: Vec<_> = site.writes().into_iter().map(|(path, _)| path).collect();
        assert_eq!(paths, ["DELETE rest/networkconf/kept", "DELETE rest/networkconf/unused"]);
    }
}

#[tokio::test]
async fn an_export_has_the_reservation_that_the_list_tells_in_part() {
    for part in partial_reservations() {
        // Either the list or the lookup has all of it.
        for (listed, found) in [(&part, &reserved()), (&reserved(), &part)] {
            let site = site_with_changing_list(listed, 1, &reserved(), found).await;
            let client = connect(&site.server).await;
            let (config, _) = export_with_warnings(&client).await.unwrap();
            assert_eq!(config.dhcp_reservations.len(), 1);
            assert_eq!(config.dhcp_reservations[0].ip, "10.0.0.4");
            apply(&client, &config, PRUNE).await.unwrap();
            assert_eq!(site.writes(), [], "{listed} {found}");
        }
        // Neither does.
        let site = site_with_changing_list(&part, 1, &reserved(), &part).await;
        let error = export_with_warnings(&connect(&site.server).await).await.unwrap_err();
        assert!(error.to_string().contains(NEW), "{error}");
    }
    // One that is said to be off or to have no address is none.
    for (listed, found) in [
        (without(reserved(), &["use_fixedip"]), unreserved()),
        (with(reserved(), &json!({ "fixed_ip": "" })), without(reserved(), &["fixed_ip"])),
    ] {
        let site = site_with_changing_list(&listed, 9, &listed, &found).await;
        let (config, _) = export_with_warnings(&connect(&site.server).await).await.unwrap();
        assert!(config.dhcp_reservations.is_empty(), "{listed} {found}");
    }
}

#[tokio::test]
async fn a_rule_that_only_the_plan_saw_keeps_what_it_refers_to() {
    let network = |id: &str| json!({ "_id": id, "name": id, "purpose": "corporate" });
    let group = |id: &str| {
        json!({ "_id": id, "name": id, "group_type": "address-group",
                "group_members": ["192.0.2.1"] })
    };
    let site = Site::new(json!({
        "networkconf": [network("kept"), network("unused")],
        "firewallgroup": [group("kept-group"), group("unused-group")],
        "firewallrule": null
    }))
    .await;
    let rules = json!([rule(json!({ "_id": "r", "name": "r", "attr_no_delete": true,
        "src_firewallgroup_ids": ["kept-group"],
        "dst_networkconf_id": "kept", "dst_networkconf_type": "NETv4" }))]);
    let reads = AtomicUsize::new(0);
    site.server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE}/rest/firewallrule"));
            then.respond_with(move |_| {
                let is_first = reads.fetch_add(1, Ordering::SeqCst) == 0;
                let list = envelope(if is_first { rules.clone() } else { json!([]) });
                HttpMockResponse::builder().status(200).body(list.to_string()).build()
            });
        })
        .await;
    let client = connect(&site.server).await;
    apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    let paths: Vec<_> = site.writes().into_iter().map(|(path, _)| path).collect();
    assert_eq!(paths, ["DELETE rest/firewallgroup/unused-group", "DELETE rest/networkconf/unused"]);
}
