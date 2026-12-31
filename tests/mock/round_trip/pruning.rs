//! What a prune leaves alone, if the client list and the lookup of one client
//! tell different parts of it.

use super::*;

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
