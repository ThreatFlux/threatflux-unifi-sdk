//! What the report says about records that a prune leaves in place.

use super::pruning::site_with_changing_list;
use super::*;

const MAC: &str = "aa:bb:cc:00:00:01";
const PLAN: SyncOptions = SyncOptions { dry_run: true, prune: true };

/// Prune a site with nothing in the config, both as a plan and for real. Each
/// has to give these warnings and nothing else, and to write nothing.
async fn check_skipped(site: &Site, sections: &Value, expected: &[&str]) {
    let client = connect(&site.server).await;
    let config = load(sections.clone()).unwrap();
    for options in [PLAN, PRUNE] {
        let report = apply(&client, &config, options).await.unwrap();
        assert_eq!(report.warnings, expected);
        assert!(report.changes.is_empty(), "{:?}", report.changes);
        assert_eq!(site.writes(), []);
    }
    // Without a prune, nothing was to be deleted.
    let report = apply(&client, &config, APPLY).await.unwrap();
    assert_eq!(report.warnings, [""; 0]);
}

fn network(id: &str, fields: &Value) -> Value {
    with(json!({ "_id": id, "name": id, "purpose": "corporate" }), fields)
}

#[tokio::test]
async fn networks_are_kept_with_a_warning_if_a_client_may_be_in_any() {
    let client = json!({ "_id": "u1", "mac": MAC, "use_fixedip": true });
    let site = site_with_changing_list(&client, 9, &client, &client).await;
    check_skipped(
        &site,
        &json!({}),
        &[
            "DhcpReservation \"aa:bb:cc:00:00:01\" not deleted: the controller sends only a part of \
             it",
            "Network \"kept\" not deleted: the controller doesn't say which network a client \
             keeps, so it could be this one",
            "Network \"unused\" not deleted: the controller doesn't say which network a client \
             keeps, so it could be this one",
        ],
    )
    .await;
}

#[tokio::test]
async fn a_reservation_in_part_is_told_without_a_network_to_prune() {
    let client = json!({ "_id": "u1", "mac": MAC, "use_fixedip": true, "network_id": "lan" });
    let site = Site::new(json!({ "user": [client] })).await;
    let warning =
        "DhcpReservation \"aa:bb:cc:00:00:01\" not deleted: the controller sends only a part of it";
    check_skipped(&site, &json!({}), &[warning]).await;
    let released = json!({ "_id": "u1", "mac": MAC, "use_fixedip": false, "fixed_ip": "10.0.0.4" });
    let site = Site::new(json!({ "user": [released] })).await;
    check_skipped(&site, &json!({}), &[]).await;
}

#[tokio::test]
async fn a_reservation_that_an_undo_could_not_restore_is_kept_with_a_warning() {
    let reserved = json!({ "_id": "u1", "mac": MAC, "use_fixedip": true, "fixed_ip": "10.0.0.4",
                           "network_id": "kept" });
    let mut part = reserved.clone();
    part.as_object_mut().unwrap().remove("network_id");
    let site = site_with_changing_list(&reserved, 1, &part, &part).await;
    let client = connect(&site.server).await;
    let report = apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    let [reservation, network] = report.warnings.as_slice() else {
        panic!("{:?}", report.warnings);
    };
    assert!(reservation.starts_with("DhcpReservation \"aa:bb:cc:00:00:01\" not deleted: "));
    assert!(reservation.contains("undone safely"), "{reservation}");
    assert!(network.starts_with("Network \"kept\" not deleted: a client"), "{network}");
}

#[tokio::test]
async fn what_the_controller_protects_or_another_record_uses_is_kept_with_a_warning() {
    let marked = json!({ "attr_no_delete": true });
    // It isn't known what this one means, so it is taken as set.
    let odd = json!({ "attr_no_delete": "true" });
    let client = json!({ "_id": "u1", "mac": MAC, "use_fixedip": true, "fixed_ip": "10.0.0.4",
                         "network_id": "used", "attr_no_delete": true });
    let group = json!({ "_id": "g", "name": "g", "group_type": "address-group",
                        "group_members": ["192.0.2.1"] });
    let other = json!({ "_id": "r", "name": "r", "ruleset": "WANv6_IN",
                        "src_firewallgroup_ids": ["g"] });
    let site = Site::new(json!({
        "networkconf": [network("Default", &marked), network("used", &json!({})),
                        network("WAN", &json!({ "purpose": "wan" }))],
        "firewallgroup": [group],
        "firewallrule": [rule(other)],
        "user": [client],
        "usergroup": [with(json!({ "_id": "c", "name": "Default" }), &odd)]
    }))
    .await;
    let protected = "the controller marks it as not deletable";
    check_skipped(
        &site,
        &json!({ "clients": {} }),
        &[
            &format!("Network \"Default\" not deleted: {protected}"),
            "Network \"WAN\" not deleted: sync deletes only LANs",
            "FirewallRule \"r\" (WANv6_IN) not deleted: a config can't describe it",
            "DhcpReservation \"aa:bb:cc:00:00:01\" not deleted: the controller marks the client as \
             not deletable",
            &format!("ClientGroup \"Default\" (ID c) not deleted: {protected}"),
            "FirewallGroup \"g\" not deleted: a client or another record that stays uses it",
            "Network \"used\" not deleted: a client or another record that stays uses it",
        ],
    )
    .await;
}

#[tokio::test]
async fn a_wireguard_server_that_the_config_lacks_is_kept_with_a_warning() {
    let server = |id: &str| {
        json!({ "_id": id, "name": id, "purpose": "remote-user-vpn",
                "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24", "local_port": 51820 })
    };
    let site = Site::new(json!({ "networkconf": [server("wg"), server("other")] })).await;
    let warning = |name: &str| {
        format!("WireGuardServer {name:?} not deleted: sync doesn't delete WireGuard servers")
    };
    check_skipped(&site, &json!({ "vpn": {} }), &[&warning("wg"), &warning("other")]).await;
    let config = json!({ "vpn": { "wireguard": {
        "name": "wg", "enabled": true, "network": "10.9.0.1/24", "clients": [] } } });
    check_skipped(&site, &config, &[&warning("other")]).await;
}
