use super::*;
use threatflux_unifi_sdk::UnifiError;
use threatflux_unifi_sdk::config::UnifiDeclarativeConfig;
use threatflux_unifi_sdk::sync::{
    ResourceKind, SyncAction, SyncOptions, SyncReport, apply, apply_into, diff, export_config,
};

fn config(sections: Value) -> UnifiDeclarativeConfig {
    let mut config = sections;
    config["unifi"] = json!({ "host": "unused", "username": "u", "password": "p" });
    serde_json::from_value(config).unwrap()
}

fn actions(changes: &[threatflux_unifi_sdk::sync::SyncChange]) -> Vec<(ResourceKind, SyncAction)> {
    changes.iter().map(|change| (change.resource, change.action)).collect()
}

const APPLY: SyncOptions = SyncOptions { dry_run: false, prune: false };

fn networks() -> Value {
    json!([
        { "_id": "lan", "name": "LAN", "purpose": "corporate", "vlan": "", "ip_subnet": "10.0.0.1/24",
          "networkgroup": "LAN", "dhcpd_enabled": false, "enabled": true, "is_nat": false,
          "x_unknown": { "kept": true } },
        { "_id": "wan", "name": "Internet", "purpose": "wan" },
        { "_id": "vpnc", "name": "Provider", "purpose": "vpn-client" },
        { "_id": "wg", "name": "WireGuard", "purpose": "remote-user-vpn",
          "x_wireguard_private_key": "secret-key" }
    ])
}

async fn list(server: &MockServer, collection: &'static str, data: Value) {
    server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE}/rest/{collection}"));
            then.status(200).json_body(envelope(data));
        })
        .await;
}

async fn version(server: &MockServer, version: &str) {
    let info = envelope(json!([{ "version": version }]));
    reply(server, GET, format!("{SITE}/stat/sysinfo"), info).await;
}

#[tokio::test]
async fn unmentioned_settings_are_not_changed() {
    let server = unifi_os().await;
    list(&server, "networkconf", networks()).await;
    list(&server, "firewallgroup", json!([])).await;
    let update = server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE}/rest/networkconf/lan")).json_body_includes(
                r#"{"domain_name":"home.arpa","dhcpd_enabled":false,"is_nat":false,"x_unknown":{"kept":true}}"#,
            );
            then.status(200).json_body(envelope(json!([networks()[0]])));
        })
        .await;
    let client = connect(&server).await;

    let same = config(json!({ "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24" }] }));
    assert!(diff(&client, &same).await.unwrap().changes.is_empty());

    let changed = config(json!({
        "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24", "domain": "home.arpa" }]
    }));
    let report = apply(&client, &changed, APPLY).await.unwrap();
    assert_eq!(actions(&report.changes), [(ResourceKind::Network, SyncAction::Update)]);
    update.assert_async().await;
}

#[tokio::test]
async fn a_rule_with_an_unknown_reference_stops_the_sync_before_any_write() {
    let server = unifi_os().await;
    list(&server, "networkconf", networks()).await;
    list(&server, "firewallgroup", json!([])).await;
    list(&server, "firewallrule", json!([])).await;
    version(&server, "8.6.9").await;
    let writes = server
        .mock_async(|when, then| {
            when.method(POST).path_includes("/rest/");
            then.status(200).json_body(envelope(json!([])));
        })
        .await;
    let client = connect(&server).await;
    let config = config(json!({
        "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }],
        "firewall": { "lan_in": [
            { "name": "uses the new network", "enabled": true, "src_network": "New" },
            { "name": "typo", "enabled": true, "src_network": "LAM" }
        ] }
    }));
    let mut report = SyncReport::default();
    let err = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert!(err.to_string().contains("LAM"), "{err}");
    assert!(report.changes.is_empty());
    assert_eq!(writes.calls_async().await, 0);
}

#[tokio::test]
async fn a_failed_apply_reports_what_it_changed() {
    let server = unifi_os().await;
    list(&server, "networkconf", networks()).await;
    list(&server, "firewallgroup", json!([])).await;
    list(&server, "portforward", json!([])).await;
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/rest/networkconf"));
            then.status(200).json_body(envelope(json!([{ "_id": "n1", "name": "New" }])));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/rest/portforward"));
            then.status(500);
        })
        .await;
    let undo = server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE}/rest/networkconf/n1"));
            then.status(200).json_body(envelope(json!([])));
        })
        .await;
    let client = connect(&server).await;
    let config = config(json!({
        "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }],
        "port_forward": [{ "name": "web", "dst_port": "80", "fwd": "10.1.0.2", "fwd_port": "80" }]
    }));
    let mut report = SyncReport::default();
    apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert_eq!(report.rollback.len(), 1);
    report.rollback(&client).await.unwrap();
    undo.assert_async().await;
}

#[tokio::test]
async fn reservations_update_the_client_record() {
    let server = unifi_os().await;
    list(&server, "networkconf", networks()).await;
    list(&server, "firewallgroup", json!([])).await;
    list(
        &server,
        "user",
        json!([
            { "_id": "u1", "mac": "aa:aa:aa:aa:aa:aa" },
            { "_id": "u2", "mac": "bb:bb:bb:bb:bb:bb", "use_fixedip": false, "fixed_ip": "10.0.0.9" },
            { "_id": "u3", "mac": "cc:cc:cc:cc:cc:cc", "use_fixedip": true, "fixed_ip": "10.0.0.3" }
        ]),
    )
    .await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE}/stat/user/aa:aa:aa:aa:aa:aa"));
            then.status(200)
                .json_body(envelope(json!([{ "_id": "u1", "mac": "aa:aa:aa:aa:aa:aa" }])));
        })
        .await;
    let update = server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE}/rest/user/u1")).json_body(json!({
                "fixed_ip": "10.0.0.5", "use_fixedip": true, "network_id": "lan"
            }));
            then.status(200).json_body(envelope(json!([{
                "_id": "u1", "mac": "aa:aa:aa:aa:aa:aa", "use_fixedip": true, "fixed_ip": "10.0.0.5"
            }])));
        })
        .await;
    let client = connect(&server).await;
    let config = config(json!({ "dhcp_reservations": [
        { "mac": "AA:AA:AA:AA:AA:AA", "ip": "10.0.0.5", "network": "LAN" },
        { "mac": "CC:cc:cc:cc:cc:cc", "ip": "10.0.0.3" }
    ] }));
    let report = apply(&client, &config, APPLY).await.unwrap();
    assert_eq!(actions(&report.changes), [(ResourceKind::DhcpReservation, SyncAction::Create)]);
    update.assert_async().await;
}

const PRUNE: SyncOptions = SyncOptions { dry_run: true, prune: true };

/// Serve every collection that a prune or an export reads.
async fn site(server: &MockServer, rules: Value, traffic: Value) {
    list(server, "networkconf", networks()).await;
    list(
        server,
        "firewallgroup",
        json!([{
            "_id": "g1", "name": "Admins", "group_type": "address-group", "group_members": []
        }]),
    )
    .await;
    let release = if rules == json!([]) { "11.1.69" } else { "8.6.9" };
    version(server, release).await;
    list(server, "firewallrule", rules).await;
    list(server, "portforward", json!([])).await;
    list(server, "user", json!([])).await;
    list(server, "usergroup", json!([])).await;
    list(server, "setting/dns", json!([])).await;
    reply(server, GET, format!("{SITE_V2}/trafficrules"), traffic).await;
    reply(server, GET, format!("{SITE_V2}/static-dns"), json!([])).await;
    reply(server, GET, format!("{SITE_V2}/wireguard/users"), json!([])).await;
}

fn traffic_rules() -> Value {
    json!([
        { "_id": "t1", "description": "simple", "action": "BLOCK", "matching_target": "DOMAIN",
          "domains": [{ "domain": "ads.example" }], "schedule": { "mode": "ALWAYS" },
          "target_devices": [{ "type": "NETWORK", "network_id": "lan" }] },
        { "_id": "t2", "description": "one port", "action": "BLOCK", "matching_target": "DOMAIN",
          "domains": [{ "domain": "web.example", "ports": [80] }],
          "target_devices": [{ "type": "ALL_CLIENTS" }] }
    ])
}

fn firewall_rules() -> Value {
    json!([
        { "_id": "r1", "name": "admin", "ruleset": "LAN_IN", "action": "accept", "protocol": "",
          "src_networkconf_id": "lan", "src_networkconf_type": "NETv4", "src_firewallgroup_ids": ["g1"], "dst_address": "" },
        { "_id": "r2", "name": "v6", "ruleset": "WANv6_IN", "action": "drop",
          "protocol_v6": "all" }
    ])
}

#[tokio::test]
async fn pruning_leaves_what_a_config_cannot_hold() {
    let server = unifi_os().await;
    site(&server, firewall_rules(), traffic_rules()).await;
    let client = connect(&server).await;
    let report = apply(&client, &config(json!({})), PRUNE).await.unwrap();
    let mut deleted: Vec<&str> = report.changes.iter().map(|change| change.name.as_str()).collect();
    deleted.sort_unstable();
    assert_eq!(deleted, ["Admins", "LAN", "admin", "simple"]);
}

#[tokio::test]
async fn an_export_describes_the_same_site() {
    let server = unifi_os().await;
    site(&server, firewall_rules(), traffic_rules()).await;
    let client = connect(&server).await;
    let export = export_config(&client).await.unwrap();

    let yaml = serde_json::to_string(&export).unwrap();
    assert!(!yaml.contains("secret-key"), "the networks section must not hold VPN keys");
    let rule = &export.firewall.lan_in[0];
    assert_eq!(rule.src_network.as_deref(), Some("LAN"));
    assert_eq!(rule.src_firewallgroup, ["Admins"]);
    assert_eq!(export.traffic_rules.len(), 1, "a rule that would change is left out");

    let again: UnifiDeclarativeConfig = serde_json::from_str(&yaml).unwrap();
    let plan = diff(&client, &again).await.unwrap();
    let changes = actions(&plan.changes);
    assert!(
        changes.iter().all(|(resource, _)| *resource == ResourceKind::WireGuardServer),
        "{changes:?}"
    );
}

#[tokio::test]
async fn legacy_rules_are_not_recreated_on_a_zone_based_site() {
    let server = unifi_os().await;
    site(&server, json!([]), json!([])).await;
    let writes = server
        .mock_async(|when, then| {
            when.method(POST).path_includes("/rest/");
            then.status(200).json_body(envelope(json!([])));
        })
        .await;
    let client = connect(&server).await;
    let rules = config(json!({
        "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }],
        "firewall": { "lan_in": [{ "name": "admin", "enabled": true }] }
    }));
    let err = diff(&client, &rules).await.unwrap_err();
    assert!(matches!(err, threatflux_unifi_sdk::UnifiError::NotSupported(_)), "{err}");
    apply(&client, &rules, APPLY).await.unwrap_err();
    assert_eq!(writes.calls_async().await, 0);

    // The other sections still work.
    apply(&client, &config(json!({})), PRUNE).await.unwrap();
    assert!(export_config(&client).await.unwrap().firewall.all_rules().is_empty());
}

#[tokio::test]
async fn the_example_config_plans_a_new_site() {
    let server = unifi_os().await;
    version(&server, "8.6.9").await;
    for collection in
        ["networkconf", "firewallgroup", "firewallrule", "portforward", "user", "usergroup"]
    {
        list(&server, collection, json!([])).await;
    }
    list(&server, "setting/dns", json!([{ "_id": "dns" }])).await;
    reply(&server, GET, format!("{SITE_V2}/trafficrules"), json!([])).await;
    reply(&server, GET, format!("{SITE_V2}/static-dns"), json!([])).await;
    let client = connect(&server).await;
    let example = threatflux_unifi_sdk::load_config("config/unifi.example.yaml").unwrap();
    let plan = diff(&client, &example).await.unwrap();
    assert!(plan.changes.len() > 20, "{:?}", plan.changes);
    assert!(
        plan.changes
            .iter()
            .all(|change| matches!(change.action, SyncAction::Create | SyncAction::Block)
                || change.resource == ResourceKind::DnsSettings),
        "{:?}",
        plan.changes
    );
}

#[tokio::test]
async fn vpn_settings_that_the_config_leaves_out_stay() {
    let server = unifi_os().await;
    let site_vpn = json!({
        "_id": "s2s", "name": "Office", "enabled": true, "purpose": "site-vpn",
        "vpn_type": "ipsec-vpn", "ipsec_peer_ip": "203.0.113.1", "ipsec_key_exchange": "ikev1",
        "remote_vpn_subnets": ["10.2.0.0/24"], "x_ipsec_pre_shared_key": "psk"
    });
    let wireguard = json!({
        "_id": "wg", "name": "VPN", "enabled": true, "purpose": "remote-user-vpn",
        "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24", "local_port": 51900,
        "dhcpd_dns_enabled": true, "dhcpd_dns_1": "10.9.0.1"
    });
    list(&server, "networkconf", json!([site_vpn, wireguard])).await;
    list(&server, "firewallgroup", json!([])).await;
    let peer = json!({ "_id": "p1", "name": "Phone", "public_key": "k", "interface_ip": "10.9.0.2",
                       "allowed_ips": ["192.168.7.0/24"] });
    reply(&server, GET, format!("{SITE_V2}/wireguard/wg/users"), json!([peer])).await;
    let client = connect(&server).await;
    let vpn = |peer_name: &str| {
        config(json!({ "vpn": {
            "wireguard": { "name": "VPN", "enabled": true, "network": "10.9.0.1/24",
                           "clients": [{ "name": peer_name, "public_key": "k" }] },
            "site_to_site": [{ "name": "Office", "enabled": true, "remote_ip": "203.0.113.1" }]
        } }))
    };
    let plan = diff(&client, &vpn("Phone")).await.unwrap();
    assert!(plan.changes.is_empty(), "{:?}", plan.changes);
    let plan = diff(&client, &vpn("Tablet")).await.unwrap();
    assert_eq!(actions(&plan.changes), [(ResourceKind::WireGuardPeer, SyncAction::Create)]);
}

const APPLY_AND_PRUNE: SyncOptions = SyncOptions { dry_run: false, prune: true };

/// Count every write to the site's collections.
async fn writes(server: &MockServer) -> httpmock::Mock<'_> {
    server
        .mock_async(|when, then| {
            when.is_true(|request| {
                !matches!(request.method_str(), "GET") && !request.uri_str().contains("/auth/")
            });
            then.status(200).json_body(envelope(json!([])));
        })
        .await
}

#[tokio::test]
async fn a_rule_cannot_refer_to_what_the_sync_deletes() {
    let server = unifi_os().await;
    version(&server, "8.6.9").await;
    list(&server, "networkconf", networks()).await;
    let group = json!({ "_id": "g1", "name": "Old", "group_type": "address-group",
                        "group_members": ["10.0.0.9"] });
    list(&server, "firewallgroup", json!([group])).await;
    list(&server, "firewallrule", json!([])).await;
    let writes = writes(&server).await;
    let client = connect(&server).await;
    for (rule, name) in [
        (json!({ "name": "r", "enabled": true, "src_network": "LAN" }), "LAN"),
        (json!({ "name": "r", "enabled": true, "src_network": "lan" }), "lan"),
        (json!({ "name": "r", "enabled": true, "src_firewallgroup": ["Old"] }), "Old"),
    ] {
        let config = config(json!({
            "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }],
            "firewall": { "lan_in": [rule] }
        }));
        let mut report = SyncReport::default();
        let err = apply_into(&client, &config, APPLY_AND_PRUNE, &mut report).await.unwrap_err();
        assert!(matches!(err, UnifiError::InvalidInput(_)), "{err}");
        assert!(err.to_string().contains(name), "{err}");
        assert!(report.changes.is_empty());
    }
    writes.assert_calls_async(0).await;
}

#[tokio::test]
async fn only_confirmed_changes_are_undone() {
    let server = unifi_os().await;
    let network = |id: &str, name: &str| json!({ "_id": id, "name": name, "purpose": "corporate", "ip_subnet": "10.0.0.1/24" });
    list(&server, "networkconf", json!([network("n1", "One"), network("n2", "Two")])).await;
    list(&server, "firewallgroup", json!([])).await;
    let put = |id: &'static str, body: Value, answer: Value| {
        server.mock_async(move |when, then| {
            when.method(PUT)
                .path(format!("{SITE}/rest/networkconf/{id}"))
                .json_body_includes(body.to_string());
            then.status(200).json_body(answer);
        })
    };
    let refused = json!({ "meta": { "rc": "error", "msg": "api.err.InvalidPayload" }, "data": [] });
    let first =
        put("n1", json!({ "ip_subnet": "10.1.0.1/24" }), envelope(json!([network("n1", "One")])))
            .await;
    let second = put("n2", json!({}), refused).await;
    let undo =
        put("n1", json!({ "ip_subnet": "10.0.0.1/24" }), envelope(json!([network("n1", "One")])))
            .await;
    let client = connect(&server).await;
    let config = config(json!({ "networks": [
        { "name": "One", "subnet": "10.1.0.1/24" }, { "name": "Two", "subnet": "10.2.0.1/24" }
    ] }));

    let mut report = SyncReport::default();
    let err = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert!(err.to_string().contains("api.err.InvalidPayload"), "{err}");
    assert_eq!(actions(&report.changes), [(ResourceKind::Network, SyncAction::Update)]);
    assert_eq!(report.changes[0].name, "One");
    assert_eq!(report.rollback.len(), 1);
    report.rollback(&client).await.unwrap();
    first.assert_calls_async(1).await;
    second.assert_calls_async(1).await;
    undo.assert_calls_async(1).await;
}

#[tokio::test]
async fn a_refused_deletion_is_not_reported_as_done() {
    let server = unifi_os().await;
    list(&server, "networkconf", json!([])).await;
    let group = json!({ "_id": "g1", "name": "Old", "group_type": "address-group",
                        "group_members": [] });
    list(&server, "firewallgroup", json!([group])).await;
    version(&server, "11.1.65").await;
    list(&server, "firewallrule", json!([])).await;
    list(&server, "portforward", json!([])).await;
    list(&server, "user", json!([])).await;
    reply(&server, GET, format!("{SITE_V2}/trafficrules"), json!([])).await;
    let delete = server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE}/rest/firewallgroup/g1"));
            then.status(200).json_body(json!({
                "meta": { "rc": "error", "msg": "api.err.ObjectReferred" }, "data": []
            }));
        })
        .await;
    let client = connect(&server).await;
    let mut report = SyncReport::default();
    let err =
        apply_into(&client, &config(json!({})), APPLY_AND_PRUNE, &mut report).await.unwrap_err();
    assert!(err.to_string().contains("api.err.ObjectReferred"), "{err}");
    assert!(report.changes.is_empty() && report.rollback.is_empty());
    delete.assert_calls_async(1).await;
}

/// Else the second call would report the changes and the uncertain one of the
/// first, and a rollback would undo both.
#[tokio::test]
async fn a_report_is_for_one_call() {
    let server = unifi_os().await;
    for collection in ["networkconf", "firewallgroup", "portforward"] {
        list(&server, collection, json!([])).await;
    }
    let unreadable = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/rest/networkconf"));
            then.status(200).body("<html>");
        })
        .await;
    let client = connect(&server).await;
    let config = config(json!({ "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }] }));
    let mut report = SyncReport::default();
    apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    let first = format!("{report:?}");
    assert!(report.uncertain.is_some() && report.rollback.len() == 1, "{first}");
    unreadable.delete_async().await;

    let create = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/rest/networkconf"));
            then.status(200).json_body(envelope(json!([{ "_id": "n1", "name": "New" }])));
        })
        .await;
    let error = apply_into(&client, &config, APPLY, &mut report).await.unwrap_err();
    assert!(matches!(error, UnifiError::InvalidInput(_)), "{error}");
    assert_eq!((format!("{report:?}"), create.calls_async().await), (first, 0));

    let mut second = SyncReport::default();
    apply_into(&client, &config, APPLY, &mut second).await.unwrap();
    let counts = (second.changes.len(), second.rollback.len(), second.uncertain.is_some());
    assert_eq!(counts, (1, 1, false));

    // A plan is not taken for what was made either.
    let mut plan = SyncReport::default();
    let dry_run = SyncOptions { dry_run: true, prune: false };
    apply_into(&client, &config, dry_run, &mut plan).await.unwrap();
    let error = apply_into(&client, &config, APPLY, &mut plan).await.unwrap_err();
    assert!(matches!(error, UnifiError::InvalidInput(_)), "{error}");
    assert_eq!(create.calls_async().await, 1);
}

#[tokio::test]
async fn records_that_share_a_name_are_kept_apart() {
    let srv = |id: &str, port: u16| {
        json!({ "_id": id, "enabled": true, "key": "_sip._tcp.lan", "record_type": "SRV",
                "value": "pbx.lan", "port": port, "priority": 10, "weight": 5, "ttl": 300 })
    };
    let forward = |id: &str, port: &str| {
        json!({ "_id": id, "name": "web", "enabled": true, "dst_port": port, "fwd": "10.0.0.2",
                "fwd_port": port, "proto": "tcp", "pfwd_interface": "wan", "src": "any" })
    };
    for reversed in [false, true] {
        let server = unifi_os().await;
        list(&server, "networkconf", json!([])).await;
        list(&server, "firewallgroup", json!([])).await;
        version(&server, "11.1.65").await;
        list(&server, "firewallrule", json!([])).await;
        list(&server, "user", json!([])).await;
        reply(&server, GET, format!("{SITE_V2}/trafficrules"), json!([])).await;
        let forwards = json!([forward("p1", "80"), forward("p2", "443")]);
        list(&server, "portforward", forwards).await;
        let records = json!([srv("d1", 5060), srv("d2", 5061)]);
        reply(&server, GET, format!("{SITE_V2}/static-dns"), records).await;
        let writes = writes(&server).await;
        let client = connect(&server).await;

        let mut ports = [5060, 5061];
        let mut web = ["80", "443"];
        if reversed {
            ports.reverse();
            web.reverse();
        }
        let config = config(json!({
            "dns": { "records": ports.map(|port| json!({
                "key": "_sip._tcp.lan", "record_type": "SRV", "value": "pbx.lan", "port": port,
                "priority": 10, "weight": 5, "ttl": 300
            })) },
            "port_forward": web.map(|port| json!({
                "name": "web", "enabled": true, "dst_port": port, "fwd": "10.0.0.2",
                "fwd_port": port, "proto": "tcp"
            }))
        }));
        let report = apply(&client, &config, APPLY_AND_PRUNE).await.unwrap();
        assert!(report.changes.is_empty(), "{:?}", report.changes);
        writes.assert_calls_async(0).await;
    }
}
