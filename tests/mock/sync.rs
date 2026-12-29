use super::*;
use threatflux_unifi_sdk::config::UnifiDeclarativeConfig;
use threatflux_unifi_sdk::sync::{
    ResourceKind, SyncAction, SyncOptions, SyncReport, apply, apply_into, diff,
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
