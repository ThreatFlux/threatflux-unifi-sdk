use super::*;
use threatflux_unifi_sdk::{
    FirewallAction, FirewallRule, FirewallRuleset, FirewallService, UnifiError,
};

/// Answer the requests that tell which firewall a site uses.
async fn firewall_kind(server: &MockServer, version: &str, migrations: Value, zones: Value) {
    let info = envelope(json!([{ "version": version }]));
    reply(server, GET, format!("{SITE}/stat/sysinfo"), info).await;
    reply(server, GET, format!("{SITE_V2}/site-feature-migration"), migrations).await;
    reply(server, GET, format!("{SITE_V2}/firewall/zone"), zones).await;
}

#[tokio::test]
async fn tells_the_two_firewalls_apart() {
    let migrated = json!([{ "feature": "ZONE_BASED_FIREWALL" }]);
    let zones = json!([{ "_id": "z1", "name": "Internal" }]);
    let cases = [
        ("11.0.97", json!([]), json!([]), true),
        ("10.6.106", migrated, json!([]), true),
        ("10.6.106", json!([]), zones, true),
        ("10.6.106", json!([]), json!([]), false),
        ("8.6.9", json!([]), json!([{ "_id": "z1" }]), false),
    ];
    for (version, migrations, zones, expected) in cases {
        let server = unifi_os().await;
        firewall_kind(&server, version, migrations, zones).await;
        let client = connect(&server).await;
        let zone_based = FirewallService::new(&client).uses_zone_based_firewall().await.unwrap();
        assert_eq!(zone_based, expected, "{version}");
    }
}

#[tokio::test]
async fn an_unclear_answer_refuses_the_rule() {
    let not_configured = "api.err.zone-based-firewall-not-configured";
    // A server error doesn't tell that there are no zones, whatever its code.
    for (status, code, created) in
        [(500, "", 0), (502, not_configured, 0), (503, not_configured, 0), (400, not_configured, 1)]
    {
        let server = unifi_os().await;
        let info = json!([{ "version": "10.6.106" }]);
        let zones = json!({ "code": code, "message": "no zones" });
        no_zone_resources(&server, info, status, zones).await;
        let stored = json!([{ "_id": "r1", "name": "r", "ruleset": "WAN_IN" }]);
        let path = format!("{SITE}/rest/firewallrule");
        let create = reply(&server, POST, path, envelope(stored)).await;
        let client = connect(&server).await;
        let rule = FirewallRule::drop("r", FirewallRuleset::WanIn);
        let result = FirewallService::new(&client).create_rule(&rule).await;
        let is_server_error =
            matches!(&result, Err(UnifiError::ServerError { status: s, .. }) if *s == status);
        assert_eq!(is_server_error, created == 0, "{status}: {result:?}");
        assert_eq!(result.is_ok(), created == 1, "{status}: {result:?}");
        assert_eq!(create.calls_async().await, created);
    }
}

/// Answer the requests that tell which firewall a site uses with errors.
async fn no_zone_resources(server: &MockServer, info: Value, zones_status: u16, zones: Value) {
    reply(server, GET, format!("{SITE}/stat/sysinfo"), envelope(info)).await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE_V2}/site-feature-migration"));
            then.status(404);
        })
        .await;
    server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/firewall/zone"));
            then.status(zones_status).json_body(zones);
        })
        .await;
}

#[tokio::test]
async fn missing_zones_only_count_for_a_known_version() {
    let not_configured = json!({
        "code": "api.err.zone-based-firewall-not-configured", "message": "no zones"
    });
    for (status, zones) in [(404, json!({})), (400, not_configured), (200, json!([]))] {
        let server = unifi_os().await;
        no_zone_resources(&server, json!([{ "version": "9.0.108" }]), status, zones.clone()).await;
        let client = connect(&server).await;
        assert!(!FirewallService::new(&client).uses_zone_based_firewall().await.unwrap());

        for info in [json!([]), json!([{ "version": "unknown" }])] {
            let server = unifi_os().await;
            no_zone_resources(&server, info, status, zones.clone()).await;
            let create = reply(&server, POST, format!("{SITE}/rest/firewallrule"), json!({})).await;
            let client = connect(&server).await;
            let firewall = FirewallService::new(&client);
            let err = firewall.uses_zone_based_firewall().await.unwrap_err();
            assert!(matches!(err, UnifiError::InvalidResponse(_)), "{err}");
            let rule = FirewallRule::drop("r", FirewallRuleset::WanIn);
            firewall.create_rule(&rule).await.unwrap_err();
            assert_eq!(create.calls_async().await, 0);
        }
    }
}

#[tokio::test]
async fn leftover_rules_of_a_zone_based_site_can_only_be_deleted() {
    let server = unifi_os().await;
    let info = envelope(json!([{ "version": "11.1.69" }]));
    let sysinfo = reply(&server, GET, format!("{SITE}/stat/sysinfo"), info).await;
    let leftover =
        envelope(json!([{ "_id": "r1", "name": "r", "ruleset": "LAN_IN", "rule_index": 20000 }]));
    let path = format!("{SITE}/rest/firewallrule");
    reply(&server, GET, path.clone(), leftover.clone()).await;
    reply(&server, GET, format!("{path}/r1"), leftover.clone()).await;
    let update = reply(&server, PUT, format!("{path}/r1"), leftover.clone()).await;
    let reorder = reply(&server, POST, format!("{SITE}/cmd/firewall"), envelope(json!([]))).await;
    let delete = reply(&server, DELETE, format!("{path}/r1"), envelope(json!([]))).await;
    let client = connect(&server).await;
    let firewall = FirewallService::new(&client);

    let rule = firewall.get_rule("r1").await.unwrap();
    let ids = ["r1".to_string()];
    let errors = [
        firewall.list_rules().await.unwrap_err(),
        firewall.update_rule("r1", &rule).await.unwrap_err(),
        firewall.set_rule_enabled("r1", false).await.unwrap_err(),
        firewall.reorder_rules(FirewallRuleset::LanIn, &ids).await.unwrap_err(),
    ];
    for err in errors {
        assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
    }
    assert_eq!(update.calls_async().await + reorder.calls_async().await, 0);
    // Each call checks once.
    assert_eq!(sysinfo.calls_async().await, 4);
    firewall.delete_rule("r1").await.unwrap();
    delete.assert_async().await;
}

#[tokio::test]
async fn an_index_of_the_old_range_is_moved_to_the_current_one() {
    let server = unifi_os().await;
    firewall_kind(&server, "10.6.106", json!([]), json!([])).await;
    let path = format!("{SITE}/rest/firewallrule");
    server
        .mock_async(|when, then| {
            when.method(POST).path(path.clone()).json_body_includes(r#"{"rule_index":2001}"#);
            then.status(400).json_body(json!({
                "meta": { "rc": "error", "msg": "api.err.FirewallRuleIndexOutOfRange" }, "data": []
            }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(POST).path(path.clone()).json_body_includes(r#"{"rule_index":20010}"#);
            then.status(200).json_body(envelope(json!([{
                "_id": "r1", "name": "r", "ruleset": "LAN_IN", "rule_index": 20010
            }])));
        })
        .await;
    let client = connect(&server).await;
    let rule = FirewallRule::new("r", FirewallRuleset::LanIn, FirewallAction::Accept);
    let created = FirewallService::new(&client).create_rule(&rule.with_index(2001)).await.unwrap();
    assert_eq!(created.rule_index, 20010);
}

#[tokio::test]
async fn reordering_reuses_the_indexes_in_one_request() {
    let server = unifi_os().await;
    let rule = |id: &str, index: i32| json!({ "_id": id, "name": id, "ruleset": "LAN_IN", "rule_index": index });
    let rules = json!([rule("a", 20000), rule("b", 20001), rule("c", 20002)]);
    firewall_kind(&server, "10.6.106", json!([]), json!([])).await;
    reply(&server, GET, format!("{SITE}/rest/firewallrule"), envelope(rules)).await;
    let reorder = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/cmd/firewall")).json_body(json!({
                "cmd": "reorder", "ruleset": "LAN_IN",
                "rules": [{ "_id": "c", "rule_index": "20000" }, { "_id": "a", "rule_index": "20002" }]
            }));
            then.status(200).json_body(envelope(json!([])));
        })
        .await;
    let client = connect(&server).await;
    let order = ["c".to_string(), "a".to_string()];
    let rules =
        FirewallService::new(&client).reorder_rules(FirewallRuleset::LanIn, &order).await.unwrap();
    assert_eq!(rules[0].rule_index, 20000);
    reorder.assert_async().await;
}
