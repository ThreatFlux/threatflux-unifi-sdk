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
    let server = unifi_os().await;
    let info = envelope(json!([{ "version": "10.6.106" }]));
    reply(&server, GET, format!("{SITE}/stat/sysinfo"), info).await;
    reply(&server, GET, format!("{SITE_V2}/site-feature-migration"), json!([])).await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE_V2}/firewall/zone"));
            then.status(500);
        })
        .await;
    let create = reply(&server, POST, format!("{SITE}/rest/firewallrule"), json!({})).await;
    let client = connect(&server).await;
    let rule = FirewallRule::drop("r", FirewallRuleset::WanIn);
    FirewallService::new(&client).create_rule(&rule).await.unwrap_err();
    assert_eq!(create.calls_async().await, 0);
}

#[tokio::test]
async fn an_empty_list_on_a_zone_based_site_is_an_error() {
    let server = unifi_os().await;
    firewall_kind(&server, "11.1.69", json!([]), json!([])).await;
    reply(&server, GET, format!("{SITE}/rest/firewallrule"), envelope(json!([]))).await;
    let client = connect(&server).await;
    let err = FirewallService::new(&client).list_rules().await.unwrap_err();
    assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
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
