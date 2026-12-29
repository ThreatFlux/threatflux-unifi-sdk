use super::*;

#[tokio::test]
async fn an_undo_refers_to_the_records_that_it_created_again() {
    let site = Site::new(json!({
        "networkconf": [{ "_id": "gone-n", "name": "N", "purpose": "corporate" }],
        "firewallgroup": [{ "_id": "gone-g", "name": "G", "group_type": "address-group",
                            "group_members": ["192.0.2.1"] }],
        "firewallrule": [rule(json!({ "_id": "gone-r", "src_firewallgroup_ids": ["gone-g"],
            "dst_networkconf_id": "gone-n", "dst_networkconf_type": "NETv4" }))]
    }))
    .await;
    let client = connect(&site.server).await;
    let report = apply(&client, &load(json!({})).unwrap(), PRUNE).await.unwrap();
    assert_eq!(report.changes.len(), 3);
    site.writes();

    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    let paths: Vec<&str> = writes.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        ["POST rest/networkconf", "POST rest/firewallgroup", "POST rest/firewallrule"]
    );
    assert_eq!(writes[2].1["src_firewallgroup_ids"], json!(["new-id"]));
    assert_eq!(writes[2].1["dst_networkconf_id"], "new-id");
}

#[tokio::test]
async fn an_undo_empties_the_fields_that_the_update_added() {
    let site = Site::new(json!({
        "networkconf": [lan()],
        "firewallgroup": [{ "_id": "g1", "name": "G", "group_type": "address-group" }],
        "firewallrule": [rule(json!({}))]
    }))
    .await;
    let client = connect(&site.server).await;
    let config = load(json!({
        "networks": [{ "name": "LAN", "subnet": "10.0.0.1/24", "domain": "new.lan" }],
        "firewall": { "lan_in": [{ "name": "r", "enabled": true, "src_address": "10.0.0.7",
                                   "src_firewallgroup": ["G"], "dst_network": "LAN" }] }
    }))
    .unwrap();
    let report = apply(&client, &config, APPLY).await.unwrap();
    site.writes();
    report.rollback(&client).await.unwrap();
    let writes = site.writes();
    let rule = &writes[0].1;
    assert_eq!(rule["src_address"], "");
    assert_eq!(rule["src_firewallgroup_ids"], json!([]));
    assert_eq!(rule["dst_networkconf_id"], "");
    assert_eq!(rule.get("dst_networkconf_type"), None);
    assert_eq!(writes[1].1["domain_name"], "");
}

#[tokio::test]
async fn dns_settings_are_compared_reported_and_undone() {
    let settings = json!({ "_id": "d", "dns1": "1.1.1.1", "dns2": "1.0.0.1",
                           "upstream_dns": ["1.1.1.1", "1.0.0.1"], "x_other": 1 });
    let site = Site::new(json!({ "setting/dns": [settings] })).await;
    let client = connect(&site.server).await;
    let dns = |upstream: &[&str]| {
        load(json!({ "dns": { "upstream": upstream,
                              "filtering": { "enabled": true, "level": "work" } } }))
        .unwrap()
    };
    let same = load(json!({ "dns": { "upstream": ["1.1.1.1", "1.0.0.1"] } })).unwrap();
    assert!(apply(&client, &same, APPLY).await.unwrap().changes.is_empty());
    assert_eq!(site.writes(), []);

    let plan = SyncOptions { dry_run: true, prune: false };
    let mut report = SyncReport::default();
    apply_into(&client, &dns(&["9.9.9.9"]), plan, &mut report).await.unwrap();
    assert_eq!(report.changes.len(), 1);
    assert_eq!(report.changes[0].resource, ResourceKind::DnsSettings);
    assert_eq!(report.changes[0].action, SyncAction::Update);
    assert_eq!(report.changes[0].details.as_deref(), Some("upstream, filtering"));
    assert_eq!(site.writes(), []);

    let report = apply(&client, &dns(&["9.9.9.9"]), APPLY).await.unwrap();
    let update = json!({ "_id": "d", "dns1": "9.9.9.9", "dns2": "", "upstream_dns": ["9.9.9.9"],
                         "filtering_enabled": true, "filtering_level": "work", "x_other": 1 });
    assert_eq!(site.writes(), [("PUT rest/setting/dns/d".to_string(), update)]);
    report.rollback(&client).await.unwrap();
    let mut undo = settings;
    undo["filtering_enabled"] = false.into();
    undo["filtering_level"] = "".into();
    assert_eq!(site.writes(), [("PUT rest/setting/dns/d".to_string(), undo)]);

    // Without settings, there is nothing to write to.
    let site = Site::new(json!({})).await;
    let client = connect(&site.server).await;
    let error = apply(&client, &dns(&["9.9.9.9"]), plan).await.unwrap_err();
    assert!(matches!(error, UnifiError::NotSupported(_)), "{error}");
}
