use super::*;
use threatflux_unifi_sdk::models::traffic::{TrafficAppId, TrafficDomain};
use threatflux_unifi_sdk::{TrafficRule, TrafficService};

fn rule() -> Value {
    json!({
        "_id": "t1",
        "action": "BLOCK",
        "app_category_ids": [],
        "app_ids": [262_256],
        "bandwidth_limit": {
            "download_limit_kbps": 1024, "enabled": false, "upload_limit_kbps": 1024,
            "burst": "kept"
        },
        "description": "Video",
        "domains": [],
        "enabled": true,
        "ip_addresses": [],
        "ip_ranges": [{ "ip_start": "1.1.1.1", "ip_stop": "1.1.1.9", "ip_version": "v4" }],
        "matching_target": "APP",
        "network_ids": [],
        "regions": [],
        "schedule": {
            "date_end": "2035-03-09", "date_start": "2022-03-09", "mode": "EVERY_WEEK",
            "repeat_on_days": ["mon"], "time_all_day": false,
            "time_range_end": "12:00", "time_range_start": "09:00"
        },
        "target_devices": [{ "type": "ALL_CLIENTS", "label": "kept" }]
    })
}

#[tokio::test]
async fn switching_a_rule_off_keeps_the_rest_of_it() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE_V2}/trafficrules"), json!([rule()])).await;
    let update = server
        .mock_async(|when, then| {
            let mut body = rule();
            body["enabled"] = json!(false);
            when.method(PUT).path(format!("{SITE_V2}/trafficrules/t1")).json_body(body);
            then.status(201);
        })
        .await;
    let client = connect(&server).await;
    let traffic = TrafficService::new(&client);

    assert_eq!(traffic.list().await.unwrap()[0].app_ids, [TrafficAppId::Number(262_256)]);
    assert!(!traffic.set_enabled("t1", false).await.unwrap().enabled);
    update.assert_async().await;
}

#[tokio::test]
async fn new_rules_name_what_they_match() {
    let server = unifi_os().await;
    let create = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE_V2}/trafficrules")).json_body(json!({
                "action": "BLOCK", "app_category_ids": [], "app_ids": [], "description": "Ads",
                "domains": [{ "domain": "ads.example", "ports": [], "port_ranges": [] }],
                "enabled": true, "ip_addresses": [], "matching_target": "DOMAIN", "regions": [],
                "schedule": { "mode": "ALWAYS" }, "target_devices": [{ "type": "ALL_CLIENTS" }]
            }));
            then.status(200).json_body(json!({
                "_id": "t2", "action": "BLOCK", "description": "Ads", "matching_target": "DOMAIN",
                "domains": [{ "domain": "ads.example" }]
            }));
        })
        .await;
    let client = connect(&server).await;
    let created: TrafficRule = TrafficService::new(&client)
        .block_domains("Ads", vec!["ads.example".to_string()])
        .await
        .unwrap();
    assert_eq!(created.domains, [TrafficDomain::new("ads.example")]);
    create.assert_async().await;
}
