use super::*;
use threatflux_unifi_sdk::official::{
    AclEndpoint, AclRuleSpec, FirewallZoneSpec, MatchItem, TrafficMatchingListSpec,
};

#[tokio::test]
async fn acl_rules() {
    let server = console().await;
    create(
        &server,
        "acl-rules",
        json!({
            "type": "IPV4", "name": "No SMB", "enabled": true, "action": "BLOCK",
            "destinationFilter": { "type": "PORTS", "portFilter": [445] }, "protocolFilter": ["TCP"]
        }),
    )
    .await;
    create(
        &server,
        "acl-rules",
        json!({
            "type": "MAC", "name": "Printer", "enabled": true, "action": "ALLOW",
            "networkIdFilter": "n1",
            "sourceFilter": { "type": "MAC_ADDRESSES", "macAddresses": ["aa:bb:cc:dd:ee:ff"] }
        }),
    )
    .await;
    let client = connect(&server).await;
    let site = site(&client);

    let mut rule = AclRuleSpec::ipv4("No SMB", "BLOCK");
    rule.destination_filter = Some(AclEndpoint::ports(&[445]));
    rule.protocol_filter = Some(vec!["TCP".to_string()]);
    site.acl_rules().create(&rule).await.unwrap();
    let mut rule = AclRuleSpec::mac("Printer", "ALLOW", "n1");
    rule.source_filter = Some(AclEndpoint::mac_addresses(&["aa:bb:cc:dd:ee:ff"]));
    site.acl_rules().create(&rule).await.unwrap();
}

#[tokio::test]
async fn zones_and_traffic_matching_lists() {
    let server = console().await;
    create(&server, "firewall/zones", json!({ "name": "IoT", "networkIds": ["n2"] })).await;
    create(
        &server,
        "traffic-matching-lists",
        json!({
            "type": "IPV4_ADDRESSES", "name": "Servers", "items": [
                { "type": "SUBNET", "value": "10.0.0.0/24" },
                { "type": "IP_ADDRESS_RANGE", "start": "10.1.0.1", "stop": "10.1.0.9" }
            ]
        }),
    )
    .await;
    let client = connect(&server).await;
    let site = site(&client);

    let zone = FirewallZoneSpec::new("IoT", vec!["n2".to_string()]);
    assert_eq!(site.firewall_zones().create(&zone).await.unwrap().spec, zone);
    let items = ["10.0.0.0/24", "10.1.0.1-10.1.0.9"].map(|ip| MatchItem::ip(ip).unwrap());
    let list = TrafficMatchingListSpec::ipv4("Servers", items.to_vec());
    assert_eq!(site.traffic_matching_lists().create(&list).await.unwrap().spec, list);
}
