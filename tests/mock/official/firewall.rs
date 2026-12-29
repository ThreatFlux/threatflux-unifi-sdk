use super::*;
use httpmock::Method::PATCH;
use threatflux_unifi_sdk::official::{
    FirewallAction, FirewallPolicySpec, FirewallSchedule, IpProtocolScope, PolicyOrder, PortFilter,
    PortMatch, TrafficFilter,
};

/// No network for the children on Monday evenings.
fn evening_block() -> FirewallPolicySpec {
    let mut spec =
        FirewallPolicySpec::new("Kids", FirewallAction::reject(), "internal", "external");
    spec.source = spec.source.with_filter(TrafficFilter::networks(&["n1"]));
    spec.destination = spec.destination.with_filter(
        TrafficFilter::ip_addresses(&["1.1.1.1", "9.9.9.0/24", "8.8.4.4-8.8.8.8"])
            .unwrap()
            .with_ports(PortFilter::ports(vec![
                PortMatch::port(443),
                PortMatch::range(8000, 8100),
            ])),
    );
    spec.ip_protocol_scope = IpProtocolScope::ipv4().with_tcp_and_udp();
    spec.schedule = Some(FirewallSchedule::every_week(&["MONDAY"], Some(("20:00", "23:00"))));
    spec
}

#[tokio::test]
async fn a_new_firewall_policy() {
    let server = console().await;
    let created = create(
        &server,
        "firewall/policies",
        json!({
            "name": "Kids", "enabled": true, "loggingEnabled": false,
            "action": { "type": "REJECT" },
            "source": { "zoneId": "internal", "trafficFilter": {
                "type": "NETWORK",
                "networkFilter": { "networkIds": ["n1"], "matchOpposite": false }
            } },
            "destination": { "zoneId": "external", "trafficFilter": {
                "type": "IP_ADDRESS",
                "ipAddressFilter": { "type": "IP_ADDRESSES", "matchOpposite": false, "items": [
                    { "type": "IP_ADDRESS", "value": "1.1.1.1" },
                    { "type": "SUBNET", "value": "9.9.9.0/24" },
                    { "type": "RANGE", "start": "8.8.4.4", "stop": "8.8.8.8" }
                ] },
                "portFilter": { "type": "PORTS", "matchOpposite": false, "items": [
                    { "type": "PORT_NUMBER", "value": 443 },
                    { "type": "PORT_NUMBER_RANGE", "start": 8000, "stop": 8100 }
                ] }
            } },
            "ipProtocolScope": { "ipVersion": "IPV4", "protocolFilter": {
                "type": "PRESET", "preset": { "name": "TCP_UDP" }
            } },
            "schedule": { "mode": "EVERY_WEEK", "repeatOnDays": ["MONDAY"],
                          "timeFilter": { "startTime": "20:00", "stopTime": "23:00" } }
        }),
    )
    .await;
    let client = connect(&server).await;
    let policies = site(&client).firewall_policies();

    let spec = evening_block();
    let policy = policies.create(&spec).await.unwrap();
    assert_eq!((policy.id.as_str(), &policy.spec), ("new", &spec));
    created.assert_async().await;
    assert!(TrafficFilter::ip_addresses(&["example.com"]).is_err());
}

#[tokio::test]
async fn changes_of_a_firewall_policy() {
    let server = console().await;
    let live = json!({
        "id": "p1", "index": 10000, "name": "Old", "enabled": true, "loggingEnabled": true,
        "action": { "type": "ALLOW", "allowReturnTraffic": true, "newActionField": 1 },
        "source": { "zoneId": "internal", "newSourceField": 2 },
        "destination": { "zoneId": "external" },
        "ipProtocolScope": { "ipVersion": "IPV4_AND_IPV6" },
        "reportFlowEnabled": false, "newField": { "a": 3 },
        "metadata": { "origin": "USER_DEFINED" }
    });
    let one = "firewall/policies/p1";
    reply(&server, GET, format!("{ON_SITE}/{one}"), live.clone()).await;
    let mut sent = live.clone();
    sent["enabled"] = json!(false);
    for read_only in ["id", "index", "metadata"] {
        sent.as_object_mut().unwrap().remove(read_only);
    }
    let update = expect(&server, PUT, one, sent, live.clone()).await;
    let patch = expect(&server, PATCH, one, json!({ "loggingEnabled": false }), live).await;
    let delete = server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{ON_SITE}/{one}"));
            then.status(200);
        })
        .await;
    let client = connect(&server).await;
    let policies = site(&client).firewall_policies();

    // An update sends back what this SDK doesn't know, but not read-only fields.
    let mut policy = policies.get("p1").await.unwrap();
    assert_eq!(policy.spec.action.kind(), "ALLOW");
    policy.spec.enabled = false;
    policies.update("p1", &policy.spec).await.unwrap();
    update.assert_async().await;
    policies.set_logging("p1", false).await.unwrap();
    patch.assert_async().await;
    policies.delete("p1").await.unwrap();
    delete.assert_async().await;
    // An empty ID would name the whole collection.
    assert!(matches!(policies.delete("").await, Err(UnifiError::InvalidInput(_))));
}

#[tokio::test]
async fn orders_of_policies_and_rules() {
    let server = console().await;
    let order = json!({ "orderedFirewallPolicyIds": {
        "beforeSystemDefined": ["p2", "p1"], "afterSystemDefined": []
    } });
    for write in [false, true] {
        let order = order.clone();
        server
            .mock_async(move |when, then| {
                let when = when
                    .method(if write { PUT } else { GET })
                    .path(format!("{ON_SITE}/firewall/policies/ordering"))
                    .query_param("sourceFirewallZoneId", "a")
                    .query_param("destinationFirewallZoneId", "b");
                if write {
                    when.json_body(order.clone());
                }
                then.status(200).json_body(order);
            })
            .await;
    }
    let rules = json!({ "orderedAclRuleIds": ["r2", "r1"] });
    reply(&server, GET, format!("{ON_SITE}/acl-rules/ordering"), rules.clone()).await;
    expect(&server, PUT, "acl-rules/ordering", rules.clone(), rules).await;
    let client = connect(&server).await;
    let site = site(&client);

    let order: PolicyOrder = site.firewall_policies().order("a", "b").await.unwrap();
    assert_eq!(order.before_system_defined, ["p2", "p1"]);
    assert_eq!(site.firewall_policies().set_order("a", "b", &order).await.unwrap(), order);
    let order = site.acl_rules().order().await.unwrap();
    assert_eq!(site.acl_rules().set_order(&order).await.unwrap(), ["r2", "r1"]);
}
