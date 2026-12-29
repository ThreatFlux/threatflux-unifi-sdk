use super::*;
use httpmock::Method::PATCH;
use threatflux_unifi_sdk::UnifiError;
use threatflux_unifi_sdk::official::{
    AclEndpoint, AclRuleSpec, DhcpConfiguration, DnsPolicySpec, FirewallAction, FirewallPolicySpec,
    FirewallSchedule, FirewallZoneSpec, GuestAccess, IpProtocolScope, Ipv4Configuration, MatchItem,
    NetworkApi, NetworkSpec, PolicyOrder, PortFilter, PortMatch, SiteApi, TrafficFilter,
    TrafficMatchingListSpec, VoucherRequest, WifiNetwork, WifiSecurity, WifiSpec,
};

const API: &str = "/proxy/network/integration/v1";
const ON_SITE: &str = "/proxy/network/integration/v1/sites/s1";
const KEY: &str = "key-1";

/// A page that holds everything there is.
fn page(items: Value) -> Value {
    let count = items.as_array().unwrap().len();
    json!({ "offset": 0, "limit": 200, "count": count, "totalCount": count, "data": items })
}

async fn console() -> MockServer {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{API}/info")).header("x-api-key", KEY);
            then.status(200).json_body(json!({ "applicationVersion": "11.1.65" }));
        })
        .await;
    server
}

async fn connect(server: &MockServer) -> UnifiClient {
    UnifiClient::connect_with_api_key(UnifiConfig::for_api_key(server.base_url()), KEY)
        .await
        .unwrap()
}

fn site(client: &UnifiClient) -> SiteApi<'_> {
    NetworkApi::new(client).site("s1").unwrap()
}

/// Expect a request body, and answer with it as a new resource.
async fn create<'a>(server: &'a MockServer, path: &str, body: Value) -> httpmock::Mock<'a> {
    let path = format!("{ON_SITE}/{path}");
    let mut created = body.clone();
    created["id"] = json!("new");
    created["metadata"] = json!({ "origin": "USER_DEFINED" });
    server
        .mock_async(move |when, then| {
            when.method(POST).path(path).header("x-api-key", KEY).json_body(body);
            then.status(201).json_body(created);
        })
        .await
}

#[tokio::test]
async fn lists_are_read_to_the_end() {
    let server = console().await;
    for (offset, items) in [(0, json!(["a", "b"])), (2, json!(["c"]))] {
        let data: Vec<Value> = items
            .as_array()
            .unwrap()
            .iter()
            .map(|name| json!({ "id": name, "name": name, "networkIds": [] }))
            .collect();
        server
            .mock_async(move |when, then| {
                when.method(GET)
                    .path(format!("{ON_SITE}/firewall/zones"))
                    .query_param("offset", offset.to_string())
                    .query_param("limit", "200")
                    .query_param("filter", "name.like('*')");
                then.status(200).json_body(json!({
                    "offset": offset, "limit": 200, "count": data.len(), "totalCount": 3, "data": data
                }));
            })
            .await;
    }
    reply(
        &server,
        GET,
        format!("{ON_SITE}/firewall/policies"),
        json!({ "offset": 0, "limit": 200, "count": 0, "totalCount": 4, "data": [] }),
    )
    .await;
    let client = connect(&server).await;
    let site = site(&client);

    let zones = site.firewall_zones().list_all(Some("name.like('*')")).await.unwrap();
    assert_eq!(zones.iter().map(|zone| zone.id.as_str()).collect::<Vec<_>>(), ["a", "b", "c"]);
    // An empty page is not "no policies" when the API says that there are four.
    let err = site.firewall_policies().list_all(None).await.unwrap_err();
    assert!(matches!(err, UnifiError::InvalidResponse(_)), "{err}");
}

#[tokio::test]
async fn sites_and_reference_lists() {
    let server = console().await;
    let sites = json!([{ "id": "s1", "internalReference": "default", "name": "Home" }]);
    reply(&server, GET, format!("{API}/sites"), page(sites)).await;
    reply(&server, GET, format!("{API}/countries"), page(json!([{ "code": "US", "name": "US" }])))
        .await;
    let apps = page(json!([{ "id": 262_256, "name": "YouTube" }]));
    reply(&server, GET, format!("{API}/dpi/applications"), apps).await;
    let categories = page(json!([{ "id": 4, "name": "Media streaming" }]));
    reply(&server, GET, format!("{API}/dpi/categories"), categories).await;
    let pending = json!([{
        "macAddress": "aa:bb:cc:dd:ee:ff", "ipAddress": "10.0.0.7", "model": "U7 Pro",
        "state": "PENDING_ADOPTION", "supported": true, "firmwareUpdatable": false, "features": []
    }]);
    reply(&server, GET, format!("{API}/pending-devices"), page(pending)).await;
    let tunnel = json!([{ "id": "t1", "type": "IPSEC", "name": "Office",
                          "metadata": { "origin": "DERIVED", "source": "SDWAN" } }]);
    reply(&server, GET, format!("{ON_SITE}/vpn/site-to-site-tunnels"), page(tunnel)).await;
    for path in [
        "wans",
        "vpn/servers",
        "radius/profiles",
        "device-tags",
        "switching/lags",
        "switching/mc-lag-domains",
        "switching/switch-stacks",
    ] {
        let item = json!([{ "id": "x1", "name": "x", "deviceIds": ["d1"] }]);
        reply(&server, GET, format!("{ON_SITE}/{path}"), page(item)).await;
    }
    reply(&server, GET, format!("{ON_SITE}/switching/lags/x1"), json!({ "id": "x1" })).await;
    let client = connect(&server).await;
    let api = NetworkApi::new(&client);

    assert_eq!(api.info().await.unwrap().application_version, "11.1.65");
    assert_eq!(api.countries().list_all(None).await.unwrap()[0].code, "US");
    assert_eq!(api.dpi_applications().list_all(None).await.unwrap()[0].id, 262_256);
    assert_eq!(api.dpi_categories().list_all(None).await.unwrap()[0].id, 4);
    assert_eq!(api.pending_devices().list_all(None).await.unwrap()[0].model, "U7 Pro");
    assert!(matches!(api.site_by_name("gone").await, Err(UnifiError::NotFound(_))));

    let site = api.site_by_name("default").await.unwrap();
    let tunnels = site.vpn_tunnels().list_all(None).await.unwrap();
    assert_eq!(tunnels[0].kind.as_deref(), Some("IPSEC"));
    assert_eq!(site.wans().list_all(None).await.unwrap().len(), 1);
    assert_eq!(site.vpn_servers().list_all(None).await.unwrap().len(), 1);
    assert_eq!(site.radius_profiles().list_all(None).await.unwrap().len(), 1);
    assert_eq!(site.device_tags().list_all(None).await.unwrap()[0].device_ids, ["d1"]);
    assert_eq!(site.lags().list_all(None).await.unwrap().len(), 1);
    assert_eq!(site.lags().get("x1").await.unwrap().id, "x1");
    assert_eq!(site.mc_lag_domains().list_all(None).await.unwrap().len(), 1);
    assert_eq!(site.switch_stacks().list_all(None).await.unwrap().len(), 1);
}

#[tokio::test]
async fn firewall_policies() {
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
    let live = json!({
        "id": "p1", "index": 10000, "name": "Old", "enabled": true, "loggingEnabled": true,
        "action": { "type": "ALLOW", "allowReturnTraffic": true, "newActionField": 1 },
        "source": { "zoneId": "internal", "newSourceField": 2 },
        "destination": { "zoneId": "external" },
        "ipProtocolScope": { "ipVersion": "IPV4_AND_IPV6" },
        "reportFlowEnabled": false, "newField": { "a": 3 },
        "metadata": { "origin": "USER_DEFINED" }
    });
    let one = format!("{ON_SITE}/firewall/policies/p1");
    reply(&server, GET, one.clone(), live.clone()).await;
    let mut sent = live.clone();
    sent["enabled"] = json!(false);
    for read_only in ["id", "index", "metadata"] {
        sent.as_object_mut().unwrap().remove(read_only);
    }
    let update = server
        .mock_async(|when, then| {
            when.method(PUT).path(one.clone()).json_body(sent);
            then.status(200).json_body(live.clone());
        })
        .await;
    let patch = server
        .mock_async(|when, then| {
            when.method(PATCH).path(one.clone()).json_body(json!({ "loggingEnabled": false }));
            then.status(200).json_body(live.clone());
        })
        .await;
    let delete = server
        .mock_async(|when, then| {
            when.method(DELETE).path(one);
            then.status(200);
        })
        .await;
    let client = connect(&server).await;
    let policies = site(&client).firewall_policies();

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
    let policy = policies.create(&spec).await.unwrap();
    assert_eq!((policy.id.as_str(), &policy.spec), ("new", &spec));
    created.assert_async().await;
    assert!(TrafficFilter::ip_addresses(&["example.com"]).is_err());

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
    server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{ON_SITE}/acl-rules/ordering")).json_body(rules.clone());
            then.status(200).json_body(rules);
        })
        .await;
    let client = connect(&server).await;
    let site = site(&client);

    let order: PolicyOrder = site.firewall_policies().order("a", "b").await.unwrap();
    assert_eq!(order.before_system_defined, ["p2", "p1"]);
    assert_eq!(site.firewall_policies().set_order("a", "b", &order).await.unwrap(), order);
    let order = site.acl_rules().order().await.unwrap();
    assert_eq!(site.acl_rules().set_order(&order).await.unwrap(), ["r2", "r1"]);
}

#[tokio::test]
async fn networks_and_wifi() {
    let server = console().await;
    create(
        &server,
        "networks",
        json!({
            "management": "GATEWAY", "name": "Lab", "enabled": true, "vlanId": 30,
            "isolationEnabled": false, "internetAccessEnabled": true,
            "cellularBackupEnabled": false, "mdnsForwardingEnabled": false,
            "ipv4Configuration": {
                "hostIpAddress": "10.30.0.1", "prefixLength": 24, "autoScaleEnabled": false,
                "dhcpConfiguration": {
                    "mode": "SERVER", "leaseTimeSeconds": 86400,
                    "pingConflictDetectionEnabled": true,
                    "ipAddressRange": { "start": "10.30.0.10", "stop": "10.30.0.99" }
                }
            }
        }),
    )
    .await;
    create(
        &server,
        "wifi/broadcasts",
        json!({
            "type": "STANDARD", "name": "Lab", "enabled": true,
            "network": { "type": "SPECIFIC", "networkId": "n1" },
            "securityConfiguration": {
                "type": "WPA2_WPA3_PERSONAL", "passphrase": "a long passphrase",
                "pmfMode": "OPTIONAL", "wpa3FastRoamingEnabled": false,
                "saeConfiguration": { "anticloggingThresholdSeconds": 5, "syncTimeSeconds": 5 }
            },
            "clientIsolationEnabled": false, "hideName": false, "uapsdEnabled": false,
            "multicastToUnicastConversionEnabled": false,
            "broadcastingFrequenciesGHz": [2.4, 5.0], "arpProxyEnabled": false,
            "bssTransitionEnabled": true, "advertiseDeviceName": false
        }),
    )
    .await;
    let networks = json!([{
        "id": "n1", "management": "GATEWAY", "name": "Default", "enabled": true, "vlanId": 1,
        "default": true, "metadata": { "origin": "SYSTEM_DEFINED" }, "zoneId": "z1"
    }]);
    reply(&server, GET, format!("{ON_SITE}/networks"), page(networks)).await;
    let references = json!({ "referenceResources": [
        { "resourceType": "WIFI", "referenceCount": 1, "references": [{ "referenceId": "w1" }] }
    ] });
    reply(&server, GET, format!("{ON_SITE}/networks/n1/references"), references).await;
    let force = server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{ON_SITE}/networks/n1")).query_param("force", "true");
            then.status(200);
        })
        .await;
    let client = connect(&server).await;
    let site = site(&client);

    let ipv4 = Ipv4Configuration::new("10.30.0.1", 24).with_dhcp(DhcpConfiguration::server(
        "10.30.0.10",
        "10.30.0.99",
        86400,
    ));
    let lab = site.networks().create(&NetworkSpec::gateway("Lab", 30, ipv4)).await.unwrap();
    assert_eq!(lab.metadata.unwrap().origin, "USER_DEFINED");
    let security = WifiSecurity::wpa2_and_wpa3("a long passphrase");
    let wifi = WifiSpec::new("Lab", security, WifiNetwork::specific("n1"));
    let wifi = site.wifi().create(&wifi).await.unwrap();
    assert!(!format!("{wifi:?}").contains("a long passphrase"));

    assert_eq!(site.networks().list_all(None).await.unwrap()[0].name, "Default");
    let references = site.networks().references("n1").await.unwrap();
    assert_eq!(references.reference_resources[0].resource_type, "WIFI");
    site.networks().force_delete("n1").await.unwrap();
    force.assert_async().await;
}

#[tokio::test]
async fn acl_rules_dns_policies_zones_and_lists() {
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
    let records = [
        (
            DnsPolicySpec::a("a.lan", "10.0.0.1", 60),
            json!({ "type": "A_RECORD", "domain": "a.lan", "ipv4Address": "10.0.0.1", "ttlSeconds": 60 }),
        ),
        (
            DnsPolicySpec::aaaa("a.lan", "fd00::1", 60),
            json!({ "type": "AAAA_RECORD", "domain": "a.lan", "ipv6Address": "fd00::1", "ttlSeconds": 60 }),
        ),
        (
            DnsPolicySpec::cname("b.lan", "a.lan", 60),
            json!({ "type": "CNAME_RECORD", "domain": "b.lan", "targetDomain": "a.lan", "ttlSeconds": 60 }),
        ),
        (
            DnsPolicySpec::mx("lan", "mx.lan", 10),
            json!({ "type": "MX_RECORD", "domain": "lan", "mailServerDomain": "mx.lan", "priority": 10 }),
        ),
        (
            DnsPolicySpec::txt("lan", "v=spf1 -all"),
            json!({ "type": "TXT_RECORD", "domain": "lan", "text": "v=spf1 -all" }),
        ),
        (
            DnsPolicySpec::srv("lan", "_sip", "_tcp", "pbx.lan", 5060),
            json!({ "type": "SRV_RECORD", "domain": "lan", "service": "_sip", "protocol": "_tcp",
                 "serverDomain": "pbx.lan", "port": 5060, "priority": 0, "weight": 0 }),
        ),
        (
            DnsPolicySpec::forward("corp.example", "10.9.0.53"),
            json!({ "type": "FORWARD_DOMAIN", "domain": "corp.example", "ipAddress": "10.9.0.53" }),
        ),
    ];
    for (_, body) in &records {
        let mut body = body.clone();
        body["enabled"] = json!(true);
        create(&server, "dns/policies", body).await;
    }
    let client = connect(&server).await;
    let site = site(&client);

    let mut rule = AclRuleSpec::ipv4("No SMB", "BLOCK");
    rule.destination_filter = Some(AclEndpoint::ports(&[445]));
    rule.protocol_filter = Some(vec!["TCP".to_string()]);
    site.acl_rules().create(&rule).await.unwrap();
    let mut rule = AclRuleSpec::mac("Printer", "ALLOW", "n1");
    rule.source_filter = Some(AclEndpoint::mac_addresses(&["aa:bb:cc:dd:ee:ff"]));
    site.acl_rules().create(&rule).await.unwrap();

    let zone = FirewallZoneSpec::new("IoT", vec!["n2".to_string()]);
    assert_eq!(site.firewall_zones().create(&zone).await.unwrap().spec, zone);
    let items = ["10.0.0.0/24", "10.1.0.1-10.1.0.9"].map(|ip| MatchItem::ip(ip).unwrap());
    let list = TrafficMatchingListSpec::ipv4("Servers", items.to_vec());
    assert_eq!(site.traffic_matching_lists().create(&list).await.unwrap().spec, list);
    for (spec, _) in &records {
        assert_eq!(&site.dns_policies().create(spec).await.unwrap().spec, spec);
    }
}

#[tokio::test]
async fn devices_and_clients() {
    let server = console().await;
    let device = json!({
        "id": "d1", "macAddress": "aa:bb:cc:dd:ee:ff", "ipAddress": "10.0.0.2", "name": "Switch",
        "model": "USW Pro 24", "state": "ONLINE", "supported": true, "firmwareVersion": "7.1.26",
        "firmwareUpdatable": false, "features": { "switching": {} },
        "interfaces": { "ports": [{ "idx": 1, "state": "UP" }] }
    });
    reply(&server, GET, format!("{ON_SITE}/devices/d1"), device.clone()).await;
    let expect = |method, path: &str, body: Value, answer: Value| {
        let path = format!("{ON_SITE}/{path}");
        server.mock_async(move |when, then| {
            when.method(method).path(path).json_body(body);
            then.status(200).json_body(answer);
        })
    };
    let adopt = json!({ "macAddress": "aa:bb:cc:dd:ee:ff", "ignoreDeviceLimit": false });
    expect(POST, "devices", adopt, device).await;
    let restart =
        expect(POST, "devices/d1/actions", json!({ "action": "RESTART" }), Value::Null).await;
    let port = json!({ "action": "POWER_CYCLE" });
    let port = expect(POST, "devices/d1/interfaces/ports/3/actions", port, Value::Null).await;
    let statistics = json!({ "uptimeSec": 60, "cpuUtilizationPct": 12.5,
                             "uplink": { "txRateBps": 5, "rxRateBps": 6 }, "interfaces": {} });
    reply(&server, GET, format!("{ON_SITE}/devices/d1/statistics/latest"), statistics).await;
    let clients = json!([
        { "type": "WIRELESS", "id": "c1", "name": "Phone", "macAddress": "11:22:33:44:55:66",
          "uplinkDeviceId": "d1", "access": { "type": "GUEST", "authorized": false } },
        { "type": "TELEPORT", "id": "c2", "name": "Laptop", "access": { "type": "DEFAULT" } }
    ]);
    reply(&server, GET, format!("{ON_SITE}/clients"), page(clients)).await;
    let authorize = json!({
        "action": "AUTHORIZE_GUEST_ACCESS", "timeLimitMinutes": 60, "dataUsageLimitMBytes": 500
    });
    let granted = json!({ "action": "AUTHORIZE_GUEST_ACCESS", "grantedAuthorization": {} });
    expect(POST, "clients/c1/actions", authorize, granted).await;
    let client = connect(&server).await;
    let site = site(&client);

    let devices = site.devices();
    let device = devices.get("d1").await.unwrap();
    assert_eq!(device.extra["interfaces"]["ports"][0]["idx"], 1);
    devices.adopt("aa:bb:cc:dd:ee:ff", false).await.unwrap();
    devices.restart("d1").await.unwrap();
    restart.assert_async().await;
    devices.power_cycle_port("d1", 3).await.unwrap();
    port.assert_async().await;
    assert_eq!(devices.statistics("d1").await.unwrap().uplink.unwrap().rx_rate_bps, Some(6));

    let clients = site.clients().list_all(None).await.unwrap();
    assert_eq!((clients[1].kind.as_str(), &clients[1].mac_address), ("TELEPORT", &None));
    let access = GuestAccess {
        time_limit_minutes: Some(60),
        data_usage_limit_mbytes: Some(500),
        ..GuestAccess::default()
    };
    let granted = site.clients().authorize_guest("c1", &access).await.unwrap();
    assert!(granted.get("grantedAuthorization").is_some());
}

#[tokio::test]
async fn hotspot() {
    let server = console().await;
    let voucher = json!({
        "id": "v1", "createdAt": "2026-12-01T10:00:00Z", "name": "Visitors", "code": "4861409510",
        "authorizedGuestCount": 0, "expired": false, "timeLimitMinutes": 1440
    });
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{ON_SITE}/hotspot/vouchers")).json_body(json!({
                "count": 2, "name": "Visitors", "timeLimitMinutes": 1440
            }));
            then.status(201).json_body(json!({ "vouchers": [voucher, voucher] }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(DELETE)
                .path(format!("{ON_SITE}/hotspot/vouchers"))
                .query_param("filter", "expired.eq(true)");
            then.status(200).json_body(json!({ "vouchersDeleted": 7 }));
        })
        .await;
    let guests = json!([{
        "id": "g1", "macAddress": "11:22:33:44:55:66", "authorization": { "voucherId": "v1" },
        "guestDetails": { "email": "guest@example.com" }
    }]);
    reply(&server, GET, format!("{ON_SITE}/hotspot/guests"), page(guests)).await;
    let count = json!({ "unauthorizedGuestDeviceCount": 3 });
    let all = reply(&server, DELETE, format!("{ON_SITE}/hotspot/guests"), count).await;
    let client = connect(&server).await;
    let site = site(&client);

    let mut request = VoucherRequest::new("Visitors", 1440);
    request.count = Some(2);
    assert_eq!(site.vouchers().create(&request).await.unwrap()[1].code, "4861409510");
    assert_eq!(site.vouchers().delete_matching("expired.eq(true)").await.unwrap(), 7);
    assert_eq!(site.guests().list_all(None).await.unwrap()[0].id, "g1");

    // Without a filter, this would end the access of every guest.
    assert!(matches!(
        site.guests().unauthorize_matching(" ").await,
        Err(UnifiError::InvalidInput(_))
    ));
    assert_eq!(all.calls_async().await, 0);
}

#[tokio::test]
async fn errors() {
    let server = console().await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{ON_SITE}/firewall/zones"));
            then.status(400).json_body(json!({
                "statusCode": 400, "statusName": "BAD_REQUEST",
                "code": "api.firewall.zone-based-firewall-not-configured",
                "message": "Zone Based Firewall is not configured",
                "requestPath": "/integration/v1/sites/s1/firewall/zones"
            }));
        })
        .await;
    let client = connect(&server).await;
    let err = site(&client).firewall_zones().list_all(None).await.unwrap_err();
    assert!(
        matches!(&err, UnifiError::ApiError { code, .. } if code.ends_with("not-configured")),
        "{err}"
    );

    let session = super::connect(&server).await;
    let err = NetworkApi::new(&session).info().await.unwrap_err();
    assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
}

#[tokio::test]
async fn a_name_that_fits_two_sites_is_refused() {
    let server = console().await;
    let sites = json!([
        { "id": "s0", "internalReference": "abc1", "name": "Office" },
        { "id": "s1", "internalReference": "abc2", "name": "Office" },
        { "id": "s2", "internalReference": "abc3", "name": "Shop" },
        { "id": "s3", "internalReference": "abc4", "name": "abc2" }
    ]);
    reply(&server, GET, format!("{API}/sites"), page(sites)).await;
    let used = reply(&server, GET, format!("{ON_SITE}/networks"), page(json!([]))).await;
    let client = connect(&server).await;
    let api = NetworkApi::new(&client);

    let err = api.site_by_name("Office").await.unwrap_err();
    assert!(matches!(err, UnifiError::InvalidInput(_)), "{err}");
    assert!(err.to_string().contains("use the site's ID"), "{err}");
    api.site_by_name("Shop").await.unwrap();
    // The private API's name is unique and goes first.
    let site = api.site_by_name("abc2").await.unwrap();
    site.networks().list_all(None).await.unwrap();
    used.assert_async().await;
}

#[tokio::test]
async fn unexpected_replies_are_errors() {
    let server = console().await;
    let client = connect(&server).await;
    let site = site(&client);
    let voucher = VoucherRequest::new("Visitors", 60);
    for body in [json!([]), json!("x"), json!(1), json!(null), json!({})] {
        let mock = server
            .mock_async(|when, then| {
                when.path_prefix(ON_SITE);
                then.status(200).json_body(body.clone());
            })
            .await;
        let policies = site.firewall_policies();
        let errors = [
            policies.order("a", "b").await.unwrap_err(),
            policies.set_order("a", "b", &PolicyOrder::default()).await.unwrap_err(),
            site.acl_rules().order().await.unwrap_err(),
            site.acl_rules().set_order(&[]).await.unwrap_err(),
            site.vouchers().create(&voucher).await.unwrap_err(),
            // Nothing says how many were deleted, which is not the same as none.
            site.vouchers().delete_matching("expired.eq(true)").await.unwrap_err(),
            site.guests().unauthorize_matching("expired.eq(true)").await.unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, UnifiError::InvalidResponse(_)), "{body}: {err}");
        }
        mock.delete_async().await;
    }
}

#[tokio::test]
async fn wans_can_not_be_filtered() {
    let server = console().await;
    let wans = reply(&server, GET, format!("{ON_SITE}/wans"), page(json!([]))).await;
    let client = connect(&server).await;
    let err = site(&client).wans().list_all(Some("name.eq('x')")).await.unwrap_err();
    assert!(matches!(err, UnifiError::InvalidInput(_)), "{err}");
    wans.assert_calls_async(0).await;
}
