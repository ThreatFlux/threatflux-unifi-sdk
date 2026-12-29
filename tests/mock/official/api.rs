use super::*;
use threatflux_unifi_sdk::official::{PolicyOrder, VoucherRequest};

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
    // Nor can a list have more items than the API says.
    let rules = json!({ "offset": 0, "limit": 200, "count": 1, "totalCount": 0, "data": [{
        "id": "l", "name": "l", "type": "PORTS", "items": []
    }] });
    reply(&server, GET, format!("{ON_SITE}/traffic-matching-lists"), rules).await;
    let err = site.traffic_matching_lists().list_all(None).await.unwrap_err();
    assert!(err.to_string().contains("1 items instead of 0"), "{err}");
}

#[tokio::test]
async fn reference_lists() {
    let server = console().await;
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
    let client = connect(&server).await;
    let api = NetworkApi::new(&client);

    assert_eq!(api.info().await.unwrap().application_version, "11.1.65");
    assert_eq!(api.countries().list_all(None).await.unwrap()[0].code, "US");
    assert_eq!(api.dpi_applications().list_all(None).await.unwrap()[0].id, 262_256);
    assert_eq!(api.dpi_categories().list_all(None).await.unwrap()[0].id, 4);
    assert_eq!(api.pending_devices().list_all(None).await.unwrap()[0].model, "U7 Pro");
}

#[tokio::test]
async fn lists_of_a_site() {
    let server = console().await;
    let sites = json!([{ "id": "s1", "internalReference": "default", "name": "Home" }]);
    reply(&server, GET, format!("{API}/sites"), page(sites)).await;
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

    let session = super::super::connect(&server).await;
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
            site.acl_rules().order().await.unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, UnifiError::InvalidResponse(_)), "{body}: {err}");
        }
        let errors = [
            policies.set_order("a", "b", &PolicyOrder::default()).await.unwrap_err(),
            site.acl_rules().set_order(&[]).await.unwrap_err(),
            site.vouchers().create(&voucher).await.unwrap_err(),
            // Nothing says how many were deleted, which is not the same as none.
            site.vouchers().delete_matching("expired.eq(true)").await.unwrap_err(),
            site.guests().unauthorize_matching("expired.eq(true)").await.unwrap_err(),
        ];
        for err in errors {
            assert!(matches!(err, UnifiError::UnreadableReply(_)), "{body}: {err}");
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
