use super::*;
use threatflux_unifi_sdk::official::NetworkApi;
use threatflux_unifi_sdk::site_manager::{
    MetricInterval, MetricQuery, MetricRange, SiteManagerClient,
};
use threatflux_unifi_sdk::{Method, UnifiError};

fn client(server: &MockServer) -> SiteManagerClient {
    SiteManagerClient::with_base_url("cloud-key", &server.base_url()).unwrap()
}

/// Wrap data in the reply envelope of the service.
fn data(data: Value) -> Value {
    json!({ "data": data, "httpStatusCode": 200, "traceId": "a7dc15e0eb4527142d7823515b15f87d" })
}

#[tokio::test]
async fn hosts_sites_and_devices() {
    let server = MockServer::start_async().await;
    let mut last = data(json!([{ "id": "h2", "type": "network-server" }]));
    server
        .mock_async(|when, then| {
            when.method(GET)
                .path("/v1/hosts")
                .header("x-api-key", "cloud-key")
                .query_param("nextToken", "t2");
            then.status(200).json_body(last.clone());
        })
        .await;
    last["data"] = json!([{
        "id": "h1", "type": "console", "ipAddress": "203.0.113.1", "owner": true,
        "isBlocked": false, "registrationTime": "2024-04-17T07:27:14Z",
        "reportedState": { "hostname": "udm" }
    }]);
    last["nextToken"] = json!("t2");
    server
        .mock_async(|when, then| {
            when.method(GET).path("/v1/hosts").query_param_missing("nextToken");
            then.status(200).json_body(last);
        })
        .await;
    let sites = data(json!([{ "siteId": "s1", "hostId": "h1", "meta": { "name": "default" } }]));
    reply(&server, GET, "/v1/sites".into(), sites).await;
    server
        .mock_async(|when, then| {
            when.method(GET).path("/v1/devices").query_param("hostIds[]", "h1");
            then.status(200).json_body(data(json!([{
                "hostId": "h1", "hostName": "Home", "devices": [{ "id": "d1" }],
                "updatedAt": "2025-06-17T02:45:58Z"
            }])));
        })
        .await;
    let cloud = client(&server);

    let hosts = cloud.hosts().await.unwrap();
    assert_eq!(hosts.iter().map(|host| host.id.as_str()).collect::<Vec<_>>(), ["h1", "h2"]);
    assert_eq!(hosts[0].extra["reportedState"]["hostname"], "udm");
    assert_eq!(cloud.sites().await.unwrap()[0].host_id, "h1");
    let devices = cloud.devices(&["h1".to_string()]).await.unwrap();
    assert_eq!(devices[0].devices.len(), 1);
    assert!(!format!("{cloud:?}").contains("cloud-key"));
}

#[tokio::test]
async fn isp_metrics() {
    let server = MockServer::start_async().await;
    let metrics = json!([{ "metricType": "1h", "hostId": "h1", "siteId": "s1", "periods": [{}] }]);
    server
        .mock_async(|when, then| {
            when.method(GET).path("/v1/isp-metrics/1h").query_param("duration", "7d");
            then.status(200).json_body(data(metrics.clone()));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1/isp-metrics/5m/query")
                .json_body(json!({ "sites": [{ "hostId": "h1", "siteId": "s1" }] }));
            then.status(200).json_body(data(json!({ "metrics": metrics })));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/v1/isp-metrics/5m/query")
                .json_body(json!({ "sites": [{ "hostId": "h2", "siteId": "s2" }] }));
            then.status(200).json_body(data(json!({
                "metrics": [], "status": "partialSuccess", "message": "site s2 not found"
            })));
        })
        .await;
    let cloud = client(&server);

    let range = MetricRange::Last("7d".to_string());
    assert_eq!(cloud.isp_metrics(MetricInterval::OneHour, &range).await.unwrap().len(), 1);
    let mut query = MetricQuery {
        host_id: "h1".to_string(),
        site_id: "s1".to_string(),
        begin_timestamp: None,
        end_timestamp: None,
    };
    let interval = MetricInterval::FiveMinutes;
    let found = cloud.query_isp_metrics(interval, std::slice::from_ref(&query)).await.unwrap();
    assert_eq!(found[0].periods.len(), 1);
    query.host_id = "h2".to_string();
    query.site_id = "s2".to_string();
    let err = cloud.query_isp_metrics(interval, &[query]).await.unwrap_err();
    assert!(err.to_string().contains("site s2 not found"), "{err}");
}

#[tokio::test]
async fn sd_wan() {
    let server = MockServer::start_async().await;
    let config = json!({ "id": "w1", "name": "Offices", "type": "sdwan-hbsp" });
    reply(&server, GET, "/v1/sd-wan-configs".into(), data(json!([config]))).await;
    reply(&server, GET, "/v1/sd-wan-configs/w1".into(), data(config)).await;
    let status = data(json!({ "generateStatus": "OK" }));
    reply(&server, GET, "/v1/sd-wan-configs/w1/status".into(), status).await;
    let cloud = client(&server);

    assert_eq!(cloud.sd_wan_configs().await.unwrap()[0].id, "w1");
    assert_eq!(cloud.sd_wan_config("w1").await.unwrap().name.as_deref(), Some("Offices"));
    assert_eq!(cloud.sd_wan_status("w1").await.unwrap()["generateStatus"], "OK");
}

#[tokio::test]
async fn the_network_api_works_through_the_cloud() {
    let server = MockServer::start_async().await;
    let console = "/v1/connector/consoles/h1:123/proxy/network/integration/v1";
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{console}/info")).header("x-api-key", "cloud-key");
            then.status(200).json_body(json!({ "applicationVersion": "11.1.65" }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{console}/sites/s1/networks"));
            then.status(429).header("retry-after", "20");
        })
        .await;
    let cloud = client(&server);
    let api = NetworkApi::through_cloud(&cloud, "h1:123");
    assert_eq!(api.info().await.unwrap().application_version, "11.1.65");
    let err = api.site("s1").unwrap().networks().list_all(None).await.unwrap_err();
    assert!(matches!(err, UnifiError::RateLimited { retry_after_secs: Some(20) }), "{err}");
    // A path can't reach another console.
    let err =
        cloud.console_request::<Value>("h1", Method::GET, "../h2/x", &[], None).await.unwrap_err();
    assert!(matches!(err, UnifiError::InvalidInput(_)), "{err}");
}

#[tokio::test]
async fn the_api_key_is_not_sent_to_another_origin() {
    let server = MockServer::start_async().await;
    let other = MockServer::start_async().await;
    let mut anything = Vec::new();
    for server in [&server, &other] {
        anything.push(
            server
                .mock_async(|when, then| {
                    when.any_request();
                    then.status(200).json_body(data(json!([])));
                })
                .await,
        );
    }
    let cloud = client(&server);
    let host = other.address();
    for path in [
        format!("http://{host}/v1/hosts"),
        format!("//{host}/v1/hosts"),
        format!("///{host}/v1/hosts"),
        format!("\\{host}/v1/hosts"),
        format!("/\\{host}/v1/hosts"),
        format!("\\\\{host}/v1/hosts"),
    ] {
        let err = cloud.request::<Value>(Method::GET, &path, &[], None).await.unwrap_err();
        assert!(matches!(err, UnifiError::InvalidInput(_)), "{path}: {err}");
    }
    for mock in anything {
        mock.assert_calls_async(0).await;
    }
}

#[tokio::test]
async fn local_and_cloud_take_the_same_paths() {
    let local = unifi_os().await;
    let cloud = MockServer::start_async().await;
    let api_path = "/proxy/network/integration/v1";
    let info = json!({ "applicationVersion": "11.1.65" });
    let cloud_path = format!("/v1/connector/consoles/h1:123{api_path}");
    reply(&local, GET, format!("{api_path}/info"), info.clone()).await;
    reply(&cloud, GET, format!("{cloud_path}/info"), info).await;
    let sites = [(&local, api_path), (&cloud, cloud_path.as_str())].map(|(server, path)| {
        server.mock_async(move |when, then| {
            when.method(GET)
                .path(format!("{path}/sites"))
                .query_param("limit", "5")
                .query_param("offset", "1");
            then.status(200).json_body(json!([]));
        })
    });
    for mock in sites {
        mock.await;
    }
    let config = UnifiConfig::for_api_key(local.base_url());
    let controller = UnifiClient::connect_with_api_key(config, "key-1").await.unwrap();
    let account = client(&cloud);

    let apis = [NetworkApi::new(&controller), NetworkApi::through_cloud(&account, "h1:123")];
    for api in apis {
        for path in ["info", "/info", "sites/../info"] {
            let info: Value = api.request(Method::GET, path, &[], None).await.unwrap();
            assert_eq!(info["applicationVersion"], "11.1.65", "{path}");
        }
        let offset = [("offset", "1".to_string())];
        let _: Value = api.request(Method::GET, "sites?limit=5", &offset, None).await.unwrap();
        for path in [
            "../../api/s/default/stat/health",
            "../v1/info",
            "..",
            "../../../../h1:123/proxy/network/integration/v1/info",
            "a/%2e%2e/%2E%2E/x",
            "//info",
            "http:info",
        ] {
            let err = api.request::<Value>(Method::GET, path, &[], None).await.unwrap_err();
            assert!(matches!(err, UnifiError::InvalidInput(_)), "{path}: {err}");
        }
    }
}

#[tokio::test]
async fn a_base_path_is_kept() {
    let server = MockServer::start_async().await;
    reply(&server, GET, "/ui/v1/sites".into(), data(json!([]))).await;
    reply(&server, GET, "/ui/v1/connector/consoles/h1/x".into(), json!(1)).await;
    for base in ["/ui", "/ui/"] {
        let cloud = SiteManagerClient::with_base_url("k", &server.url(base)).unwrap();
        assert!(cloud.sites().await.unwrap().is_empty());
        let reply: Value = cloud.console_request("h1", Method::GET, "x", &[], None).await.unwrap();
        assert_eq!(reply, 1);
    }
    let err = SiteManagerClient::with_base_url("k", "localhost:8080").unwrap_err();
    assert!(matches!(err, UnifiError::InvalidUrl(_)), "{err}");
}

#[tokio::test]
async fn a_list_that_goes_in_circles_is_an_error() {
    let server = MockServer::start_async().await;
    for (token, next) in [("a", "b"), ("b", "a")] {
        server
            .mock_async(|when, then| {
                when.method(GET).path("/v1/sites").query_param("nextToken", token);
                then.status(200).json_body(json!({ "data": [], "nextToken": next }));
            })
            .await;
    }
    let first = server
        .mock_async(|when, then| {
            when.method(GET).path("/v1/sites").query_param_missing("nextToken");
            then.status(200).json_body(json!({ "data": [], "nextToken": "a" }));
        })
        .await;
    let read = client(&server);
    let read = tokio::time::timeout(std::time::Duration::from_secs(10), read.sites());
    let err = read.await.expect("the list ends").unwrap_err();
    assert!(matches!(err, UnifiError::InvalidResponse(_)), "{err}");
    first.assert_calls_async(1).await;
}

#[tokio::test]
async fn metrics_of_an_unexpected_shape_are_an_error() {
    let server = MockServer::start_async().await;
    for body in [json!([]), json!("x"), json!({})] {
        let mock =
            reply(&server, POST, "/v1/isp-metrics/1h/query".into(), data(body.clone())).await;
        let err = client(&server)
            .query_isp_metrics(MetricInterval::OneHour, &[])
            .await
            .expect_err("no metrics");
        assert!(matches!(err, UnifiError::InvalidResponse(_)), "{body}: {err}");
        mock.delete_async().await;
    }
    // The request changes nothing, though it is a POST.
    server
        .mock_async(|when, then| {
            when.method(POST);
            then.status(200).body("not JSON");
        })
        .await;
    let query = client(&server);
    let err = query.query_isp_metrics(MetricInterval::OneHour, &[]).await.expect_err("no metrics");
    assert!(matches!(err, UnifiError::InvalidResponse(_)), "{err}");
}
