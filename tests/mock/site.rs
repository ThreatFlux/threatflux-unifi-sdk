use super::*;
use threatflux_unifi_sdk::models::site::SystemLogQuery;
use threatflux_unifi_sdk::{BackupService, SiteService, UnifiError};

#[tokio::test]
async fn sites_and_health() {
    let server = unifi_os().await;
    let sites = json!([
        { "_id": "s1", "name": "other", "desc": "Branch" },
        { "_id": "s2", "name": "default", "desc": "Home", "role": "admin" }
    ]);
    reply(&server, GET, "/proxy/network/api/self/sites".into(), envelope(sites)).await;
    let health = json!([
        { "subsystem": "wlan", "status": "ok", "num_user": 3, "num_guest": 1, "num_iot": 0 },
        { "subsystem": "wan", "status": "ok", "wan_ip": "203.0.113.9", "rx_bytes-r": 900 }
    ]);
    reply(&server, GET, format!("{SITE}/stat/health"), envelope(health.clone())).await;
    let stats = json!([{ "_id": "s2", "name": "default", "health": health }]);
    reply(&server, GET, "/proxy/network/api/stat/sites".into(), envelope(stats)).await;
    let client = connect(&server).await;
    let site = SiteService::new(&client);

    assert_eq!(site.list().await.unwrap().len(), 2);
    assert_eq!(site.get_current().await.unwrap().display_name(), "Home");
    let health = site.get_health().await.unwrap();
    assert_eq!((health.name.as_str(), health.health.unwrap().len()), ("default", 2));
    let stats = site.get_stats().await.unwrap();
    assert_eq!((stats.num_clients, stats.num_guests, stats.wan_rx_bytes), (4, 1, 900));
}

#[tokio::test]
async fn events_and_alarms_fall_back_to_the_system_log() {
    let server = unifi_os().await;
    let log = server
        .mock_async(|when, then| {
            when.method(POST)
                .path(format!("{SITE_V2}/system-log/all"))
                .json_body_includes(r#"{"type":"GENERAL","searchText":"","pageNumber":0}"#);
            then.status(200).json_body(json!({
                "data": [{
                    "id": "e1", "category": "SECURITY", "event": "THREAT", "severity": "HIGH",
                    "timestamp": 1_766_000_000_000_i64, "key": "THREAT_DETECTED",
                    "message_raw": "{SRC} blocked", "parameters": { "SRC": { "ip": "10.0.0.2" } }
                }],
                "page_number": 0, "total_element_count": 1, "total_page_count": 1
            }));
        })
        .await;
    let client = connect(&server).await;
    let site = SiteService::new(&client);

    assert_eq!(site.get_events(Some(5)).await.unwrap()[0]["event"], "THREAT");
    let alarm = &site.get_alarms().await.unwrap()[0];
    assert_eq!(alarm["parameters"]["SRC"]["ip"], "10.0.0.2");
    let page = site.system_log(&SystemLogQuery::default()).await.unwrap();
    assert_eq!(page.data[0].severity.as_deref(), Some("HIGH"));
    log.assert_calls_async(3).await;
}

#[tokio::test]
async fn every_alarm_of_the_system_log_is_returned_once() {
    let server = unifi_os().await;
    let entries = |ids: std::ops::Range<u32>| -> Value {
        ids.map(|id| json!({ "id": format!("e{id}"), "severity": "HIGH" })).collect()
    };
    // The second page repeats an entry of the first, as after a new alarm.
    for (page, data) in [(0, entries(0..100)), (1, entries(99..101))] {
        server
            .mock_async(move |when, then| {
                when.method(POST)
                    .path(format!("{SITE_V2}/system-log/all"))
                    .json_body_includes(json!({ "pageNumber": page, "pageSize": 100 }).to_string());
                then.status(200).json_body(json!({
                    "data": data, "page_number": page,
                    "total_element_count": 101, "total_page_count": 2
                }));
            })
            .await;
    }
    let client = connect(&server).await;
    let site = SiteService::new(&client);

    let ids = |entries: Vec<Value>| -> Vec<String> {
        entries.iter().map(|entry| entry["id"].as_str().unwrap().to_string()).collect()
    };
    let expected = |count: u32| (0..count).map(|id| format!("e{id}")).collect::<Vec<_>>();
    assert_eq!(ids(site.get_alarms().await.unwrap()), expected(101));
    assert_eq!(ids(site.get_events(Some(30)).await.unwrap()), expected(30));
    assert_eq!(ids(site.get_events(Some(500)).await.unwrap()), expected(101));
}

#[tokio::test]
async fn backups_are_downloaded_unchanged() {
    let server = unifi_os().await;
    let bytes = [0x1f, 0x8b, 0x00, 0xff, 0xfe];
    server
        .mock_async(|when, then| {
            when.method(GET).path("/proxy/network/dl/autobackup/auto%201.unf");
            then.status(200).body(bytes);
        })
        .await;
    let client = connect(&server).await;
    let backup = BackupService::new(&client);
    assert_eq!(backup.download_bytes("auto 1.unf").await.unwrap(), bytes);
    assert!(backup.download_bytes("..").await.is_err());
}

#[tokio::test]
async fn an_unreadable_reply_to_a_search_is_no_change() {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(POST).path_includes("/default/");
            then.status(200).body("not JSON");
        })
        .await;
    let client = connect(&server).await;
    let searches = [
        SiteService::new(&client).system_log(&SystemLogQuery::default()).await.map(drop),
        BackupService::new(&client).list().await.map(drop),
    ];
    for search in searches {
        assert!(matches!(search, Err(UnifiError::InvalidResponse(_))), "{search:?}");
    }
    let archived = SiteService::new(&client).archive_alarms().await;
    assert!(matches!(archived, Err(UnifiError::UnreadableReply(_))), "{archived:?}");
}
