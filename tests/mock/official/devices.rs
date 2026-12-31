use super::*;
use threatflux_unifi_sdk::official::GuestAccess;

#[tokio::test]
async fn devices() {
    let server = console().await;
    let device = json!({
        "id": "d1", "macAddress": "aa:bb:cc:dd:ee:ff", "ipAddress": "10.0.0.2", "name": "Switch",
        "model": "USW Pro 24", "state": "ONLINE", "supported": true, "firmwareVersion": "7.1.26",
        "firmwareUpdatable": false, "features": { "switching": {} },
        "interfaces": { "ports": [{ "idx": 1, "state": "UP" }] }
    });
    reply(&server, GET, format!("{ON_SITE}/devices/d1"), device.clone()).await;
    let adopt = json!({ "macAddress": "aa:bb:cc:dd:ee:ff", "ignoreDeviceLimit": false });
    expect(&server, POST, "devices", adopt, device).await;
    let restart =
        expect(&server, POST, "devices/d1/actions", json!({ "action": "RESTART" }), Value::Null)
            .await;
    let port = json!({ "action": "POWER_CYCLE" });
    let port =
        expect(&server, POST, "devices/d1/interfaces/ports/3/actions", port, Value::Null).await;
    let statistics = json!({ "uptimeSec": 60, "cpuUtilizationPct": 12.5,
                             "uplink": { "txRateBps": 5, "rxRateBps": 6 }, "interfaces": {} });
    reply(&server, GET, format!("{ON_SITE}/devices/d1/statistics/latest"), statistics).await;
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
}

#[tokio::test]
async fn clients() {
    let server = console().await;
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
    expect(&server, POST, "clients/c1/actions", authorize, granted).await;
    let client = connect(&server).await;
    let site = site(&client);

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
