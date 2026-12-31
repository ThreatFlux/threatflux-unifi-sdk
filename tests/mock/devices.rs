use super::*;
use threatflux_unifi_sdk::{DeviceService, PoeMode, UnifiError};

const MAC: &str = "aa:bb:cc:dd:ee:ff";

async fn serve_device(server: &MockServer, overrides: Value) {
    server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE}/stat/device/{MAC}"));
            then.status(200).json_body(envelope(json!([{
                "_id": "dev1",
                "mac": MAC,
                "type": "usw",
                "port_overrides": overrides,
            }])));
        })
        .await;
}

fn port_one() -> Value {
    json!({
        "port_idx": 1,
        "name": "Uplink",
        "op_mode": "aggregate",
        "aggregate_members": [1, 2],
        "tagged_networkconf_ids": ["net10", "net20"],
        "dot1x_ctrl": "force_authorized",
        "speed": 10000,
        "stormctrl_bcast_enabled": true
    })
}

#[tokio::test]
async fn poe_change_keeps_every_other_port_setting() {
    let server = unifi_os().await;
    serve_device(
        &server,
        json!([port_one(), { "port_idx": 5, "poe_mode": "auto", "isolation": true }]),
    )
    .await;
    let put = server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE}/rest/device/dev1")).json_body(json!({
                "port_overrides": [
                    port_one(),
                    { "port_idx": 5, "poe_mode": "off", "isolation": true }
                ]
            }));
            then.status(200).json_body(envelope(json!([])));
        })
        .await;

    let client = connect(&server).await;
    DeviceService::new(&client).set_poe_mode(MAC, 5, PoeMode::Off).await.unwrap();
    put.assert_async().await;
}

#[tokio::test]
async fn new_port_override_is_added_after_the_existing_ones() {
    let server = unifi_os().await;
    serve_device(&server, json!([port_one()])).await;
    let put = server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE}/rest/device/dev1")).json_body(json!({
                "port_overrides": [port_one(), { "port_idx": 7, "portconf_id": "profile1" }]
            }));
            then.status(200).json_body(envelope(json!([])));
        })
        .await;

    let client = connect(&server).await;
    DeviceService::new(&client).configure_port(MAC, 7, "profile1").await.unwrap();
    put.assert_async().await;
}

#[tokio::test]
async fn ambiguous_or_malformed_overrides_are_not_written() {
    for overrides in [
        json!([{ "port_idx": 1, "unit_id": 1 }, { "port_idx": 1, "unit_id": 2 }]),
        json!({ "1": { "port_idx": 1 } }),
        json!([{ "port_idx": "1", "poe_mode": "off" }]),
        json!([{ "port_idx": 1 }, { "port_idx": -2 }]),
        json!([{ "poe_mode": "off" }]),
    ] {
        let server = unifi_os().await;
        serve_device(&server, overrides).await;
        let put = server
            .mock_async(|when, then| {
                when.method(PUT);
                then.status(200).json_body(envelope(json!([])));
            })
            .await;

        let client = connect(&server).await;
        let err =
            DeviceService::new(&client).set_poe_mode(MAC, 1, PoeMode::Auto).await.unwrap_err();
        assert!(matches!(err, UnifiError::NotSupported(_) | UnifiError::InvalidResponse(_)));
        put.assert_calls_async(0).await;
    }
}
