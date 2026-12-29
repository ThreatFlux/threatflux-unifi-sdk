use super::*;
use threatflux_unifi_sdk::official::{
    DhcpConfiguration, Ipv4Configuration, NetworkSpec, WifiNetwork, WifiSecurity, WifiSpec,
};

#[tokio::test]
async fn a_new_network() {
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
    let client = connect(&server).await;

    let ipv4 = Ipv4Configuration::new("10.30.0.1", 24).with_dhcp(DhcpConfiguration::server(
        "10.30.0.10",
        "10.30.0.99",
        86400,
    ));
    let lab =
        site(&client).networks().create(&NetworkSpec::gateway("Lab", 30, ipv4)).await.unwrap();
    assert_eq!(lab.metadata.unwrap().origin, "USER_DEFINED");
}

#[tokio::test]
async fn a_new_wifi() {
    let server = console().await;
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
    let client = connect(&server).await;

    let security = WifiSecurity::wpa2_and_wpa3("a long passphrase");
    let wifi = WifiSpec::new("Lab", security, WifiNetwork::specific("n1"));
    let wifi = site(&client).wifi().create(&wifi).await.unwrap();
    assert!(!format!("{wifi:?}").contains("a long passphrase"));
}

#[tokio::test]
async fn networks() {
    let server = console().await;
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

    assert_eq!(site.networks().list_all(None).await.unwrap()[0].name, "Default");
    let references = site.networks().references("n1").await.unwrap();
    assert_eq!(references.reference_resources[0].resource_type, "WIFI");
    site.networks().force_delete("n1").await.unwrap();
    force.assert_async().await;
}
