use super::*;
use httpmock::HttpMockResponse;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use threatflux_unifi_sdk::{
    SiteVpn, SiteVpnType, UnifiError, VpnService, WireGuardPeer, WireGuardServer,
};

fn networks() -> Value {
    json!([
        { "_id": "lan", "name": "LAN", "purpose": "corporate" },
        { "_id": "wg", "name": "Home VPN", "enabled": true, "purpose": "remote-user-vpn",
          "vpn_type": "wireguard-server", "ip_subnet": "10.9.0.1/24", "local_port": 51820,
          "x_wireguard_private_key": "server-private", "wireguard_public_key": "server-public",
          "dhcpd_dns_enabled": true, "dhcpd_dns_1": "10.9.0.1", "dhcpd_dns_2": "",
          "wireguard_interface": "wan" },
        { "_id": "l2tp", "name": "L2TP", "purpose": "remote-user-vpn", "vpn_type": "l2tp-server" },
        { "_id": "s2s", "name": "Office", "enabled": true, "purpose": "site-vpn",
          "vpn_type": "ipsec-vpn", "ipsec_peer_ip": "203.0.113.1", "ipsec_key_exchange": "ikev1",
          "remote_vpn_subnets": ["10.2.0.0/24"], "x_ipsec_pre_shared_key": "psk",
          "ipsec_dh_group": 14 }
    ])
}

fn peer() -> Value {
    json!({ "_id": "p1", "networkId": "wg", "name": "Phone", "interface_ip": "10.9.0.2",
            "interface_ipv6": "", "public_key": "peer-public", "preshared_key": "",
            "allowed_ips": [] })
}

#[tokio::test]
async fn servers_and_tunnels_are_network_records() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks())).await;
    let update = server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE}/rest/networkconf/s2s")).json_body(json!({
                "_id": "s2s", "name": "Office", "enabled": false, "purpose": "site-vpn",
                "vpn_type": "ipsec-vpn", "ipsec_peer_ip": "203.0.113.1",
                "ipsec_key_exchange": "ikev1", "remote_vpn_subnets": ["10.2.0.0/24"],
                "x_ipsec_pre_shared_key": "psk", "ipsec_dh_group": 14
            }));
            then.status(200).json_body(envelope(json!([networks()[3]])));
        })
        .await;
    let create = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/rest/networkconf")).json_body_includes(
                r#"{"name":"New","purpose":"remote-user-vpn","vpn_type":"wireguard-server",
                    "ip_subnet":"10.8.0.1/24","local_port":51821,"dhcpd_dns_enabled":true,
                    "dhcpd_dns_1":"1.1.1.1","dhcpd_dns_2":""}"#,
            );
            then.status(200).json_body(envelope(json!([networks()[1]])));
        })
        .await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);

    let servers = vpn.list_wireguard_servers().await.unwrap();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].address, "10.9.0.1/24");
    assert_eq!(servers[0].dns_servers, ["10.9.0.1"]);

    let tunnel = vpn.get_site_vpn("s2s").await.unwrap();
    assert_eq!((tunnel.vpn_type, tunnel.ike_version), (SiteVpnType::Manual, 1));
    vpn.set_site_vpn_enabled("s2s", false).await.unwrap();
    update.assert_async().await;

    let new = WireGuardServer::new("New", "10.8.0.1/24")
        .with_port(51821)
        .with_dns(vec!["1.1.1.1".to_string()]);
    vpn.create_wireguard_server(&new).await.unwrap();
    create.assert_async().await;

    // A LAN has the same kind of ID and must not be deleted as a VPN.
    assert!(matches!(vpn.delete_site_vpn("lan").await.unwrap_err(), UnifiError::NotFound(_)));
    let restricted =
        SiteVpn::new("Branch", "203.0.113.2").with_local_subnets(vec!["10.0.0.0/24".to_string()]);
    let err = vpn.create_site_vpn(&restricted).await.unwrap_err();
    assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
}

#[tokio::test]
async fn a_peer_is_created_on_its_server() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks())).await;
    let create = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE_V2}/wireguard/wg/users/batch")).json_body(
                json!([{
                    "networkId": "wg", "name": "Laptop", "public_key": "laptop-public",
                    "interface_ip": "10.9.0.3", "allowed_ips": ["192.168.7.0/24"]
                }]),
            );
            then.status(200).json_body(json!([{
                "_id": "p2", "name": "Laptop", "public_key": "laptop-public"
            }]));
        })
        .await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);

    let mut laptop = WireGuardPeer::new("Laptop", "laptop-public")
        .with_allowed_ips(vec!["10.9.0.3/32".to_string(), "192.168.7.0/24".to_string()]);
    assert!(vpn.create_wireguard_peer(&laptop).await.is_err(), "no server given");
    laptop.server_id = Some("wg".to_string());
    let created = vpn.create_wireguard_peer(&laptop).await.unwrap();
    assert_eq!((created.id.as_deref(), created.server_id.as_deref()), (Some("p2"), Some("wg")));
    // What the reply leaves out is as it was sent.
    assert_eq!(created.interface_ip.as_deref(), Some("10.9.0.3"));
    assert_eq!(created.allowed_ips, ["192.168.7.0/24"]);
    assert_eq!(created.persistent_keepalive, Some(25));
    create.assert_async().await;
}

/// Create a peer of a server without a reply, and only then list it.
async fn create_silently(server: &MockServer, id: &str, listed: Value) {
    let created = Arc::new(AtomicBool::new(false));
    let is_created = Arc::clone(&created);
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE_V2}/wireguard/{id}/users/batch"));
            then.respond_with(move |_| {
                created.store(true, Ordering::SeqCst);
                HttpMockResponse::builder().status(204).build()
            });
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/{id}/users"));
            then.respond_with(move |_| {
                let peers =
                    if is_created.load(Ordering::SeqCst) { json!([listed]) } else { json!([]) };
                HttpMockResponse::builder().status(200).body(peers.to_string()).build()
            });
        })
        .await;
}

#[tokio::test]
async fn a_peer_created_without_a_reply_keeps_its_client_settings() {
    let server = unifi_os().await;
    let mut listed = peer();
    listed.as_object_mut().unwrap().remove("preshared_key");
    create_silently(&server, "wg", listed).await;
    let client = connect(&server).await;
    let mut phone = WireGuardPeer::new("Phone", "peer-public");
    phone.server_id = Some("wg".to_string());
    phone.persistent_keepalive = Some(15);
    phone.preshared_key = Some("shared".to_string());
    let mut created = VpnService::new(&client).create_wireguard_peer(&phone).await.unwrap();
    assert_eq!(created.id.as_deref(), Some("p1"));

    created.private_key = Some("mine".to_string());
    let mut wg = WireGuardServer::new("VPN", "10.9.0.1/24");
    wg.public_key = Some("server-public".to_string());
    let config =
        VpnService::wireguard_client_config(&wg, &created, "vpn.example.com", None).unwrap();
    assert!(config.contains("PersistentKeepalive = 15"), "{config}");
    assert!(config.contains("PresharedKey = shared"), "{config}");
}

#[tokio::test]
async fn an_update_without_a_reply_fails_if_the_peer_is_gone() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE_V2}/wireguard/wg/users"), json!([peer()])).await;
    server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE_V2}/wireguard/wg/users/batch"));
            then.status(204);
        })
        .await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);
    let mut phone = WireGuardPeer::new("Phone", "peer-public");
    phone.server_id = Some("wg".to_string());
    assert_eq!(vpn.update_wireguard_peer("p1", &phone).await.unwrap().id.as_deref(), Some("p1"));
    let err = vpn.update_wireguard_peer("gone", &phone).await.unwrap_err();
    assert!(matches!(err, UnifiError::NotFound(_)), "{err}");
}

#[tokio::test]
async fn an_update_that_was_made_succeeds_if_it_cannot_be_read_back() {
    let stored = update_with_later_list(500, json!({})).await.unwrap();
    assert_eq!((stored.id.as_deref(), stored.name.as_str()), (Some("p1"), "New name"));
    // The peer was deleted meanwhile.
    let err = update_with_later_list(200, json!([])).await.unwrap_err();
    assert!(matches!(err, UnifiError::NotFound(_)), "{err}");
}

/// Update a peer without a reply. After that, its server's list gets `status`
/// and `body`.
async fn update_with_later_list(
    status: u16,
    body: Value,
) -> threatflux_unifi_sdk::Result<WireGuardPeer> {
    let server = unifi_os().await;
    let made = Arc::new(AtomicBool::new(false));
    let updated = Arc::clone(&made);
    server
        .mock_async(move |when, then| {
            when.method(GET).path(format!("{SITE_V2}/wireguard/wg/users"));
            then.respond_with(move |_| {
                let made = made.load(Ordering::SeqCst);
                let (status, body) =
                    if made { (status, body.clone()) } else { (200, json!([peer()])) };
                HttpMockResponse::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(body.to_string())
                    .build()
            });
        })
        .await;
    server
        .mock_async(move |when, then| {
            when.method(PUT).path(format!("{SITE_V2}/wireguard/wg/users/batch"));
            then.respond_with(move |_| {
                updated.store(true, Ordering::SeqCst);
                HttpMockResponse::builder().status(204).build()
            });
        })
        .await;
    let client = connect(&server).await;
    let mut phone = WireGuardPeer::new("New name", "peer-public");
    phone.server_id = Some("wg".to_string());
    VpnService::new(&client).update_wireguard_peer("p1", &phone).await
}

#[tokio::test]
async fn a_listed_peer_only_replaces_the_fields_it_has() {
    let listings = [
        (
            "partial",
            json!({ "_id": "p1", "name": "Phone", "public_key": "peer-public" }),
            vec!["10.7.0.0/24"],
        ),
        (
            "cleared",
            json!({ "_id": "p1", "name": "Phone", "public_key": "peer-public",
                    "allowed_ips": [], "networkId": "" }),
            vec![],
        ),
    ];
    let server = unifi_os().await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);
    for (id, listed, routes) in listings {
        create_silently(&server, id, listed).await;
        server
            .mock_async(|when, then| {
                when.method(PUT).path(format!("{SITE_V2}/wireguard/{id}/users/batch"));
                then.status(204);
            })
            .await;
        let mut phone = WireGuardPeer::new("Phone", "peer-public")
            .with_allowed_ips(vec!["10.7.0.0/24".to_string()]);
        phone.server_id = Some(id.to_string());
        for stored in [
            vpn.create_wireguard_peer(&phone).await.unwrap(),
            vpn.update_wireguard_peer("p1", &phone).await.unwrap(),
        ] {
            assert_eq!((stored.id.as_deref(), stored.name.as_str()), (Some("p1"), "Phone"));
            assert_eq!(stored.allowed_ips, routes, "{id}");
            assert_eq!(stored.server_id.as_deref(), Some(id));
        }
    }
}

#[tokio::test]
async fn peers_use_the_v2_api() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks())).await;
    let health = json!([{ "subsystem": "wlan" }, { "subsystem": "wan", "wan_ip": "203.0.113.9" }]);
    reply(&server, GET, format!("{SITE}/stat/health"), envelope(health)).await;
    reply(&server, GET, format!("{SITE_V2}/wireguard/users"), json!([peer()])).await;
    let delete = server
        .mock_async(|when, then| {
            when.method(POST)
                .path(format!("{SITE_V2}/wireguard/wg/users/batch_delete"))
                .json_body(json!(["p1"]));
            then.status(200);
        })
        .await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);

    let err = vpn.set_wireguard_peer_enabled("p1", false).await.unwrap_err();
    assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
    let err = vpn.generate_wireguard_peer_config("p1").await.unwrap_err();
    assert!(err.to_string().contains("private key"), "{err}");
    let wg = vpn.get_wireguard_server("wg").await.unwrap();
    let phone = vpn.get_wireguard_peer("p1").await.unwrap();
    let config =
        VpnService::wireguard_client_config(&wg, &phone, "vpn.example.com", Some("mine")).unwrap();
    assert!(config.contains("Endpoint = vpn.example.com:51820"), "{config}");

    vpn.delete_wireguard_peer("p1").await.unwrap();
    delete.assert_async().await;
}

#[tokio::test]
async fn updates_only_reach_records_of_the_same_kind() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks())).await;
    let update = server
        .mock_async(|when, then| {
            when.method(PUT).path_includes("/rest/networkconf/");
            then.status(200).json_body(envelope(json!([networks()[3]])));
        })
        .await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);

    let tunnel = SiteVpn::new("Branch", "203.0.113.2");
    let wireguard = WireGuardServer::new("VPN", "10.8.0.1/24");
    for id in ["lan", "l2tp", "gone"] {
        let err = vpn.update_site_vpn(id, &tunnel).await.unwrap_err();
        assert!(matches!(err, UnifiError::NotFound(_)), "{id}: {err}");
        let err = vpn.update_wireguard_server(id, &wireguard).await.unwrap_err();
        assert!(matches!(err, UnifiError::NotFound(_)), "{id}: {err}");
    }
    assert_eq!(update.calls_async().await, 0);
}

#[tokio::test]
async fn an_update_sends_the_id_it_was_given() {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks())).await;
    let update = server
        .mock_async(|when, then| {
            when.method(PUT)
                .path(format!("{SITE}/rest/networkconf/s2s"))
                .json_body_includes(r#"{"_id":"s2s","ipsec_key_exchange":"ikev2"}"#);
            then.status(200).json_body(envelope(json!([networks()[3]])));
        })
        .await;
    let client = connect(&server).await;
    let mut tunnel = SiteVpn::new("Office", "203.0.113.1");
    for id in [None, Some("lan".to_string())] {
        tunnel.id = id;
        VpnService::new(&client).update_site_vpn("s2s", &tunnel).await.unwrap();
    }
    update.assert_calls_async(2).await;
}

#[tokio::test]
async fn a_peer_switch_is_used_where_the_record_has_one() {
    let server = unifi_os().await;
    let mut switchable = peer();
    switchable["enabled"] = json!(false);
    for path in ["wireguard/users", "wireguard/wg/users"] {
        reply(&server, GET, format!("{SITE_V2}/{path}"), json!([switchable])).await;
    }
    // The reply leaves out which server the peer belongs to.
    let update = server
        .mock_async(|when, then| {
            when.method(PUT).path(format!("{SITE_V2}/wireguard/wg/users/batch")).json_body(
                json!([{
                    "_id": "p1", "networkId": "wg", "name": "Phone", "interface_ip": "10.9.0.2",
                    "interface_ipv6": "", "public_key": "peer-public", "preshared_key": "",
                    "allowed_ips": [], "enabled": true
                }]),
            );
            then.status(200).json_body(json!([{
                "_id": "p1", "name": "Phone", "public_key": "peer-public", "enabled": true
            }]));
        })
        .await;
    let client = connect(&server).await;
    let vpn = VpnService::new(&client);

    assert!(!vpn.get_wireguard_peer("p1").await.unwrap().enabled);
    let updated = vpn.set_wireguard_peer_enabled("p1", true).await.unwrap();
    assert!(updated.enabled);
    assert_eq!(updated.server_id.as_deref(), Some("wg"));
    assert_eq!(updated.interface_ip.as_deref(), Some("10.9.0.2"));
    update.assert_async().await;
}

#[tokio::test]
async fn a_peer_listed_without_its_server_is_looked_up() {
    for listed_by in [vec!["wg"], vec!["wg", "wg2"], vec![]] {
        let server = unifi_os().await;
        let mut servers = vec![networks()[1].clone(), networks()[1].clone()];
        servers[1]["_id"] = "wg2".into();
        reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(json!(servers))).await;
        let mut phone = peer();
        phone["networkId"].take();
        reply(&server, GET, format!("{SITE_V2}/wireguard/users"), json!([phone])).await;
        for id in ["wg", "wg2"] {
            let peers = if listed_by.contains(&id) { json!([phone]) } else { json!([]) };
            reply(&server, GET, format!("{SITE_V2}/wireguard/{id}/users"), peers).await;
        }
        let path = format!("{SITE_V2}/wireguard/wg/users/batch_delete");
        let delete = reply(&server, POST, path, json!([])).await;
        let client = connect(&server).await;
        let deleted = VpnService::new(&client).delete_wireguard_peer("p1").await;
        // More than one server, or none, leaves open which one it is.
        assert_eq!(deleted.is_ok(), listed_by == ["wg"], "{listed_by:?}: {deleted:?}");
        delete.assert_calls_async(usize::from(listed_by == ["wg"])).await;
    }
}
