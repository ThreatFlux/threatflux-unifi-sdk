use super::*;
use threatflux_unifi_sdk::services::{DhcpService, DnsService};
use threatflux_unifi_sdk::site_manager::SiteManagerClient;
use threatflux_unifi_sdk::{ApiScope, ControllerType, Method, UnifiError};

/// Unsigned JWT whose payload is `{"userId":"u1","csrfToken":"csrf-login"}`.
const TOKEN: &str = "e30.eyJ1c2VySWQiOiJ1MSIsImNzcmZUb2tlbiI6ImNzcmYtbG9naW4ifQ.sig";

async fn status(server: &MockServer, path: &'static str, status: u16) {
    server
        .mock_async(move |when, then| {
            when.method(GET).path(path);
            then.status(status);
        })
        .await;
}

#[tokio::test]
async fn writes_send_the_csrf_token_and_follow_its_rotation() {
    let server = MockServer::start_async().await;
    status(&server, "/api/auth/login", 405).await;
    server
        .mock_async(|when, then| {
            when.method(POST).path("/api/auth/login");
            then.status(200)
                .header("set-cookie", format!("TOKEN={TOKEN}; path=/; httponly"))
                .json_body(json!({}));
        })
        .await;
    let first = server
        .mock_async(|when, then| {
            when.method(POST)
                .path(format!("{SITE}/cmd/stamgr"))
                .header("x-csrf-token", "csrf-login")
                .header("cookie", format!("TOKEN={TOKEN}"));
            then.status(200)
                .header("x-updated-csrf-token", "csrf-next")
                .json_body(envelope(json!([])));
        })
        .await;
    let second = server
        .mock_async(|when, then| {
            when.method(DELETE)
                .path(format!("{SITE}/rest/user/u1"))
                .header("x-csrf-token", "csrf-next");
            then.status(200).json_body(envelope(json!([])));
        })
        .await;

    let client = connect(&server).await;
    let _: Value = client.post("cmd/stamgr", &json!({ "cmd": "kick-sta" })).await.unwrap();
    client.delete("rest/user/u1").await.unwrap();
    first.assert_async().await;
    second.assert_async().await;
}

#[tokio::test]
async fn detects_controllers_whatever_the_login_probe_answers() {
    // (login probe, root page, expected type)
    let cases = [
        (405, 500, ControllerType::UnifiOs),
        (404, 200, ControllerType::Classic),
        (401, 200, ControllerType::UnifiOs),
        (401, 404, ControllerType::Classic),
        (401, 302, ControllerType::Classic),
        (400, 200, ControllerType::UnifiOs),
    ];
    for (login, root, expected) in cases {
        let server = MockServer::start_async().await;
        status(&server, "/api/auth/login", login).await;
        status(&server, "/", root).await;
        let path = match expected {
            ControllerType::UnifiOs => "/api/auth/login",
            ControllerType::Classic => "/api/login",
        };
        server
            .mock_async(|when, then| {
                when.method(POST).path(path);
                then.status(200).json_body(envelope(json!([])));
            })
            .await;
        let client = connect(&server).await;
        assert_eq!(client.controller_type().await, Some(expected), "{login} {root}");
    }
}

async fn two_factor_console() -> MockServer {
    let server = MockServer::start_async().await;
    status(&server, "/api/auth/login", 405).await;
    server
        .mock_async(|when, then| {
            when.method(POST)
                .path("/api/auth/login")
                .header("cookie", "UBIC_2FA=challenge")
                .json_body_includes(r#"{"username":"user","ubic_2fa_token":"123456"}"#);
            then.status(200).json_body(json!({}));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(POST).path("/api/auth/login");
            then.status(499).json_body(json!({ "token": "UBIC_2FA=challenge" }));
        })
        .await;
    server
}

#[tokio::test]
async fn two_factor_sign_in() {
    let server = two_factor_console().await;
    let config = UnifiConfig::new(server.base_url(), "user", "pass");

    let err = UnifiClient::connect(config.clone()).await.unwrap_err();
    assert!(matches!(err, UnifiError::TwoFactorRequired), "{err}");
    let err = UnifiClient::connect_with_two_factor(config.clone(), "000000").await.unwrap_err();
    assert!(matches!(err, UnifiError::AuthenticationFailed(_)), "{err}");
    let client = UnifiClient::connect_with_two_factor(config, "123456").await.unwrap();
    assert!(client.is_authenticated().await);
}

#[tokio::test]
async fn api_key_replaces_the_session() {
    let server = MockServer::start_async().await;
    status(&server, "/api/auth/login", 405).await;
    server
        .mock_async(|when, then| {
            when.method(GET)
                .path("/proxy/network/integration/v1/info")
                .header("x-api-key", "key-1")
                .header_missing("cookie");
            then.status(200).json_body(json!({ "applicationVersion": "10.1.84" }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(GET)
                .path("/proxy/network/v2/api/site/default/nat")
                .header("x-api-key", "key-1");
            then.status(200).header("set-cookie", "TOKEN=ignored").json_body(json!([{ "a": 1 }]));
        })
        .await;
    let config = UnifiConfig::for_api_key(server.base_url());

    let client = UnifiClient::connect_with_api_key(config.clone(), "key-1").await.unwrap();
    for _ in 0..2 {
        let rules: Value =
            client.request(Method::GET, ApiScope::SiteV2, "nat", &[], None).await.unwrap();
        assert_eq!(rules, json!([{ "a": 1 }]));
    }
    client.logout().await.unwrap();
    assert!(client.is_authenticated().await);
    assert!(!format!("{client:?}").contains("key-1"));
}

#[tokio::test]
async fn rejected_api_key_is_an_authentication_error() {
    let server = MockServer::start_async().await;
    status(&server, "/api/auth/login", 405).await;
    status(&server, "/proxy/network/integration/v1/info", 401).await;
    let err = UnifiClient::connect_with_api_key(UnifiConfig::for_api_key(server.base_url()), "bad")
        .await
        .unwrap_err();
    assert!(matches!(err, UnifiError::AuthenticationFailed(_)), "{err}");
}

#[tokio::test]
async fn every_method_reports_errors_the_same_way() {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE}/rest/user/expired"));
            then.status(401);
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE}/rest/user/invalid"));
            then.status(400).json_body(json!({
                "meta": { "rc": "error", "msg": "api.err.IdInvalid" }, "data": []
            }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE}/busy"));
            then.status(429).header("retry-after", "7");
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE}/rest/user/refused"));
            then.status(200).json_body(json!({
                "meta": { "rc": "error", "msg": "api.err.ObjectReferred" }, "data": []
            }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE}/rest/user/empty"));
            then.status(204);
        })
        .await;
    reply(&server, DELETE, format!("{SITE}/rest/user/deleted"), envelope(json!([]))).await;
    let client = connect(&server).await;

    client.delete("rest/user/empty").await.unwrap();
    client.delete("rest/user/deleted").await.unwrap();
    let err = client.delete("rest/user/refused").await.unwrap_err();
    assert!(err.to_string().contains("api.err.ObjectReferred"), "{err}");
    let err = client.delete("rest/user/invalid").await.unwrap_err();
    assert!(err.to_string().contains("api.err.IdInvalid"), "{err}");
    let err = client.get::<Value>("busy").await.unwrap_err();
    assert!(matches!(err, UnifiError::RateLimited { retry_after_secs: Some(7) }), "{err}");
    let err = client.delete("rest/user/expired").await.unwrap_err();
    assert!(matches!(err, UnifiError::SessionExpired), "{err}");
    assert!(!client.is_authenticated().await);
}

#[tokio::test]
async fn an_overloaded_controller_gets_no_password() {
    // (login probe, root page)
    for (probe, root) in [(429, 200), (502, 200), (401, 429), (401, 502)] {
        let server = MockServer::start_async().await;
        status(&server, "/api/auth/login", probe).await;
        status(&server, "/", root).await;
        let login = server
            .mock_async(|when, then| {
                when.method(POST);
                then.status(200).json_body(json!({}));
            })
            .await;
        let config = UnifiConfig::new(server.base_url(), "user", "pass");
        let err = UnifiClient::connect(config).await.unwrap_err();
        match probe.max(root) {
            429 => assert!(matches!(err, UnifiError::RateLimited { .. }), "{err}"),
            _ => assert!(err.to_string().contains("502"), "{err}"),
        }
        login.assert_calls_async(0).await;
    }
}

#[tokio::test]
async fn a_controller_at_another_https_address_is_named() {
    let server = MockServer::start_async().await;
    let anything = server
        .mock_async(|when, then| {
            when.any_request();
            then.status(301).header("location", "https://controller.example:8443/manage");
        })
        .await;
    let config = UnifiConfig::new(server.base_url(), "user", "pass");
    let err = UnifiClient::connect(config).await.unwrap_err();
    assert!(matches!(err, UnifiError::ConfigError(_)), "{err}");
    assert!(err.to_string().contains("redirects to https://controller.example:8443;"), "{err}");
    anything.assert_calls_async(1).await;
}

#[tokio::test]
async fn an_api_key_is_accepted_only_by_the_official_api() {
    for body in ["<html>Sign in</html>", "", "[]", "{}", r#"{"applicationVersion":null}"#] {
        let server = MockServer::start_async().await;
        status(&server, "/api/auth/login", 405).await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/proxy/network/integration/v1/info");
                then.status(200).body(body);
            })
            .await;
        let config = UnifiConfig::for_api_key(server.base_url());
        let err = UnifiClient::connect_with_api_key(config, "key-1").await.unwrap_err();
        assert!(matches!(err, UnifiError::InvalidResponse(_)), "{body}: {err}");
    }
}

#[tokio::test]
async fn a_redirected_write_is_an_error() {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.path(format!("{SITE}/rest/user"));
            then.status(302).header("location", "/login");
        })
        .await;
    let login_page = reply(&server, GET, "/login".into(), envelope(json!([]))).await;
    let client = connect(&server).await;

    let err = client.post::<Value, _>("rest/user", &json!({})).await.unwrap_err();
    assert!(err.to_string().contains("redirect (302 Found)"), "{err}");
    assert!(client.delete("rest/user").await.is_err());
    login_page.assert_calls_async(0).await;
}

#[tokio::test]
async fn a_delete_needs_an_empty_or_json_reply() {
    let server = unifi_os().await;
    let client = connect(&server).await;
    let cases = [
        ("", true),
        ("{}", true),
        ("[]", true),
        (r#"{"meta":{"rc":"ok"}}"#, true),
        (r#"{"meta":{"rc":"ok"},"data":[]}"#, true),
        (r#"{"meta":{"rc":"error","msg":"api.err.IdInvalid"}}"#, false),
        ("<html>Sign in</html>", false),
    ];
    for (body, deleted) in cases {
        let mock = server
            .mock_async(|when, then| {
                when.method(DELETE);
                then.status(200).body(body);
            })
            .await;
        assert_eq!(client.delete("rest/user/u1").await.is_ok(), deleted, "{body}");
        assert_eq!(DnsService::new(&client).delete("r1").await.is_ok(), deleted, "v2: {body}");
        mock.assert_calls_async(2).await;
        mock.delete_async().await;
    }
}

#[tokio::test]
async fn raw_text_needs_a_successful_status() {
    let server = unifi_os().await;
    status(&server, "/proxy/network/api/s/default/broken", 500).await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE}/text")).query_param("a", "1");
            then.status(200).body("plain");
        })
        .await;
    let client = connect(&server).await;

    assert!(client.get_raw("broken").await.is_err());
    let text = client.get_raw_with_query("text", &[("a", "1".to_string())]).await.unwrap();
    assert_eq!(text, "plain");
}

#[tokio::test]
async fn an_api_key_needs_https_except_on_this_computer() {
    for host in ["http://192.0.2.1", "http://controller.example"] {
        let config = UnifiConfig::for_api_key(host);
        let err = UnifiClient::connect_with_api_key(config, "key").await.unwrap_err();
        assert!(matches!(err, UnifiError::ConfigError(_)), "{err}");
        let err = SiteManagerClient::with_base_url("key", host).unwrap_err();
        assert!(matches!(err, UnifiError::ConfigError(_)), "{err}");
    }
    for address in ["http://localhost:1/", "http://[::1]:1/", "https://proxy.example/unifi/"] {
        SiteManagerClient::with_base_url("key", address).unwrap();
    }
}

#[tokio::test]
async fn requests_at_the_same_time_share_one_sign_in() {
    let server = MockServer::start_async().await;
    status(&server, "/api/auth/login", 405).await;
    let login = server
        .mock_async(|when, then| {
            when.method(POST).path("/api/auth/login");
            then.status(200).header("set-cookie", "TOKEN=t1; Path=/").json_body(json!({}));
        })
        .await;
    let get = server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{SITE}/self")).header("cookie", "TOKEN=t1");
            then.status(200).json_body(envelope(json!([])));
        })
        .await;
    let config = UnifiConfig::new(server.base_url(), "user", "pass");
    let client = UnifiClient::new_disconnected(config).unwrap();
    let request = || client.get::<Value>("self");
    let (one, two, three) = tokio::join!(request(), request(), request());
    one.and(two).and(three).unwrap();
    login.assert_calls_async(1).await;
    get.assert_calls_async(3).await;
}

#[tokio::test]
async fn a_reservation_with_an_unreadable_address_is_an_error() {
    for (address, readable) in [(json!(null), true), (json!(""), true), (json!(167_772_165), false)]
    {
        let server = unifi_os().await;
        let user = json!({ "_id": "u1", "mac": "aa:aa:aa:aa:aa:aa", "use_fixedip": true,
                           "fixed_ip": address });
        reply(&server, GET, format!("{SITE}/rest/user"), envelope(json!([user]))).await;
        let client = connect(&server).await;
        match DhcpService::new(&client).list_reservations().await {
            Ok(reservations) => assert!(readable && reservations.is_empty(), "{address}"),
            Err(error) => assert!(!readable, "{error}"),
        }
    }
}
