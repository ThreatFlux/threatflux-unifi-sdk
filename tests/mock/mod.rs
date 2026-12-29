use httpmock::prelude::*;
use serde_json::{Value, json};
use threatflux_unifi_sdk::{UnifiClient, UnifiConfig};

mod cli;
mod client;
mod devices;
mod dns;
mod firewall;
mod official;
mod round_trip;
mod site;
mod site_manager;
mod sync;
mod traffic;
mod vpn;

/// Path prefix of the private site API behind UniFi OS.
const SITE: &str = "/proxy/network/api/s/default";

/// Path prefix of the v2 site API behind UniFi OS.
const SITE_V2: &str = "/proxy/network/v2/api/site/default";

/// Start a mock UniFi OS console that accepts any username and password.
async fn unifi_os() -> MockServer {
    let server = MockServer::start_async().await;
    server
        .mock_async(|when, then| {
            when.method(GET).path("/api/auth/login");
            then.status(405);
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(POST).path("/api/auth/login");
            then.status(200).json_body(json!({}));
        })
        .await;
    server
}

async fn connect(server: &MockServer) -> UnifiClient {
    UnifiClient::connect(UnifiConfig::new(server.base_url(), "user", "pass"))
        .await
        .expect("mock login")
}

/// Wrap data in the private API's reply envelope.
fn envelope(data: Value) -> Value {
    json!({ "meta": { "rc": "ok" }, "data": data })
}

/// Answer a request with a JSON body.
async fn reply(
    server: &MockServer,
    method: httpmock::Method,
    path: String,
    body: Value,
) -> httpmock::Mock<'_> {
    server
        .mock_async(move |when, then| {
            when.method(method).path(path);
            then.status(200).json_body(body);
        })
        .await
}
