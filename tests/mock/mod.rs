use httpmock::prelude::*;
use serde_json::{Value, json};
use threatflux_unifi_sdk::{UnifiClient, UnifiConfig};

mod client;
mod devices;
mod sync;

/// Path prefix of the private site API behind UniFi OS.
const SITE: &str = "/proxy/network/api/s/default";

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
