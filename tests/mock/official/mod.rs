use super::*;
use threatflux_unifi_sdk::UnifiError;
use threatflux_unifi_sdk::official::{NetworkApi, SiteApi};

mod api;
mod devices;
mod dns;
mod firewall;
mod hotspot;
mod networks;
mod rules;

const API: &str = "/proxy/network/integration/v1";
const ON_SITE: &str = "/proxy/network/integration/v1/sites/s1";
const KEY: &str = "key-1";

/// A page that holds everything there is.
fn page(items: Value) -> Value {
    let count = items.as_array().unwrap().len();
    json!({ "offset": 0, "limit": 200, "count": count, "totalCount": count, "data": items })
}

async fn console() -> MockServer {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{API}/info")).header("x-api-key", KEY);
            then.status(200).json_body(json!({ "applicationVersion": "11.1.65" }));
        })
        .await;
    server
}

async fn connect(server: &MockServer) -> UnifiClient {
    UnifiClient::connect_with_api_key(UnifiConfig::for_api_key(server.base_url()), KEY)
        .await
        .unwrap()
}

fn site(client: &UnifiClient) -> SiteApi<'_> {
    NetworkApi::new(client).site("s1").unwrap()
}

/// Expect a request body, and answer with JSON.
async fn expect<'a>(
    server: &'a MockServer,
    method: httpmock::Method,
    path: &str,
    body: Value,
    answer: Value,
) -> httpmock::Mock<'a> {
    let path = format!("{ON_SITE}/{path}");
    server
        .mock_async(move |when, then| {
            when.method(method).path(path).json_body(body);
            then.status(200).json_body(answer);
        })
        .await
}

/// Expect a request body, and answer with it as a new resource.
async fn create<'a>(server: &'a MockServer, path: &str, body: Value) -> httpmock::Mock<'a> {
    let path = format!("{ON_SITE}/{path}");
    let mut created = body.clone();
    created["id"] = json!("new");
    created["metadata"] = json!({ "origin": "USER_DEFINED" });
    server
        .mock_async(move |when, then| {
            when.method(POST).path(path).header("x-api-key", KEY).json_body(body);
            then.status(201).json_body(created);
        })
        .await
}
