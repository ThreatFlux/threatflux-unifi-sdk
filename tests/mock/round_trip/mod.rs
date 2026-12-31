//! Applying configs, exported ones above all, to a site that records writes.

use super::*;
use httpmock::HttpMockResponse;
use std::sync::{Arc, Mutex};
use threatflux_unifi_sdk::UnifiError;
use threatflux_unifi_sdk::config::{UnifiDeclarativeConfig, parse_yaml};
use threatflux_unifi_sdk::sync::{
    ResourceKind, SyncAction, SyncOptions, SyncReport, apply, apply_into, export_with_warnings,
};

mod applying;
mod exports;
mod matching;
mod pruning;
mod reservations;
mod skipped;
mod undo;
mod vpns;

const APPLY: SyncOptions = SyncOptions { dry_run: false, prune: false };
const PRUNE: SyncOptions = SyncOptions { dry_run: false, prune: true };

const MAC: &str = "aa:bb:cc:dd:ee:ff";

struct Site {
    server: MockServer,
    writes: Arc<Mutex<Vec<String>>>,
}

impl Site {
    /// Serve collections by name. One that is missing is empty, a number is
    /// sent as a status, and null leaves the collection to the test.
    ///
    /// Writes succeed, except for updates of an ID that starts with `gone`,
    /// which get the reply for a record that no longer exists. The peers of the
    /// server `silent` are written without a reply, and records that have
    /// `unread` or `garbled` in them with one that has no record or isn't JSON.
    /// The reply to one with `moved` in it has a network of that ID.
    async fn new(collections: Value) -> Self {
        let server = unifi_os().await;
        serve(&server, &collections).await;
        let writes = Arc::default();
        record_writes(&server, Arc::clone(&writes)).await;
        Self { server, writes }
    }

    /// The writes since the last call, as method, path and body.
    fn writes(&self) -> Vec<(String, Value)> {
        let writes = std::mem::take(&mut *self.writes.lock().unwrap());
        writes
            .into_iter()
            .map(|write| {
                let split = write.match_indices(' ').nth(1).unwrap().0;
                let body = serde_json::from_str(&write[split + 1..]).unwrap_or_default();
                (write[..split].to_string(), body)
            })
            .collect()
    }
}

/// Answer the reads of a site.
async fn serve(server: &MockServer, collections: &Value) {
    let get = |path: String, body: Value| {
        server.mock_async(move |when, then| {
            when.method(GET).path(path);
            match body.as_u64() {
                Some(status) => then.status(u16::try_from(status).unwrap()),
                None => then.status(200).json_body(body),
            };
        })
    };
    let data = |name: &str| collections.get(name).cloned().unwrap_or_else(|| json!([]));
    for name in [
        "networkconf",
        "firewallgroup",
        "firewallrule",
        "portforward",
        "user",
        "usergroup",
        "setting/dns",
    ] {
        let body = data(name);
        if body.is_null() {
            continue;
        }
        let body = if body.is_number() { body } else { envelope(body) };
        get(format!("{SITE}/rest/{name}"), body).await;
    }
    for name in ["trafficrules", "static-dns", "wireguard/users"] {
        get(format!("{SITE_V2}/{name}"), data(name)).await;
    }
    get(format!("{SITE_V2}/wireguard/wg/users"), data("wireguard/users")).await;
    get(format!("{SITE}/stat/sysinfo"), envelope(json!([{ "version": "8.6.9" }]))).await;
    get(
        format!("{SITE}/stat/user/{MAC}"),
        envelope(json!([{ "_id": "u1", "mac": MAC, "name": "Old" }])),
    )
    .await;
}

/// Accept writes and log them, but refuse updates of what is gone.
async fn record_writes(server: &MockServer, log: Arc<Mutex<Vec<String>>>) {
    let gone = |method: &str, uri: &str| method == "PUT" && uri.contains("/gone");
    server
        .mock_async(move |when, then| {
            when.is_true(move |request| gone(request.method_str(), request.uri_str()));
            then.status(200).json_body(json!({
                "meta": { "rc": "error", "msg": "api.err.IdInvalid" }, "data": []
            }));
        })
        .await;
    server
        .mock_async(move |when, then| {
            when.is_true(move |request| {
                let (method, uri) = (request.method_str(), request.uri_str());
                method != "GET" && !uri.contains("/auth/") && !gone(method, uri)
            });
            // Logged here, because a request may be matched more than once.
            then.respond_with(move |request| {
                let path = request.uri_str().split("/default/").nth(1).unwrap_or_default();
                let write = format!("{} {path} {}", request.method_str(), request.body_string());
                let count = {
                    let mut log = log.lock().unwrap();
                    log.push(write);
                    log.len()
                };
                written_reply(request.uri_str(), &request.body_string(), count)
            });
        })
        .await;
}

/// The reply to the write number `count`.
fn written_reply(uri: &str, request: &str, count: usize) -> HttpMockResponse {
    // Has what every kind of record needs.
    let network = if request.contains("moved") { "moved" } else { "" };
    let record = json!({
        "_id": format!("new-{count}"), "network_id": network, "name": "n", "ruleset": "LAN_IN", "action": "drop",
        "group_type": "address-group", "dst_port": "1", "fwd": "h", "fwd_port": "1", "mac": MAC,
        "fixed_ip": "10.0.0.4", "key": "k", "value": "v", "record_type": "A"
    });
    let (status, body) = if request.contains("garbled") {
        (200, "not JSON".to_string())
    } else if uri.contains("/silent/") {
        (204, String::new())
    } else if request.contains("unread") {
        (200, envelope(json!([])).to_string())
    } else {
        (200, envelope(json!([record])).to_string())
    };
    HttpMockResponse::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(body)
        .build()
}

/// Load a config the way a file is loaded.
fn load(mut sections: Value) -> threatflux_unifi_sdk::Result<UnifiDeclarativeConfig> {
    sections["unifi"] = json!({ "host": "unused", "username": "u", "password": "p" });
    parse_yaml(&sections.to_string())
}

/// Export a site, load the YAML and apply it with prune. Nothing may change.
async fn round_trip(label: &str, collections: Value) -> (UnifiDeclarativeConfig, Vec<String>) {
    let site = Site::new(collections).await;
    let client = connect(&site.server).await;
    let (config, warnings) = export_with_warnings(&client).await.unwrap();
    let yaml = serde_saphyr::to_string(&config).unwrap();
    let loaded = parse_yaml(&yaml).unwrap_or_else(|error| panic!("{label}: {error}\n{yaml}"));
    for options in [APPLY, PRUNE] {
        let report = apply(&client, &loaded, options)
            .await
            .unwrap_or_else(|error| panic!("{label}: {error}\n{yaml}"));
        assert!(report.changes.is_empty(), "{label}: {:?}\n{yaml}", report.changes);
        assert_eq!(site.writes(), [], "{label}");
    }
    (config, warnings)
}

/// Apply a config to a site and return what it wrote.
async fn write(collections: Value, sections: Value, options: SyncOptions) -> Vec<(String, Value)> {
    let site = Site::new(collections).await;
    let client = connect(&site.server).await;
    apply(&client, &load(sections).unwrap(), options).await.unwrap();
    site.writes()
}

/// Apply a config that must be refused before anything is written.
async fn refuse(collections: Value, sections: Value) -> String {
    refuse_with(collections, sections, PRUNE).await
}

async fn refuse_with(collections: Value, sections: Value, options: SyncOptions) -> String {
    let site = Site::new(collections).await;
    let client = connect(&site.server).await;
    let error = apply(&client, &load(sections).unwrap(), options).await.unwrap_err();
    assert!(matches!(error, UnifiError::InvalidInput(_)), "{error}");
    assert_eq!(site.writes(), []);
    error.to_string()
}

/// A record with some fields set.
pub(super) fn with(mut record: Value, fields: &Value) -> Value {
    record.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
    record
}

fn lan() -> Value {
    json!({ "_id": "lan", "name": "LAN", "purpose": "corporate", "ip_subnet": "10.0.0.1/24" })
}

fn rule(fields: Value) -> Value {
    let rule = json!({ "_id": "r1", "name": "r", "ruleset": "LAN_IN", "action": "accept", "enabled": true });
    with(rule, &fields)
}

fn traffic_rule(fields: Value) -> Value {
    let rule = json!({
        "_id": "t1", "description": "t", "enabled": true, "action": "BLOCK",
        "matching_target": "INTERNET", "target_devices": [{ "type": "ALL_CLIENTS" }],
        "schedule": { "mode": "ALWAYS" }
    });
    with(rule, &fields)
}
