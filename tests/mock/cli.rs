use super::*;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Run the CLI against a mock server, without the caller's environment.
async fn run(server: &MockServer, args: &[&str]) -> (bool, String) {
    run_with(server, &[], args).await
}

/// The same, with these environment variables.
async fn run_with(
    server: &MockServer,
    variables: &[(&str, &str)],
    args: &[&str],
) -> (bool, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_unifi-cli"));
    for variable in ["HOST", "USERNAME", "PASSWORD", "API_KEY", "SITE", "VERIFY_SSL", "TIMEOUT"] {
        command.env_remove(format!("UNIFI_{variable}"));
    }
    command.envs(variables.iter().copied());
    command.args(["--host", &server.base_url()]).args(args);
    let output = tokio::task::spawn_blocking(move || command.output()).await.unwrap().unwrap();
    let text = if output.status.success() { output.stdout } else { output.stderr };
    (output.status.success(), String::from_utf8(text).unwrap())
}

/// Write a config file that no other test uses.
fn config_file(name: &str, content: &Value) -> PathBuf {
    let file = format!("{name}-{}.json", std::process::id());
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(file);
    std::fs::write(&path, content.to_string()).unwrap();
    path
}

#[tokio::test]
async fn wifi_list_uses_the_api_key() {
    let server = unifi_os().await;
    let api = "/proxy/network/integration/v1";
    server
        .mock_async(|when, then| {
            when.method(GET).path(format!("{api}/info")).header("x-api-key", "key-1");
            then.status(200).json_body(json!({ "applicationVersion": "11.1.65" }));
        })
        .await;
    let page = |item: Value| json!({ "offset": 0, "limit": 200, "count": 1, "totalCount": 1, "data": [item] });
    let site = page(json!({ "id": "s1", "internalReference": "default", "name": "Home" }));
    reply(&server, GET, format!("{api}/sites"), site).await;
    let wifi = page(json!({ "id": "w1", "name": "Guests", "enabled": true, "type": "STANDARD" }));
    reply(&server, GET, format!("{api}/sites/s1/wifi/broadcasts"), wifi).await;

    let (ok, output) = run(&server, &["--api-key", "key-1", "wifi", "list"]).await;
    assert!(ok, "{output}");
    assert!(output.contains("Guests"), "{output}");
    let (ok, output) = run(&server, &["wifi", "list"]).await;
    assert!(!ok && output.contains("without an API key"), "{output}");
}

#[tokio::test]
async fn sync_names_the_changes_made_before_an_error() {
    let server = unifi_os().await;
    for collection in ["networkconf", "firewallgroup", "portforward"] {
        reply(&server, GET, format!("{SITE}/rest/{collection}"), envelope(json!([]))).await;
    }
    let created = envelope(json!([{ "_id": "n1", "name": "New" }]));
    reply(&server, POST, format!("{SITE}/rest/networkconf"), created).await;
    let content = json!({
        "unifi": { "host": server.base_url(), "username": "u", "password": "p" },
        "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }],
        "port_forward": [{ "name": "web", "dst_port": "80", "fwd": "10.1.0.2", "fwd_port": "80" }]
    });
    let config = config_file("sync", &content);
    let (ok, output) = run(&server, &["sync", "--config", config.to_str().unwrap()]).await;
    std::fs::remove_file(&config).unwrap();
    assert!(!ok && output.contains("before the error: Create Network: New"), "{output}");
}

#[tokio::test]
async fn diff_with_prune_lists_deletions() {
    let server = unifi_os().await;
    let networks = json!([{ "_id": "n1", "name": "Old", "purpose": "corporate" }]);
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks)).await;
    for collection in ["firewallgroup", "firewallrule", "portforward", "user"] {
        reply(&server, GET, format!("{SITE}/rest/{collection}"), envelope(json!([]))).await;
    }
    reply(&server, GET, format!("{SITE}/stat/sysinfo"), envelope(json!([{ "version": "8.6.9" }])))
        .await;
    reply(&server, GET, format!("{SITE_V2}/trafficrules"), json!([])).await;
    let content =
        json!({ "unifi": { "host": server.base_url(), "username": "u", "password": "p" } });
    let config = config_file("diff", &content);
    let path = config.to_str().unwrap();
    let pruned = run(&server, &["diff", "--prune", "--config", path]).await;
    let kept = run(&server, &["diff", "--config", path]).await;
    std::fs::remove_file(&config).unwrap();
    assert_eq!(pruned, (true, "Delete Network: Old\n".to_string()));
    assert_eq!(kept, (true, String::new()));
}

#[tokio::test]
async fn an_empty_api_key_counts_as_unset() {
    let server = unifi_os().await;
    let forwards = envelope(json!([]));
    reply(&server, GET, format!("{SITE}/rest/portforward"), forwards).await;
    let login = ["--username", "u", "--password", "p"];
    let list = ["port-forward", "list"];
    let args = [&["--api-key", ""], &login[..], &list[..]].concat();
    assert_eq!(run(&server, &args).await, (true, "[]\n".to_string()));

    let args = [&["--api-key", "k", "--two-factor-code", "123456"], &list[..]].concat();
    let (ok, output) = run(&server, &args).await;
    assert!(!ok && output.contains("API key"), "{output}");
}

#[tokio::test]
async fn an_empty_verify_ssl_variable_counts_as_unset() {
    let server = unifi_os().await;
    for collection in
        ["networkconf", "firewallgroup", "firewallrule", "portforward", "user", "usergroup"]
    {
        reply(&server, GET, format!("{SITE}/rest/{collection}"), envelope(json!([]))).await;
    }
    reply(&server, GET, format!("{SITE}/rest/setting/dns"), envelope(json!([]))).await;
    reply(&server, GET, format!("{SITE}/stat/sysinfo"), envelope(json!([{ "version": "8.6.9" }])))
        .await;
    for collection in ["trafficrules", "static-dns", "wireguard/users"] {
        reply(&server, GET, format!("{SITE_V2}/{collection}"), json!([])).await;
    }
    let info = json!({ "applicationVersion": "11.1.65" });
    reply(&server, GET, "/proxy/network/integration/v1/info".to_string(), info).await;

    // The export says which connection settings it was made with.
    let export = ["--api-key", "k", "export"];
    for (value, verified) in [("", true), (" ", true), ("true", true), ("false", false)] {
        let (ok, output) = run_with(&server, &[("UNIFI_VERIFY_SSL", value)], &export).await;
        assert!(ok && output.contains(&format!("verify_ssl: {verified}")), "{value:?}: {output}");
    }
    let (ok, output) = run(&server, &export).await;
    assert!(ok && output.contains("verify_ssl: true"), "{output}");
}
