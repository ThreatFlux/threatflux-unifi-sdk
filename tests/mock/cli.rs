use super::round_trip::with;
use super::*;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Run the CLI against a mock server, without the caller's environment.
async fn run(server: &MockServer, args: &[&str]) -> (bool, String) {
    let (ok, stdout, stderr) = run_with(server, &[], args).await;
    (ok, if ok { stdout } else { stderr })
}

/// The same with these environment variables, and with both outputs.
async fn run_with(
    server: &MockServer,
    variables: &[(&str, &str)],
    args: &[&str],
) -> (bool, String, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_unifi-cli"));
    for variable in ["HOST", "USERNAME", "PASSWORD", "API_KEY", "SITE", "VERIFY_SSL", "TIMEOUT"] {
        command.env_remove(format!("UNIFI_{variable}"));
    }
    command.envs(variables.iter().copied());
    command.args(["--host", &server.base_url()]).args(args);
    let output = tokio::task::spawn_blocking(move || command.output()).await.unwrap().unwrap();
    let [stdout, stderr] =
        [output.stdout, output.stderr].map(|text| String::from_utf8(text).unwrap());
    (output.status.success(), stdout, stderr)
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
    assert!(!ok && output.contains("applied before the error: Create Network: New"), "{output}");
    // The mock doesn't know the request, so it was refused.
    assert!(!output.contains("uncertain") && !output.contains("nothing"), "{output}");
}

#[tokio::test]
async fn a_failed_dry_run_says_that_nothing_was_applied() {
    let server = site_with_an_old_network(json!([])).await;
    let reservation = json!({ "mac": "aa:bb:cc:00:00:01", "ip": "10.1.0.5" });
    let content = json!({
        "unifi": { "host": server.base_url(), "username": "u", "password": "p" },
        "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }],
        "dhcp_reservations": [reservation, reservation]
    });
    let config = config_file("dry-run", &content);
    let path = config.to_str().unwrap();
    for (options, planned) in [(&["--dry-run"][..], true), (&[], false)] {
        let args = [&["sync", "--config", path], options].concat();
        let (ok, stdout, stderr) = run_with(&server, &[], &args).await;
        assert!(!ok && stdout.is_empty(), "{stdout}");
        let plan = "planned, not applied: Create Network: New (10.1.0.1/24)\n";
        assert_eq!(stderr.contains(plan), planned, "{stderr}");
        assert!(stderr.contains("nothing was applied\nError: "), "{stderr}");
        assert!(!stderr.contains("before the error"), "{stderr}");
    }
    std::fs::remove_file(&config).unwrap();
}

#[tokio::test]
async fn sync_names_a_change_that_the_controller_may_have_made() {
    let vpn_key = "wg-secret";
    // A page or a value of the wrong type in place of the record, and an error
    // of a server on the way.
    for (status, body, is_uncertain) in [
        (200, format!("<html>{vpn_key}</html>"), true),
        (200, envelope(json!(vpn_key)).to_string(), true),
        (502, "Bad gateway".to_string(), true),
        (502, json!({ "code": "BAD_GATEWAY", "message": "Bad gateway" }).to_string(), true),
        (400, "Refused".to_string(), false),
        (400, json!({ "code": "INVALID", "message": "Refused" }).to_string(), false),
        (
            200,
            json!({ "meta": { "rc": "error", "msg": "Refused" }, "data": [] }).to_string(),
            false,
        ),
    ] {
        let server = site_with_an_old_network(json!([])).await;
        server
            .mock_async(|when, then| {
                when.method(POST).path(format!("{SITE}/rest/networkconf"));
                then.status(status).body(&body);
            })
            .await;
        let content = json!({
            "unifi": { "host": server.base_url(), "username": "u", "password": "login-secret" },
            "networks": [{ "name": "New", "subnet": "10.1.0.1/24" }]
        });
        let config = config_file("uncertain", &content);
        let args = ["sync", "--config", config.to_str().unwrap()];
        let (ok, stdout, stderr) = run_with(&server, &[], &args).await;
        std::fs::remove_file(&config).unwrap();
        assert!(!ok && stdout.is_empty(), "{stdout}");
        let uncertain =
            "uncertain: Create Network: New (10.1.0.1/24): the controller may have applied this";
        assert_eq!(stderr.contains(uncertain), is_uncertain, "{body}: {stderr}");
        assert_eq!(stderr.contains("nothing was applied"), !is_uncertain, "{body}: {stderr}");
        assert!(!stderr.contains("secret"), "{stderr}");
    }
}

/// The records of each pair have one name. One of the rules is made, and the
/// other one gets a server error.
#[tokio::test]
async fn sync_tells_records_of_one_name_apart() {
    let server = site_with_an_old_network(json!([])).await;
    let rules = format!("{SITE}/rest/firewallrule");
    for (ruleset, status) in [("WAN_IN", 200), ("LAN_IN", 502)] {
        let made = json!([{ "_id": "r1", "name": "web", "ruleset": ruleset }]);
        server
            .mock_async(|when, then| {
                when.method(POST)
                    .path(&rules)
                    .json_body_includes(json!({ "ruleset": ruleset }).to_string());
                then.status(status).json_body(envelope(made));
            })
            .await;
    }
    let rule = json!({ "name": "web", "action": "drop" });
    let forward = |port: &str, proto: &str| {
        json!({ "name": "web", "dst_port": port, "fwd": "10.1.0.2",
                                                    "fwd_port": port, "proto": proto })
    };
    let record = |value: &str| json!({ "key": "web", "value": value });
    let traffic = |action: &str| json!({ "description": "web", "action": action });
    let content = json!({
        "unifi": { "host": server.base_url(), "username": "u", "password": "p" },
        "firewall": { "lan_in": [rule], "wan_in": [rule] },
        "port_forward": [forward("80", "tcp"), forward("80", "udp")],
        "traffic_rules": [traffic("block"), traffic("allow")],
        "dns": { "records": [record("10.1.0.2"), record("10.1.0.3")] }
    });
    reply(&server, GET, format!("{SITE_V2}/static-dns"), json!([])).await;
    let config = config_file("one-name", &content);
    let path = config.to_str().unwrap();
    let (ok, plan, stderr) = run_with(&server, &[], &["diff", "--config", path]).await;
    assert!(ok, "{stderr}");
    let lines: BTreeSet<&str> = plan.lines().collect();
    assert_eq!((lines.len(), plan.lines().count()), (8, 8), "{plan}");
    for line in
        ["FirewallRule: web (WAN_IN)", "PortForward: web (80/udp)", "DnsRecord: web (A 10.1.0.3)"]
    {
        assert!(lines.contains(&*format!("Create {line}")), "{plan}");
    }

    let (ok, _, stderr) = run_with(&server, &[], &["sync", "--config", path]).await;
    std::fs::remove_file(&config).unwrap();
    assert!(!ok);
    for line in [
        "applied before the error: Create FirewallRule: web (WAN_IN)\n",
        "uncertain: Create FirewallRule: web (LAN_IN): the controller may have applied this",
    ] {
        assert!(stderr.contains(line), "{stderr}");
    }
}

fn dns_text(id: &str, key: &str) -> Value {
    json!({ "_id": id, "key": key, "record_type": "TXT", "value": format!("secret-{id}"),
            "enabled": true })
}

/// A site with some texts in its DNS, which answers a new text `d5` like this.
async fn site_with_dns_texts(status: u16, refusal: &str) -> MockServer {
    let server = site_with_an_old_network(json!([])).await;
    let path = format!("{SITE_V2}/static-dns");
    let protected = with(dns_text("d3", "old"), &json!({ "attr_no_delete": true }));
    let records = json!([dns_text("d1", "web"), dns_text("d2", "old"), protected]);
    reply(&server, GET, path.clone(), records).await;
    reply(&server, PUT, format!("{path}/d1"), dns_text("d1", "web")).await;
    let created = dns_text("d4", "web").to_string();
    for (id, status, body) in [("d4", 200, &*created), ("d5", status, refusal)] {
        let value = json!({ "value": format!("secret-{id}") });
        server
            .mock_async(|when, then| {
                when.method(POST).path(&path).json_body_includes(value.to_string());
                then.status(status).body(body);
            })
            .await;
    }
    server
}

/// A text can be a private token, so the ID or the place in the config tells
/// these records apart, and an error of the controller doesn't repeat it.
#[tokio::test]
async fn sync_does_not_print_the_text_of_a_dns_record() {
    let refused = "Invalid value secret-d5";
    let left_out = "with a reply that is left out because it can repeat private values";
    let message = json!({ "message": refused });
    let envelope = json!({ "meta": { "rc": "error", "msg": refused } });
    // The value also looks like a code.
    let code = json!({ "code": "secret-d5", "message": "api.err.secret-d5" });
    let text = |body: &Value| body.to_string();
    for (status, refusal, error) in [
        (502, text(&dns_text("d5", "web")), "server error 502: Bad Gateway"),
        (502, refused.to_string(), "server error 502: Bad Gateway"),
        (400, refused.to_string(), "API error: Bad Request"),
        (400, text(&message), "API error: Bad Request"),
        (400, text(&envelope), "API error: Bad Request"),
        (200, text(&envelope), "API error: the request was refused"),
        (400, text(&code), "API error: Bad Request"),
        (400, "secret-d5".to_string(), "API error: Bad Request"),
    ] {
        let server = site_with_dns_texts(status, &refusal).await;
        let record = |id: &str| {
            json!({ "key": "web", "record_type": "TXT", "value": format!("secret-{id}"),
                    "ttl": 60 })
        };
        let content = json!({
            "unifi": { "host": server.base_url(), "username": "u", "password": "p" },
            "dns": { "records": [record("d1"), record("d4"), record("d5")] }
        });
        let config = config_file("dns-text", &content);
        let path = config.to_str().unwrap();
        let (ok, plan, warnings) =
            run_with(&server, &[], &["diff", "--prune", "--config", path]).await;
        let (is_synced, stdout, unfinished) =
            run_with(&server, &[], &["sync", "--config", path]).await;
        std::fs::remove_file(&config).unwrap();
        assert!(ok && !is_synced, "{warnings}");
        let output = [plan, warnings, stdout, unfinished].concat();
        assert!(!output.contains("secret"), "{output}");
        assert!(output.contains(&format!("Error: {error}, {left_out}")), "{output}");
        for line in [
            "\nCreate DnsRecord: web (TXT, 3 of 3 in the config)\n",
            "\nDelete DnsRecord: old (TXT, ID d2)\n",
            "warning: DnsRecord \"old\" (TXT, ID d3) not deleted: ",
            "applied before the error: Update DnsRecord: web (TXT, ID d1)\n",
            "applied before the error: Create DnsRecord: web (TXT, 2 of 3 in the config)\n",
        ] {
            assert!(output.contains(line), "{line} {output}");
        }
        let uncertain = "uncertain: Create DnsRecord: web (TXT, 3 of 3 in the config): the";
        assert_eq!(output.contains(uncertain), status == 502, "{output}");
    }
}

/// Both networks are gone from the config, and only the first one is deleted.
#[tokio::test]
async fn sync_tells_which_network_of_one_name_was_deleted() {
    let lan = json!({ "vlan": 10, "vlan_enabled": true, "ip_subnet": "10.1.0.1/24" });
    let other_lan = json!({ "vlan": 20, "vlan_enabled": true });
    // The second reply doesn't tell whether the network is gone.
    let unclear = json!({ "meta": { "msg": "api.err.InvalidValue" }, "data": [] });
    for (fields, details, second_reply) in [
        (
            [lan, other_lan],
            ["VLAN 10, 10.1.0.1/24, ID n1", "VLAN 20, ID n2"],
            (502, envelope(json!([]))),
        ),
        ([json!({}), json!({})], ["ID n1", "ID n2"], (200, unclear)),
    ] {
        let [first, second] = fields;
        let network = |id: &str, fields: &Value| {
            with(json!({ "_id": id, "name": "Old", "purpose": "corporate" }), fields)
        };
        let networks = json!([network("n1", &first), network("n2", &second)]);
        let server = site_with(networks, json!([])).await;
        for (id, (status, body)) in [("n1", (200, envelope(json!([])))), ("n2", second_reply)] {
            server
                .mock_async(|when, then| {
                    let path = format!("{SITE}/rest/networkconf/{id}");
                    when.method(httpmock::Method::DELETE).path(path);
                    then.status(status).json_body(body);
                })
                .await;
        }
        let content =
            json!({ "unifi": { "host": server.base_url(), "username": "u", "password": "p" } });
        let config = config_file("one-network-name", &content);
        let args = ["sync", "--prune", "--config", config.to_str().unwrap()];
        let (ok, _, stderr) = run_with(&server, &[], &args).await;
        std::fs::remove_file(&config).unwrap();
        assert!(!ok);
        for (start, details) in ["applied before the error", "uncertain"].iter().zip(details) {
            let line = format!("{start}: Delete Network: Old ({details})");
            assert!(stderr.contains(&line), "{line} {stderr}");
        }
    }
}

/// The controller may have made the rule before a server on the way failed, so
/// it isn't sent again with another index.
#[tokio::test]
async fn sync_does_not_send_a_rule_again_after_a_server_error() {
    let server = site_with_an_old_network(json!([])).await;
    let create = server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE}/rest/firewallrule"));
            then.status(502).body("api.err.FirewallRuleIndexOutOfRange");
        })
        .await;
    let content = json!({
        "unifi": { "host": server.base_url(), "username": "u", "password": "p" },
        "firewall": { "lan_in": [{ "name": "New", "action": "drop", "rule_index": 2001 }] }
    });
    let config = config_file("rule-again", &content);
    let args = ["sync", "--config", config.to_str().unwrap()];
    let (ok, _, stderr) = run_with(&server, &[], &args).await;
    std::fs::remove_file(&config).unwrap();
    assert!(!ok && stderr.contains("uncertain: Create FirewallRule: New"), "{stderr}");
    assert_eq!(create.calls_async().await, 1);
}

/// The v2 API's records are read in two steps, and the second one checks types.
#[tokio::test]
async fn sync_does_not_print_a_value_of_the_wrong_type() {
    let server = site_with_an_old_network(json!([])).await;
    let stored = json!({ "_id": "t1", "description": "New", "enabled": "reply-secret" });
    reply(&server, POST, format!("{SITE_V2}/trafficrules"), stored).await;
    let content = json!({
        "unifi": { "host": server.base_url(), "username": "u", "password": "p" },
        "traffic_rules": [{ "description": "New", "action": "block", "enabled": true }]
    });
    let config = config_file("wrong-type", &content);
    let args = ["sync", "--config", config.to_str().unwrap()];
    let (ok, _, stderr) = run_with(&server, &[], &args).await;
    std::fs::remove_file(&config).unwrap();
    assert!(!ok && !stderr.contains("reply-secret"), "{stderr}");
    assert!(
        stderr.contains("uncertain: Create TrafficRule: New (BLOCK INTERNET): the controller may"),
        "{stderr}"
    );
    assert!(stderr.contains("invalid type: string, expected"), "{stderr}");
}

/// A site with the network `Old` and these clients.
async fn site_with_an_old_network(clients: Value) -> MockServer {
    site_with(json!([{ "_id": "n1", "name": "Old", "purpose": "corporate" }]), clients).await
}

async fn site_with(networks: Value, clients: Value) -> MockServer {
    let server = unifi_os().await;
    reply(&server, GET, format!("{SITE}/rest/networkconf"), envelope(networks)).await;
    reply(&server, GET, format!("{SITE}/rest/user"), envelope(clients)).await;
    for collection in ["firewallgroup", "firewallrule", "portforward"] {
        reply(&server, GET, format!("{SITE}/rest/{collection}"), envelope(json!([]))).await;
    }
    reply(&server, GET, format!("{SITE}/stat/sysinfo"), envelope(json!([{ "version": "8.6.9" }])))
        .await;
    reply(&server, GET, format!("{SITE_V2}/trafficrules"), json!([])).await;
    server
}

#[tokio::test]
async fn diff_and_sync_say_why_a_prune_skips_a_network() {
    // The controller doesn't say which network this client keeps.
    let record = json!({ "_id": "u1", "mac": "aa:bb:cc:00:00:01", "use_fixedip": true });
    let server = site_with_an_old_network(json!([record])).await;
    let path = format!("{SITE}/stat/user/aa:bb:cc:00:00:01");
    reply(&server, GET, path, envelope(json!([record]))).await;
    let deletion = server
        .mock_async(|when, then| {
            when.method(httpmock::Method::DELETE);
            then.status(200).json_body(envelope(json!([])));
        })
        .await;
    let content =
        json!({ "unifi": { "host": server.base_url(), "username": "u", "password": "p" } });
    let config = config_file("skipped", &content);
    let path = config.to_str().unwrap();
    let warning =
        "warning: Network \"Old\" (ID n1) not deleted: the controller doesn't say which network";
    for (command, stdout) in [("diff", ""), ("sync", "0 changes (dry_run=false)\n")] {
        let args = [command, "--prune", "--config", path];
        let (ok, output, warnings) = run_with(&server, &[], &args).await;
        assert!(ok && output == stdout, "{output} {warnings}");
        assert!(warnings.contains(warning), "{warnings}");
        let (ok, output, warnings) = run_with(&server, &[], &[command, "--config", path]).await;
        assert!(ok && output == stdout && warnings.is_empty(), "{output} {warnings}");
    }
    std::fs::remove_file(&config).unwrap();
    assert_eq!(deletion.calls_async().await, 0);
}

#[tokio::test]
async fn diff_with_prune_lists_deletions() {
    let server = site_with_an_old_network(json!([])).await;
    let content =
        json!({ "unifi": { "host": server.base_url(), "username": "u", "password": "p" } });
    let config = config_file("diff", &content);
    let path = config.to_str().unwrap();
    let pruned = run(&server, &["diff", "--prune", "--config", path]).await;
    let kept = run(&server, &["diff", "--config", path]).await;
    std::fs::remove_file(&config).unwrap();
    assert_eq!(pruned, (true, "Delete Network: Old (ID n1)\n".to_string()));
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
        let (ok, output, _) = run_with(&server, &[("UNIFI_VERIFY_SSL", value)], &export).await;
        assert!(ok && output.contains(&format!("verify_ssl: {verified}")), "{value:?}: {output}");
    }
    let (ok, output) = run(&server, &export).await;
    assert!(ok && output.contains("verify_ssl: true"), "{output}");
}
