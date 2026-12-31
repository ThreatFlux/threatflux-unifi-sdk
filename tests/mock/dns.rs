use super::*;
use threatflux_unifi_sdk::{DnsRecord, DnsRecordType, DnsService, UnifiError};

fn records() -> Value {
    json!([
        { "_id": "d1", "enabled": true, "key": "nas.lan", "port": 0, "priority": 0,
          "record_type": "AAAA", "ttl": 0, "value": "fd00::2", "weight": 0, "x_unknown": "kept" },
        { "_id": "d2", "enabled": true, "key": "_sip._tcp.lan", "port": 5060, "priority": 10,
          "record_type": "SRV", "ttl": 300, "value": "pbx.lan", "weight": 5 }
    ])
}

#[tokio::test]
async fn records_use_the_static_dns_api() {
    let server = unifi_os().await;
    let path = format!("{SITE_V2}/static-dns");
    reply(&server, GET, path.clone(), records()).await;
    let update = server
        .mock_async(|when, then| {
            let mut body = records()[0].clone();
            body["value"] = json!("fd00::3");
            when.method(PUT).path(format!("{path}/d1")).json_body(body.clone());
            then.status(200).json_body(body);
        })
        .await;
    let create = server
        .mock_async(|when, then| {
            when.method(POST).path(path.clone()).json_body(json!({
                "enabled": true, "key": "mail.lan", "record_type": "MX", "value": "mx.lan",
                "priority": 10
            }));
            then.status(200).json_body(json!({
                "_id": "d3", "enabled": true, "key": "mail.lan", "record_type": "MX",
                "value": "mx.lan", "priority": 10
            }));
        })
        .await;
    let delete = reply(&server, DELETE, format!("{path}/d2"), json!({})).await;
    let client = connect(&server).await;
    let dns = DnsService::new(&client);

    let srv = dns.get("d2").await.unwrap();
    assert_eq!((srv.record_type, srv.port), (DnsRecordType::Srv, Some(5060)));
    assert!(matches!(dns.get("gone").await.unwrap_err(), UnifiError::NotFound(_)));

    assert_eq!(dns.update_ip("d1", "fd00::3").await.unwrap().value, "fd00::3");
    update.assert_async().await;

    let mut record = DnsRecord::new("mail.lan", DnsRecordType::Mx, "mx.lan");
    record.priority = Some(10);
    assert_eq!(dns.create(&record).await.unwrap().id.as_deref(), Some("d3"));
    create.assert_async().await;

    dns.delete("d2").await.unwrap();
    delete.assert_async().await;
}

#[tokio::test]
async fn errors_carry_the_controllers_code() {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE_V2}/static-dns"));
            then.status(400).json_body(json!({
                "code": "api.err.InvalidKey", "errorCode": 400, "message": "Invalid key"
            }));
        })
        .await;
    let client = connect(&server).await;
    let err = DnsService::new(&client).create_a_record("bad key", "10.0.0.1").await.unwrap_err();
    assert!(
        matches!(&err, UnifiError::ApiError { code, .. } if code == "api.err.InvalidKey"),
        "{err}"
    );
}

/// The controller may send back what it refuses, and a text can be a token.
#[tokio::test]
async fn errors_have_the_codes_of_a_reply_but_no_other_text() {
    let meta = |msg: &str| {
        json!({ "rc": "error", "msg": msg,
                "validationError": { "field": "value", "pattern": "secret" } })
    };
    let left_out = "with a text that is left out";
    let code = "(code: api.err.InvalidValue)";
    for (reply, expected) in [
        (json!({ "message": "Invalid value secret" }).to_string(), [left_out, "Ba"]),
        (json!({ "message": "secret" }).to_string(), [left_out, "Ba"]),
        (json!({ "message": "api.err.InvalidValue: secret" }).to_string(), [left_out, "Ba"]),
        (json!({ "meta": meta("Invalid value secret") }).to_string(), [left_out, "Ba"]),
        (json!({ "value": "secret", "code": "not a code: secret" }).to_string(), [left_out, "Ba"]),
        ("Invalid value secret".to_string(), [left_out, "Ba"]),
        (String::new(), ["Ba", "Ba"]),
        (
            json!({ "meta": meta("api.err.InvalidValue"), "data": ["secret"] }).to_string(),
            ["api.err.InvalidValue (field: value)", ""],
        ),
        (
            json!({ "code": "api.err.InvalidValue", "message": "Invalid secret" }).to_string(),
            [left_out, code],
        ),
    ] {
        for (status, reason) in [(400, "Bad Request"), (502, "Bad Gateway"), (200, "")] {
            // Not every one of these is an error with status 200.
            if status == 200 && !reply.contains("rc") {
                continue;
            }
            let server = unifi_os().await;
            server
                .mock_async(|when, then| {
                    when.method(POST).path(format!("{SITE_V2}/static-dns"));
                    then.status(status).body(&reply);
                })
                .await;
            let client = connect(&server).await;
            let err = DnsService::new(&client).create_a_record("a", "10.0.0.1").await.unwrap_err();
            let text = format!("{err} {err:?}");
            assert!(!text.contains("secret"), "{text}");
            for part in expected {
                let part = if part == "Ba" { reason } else { part };
                assert!(text.contains(part), "{reply} {status}: {text}");
            }
        }
    }
}
