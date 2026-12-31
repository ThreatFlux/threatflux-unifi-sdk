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

/// The error for a new text that the controller answers like this.
async fn refuse_text(value: &str, status: u16, body: &str) -> UnifiError {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{SITE_V2}/static-dns"));
            then.status(status).body(body);
        })
        .await;
    let mut record = DnsRecord::a_record("a", value);
    record.record_type = DnsRecordType::Txt;
    DnsService::new(&connect(&server).await).create(&record).await.unwrap_err()
}

/// The controller may send back what it refuses, and a text can be a token.
#[tokio::test]
async fn errors_leave_out_a_text_that_the_controller_repeats() {
    // This looks like a code.
    let value = "sample-token-7";
    let private = |msg: &str, field: &str| {
        json!({ "meta": { "rc": "error", "msg": msg,
                          "validationError": { "field": field, "pattern": value } } })
    };
    let bodies = [
        json!({ "code": value }).to_string(),
        json!({ "code": format!("api.err.{value}"), "message": value }).to_string(),
        json!({ "message": format!("api.err.InvalidValue: {value}") }).to_string(),
        private(&format!("api.{value}"), "value").to_string(),
        private(&format!("Invalid value {value}"), value).to_string(),
        value.to_string(),
        format!("api.err.{value}"),
        format!("Invalid value {value}"),
    ];
    for body in &bodies {
        for (status, reason) in [(400, "API error: Bad Request, "), (502, "502: Bad Gateway, ")] {
            let error = refuse_text(value, status, body).await;
            let text = format!("{error} {error:?}");
            assert!(!text.contains(value), "{body}: {text}");
            assert!(text.contains(&format!("{reason}with a reply that is left out")), "{text}");
        }
    }
    // Only a field that was sent is named.
    for (field, message) in
        [("value", "api.err.InvalidValue (field: value)"), (value, "api.err.InvalidValue")]
    {
        let body = private("api.err.InvalidValue", field).to_string();
        for (status, expected) in [(200, "error"), (400, "400")] {
            match refuse_text(value, status, &body).await {
                UnifiError::ApiError { code, message: text } => {
                    assert_eq!((&*code, &*text), (expected, message));
                }
                error => panic!("{error}"),
            }
        }
    }
    let error = refuse_text(value, 502, "").await;
    assert_eq!(error.to_string(), "server error 502: Bad Gateway");
}

/// The result of a deletion that the controller answers like this, with a
/// successful status.
async fn delete_with_reply(body: &str) -> Result<(), UnifiError> {
    let server = unifi_os().await;
    server
        .mock_async(|when, then| {
            when.method(DELETE).path(format!("{SITE_V2}/static-dns/d1"));
            then.status(200).body(body);
        })
        .await;
    DnsService::new(&connect(&server).await).delete("d1").await
}

#[tokio::test]
async fn a_reply_without_a_clear_success_is_none() {
    let refused = "api.err.InvalidValue";
    // These don't tell whether the change was made.
    for body in [
        json!({ "meta": { "rc": false }, "data": [] }),
        json!({ "meta": { "rc": null }, "data": [] }),
        json!({ "meta": { "rc": "sample-token-7" }, "data": [] }),
        json!({ "meta": { "msg": refused }, "data": [] }),
        json!({ "meta": {}, "data": [] }),
        json!({ "meta": null }),
        json!({ "code": "api.err.sample-token-7", "message": "Refused" }),
        json!({ "errorCode": 400, "message": "Refused" }),
    ] {
        let error = delete_with_reply(&body.to_string()).await.unwrap_err();
        assert!(matches!(error, UnifiError::UnreadableReply(_)), "{body}: {error}");
        assert!(!format!("{error} {error:?}").contains("sample"), "{error}");
        let server = unifi_os().await;
        reply(&server, GET, format!("{SITE}/self"), body.clone()).await;
        let error = connect(&server).await.get::<Value>("self").await.unwrap_err();
        assert!(matches!(error, UnifiError::InvalidResponse(_)), "{body}: {error}");
    }
    // These do, and the change was not made.
    for body in [
        json!({ "meta": { "rc": "error", "msg": refused }, "data": [] }),
        json!({ "code": refused, "errorCode": 400, "message": "Refused" }),
    ] {
        let error = delete_with_reply(&body.to_string()).await.unwrap_err();
        assert!(matches!(error, UnifiError::ApiError { .. }), "{body}: {error}");
        assert!(error.to_string().contains(refused), "{error}");
    }
    for body in ["", "{}", "[]", "null", r#"{"meta":{"rc":"ok"}}"#, r#"{"_id":"d1","code":"7"}"#] {
        delete_with_reply(body).await.unwrap();
    }
}
