use super::*;
use threatflux_unifi_sdk::official::DnsPolicySpec;

#[tokio::test]
async fn dns_policies() {
    let server = console().await;
    let records = [
        (
            DnsPolicySpec::a("a.lan", "10.0.0.1", 60),
            json!({ "type": "A_RECORD", "domain": "a.lan", "ipv4Address": "10.0.0.1", "ttlSeconds": 60 }),
        ),
        (
            DnsPolicySpec::aaaa("a.lan", "fd00::1", 60),
            json!({ "type": "AAAA_RECORD", "domain": "a.lan", "ipv6Address": "fd00::1", "ttlSeconds": 60 }),
        ),
        (
            DnsPolicySpec::cname("b.lan", "a.lan", 60),
            json!({ "type": "CNAME_RECORD", "domain": "b.lan", "targetDomain": "a.lan", "ttlSeconds": 60 }),
        ),
        (
            DnsPolicySpec::mx("lan", "mx.lan", 10),
            json!({ "type": "MX_RECORD", "domain": "lan", "mailServerDomain": "mx.lan", "priority": 10 }),
        ),
        (
            DnsPolicySpec::txt("lan", "v=spf1 -all"),
            json!({ "type": "TXT_RECORD", "domain": "lan", "text": "v=spf1 -all" }),
        ),
        (
            DnsPolicySpec::srv("lan", "_sip", "_tcp", "pbx.lan", 5060),
            json!({ "type": "SRV_RECORD", "domain": "lan", "service": "_sip", "protocol": "_tcp",
                 "serverDomain": "pbx.lan", "port": 5060, "priority": 0, "weight": 0 }),
        ),
        (
            DnsPolicySpec::forward("corp.example", "10.9.0.53"),
            json!({ "type": "FORWARD_DOMAIN", "domain": "corp.example", "ipAddress": "10.9.0.53" }),
        ),
    ];
    for (_, body) in &records {
        let mut body = body.clone();
        body["enabled"] = json!(true);
        create(&server, "dns/policies", body).await;
    }
    let client = connect(&server).await;
    let site = site(&client);

    for (spec, _) in &records {
        assert_eq!(&site.dns_policies().create(spec).await.unwrap().spec, spec);
    }
}
