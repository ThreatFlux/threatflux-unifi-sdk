use super::*;
use threatflux_unifi_sdk::official::VoucherRequest;

#[tokio::test]
async fn hotspot() {
    let server = console().await;
    let voucher = json!({
        "id": "v1", "createdAt": "2026-12-01T10:00:00Z", "name": "Visitors", "code": "4861409510",
        "authorizedGuestCount": 0, "expired": false, "timeLimitMinutes": 1440
    });
    server
        .mock_async(|when, then| {
            when.method(POST).path(format!("{ON_SITE}/hotspot/vouchers")).json_body(json!({
                "count": 2, "name": "Visitors", "timeLimitMinutes": 1440
            }));
            then.status(201).json_body(json!({ "vouchers": [voucher, voucher] }));
        })
        .await;
    server
        .mock_async(|when, then| {
            when.method(DELETE)
                .path(format!("{ON_SITE}/hotspot/vouchers"))
                .query_param("filter", "expired.eq(true)");
            then.status(200).json_body(json!({ "vouchersDeleted": 7 }));
        })
        .await;
    let guests = json!([{
        "id": "g1", "macAddress": "11:22:33:44:55:66", "authorization": { "voucherId": "v1" },
        "guestDetails": { "email": "guest@example.com" }
    }]);
    reply(&server, GET, format!("{ON_SITE}/hotspot/guests"), page(guests)).await;
    let count = json!({ "unauthorizedGuestDeviceCount": 3 });
    let all = reply(&server, DELETE, format!("{ON_SITE}/hotspot/guests"), count).await;
    let client = connect(&server).await;
    let site = site(&client);

    let mut request = VoucherRequest::new("Visitors", 1440);
    request.count = Some(2);
    assert_eq!(site.vouchers().create(&request).await.unwrap()[1].code, "4861409510");
    assert_eq!(site.vouchers().delete_matching("expired.eq(true)").await.unwrap(), 7);
    assert_eq!(site.guests().list_all(None).await.unwrap()[0].id, "g1");

    // Without a filter, this would end the access of every guest.
    assert!(matches!(
        site.guests().unauthorize_matching(" ").await,
        Err(UnifiError::InvalidInput(_))
    ));
    assert_eq!(all.calls_async().await, 0);
}
