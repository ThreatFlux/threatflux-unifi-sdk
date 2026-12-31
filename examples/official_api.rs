//! List `WiFi` networks and firewall policies through the official Network API.

use std::env;
use std::error::Error;

use threatflux_unifi_sdk::official::NetworkApi;
use threatflux_unifi_sdk::{UnifiClient, UnifiConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = UnifiConfig::for_api_key(env::var("UNIFI_HOST")?);
    let client = UnifiClient::connect_with_api_key(config, &env::var("UNIFI_API_KEY")?).await?;
    let site = NetworkApi::new(&client).site_by_name("default").await?;

    for wifi in site.wifi().list_all(None).await? {
        println!("WiFi: {}", wifi.name);
    }
    for policy in site.firewall_policies().list_all(None).await? {
        println!("Firewall policy: {}", policy.spec.name);
    }
    Ok(())
}
