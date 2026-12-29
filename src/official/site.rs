//! Resources of one site.

use reqwest::Method;
use serde_json::{Value, json};

use super::{
    AclRuleSpec, AdoptedDevice, Collection, ConnectedClient, DeviceStatistics, DeviceTag,
    DnsPolicySpec, FirewallPolicy, FirewallPolicySpec, FirewallZoneSpec, GuestAccess, HotspotGuest,
    List, NetworkApi, NetworkReferences, NetworkSpec, PolicyOrder, Reference,
    TrafficMatchingListSpec, Voucher, VoucherRequest, WifiSpec,
};
use crate::client::{path_segment, take_field, unreadable};
use crate::error::{Result, UnifiError};

/// The part of the official API that belongs to one site.
///
/// Methods that return a [`List`] or [`Collection`] send nothing by
/// themselves.
#[derive(Debug, Clone)]
pub struct SiteApi<'a> {
    api: NetworkApi<'a>,
    path: String,
}

impl<'a> SiteApi<'a> {
    pub(super) fn new(api: NetworkApi<'a>, site_id: &str) -> Result<Self> {
        Ok(Self { api, path: format!("sites/{}", path_segment(site_id)?) })
    }

    fn items<T: serde::de::DeserializeOwned>(&self, path: &str) -> List<'a, T> {
        List::new(self.api, format!("{}/{path}", self.path))
    }

    fn collection<S: super::Spec>(&self, path: &str) -> Collection<'a, S> {
        Collection::new(self.api, format!("{}/{path}", self.path))
    }

    /// Networks.
    #[must_use]
    pub fn networks(&self) -> Collection<'a, NetworkSpec> {
        self.collection("networks")
    }

    /// WiFi networks.
    #[must_use]
    pub fn wifi(&self) -> Collection<'a, WifiSpec> {
        self.collection("wifi/broadcasts")
    }

    /// Zones of the zone-based firewall.
    #[must_use]
    pub fn firewall_zones(&self) -> Collection<'a, FirewallZoneSpec> {
        self.collection("firewall/zones")
    }

    /// Policies of the zone-based firewall.
    #[must_use]
    pub fn firewall_policies(&self) -> Collection<'a, FirewallPolicySpec> {
        self.collection("firewall/policies")
    }

    /// Access control rules of switches.
    #[must_use]
    pub fn acl_rules(&self) -> Collection<'a, AclRuleSpec> {
        self.collection("acl-rules")
    }

    /// Local DNS records and forwarded domains.
    #[must_use]
    pub fn dns_policies(&self) -> Collection<'a, DnsPolicySpec> {
        self.collection("dns/policies")
    }

    /// Lists of addresses and ports for firewall policies.
    #[must_use]
    pub fn traffic_matching_lists(&self) -> Collection<'a, TrafficMatchingListSpec> {
        self.collection("traffic-matching-lists")
    }

    /// Adopted devices.
    #[must_use]
    pub fn devices(&self) -> Devices<'a> {
        Devices { items: self.items("devices") }
    }

    /// Connected clients.
    #[must_use]
    pub fn clients(&self) -> Clients<'a> {
        Clients { items: self.items("clients") }
    }

    /// Guests of the hotspot portal. Since release 11.
    #[must_use]
    pub fn guests(&self) -> Guests<'a> {
        Guests { items: self.items("hotspot/guests") }
    }

    /// Hotspot vouchers.
    #[must_use]
    pub fn vouchers(&self) -> Vouchers<'a> {
        Vouchers { items: self.items("hotspot/vouchers") }
    }

    /// Link aggregation groups. Since release 11.
    #[must_use]
    pub fn lags(&self) -> ReadOnly<'a> {
        ReadOnly { items: self.items("switching/lags") }
    }

    /// Multi-chassis link aggregation domains. Since release 11.
    #[must_use]
    pub fn mc_lag_domains(&self) -> ReadOnly<'a> {
        ReadOnly { items: self.items("switching/mc-lag-domains") }
    }

    /// Switch stacks. Since release 11.
    #[must_use]
    pub fn switch_stacks(&self) -> ReadOnly<'a> {
        ReadOnly { items: self.items("switching/switch-stacks") }
    }

    /// WAN interfaces. The API has no filter for them, so this list refuses one.
    #[must_use]
    pub fn wans(&self) -> List<'a, Reference> {
        self.items("wans").without_filters()
    }

    /// VPN servers.
    #[must_use]
    pub fn vpn_servers(&self) -> List<'a, Reference> {
        self.items("vpn/servers")
    }

    /// Site-to-site VPN tunnels.
    #[must_use]
    pub fn vpn_tunnels(&self) -> List<'a, Reference> {
        self.items("vpn/site-to-site-tunnels")
    }

    /// RADIUS profiles.
    #[must_use]
    pub fn radius_profiles(&self) -> List<'a, Reference> {
        self.items("radius/profiles")
    }

    /// Device tags.
    #[must_use]
    pub fn device_tags(&self) -> List<'a, DeviceTag> {
        self.items("device-tags")
    }
}

impl Collection<'_, NetworkSpec> {
    /// List what uses a network.
    pub async fn references(&self, id: &str) -> Result<NetworkReferences> {
        let path = format!("{}/references", self.items.item_path(id)?);
        self.items.api.request(Method::GET, &path, &[], None).await
    }

    /// Delete a network even if something still uses it.
    pub async fn force_delete(&self, id: &str) -> Result<()> {
        self.send_delete(id, &[("force", "true".to_string())]).await
    }
}

impl Collection<'_, WifiSpec> {
    /// Delete a WiFi network even if something still uses it.
    pub async fn force_delete(&self, id: &str) -> Result<()> {
        self.send_delete(id, &[("force", "true".to_string())]).await
    }
}

impl Collection<'_, FirewallPolicySpec> {
    /// Turn logging on or off without sending the rest of the policy.
    ///
    /// This also works for policies of the system.
    pub async fn set_logging(&self, id: &str, enabled: bool) -> Result<FirewallPolicy> {
        let body = json!({ "loggingEnabled": enabled });
        self.items.api.request(Method::PATCH, &self.items.item_path(id)?, &[], Some(&body)).await
    }

    /// Get the order of the user-defined policies between two zones.
    pub async fn order(
        &self,
        source_zone_id: &str,
        destination_zone_id: &str,
    ) -> Result<PolicyOrder> {
        let query = zone_pair(source_zone_id, destination_zone_id);
        let reply = self.items.api.request(Method::GET, &self.order_path(), &query, None).await?;
        take_field(reply, "orderedFirewallPolicyIds")
    }

    /// Set the order of the user-defined policies between two zones.
    ///
    /// Start from [`Self::order`], so that no policy is left out.
    pub async fn set_order(
        &self,
        source_zone_id: &str,
        destination_zone_id: &str,
        order: &PolicyOrder,
    ) -> Result<PolicyOrder> {
        let query = zone_pair(source_zone_id, destination_zone_id);
        let body = json!({ "orderedFirewallPolicyIds": order });
        let path = self.order_path();
        let reply = self.items.api.request(Method::PUT, &path, &query, Some(&body)).await?;
        take_field(reply, "orderedFirewallPolicyIds").map_err(unreadable)
    }

    fn order_path(&self) -> String {
        format!("{}/ordering", self.items.path)
    }
}

fn zone_pair(source: &str, destination: &str) -> [(&'static str, String); 2] {
    [
        ("sourceFirewallZoneId", source.to_string()),
        ("destinationFirewallZoneId", destination.to_string()),
    ]
}

impl Collection<'_, AclRuleSpec> {
    /// Get the IDs of the user-defined rules in the order in which they apply.
    pub async fn order(&self) -> Result<Vec<String>> {
        let path = format!("{}/ordering", self.items.path);
        let reply = self.items.api.request(Method::GET, &path, &[], None).await?;
        take_field(reply, "orderedAclRuleIds")
    }

    /// Set the order of the user-defined rules.
    ///
    /// Start from [`Self::order`], so that no rule is left out.
    pub async fn set_order(&self, rule_ids: &[String]) -> Result<Vec<String>> {
        let path = format!("{}/ordering", self.items.path);
        let body = json!({ "orderedAclRuleIds": rule_ids });
        let reply = self.items.api.request(Method::PUT, &path, &[], Some(&body)).await?;
        take_field(reply, "orderedAclRuleIds").map_err(unreadable)
    }
}

/// Give a type the methods of the [`List`] it holds.
macro_rules! readable {
    ($name:ident, $item:ty) => {
        impl $name<'_> {
            /// Read one page.
            pub async fn list(&self, query: &super::ListQuery) -> Result<super::Page<$item>> {
                self.items.list(query).await
            }

            /// Read all pages, with an optional filter. See [`List::list_all`].
            pub async fn list_all(&self, filter: Option<&str>) -> Result<Vec<$item>> {
                self.items.list_all(filter).await
            }

            /// Get one by ID.
            pub async fn get(&self, id: &str) -> Result<$item> {
                self.items.item(id).await
            }
        }
    };
}

readable!(Devices, AdoptedDevice);
readable!(Clients, ConnectedClient);
readable!(Guests, HotspotGuest);
readable!(Vouchers, Voucher);
readable!(ReadOnly, Reference);

/// Resources that this API can only read.
#[derive(Debug, Clone)]
pub struct ReadOnly<'a> {
    items: List<'a, Reference>,
}

/// Adopted devices of a site.
#[derive(Debug, Clone)]
pub struct Devices<'a> {
    items: List<'a, AdoptedDevice>,
}

impl Devices<'_> {
    /// Adopt a device.
    ///
    /// `ignore_device_limit` adopts it even if the site has more devices than
    /// its console is meant for.
    pub async fn adopt(
        &self,
        mac_address: &str,
        ignore_device_limit: bool,
    ) -> Result<AdoptedDevice> {
        let body = json!({ "macAddress": mac_address, "ignoreDeviceLimit": ignore_device_limit });
        self.items.api.request(Method::POST, &self.items.path, &[], Some(&body)).await
    }

    /// Remove a device from the site and reset it.
    pub async fn remove(&self, id: &str) -> Result<()> {
        let path = self.items.item_path(id)?;
        let _: Value = self.items.api.request(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }

    /// Restart a device.
    pub async fn restart(&self, id: &str) -> Result<()> {
        self.act(&format!("{}/actions", self.items.item_path(id)?), "RESTART").await
    }

    /// Turn the power of a `PoE` port off and on again.
    pub async fn power_cycle_port(&self, id: &str, port: u32) -> Result<()> {
        let path = format!("{}/interfaces/ports/{port}/actions", self.items.item_path(id)?);
        self.act(&path, "POWER_CYCLE").await
    }

    async fn act(&self, path: &str, action: &str) -> Result<()> {
        let body = json!({ "action": action });
        let _: Value = self.items.api.request(Method::POST, path, &[], Some(&body)).await?;
        Ok(())
    }

    /// Get the latest statistics of a device.
    pub async fn statistics(&self, id: &str) -> Result<DeviceStatistics> {
        let path = format!("{}/statistics/latest", self.items.item_path(id)?);
        self.items.api.request(Method::GET, &path, &[], None).await
    }
}

/// Connected clients of a site.
#[derive(Debug, Clone)]
pub struct Clients<'a> {
    items: List<'a, ConnectedClient>,
}

impl Clients<'_> {
    /// Let a guest in. An earlier authorization ends.
    ///
    /// Returns the new authorization and the one it replaces.
    pub async fn authorize_guest(&self, id: &str, access: &GuestAccess) -> Result<Value> {
        let mut body = serde_json::to_value(access)?;
        body["action"] = "AUTHORIZE_GUEST_ACCESS".into();
        self.act(id, &body).await
    }

    /// End a guest's access and disconnect them.
    pub async fn unauthorize_guest(&self, id: &str) -> Result<Value> {
        self.act(id, &json!({ "action": "UNAUTHORIZE_GUEST_ACCESS" })).await
    }

    async fn act(&self, id: &str, body: &Value) -> Result<Value> {
        let path = format!("{}/actions", self.items.item_path(id)?);
        self.items.api.request(Method::POST, &path, &[], Some(body)).await
    }
}

/// Guests of a site's hotspot portal.
#[derive(Debug, Clone)]
pub struct Guests<'a> {
    items: List<'a, HotspotGuest>,
}

impl Guests<'_> {
    /// End a guest's access.
    pub async fn unauthorize(&self, id: &str) -> Result<()> {
        let path = self.items.item_path(id)?;
        let _: Value = self.items.api.request(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }

    /// End the access of all guests that match a filter, and return how many
    /// there were.
    ///
    /// If the reply does not say how many, this fails with
    /// [`UnifiError::UnreadableReply`], and the request was accepted.
    pub async fn unauthorize_matching(&self, filter: &str) -> Result<u64> {
        delete_matching(&self.items, filter, "unauthorizedGuestDeviceCount").await
    }

    /// Create a guest's own WiFi password.
    ///
    /// The documentation at hand does not show the fields of the request, so
    /// this takes it as JSON.
    pub async fn create_wifi_password(&self, id: &str, request: &Value) -> Result<Value> {
        let path = format!("{}/personal-wifi-password", self.items.item_path(id)?);
        self.items.api.request(Method::POST, &path, &[], Some(request)).await
    }

    /// Delete a guest's own WiFi password.
    pub async fn delete_wifi_password(&self, id: &str) -> Result<()> {
        let path = format!("{}/personal-wifi-password", self.items.item_path(id)?);
        let _: Value = self.items.api.request(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }
}

/// Hotspot vouchers of a site.
#[derive(Debug, Clone)]
pub struct Vouchers<'a> {
    items: List<'a, Voucher>,
}

impl Vouchers<'_> {
    /// Create vouchers.
    pub async fn create(&self, request: &VoucherRequest) -> Result<Vec<Voucher>> {
        let body = serde_json::to_value(request)?;
        let reply =
            self.items.api.request(Method::POST, &self.items.path, &[], Some(&body)).await?;
        take_field(reply, "vouchers").map_err(unreadable)
    }

    /// Delete a voucher.
    pub async fn delete(&self, id: &str) -> Result<()> {
        let path = self.items.item_path(id)?;
        let _: Value = self.items.api.request(Method::DELETE, &path, &[], None).await?;
        Ok(())
    }

    /// Delete all vouchers that match a filter, such as `expired.eq(true)`, and
    /// return how many there were.
    ///
    /// If the reply does not say how many, this fails with
    /// [`UnifiError::UnreadableReply`], and the request was accepted.
    pub async fn delete_matching(&self, filter: &str) -> Result<u64> {
        delete_matching(&self.items, filter, "vouchersDeleted").await
    }
}

/// Delete everything that matches a filter. Without one, the API could take
/// the request as one for the whole list.
async fn delete_matching<T: serde::de::DeserializeOwned>(
    items: &List<'_, T>,
    filter: &str,
    count: &str,
) -> Result<u64> {
    if filter.trim().is_empty() {
        return Err(UnifiError::InvalidInput("the filter is empty".to_string()));
    }
    let query = [("filter", filter.to_string())];
    let reply: Value = items.api.request(Method::DELETE, &items.path, &query, None).await?;
    reply[count].as_u64().ok_or_else(|| {
        UnifiError::UnreadableReply(format!("it has no count of what was removed ({count})"))
    })
}
