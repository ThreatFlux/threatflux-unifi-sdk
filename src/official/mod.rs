//! Ubiquiti's official Network API.
//!
//! This is the documented API of the UniFi Network application, also called
//! the integration API. It needs an API key and covers sites, devices, clients,
//! networks, WiFi, the hotspot, the zone-based firewall, ACL rules, DNS
//! policies, switching and reference data. The rest of this crate uses the
//! private API of the same application, which can do more but is undocumented.
//!
//! Methods follow release 11.1 of the API, whose paths are the same as in 10.1
//! where both have them. A controller answers a request for something it does
//! not have with [`UnifiError::NotFound`].
//!
//! # Example
//!
//! ```rust,no_run
//! use threatflux_unifi_sdk::official::{FirewallAction, FirewallPolicySpec, NetworkApi};
//! use threatflux_unifi_sdk::{UnifiClient, UnifiConfig};
//!
//! # async fn example(api_key: &str) -> threatflux_unifi_sdk::Result<()> {
//! let config = UnifiConfig::for_api_key("https://192.168.1.1");
//! let client = UnifiClient::connect_with_api_key(config, api_key).await?;
//! let api = NetworkApi::new(&client);
//! let site = api.site_by_name("default").await?;
//!
//! let zones = site.firewall_zones().list_all(None).await?;
//! let zone = |name: &str| zones.iter().find(|zone| zone.spec.name == name).map(|zone| &zone.id);
//! if let (Some(internal), Some(external)) = (zone("Internal"), zone("External")) {
//!     let policy =
//!         FirewallPolicySpec::new("No internet", FirewallAction::block(), internal, external);
//!     site.firewall_policies().create(&policy).await?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Changing a resource
//!
//! An update replaces the whole resource. Read it, change its `spec` and send
//! that back. Fields that this SDK does not know are kept in `extra`.
//!
//! ```rust,no_run
//! # async fn example(site: threatflux_unifi_sdk::official::SiteApi<'_>, id: &str)
//! # -> threatflux_unifi_sdk::Result<()> {
//! let mut policy = site.firewall_policies().get(id).await?;
//! policy.spec.enabled = false;
//! site.firewall_policies().update(id, &policy.spec).await?;
//! # Ok(())
//! # }
//! ```

mod models;
mod objects;
mod site;

use std::marker::PhantomData;

use reqwest::Method;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use tracing::instrument;

use crate::client::{ApiScope, UnifiClient, path_segment};
use crate::error::{Result, UnifiError};
use crate::site_manager::SiteManagerClient;

pub use models::*;
pub use objects::*;
pub use site::SiteApi;

/// Largest page that the API returns.
const MAX_PAGE: u32 = 200;

/// How requests reach the Network application.
#[derive(Debug, Clone, Copy)]
enum Transport<'a> {
    Local(&'a UnifiClient),
    Cloud { client: &'a SiteManagerClient, console_id: &'a str },
}

/// Client for the official Network API.
#[derive(Debug, Clone, Copy)]
pub struct NetworkApi<'a> {
    transport: Transport<'a>,
}

impl<'a> NetworkApi<'a> {
    /// Use the API of a controller, through a client that was connected with
    /// [`UnifiClient::connect_with_api_key`].
    #[must_use]
    pub const fn new(client: &'a UnifiClient) -> Self {
        Self { transport: Transport::Local(client) }
    }

    /// Use the API of a console through Ubiquiti's cloud.
    ///
    /// `console_id` is a host ID from [`SiteManagerClient::hosts`]. The console
    /// needs firmware 5.0.3 or later.
    #[must_use]
    pub const fn through_cloud(client: &'a SiteManagerClient, console_id: &'a str) -> Self {
        Self { transport: Transport::Cloud { client, console_id } }
    }

    /// Call an endpoint of the API. `path` starts after `/v1/`.
    #[instrument(skip(self, query, body), fields(path = %path))]
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        match self.transport {
            Transport::Local(client) if !client.uses_api_key() => Err(UnifiError::NotSupported(
                "the official API needs a client connected with an API key".to_string(),
            )),
            Transport::Local(client) => {
                client.request(method, ApiScope::Official, path, query, body).await
            }
            Transport::Cloud { client, console_id } => {
                let scope = "proxy/network/integration/v1/";
                client.console_request_below(scope, console_id, method, path, query, body).await
            }
        }
    }

    /// Get the version of the Network application.
    pub async fn info(&self) -> Result<ApplicationInfo> {
        self.request(Method::GET, "info", &[], None).await
    }

    /// Sites that the API key can access.
    #[must_use]
    pub fn sites(&self) -> List<'a, SiteOverview> {
        List::new(*self, "sites".to_string())
    }

    /// Use a site by its ID, which is a UUID.
    pub fn site(&self, site_id: &str) -> Result<SiteApi<'a>> {
        SiteApi::new(*self, site_id)
    }

    /// Use a site by the name that the private API has for it, such as
    /// `default`, or by its display name.
    ///
    /// Fails if several sites have that display name.
    pub async fn site_by_name(&self, name: &str) -> Result<SiteApi<'a>> {
        let sites = self.sites().list_all(None).await?;
        if let Some(site) = sites.iter().find(|site| site.internal_reference == name) {
            return self.site(&site.id);
        }
        let mut named = sites.iter().filter(|site| site.name == name);
        match (named.next(), named.next()) {
            (Some(site), None) => self.site(&site.id),
            (None, _) => Err(UnifiError::NotFound(format!("Site {name} not found"))),
            _ => Err(UnifiError::InvalidInput(format!(
                "several sites are named {name}; use the site's ID instead"
            ))),
        }
    }

    /// Devices that wait for adoption, on any site.
    #[must_use]
    pub fn pending_devices(&self) -> List<'a, PendingDevice> {
        List::new(*self, "pending-devices".to_string())
    }

    /// Countries, for region filters.
    #[must_use]
    pub fn countries(&self) -> List<'a, Country> {
        List::new(*self, "countries".to_string())
    }

    /// Applications that traffic inspection recognizes.
    #[must_use]
    pub fn dpi_applications(&self) -> List<'a, DpiEntry> {
        List::new(*self, "dpi/applications".to_string())
    }

    /// Categories of those applications.
    #[must_use]
    pub fn dpi_categories(&self) -> List<'a, DpiEntry> {
        List::new(*self, "dpi/categories".to_string())
    }
}

/// Part of a list to read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListQuery {
    /// Number of items to skip.
    pub offset: Option<u64>,

    /// Items to return, up to 200. The API's default is 25.
    pub limit: Option<u32>,

    /// Filter expression, such as `name.like('Guest*')` or
    /// `and(enabled.eq(true), vlanId.gt(10))`.
    pub filter: Option<String>,
}

impl ListQuery {
    fn parameters(&self) -> Vec<(&'static str, String)> {
        let mut parameters = Vec::new();
        if let Some(offset) = self.offset {
            parameters.push(("offset", offset.to_string()));
        }
        if let Some(limit) = self.limit {
            parameters.push(("limit", limit.to_string()));
        }
        if let Some(filter) = &self.filter {
            parameters.push(("filter", filter.clone()));
        }
        parameters
    }
}

/// Page of a list.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Page<T> {
    /// Number of items before this page.
    pub offset: u64,

    /// Largest number of items on this page.
    pub limit: u32,

    /// Number of items on this page.
    pub count: u32,

    /// Number of items on all pages.
    pub total_count: u64,

    /// Items.
    pub data: Vec<T>,
}

/// A list that can be read page by page.
#[derive(Debug, Clone)]
pub struct List<'a, T> {
    api: NetworkApi<'a>,
    path: String,
    filters: bool,
    items: PhantomData<fn() -> T>,
}

impl<'a, T: DeserializeOwned> List<'a, T> {
    const fn new(api: NetworkApi<'a>, path: String) -> Self {
        Self { api, path, filters: true, items: PhantomData }
    }

    /// Refuse filters, for a list that the API has none for.
    const fn without_filters(mut self) -> Self {
        self.filters = false;
        self
    }

    /// Read one page.
    pub async fn list(&self, query: &ListQuery) -> Result<Page<T>> {
        if query.filter.is_some() && !self.filters {
            return Err(UnifiError::InvalidInput("the API can't filter this list".to_string()));
        }
        self.api.request(Method::GET, &self.path, &query.parameters(), None).await
    }

    /// Read all pages, with an optional filter.
    ///
    /// Fails if the pages don't add up to the number of items that the API
    /// reports, so that a short list is never taken for a complete one.
    pub async fn list_all(&self, filter: Option<&str>) -> Result<Vec<T>> {
        let mut items = Vec::new();
        loop {
            let offset = items.len() as u64;
            let query = ListQuery {
                offset: Some(offset),
                limit: Some(MAX_PAGE),
                filter: filter.map(str::to_string),
            };
            let page = self.list(&query).await?;
            let end = page.data.is_empty();
            items.extend(page.data);
            let count = items.len() as u64;
            if count == page.total_count {
                return Ok(items);
            }
            if end || count > page.total_count {
                return Err(UnifiError::InvalidResponse(format!(
                    "the list has {} items instead of {}",
                    items.len(),
                    page.total_count
                )));
            }
        }
    }

    fn item_path(&self, id: &str) -> Result<String> {
        Ok(format!("{}/{}", self.path, path_segment(id)?))
    }

    async fn item<D: DeserializeOwned>(&self, id: &str) -> Result<D> {
        self.api.request(Method::GET, &self.item_path(id)?, &[], None).await
    }
}

/// Settings of a resource, as sent to create or update it.
pub trait Spec: Serialize + DeserializeOwned + Send + Sync {
    /// What a list holds: the whole resource, or an overview without some of
    /// its settings.
    type Listed: DeserializeOwned;

    /// Fields that the API returns next to the settings but does not take.
    const READ_ONLY: &'static [&'static str] = &[];
}

/// A resource that exists on the controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resource<S> {
    /// Resource ID.
    pub id: String,

    /// Where the resource comes from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Metadata>,

    /// Settings.
    #[serde(flatten)]
    pub spec: S,
}

/// Resources of one kind that can be changed.
#[derive(Debug, Clone)]
pub struct Collection<'a, S: Spec> {
    items: List<'a, S::Listed>,
}

impl<'a, S: Spec> Collection<'a, S> {
    const fn new(api: NetworkApi<'a>, path: String) -> Self {
        Self { items: List::new(api, path) }
    }

    /// Read one page.
    pub async fn list(&self, query: &ListQuery) -> Result<Page<S::Listed>> {
        self.items.list(query).await
    }

    /// Read all pages, with an optional filter. See [`List::list_all`].
    pub async fn list_all(&self, filter: Option<&str>) -> Result<Vec<S::Listed>> {
        self.items.list_all(filter).await
    }

    /// Get a resource by ID.
    pub async fn get(&self, id: &str) -> Result<Resource<S>> {
        self.items.item(id).await
    }

    /// Create a resource.
    pub async fn create(&self, spec: &S) -> Result<Resource<S>> {
        let body = request_body(spec)?;
        self.items.api.request(Method::POST, &self.items.path, &[], Some(&body)).await
    }

    /// Replace a resource's settings.
    pub async fn update(&self, id: &str, spec: &S) -> Result<Resource<S>> {
        let body = request_body(spec)?;
        self.items.api.request(Method::PUT, &self.items.item_path(id)?, &[], Some(&body)).await
    }

    /// Delete a resource.
    pub async fn delete(&self, id: &str) -> Result<()> {
        self.send_delete(id, &[]).await
    }

    async fn send_delete(&self, id: &str, query: &[(&str, String)]) -> Result<()> {
        let path = self.items.item_path(id)?;
        let _: Value = self.items.api.request(Method::DELETE, &path, query, None).await?;
        Ok(())
    }
}

fn request_body<S: Spec>(spec: &S) -> Result<Value> {
    let mut body = serde_json::to_value(spec)?;
    if let Some(fields) = body.as_object_mut() {
        for field in S::READ_ONLY {
            fields.remove(*field);
        }
    }
    Ok(body)
}

/// Fields that this SDK has no name for. They are written back unchanged.
pub type Extra = Map<String, Value>;
