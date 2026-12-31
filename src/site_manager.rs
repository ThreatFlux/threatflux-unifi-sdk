//! Ubiquiti's Site Manager API.
//!
//! The cloud service at `api.ui.com` lists the consoles, sites and devices of a
//! UI account and reports internet metrics and SD-WAN configurations. It can
//! also pass requests on to a console, which
//! [`NetworkApi::through_cloud`](crate::official::NetworkApi::through_cloud)
//! uses.
//!
//! API keys are created at `unifi.ui.com`. They are not the same as the API
//! keys of a console.
//!
//! ```rust,no_run
//! use threatflux_unifi_sdk::official::NetworkApi;
//! use threatflux_unifi_sdk::site_manager::SiteManagerClient;
//!
//! # async fn example(api_key: &str) -> threatflux_unifi_sdk::Result<()> {
//! let cloud = SiteManagerClient::new(api_key)?;
//! for host in cloud.hosts().await? {
//!     let info = NetworkApi::through_cloud(&cloud, &host.id).info().await?;
//!     println!("{}: Network {}", host.id, info.application_version);
//! }
//! # Ok(())
//! # }
//! ```

use std::collections::HashSet;

use reqwest::{Client, Method, StatusCode, header::HeaderValue};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use tracing::instrument;
use url::Url;

use crate::client::{
    api_key_header, connection_error, http_client, join_below, only_read, path_segment, read_reply,
    require_https, status_error, take_field, with_query,
};
use crate::error::{Result, UnifiError};

/// Address of the service.
const BASE_URL: &str = "https://api.ui.com";

/// Limit for one request. The service waits up to 25 seconds for a console.
const TIMEOUT_SECS: u64 = 35;

/// Client for the Site Manager API.
#[derive(Debug, Clone)]
pub struct SiteManagerClient {
    client: Client,
    base_url: Url,
    api_key: HeaderValue,
}

impl SiteManagerClient {
    /// Create a client with an API key of a UI account.
    pub fn new(api_key: &str) -> Result<Self> {
        Self::with_base_url(api_key, BASE_URL)
    }

    /// Create a client for another address, such as a proxy or a test server.
    ///
    /// If the address has a path, all requests go below it. It must use HTTPS,
    /// unless it is on this computer.
    pub fn with_base_url(api_key: &str, base_url: &str) -> Result<Self> {
        let base_url = Url::parse(base_url)?;
        if base_url.cannot_be_a_base() {
            return Err(url::ParseError::RelativeUrlWithCannotBeABaseBase.into());
        }
        require_https(&base_url)?;
        Ok(Self {
            client: http_client(true, TIMEOUT_SECS)?,
            base_url,
            api_key: api_key_header(api_key)?,
        })
    }

    /// Call an endpoint of the API. `path` starts with the version, as in
    /// `v1/hosts`.
    #[instrument(skip(self, query, body), fields(path = %path))]
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        self.send(method, join_below(&self.base_url, "/", path)?, query, body).await
    }

    async fn send<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        let mut request = self
            .client
            .request(method.clone(), with_query(url, query))
            .header("x-api-key", self.api_key.clone());
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await.map_err(connection_error)?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(UnifiError::AuthenticationFailed(
                "the API key was not accepted".to_string(),
            ));
        }
        if !response.status().is_success() {
            return status_error(response, &[]).await;
        }
        read_reply(&method, response, &[]).await
    }

    /// Pass a request on to a console.
    ///
    /// `path` is a path on the console, such as
    /// `proxy/network/integration/v1/sites`. The service allows 100 requests a
    /// minute for each console and replies of up to 10 MB.
    pub async fn console_request<T: DeserializeOwned>(
        &self,
        console_id: &str,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        self.console_request_below("", console_id, method, path, query, body).await
    }

    /// Pass a request on to a console. `path` can't leave `scope`, a path on the
    /// console that is empty or ends with a slash.
    pub(crate) async fn console_request_below<T: DeserializeOwned>(
        &self,
        scope: &str,
        console_id: &str,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        let base = format!("/v1/connector/consoles/{}/{scope}", path_segment(console_id)?);
        self.send(method, join_below(&self.base_url, &base, path)?, query, body).await
    }

    /// Get the `data` of a reply.
    async fn data<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T> {
        let reply: Envelope<T> = self.request(Method::GET, path, query, None).await?;
        Ok(reply.data)
    }

    /// Read all pages of a list.
    async fn all<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Vec<T>> {
        let mut items = Vec::new();
        let mut seen = HashSet::new();
        let mut page_query = query.to_vec();
        loop {
            let reply: Envelope<Vec<T>> =
                self.request(Method::GET, path, &page_query, None).await?;
            items.extend(reply.data);
            let Some(token) = reply.next_token.filter(|token| !token.is_empty()) else {
                return Ok(items);
            };
            page_query.truncate(query.len());
            page_query.push(("nextToken", token.clone()));
            if !seen.insert(token) {
                return Err(UnifiError::InvalidResponse("the list repeats a page".to_string()));
            }
        }
    }

    /// List the consoles and self-hosted servers of the account.
    pub async fn hosts(&self) -> Result<Vec<Host>> {
        self.all("v1/hosts", &[]).await
    }

    /// Get a console by ID.
    pub async fn host(&self, id: &str) -> Result<Host> {
        self.data(&format!("v1/hosts/{}", path_segment(id)?), &[]).await
    }

    /// List the sites of all consoles.
    pub async fn sites(&self) -> Result<Vec<ManagedSite>> {
        self.all("v1/sites", &[]).await
    }

    /// List devices by console, for some consoles or, without any, for all.
    pub async fn devices(&self, host_ids: &[String]) -> Result<Vec<HostDevices>> {
        let query: Vec<(&str, String)> =
            host_ids.iter().map(|id| ("hostIds[]", id.clone())).collect();
        self.all("v1/devices", &query).await
    }

    /// Get the internet metrics of all sites.
    pub async fn isp_metrics(
        &self,
        interval: MetricInterval,
        range: &MetricRange,
    ) -> Result<Vec<IspMetrics>> {
        let query = match range {
            MetricRange::Last(duration) => vec![("duration", duration.clone())],
            MetricRange::Between { begin, end } => {
                vec![("beginTimestamp", begin.clone()), ("endTimestamp", end.clone())]
            }
        };
        self.data(&format!("v1/isp-metrics/{}", interval.as_str()), &query).await
    }

    /// Get the internet metrics of some sites.
    ///
    /// Fails if the service has metrics for only some of them. Its message then
    /// says why.
    pub async fn query_isp_metrics(
        &self,
        interval: MetricInterval,
        sites: &[MetricQuery],
    ) -> Result<Vec<IspMetrics>> {
        let path = format!("v1/isp-metrics/{}/query", interval.as_str());
        let body = json!({ "sites": sites });
        let reply: Envelope<Value> =
            self.request(Method::POST, &path, &[], Some(&body)).await.map_err(only_read)?;
        if reply.data["status"] == "partialSuccess" {
            let message = reply.data["message"].as_str().unwrap_or("some sites have no metrics");
            return Err(UnifiError::api_error("partialSuccess", message));
        }
        take_field(reply.data, "metrics")
    }

    /// List SD-WAN configurations.
    pub async fn sd_wan_configs(&self) -> Result<Vec<SdWanConfig>> {
        self.data("v1/sd-wan-configs", &[]).await
    }

    /// Get an SD-WAN configuration by ID.
    pub async fn sd_wan_config(&self, id: &str) -> Result<SdWanConfig> {
        self.data(&format!("v1/sd-wan-configs/{}", path_segment(id)?), &[]).await
    }

    /// Get the state in which an SD-WAN configuration is on its consoles.
    pub async fn sd_wan_status(&self, id: &str) -> Result<Value> {
        self.data(&format!("v1/sd-wan-configs/{}/status", path_segment(id)?), &[]).await
    }

    /// Get what the service knows about the API key.
    pub async fn whoami(&self) -> Result<Value> {
        self.request(Method::GET, "v1/whoami", &[], None).await
    }
}

/// Reply of the service.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope<T> {
    data: T,
    next_token: Option<String>,
}

/// A console or self-hosted server.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Host {
    /// ID, which is also the console ID for the cloud connector.
    pub id: String,

    /// Kind of host, such as `console`.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,

    /// Public IP address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_address: Option<String>,

    /// Whether the account owns the host.
    #[serde(default)]
    pub owner: bool,

    /// Whether the host is blocked from the cloud.
    #[serde(default)]
    pub is_blocked: bool,

    /// When the host was registered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_time: Option<String>,

    /// When the host last connected or disconnected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_connection_state_change: Option<String>,

    /// Everything else, such as `reportedState`, whose fields differ between
    /// releases of UniFi OS.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A site of a console.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedSite {
    /// ID of the site.
    pub site_id: String,

    /// ID of its console.
    pub host_id: String,

    /// Everything else, such as `meta` and `statistics`.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Devices of a console.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostDevices {
    /// ID of the console.
    pub host_id: String,

    /// Name of the console.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,

    /// When the list was last updated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,

    /// Devices.
    #[serde(default)]
    pub devices: Vec<Value>,
}

/// Length of the periods of a metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricInterval {
    /// Five minutes. The service keeps these for at least 24 hours.
    FiveMinutes,
    /// One hour. The service keeps these for at least 30 days.
    OneHour,
}

impl MetricInterval {
    const fn as_str(self) -> &'static str {
        match self {
            Self::FiveMinutes => "5m",
            Self::OneHour => "1h",
        }
    }
}

/// Time range of a metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetricRange {
    /// The time up to now: `24h`, and with hourly metrics also `7d` and `30d`.
    Last(String),
    /// Between two times in RFC 3339 form.
    Between {
        /// Start.
        begin: String,
        /// End.
        end: String,
    },
}

/// Site and time range to get metrics for.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricQuery {
    /// ID of the console.
    pub host_id: String,

    /// ID of the site.
    pub site_id: String,

    /// Start, in RFC 3339 form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub begin_timestamp: Option<String>,

    /// End, in RFC 3339 form.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_timestamp: Option<String>,
}

/// Internet metrics of a site.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IspMetrics {
    /// Length of the periods.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metric_type: Option<String>,

    /// ID of the console.
    pub host_id: String,

    /// ID of the site.
    pub site_id: String,

    /// Metrics by period, such as latency and downtime.
    #[serde(default)]
    pub periods: Vec<Value>,
}

/// An SD-WAN configuration.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SdWanConfig {
    /// ID.
    pub id: String,

    /// Name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Kind of configuration.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,

    /// Everything else.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

crate::redact::redacted_debug!(Host, ManagedSite, HostDevices, IspMetrics, SdWanConfig);
