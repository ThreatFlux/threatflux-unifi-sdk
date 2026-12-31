//! UniFi controller client implementation.

pub(crate) mod attempt;
mod codes;
mod config;
mod http;
mod session;

use std::sync::Arc;

use reqwest::{Client, Method, Response, StatusCode, header::HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use tracing::{debug, instrument};
use url::Url;

use crate::error::{Result, UnifiError};

pub use config::UnifiConfig;
use http::{accepted, parse_reply, read_text};
pub(crate) use http::{
    api_key_header, connection_error, http_client, join_below, only_read, path_segment, read_reply,
    require_https, status_error, take_field, unreadable, with_query, written,
};
use session::SessionState;

/// Controller type detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerType {
    /// UDM Pro / UniFi OS based controller.
    UnifiOs,
    /// Cloud Key or self-hosted controller.
    Classic,
}

/// The part of a controller's HTTP API that a path is relative to.
///
/// Used with [`UnifiClient::request`] to reach endpoints that have no typed
/// service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApiScope {
    /// Private site API: `/api/s/{site}/`.
    Site,
    /// Private v2 site API: `/v2/api/site/{site}/`.
    SiteV2,
    /// Root of the Network application, for paths such as `api/self/sites`.
    Application,
    /// Official Network API: `/integration/v1/`. Needs an API key.
    Official,
}

/// How requests are authenticated.
#[derive(Debug)]
enum Auth {
    /// Username and password from the configuration, with a session cookie.
    Login,
    /// Value of the `X-API-KEY` header, marked sensitive so that it is never
    /// printed.
    ApiKey(HeaderValue),
}

/// Client for interacting with UniFi controllers.
#[derive(Debug)]
pub struct UnifiClient {
    /// HTTP client.
    client: Client,
    /// Configuration.
    config: UnifiConfig,
    /// Base URL parsed.
    base_url: Url,
    /// Authentication method.
    auth: Auth,
    /// Session state.
    session: Arc<RwLock<SessionState>>,
    /// Held during a sign-in.
    sign_in_lock: Mutex<()>,
    /// Detected controller type.
    controller_type: RwLock<Option<ControllerType>>,
}

impl UnifiClient {
    /// Create a new UniFi client and authenticate.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection or authentication fails, and
    /// [`UnifiError::TwoFactorRequired`] if the account needs a two-factor
    /// code.
    #[instrument(skip(config), fields(host = %config.host, site = %config.site))]
    pub async fn connect(config: UnifiConfig) -> Result<Self> {
        let unifi = Self::build(config, Auth::Login)?;
        unifi.login().await?;
        Ok(unifi)
    }

    /// Create a client and authenticate with a password and two-factor code.
    ///
    /// The code works once, so the client can't sign in again by itself after
    /// the session expires. Use an API key or a local account without
    /// two-factor sign-in for unattended work.
    #[instrument(skip(config, code), fields(host = %config.host, site = %config.site))]
    pub async fn connect_with_two_factor(config: UnifiConfig, code: &str) -> Result<Self> {
        let unifi = Self::build(config, Auth::Login)?;
        unifi.login_with_two_factor(code).await?;
        Ok(unifi)
    }

    /// Create a client that authenticates with an API key.
    ///
    /// API keys are created in the controller under Integrations. The key is
    /// checked against the official API before this returns. The username and
    /// password in `config` are not used; see [`UnifiConfig::for_api_key`].
    /// The host must use HTTPS, unless it is this computer.
    #[instrument(skip(config, api_key), fields(host = %config.host, site = %config.site))]
    pub async fn connect_with_api_key(config: UnifiConfig, api_key: &str) -> Result<Self> {
        let unifi = Self::build(config, Auth::ApiKey(api_key_header(api_key)?))?;
        unifi.login().await?;
        Ok(unifi)
    }

    /// Create a client without connecting (for testing).
    pub fn new_disconnected(config: UnifiConfig) -> Result<Self> {
        Self::build(config, Auth::Login)
    }

    fn build(config: UnifiConfig, auth: Auth) -> Result<Self> {
        let base_url = Self::parse_base_url(&config.host)?;
        if matches!(auth, Auth::ApiKey(_)) {
            require_https(&base_url)?;
        }
        let client = http_client(config.verify_ssl, config.timeout_secs)?;
        Ok(Self {
            client,
            config,
            base_url,
            auth,
            session: Arc::new(RwLock::new(SessionState::default())),
            sign_in_lock: Mutex::new(()),
            controller_type: RwLock::new(None),
        })
    }

    /// Parse and validate the base URL.
    fn parse_base_url(host: &str) -> Result<Url> {
        let url_str = if host.starts_with("http://") || host.starts_with("https://") {
            host.to_string()
        } else {
            format!("https://{host}")
        };

        // Without the path, an address copied from the browser works too.
        Ok(Url::parse(&url_str)?.join("/")?)
    }

    /// Whether requests are authenticated with an API key.
    #[must_use]
    pub const fn uses_api_key(&self) -> bool {
        matches!(self.auth, Auth::ApiKey(_))
    }

    /// Get the current site name.
    #[must_use]
    pub fn site(&self) -> &str {
        &self.config.site
    }

    /// Get the current configuration.
    #[must_use]
    pub fn config(&self) -> &UnifiConfig {
        &self.config
    }

    /// Change the active site.
    pub fn set_site(&mut self, site: impl Into<String>) {
        self.config.site = site.into();
    }

    /// Get the detected controller type.
    pub async fn controller_type(&self) -> Option<ControllerType> {
        *self.controller_type.read().await
    }

    /// Check if the client is authenticated.
    pub async fn is_authenticated(&self) -> bool {
        self.session.read().await.authenticated
    }

    /// Build the API URL for a given path.
    pub fn api_url(&self, path: &str) -> Result<Url> {
        futures::executor::block_on(self.api_url_async(path))
    }

    /// Build the API URL for a given path (async version).
    pub async fn api_url_async(&self, path: &str) -> Result<Url> {
        self.scoped_url(ApiScope::Site, path).await
    }

    async fn scoped_url(&self, scope: ApiScope, path: &str) -> Result<Url> {
        let prefix = match self.controller_type().await.unwrap_or(ControllerType::UnifiOs) {
            ControllerType::UnifiOs => "/proxy/network",
            ControllerType::Classic => "",
        };
        let site = &self.config.site;
        let base = match scope {
            ApiScope::Site => format!("{prefix}/api/s/{}/", path_segment(site)?),
            ApiScope::SiteV2 => format!("{prefix}/v2/api/site/{}/", path_segment(site)?),
            ApiScope::Application => format!("{prefix}/"),
            ApiScope::Official => format!("{prefix}/integration/v1/"),
        };
        join_below(&self.base_url, &base, path)
    }

    /// Send a request and record any session data in the reply.
    async fn send(&self, method: Method, url: Url, body: Option<Vec<u8>>) -> Result<Response> {
        debug!("{method} {url}");
        let is_write = !method.is_safe();
        let mut request = self.client.request(method, url).headers(self.build_headers().await);
        if let Some(body) = body {
            request = request.body(body);
        }
        let result = request.send().await;
        let is_unanswered = match &result {
            // A success is judged by the reply, which can still be an error.
            Ok(response) => response.status().is_server_error(),
            Err(error) => !error.is_connect() && !error.is_builder(),
        };
        if is_write && is_unanswered {
            attempt::note_change();
        }
        let response = result.map_err(connection_error)?;
        if !self.uses_api_key() {
            self.session.write().await.store(response.headers());
        }
        Ok(response)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
    ) -> Result<T> {
        let sent = body.clone().unwrap_or_default();
        let response = self.send(method.clone(), url, body).await?;
        read_reply(&method, self.check_status(response, &sent).await?, &sent).await
    }

    /// Call an endpoint that has no typed service.
    ///
    /// `path` is relative to `scope` and `query` is appended to it. The reply
    /// envelope of the private API is removed. An empty reply reads as JSON
    /// `null`, so use `serde_json::Value` or `Option<T>` for endpoints that
    /// return no content.
    ///
    /// ```rust,no_run
    /// # async fn example(client: &threatflux_unifi_sdk::UnifiClient)
    /// # -> threatflux_unifi_sdk::Result<()> {
    /// use threatflux_unifi_sdk::{ApiScope, Method};
    ///
    /// let rules: serde_json::Value =
    ///     client.request(Method::GET, ApiScope::SiteV2, "nat", &[], None).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[instrument(skip(self, query, body), fields(path = %path))]
    pub async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        scope: ApiScope,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<T> {
        self.ensure_authenticated().await?;
        let url = with_query(self.scoped_url(scope, path).await?, query);
        let body = body.map(serde_json::to_vec).transpose()?;
        self.call(method, url, body).await
    }

    /// Write a record through the v2 API and return it.
    ///
    /// The v2 API replies with the record itself, a list that holds it, or
    /// nothing. `None` is a reply without a record.
    pub(crate) async fn write_v2<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &Value,
    ) -> Result<Option<T>> {
        let reply = self.request(method, ApiScope::SiteV2, path, &[], Some(body)).await?;
        let record = match reply {
            Value::Array(records) => records.into_iter().next().unwrap_or_default(),
            record => record,
        };
        if record.as_object().is_some_and(|fields| fields.contains_key("_id")) {
            serde_json::from_value(record).map(Some).map_err(|error| unreadable(error.into()))
        } else {
            Ok(None)
        }
    }

    pub(crate) async fn get_v2<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.request(Method::GET, ApiScope::SiteV2, path, &[], None).await
    }

    pub(crate) async fn delete_v2(&self, path: &str) -> Result<()> {
        self.delete_in(ApiScope::SiteV2, path).await
    }

    /// Delete something. The reply can be empty or JSON without data, but a
    /// page or an error that comes with status 200 is a failure.
    async fn delete_in(&self, scope: ApiScope, path: &str) -> Result<()> {
        self.ensure_authenticated().await?;
        let url = self.scoped_url(scope, path).await?;
        let response = self.send(Method::DELETE, url, None).await?;
        let response = self.check_status(response, &[]).await?;
        let reply = read_text(response).await.and_then(|body| parse_reply(&body, &[]));
        accepted(reply.map(drop))
    }

    /// Download a file, such as a backup archive.
    #[instrument(skip(self), fields(path = %path))]
    pub async fn get_bytes(&self, scope: ApiScope, path: &str) -> Result<Vec<u8>> {
        self.ensure_authenticated().await?;
        let url = self.scoped_url(scope, path).await?;
        let response = self.send(Method::GET, url, None).await?;
        let response = self.check_status(response, &[]).await?;
        let bytes =
            response.bytes().await.map_err(|e| UnifiError::InvalidResponse(e.to_string()))?;
        Ok(bytes.to_vec())
    }

    /// Perform a GET request to the API.
    #[instrument(skip(self), fields(path = %path))]
    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.get_with_query(path, &[]).await
    }

    /// Perform a GET request to the API with query parameters.
    #[instrument(skip(self, query), fields(path = %path))]
    pub async fn get_with_query<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<T> {
        self.request(Method::GET, ApiScope::Site, path, query, None).await
    }

    /// Perform a POST request to the API.
    #[instrument(skip(self, body), fields(path = %path))]
    pub async fn post<T: DeserializeOwned, B: Serialize>(&self, path: &str, body: &B) -> Result<T> {
        self.ensure_authenticated().await?;
        let url = self.api_url_async(path).await?;
        self.call(Method::POST, url, Some(serde_json::to_vec(body)?)).await
    }

    /// Perform a PUT request to the API.
    #[instrument(skip(self, body), fields(path = %path))]
    pub async fn put<T: DeserializeOwned, B: Serialize>(&self, path: &str, body: &B) -> Result<T> {
        self.ensure_authenticated().await?;
        let url = self.api_url_async(path).await?;
        self.call(Method::PUT, url, Some(serde_json::to_vec(body)?)).await
    }

    /// Perform a DELETE request to the API.
    #[instrument(skip(self), fields(path = %path))]
    pub async fn delete(&self, path: &str) -> Result<()> {
        self.delete_in(ApiScope::Site, path).await
    }

    /// Perform a command request (POST to /cmd/{manager}).
    #[instrument(skip(self, body), fields(manager = %manager))]
    pub async fn command<T: DeserializeOwned, B: Serialize>(
        &self,
        manager: &str,
        body: &B,
    ) -> Result<T> {
        let path = format!("cmd/{manager}");
        self.post(&path, body).await
    }

    /// Turn an unsuccessful status into an error. `sent` is the body of the
    /// request.
    async fn check_status(&self, response: Response, sent: &[u8]) -> Result<Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(self.unauthorized().await);
        }
        status_error(response, sent).await
    }

    async fn unauthorized(&self) -> UnifiError {
        match self.auth {
            Auth::ApiKey(_) => {
                UnifiError::AuthenticationFailed("the API key was not accepted".to_string())
            }
            Auth::Login => {
                self.session.write().await.authenticated = false;
                UnifiError::SessionExpired
            }
        }
    }

    async fn read_body(&self, response: Response) -> Result<String> {
        read_text(self.check_status(response, &[]).await?).await
    }

    /// Get the body of a reply as text. An unsuccessful status is an error.
    pub async fn get_raw(&self, path: &str) -> Result<String> {
        self.get_raw_with_query(path, &[]).await
    }

    /// Get the body of a reply as text, with query parameters. An unsuccessful
    /// status is an error.
    pub async fn get_raw_with_query(&self, path: &str, query: &[(&str, String)]) -> Result<String> {
        self.ensure_authenticated().await?;
        let url = with_query(self.api_url_async(path).await?, query);
        let response = self.send(Method::GET, url, None).await?;
        self.read_body(response).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_base_url() {
        // With scheme
        let url = UnifiClient::parse_base_url("https://192.168.1.1").unwrap();
        assert_eq!(url.as_str(), "https://192.168.1.1/");

        // Without scheme (should default to https)
        let url = UnifiClient::parse_base_url("192.168.1.1").unwrap();
        assert_eq!(url.as_str(), "https://192.168.1.1/");

        // With port
        let url = UnifiClient::parse_base_url("192.168.1.1:8443").unwrap();
        assert_eq!(url.as_str(), "https://192.168.1.1:8443/");

        // A page's address, copied from the browser
        let url = UnifiClient::parse_base_url("https://192.168.1.1/network/default/#x").unwrap();
        assert_eq!(url.as_str(), "https://192.168.1.1/");
    }

    #[test]
    fn api_key_is_not_printed() {
        let auth = Auth::ApiKey(api_key_header("secret-key").unwrap());
        assert!(!format!("{auth:?}").contains("secret-key"));
        assert!(api_key_header("  ").is_err());
    }

    #[tokio::test]
    async fn scoped_paths_stay_in_their_scope() {
        let config = UnifiConfig::new("https://host", "u", "p");
        let client = UnifiClient::new_disconnected(config).unwrap();
        let url = client.scoped_url(ApiScope::SiteV2, "trafficrules").await.unwrap();
        assert_eq!(url.path(), "/proxy/network/v2/api/site/default/trafficrules");
        let url = client.scoped_url(ApiScope::Official, "sites").await.unwrap();
        assert_eq!(url.path(), "/proxy/network/integration/v1/sites");
        for path in ["../../x", "a/%2e%2e/%2E%2E/x", "..\\x"] {
            assert!(client.scoped_url(ApiScope::Site, path).await.is_err(), "{path}");
        }
    }
}
