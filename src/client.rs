//! UniFi controller client implementation.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{
    Client, Method, Response, StatusCode,
    header::{CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, LOCATION, SET_COOKIE},
    redirect::Policy,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::sync::RwLock;
use tracing::{debug, instrument, warn};
use url::Url;

use crate::error::{Result, UnifiError};
use crate::official::ApplicationInfo;

/// Default timeout for HTTP requests.
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Default site name.
const DEFAULT_SITE: &str = "default";

/// Status UniFi OS answers a login with when a two-factor code is missing.
const STATUS_TWO_FACTOR: u16 = 499;

/// Configuration for the UniFi client.
///
/// # Security
///
/// [`Self::new`] defaults [`Self::verify_ssl`] to `false` for compatibility
/// with self-signed controllers. This disables certificate validation. Set it
/// to `true` for production after configuring a trusted controller
/// certificate.
#[derive(Debug, Clone)]
pub struct UnifiConfig {
    /// Base URL of the UniFi controller (e.g., `https://192.168.1.1`). A path in
    /// it is ignored.
    pub host: String,
    /// Username for authentication.
    pub username: String,
    /// Password for authentication.
    pub password: String,
    /// Site name (defaults to "default").
    pub site: String,
    /// Whether to verify TLS certificates.
    ///
    /// The compatibility default is `false`; production callers should
    /// explicitly enable verification.
    pub verify_ssl: bool,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
}

impl UnifiConfig {
    /// Create a new configuration with required fields.
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            username: username.into(),
            password: password.into(),
            site: DEFAULT_SITE.to_string(),
            verify_ssl: false,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
        }
    }

    /// Create a configuration for [`UnifiClient::connect_with_api_key`].
    ///
    /// The username and password stay empty. Unlike [`Self::new`], TLS
    /// certificates are verified: an API key is long-lived, so it should not
    /// be sent to a controller whose identity is unknown.
    #[must_use]
    pub fn for_api_key(host: impl Into<String>) -> Self {
        Self::new(host, "", "").with_verify_ssl(true)
    }

    /// Set the site name.
    #[must_use]
    pub fn with_site(mut self, site: impl Into<String>) -> Self {
        self.site = site.into();
        self
    }

    /// Enable or disable TLS certificate verification.
    ///
    /// Passing `false` accepts invalid certificates and is unsafe on an
    /// untrusted network.
    #[must_use]
    pub const fn with_verify_ssl(mut self, verify: bool) -> Self {
        self.verify_ssl = verify;
        self
    }

    /// Set the request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout_secs: u64) -> Self {
        self.timeout_secs = timeout_secs;
        self
    }
}

/// Session state for the UniFi client.
#[derive(Debug, Default)]
struct SessionState {
    /// CSRF token for mutations.
    csrf_token: Option<String>,
    /// Whether we're currently authenticated.
    authenticated: bool,
    /// Session cookies (name -> value).
    cookies: HashMap<String, String>,
}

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
        let client = http_client(config.verify_ssl, config.timeout_secs)?;
        Ok(Self {
            client,
            config,
            base_url,
            auth,
            session: Arc::new(RwLock::new(SessionState::default())),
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

    /// Authenticate with the controller.
    ///
    /// With an API key there is no session, so this checks the key instead.
    #[instrument(skip(self))]
    pub async fn login(&self) -> Result<()> {
        self.authenticate(None).await
    }

    /// Authenticate with the password and a two-factor code.
    #[instrument(skip(self, code))]
    pub async fn login_with_two_factor(&self, code: &str) -> Result<()> {
        self.authenticate(Some(code)).await
    }

    async fn authenticate(&self, two_factor: Option<&str>) -> Result<()> {
        debug!("Attempting login to UniFi controller");
        let controller_type = self.detect_controller_type().await?;
        *self.controller_type.write().await = Some(controller_type);

        if matches!(self.auth, Auth::ApiKey(_)) {
            let url = self.scoped_url(ApiScope::Official, "info").await?;
            // Without the version, this could be any page that the host serves.
            let _: ApplicationInfo = self.call(Method::GET, url, None).await?;
            self.session.write().await.authenticated = true;
            return Ok(());
        }

        let login_url = self.base_url.join(match controller_type {
            ControllerType::UnifiOs => "/api/auth/login",
            ControllerType::Classic => "/api/login",
        })?;
        // Tokens of an earlier session must not be sent with the new login.
        *self.session.write().await = SessionState::default();

        let mut payload = serde_json::json!({
            "username": self.config.username,
            "password": self.config.password,
        });
        let mut response = self.post_login(&login_url, &payload).await?;

        if two_factor_required(response.status, &response.body) {
            let Some(code) = two_factor else {
                return Err(UnifiError::TwoFactorRequired);
            };
            // The challenge carries a cookie that ties the code to this login.
            if let Some(cookie) = response.body.get("token").and_then(Value::as_str) {
                self.session.write().await.store_cookie(cookie);
            }
            payload["ubic_2fa_token"] = Value::from(code);
            response = self.post_login(&login_url, &payload).await?;
            if two_factor_required(response.status, &response.body) {
                return Err(UnifiError::AuthenticationFailed(
                    "the two-factor code was not accepted".to_string(),
                ));
            }
        }

        let status = response.status;
        if status == StatusCode::OK || status == StatusCode::NO_CONTENT {
            self.session.write().await.authenticated = true;
            debug!("Login successful, controller type: {:?}", controller_type);
            Ok(())
        } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            Err(UnifiError::AuthenticationFailed("Invalid username or password".to_string()))
        } else if status == StatusCode::TOO_MANY_REQUESTS {
            Err(UnifiError::RateLimited { retry_after_secs: response.retry_after_secs })
        } else {
            Err(UnifiError::AuthenticationFailed(format!("Login failed with status {status}")))
        }
    }

    async fn post_login(&self, url: &Url, payload: &Value) -> Result<LoginReply> {
        let response = self
            .client
            .post(url.clone())
            .headers(self.build_headers().await)
            .json(payload)
            .send()
            .await
            .map_err(connection_error)?;
        self.extract_session_data(&response).await;
        let status = response.status();
        let retry_after_secs = retry_after(response.headers());
        let text = response.text().await.unwrap_or_default();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Ok(LoginReply { status, retry_after_secs, body })
    }

    /// Logout from the controller.
    ///
    /// Does nothing for a client that uses an API key.
    #[instrument(skip(self))]
    pub async fn logout(&self) -> Result<()> {
        if matches!(self.auth, Auth::ApiKey(_)) {
            return Ok(());
        }
        let logout_url = self.base_url.join(match self.controller_type().await {
            Some(ControllerType::UnifiOs) => "/api/auth/logout",
            _ => "/api/logout",
        })?;
        let _ = self.send(Method::POST, logout_url, None).await;

        *self.session.write().await = SessionState::default();
        debug!("Logged out from UniFi controller");
        Ok(())
    }

    /// Detect the controller type (UniFi OS vs Classic).
    async fn detect_controller_type(&self) -> Result<ControllerType> {
        let login = self.probe("/api/auth/login").await?;
        // UniFi OS only accepts POST on this path, and the classic controller
        // does not have it.
        if login.status() == StatusCode::METHOD_NOT_ALLOWED {
            return Ok(ControllerType::UnifiOs);
        }
        if login.status() == StatusCode::NOT_FOUND {
            return Ok(ControllerType::Classic);
        }
        // Some releases answer the first probe with another status, such as
        // 401. UniFi OS serves its own page at the root; the classic
        // controller redirects to /manage.
        let root = self.probe("/").await?;
        let status = root.status();
        if status == StatusCode::OK {
            Ok(ControllerType::UnifiOs)
        } else if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
            // This says nothing about the type, so don't send a password.
            status_error(root).await
        } else {
            Ok(ControllerType::Classic)
        }
    }

    /// Request a page that needs no sign-in.
    ///
    /// Fails if it is at another HTTPS address, as when the host is given with
    /// `http://` and the controller only uses HTTPS.
    async fn probe(&self, path: &str) -> Result<Response> {
        let url = self.base_url.join(path)?;
        let response = self.client.get(url).send().await.map_err(connection_error)?;
        let target = response
            .headers()
            .get(LOCATION)
            .filter(|_| response.status().is_redirection())
            .and_then(|location| response.url().join(location.to_str().ok()?).ok());
        if let Some(target) = target
            && target.scheme() == "https"
            && target.origin() != self.base_url.origin()
        {
            return Err(UnifiError::ConfigError(format!(
                "{} redirects to {}; use that address as the host",
                self.base_url.origin().ascii_serialization(),
                target.origin().ascii_serialization()
            )));
        }
        Ok(response)
    }

    /// Store the CSRF token and cookies that a response sets.
    async fn extract_session_data(&self, response: &Response) {
        if matches!(self.auth, Auth::ApiKey(_)) {
            return;
        }
        let header = |name| {
            response.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_string)
        };
        let mut session = self.session.write().await;
        for cookie in response.headers().get_all(SET_COOKIE) {
            if let Ok(cookie) = cookie.to_str() {
                session.store_cookie(cookie);
            }
        }
        // A token in a header is newer than the one inside a cookie.
        if let Some(token) = header("x-updated-csrf-token").or_else(|| header("x-csrf-token")) {
            session.csrf_token = Some(token);
        }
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

    /// Build request headers including CSRF token and cookies.
    async fn build_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Auth::ApiKey(key) = &self.auth {
            headers.insert("x-api-key", key.clone());
            return headers;
        }

        let session = self.session.read().await;

        // Add CSRF token header
        if let Some(ref token) = session.csrf_token
            && let Ok(value) = HeaderValue::from_str(token)
        {
            headers.insert("x-csrf-token", value);
        }

        // Build Cookie header from stored cookies
        if !session.cookies.is_empty() {
            let cookie_str: String = session
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");

            if let Ok(value) = HeaderValue::from_str(&cookie_str) {
                headers.insert(COOKIE, value);
            }
        }

        headers
    }

    /// Send a request and record any session data in the reply.
    async fn send(&self, method: Method, url: Url, body: Option<Vec<u8>>) -> Result<Response> {
        debug!("{method} {url}");
        let mut request = self.client.request(method, url).headers(self.build_headers().await);
        if let Some(body) = body {
            request = request.body(body);
        }
        let response = request.send().await.map_err(connection_error)?;
        self.extract_session_data(&response).await;
        Ok(response)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<Vec<u8>>,
    ) -> Result<T> {
        let response = self.send(method, url, body).await?;
        parse_body(&self.read_body(response).await?)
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
            Ok(Some(serde_json::from_value(record)?))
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
        parse_reply(&self.read_body(response).await?)?;
        Ok(())
    }

    /// Download a file, such as a backup archive.
    #[instrument(skip(self), fields(path = %path))]
    pub async fn get_bytes(&self, scope: ApiScope, path: &str) -> Result<Vec<u8>> {
        self.ensure_authenticated().await?;
        let url = self.scoped_url(scope, path).await?;
        let response = self.send(Method::GET, url, None).await?;
        let response = self.check_status(response).await?;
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

    /// Ensure we're authenticated, re-authenticate if needed.
    async fn ensure_authenticated(&self) -> Result<()> {
        if !self.is_authenticated().await {
            warn!("Session not authenticated, attempting re-login");
            self.login().await?;
        }
        Ok(())
    }

    /// Turn an unsuccessful status into an error.
    async fn check_status(&self, response: Response) -> Result<Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(self.unauthorized().await);
        }
        status_error(response).await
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
        let response = self.check_status(response).await?;
        response.text().await.map_err(|e| UnifiError::InvalidResponse(e.to_string()))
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

/// Reply to a login request.
struct LoginReply {
    status: StatusCode,
    retry_after_secs: Option<u64>,
    body: Value,
}

impl SessionState {
    /// Store the `name=value` part of a `Set-Cookie` value.
    fn store_cookie(&mut self, cookie: &str) {
        let Some((name, value)) =
            cookie.split(';').next().and_then(|pair| pair.trim().split_once('='))
        else {
            return;
        };
        let csrf_token = match name {
            // Classic controllers use the cookie value itself.
            "csrf_token" => Some(value.to_string()),
            // UniFi OS puts it in a claim of its session token.
            "TOKEN" => csrf_claim(value),
            _ => None,
        };
        if csrf_token.is_some() {
            self.csrf_token = csrf_token;
        }
        self.cookies.insert(name.to_string(), value.to_string());
    }
}

/// Read the `csrfToken` claim of a UniFi OS session token (a JWT).
fn csrf_claim(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let claims = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    claims.get("csrfToken")?.as_str().map(str::to_string)
}

/// Whether a login reply asks for a two-factor code.
fn two_factor_required(status: StatusCode, body: &Value) -> bool {
    status.as_u16() == STATUS_TWO_FACTOR
        || body.pointer("/meta/msg").and_then(Value::as_str) == Some("api.err.Ubic2faTokenRequired")
}

/// Build the HTTP client.
///
/// Redirects are not followed. A redirected write would be repeated as a read
/// and look like a success, and another origin would get the API key.
pub(crate) fn http_client(verify_ssl: bool, timeout_secs: u64) -> Result<Client> {
    Client::builder()
        .danger_accept_invalid_certs(!verify_ssl)
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(Policy::none())
        .build()
        .map_err(UnifiError::HttpError)
}

/// Build the value of an API key header.
pub(crate) fn api_key_header(api_key: &str) -> Result<HeaderValue> {
    let api_key = api_key.trim();
    if api_key.is_empty() {
        return Err(UnifiError::InvalidInput("the API key is empty".to_string()));
    }
    let mut value = HeaderValue::from_str(api_key).map_err(|_| {
        UnifiError::InvalidInput("the API key has characters a header can't carry".to_string())
    })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Encode a value as one path segment.
///
/// Rejects values that would name a different resource, such as an empty ID.
pub(crate) fn path_segment(value: &str) -> Result<String> {
    let mut url = Url::parse("http://localhost/")?;
    if let Ok(mut segments) = url.path_segments_mut() {
        segments.push(value);
    }
    let encoded = url.path().trim_start_matches('/');
    if encoded.is_empty() {
        return Err(UnifiError::InvalidInput(format!("invalid ID or name in a path: {value:?}")));
    }
    Ok(encoded.to_string())
}

/// Describe a failed connection with its causes, such as a certificate error.
pub(crate) fn connection_error(error: reqwest::Error) -> UnifiError {
    // The URL can hold identifiers and adds nothing the caller doesn't know.
    let error = error.without_url();
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    UnifiError::ConnectionError(message)
}

/// Join a relative path, which can have a query, to `base` below the path of
/// `url`. `base` starts and ends with a slash.
///
/// Fails if the path leaves `base`, for example because of `..` in an ID from
/// elsewhere. Credentials are only sent below it. Which paths are accepted
/// does not depend on `url` and `base`.
pub(crate) fn join_below(url: &Url, base: &str, path: &str) -> Result<Url> {
    let outside = || UnifiError::InvalidInput(format!("not a path of this API: {path}"));
    let relative = path.strip_prefix('/').unwrap_or(path);
    if relative.starts_with(['/', '\\']) || Url::parse(relative).is_ok() {
        return Err(outside());
    }
    let root = Url::parse("http://localhost/-/")?;
    let resolved = root.join(relative)?;
    let below = resolved.path().strip_prefix(root.path()).ok_or_else(outside)?;
    if resolved.origin() != root.origin() {
        return Err(outside());
    }
    let mut joined = url.clone();
    joined.set_path(&format!("{}{base}{below}", url.path().trim_end_matches('/')));
    joined.set_query(resolved.query());
    joined.set_fragment(None);
    Ok(joined)
}

pub(crate) fn retry_after(headers: &HeaderMap) -> Option<u64> {
    headers.get("retry-after")?.to_str().ok()?.trim().parse().ok()
}

pub(crate) fn with_query(mut url: Url, query: &[(&str, String)]) -> Url {
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }
    url
}

/// Convert a failed response, 401 aside, into an error.
pub(crate) async fn status_error<T>(response: Response) -> Result<T> {
    let status = response.status();
    Err(match status {
        StatusCode::FORBIDDEN => UnifiError::AuthenticationFailed("Access forbidden".to_string()),
        StatusCode::NOT_FOUND => UnifiError::NotFound("Resource not found".to_string()),
        StatusCode::TOO_MANY_REQUESTS => {
            UnifiError::RateLimited { retry_after_secs: retry_after(response.headers()) }
        }
        _ if status.is_redirection() => UnifiError::api_error(
            status.as_str(),
            format!("the server answered with a redirect ({status}), which is not followed"),
        ),
        _ => {
            let body = response.text().await.unwrap_or_default();
            // The v2 and official APIs describe the error with their own code.
            let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            match (parsed["code"].as_str(), parsed["message"].as_str()) {
                (Some(code), message) => UnifiError::api_error(code, message.unwrap_or(&body)),
                _ => UnifiError::api_error(status.as_str(), body),
            }
        }
    })
}

/// Describe a reply that can't be read, without the reply itself, because it
/// can hold passphrases and keys.
fn invalid_reply(error: &serde_json::Error) -> UnifiError {
    UnifiError::InvalidResponse(format!("Failed to parse response: {error}"))
}

/// Return code in the envelope of the private API.
fn return_code(reply: &Value) -> Option<&str> {
    reply.pointer("/meta/rc").and_then(Value::as_str)
}

/// Read a reply as JSON. An empty one is `null`. Fails if its envelope reports
/// an error, which can come with status 200.
fn parse_reply(body: &str) -> Result<Value> {
    if body.trim().is_empty() {
        return Ok(Value::Null);
    }
    let reply: Value = serde_json::from_str(body).map_err(|e| invalid_reply(&e))?;
    match return_code(&reply) {
        Some(rc) if rc != "ok" => {
            let message = reply.pointer("/meta/msg").and_then(Value::as_str);
            Err(UnifiError::api_error(rc, message.unwrap_or("unknown error")))
        }
        _ => Ok(reply),
    }
}

/// Take one field out of a reply. Fails if the reply does not have it.
pub(crate) fn take_field<T: DeserializeOwned>(mut reply: Value, field: &str) -> Result<T> {
    let value = reply.get_mut(field).map(Value::take).ok_or_else(|| {
        UnifiError::InvalidResponse(format!("the reply does not have the field {field}"))
    })?;
    serde_json::from_value(value).map_err(|e| invalid_reply(&e))
}

/// Parse a successful reply, removing the private API's envelope.
pub(crate) fn parse_body<T: DeserializeOwned>(body: &str) -> Result<T> {
    let mut value = parse_reply(body)?;
    if return_code(&value).is_some() {
        value = value.get_mut("data").map(Value::take).ok_or_else(|| {
            UnifiError::InvalidResponse("response marked ok but no data present".to_string())
        })?;
    }
    serde_json::from_value(value).map_err(|e| invalid_reply(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_builder() {
        let config = UnifiConfig::new("192.168.1.1", "admin", "password")
            .with_site("mysite")
            .with_verify_ssl(true)
            .with_timeout(60);

        assert_eq!(config.host, "192.168.1.1");
        assert_eq!(config.username, "admin");
        assert_eq!(config.password, "password");
        assert_eq!(config.site, "mysite");
        assert!(config.verify_ssl);
        assert_eq!(config.timeout_secs, 60);
    }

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
    fn test_config_defaults() {
        let config = UnifiConfig::new("host", "user", "pass");
        assert_eq!(config.site, "default");
        assert!(!config.verify_ssl);
        assert_eq!(config.timeout_secs, 30);
        assert!(UnifiConfig::for_api_key("host").verify_ssl);
    }

    #[test]
    fn csrf_token_comes_from_the_session_token_claim() {
        let claims = URL_SAFE_NO_PAD.encode(r#"{"userId":"u1","csrfToken":"csrf-1"}"#);
        let mut session = SessionState::default();
        session.store_cookie(&format!("TOKEN=header.{claims}.signature; Path=/; HttpOnly"));
        assert_eq!(session.csrf_token.as_deref(), Some("csrf-1"));

        session.store_cookie("TOKEN=not-a-jwt");
        assert_eq!(session.csrf_token.as_deref(), Some("csrf-1"));
        session.store_cookie("csrf_token=classic-1");
        assert_eq!(session.csrf_token.as_deref(), Some("classic-1"));
    }

    #[test]
    fn path_segment_encodes_and_rejects() {
        assert_eq!(path_segment("a/b?c").unwrap(), "a%2Fb%3Fc");
        for value in ["", ".", ".."] {
            assert!(path_segment(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn api_key_is_not_printed() {
        let auth = Auth::ApiKey(api_key_header("secret-key").unwrap());
        assert!(!format!("{auth:?}").contains("secret-key"));
        assert!(api_key_header("  ").is_err());
    }

    #[test]
    fn parse_errors_leave_the_body_out() {
        let err = parse_body::<Vec<String>>(r#"{"meta":{"rc":"ok"},"data":{"x_passphrase":"pw"}}"#)
            .unwrap_err();
        assert!(!err.to_string().contains("pw"));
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
