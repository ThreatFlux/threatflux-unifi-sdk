//! Sign-in and the session that it starts.

use std::collections::HashMap;
use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{
    Method, Response, StatusCode,
    header::{CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, LOCATION, SET_COOKIE},
};
use serde_json::Value;
use tracing::{debug, instrument, warn};
use url::Url;

use super::http::{connection_error, retry_after, status_error};
use super::{ApiScope, Auth, ControllerType, UnifiClient};
use crate::error::{Result, UnifiError};
use crate::official::ApplicationInfo;
use crate::redact::REDACTED;

/// Status UniFi OS answers a login with when a two-factor code is missing.
const STATUS_TWO_FACTOR: u16 = 499;

/// Session state for the UniFi client.
#[derive(Default)]
pub(super) struct SessionState {
    /// CSRF token for mutations.
    csrf_token: Option<String>,
    /// Whether we're currently authenticated.
    pub(super) authenticated: bool,
    /// Session cookies (name -> value).
    cookies: HashMap<String, String>,
}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("csrf_token", &self.csrf_token.as_ref().map(|_| REDACTED))
            .field("authenticated", &self.authenticated)
            .field("cookies", &self.cookies.keys())
            .finish()
    }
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

    /// Store the CSRF token and cookies that a response sets.
    pub(super) fn store(&mut self, response: &HeaderMap) {
        let header =
            |name| response.get(name).and_then(|value| value.to_str().ok()).map(str::to_string);
        for cookie in response.get_all(SET_COOKIE) {
            if let Ok(cookie) = cookie.to_str() {
                self.store_cookie(cookie);
            }
        }
        // A token in a header is newer than the one inside a cookie.
        if let Some(token) = header("x-updated-csrf-token").or_else(|| header("x-csrf-token")) {
            self.csrf_token = Some(token);
        }
    }

    /// Add the CSRF token and cookies to a request.
    fn add_to(&self, headers: &mut HeaderMap) {
        if let Some(token) = &self.csrf_token
            && let Ok(value) = HeaderValue::from_str(token)
        {
            headers.insert("x-csrf-token", value);
        }
        if !self.cookies.is_empty() {
            let cookies: Vec<String> =
                self.cookies.iter().map(|(name, value)| format!("{name}={value}")).collect();
            if let Ok(value) = HeaderValue::from_str(&cookies.join("; ")) {
                headers.insert(COOKIE, value);
            }
        }
    }
}

/// Read the `csrfToken` claim of a UniFi OS session token (a JWT).
fn csrf_claim(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    let claims = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&claims).ok()?;
    claims.get("csrfToken")?.as_str().map(str::to_string)
}

/// Whether a status says that the controller can't answer now. It tells
/// nothing about the controller's type, so no password may be sent.
fn is_unavailable(status: StatusCode) -> bool {
    status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS
}

/// Reply to a login request.
struct LoginReply {
    status: StatusCode,
    retry_after_secs: Option<u64>,
    body: Value,
}

impl LoginReply {
    /// Whether the controller asks for a two-factor code.
    fn needs_two_factor(&self) -> bool {
        self.status.as_u16() == STATUS_TWO_FACTOR
            || self.body.pointer("/meta/msg").and_then(Value::as_str)
                == Some("api.err.Ubic2faTokenRequired")
    }

    /// Turn a refused login into an error.
    fn check(&self) -> Result<()> {
        let message = match self.status {
            StatusCode::OK | StatusCode::NO_CONTENT => return Ok(()),
            StatusCode::TOO_MANY_REQUESTS => {
                return Err(UnifiError::RateLimited { retry_after_secs: self.retry_after_secs });
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                "Invalid username or password".to_string()
            }
            status => format!("Login failed with status {status}"),
        };
        Err(UnifiError::AuthenticationFailed(message))
    }
}

impl UnifiClient {
    /// Authenticate with the controller.
    ///
    /// With an API key there is no session, so this checks the key instead.
    #[instrument(skip(self))]
    pub async fn login(&self) -> Result<()> {
        let _guard = self.sign_in_lock.lock().await;
        self.authenticate(None).await
    }

    /// Authenticate with the password and a two-factor code.
    #[instrument(skip(self, code))]
    pub async fn login_with_two_factor(&self, code: &str) -> Result<()> {
        let _guard = self.sign_in_lock.lock().await;
        self.authenticate(Some(code)).await
    }

    /// Sign in if there is no session. Requests that find none at the same
    /// time share one sign-in.
    pub(super) async fn ensure_authenticated(&self) -> Result<()> {
        if self.is_authenticated().await {
            return Ok(());
        }
        let _guard = self.sign_in_lock.lock().await;
        if self.is_authenticated().await {
            return Ok(());
        }
        warn!("Session not authenticated, attempting re-login");
        self.authenticate(None).await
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
        } else {
            let session = self.sign_in(controller_type, two_factor).await?;
            // Requests that still use the old session keep it until here.
            *self.session.write().await = session;
        }
        debug!("Login successful, controller type: {:?}", controller_type);
        Ok(())
    }

    /// Start a session with the username and password.
    async fn sign_in(
        &self,
        controller_type: ControllerType,
        two_factor: Option<&str>,
    ) -> Result<SessionState> {
        let login_url = self.base_url.join(match controller_type {
            ControllerType::UnifiOs => "/api/auth/login",
            ControllerType::Classic => "/api/login",
        })?;
        // Tokens of an earlier session must not be sent with the new login.
        let mut session = SessionState::default();
        let mut payload = serde_json::json!({
            "username": self.config.username,
            "password": self.config.password,
        });
        let mut reply = self.post_login(&login_url, &payload, &mut session).await?;

        if reply.needs_two_factor() {
            let code = two_factor.ok_or(UnifiError::TwoFactorRequired)?;
            // The challenge carries a cookie that ties the code to this login.
            if let Some(cookie) = reply.body.get("token").and_then(Value::as_str) {
                session.store_cookie(cookie);
            }
            payload["ubic_2fa_token"] = Value::from(code);
            reply = self.post_login(&login_url, &payload, &mut session).await?;
            if reply.needs_two_factor() {
                return Err(UnifiError::AuthenticationFailed(
                    "the two-factor code was not accepted".to_string(),
                ));
            }
        }
        reply.check()?;
        session.authenticated = true;
        Ok(session)
    }

    async fn post_login(
        &self,
        url: &Url,
        payload: &Value,
        session: &mut SessionState,
    ) -> Result<LoginReply> {
        let mut headers = HeaderMap::new();
        session.add_to(&mut headers);
        let response = self
            .client
            .post(url.clone())
            .headers(headers)
            .json(payload)
            .send()
            .await
            .map_err(connection_error)?;
        session.store(response.headers());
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
        if is_unavailable(login.status()) {
            return status_error(login, &[]).await;
        }
        // Some releases answer the first probe with another status, such as
        // 401. UniFi OS serves its own page at the root; the classic
        // controller redirects to /manage.
        let root = self.probe("/").await?;
        let status = root.status();
        if status == StatusCode::OK {
            Ok(ControllerType::UnifiOs)
        } else if is_unavailable(status) {
            status_error(root, &[]).await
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

    /// Build request headers including CSRF token and cookies.
    pub(super) async fn build_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Auth::ApiKey(key) = &self.auth {
            headers.insert("x-api-key", key.clone());
            return headers;
        }

        self.session.read().await.add_to(&mut headers);
        headers
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::sync::RwLock;

    use super::*;
    use crate::client::UnifiConfig;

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
    fn debug_output_of_a_client_hides_its_credentials() {
        let mut session = SessionState::default();
        session.store_cookie("TOKEN=sentinel-1");
        session.store_cookie("csrf_token=sentinel-2");
        let output = format!("{session:?}");
        assert!(output.contains("TOKEN") && !output.contains("sentinel"), "{output}");

        let config = UnifiConfig::new("https://host", "user", "sentinel-3");
        let mut client = UnifiClient::new_disconnected(config).unwrap();
        client.session = Arc::new(RwLock::new(session));
        let output = format!("{client:?}");
        assert!(output.contains("csrf_token") && !output.contains("sentinel"), "{output}");
    }
}
