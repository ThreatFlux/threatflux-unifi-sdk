//! Settings of a client.

use std::fmt;

use crate::redact::REDACTED;

/// Default timeout for HTTP requests.
const DEFAULT_TIMEOUT_SECS: u64 = 30;

/// Default site name.
const DEFAULT_SITE: &str = "default";

/// Configuration for the UniFi client.
///
/// # Security
///
/// [`Self::new`] defaults [`Self::verify_ssl`] to `false` for compatibility
/// with self-signed controllers. This disables certificate validation. Set it
/// to `true` for production after configuring a trusted controller
/// certificate. [`Self::for_api_key`] sets it to `true`.
#[derive(Clone)]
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
    /// The compatibility default of [`Self::new`] is `false`; production callers
    /// should explicitly enable verification.
    pub verify_ssl: bool,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
}

impl fmt::Debug for UnifiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiConfig")
            .field("host", &self.host)
            .field("username", &self.username)
            .field("password", &REDACTED)
            .field("site", &self.site)
            .field("verify_ssl", &self.verify_ssl)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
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

    /// Create a configuration for
    /// [`UnifiClient::connect_with_api_key`](super::UnifiClient::connect_with_api_key).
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
        assert!(!format!("{config:?}").contains("\"password\""), "{config:?}");
    }

    #[test]
    fn test_config_defaults() {
        let config = UnifiConfig::new("host", "user", "pass");
        assert_eq!(config.site, "default");
        assert!(!config.verify_ssl);
        assert_eq!(config.timeout_secs, 30);
        assert!(UnifiConfig::for_api_key("host").verify_ssl);
    }
}
