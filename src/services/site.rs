//! Site management service.

use reqwest::Method;
use serde::de::DeserializeOwned;
use std::collections::HashSet;

use serde_json::Value;
use tracing::instrument;

use crate::client::{ApiScope, UnifiClient};
use crate::error::{Result, UnifiError};
use crate::models::site::{Site, SiteHealth, SiteStats, SystemInfo, SystemLogPage, SystemLogQuery};

/// Service for managing sites and getting statistics.
pub struct SiteService<'a> {
    client: &'a UnifiClient,
}

impl<'a> SiteService<'a> {
    /// Create a new site service.
    #[must_use]
    pub const fn new(client: &'a UnifiClient) -> Self {
        Self { client }
    }

    /// List all sites that the account can access.
    #[instrument(skip(self))]
    pub async fn list(&self) -> Result<Vec<Site>> {
        self.controller("api/self/sites").await
    }

    /// Read a resource that belongs to the controller, not to one site.
    async fn controller<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.client.request(Method::GET, ApiScope::Application, path, &[], None).await
    }

    /// Get the current site.
    #[instrument(skip(self))]
    pub async fn get_current(&self) -> Result<Site> {
        let sites = self.list().await?;
        let current_site = self.client.site();
        sites
            .into_iter()
            .find(|s| s.name == current_site)
            .ok_or_else(|| UnifiError::NotFound(format!("Site {current_site} not found")))
    }

    /// Get a site by name.
    #[instrument(skip(self))]
    pub async fn get_by_name(&self, name: &str) -> Result<Option<Site>> {
        let sites = self.list().await?;
        Ok(sites.into_iter().find(|s| s.name == name))
    }

    /// Get statistics of the current site.
    ///
    /// Only the numbers that the controller reports for the site as a whole are
    /// set: clients, guests and the WAN rates.
    #[instrument(skip(self))]
    pub async fn get_stats(&self) -> Result<SiteStats> {
        let current_site = self.client.site();
        let sites: Vec<Site> = self.controller("api/stat/sites").await?;
        let site = sites
            .into_iter()
            .find(|site| site.name == current_site)
            .ok_or_else(|| UnifiError::NotFound(format!("Site {current_site} not found")))?;
        let health = site.health.unwrap_or_default();
        let total = |count: fn(&SiteHealth) -> u32| health.iter().map(count).sum();
        let wan = health.iter().find(|entry| entry.subsystem == "wan");
        Ok(SiteStats {
            site_id: site.id.unwrap_or_default(),
            num_clients: total(|entry| entry.num_user + entry.num_guest + entry.num_iot),
            num_users: total(|entry| entry.num_user),
            num_guests: total(|entry| entry.num_guest),
            wan_rx_bytes: wan.map_or(0, |entry| entry.rx_bytes_rate),
            wan_tx_bytes: wan.map_or(0, |entry| entry.tx_bytes_rate),
            rx_bytes: 0,
            tx_bytes: 0,
            lan_rx_bytes: 0,
            lan_tx_bytes: 0,
        })
    }

    /// Get system information.
    #[instrument(skip(self))]
    pub async fn get_system_info(&self) -> Result<SystemInfo> {
        let info: Vec<SystemInfo> = self.client.get("stat/sysinfo").await?;
        info.into_iter()
            .next()
            .ok_or_else(|| UnifiError::InvalidResponse("No system info returned".to_string()))
    }

    /// Get the current site with the health of its subsystems.
    ///
    /// Only `name` and `health` are set. See [`Self::list_health`].
    #[instrument(skip(self))]
    pub async fn get_health(&self) -> Result<Site> {
        Ok(Site {
            id: None,
            name: self.client.site().to_string(),
            description: None,
            attr_hidden: false,
            attr_no_delete: false,
            role: None,
            health: Some(self.list_health().await?),
        })
    }

    /// List the health of the current site's subsystems.
    #[instrument(skip(self))]
    pub async fn list_health(&self) -> Result<Vec<SiteHealth>> {
        self.client.get("stat/health").await
    }

    /// Create a new site.
    #[instrument(skip(self))]
    pub async fn create(&self, name: &str, description: &str) -> Result<Site> {
        let payload = serde_json::json!({
            "cmd": "add-site",
            "name": name,
            "desc": description
        });
        let sites: Vec<Site> = self.client.command("sitemgr", &payload).await?;
        sites
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::InvalidResponse("No site returned".to_string()))
    }

    /// Update site description.
    #[instrument(skip(self))]
    pub async fn update_description(&self, site_id: &str, description: &str) -> Result<Site> {
        let payload = serde_json::json!({
            "cmd": "update-site",
            "desc": description
        });
        let sites: Vec<Site> = self.client.command("sitemgr", &payload).await?;
        sites
            .into_iter()
            .find(|s| s.id.as_deref() == Some(site_id))
            .ok_or_else(|| UnifiError::NotFound(format!("Site {site_id} not found")))
    }

    /// Delete a site.
    #[instrument(skip(self))]
    pub async fn delete(&self, site_name: &str) -> Result<()> {
        let payload = serde_json::json!({
            "cmd": "delete-site",
            "site": site_name
        });
        let _: Value = self.client.command("sitemgr", &payload).await?;
        Ok(())
    }

    /// Get events for the site.
    ///
    /// Current controllers have no event list. This then returns the newest
    /// system log entries of the last 30 days, which have other fields. Use
    /// [`Self::system_log`] to choose them yourself.
    #[instrument(skip(self))]
    pub async fn get_events(&self, limit: Option<u32>) -> Result<Vec<Value>> {
        let limit = limit.unwrap_or(100);
        let events =
            self.client.get_with_query("stat/event", &[("_limit", limit.to_string())]).await;
        self.or_system_log(events, SystemLogQuery::default(), limit as usize).await
    }

    /// Get alarms for the site.
    ///
    /// Current controllers have no alarm list. This then returns the system log
    /// entries of the last 30 days with a high severity.
    #[instrument(skip(self))]
    pub async fn get_alarms(&self) -> Result<Vec<Value>> {
        let query = SystemLogQuery {
            severities: vec!["HIGH".to_string(), "VERY_HIGH".to_string()],
            ..SystemLogQuery::default()
        };
        self.or_system_log(self.client.get("stat/alarm").await, query, usize::MAX).await
    }

    /// Read up to `limit` entries of the system log if there is no legacy list.
    async fn or_system_log(
        &self,
        legacy: Result<Vec<Value>>,
        mut query: SystemLogQuery,
        limit: usize,
    ) -> Result<Vec<Value>> {
        if !matches!(legacy, Err(UnifiError::NotFound(_))) {
            return legacy;
        }
        let mut entries = Vec::new();
        let mut ids = HashSet::new();
        // The time range of `query` is fixed, so new entries don't move the pages.
        while entries.len() < limit {
            let page = self.system_log(&query).await?;
            let more = page.has_more(&query);
            for entry in page.data {
                if entry.id.as_ref().is_none_or(|id| ids.insert(id.clone())) {
                    entries.push(serde_json::to_value(entry)?);
                }
            }
            if !more {
                break;
            }
            query.page_number += 1;
        }
        entries.truncate(limit);
        Ok(entries)
    }

    /// Search the system log, which replaces events and alarms.
    #[instrument(skip(self))]
    pub async fn system_log(&self, query: &SystemLogQuery) -> Result<SystemLogPage> {
        let body = serde_json::to_value(query)?;
        self.client
            .request(Method::POST, ApiScope::SiteV2, "system-log/all", &[], Some(&body))
            .await
    }

    /// Archive all alarms.
    #[instrument(skip(self))]
    pub async fn archive_alarms(&self) -> Result<()> {
        let payload = serde_json::json!({
            "cmd": "archive-all-alarms"
        });
        let _: Value = self.client.command("evtmgr", &payload).await?;
        Ok(())
    }

    /// Get DPI (Deep Packet Inspection) stats.
    #[instrument(skip(self))]
    pub async fn get_dpi_stats(&self) -> Result<Vec<Value>> {
        self.client.get("stat/sitedpi").await
    }

    /// Force provision all devices.
    #[instrument(skip(self))]
    pub async fn force_provision_all(&self) -> Result<()> {
        let payload = serde_json::json!({
            "cmd": "force-provision"
        });
        let _: Value = self.client.command("devmgr", &payload).await?;
        Ok(())
    }
}
