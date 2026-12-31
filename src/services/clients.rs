//! Client management service.

use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::instrument;

use crate::client::{UnifiClient, path_segment, written};
use crate::config::convert::{is_same_mac, normal_mac};
use crate::error::{Result, UnifiError};
use crate::models::client::{Client, ClientGroup, ClientStats};
use crate::types::Timeframe;

/// The ID of a client's record.
pub(crate) fn client_id(record: &Value) -> Result<String> {
    record["_id"].as_str().map(ToString::to_string).ok_or_else(|| {
        UnifiError::InvalidResponse(format!("client {} was returned without an ID", record["mac"]))
    })
}

/// The error for a client that the controller has more than once.
pub(crate) fn shared_mac(mac: &str) -> UnifiError {
    UnifiError::InvalidInput(format!(
        "more than one client on the controller has the MAC address {mac}, so it can't be changed \
         safely; remove the others there first"
    ))
}

/// Service for managing connected clients.
pub struct ClientService<'a> {
    client: &'a UnifiClient,
}

impl<'a> ClientService<'a> {
    /// Create a new client service.
    #[must_use]
    pub const fn new(client: &'a UnifiClient) -> Self {
        Self { client }
    }

    /// List all known clients (online and offline).
    #[instrument(skip(self))]
    pub async fn list_all(&self) -> Result<Vec<Client>> {
        self.client.get("rest/user").await
    }

    /// List only online/active clients.
    #[instrument(skip(self))]
    pub async fn list_online(&self) -> Result<Vec<Client>> {
        self.client.get("stat/sta").await
    }

    /// Get a client by MAC address.
    #[instrument(skip(self))]
    pub async fn get(&self, mac: &str) -> Result<Client> {
        self.find(mac).await?.ok_or_else(|| UnifiError::NotFound(format!("Client {mac} not found")))
    }

    /// Look up a known client by MAC address.
    async fn find<T: DeserializeOwned>(&self, mac: &str) -> Result<Option<T>> {
        let mut found = self.look_up(mac).await?;
        if found.is_empty() {
            // One that is stored in another spelling may not be found.
            found = self.list_with(mac).await?;
        }
        Ok(found.into_iter().next().map(serde_json::from_value).transpose()?)
    }

    /// The records that the controller finds by a MAC address. Fails if one is of
    /// another client, because a change would reach that.
    pub(crate) async fn look_up(&self, mac: &str) -> Result<Vec<Value>> {
        // Controllers store MAC addresses in lower case and with colons. One in
        // another spelling may only be found by that.
        let usual = normal_mac(mac).unwrap_or_else(|| mac.to_lowercase());
        let mut found = self.look_up_exactly(&usual).await?;
        if found.is_empty() && usual != mac {
            found = self.look_up_exactly(mac).await?;
        }
        let is_other = |client: &Value| {
            let other = &client["mac"];
            !other.is_null() && !other.as_str().is_some_and(|other| is_same_mac(other, mac))
        };
        if found.iter().any(is_other) {
            return Err(UnifiError::InvalidResponse(format!(
                "the controller sent another client than the one with the MAC address {mac}"
            )));
        }
        Ok(found)
    }

    /// What the controller finds by a MAC address in this spelling.
    async fn look_up_exactly(&self, mac: &str) -> Result<Vec<Value>> {
        let path = format!("stat/user/{}", path_segment(mac)?);
        match self.client.get(&path).await {
            Err(UnifiError::NotFound(_)) => Ok(Vec::new()),
            Err(UnifiError::ApiError { message, .. })
                if message.contains("api.err.UnknownUser") =>
            {
                Ok(Vec::new())
            }
            clients => clients,
        }
    }

    /// The records that have a MAC address, in whatever spelling.
    async fn list_with(&self, mac: &str) -> Result<Vec<Value>> {
        let mut clients: Vec<Value> = match self.client.get("rest/user").await {
            Err(UnifiError::NotFound(_)) => Vec::new(),
            clients => clients?,
        };
        clients
            .retain(|client| client["mac"].as_str().is_some_and(|other| is_same_mac(other, mac)));
        Ok(clients)
    }

    /// All records that the controller has for a MAC address.
    pub(crate) async fn records(&self, mac: &str) -> Result<Vec<Value>> {
        let mut found = self.look_up(mac).await?;
        found.extend(self.list_with(mac).await?);
        Ok(found)
    }

    /// The records of a client to change, all with one ID, or none for one that
    /// isn't known. Fails if several clients have the MAC address, because the
    /// change could reach the wrong one.
    ///
    /// One of the records may lack fields that another has.
    pub(crate) async fn find_to_change(&self, mac: &str) -> Result<Vec<Value>> {
        let found = self.records(mac).await?;
        if found.iter().any(|client| client["_id"] != found[0]["_id"]) {
            return Err(shared_mac(mac));
        }
        Ok(found)
    }

    /// Change some fields of a known client.
    ///
    /// Records are updated by ID; the controller has no path for a MAC address.
    pub(crate) async fn update_fields(&self, mac: &str, fields: &Value) -> Result<()> {
        let found = self.find_to_change(mac).await?;
        let client =
            found.first().ok_or_else(|| UnifiError::NotFound(format!("Client {mac} not found")))?;
        self.update_record(&client_id(client)?, fields).await
    }

    /// Change some fields of the client record `id`.
    pub(crate) async fn update_record(&self, id: &str, fields: &Value) -> Result<()> {
        let path = format!("rest/user/{}", path_segment(id)?);
        let _: Value = self.client.put(&path, fields).await?;
        Ok(())
    }

    /// Get a client by name.
    #[instrument(skip(self))]
    pub async fn get_by_name(&self, name: &str) -> Result<Option<Client>> {
        let clients = self.list_all().await?;
        Ok(clients.into_iter().find(|c| c.name.as_deref() == Some(name)))
    }

    /// Block a client.
    #[instrument(skip(self))]
    pub async fn block(&self, mac: &str) -> Result<()> {
        let cmd = serde_json::json!({
            "cmd": "block-sta",
            "mac": mac
        });
        let _: serde_json::Value = self.client.command("stamgr", &cmd).await?;
        Ok(())
    }

    /// Unblock a client.
    #[instrument(skip(self))]
    pub async fn unblock(&self, mac: &str) -> Result<()> {
        let cmd = serde_json::json!({
            "cmd": "unblock-sta",
            "mac": mac
        });
        let _: serde_json::Value = self.client.command("stamgr", &cmd).await?;
        Ok(())
    }

    /// Kick/disconnect a client.
    #[instrument(skip(self))]
    pub async fn kick(&self, mac: &str) -> Result<()> {
        let cmd = serde_json::json!({
            "cmd": "kick-sta",
            "mac": mac
        });
        let _: serde_json::Value = self.client.command("stamgr", &cmd).await?;
        Ok(())
    }

    /// Authorize a guest client.
    #[instrument(skip(self))]
    pub async fn authorize_guest(&self, mac: &str, minutes: u32) -> Result<()> {
        let cmd = serde_json::json!({
            "cmd": "authorize-guest",
            "mac": mac,
            "minutes": minutes
        });
        let _: serde_json::Value = self.client.command("stamgr", &cmd).await?;
        Ok(())
    }

    /// Unauthorize a guest client.
    #[instrument(skip(self))]
    pub async fn unauthorize_guest(&self, mac: &str) -> Result<()> {
        let cmd = serde_json::json!({
            "cmd": "unauthorize-guest",
            "mac": mac
        });
        let _: serde_json::Value = self.client.command("stamgr", &cmd).await?;
        Ok(())
    }

    /// Set a fixed IP for a client.
    #[instrument(skip(self))]
    pub async fn set_fixed_ip(&self, mac: &str, ip: &str, network_id: &str) -> Result<()> {
        let payload = serde_json::json!({
            "use_fixedip": true,
            "fixed_ip": ip,
            "network_id": network_id
        });
        self.update_fields(mac, &payload).await
    }

    /// Remove fixed IP from a client.
    #[instrument(skip(self))]
    pub async fn remove_fixed_ip(&self, mac: &str) -> Result<()> {
        let payload = serde_json::json!({
            "use_fixedip": false
        });
        self.update_fields(mac, &payload).await
    }

    /// Set client name/alias.
    #[instrument(skip(self))]
    pub async fn set_name(&self, mac: &str, name: &str) -> Result<()> {
        let payload = serde_json::json!({
            "name": name
        });
        self.update_fields(mac, &payload).await
    }

    /// Set client note.
    #[instrument(skip(self))]
    pub async fn set_note(&self, mac: &str, note: &str) -> Result<()> {
        let payload = serde_json::json!({
            "note": note,
            "noted": true
        });
        self.update_fields(mac, &payload).await
    }

    /// Assign a client to a group.
    #[instrument(skip(self))]
    pub async fn assign_group(&self, mac: &str, group_id: &str) -> Result<()> {
        let payload = serde_json::json!({
            "usergroup_id": group_id
        });
        self.update_fields(mac, &payload).await
    }

    /// List blocked clients.
    #[instrument(skip(self))]
    pub async fn list_blocked(&self) -> Result<Vec<Client>> {
        let clients = self.list_all().await?;
        Ok(clients.into_iter().filter(|c| c.blocked).collect())
    }

    /// List guest clients.
    #[instrument(skip(self))]
    pub async fn list_guests(&self) -> Result<Vec<Client>> {
        let clients = self.list_online().await?;
        Ok(clients.into_iter().filter(|c| c.is_guest).collect())
    }

    /// List wireless clients.
    #[instrument(skip(self))]
    pub async fn list_wireless(&self) -> Result<Vec<Client>> {
        let clients = self.list_online().await?;
        Ok(clients.into_iter().filter(|c| c.is_wireless()).collect())
    }

    /// List wired clients.
    #[instrument(skip(self))]
    pub async fn list_wired(&self) -> Result<Vec<Client>> {
        let clients = self.list_online().await?;
        Ok(clients.into_iter().filter(|c| c.is_wired).collect())
    }

    /// List client groups.
    #[instrument(skip(self))]
    pub async fn list_groups(&self) -> Result<Vec<ClientGroup>> {
        self.client.get("rest/usergroup").await
    }

    /// Create a client group.
    #[instrument(skip(self, group))]
    pub async fn create_group(&self, group: &ClientGroup) -> Result<ClientGroup> {
        let groups: Vec<ClientGroup> = self.client.post("rest/usergroup", group).await?;
        written(groups)
    }

    /// Update a client group.
    #[instrument(skip(self, group))]
    pub async fn update_group(&self, id: &str, group: &ClientGroup) -> Result<ClientGroup> {
        let groups: Vec<ClientGroup> =
            self.client.put(&format!("rest/usergroup/{id}"), group).await?;
        written(groups)
    }

    /// Delete a client group.
    #[instrument(skip(self))]
    pub async fn delete_group(&self, id: &str) -> Result<()> {
        self.client.delete(&format!("rest/usergroup/{id}")).await
    }

    /// Get client statistics for a timeframe.
    #[instrument(skip(self))]
    pub async fn get_stats(&self, mac: &str, timeframe: Timeframe) -> Result<Option<ClientStats>> {
        let params = [
            ("mac", mac.to_string()),
            ("start", timeframe.start_timestamp().to_string()),
            ("end", timeframe.end_timestamp().to_string()),
        ];
        let stats: Vec<ClientStats> = self.client.get_with_query("stat/user", &params).await?;
        Ok(stats.into_iter().next())
    }
}
