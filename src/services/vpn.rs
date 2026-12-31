//! VPN management service.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

use reqwest::Method;
use serde_json::Value;
use tracing::instrument;

use crate::client::{ApiScope, UnifiClient, path_segment, unreadable, written};
use crate::error::{Result, UnifiError};
use crate::models::vpn::{SiteVpn, VpnRecord, WireGuardPeer, WireGuardServer, text_of};

/// Service for managing VPN configurations.
pub struct VpnService<'a> {
    client: &'a UnifiClient,
}

impl<'a> VpnService<'a> {
    /// Create a new VPN service.
    #[must_use]
    pub const fn new(client: &'a UnifiClient) -> Self {
        Self { client }
    }

    /// List WireGuard servers.
    #[instrument(skip(self))]
    pub async fn list_wireguard_servers(&self) -> Result<Vec<WireGuardServer>> {
        self.list_networks(|network| {
            network["purpose"] == "remote-user-vpn" && network["vpn_type"] == "wireguard-server"
        })
        .await
    }

    /// Get a WireGuard server by ID.
    #[instrument(skip(self))]
    pub async fn get_wireguard_server(&self, id: &str) -> Result<WireGuardServer> {
        self.list_wireguard_servers()
            .await?
            .into_iter()
            .find(|server| server.id.as_deref() == Some(id))
            .ok_or_else(|| UnifiError::NotFound(format!("WireGuard server {id} not found")))
    }

    /// Create a WireGuard server.
    #[instrument(skip(self, server))]
    pub async fn create_wireguard_server(
        &self,
        server: &WireGuardServer,
    ) -> Result<WireGuardServer> {
        self.create_network(server).await
    }

    /// Update a WireGuard server.
    ///
    /// Returns [`UnifiError::NotFound`] if the ID is not that of a WireGuard
    /// server.
    #[instrument(skip(self, server))]
    pub async fn update_wireguard_server(
        &self,
        id: &str,
        server: &WireGuardServer,
    ) -> Result<WireGuardServer> {
        // Servers share a collection with LANs, so check what the ID names.
        self.get_wireguard_server(id).await?;
        self.update_network(id, server).await
    }

    /// Delete a WireGuard server.
    #[instrument(skip(self))]
    pub async fn delete_wireguard_server(&self, id: &str) -> Result<()> {
        // Servers share a collection with LANs, so check what the ID names.
        self.get_wireguard_server(id).await?;
        self.client.delete(&format!("rest/networkconf/{}", path_segment(id)?)).await
    }

    /// List WireGuard peers.
    #[instrument(skip(self))]
    pub async fn list_wireguard_peers(&self) -> Result<Vec<WireGuardPeer>> {
        let peers: Vec<Value> = self.client.get_v2("wireguard/users").await?;
        peers.into_iter().map(WireGuardPeer::from_record).collect()
    }

    /// List peers for a specific server.
    #[instrument(skip(self))]
    pub async fn list_wireguard_peers_for_server(
        &self,
        server_id: &str,
    ) -> Result<Vec<WireGuardPeer>> {
        self.peer_records(server_id)
            .await?
            .into_iter()
            .map(|peer| {
                let mut peer = WireGuardPeer::from_record(peer)?;
                peer.server_id.get_or_insert_with(|| server_id.to_string());
                Ok(peer)
            })
            .collect()
    }

    /// The peers of a server, without any that name another server.
    async fn peer_records(&self, server_id: &str) -> Result<Vec<Value>> {
        let path = format!("wireguard/{}/users", path_segment(server_id)?);
        let query = [("networkId", server_id.to_string())];
        let mut peers: Vec<Value> =
            self.client.request(Method::GET, ApiScope::SiteV2, &path, &query, None).await?;
        peers.retain(|peer| {
            let id = &peer["networkId"];
            id.is_null() || id == "" || text_of(id).as_deref() == Some(server_id)
        });
        Ok(peers)
    }

    /// Find a peer by its ID. The record stays as listed, so that a field it
    /// leaves out isn't taken for an empty one.
    async fn find_peer_record(&self, server_id: &str, id: &str) -> Result<Option<Value>> {
        let records = self.peer_records(server_id).await?;
        Ok(records.into_iter().find(|record| text_of(&record["_id"]).as_deref() == Some(id)))
    }

    /// Find a peer that was created without a reply by its key and name. None
    /// is returned unless exactly one has both. Those in `older` were there
    /// before, and the list may show them without the new one. An empty ID in
    /// it stands for one that can't be recognized, so none is returned then.
    async fn find_created_peer(
        &self,
        peer: &WireGuardPeer,
        older: &BTreeSet<String>,
    ) -> Result<Option<Value>> {
        if older.contains("") {
            return Ok(None);
        }
        let mut records = self.peer_records(peer_server(peer)?).await?;
        records.retain(|record| {
            let [id, name, public_key] = ["_id", "name", "public_key"]
                .map(|field| text_of(&record[field]).unwrap_or_default());
            public_key == peer.public_key && name == peer.name && !older.contains(&id)
        });
        Ok(records.pop().filter(|_| records.is_empty()))
    }

    /// Get a WireGuard peer by ID.
    #[instrument(skip(self))]
    pub async fn get_wireguard_peer(&self, id: &str) -> Result<WireGuardPeer> {
        let peers = self.list_wireguard_peers().await?;
        let mut peer = peers
            .into_iter()
            .find(|peer| peer.id.as_deref() == Some(id))
            .ok_or_else(|| UnifiError::NotFound(format!("WireGuard peer {id} not found")))?;
        if peer_server(&peer).is_err() {
            peer.server_id = self.find_server_of(id).await?;
        }
        Ok(peer)
    }

    /// Find the server of a peer that the list of all peers gives without one.
    /// None is returned unless exactly one server lists it.
    async fn find_server_of(&self, id: &str) -> Result<Option<String>> {
        let mut found = Vec::new();
        for server in self.list_wireguard_servers().await?.into_iter().filter_map(|it| it.id) {
            if self.find_peer_record(&server, id).await?.is_some() {
                found.push(server);
            }
        }
        Ok(found.pop().filter(|_| found.is_empty()))
    }

    /// Create a WireGuard peer on the server that its `server_id` names.
    ///
    /// The peer has no ID if the controller made it without sending it back,
    /// and it can't be found in the server's list.
    #[instrument(skip(self, peer))]
    pub async fn create_wireguard_peer(&self, peer: &WireGuardPeer) -> Result<WireGuardPeer> {
        self.create_peer_beside(peer, &mut BTreeSet::new()).await
    }

    /// Create a peer beside the `older` ones, whose IDs are never taken for the
    /// new one's. Those that the server lists before the creation are added.
    pub(crate) async fn create_peer_beside(
        &self,
        peer: &WireGuardPeer,
        older: &mut BTreeSet<String>,
    ) -> Result<WireGuardPeer> {
        let record = self.create_peer_record(peer, peer.to_record()?, older).await?;
        stored_peer(peer, record)
    }

    /// Create a peer that was deleted again, as it was: unlike a new one, it
    /// gets no tunnel address from its `allowed_ips`. Returns its new ID, which
    /// is empty if it can't be told.
    pub(crate) async fn recreate_peer(&self, peer: &WireGuardPeer) -> Result<String> {
        // An ID marks a peer that isn't new.
        let mut stored = peer.clone();
        stored.id.get_or_insert_default();
        let mut record = stored.to_record()?;
        if let Some(fields) = record.as_object_mut() {
            fields.remove("_id");
        }
        let created = self.create_peer_record(peer, record, &mut BTreeSet::new()).await?;
        Ok(created.and_then(|record| text_of(&record["_id"])).unwrap_or_default())
    }

    /// Create the record of a peer. Returns the one that the controller made,
    /// if it can be found.
    async fn create_peer_record(
        &self,
        peer: &WireGuardPeer,
        record: Value,
        older: &mut BTreeSet<String>,
    ) -> Result<Option<Value>> {
        let server_id = peer_server(peer)?;
        let path = format!("wireguard/{}/users/batch", path_segment(server_id)?);
        match self.peer_records(server_id).await {
            Ok(records) => older
                .extend(records.iter().map(|record| text_of(&record["_id"]).unwrap_or_default())),
            // Without this list, the new peer can't be told from an older one.
            Err(_) => drop(older.insert(String::new())),
        }
        let created: Option<Value> =
            self.client.write_v2(Method::POST, &path, &Value::Array(vec![record])).await?;
        if created.is_some() {
            return Ok(created);
        }
        // The peer is made, so a failure to find it is no error.
        Ok(self.find_created_peer(peer, older).await.ok().flatten())
    }

    /// Update a WireGuard peer.
    ///
    /// Returns [`UnifiError::NotFound`] if the peer's server has none with this
    /// ID.
    #[instrument(skip(self, peer))]
    pub async fn update_wireguard_peer(
        &self,
        id: &str,
        peer: &WireGuardPeer,
    ) -> Result<WireGuardPeer> {
        let mut peer = peer.clone();
        peer.id = Some(id.to_string());
        let server_id = peer_server(&peer)?;
        let path = format!("wireguard/{}/users/batch", path_segment(server_id)?);
        let body = Value::Array(vec![peer.to_record()?]);
        // An empty reply to the update doesn't say whether the peer exists.
        if self.find_peer_record(server_id, id).await?.is_none() {
            return Err(UnifiError::NotFound(format!("WireGuard peer {id} not found")));
        }
        let updated: Option<Value> = self.client.write_v2(Method::PUT, &path, &body).await?;
        let record = match updated {
            Some(record) => Some(record),
            None => match self.find_peer_record(server_id, id).await {
                Ok(None) => {
                    return Err(UnifiError::NotFound(format!("WireGuard peer {id} not found")));
                }
                Ok(record) => record,
                // The update is made, so a failure to read it back is no error.
                Err(_) => None,
            },
        };
        stored_peer(&peer, record)
    }

    /// Delete a WireGuard peer.
    #[instrument(skip(self))]
    pub async fn delete_wireguard_peer(&self, id: &str) -> Result<()> {
        let peer = self.get_wireguard_peer(id).await?;
        self.delete_peer_of(peer_server(&peer)?, id).await
    }

    /// Delete a peer that was created without learning its ID, but none of the
    /// `older` ones.
    pub(crate) async fn delete_created_peer(
        &self,
        peer: &WireGuardPeer,
        older: &BTreeSet<String>,
    ) -> Result<()> {
        let record = self.find_created_peer(peer, older).await?;
        let id = record.and_then(|record| text_of(&record["_id"])).ok_or_else(|| {
            UnifiError::NotFound(format!(
                "the new WireGuard peer {:?} can't be told from the others by its key and name",
                peer.name
            ))
        })?;
        self.delete_peer_of(peer_server(peer)?, &id).await
    }

    /// Delete a peer of the server that it was listed for.
    pub(crate) async fn delete_peer_of(&self, server_id: &str, id: &str) -> Result<()> {
        let path = format!("wireguard/{}/users/batch_delete", path_segment(server_id)?);
        let ids = serde_json::json!([id]);
        let _: Value =
            self.client.request(Method::POST, ApiScope::SiteV2, &path, &[], Some(&ids)).await?;
        Ok(())
    }

    /// Enable or disable a WireGuard peer.
    ///
    /// Returns [`UnifiError::NotSupported`] for turning off a peer whose record
    /// has no such switch, which is the case for the releases this SDK was
    /// checked against.
    #[instrument(skip(self))]
    pub async fn set_wireguard_peer_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<WireGuardPeer> {
        let mut peer = self.get_wireguard_peer(id).await?;
        peer.enabled = enabled;
        self.update_wireguard_peer(id, &peer).await
    }

    /// List site-to-site VPNs.
    #[instrument(skip(self))]
    pub async fn list_site_vpns(&self) -> Result<Vec<SiteVpn>> {
        self.list_networks(|network| network["purpose"] == "site-vpn").await
    }

    /// Get a site-to-site VPN by ID.
    #[instrument(skip(self))]
    pub async fn get_site_vpn(&self, id: &str) -> Result<SiteVpn> {
        self.list_site_vpns()
            .await?
            .into_iter()
            .find(|vpn| vpn.id.as_deref() == Some(id))
            .ok_or_else(|| UnifiError::NotFound(format!("Site VPN {id} not found")))
    }

    /// Create a site-to-site VPN.
    #[instrument(skip(self, vpn))]
    pub async fn create_site_vpn(&self, vpn: &SiteVpn) -> Result<SiteVpn> {
        vpn.check_new()?;
        self.create_network(vpn).await
    }

    /// Update a site-to-site VPN.
    ///
    /// Returns [`UnifiError::NotFound`] if the ID is not that of a
    /// site-to-site VPN.
    #[instrument(skip(self, vpn))]
    pub async fn update_site_vpn(&self, id: &str, vpn: &SiteVpn) -> Result<SiteVpn> {
        // VPNs share a collection with LANs, so check what the ID names.
        self.get_site_vpn(id).await?;
        self.update_network(id, vpn).await
    }

    /// Delete a site-to-site VPN.
    #[instrument(skip(self))]
    pub async fn delete_site_vpn(&self, id: &str) -> Result<()> {
        // VPNs share a collection with LANs, so check what the ID names.
        self.get_site_vpn(id).await?;
        self.client.delete(&format!("rest/networkconf/{}", path_segment(id)?)).await
    }

    /// Enable or disable a site-to-site VPN.
    #[instrument(skip(self))]
    pub async fn set_site_vpn_enabled(&self, id: &str, enabled: bool) -> Result<SiteVpn> {
        let mut vpn = self.get_site_vpn(id).await?;
        vpn.enabled = enabled;
        self.update_network(id, &vpn).await
    }

    async fn list_networks<T: VpnRecord>(
        &self,
        matches: impl Fn(&Value) -> bool + Send,
    ) -> Result<Vec<T>> {
        let networks: Vec<Value> = self.client.get("rest/networkconf").await?;
        networks.into_iter().filter(matches).map(T::from_record).collect()
    }

    async fn create_network<T: VpnRecord + Sync>(&self, vpn: &T) -> Result<T> {
        let networks: Vec<Value> = self.client.post("rest/networkconf", &vpn.to_record()?).await?;
        first_record(networks)
    }

    async fn update_network<T: VpnRecord + Sync>(&self, id: &str, vpn: &T) -> Result<T> {
        let path = format!("rest/networkconf/{}", path_segment(id)?);
        let mut record = vpn.to_record()?;
        record["_id"] = id.into();
        let networks: Vec<Value> = self.client.put(&path, &record).await?;
        first_record(networks)
    }

    /// Get VPN status summary.
    #[instrument(skip(self))]
    pub async fn get_status(&self) -> Result<Vec<serde_json::Value>> {
        self.client.get("stat/vpn").await
    }

    /// Generate the WireGuard configuration file for a peer.
    ///
    /// Uses the site's WAN address as the endpoint and the private key that the
    /// controller stores for the peer, and routes all traffic through the VPN.
    /// Use [`Self::wireguard_client_config`] to give a DNS name, a key that only
    /// the client has, or the networks to reach.
    #[instrument(skip(self))]
    pub async fn generate_wireguard_peer_config(&self, id: &str) -> Result<String> {
        let health: Vec<Value> = self.client.get("stat/health").await?;
        let wan_ip = health
            .iter()
            .filter(|entry| entry["subsystem"] == "wan")
            .find_map(|entry| entry["wan_ip"].as_str())
            .filter(|address| !address.is_empty())
            .ok_or_else(|| {
                UnifiError::NotFound(
                    "the site's WAN address is unknown; use wireguard_client_config".to_string(),
                )
            })?;
        let peer = self.get_wireguard_peer(id).await?;
        let server = self.get_wireguard_server(peer_server(&peer)?).await?;
        Self::wireguard_client_config(&server, &peer, wan_ip, None)
    }

    /// Write the WireGuard configuration file for a peer that connects to
    /// `server` at `host`.
    ///
    /// The client reaches the server's `allowed_networks` through the VPN, or
    /// everything if there are none. The controller stores neither them nor the
    /// peer's `persistent_keepalive`, so set both before the call if they
    /// matter.
    ///
    /// `private_key` is needed when the client made its own key pair, because
    /// the controller then has only the public key.
    pub fn wireguard_client_config(
        server: &WireGuardServer,
        peer: &WireGuardPeer,
        host: &str,
        private_key: Option<&str>,
    ) -> Result<String> {
        let missing = |what: &str| UnifiError::InvalidInput(format!("{what} is unknown"));
        let private_key = private_key
            .or(peer.private_key.as_deref())
            .ok_or_else(|| missing("the peer's private key"))?;
        let public_key =
            server.public_key.as_deref().ok_or_else(|| missing("the server's public key"))?;
        let addresses: Vec<String> = peer
            .tunnel_addresses()?
            .into_iter()
            .flatten()
            .map(|address| format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 }))
            .collect();
        if addresses.is_empty() {
            return Err(missing("the peer's tunnel address"));
        }
        let host = if host.parse::<Ipv6Addr>().is_ok() { format!("[{host}]") } else { host.into() };
        let routes = if server.allowed_networks.is_empty() {
            "0.0.0.0/0, ::/0".to_string()
        } else {
            server.allowed_networks.join(", ")
        };

        let mut lines = vec![
            "[Interface]".to_string(),
            format!("PrivateKey = {private_key}"),
            format!("Address = {}", addresses.join(", ")),
        ];
        if !server.dns_servers.is_empty() {
            lines.push(format!("DNS = {}", server.dns_servers.join(", ")));
        }
        lines.extend([String::new(), "[Peer]".to_string(), format!("PublicKey = {public_key}")]);
        if let Some(key) = &peer.preshared_key {
            lines.push(format!("PresharedKey = {key}"));
        }
        lines.push(format!("AllowedIPs = {routes}"));
        lines.push(format!("Endpoint = {host}:{}", server.port));
        if let Some(seconds) = peer.persistent_keepalive {
            lines.push(format!("PersistentKeepalive = {seconds}"));
        }
        if lines.iter().any(|line| line.contains(['\n', '\r'])) {
            return Err(UnifiError::InvalidInput("a value has a line break in it".to_string()));
        }
        Ok(lines.join("\n") + "\n")
    }
}

/// The server that a peer belongs to.
pub(crate) fn peer_server(peer: &WireGuardPeer) -> Result<&str> {
    peer.server_id.as_deref().filter(|id| !id.is_empty()).ok_or_else(|| {
        UnifiError::InvalidInput(format!("WireGuard peer {:?} has no server_id", peer.name))
    })
}

/// The peer that a write stored, if its record is known. The write is made, so
/// only the ID is taken from a record that can't be read.
fn stored_peer(sent: &WireGuardPeer, stored: Option<Value>) -> Result<WireGuardPeer> {
    let id = stored.as_ref().map(|record| serde_json::json!({ "_id": record["_id"] }));
    merged_peer(sent, stored).or_else(|_| merged_peer(sent, id))
}

/// A record may leave out fields that were sent.
fn merged_peer(sent: &WireGuardPeer, stored: Option<Value>) -> Result<WireGuardPeer> {
    let mut record = sent.to_record()?;
    if let (Some(record), Some(Value::Object(stored))) = (record.as_object_mut(), stored) {
        record.extend(stored);
    }
    let mut peer = WireGuardPeer::from_record(record)?;
    if peer.server_id.is_none() {
        peer.server_id.clone_from(&sent.server_id);
    }
    // The controller doesn't store it.
    peer.persistent_keepalive = sent.persistent_keepalive;
    Ok(peer)
}

/// The VPN that a write returned.
fn first_record<T: VpnRecord>(records: Vec<Value>) -> Result<T> {
    T::from_record(written(records)?).map_err(unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_config_has_what_the_client_needs() {
        let mut server =
            WireGuardServer::new("VPN", "10.9.0.1/24").with_dns(vec!["10.9.0.1".to_string()]);
        server.public_key = Some("server-public".to_string());
        let mut peer = WireGuardPeer::new("Phone", "peer-public").with_preshared_key("shared");
        peer.interface_ip = Some("10.9.0.2".to_string());

        assert!(
            VpnService::wireguard_client_config(&server, &peer, "vpn.example.com", None).is_err()
        );
        assert_eq!(
            VpnService::wireguard_client_config(&server, &peer, "2001:db8::1", Some("private"))
                .unwrap(),
            "[Interface]\nPrivateKey = private\nAddress = 10.9.0.2/32\nDNS = 10.9.0.1\n\n\
             [Peer]\nPublicKey = server-public\nPresharedKey = shared\n\
             AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [2001:db8::1]:51820\n\
             PersistentKeepalive = 25\n"
        );
        // The caller's networks and keepalive are used, not a default route.
        let server = server.with_allowed_networks(vec!["192.168.1.0/24".to_string()]);
        peer.persistent_keepalive = None;
        let split =
            VpnService::wireguard_client_config(&server, &peer, "vpn.example.com", Some("private"))
                .unwrap();
        assert!(split.contains("AllowedIPs = 192.168.1.0/24\n"), "{split}");
        assert!(!split.contains("PersistentKeepalive"), "{split}");
        // A new peer's address may only be in its allowed networks.
        let new = WireGuardPeer::new("Phone", "peer-public")
            .with_allowed_ips(vec!["10.9.0.2/32".to_string(), "fd00::2/128".to_string()]);
        let config =
            VpnService::wireguard_client_config(&server, &new, "vpn.example.com", Some("private"))
                .unwrap();
        assert!(config.contains("Address = 10.9.0.2/32, fd00::2/128\n"), "{config}");
        assert!(
            VpnService::wireguard_client_config(&server, &peer, "a\nPostUp = x", Some("private"))
                .is_err()
        );
    }
}
