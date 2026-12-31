//! How each kind of record is written, for a sync and for undoing one.

use std::collections::BTreeSet;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::client::UnifiClient;
use crate::config::convert::normal_mac;
use crate::error::{Result, UnifiError};
use crate::models::vpn::VpnRecord;
use crate::models::{
    ClientGroup, DhcpReservation, DnsRecord, FirewallGroup, FirewallRule, Network, PortForward,
    SiteVpn, TrafficRule, WireGuardPeer, WireGuardServer,
};
use crate::services::vpn::peer_server;
use crate::services::{
    ClientService, DhcpService, DnsService, FirewallService, NetworkService, PortForwardService,
    TrafficService, VpnService,
};

use super::dns::has_host;
use super::rollback::write_back;
use super::{ResourceKind, RollbackAction};

/// A record that a sync can create, update and delete.
pub(super) trait Record: Serialize + DeserializeOwned + Send + Sync {
    const KIND: ResourceKind;

    /// The ID that the writes take.
    fn id(&self) -> Option<String>;

    /// The name in a plan.
    fn name(&self) -> String;

    /// What tells this record from others that may have the same name, apart from
    /// its ID. This is printed, so it holds nothing that may be private.
    fn details(&self) -> Option<String> {
        None
    }

    /// Fail if the controller would not take this as a new record.
    fn check_new(&self) -> Result<()> {
        Ok(())
    }

    /// The record as an undo stores it, with the controller's field names.
    fn to_stored(&self) -> Result<Value> {
        Ok(serde_json::to_value(self)?)
    }

    fn from_stored(record: Value) -> Result<Self> {
        Ok(serde_json::from_value(record)?)
    }

    /// Create this record and return its ID.
    fn create(&self, client: &UnifiClient) -> impl Future<Output = Result<Option<String>>> + Send;

    /// Create this record beside those in `older_ids`, which must not be taken
    /// for it. Those that are seen before the creation are added.
    fn create_beside(
        &self,
        client: &UnifiClient,
        _older_ids: &mut BTreeSet<String>,
    ) -> impl Future<Output = Result<Option<String>>> + Send {
        self.create(client)
    }

    /// Create a record again that was stored for an undo and is gone. Returns
    /// its new ID.
    fn recreate(
        client: &UnifiClient,
        payload: &Value,
    ) -> impl Future<Output = Result<Option<String>>> + Send {
        async {
            let mut payload = payload.clone();
            if let Some(fields) = payload.as_object_mut() {
                fields.remove("_id");
            }
            Self::from_stored(payload)?.create(client).await
        }
    }

    fn update(&self, client: &UnifiClient, id: &str) -> impl Future<Output = Result<()>> + Send;

    fn delete(client: &UnifiClient, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// The action that takes the creation of this record back. The records in
    /// `older_ids` were there before, so it must not delete them.
    fn undo_create(&self, id: Option<String>, _older_ids: &BTreeSet<String>) -> RollbackAction {
        let resource = Self::KIND;
        id.map_or_else(
            || RollbackAction::DeleteCreated { resource, payload: json!({ "name": self.name() }) },
            |id| RollbackAction::Delete { resource, id },
        )
    }

    /// Delete a new record that [`Self::undo_create`] describes, whose ID may
    /// be unknown.
    fn delete_created(
        _client: &UnifiClient,
        payload: &Value,
    ) -> impl Future<Output = Result<()>> + Send {
        let error = UnifiError::InvalidResponse(format!(
            "the controller sent no ID for the new {:?} {}, so it can't be deleted",
            Self::KIND,
            payload["name"]
        ));
        async { Err(error) }
    }

    /// Delete this record, as it was listed.
    fn prune(&self, client: &UnifiClient, id: &str) -> impl Future<Output = Result<()>> + Send {
        async { Self::delete(client, id).await }
    }

    /// Write a record back, or create it again if it is gone. Returns the ID
    /// of a record that was created again.
    fn restore(
        client: &UnifiClient,
        payload: &Value,
    ) -> impl Future<Output = Result<Option<String>>> + Send {
        write_back::<Self>(client, payload)
    }
}

/// Implement [`Record`] for a model that has the name of its kind, with the
/// field that names it, the service that writes it and that service's methods.
macro_rules! record {
    (
        $model:ident.$name:ident,
        $service:ident { $create:ident, $update:ident, $delete:ident }
        $($other:item)*
    ) => {
        impl Record for $model {
            const KIND: ResourceKind = ResourceKind::$model;

            fn id(&self) -> Option<String> {
                self.id.clone()
            }

            fn name(&self) -> String {
                self.$name.clone()
            }

            async fn create(&self, client: &UnifiClient) -> Result<Option<String>> {
                Ok($service::new(client).$create(self).await?.id)
            }

            async fn update(&self, client: &UnifiClient, id: &str) -> Result<()> {
                $service::new(client).$update(id, self).await.map(drop)
            }

            async fn delete(client: &UnifiClient, id: &str) -> Result<()> {
                $service::new(client).$delete(id).await
            }

            $($other)*
        }
    };
}

/// Store a VPN as the controller does, whose fields differ from the model's.
macro_rules! vpn_record {
    ($model:ident, $create:ident, $update:ident, $delete:ident $($other:item)*) => {
        record!(
            $model.name,
            VpnService { $create, $update, $delete }

            fn to_stored(&self) -> Result<Value> {
                self.to_record()
            }

            fn from_stored(record: Value) -> Result<Self> {
                Self::from_record(record)
            }

            $($other)*
        );
    };
}

record!(
    Network.name,
    NetworkService { create, update, delete }

    fn details(&self) -> Option<String> {
        let vlan = self.vlan.filter(|_| self.vlan_enabled).map(|vlan| format!("VLAN {vlan}"));
        let details: Vec<_> = vlan.into_iter().chain(self.subnet.clone()).collect();
        (!details.is_empty()).then(|| details.join(", "))
    }
);
record!(FirewallGroup.name, FirewallService { create_group, update_group, delete_group });
record!(
    FirewallRule.name,
    FirewallService { create_legacy_rule, update_legacy_rule, delete_rule }

    fn details(&self) -> Option<String> {
        Some(self.ruleset.to_string())
    }

    /// A sync checks this once for all rules. An undo may come much later.
    async fn restore(client: &UnifiClient, payload: &Value) -> Result<Option<String>> {
        FirewallService::new(client).require_legacy_firewall().await?;
        write_back::<Self>(client, payload).await
    }
);
record!(
    PortForward.name,
    PortForwardService { create, update, delete }

    fn details(&self) -> Option<String> {
        Some(format!("{}/{}", self.dst_port, self.protocol))
    }
);
record!(
    TrafficRule.description,
    TrafficService { create, update, delete }

    fn details(&self) -> Option<String> {
        Some(format!("{} {}", self.action, self.matching_target))
    }
);
vpn_record!(
    WireGuardServer,
    create_wireguard_server,
    update_wireguard_server,
    delete_wireguard_server
);
vpn_record!(
    WireGuardPeer, create_wireguard_peer, update_wireguard_peer, delete_wireguard_peer

    fn details(&self) -> Option<String> {
        self.interface_ip.clone()
    }

    async fn create_beside(
        &self,
        client: &UnifiClient,
        older_ids: &mut BTreeSet<String>,
    ) -> Result<Option<String>> {
        Ok(VpnService::new(client).create_peer_beside(self, older_ids).await?.id)
    }

    /// With the tunnel addresses and routes that it had. An unknown ID is
    /// empty, so that the undo of a creation doesn't take this for the new peer.
    async fn recreate(client: &UnifiClient, payload: &Value) -> Result<Option<String>> {
        let peer = Self::from_record(payload.clone())?;
        VpnService::new(client).recreate_peer(&peer).await.map(Some)
    }

    /// Only from the server it was listed for.
    async fn prune(&self, client: &UnifiClient, id: &str) -> Result<()> {
        VpnService::new(client).delete_peer_of(peer_server(self)?, id).await
    }

    /// With its server, which a list of all peers may leave out.
    fn undo_create(&self, id: Option<String>, older_ids: &BTreeSet<String>) -> RollbackAction {
        let payload = json!({
            "_id": id,
            // An undo also puts the new ID of a peer that it creates again here.
            "older_ids": older_ids,
            "networkId": self.server_id,
            "public_key": self.public_key,
            "name": self.name,
        });
        RollbackAction::DeleteCreated { resource: Self::KIND, payload }
    }

    async fn delete_created(client: &UnifiClient, payload: &Value) -> Result<()> {
        let peer = Self::from_record(payload.clone())?;
        let older: BTreeSet<String> = serde_json::from_value(payload["older_ids"].clone())?;
        match &peer.id {
            Some(id) if older.contains(id) => Err(UnifiError::InvalidResponse(format!(
                "the controller sent the ID of an older WireGuard peer for the new {:?}, so it \
                 can't be deleted",
                peer.name
            ))),
            Some(id) => peer.prune(client, id).await,
            None => VpnService::new(client).delete_created_peer(&peer, &older).await,
        }
    }
);
vpn_record!(
    SiteVpn, create_site_vpn, update_site_vpn, delete_site_vpn

    fn check_new(&self) -> Result<()> {
        Self::check_new(self)
    }
);
record!(
    DnsRecord.key,
    DnsService { create, update, delete }

    /// Only a host may be printed. A text can be a private token.
    fn details(&self) -> Option<String> {
        let host = has_host(self).then(|| format!(" {}", self.value));
        Some(format!("{}{}", self.record_type, host.unwrap_or_default()))
    }
);
record!(ClientGroup.name, ClientService { create_group, update_group, delete_group });

/// A reservation is part of a client's record, so its MAC address is its ID,
/// and creating it also updates it.
impl Record for DhcpReservation {
    const KIND: ResourceKind = ResourceKind::DhcpReservation;

    fn id(&self) -> Option<String> {
        Some(self.name())
    }

    fn name(&self) -> String {
        normal_mac(&self.mac_address).unwrap_or_else(|| self.mac_address.to_lowercase())
    }

    async fn create(&self, client: &UnifiClient) -> Result<Option<String>> {
        Ok(Some(DhcpService::new(client).create_reservation(self).await?.mac_address))
    }

    async fn update(&self, client: &UnifiClient, _id: &str) -> Result<()> {
        self.create(client).await.map(drop)
    }

    async fn delete(client: &UnifiClient, id: &str) -> Result<()> {
        DhcpService::new(client).delete_reservation(id).await
    }

    async fn restore(client: &UnifiClient, payload: &Value) -> Result<Option<String>> {
        if payload["use_fixedip"] == false {
            let mac = payload["mac"].as_str().unwrap_or_default();
            ClientService::new(client).update_fields(mac, payload).await?;
            return Ok(None);
        }
        let reservation: Self = serde_json::from_value(payload.clone())?;
        reservation.create(client).await?;
        Ok(None)
    }
}
