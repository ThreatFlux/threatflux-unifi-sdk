//! DHCP management service.

use serde_json::Value;
use tracing::instrument;

use crate::client::{UnifiClient, path_segment, written};
use crate::config::convert::{is_same_mac, normal_mac};
use crate::error::{Result, UnifiError};
use crate::models::client::Client;
use crate::models::dhcp::{DhcpLease, DhcpReservation};
use crate::services::ClientService;

/// Service for managing DHCP reservations and leases.
pub struct DhcpService<'a> {
    client: &'a UnifiClient,
}

impl<'a> DhcpService<'a> {
    /// Create a new DHCP service.
    #[must_use]
    pub const fn new(client: &'a UnifiClient) -> Self {
        Self { client }
    }

    /// List all DHCP reservations (fixed IP assignments).
    #[instrument(skip(self))]
    pub async fn list_reservations(&self) -> Result<Vec<DhcpReservation>> {
        let clients = self.reservation_records().await?;
        clients
            .into_iter()
            .map(|client| serde_json::from_value(client).map_err(UnifiError::from))
            .collect()
    }

    /// The records of the clients that have a reservation, with all fields.
    pub(crate) async fn reservation_records(&self) -> Result<Vec<Value>> {
        // The collection holds every known client, most without a fixed IP.
        let mut clients: Vec<Value> = self.client.get("rest/user").await?;
        clients.retain(|client| {
            // One without an address reserves nothing. Any other value than a
            // text is an error once the record is read as a reservation.
            let address = &client["fixed_ip"];
            client["use_fixedip"] == true && !address.is_null() && address != ""
        });
        Ok(clients)
    }

    /// Get reservations for a specific network.
    #[instrument(skip(self))]
    pub async fn list_reservations_by_network(
        &self,
        network_id: &str,
    ) -> Result<Vec<DhcpReservation>> {
        let reservations = self.list_reservations().await?;
        Ok(reservations
            .into_iter()
            .filter(|r| r.network_id.as_deref() == Some(network_id))
            .collect())
    }

    /// Get a reservation by MAC address.
    #[instrument(skip(self))]
    pub async fn get_reservation(&self, mac: &str) -> Result<DhcpReservation> {
        let reservations = self.list_reservations().await?;
        reservations
            .into_iter()
            .find(|r| is_same_mac(&r.mac_address, mac))
            .ok_or_else(|| UnifiError::NotFound(format!("Reservation for {mac} not found")))
    }

    /// Create a DHCP reservation.
    ///
    /// The reservation is part of the client's record, so this updates a
    /// client that the controller already knows and creates one otherwise.
    #[instrument(skip(self, reservation))]
    pub async fn create_reservation(
        &self,
        reservation: &DhcpReservation,
    ) -> Result<DhcpReservation> {
        let clients = ClientService::new(self.client);
        let known = clients.find::<Client>(&reservation.mac_address).await?;
        let id = known.and_then(|client| client.id);
        self.write_reservation(reservation, id.as_deref()).await
    }

    /// Write a reservation to the record of a known client, or to a new one.
    pub(crate) async fn write_reservation(
        &self,
        reservation: &DhcpReservation,
        client_id: Option<&str>,
    ) -> Result<DhcpReservation> {
        let mut payload = serde_json::json!({
            "fixed_ip": reservation.ip_address,
            "use_fixedip": true
        });
        if let Some(name) = &reservation.name {
            payload["name"] = name.as_str().into();
        }
        if let Some(network_id) = &reservation.network_id {
            payload["network_id"] = network_id.as_str().into();
        }

        let result: Vec<DhcpReservation> = if let Some(id) = client_id {
            let path = format!("rest/user/{}", path_segment(id)?);
            self.client.put(&path, &payload).await?
        } else {
            let mac = &reservation.mac_address;
            payload["mac"] = normal_mac(mac).unwrap_or_else(|| mac.to_lowercase()).into();
            self.client.post("rest/user", &payload).await?
        };
        written(result)
    }

    /// Create a simple DHCP reservation.
    #[instrument(skip(self))]
    pub async fn reserve_ip(
        &self,
        mac: &str,
        ip: &str,
        name: Option<&str>,
        network_id: Option<&str>,
    ) -> Result<DhcpReservation> {
        let mut reservation = DhcpReservation::new(mac, ip);
        if let Some(n) = name {
            reservation = reservation.with_name(n);
        }
        if let Some(nid) = network_id {
            reservation = reservation.with_network(nid);
        }
        self.create_reservation(&reservation).await
    }

    /// Change the IP address reserved for a client.
    #[instrument(skip(self))]
    pub async fn update_reservation(&self, mac: &str, ip: &str) -> Result<()> {
        self.update_client(mac, &serde_json::json!({ "fixed_ip": ip, "use_fixedip": true })).await
    }

    /// Delete a DHCP reservation (release fixed IP).
    #[instrument(skip(self))]
    pub async fn delete_reservation(&self, mac: &str) -> Result<()> {
        self.update_client(mac, &serde_json::json!({ "use_fixedip": false })).await
    }

    async fn update_client(&self, mac: &str, fields: &Value) -> Result<()> {
        ClientService::new(self.client).update_fields(mac, fields).await
    }

    /// List active DHCP leases.
    #[instrument(skip(self))]
    pub async fn list_leases(&self) -> Result<Vec<DhcpLease>> {
        // Clients that are still joining have no address yet.
        let clients: Vec<Value> = self.client.get("stat/sta").await?;
        clients
            .into_iter()
            .filter(|client| has_text(client, "ip"))
            .map(|client| serde_json::from_value(client).map_err(UnifiError::from))
            .collect()
    }

    /// Find lease by MAC address.
    #[instrument(skip(self))]
    pub async fn get_lease(&self, mac: &str) -> Result<Option<DhcpLease>> {
        let leases = self.list_leases().await?;
        Ok(leases.into_iter().find(|l| is_same_mac(&l.mac_address, mac)))
    }

    /// Find lease by IP address.
    #[instrument(skip(self))]
    pub async fn get_lease_by_ip(&self, ip: &str) -> Result<Option<DhcpLease>> {
        let leases = self.list_leases().await?;
        Ok(leases.into_iter().find(|l| l.ip_address == ip))
    }
}

fn has_text(record: &Value, field: &str) -> bool {
    record[field].as_str().is_some_and(|text| !text.is_empty())
}
