//! Site-to-site VPNs.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::redact::{REDACTED, without_secrets};

use super::{Record, VpnRecord, default_true, set_fields};
use crate::error::{Result, UnifiError};
use crate::types::SiteVpnType;

/// Site-to-site VPN configuration.
#[derive(Clone, Serialize, Deserialize)]
pub struct SiteVpn {
    /// Unique identifier.
    #[serde(rename = "_id", skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,

    /// VPN name.
    pub name: String,

    /// Whether enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// VPN type.
    #[serde(rename = "vpn_type", default)]
    pub vpn_type: SiteVpnType,

    /// Remote host/IP of an `IPsec` VPN.
    ///
    /// The controller's field for `OpenVPN` is not known, so it can't be set
    /// for one, and one that was read has it in `extra`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,

    /// Remote subnets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_subnets: Vec<String>,

    /// Local subnets.
    ///
    /// No controller field is known for them, so a VPN that sets them is
    /// rejected rather than created without the restriction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_subnets: Vec<String>,

    /// Pre-shared key of an `IPsec` VPN. For `OpenVPN` it has the same limit as
    /// `remote_host`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psk: Option<String>,

    /// IKE version (1 or 2).
    ///
    /// It is 2 if the controller's record has none or one that the SDK doesn't
    /// know. Such a record keeps its value unless this field is changed.
    #[serde(default = "default_ike_version")]
    pub ike_version: u8,

    /// Site ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site_id: Option<String>,

    /// Controller fields that have no field here. They are written back
    /// unchanged.
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub extra: Map<String, Value>,
}

const fn default_ike_version() -> u8 {
    2
}

impl SiteVpn {
    /// Refuse a new VPN that would be incomplete. The names of the settings that
    /// an `OpenVPN` record needs are not known.
    pub(crate) fn check_new(&self) -> Result<()> {
        if self.vpn_type == SiteVpnType::OpenVpn {
            return Err(UnifiError::NotSupported(format!(
                "OpenVPN site-to-site VPN {:?} can't be created through the API",
                self.name
            )));
        }
        Ok(())
    }

    /// Create a new `IPsec` site-to-site VPN.
    #[must_use]
    pub fn new(name: impl Into<String>, remote_host: impl Into<String>) -> Self {
        Self {
            id: None,
            name: name.into(),
            enabled: true,
            vpn_type: SiteVpnType::Manual,
            remote_host: Some(remote_host.into()),
            remote_subnets: vec![],
            local_subnets: vec![],
            psk: None,
            ike_version: 2,
            site_id: None,
            extra: Map::new(),
        }
    }

    /// Set remote subnets.
    #[must_use]
    pub fn with_remote_subnets(mut self, subnets: Vec<String>) -> Self {
        self.remote_subnets = subnets;
        self
    }

    /// Set local subnets.
    #[must_use]
    pub fn with_local_subnets(mut self, subnets: Vec<String>) -> Self {
        self.local_subnets = subnets;
        self
    }

    /// Set pre-shared key.
    #[must_use]
    pub fn with_psk(mut self, psk: impl Into<String>) -> Self {
        self.psk = Some(psk.into());
        self
    }
}

impl fmt::Debug for SiteVpn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteVpn")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("enabled", &self.enabled)
            .field("vpn_type", &self.vpn_type)
            .field("remote_host", &self.remote_host)
            .field("remote_subnets", &self.remote_subnets)
            .field("local_subnets", &self.local_subnets)
            .field("psk", &self.psk.as_ref().map(|_| REDACTED))
            .field("ike_version", &self.ike_version)
            .field("site_id", &self.site_id)
            .field("extra", &without_secrets(&self.extra))
            .finish()
    }
}

/// The VPN type in a record, which is empty if there is none.
fn site_vpn_type(record: &Map<String, Value>) -> Result<SiteVpnType> {
    record.get("vpn_type").and_then(Value::as_str).unwrap_or_default().parse()
}

/// The IKE version in a record.
fn ike_version(record: &Map<String, Value>) -> Option<u8> {
    record.get("ipsec_key_exchange")?.as_str()?.strip_prefix("ikev")?.parse().ok()
}

impl VpnRecord for SiteVpn {
    fn to_record(&self) -> Result<Value> {
        if !self.local_subnets.is_empty() {
            return Err(UnifiError::NotSupported(format!(
                "local subnets of site-to-site VPN {:?} can't be set through the API",
                self.name
            )));
        }
        let mut remote_host = self.remote_host.as_ref();
        if self.vpn_type == SiteVpnType::OpenVpn {
            remote_host = remote_host.filter(|host| !host.is_empty());
            if remote_host.is_some() || self.psk.is_some() {
                return Err(UnifiError::NotSupported(format!(
                    "remote host and key of OpenVPN site-to-site VPN {:?} can't be set through \
                     the API",
                    self.name
                )));
            }
        }

        // The type and IKE version stay as stored unless the caller changed
        // them, because the stored values may be missing or unknown.
        let new_type = site_vpn_type(&self.extra)? != self.vpn_type;
        let new_version = ike_version(&self.extra).unwrap_or_else(default_ike_version)
            != self.ike_version
            || (new_type
                && self.vpn_type == SiteVpnType::Manual
                && !self.extra.contains_key("ipsec_key_exchange"));

        let mut record = self.extra.clone();
        set_fields(
            &mut record,
            [
                ("_id", self.id.clone().map(Value::from)),
                ("site_id", self.site_id.clone().map(Value::from)),
                ("name", Some(self.name.as_str().into())),
                ("enabled", Some(self.enabled.into())),
                ("purpose", Some("site-vpn".into())),
                ("vpn_type", new_type.then(|| self.vpn_type.as_str().into())),
                ("ipsec_peer_ip", remote_host.cloned().map(Value::from)),
                ("remote_vpn_subnets", Some(self.remote_subnets.clone().into())),
                ("x_ipsec_pre_shared_key", self.psk.clone().map(Value::from)),
                (
                    "ipsec_key_exchange",
                    new_version.then(|| format!("ikev{}", self.ike_version).into()),
                ),
            ],
        );
        Ok(Value::Object(record))
    }

    fn from_record(record: Value) -> Result<Self> {
        let mut record = Record::new(record)?;
        record.0.remove("purpose");
        let vpn_type = site_vpn_type(&record.0)?;
        // These are IPsec settings, so an OpenVPN record keeps them in `extra`.
        let (remote_host, psk) = if vpn_type == SiteVpnType::OpenVpn {
            (None, None)
        } else {
            (record.text("ipsec_peer_ip"), record.text("x_ipsec_pre_shared_key"))
        };
        Ok(Self {
            id: record.text("_id"),
            name: record.text("name").unwrap_or_default(),
            enabled: record.flag("enabled")?.unwrap_or(true),
            vpn_type,
            remote_host,
            remote_subnets: record.list("remote_vpn_subnets")?,
            local_subnets: Vec::new(),
            psk,
            ike_version: ike_version(&record.0).unwrap_or_else(default_ike_version),
            site_id: record.text("site_id"),
            extra: record.0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::rewrite;
    use super::*;
    use serde_json::json;

    /// A copy of a record with some fields replaced.
    fn with(record: &Value, fields: &Value) -> Value {
        let mut record = record.clone();
        for (field, value) in fields.as_object().unwrap() {
            record[field] = value.clone();
        }
        record
    }

    #[test]
    fn test_site_vpn() {
        let vpn = SiteVpn::new("Office Link", "vpn.office.com")
            .with_remote_subnets(vec!["192.168.100.0/24".to_string()])
            .with_psk("supersecret");

        assert_eq!(vpn.name, "Office Link");
        assert!(vpn.psk.is_some());
        assert_eq!(vpn.ike_version, 2);
        assert!(vpn.enabled);
    }

    #[test]
    fn test_site_vpn_with_local_subnets() {
        let vpn = SiteVpn::new("Branch", "branch.example.com")
            .with_local_subnets(vec!["10.0.0.0/24".to_string()])
            .with_remote_subnets(vec!["10.1.0.0/24".to_string()]);

        assert_eq!(vpn.local_subnets.len(), 1);
        assert_eq!(vpn.remote_subnets.len(), 1);
    }

    #[test]
    fn test_site_vpn_serialization() {
        let vpn = SiteVpn::new("Test VPN", "remote.host");
        let json = serde_json::to_string(&vpn).unwrap();
        assert!(json.contains("Test VPN"));
        assert!(json.contains("remote.host"));
    }

    #[test]
    fn a_missing_or_unknown_type_and_ike_version_stay() {
        let record = |fields: Value| {
            let base = json!({
                "_id": "s2s", "name": "Office", "enabled": true, "purpose": "site-vpn",
                "ipsec_peer_ip": "203.0.113.1", "remote_vpn_subnets": []
            });
            with(&base, &fields)
        };
        for fields in [
            json!({}),
            json!({ "vpn_type": "ipsec-vpn" }),
            json!({ "vpn_type": "", "ipsec_key_exchange": "" }),
            json!({ "vpn_type": "new-type", "ipsec_key_exchange": "auto" }),
            json!({ "vpn_type": "ipsec-vpn", "ipsec_key_exchange": "ikev1" }),
        ] {
            let stored = record(fields);
            let written = rewrite::<SiteVpn>(&stored, |vpn| vpn.enabled = false).unwrap();
            assert_eq!(written, with(&stored, &json!({ "enabled": false })));
        }

        let stored = record(json!({ "vpn_type": "ipsec-vpn" }));
        let written = rewrite::<SiteVpn>(&stored, |vpn| vpn.ike_version = 1).unwrap();
        assert_eq!(written["ipsec_key_exchange"], "ikev1");
        let written =
            rewrite::<SiteVpn>(&record(json!({})), |vpn| vpn.vpn_type = SiteVpnType::Manual)
                .unwrap();
        assert_eq!(written["vpn_type"], "ipsec-vpn");
        assert_eq!(written["ipsec_key_exchange"], "ikev2");
        let new = SiteVpn::new("Office", "203.0.113.1").to_record().unwrap();
        assert_eq!(
            (&new["vpn_type"], &new["ipsec_key_exchange"]),
            (&json!("ipsec-vpn"), &json!("ikev2"))
        );
    }

    #[test]
    fn openvpn_tunnels_take_no_ipsec_settings() {
        let stored = json!({
            "_id": "ovpn", "name": "Branch", "enabled": true, "purpose": "site-vpn",
            "vpn_type": "openvpn-vpn", "remote_vpn_subnets": ["10.2.0.0/24"],
            "ipsec_peer_ip": "", "openvpn_unknown": "kept", "x_openvpn_shared_secret_key": "key"
        });
        let written = rewrite::<SiteVpn>(&stored, |vpn| vpn.enabled = false).unwrap();
        assert_eq!(written, with(&stored, &json!({ "enabled": false })));

        let changes: [fn(&mut SiteVpn); 2] = [
            |vpn| vpn.remote_host = Some("203.0.113.1".to_string()),
            |vpn| vpn.psk = Some("key".to_string()),
        ];
        for change in changes {
            let err = rewrite::<SiteVpn>(&stored, change).unwrap_err();
            assert!(matches!(err, UnifiError::NotSupported(_)), "{err}");
        }
        let mut new = SiteVpn::new("Branch", "203.0.113.1");
        new.vpn_type = SiteVpnType::OpenVpn;
        assert!(matches!(new.to_record().unwrap_err(), UnifiError::NotSupported(_)));
    }
}
