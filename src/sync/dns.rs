//! The DNS section.

use serde_json::{Map, Value, json};

use crate::client::UnifiClient;
use crate::config::DnsConfig;
use crate::error::{Result, UnifiError};
use crate::models::DnsRecord;
use crate::services::DnsService;
use crate::types::{DnsRecordType, OpenEnum};

use super::compare::Desired;
use super::pairing::{Fit, match_records};
use super::rollback::{is_missing, undo_payload};
use super::spelling::is_same_host;
use super::{ResourceKind, RollbackAction, Run, SyncAction, SyncChange, change, list_if_wanted};

/// Whether the value is a host name or an address, and not a text.
pub(super) const fn has_host(record: &DnsRecord) -> bool {
    matches!(
        record.record_type,
        DnsRecordType::A
            | DnsRecordType::Aaaa
            | DnsRecordType::Cname
            | DnsRecordType::Mx
            | DnsRecordType::Ns
            | DnsRecordType::Srv
    )
}

/// How a record on the controller fits one of the config. A name can have several
/// records of one type.
fn dns_fit(desired: &DnsRecord, current: &DnsRecord) -> Option<Fit> {
    // Controllers send 0 for what a record type doesn't have.
    let details = [
        (desired.port, current.port),
        (desired.priority, current.priority),
        (desired.weight, current.weight),
    ]
    .into_iter()
    .filter_map(|(desired, current)| Some(desired? == current.unwrap_or_default()));
    let is_match = desired.key == current.key && desired.record_type == current.record_type;
    let same_value = if has_host(desired) {
        is_same_host(&desired.value, &current.value)
    } else {
        // Every character of a text counts.
        desired.value == current.value
    };
    is_match.then(|| Fit::named([Some(same_value), details.reduce(|all, is_same| all && is_same)]))
}

pub(super) async fn sync_dns(run: &mut Run<'_>) -> Result<()> {
    let Some(dns) = &run.config.dns else {
        return Ok(());
    };
    let existing = DnsService::new(run.client).list().await;
    let existing = list_if_wanted(existing, !dns.records.is_empty())?;
    let models: Vec<_> = dns.records.iter().map(|record| (record, record.to_model())).collect();
    let deletes = run.deletes(|record: &DnsRecord| record.record_type.is_known());
    let (found, mut rest) = match_records(
        &models,
        existing,
        &deletes,
        |_| None,
        |(_, desired), current| dns_fit(desired, current),
        |(config, desired), current| {
            // Without the switch in the config, a disabled record stays so.
            let unmanaged: &[_] = if config.enabled.is_none() { &["enabled"] } else { &[] };
            Desired::new(desired)?.without(unmanaged).update(current)
        },
    )?;
    run.write(&models, found).await?;

    run.take_kept(&mut rest, &deletes);
    run.prune(rest).await?;
    sync_dns_settings(run, dns).await
}

/// The site's DNS settings, or `None` if the controller has none.
pub(super) async fn dns_settings(client: &UnifiClient) -> Result<Option<Value>> {
    match client.get::<Vec<Map<String, Value>>>("rest/setting/dns").await {
        Ok(settings) => Ok(settings.into_iter().next().map(Value::Object)),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// The upstream servers of the site's DNS settings.
pub(super) fn dns_upstream(settings: &Value) -> Vec<String> {
    let servers = settings["upstream_dns"].as_array().into_iter().flatten();
    servers.filter_map(|server| server.as_str().map(str::to_string)).collect()
}

/// Whether the site filters DNS, and at what level.
pub(super) fn dns_filtering(settings: &Value) -> Option<(bool, &str)> {
    let level = settings["filtering_level"].as_str().filter(|level| !level.is_empty());
    Some((settings["filtering_enabled"].as_bool()?, level.unwrap_or("none")))
}

async fn sync_dns_settings(run: &mut Run<'_>, dns: &DnsConfig) -> Result<()> {
    if dns.upstream.is_empty() && dns.filtering.is_none() {
        return Ok(());
    }
    let current = dns_settings(run.client).await?.filter(|settings| settings["_id"].is_string());
    let current = current.ok_or_else(|| {
        UnifiError::NotSupported(
            "this controller has no DNS settings to set upstream servers or filtering in"
                .to_string(),
        )
    })?;

    let mut update = current.clone();
    let mut changed = Vec::new();
    if !dns.upstream.is_empty() && dns_upstream(&current) != dns.upstream {
        changed.push("upstream");
        update["upstream_dns"] = json!(dns.upstream);
        for (position, field) in ["dns1", "dns2", "dns3", "dns4"].into_iter().enumerate() {
            match dns.upstream.get(position) {
                Some(server) => update[field] = server.as_str().into(),
                None if update.get(field).is_some() => update[field] = "".into(),
                None => {}
            }
        }
    }
    if let Some(filtering) = &dns.filtering {
        let level = filtering.level.to_string();
        let current = dns_filtering(&current).unwrap_or((false, "none"));
        if current != (filtering.enabled, level.as_str()) {
            changed.push("filtering");
            update["filtering_enabled"] = filtering.enabled.into();
            update["filtering_level"] = level.into();
        }
    }
    if changed.is_empty() {
        return Ok(());
    }
    let change = SyncChange {
        details: Some(changed.join(", ")),
        ..change(ResourceKind::DnsSettings, SyncAction::Update, "DNS settings".to_string())
    };
    let undo = RollbackAction::Upsert {
        resource: ResourceKind::DnsSettings,
        payload: undo_payload(current, update.clone()),
    };
    let service = DnsService::new(run.client);
    run.make(change, undo, service.update_settings(&update)).await.map(drop)
}
