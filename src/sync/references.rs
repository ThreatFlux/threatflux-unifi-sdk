//! Finding the records that a config refers to by name or ID.

use std::collections::{HashMap, HashSet};

use crate::error::{Result, UnifiError};
use crate::models::{FirewallGroup, Network};

/// Networks or firewall groups, which other records refer to by name or ID.
pub(super) struct References {
    kind: &'static str,
    /// ID and name of each record. One that a plan only creates has no ID.
    records: Vec<(Option<String>, String)>,
}

impl References {
    pub(super) fn to_networks(networks: &[Network]) -> Self {
        let records = networks.iter().map(|network| (network.id.clone(), network.name.clone()));
        Self { kind: "network", records: records.filter(|(id, _)| id.is_some()).collect() }
    }

    pub(super) fn to_groups(groups: &[FirewallGroup]) -> Self {
        let records = groups.iter().map(|group| (group.id.clone(), group.name.clone()));
        Self { kind: "firewall group", records: records.filter(|(id, _)| id.is_some()).collect() }
    }

    pub(super) fn add(&mut self, records: impl IntoIterator<Item = (Option<String>, String)>) {
        self.records.extend(records);
    }

    /// Leave out records that are about to be deleted.
    pub(super) fn remove<'a>(&mut self, ids: impl Iterator<Item = &'a Option<String>>) {
        let ids: HashSet<_> = ids.collect();
        self.records.retain(|(id, _)| !ids.contains(id));
    }

    pub(super) fn has(&self, id: &str) -> bool {
        self.records.iter().any(|(other, _)| other.as_deref() == Some(id))
    }

    /// The ID for a name or an ID.
    ///
    /// Fails on a name that does not exist, instead of leaving the condition
    /// out, which would make a rule apply to everything, and on one that more
    /// than one record has.
    pub(super) fn id_of(&self, owner: &str, reference: &str) -> Result<String> {
        if self.has(reference) {
            return Ok(reference.to_string());
        }
        let kind = self.kind;
        let mut named = self.records.iter().filter(|(_, name)| name == reference);
        match (named.next(), named.next()) {
            (Some((id, name)), None) => Ok(id.as_ref().unwrap_or(name).clone()),
            (None, _) => Err(UnifiError::InvalidInput(format!(
                "{owner} refers to {kind} {reference:?}, which does not exist or would be deleted"
            ))),
            _ => Err(UnifiError::InvalidInput(format!(
                "{owner} refers to {kind} {reference:?}, but more than one record has that name; \
                 use the ID instead"
            ))),
        }
    }

    /// The IDs for some names or IDs.
    pub(super) fn ids_of<'a>(
        &self,
        owner: &str,
        references: impl Iterator<Item = &'a String>,
    ) -> Result<HashMap<String, String>> {
        references.map(|reference| Ok((reference.clone(), self.id_of(owner, reference)?))).collect()
    }

    /// The name for an ID, or the ID itself if the name would be ambiguous or
    /// the record is unknown.
    pub(super) fn name_of(&self, id: &str) -> String {
        let mut names = self.records.iter().filter(|(other, _)| other.as_deref() == Some(id));
        match names.next() {
            Some((_, name)) if self.id_of("", name).is_ok_and(|found| found == id) => name.clone(),
            _ => id.to_string(),
        }
    }
}
