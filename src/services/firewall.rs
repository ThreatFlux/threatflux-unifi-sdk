//! Firewall management service.

use serde_json::Value;
use tracing::instrument;

use crate::client::UnifiClient;
use crate::error::{Result, UnifiError};
use crate::models::{FirewallGroup, FirewallRule};
use crate::types::FirewallRuleset;

/// End of the error code for a site that has no zones.
const ZONES_NOT_CONFIGURED: &str = "zone-based-firewall-not-configured";

/// The index of current controllers for one of the range that older ones use.
pub(crate) fn current_rule_index(index: i32) -> Option<i32> {
    matches!(index, 2000..=2999 | 4000..=4999).then(|| index * 10)
}

/// Service for managing firewall groups and the legacy firewall rules.
///
/// Legacy rules have no effect on a site with the zone-based firewall, which
/// includes every site from Network 11 on. Listing, creating, changing and
/// reordering them returns [`UnifiError::NotSupported`] there, also where the
/// site still has some from before. Deleting those is allowed.
pub struct FirewallService<'a> {
    client: &'a UnifiClient,
}

impl<'a> FirewallService<'a> {
    /// Create a new firewall service.
    #[must_use]
    pub const fn new(client: &'a UnifiClient) -> Self {
        Self { client }
    }

    /// List all firewall rules.
    #[instrument(skip(self))]
    pub async fn list_rules(&self) -> Result<Vec<FirewallRule>> {
        self.require_legacy_firewall().await?;
        self.client.get("rest/firewallrule").await
    }

    /// Whether the site uses the zone-based firewall instead of these rules.
    ///
    /// Network 9 and 10 can use either; from Network 11 every site is
    /// zone-based. Returns an error if the controller's answers don't settle
    /// it.
    #[instrument(skip(self))]
    pub async fn uses_zone_based_firewall(&self) -> Result<bool> {
        let info: Vec<Value> = self.client.get("stat/sysinfo").await?;
        let version = info.first().and_then(|info| info["version"].as_str()).unwrap_or_default();
        let major = version.split('.').next().and_then(|major| major.parse::<u32>().ok());
        match major {
            Some(major) if major >= 11 => return Ok(true),
            Some(major) if major < 9 => return Ok(false),
            _ => {}
        }

        // A migrated site records the migration. One set up with zones from
        // the start does not, but has zones.
        let migrations = self.v2_or_missing("site-feature-migration").await?;
        if migrations.is_some_and(|value| value.to_string().contains("\"ZONE_BASED_FIREWALL\"")) {
            return Ok(true);
        }
        let unclear = |reason: &str| {
            UnifiError::InvalidResponse(format!(
                "can't tell which firewall the site uses: {reason}"
            ))
        };
        match self.v2_or_missing("firewall/zone").await? {
            Some(Value::Array(zones)) if !zones.is_empty() => Ok(true),
            None | Some(Value::Array(_)) if major.is_some() => Ok(false),
            None | Some(Value::Array(_)) => Err(unclear("the controller's version is unknown")),
            Some(_) => Err(unclear("the zone list is not a list")),
        }
    }

    /// Read a v2 resource, with `None` where the release or site has none.
    async fn v2_or_missing(&self, path: &str) -> Result<Option<Value>> {
        match self.client.get_v2(path).await {
            Ok(value) => Ok(Some(value)),
            Err(UnifiError::NotFound(_)) => Ok(None),
            Err(UnifiError::ApiError { code, .. }) if code.ends_with(ZONES_NOT_CONFIGURED) => {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Fail if the site uses the zone-based firewall.
    pub(crate) async fn require_legacy_firewall(&self) -> Result<()> {
        if self.uses_zone_based_firewall().await? {
            return Err(UnifiError::NotSupported(
                "this site uses the zone-based firewall, where legacy firewall rules have no \
                 effect; manage its firewall policies through the official API instead"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// List firewall rules by ruleset.
    #[instrument(skip(self))]
    pub async fn list_rules_by_ruleset(
        &self,
        ruleset: FirewallRuleset,
    ) -> Result<Vec<FirewallRule>> {
        let rules = self.list_rules().await?;
        Ok(rules.into_iter().filter(|r| r.ruleset == ruleset).collect())
    }

    /// Get a firewall rule by ID.
    #[instrument(skip(self))]
    pub async fn get_rule(&self, id: &str) -> Result<FirewallRule> {
        let rules: Vec<FirewallRule> = self.client.get(&format!("rest/firewallrule/{id}")).await?;
        rules
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::NotFound(format!("Firewall rule {id} not found")))
    }

    /// Create a firewall rule.
    ///
    /// Current controllers number rules from 20000 and 40000 instead of 2000
    /// and 4000. If the controller refuses an index of the old range, the rule
    /// is created with ten times that index, which keeps the order.
    ///
    /// Returns [`UnifiError::NotSupported`] on a site with the zone-based
    /// firewall.
    #[instrument(skip(self, rule))]
    pub async fn create_rule(&self, rule: &FirewallRule) -> Result<FirewallRule> {
        self.require_legacy_firewall().await?;
        self.create_legacy_rule(rule).await
    }

    /// Create a rule on a site that is known to use the legacy firewall.
    pub(crate) async fn create_legacy_rule(&self, rule: &FirewallRule) -> Result<FirewallRule> {
        let mut result = self.client.post("rest/firewallrule", rule).await;
        if let Err(UnifiError::ApiError { message, .. }) = &result
            && message.contains("api.err.FirewallRuleIndexOutOfRange")
            && let Some(rule_index) = current_rule_index(rule.rule_index)
        {
            let rule = FirewallRule { rule_index, ..rule.clone() };
            result = self.client.post("rest/firewallrule", &rule).await;
        }
        let rules: Vec<FirewallRule> = result?;
        rules
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::InvalidResponse("No rule returned".to_string()))
    }

    /// Update a firewall rule.
    #[instrument(skip(self, rule))]
    pub async fn update_rule(&self, id: &str, rule: &FirewallRule) -> Result<FirewallRule> {
        self.require_legacy_firewall().await?;
        self.update_legacy_rule(id, rule).await
    }

    /// Update a rule on a site that is known to use the legacy firewall.
    pub(crate) async fn update_legacy_rule(
        &self,
        id: &str,
        rule: &FirewallRule,
    ) -> Result<FirewallRule> {
        let rules: Vec<FirewallRule> =
            self.client.put(&format!("rest/firewallrule/{id}"), rule).await?;
        rules
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::InvalidResponse("No rule returned".to_string()))
    }

    /// Delete a firewall rule.
    #[instrument(skip(self))]
    pub async fn delete_rule(&self, id: &str) -> Result<()> {
        self.client.delete(&format!("rest/firewallrule/{id}")).await
    }

    /// Reorder firewall rules within a ruleset.
    ///
    /// The rules share out the indexes that they already have, so other rules
    /// of the ruleset keep their place. All of them move in one request.
    #[instrument(skip(self, rule_ids))]
    pub async fn reorder_rules(
        &self,
        ruleset: FirewallRuleset,
        rule_ids: &[String],
    ) -> Result<Vec<FirewallRule>> {
        let mut existing = self.list_rules_by_ruleset(ruleset).await?;
        let mut rules = Vec::with_capacity(rule_ids.len());
        for id in rule_ids {
            let position = existing
                .iter()
                .position(|rule| rule.id.as_ref() == Some(id))
                .ok_or_else(|| UnifiError::NotFound(format!("Firewall rule {id} not found")))?;
            rules.push(existing.swap_remove(position));
        }

        let mut indexes: Vec<i32> = rules.iter().map(|rule| rule.rule_index).collect();
        indexes.sort_unstable();
        for (rule, index) in rules.iter_mut().zip(indexes) {
            rule.rule_index = index;
        }
        let order: Vec<Value> = rules
            .iter()
            .map(|rule| {
                serde_json::json!({ "_id": rule.id, "rule_index": rule.rule_index.to_string() })
            })
            .collect();
        let cmd = serde_json::json!({ "cmd": "reorder", "ruleset": ruleset, "rules": order });
        let _: Value = self.client.command("firewall", &cmd).await?;
        Ok(rules)
    }

    /// Enable or disable a firewall rule.
    #[instrument(skip(self))]
    pub async fn set_rule_enabled(&self, id: &str, enabled: bool) -> Result<FirewallRule> {
        let mut rule = self.get_rule(id).await?;
        rule.enabled = enabled;
        self.update_rule(id, &rule).await
    }

    /// List all firewall groups.
    #[instrument(skip(self))]
    pub async fn list_groups(&self) -> Result<Vec<FirewallGroup>> {
        self.client.get("rest/firewallgroup").await
    }

    /// Get a firewall group by ID.
    #[instrument(skip(self))]
    pub async fn get_group(&self, id: &str) -> Result<FirewallGroup> {
        let groups: Vec<FirewallGroup> =
            self.client.get(&format!("rest/firewallgroup/{id}")).await?;
        groups
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::NotFound(format!("Firewall group {id} not found")))
    }

    /// Get a firewall group by name.
    #[instrument(skip(self))]
    pub async fn get_group_by_name(&self, name: &str) -> Result<Option<FirewallGroup>> {
        let groups = self.list_groups().await?;
        Ok(groups.into_iter().find(|g| g.name == name))
    }

    /// Create a firewall group.
    #[instrument(skip(self, group))]
    pub async fn create_group(&self, group: &FirewallGroup) -> Result<FirewallGroup> {
        let groups: Vec<FirewallGroup> = self.client.post("rest/firewallgroup", group).await?;
        groups
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::InvalidResponse("No group returned".to_string()))
    }

    /// Update a firewall group.
    #[instrument(skip(self, group))]
    pub async fn update_group(&self, id: &str, group: &FirewallGroup) -> Result<FirewallGroup> {
        let groups: Vec<FirewallGroup> =
            self.client.put(&format!("rest/firewallgroup/{id}"), group).await?;
        groups
            .into_iter()
            .next()
            .ok_or_else(|| UnifiError::InvalidResponse("No group returned".to_string()))
    }

    /// Delete a firewall group.
    #[instrument(skip(self))]
    pub async fn delete_group(&self, id: &str) -> Result<()> {
        self.client.delete(&format!("rest/firewallgroup/{id}")).await
    }

    /// Add members to a firewall group.
    #[instrument(skip(self))]
    pub async fn add_group_members(&self, id: &str, members: &[String]) -> Result<FirewallGroup> {
        let mut group = self.get_group(id).await?;
        for member in members {
            if !group.group_members.contains(member) {
                group.group_members.push(member.clone());
            }
        }
        self.update_group(id, &group).await
    }

    /// Remove members from a firewall group.
    #[instrument(skip(self))]
    pub async fn remove_group_members(
        &self,
        id: &str,
        members: &[String],
    ) -> Result<FirewallGroup> {
        let mut group = self.get_group(id).await?;
        group.group_members.retain(|m| !members.contains(m));
        self.update_group(id, &group).await
    }

    /// Create an address group.
    #[instrument(skip(self))]
    pub async fn create_address_group(
        &self,
        name: &str,
        addresses: Vec<String>,
    ) -> Result<FirewallGroup> {
        let group = FirewallGroup::address_group(name, addresses);
        self.create_group(&group).await
    }

    /// Create a port group.
    #[instrument(skip(self))]
    pub async fn create_port_group(&self, name: &str, ports: Vec<String>) -> Result<FirewallGroup> {
        let group = FirewallGroup::port_group(name, ports);
        self.create_group(&group).await
    }

    /// Quick helper: Create a drop rule for a source address.
    #[instrument(skip(self))]
    pub async fn block_ip(
        &self,
        name: &str,
        ip: &str,
        ruleset: FirewallRuleset,
    ) -> Result<FirewallRule> {
        let rule = FirewallRule::drop(name, ruleset).with_src_address(ip).with_logging(true);
        self.create_rule(&rule).await
    }

    /// Quick helper: Create an accept rule for established/related traffic.
    #[instrument(skip(self))]
    pub async fn allow_established(
        &self,
        ruleset: FirewallRuleset,
        index: i32,
    ) -> Result<FirewallRule> {
        let rule = FirewallRule::accept("Allow Established/Related", ruleset)
            .with_index(index)
            .with_state_established_related();
        self.create_rule(&rule).await
    }

    /// Quick helper: Create a drop rule for invalid packets.
    #[instrument(skip(self))]
    pub async fn drop_invalid(&self, ruleset: FirewallRuleset, index: i32) -> Result<FirewallRule> {
        let rule = FirewallRule::drop("Drop Invalid", ruleset)
            .with_index(index)
            .with_state_invalid()
            .with_logging(true);
        self.create_rule(&rule).await
    }
}

#[cfg(test)]
mod tests {
    use super::current_rule_index;

    #[test]
    fn only_old_rule_indexes_are_converted() {
        for (index, current) in [(2000, 20_000), (2999, 29_990), (4000, 40_000), (4999, 49_990)] {
            assert_eq!(current_rule_index(index), Some(current));
        }
        for index in [i32::MIN, -1, 0, 1999, 3000, 3999, 5000, 20_000, i32::MAX] {
            assert_eq!(current_rule_index(index), None, "{index}");
        }
    }
}
