//! What a prune leaves in place, with the reasons for the report.

use super::clients::is_marked;
use super::records::Record;
use super::{ResourceKind, Run, SyncAction, record_change};

/// Why a network is kept if [`Run::has_unknown_network`] is set.
pub(super) const UNKNOWN_NETWORK: &str =
    "the controller doesn't say which network a client keeps, so it could be this one";

pub(super) const IN_USE: &str = "a client or another record that stays uses it";

const PROTECTED: &str = "the controller marks it as not deletable";

impl Run<'_> {
    /// Take out the records that a prune may not delete, and warn that it
    /// doesn't.
    pub(super) fn take_kept<T: Record>(
        &mut self,
        records: &mut Vec<T>,
        may_delete: impl Fn(&T) -> bool,
    ) -> Vec<T> {
        let kept: Vec<_> = records.extract_if(.., |record| !may_delete(record)).collect();
        for record in &kept {
            self.warn_kept(record, reason_to_keep(record));
        }
        kept
    }

    /// Warn that a prune doesn't delete a record that isn't in the config.
    /// Without the prune option, nobody expects it to.
    pub(super) fn warn_kept<T: Record>(&mut self, record: &T, reason: &str) {
        if self.options.prune {
            let change = record_change(SyncAction::Delete, record);
            let name =
                format!("{:?} {:?}{}", change.resource, change.name, change.details_after_name());
            let warning = format!("{name} not deleted: {reason}");
            self.report.warnings.push(warning);
        }
    }
}

fn reason_to_keep<T: Record>(record: &T) -> &'static str {
    if is_protected(record) {
        PROTECTED
    } else if record.id().is_none() {
        "the controller sent it without an ID"
    } else if record.check_new().is_err() {
        "it couldn't be created again to undo that"
    } else if T::KIND == ResourceKind::Network {
        "sync deletes only LANs"
    } else {
        "a config can't describe it"
    }
}

/// Whether a prune may delete a record. The controller marks those that it
/// needs itself, and an undo could not bring back one that can't be created.
pub(super) fn deletable<T: Record>(record: &T) -> bool {
    record.check_new().is_ok() && !is_protected(record)
}

fn is_protected<T: Record>(record: &T) -> bool {
    let record = serde_json::to_value(record).unwrap_or_default();
    [&record, &record["extra"]].into_iter().any(|fields| is_marked(fields, "attr_no_delete"))
}
