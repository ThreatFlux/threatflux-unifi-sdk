//! Pairing the records of a config with those on the controller.

use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};

use serde::Serialize;

use crate::error::{Result, UnifiError};

use super::compare::IDENTITY_FIELDS;

/// What the controller has for a record of the config.
pub enum Found<T> {
    Missing,
    Unchanged(T),
    Changed { current: T, update: T },
}

/// How a record on the controller fits one of the config that it may be.
#[derive(Clone, Copy, Default)]
pub struct Fit {
    /// What tells records of one name apart, and whether it is what the config
    /// says, or `None` if the config doesn't say it. The first counts more than
    /// all that follow.
    named: [Option<bool>; NAMED],
    /// Whether it is the better guess if nothing else decides.
    likely: bool,
}

const NAMED: usize = 4;

impl Fit {
    pub fn named<const N: usize>(is_so: [Option<bool>; N]) -> Self {
        let named = std::array::from_fn(|index| is_so.get(index).copied().flatten());
        Self { named, likely: false }
    }

    pub const fn likely(self, likely: bool) -> Self {
        Self { likely, ..self }
    }
}

/// Pair the records of a config with those on the controller, one to one.
///
/// `fit` is `None` for two records that are no match. Names need not be unique, so
/// of all ways to pair the records, this takes the one that is best as a whole:
/// with the most pairs, then the most in which the record is the one that the
/// config names, then the most that need no update, then the most that are likely,
/// then the fewest whose update fails, and then the fewest changed fields.
///
/// Fails if the update of a pair does, or if another way is as good but would
/// leave the controller with other records. The second list holds the
/// controller's records that are left over, of which the sync deletes those that
/// `deletes` picks. `reference` is the ID that other records may refer to a record
/// by, so it matters which of two that are the same has it.
pub fn match_records<D: Serialize, T: Serialize>(
    desired: &[D],
    current: Vec<T>,
    deletes: impl Fn(&T) -> bool,
    reference: impl Fn(&T) -> Option<String>,
    fit: impl Fn(&D, &T) -> Option<Fit>,
    update: impl Fn(&D, &T) -> Result<Option<T>>,
) -> Result<(Vec<Found<T>>, Vec<T>)> {
    let mut updates = Vec::new();
    let mut rows = Vec::new();
    for desired in desired {
        let created = record_hash(None, desired)?;
        let mut candidates = Vec::new();
        for (column, current) in current.iter().enumerate() {
            if let Some(fit) = fit(desired, current) {
                let update = update(desired, current);
                let mut weight = weight(fit, current, &update)?;
                weight[OUTCOME] =
                    outcome(current, reference(current).as_deref(), &update, deletes(current))?
                        - created;
                candidates.push(Candidate { column, weight, update: updates.len() });
                updates.push(Some(update));
            }
        }
        rows.push(candidates);
    }
    let pairing = Pairing::of(rows, current.len());
    // One that fails says why below.
    let fails = |pair: Candidate| matches!(updates[pair.update], Some(Err(_)));
    if !pairing.pairs().flatten().any(fails)
        && let Some(column) = pairing.ambiguous_column()
    {
        return Err(ambiguous(&current[column])?);
    }

    found(&pairing, current, updates)
}

/// What a pairing gives each record of the config, and the controller's records
/// that are left over.
fn found<T>(
    pairing: &Pairing,
    current: Vec<T>,
    mut updates: Vec<Option<Result<Option<T>>>>,
) -> Result<(Vec<Found<T>>, Vec<T>)> {
    let mut current: Vec<Option<T>> = current.into_iter().map(Some).collect();
    let mut found = Vec::new();
    for pair in pairing.pairs() {
        let pair = pair
            .and_then(|pair| Some((current[pair.column].take()?, updates[pair.update].take()?)));
        found.push(match pair {
            None => Found::Missing,
            Some((current, update)) => match update? {
                None => Found::Unchanged(current),
                Some(update) => Found::Changed { current, update },
            },
        });
    }
    Ok((found, current.into_iter().flatten().collect()))
}

/// The error for a record that may or may not be the one that is meant.
fn ambiguous<T: Serialize>(record: &T) -> Result<UnifiError> {
    let record = serde_json::to_value(record)?;
    let mut names = ["name", "description", "key"].iter();
    let name = names.find_map(|field| record.get(field)?.as_str()).unwrap_or_default();
    Ok(UnifiError::InvalidInput(format!(
        "more than one record has the name {name:?}, and the config doesn't say which one on the \
         controller is meant"
    )))
}

/// What a pair changes about the records that are on the controller after the
/// sync, as a number, apart from the new record that it saves. Two pairings lead
/// to the same records if their sums are the same, because each record counts
/// with its hash.
fn outcome<T: Serialize>(
    current: &T,
    reference: Option<&str>,
    update: &Result<Option<T>>,
    is_deleted_without: bool,
) -> Result<i64> {
    let without = if is_deleted_without { 0 } else { record_hash(reference, current)? };
    let kept = match update {
        Ok(Some(update)) => update,
        _ => current,
    };
    Ok(record_hash(reference, kept)? - without)
}

/// A hash of a record, small enough to add up many. Of its IDs, only the one that
/// others may refer to counts.
fn record_hash<T: Serialize>(reference: Option<&str>, record: &T) -> Result<i64> {
    let mut record = serde_json::to_value(record)?;
    if let Some(fields) = record.as_object_mut() {
        fields.retain(|field, _| !IDENTITY_FIELDS.contains(&field.as_str()));
    }
    let mut hasher = DefaultHasher::new();
    (reference, record.to_string()).hash(&mut hasher);
    Ok((hasher.finish() >> 16).cast_signed())
}

/// How many fields an update of a record changes.
fn changed_fields<T: Serialize>(current: &T, update: &T) -> Result<i64> {
    let (current, update) = (serde_json::to_value(current)?, serde_json::to_value(update)?);
    let fields = update.as_object().into_iter().flatten();
    Ok(fields.map(|(field, value)| i64::from(current.get(field) != Some(value))).sum())
}

/// How good a pair is. The first number counts most. The last one is the pair's
/// [`outcome`], which only tells pairs apart that are as good.
type Weight = [i64; NAMED + 6];

const NOTHING: Weight = [0; NAMED + 6];
const OUTCOME: usize = NAMED + 5;

fn weight<T: Serialize>(fit: Fit, current: &T, update: &Result<Option<T>>) -> Result<Weight> {
    let changes = match update {
        Ok(Some(update)) => changed_fields(current, update)?,
        _ => 0,
    };
    let same = matches!(update, Ok(None));
    // A record that needs no update has all that the config says, in whatever
    // spelling.
    let [first, second, third, fourth] =
        fit.named.map(|is_so| i64::from(is_so.is_some_and(|is_so| is_so || same)));
    let (likely, valid) = (fit.likely.into(), update.is_ok().into());
    Ok([1, first, second, third, fourth, same.into(), likely, valid, -changes, 0])
}

/// The weight after one pair is given up for another.
fn exchange(total: Weight, given_up: Weight, taken: Weight) -> Weight {
    std::array::from_fn(|part| total[part] - given_up[part] + taken[part])
}

/// A column that a row may be paired with.
#[derive(Clone, Copy)]
struct Candidate {
    column: usize,
    weight: Weight,
    /// The index of the update that the pair needs.
    update: usize,
}

/// Rows, for the records of the config, and the columns they are paired with, for
/// those on the controller. The sum of the weights is always the highest possible.
struct Pairing {
    candidates: Vec<Vec<Candidate>>,
    /// The candidate that is chosen for each row.
    chosen: Vec<Option<usize>>,
    /// The row that has each column.
    holders: Vec<Option<usize>>,
}

/// A way to free a column: the row that would take it, with which candidate, and
/// what the weight would gain up to there.
#[derive(Clone, Copy)]
struct Step {
    row: usize,
    candidate: usize,
    gain: Weight,
}

impl Pairing {
    fn of(rows: Vec<Vec<Candidate>>, columns: usize) -> Self {
        let mut pairing =
            Self { candidates: Vec::new(), chosen: Vec::new(), holders: vec![None; columns] };
        for candidates in rows {
            pairing.add_row(candidates);
        }
        pairing
    }

    fn pairs(&self) -> impl Iterator<Item = Option<Candidate>> {
        self.candidates
            .iter()
            .zip(&self.chosen)
            .map(|(candidates, chosen)| chosen.map(|chosen| candidates[chosen]))
    }

    /// A column that another pairing, which is as good, leaves with another
    /// outcome.
    fn ambiguous_column(&self) -> Option<usize> {
        // This pairing has the highest sum of outcomes of all that are as good.
        // The outcome is the same for all if the lowest sum is the same.
        let mut rows = self.candidates.clone();
        for candidate in rows.iter_mut().flatten() {
            candidate.weight[OUTCOME] *= -1;
        }
        let lowest = Self::of(rows, self.holders.len());
        let outcomes = |pairing: &Self, sign: i64| -> Vec<Option<i64>> {
            pairing.pairs().map(|pair| Some(pair?.weight[OUTCOME] * sign)).collect()
        };
        let (highest, lowest_outcomes) = (outcomes(self, 1), outcomes(&lowest, -1));
        let sum = |outcomes: &[Option<i64>]| outcomes.iter().flatten().sum::<i64>();
        if sum(&highest) == sum(&lowest_outcomes) {
            return None;
        }
        let row = highest.iter().zip(&lowest_outcomes).position(|(one, other)| one != other)?;
        let pair = self.pairs().nth(row).flatten().or_else(|| lowest.pairs().nth(row).flatten());
        pair.map(|pair| pair.column)
    }

    /// The weight of the pair that a row has.
    fn weight(&self, row: usize) -> Weight {
        self.chosen[row].map_or(NOTHING, |chosen| self.candidates[row][chosen].weight)
    }

    /// Add a row. Others move to another column or give theirs up if that makes
    /// the whole better.
    fn add_row(&mut self, candidates: Vec<Candidate>) {
        let new = self.candidates.len();
        self.candidates.push(candidates);
        self.chosen.push(None);

        // The best way to each column, as in a search for the longest path.
        let mut steps: Vec<Option<Step>> = vec![None; self.holders.len()];
        let mut open = VecDeque::from([(new, NOTHING)]);
        while let Some((row, before)) = open.pop_front() {
            let given_up = self.weight(row);
            for (candidate, to) in self.candidates[row].iter().enumerate() {
                let gain = exchange(before, given_up, to.weight);
                if steps[to.column].is_none_or(|step| step.gain < gain) {
                    steps[to.column] = Some(Step { row, candidate, gain });
                    open.extend(self.holders[to.column].map(|holder| (holder, gain)));
                }
            }
        }

        // The last row on the way takes a free column or leaves the previous one
        // without a pair.
        let mut best = None;
        for (column, step) in steps.iter().enumerate() {
            let Some(step) = step else { continue };
            let lost = self.holders[column].map_or(NOTHING, |holder| self.weight(holder));
            let gain = exchange(step.gain, lost, NOTHING);
            if best.is_none_or(|(_, best)| best < gain) {
                best = Some((column, gain));
            }
        }
        let Some((column, _)) = best.filter(|(_, gain)| *gain > NOTHING) else { return };
        if let Some(holder) = self.holders[column] {
            self.chosen[holder] = None;
        }
        let mut next = Some(column);
        while let Some(step) = next.and_then(|column| steps[column]) {
            let previous = self.chosen[step.row].replace(step.candidate);
            self.holders[self.candidates[step.row][step.candidate].column] = Some(step.row);
            next = previous.map(|previous| self.candidates[step.row][previous].column);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn records_are_paired_one_to_one() {
        let pairs = |desired: &[(&str, u8)], current: &[(&'static str, u8)]| {
            let (found, rest) = match_records(
                desired,
                current.to_vec(),
                |_| false,
                |_| None,
                |desired, current| (desired.0 == current.0).then(Fit::default),
                |desired, current| Ok((desired.1 != current.1).then_some((current.0, desired.1))),
            )
            .unwrap();
            let found: Vec<String> = found
                .into_iter()
                .map(|found| match found {
                    Found::Missing => "missing".to_string(),
                    Found::Unchanged(record) => format!("same {}", record.1),
                    Found::Changed { current, update } => format!("{} to {}", current.1, update.1),
                })
                .collect();
            (found, rest)
        };
        // The same two records in either order are no change.
        let (found, rest) = pairs(&[("a", 1), ("a", 2)], &[("a", 2), ("a", 1)]);
        assert_eq!(found, ["same 1", "same 2"]);
        assert_eq!(rest.len(), 0);
        // A changed record takes the one that no other record matches.
        let (found, rest) = pairs(&[("a", 3), ("a", 1), ("b", 1)], &[("a", 1), ("a", 2), ("c", 1)]);
        assert_eq!(found, ["2 to 3", "same 1", "missing"]);
        assert_eq!(rest, [("c", 1)]);
    }

    #[test]
    fn a_pair_makes_room_for_one_that_has_no_other() {
        // Each row has the records that it matches and those that it can
        // change. It fails for any other.
        let pairs = |rows: &[[&str; 2]], current: &str| {
            let (found, _) = match_records(
                rows,
                current.chars().collect(),
                |_| false,
                |_| None,
                |_, _| Some(Fit::default()),
                |[same, changed], current| {
                    if same.contains(*current) {
                        Ok(None)
                    } else if changed.contains(*current) {
                        Ok(Some('x'))
                    } else {
                        Err(UnifiError::InvalidInput(current.to_string()))
                    }
                },
            )?;
            let record = |found: &Found<char>| match found {
                Found::Missing => '-',
                Found::Unchanged(record) | Found::Changed { current: record, .. } => *record,
            };
            Ok::<String, UnifiError>(found.iter().map(record).collect())
        };
        for current in ["abc", "acb", "bac", "bca", "cab", "cba"] {
            assert_eq!(pairs(&[["abc", ""], ["a", ""], ["b", ""]], current).unwrap(), "cab");
            assert_eq!(pairs(&[["abc", ""], ["ab", ""], ["", "a"]], current).unwrap(), "cba");
            assert_eq!(pairs(&[["ab", ""], ["", "c"], ["a", "b"]], current).unwrap(), "bca");
        }
        for current in ["ab", "ba"] {
            assert_eq!(pairs(&[["", "ab"], ["", "a"]], current).unwrap(), "ba");
            assert_eq!(pairs(&[["a", "b"], ["a", ""]], current).unwrap(), "ba");
            // One that matches isn't changed to make room.
            pairs(&[["a", "b"], ["", "a"]], current).unwrap_err();
        }
        // The row that could only fail is the one that is left over.
        assert_eq!(pairs(&[["", ""], ["", "a"]], "a").unwrap(), "-a");
    }
    /// Random numbers that are the same in each run.
    struct Random(u64);

    impl Random {
        fn below(&mut self, limit: u64) -> u8 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            u8::try_from((self.0 >> 33) % limit).unwrap()
        }
    }

    /// How records of the config compare with those on the controller, each of
    /// which is a number below 4.
    struct Tables {
        fit: [Option<Fit>; 16],
        /// What an update makes of the record, or 4 if it fails.
        updated: [u8; 16],
        is_deleted: [bool; 4],
        have_references: bool,
    }

    /// A record with the ID that others may refer to it by, or 0.
    type Kept = (u64, u8);

    impl Tables {
        fn random(random: &mut Random) -> Self {
            Self {
                fit: std::array::from_fn(|_| match random.below(8) {
                    0 | 1 => None,
                    2 => Some(Fit::named([Some(true)])),
                    3 => Some(Fit::named([Some(false), Some(true)])),
                    4 => Some(Fit::default().likely(true)),
                    _ => Some(Fit::default()),
                }),
                updated: std::array::from_fn(|_| random.below(5)),
                is_deleted: std::array::from_fn(|_| random.below(2) == 0),
                have_references: random.below(2) == 0,
            }
        }

        /// The best sum of the weights, and all that can be on the controller
        /// after a sync that has it. Tries every way to pair the records.
        fn best(&self, desired: &[u8], current: &[Kept]) -> (Weight, HashSet<Vec<Kept>>) {
            let Some((first, others)) = desired.split_first() else {
                let mut kept = current.to_vec();
                kept.retain(|(_, record)| !self.is_deleted[usize::from(*record)]);
                kept.sort_unstable();
                return (NOTHING, HashSet::from([kept]));
            };
            // Nothing is paired with the first one, so it is created.
            let mut ways = vec![(NOTHING, (0, 10 + first), self.best(others, current))];
            for (column, (id, record)) in current.iter().enumerate() {
                let index = usize::from(4 * first + record);
                if let Some(fit) = self.fit[index] {
                    let updated = self.updated[index];
                    let (same, valid) = (updated == *record, updated < 4);
                    let changes = if valid { (updated ^ record).count_ones().into() } else { 0 };
                    let is_so =
                        |is_so: Option<bool>| i64::from(is_so.is_some_and(|is_so| is_so || same));
                    let [one, two, ..] = fit.named.map(is_so);
                    let (same, likely, valid) = (same.into(), fit.likely.into(), valid.into());
                    let weight = [1, one, two, 0, 0, same, likely, valid, -changes, 0];
                    let mut rest = current.to_vec();
                    rest.remove(column);
                    ways.push((weight, (*id, updated), self.best(others, &rest)));
                }
            }
            let mut best = ([-1; NAMED + 6], HashSet::new());
            for (weight, record, (total, outcomes)) in ways {
                let total = exchange(total, NOTHING, weight);
                if total > best.0 {
                    best = (total, HashSet::new());
                }
                if total == best.0 {
                    best.1.extend(outcomes.into_iter().map(|mut outcome| {
                        outcome.push(record);
                        outcome.sort_unstable();
                        outcome
                    }));
                }
            }
            best
        }

        /// What is on the controller after a sync.
        fn sync(&self, desired: &[u8], current: &[Kept]) -> Result<Vec<Kept>> {
            let record =
                |id: u64, number: u8| json!({ "id": id, "one": number & 1, "two": number & 2 });
            let kept = |record: &Value| -> Kept {
                let number = u8::from(record["one"] == 1) + 2 * u8::from(record["two"] == 2);
                (record["id"].as_u64().unwrap(), number)
            };
            let is_deleted = |record: &Value| self.is_deleted[usize::from(kept(record).1)];
            let index = |desired: &u8, record: &Value| usize::from(4 * desired + kept(record).1);
            let (found, mut rest) = match_records(
                desired,
                current.iter().map(|(id, number)| record(*id, *number)).collect(),
                is_deleted,
                |record| self.have_references.then(|| record["id"].to_string()),
                |desired, current| self.fit[index(desired, current)],
                |desired, current| match self.updated[index(desired, current)] {
                    4 => Err(UnifiError::InvalidInput("fails".to_string())),
                    updated => {
                        let (id, number) = kept(current);
                        Ok((updated != number).then(|| record(id, updated)))
                    }
                },
            )?;
            rest.retain(|record| !is_deleted(record));
            let found = found.iter().zip(desired).map(|(found, desired)| match found {
                Found::Missing => (0, 10 + desired),
                Found::Unchanged(record) | Found::Changed { update: record, .. } => kept(record),
            });
            let mut outcome: Vec<Kept> = rest.iter().map(kept).chain(found).collect();
            outcome.sort_unstable();
            Ok(outcome)
        }
    }

    #[test]
    fn a_choice_that_makes_a_difference_is_refused() {
        let mut random = Random(1);
        let mut refused = 0;
        for _ in 0..5_000 {
            let tables = Tables::random(&mut random);
            let [desired, current]: [Vec<u8>; 2] =
                std::array::from_fn(|_| (0..random.below(5)).map(|_| random.below(4)).collect());
            let ids = (1..).map(|id| if tables.have_references { id } else { 0 });
            let current: Vec<Kept> = ids.zip(current).collect();
            let (weight, outcomes) = tables.best(&desired, &current);
            let result = tables.sync(&desired, &current).map_err(|error| error.to_string());
            if weight[0] > weight[7] {
                assert!(result.unwrap_err().contains("fails"));
            } else if outcomes.len() > 1 {
                assert!(result.unwrap_err().contains("is meant"));
                refused += 1;
            } else {
                assert!(outcomes.contains(&result.unwrap()));
            }
        }
        assert!(refused > 200, "{refused}");
    }
}
