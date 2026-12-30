//! Pairing the records of a config with those on the controller.

use std::collections::VecDeque;

use serde::Serialize;

use crate::error::{Result, UnifiError};

use super::compare::IDENTITY_FIELDS;

/// What the controller has for a record of the config.
pub enum Found<T> {
    Missing,
    Unchanged(T),
    Changed { current: T, update: T },
}

/// The closeness of two records: 0 if they are no match. Of what else they have
/// in common, the first counts more than all that follow.
pub fn closeness(is_match: bool, common: &[bool]) -> u8 {
    if !is_match {
        return 0;
    }
    common.iter().fold(1, |closeness, same| 2 * closeness + u8::from(*same))
}

/// Pair the records of a config with those on the controller, one to one.
///
/// `closeness` is 0 for two records that are no match, and higher for a better
/// one, so what identifies a record belongs there. Names need not be unique, so of
/// all ways to pair the records, this takes the one that is best as a whole: with
/// the most pairs, then the most that need no update, then the closest, then the
/// fewest whose update fails, and then the fewest changed fields.
///
/// Fails if the update of a pair does, or if another way is as good but would
/// leave the controller with other records. The second list holds the
/// controller's records that are left over, which `prune` deletes.
pub fn match_records<D, T: Serialize>(
    desired: &[D],
    current: Vec<T>,
    prune: bool,
    closeness: impl Fn(&D, &T) -> u8,
    update: impl Fn(&D, &T) -> Result<Option<T>>,
) -> Result<(Vec<Found<T>>, Vec<T>)> {
    let mut updates = Vec::new();
    let mut pairing = Pairing::new(current.len());
    for desired in desired {
        let mut candidates = Vec::new();
        for (column, current) in current.iter().enumerate() {
            let closeness = closeness(desired, current);
            if closeness > 0 {
                let update = update(desired, current);
                let weight = weight(closeness, current, &update)?;
                candidates.push(Candidate { column, weight, update: updates.len() });
                updates.push(Some(update));
            }
        }
        pairing.add_row(candidates);
    }
    check_unambiguous(&pairing, &current, &updates, prune)?;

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

/// The updates that candidates need, by index.
type Updates<T> = [Option<Result<Option<T>>>];

/// Fail if another pairing is as good and would leave other records.
fn check_unambiguous<T: Serialize>(
    pairing: &Pairing,
    current: &[T],
    updates: &Updates<T>,
    prune: bool,
) -> Result<()> {
    for (row, pair) in pairing.pairs().enumerate() {
        let is_update = |pair: &Candidate| matches!(updates[pair.update], Some(Ok(Some(_))));
        let Some(pair) = pair.filter(is_update) else { continue };
        let other = pairing.without(row);
        if other.total() == pairing.total()
            && outcome(&other, current, updates, prune)?
                != outcome(pairing, current, updates, prune)?
        {
            let record = serde_json::to_value(&current[pair.column])?;
            let mut names = ["name", "description", "key"].iter();
            let name = names.find_map(|field| record.get(field)?.as_str()).unwrap_or_default();
            return Err(UnifiError::InvalidInput(format!(
                "more than one record on the controller has the name {name:?}, and the config \
                 doesn't say which one to change"
            )));
        }
    }
    Ok(())
}

/// The records that a pairing leaves on the controller, without their IDs and
/// those that it creates.
fn outcome<T: Serialize>(
    pairing: &Pairing,
    current: &[T],
    updates: &Updates<T>,
    prune: bool,
) -> Result<Vec<String>> {
    let mut left: Vec<Option<&T>> =
        current.iter().map(|record| (!prune).then_some(record)).collect();
    for pair in pairing.pairs().flatten() {
        let update = updates[pair.update].as_ref().and_then(|update| update.as_ref().ok());
        left[pair.column] = update.and_then(Option::as_ref).or(Some(&current[pair.column]));
    }
    let mut records = Vec::new();
    for record in left.into_iter().flatten() {
        let mut record = serde_json::to_value(record)?;
        if let Some(fields) = record.as_object_mut() {
            fields.retain(|field, _| !IDENTITY_FIELDS.contains(&field.as_str()));
        }
        records.push(record.to_string());
    }
    records.sort_unstable();
    Ok(records)
}

/// How many fields an update of a record changes.
fn changed_fields<T: Serialize>(current: &T, update: &T) -> Result<i64> {
    let (current, update) = (serde_json::to_value(current)?, serde_json::to_value(update)?);
    let fields = update.as_object().into_iter().flatten();
    Ok(fields.map(|(field, value)| i64::from(current.get(field) != Some(value))).sum())
}

/// How good a pair is. The first number counts most.
type Weight = [i64; 5];

fn weight<T: Serialize>(closeness: u8, current: &T, update: &Result<Option<T>>) -> Result<Weight> {
    let changes = match update {
        Ok(Some(update)) => changed_fields(current, update)?,
        _ => 0,
    };
    let same = matches!(update, Ok(None));
    Ok([1, same.into(), closeness.into(), update.is_ok().into(), -changes])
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
    fn new(columns: usize) -> Self {
        Self { candidates: Vec::new(), chosen: Vec::new(), holders: vec![None; columns] }
    }

    fn pairs(&self) -> impl Iterator<Item = Option<Candidate>> {
        self.candidates
            .iter()
            .zip(&self.chosen)
            .map(|(candidates, chosen)| chosen.map(|chosen| candidates[chosen]))
    }

    /// The best pairing in which a row doesn't have the pair that it has here.
    fn without(&self, row: usize) -> Self {
        let mut other = Self::new(self.holders.len());
        for (index, candidates) in self.candidates.iter().enumerate() {
            let mut candidates = candidates.clone();
            if let Some(chosen) = self.chosen[row].filter(|_| index == row) {
                candidates.remove(chosen);
            }
            other.add_row(candidates);
        }
        other
    }

    fn total(&self) -> Weight {
        let rows = 0..self.chosen.len();
        rows.fold([0; 5], |total, row| exchange(total, [0; 5], self.weight(row)))
    }

    /// The weight of the pair that a row has.
    fn weight(&self, row: usize) -> Weight {
        self.chosen[row].map_or([0; 5], |chosen| self.candidates[row][chosen].weight)
    }

    /// Add a row. Others move to another column or give theirs up if that makes
    /// the whole better.
    fn add_row(&mut self, candidates: Vec<Candidate>) {
        let new = self.candidates.len();
        self.candidates.push(candidates);
        self.chosen.push(None);

        // The best way to each column, as in a search for the longest path.
        let mut steps: Vec<Option<Step>> = vec![None; self.holders.len()];
        let mut open = VecDeque::from([(new, [0; 5])]);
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
            let lost = self.holders[column].map_or([0; 5], |holder| self.weight(holder));
            let gain = exchange(step.gain, lost, [0; 5]);
            if best.is_none_or(|(_, best)| best < gain) {
                best = Some((column, gain));
            }
        }
        let Some((column, _)) = best.filter(|(_, gain)| *gain > [0; 5]) else { return };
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
    use super::*;

    #[test]
    fn records_are_paired_one_to_one() {
        let pairs = |desired: &[(&str, u8)], current: &[(&'static str, u8)]| {
            let (found, rest) = match_records(
                desired,
                current.to_vec(),
                false,
                |desired, current| u8::from(desired.0 == current.0),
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
                false,
                |_, _| 1,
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
}
