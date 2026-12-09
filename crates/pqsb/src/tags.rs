//! The tags of a lock with tags: which entries' tags a spend shows, and how many arrangements it leaves a forger.
//!
//! Each group of positions joins its witness numbers into one number, and that number takes a further commitment out
//! of the pool, which is opened by its tag alone. The signer has to find, for the openings a search gave, an entry
//! for each group that the joined number points at. Someone who holds one spend holds its openings and its tags: an
//! arrangement is an order of those openings and an aim of those tags that the script accepts.
//!
//! This follows `solve_tags` and `arrangements` of Espresso Systems' `qsb2/p2wsh_tags.py` (MIT), choice for choice,
//! and is held against vectors drawn from it. Entries are counted here as the script sees them, by their place in the
//! pool from the top of the stack: place 0 is the last commitment pushed.

use pqsb_script::{TagEvent, TagGroups, TagPlan};

/// A schedule made ready: for each group, its last lookup, and whether no other tag is checked before it.
pub(crate) struct Shape {
    plan: TagPlan,
    joins: Vec<u8>,
    last: Vec<usize>,
    alone: Vec<bool>,
}

pub(crate) struct Fit {
    /// The entry whose tag each group shows.
    pub(crate) tagged: Vec<usize>,
    /// The witness number of each position.
    pub(crate) numbers: Vec<usize>,
}

fn join(kind: u8, numbers: &[i64]) -> Option<i64> {
    match (kind, numbers) {
        (b'2', [a, b]) => Some((a - b).abs()),
        (b'3', [a, b, c]) => Some(a + b - c),
        (b'4', [a, b, c]) => Some(a - b + c),
        _ => None,
    }
}

fn signed(n: usize) -> Option<i64> {
    i64::try_from(n).ok()
}

impl Shape {
    pub(crate) fn new(tags: &TagGroups) -> Option<Self> {
        let plan = tags.plan().ok()?;
        let (mut last, mut checked) = (vec![0; plan.groups.len()], vec![0; plan.groups.len()]);
        for (at, event) in plan.events.iter().enumerate() {
            match *event {
                TagEvent::Tag { group, .. } => *checked.get_mut(group)? = at,
                TagEvent::Lookup { member: Some((group, _)), .. } => *last.get_mut(group)? = at,
                TagEvent::Lookup { member: None, .. } => {}
            }
        }
        let is_tag = |event: &TagEvent| matches!(event, TagEvent::Tag { .. });
        let alone = checked
            .iter()
            .zip(&last)
            .map(|(from, to)| plan.events.get(from + 1..*to).is_some_and(|between| !between.iter().any(is_tag)))
            .collect();
        Some(Self { plan, joins: tags.joins.clone().into_bytes(), last, alone })
    }

    /// The tags for `entries`, the entry opened at each position: the first that fit, or `None` when no entries
    /// outside the openings do. Entries are indices of the lock's commitments, in the order the script pushes them.
    pub(crate) fn fit(&self, commitments: usize, entries: &[usize]) -> Option<Fit> {
        let place = |entry: &usize| commitments.checked_sub(1)?.checked_sub(*entry);
        let places = entries.iter().map(place).collect::<Option<Vec<_>>>()?;
        let (tagged, numbers) = self.fit_places(commitments, &places)?;
        Some(Fit { tagged: tagged.iter().map(place).collect::<Option<Vec<_>>>()?, numbers })
    }

    /// How many arrangements a spend of `entries` that shows the tags of `tagged` leaves, counted to `cap + 1`.
    pub(crate) fn arrangements(&self, commitments: usize, entries: &[usize], tagged: &[usize], cap: u64) -> u64 {
        let place = |entry: &usize| commitments.checked_sub(1)?.checked_sub(*entry);
        let places = |of: &[usize]| of.iter().map(place).collect::<Option<Vec<_>>>();
        match (places(entries), places(tagged)) {
            (Some(opened), Some(tagged)) => self.arrangements_of_places(commitments, &opened, &tagged, cap),
            _ => u64::MAX,
        }
    }

    fn joined(&self, group: usize, numbers: &[Option<usize>]) -> Option<i64> {
        let of = self.plan.groups.get(group)?;
        let numbers = of.iter().map(|at| signed((*numbers.get(*at)?)?)).collect::<Option<Vec<_>>>()?;
        join(*self.joins.get(group)?, &numbers)
    }

    fn fit_places(&self, commitments: usize, opened: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
        if opened.len() != self.plan.positions {
            return None;
        }
        let mut state = Fitting {
            shape: self,
            opened,
            ranks: vec![None; self.plan.groups.len()],
            numbers: vec![None; self.plan.positions],
            tagged: vec![None; self.plan.groups.len()],
        };
        state.go(0, &(0..commitments).collect::<Vec<_>>()).then_some(())?;
        Some((state.tagged.into_iter().collect::<Option<_>>()?, state.numbers.into_iter().collect::<Option<_>>()?))
    }

    fn arrangements_of_places(&self, commitments: usize, opened: &[usize], tagged: &[usize], cap: u64) -> u64 {
        let mut state = Counting {
            shape: self,
            opened,
            tagged,
            cap,
            found: 0,
            used_openings: vec![false; opened.len()],
            used_tags: vec![false; tagged.len()],
            ranks: vec![None; self.plan.groups.len()],
            numbers: vec![None; self.plan.positions],
        };
        state.go(0, &(0..commitments).collect::<Vec<_>>());
        state.found
    }
}

fn without(pool: &[usize], at: usize) -> Vec<usize> {
    pool.iter().enumerate().filter(|(other, _)| *other != at).map(|(_, place)| *place).collect()
}

struct Fitting<'a> {
    shape: &'a Shape,
    opened: &'a [usize],
    /// For each group whose tag is chosen: where its commitment lay in the pool, and the numbers over the pool then.
    ranks: Vec<Option<(usize, usize)>>,
    numbers: Vec<Option<usize>>,
    tagged: Vec<Option<usize>>,
}

impl Fitting<'_> {
    fn go(&mut self, at: usize, pool: &[usize]) -> bool {
        let Some(event) = self.shape.plan.events.get(at) else { return true };
        match *event {
            TagEvent::Tag { group, above } => {
                let candidates = if self.shape.alone.get(group) == Some(&true) {
                    self.aimed(at, group, above, pool)
                } else {
                    Some(pool.iter().copied().filter(|place| !self.opened.contains(place)).collect())
                };
                for tag in candidates.unwrap_or_default() {
                    let Some(rank) = pool.iter().position(|place| *place == tag) else { continue };
                    if let (Some(kept), Some(chosen)) = (self.ranks.get_mut(group), self.tagged.get_mut(group)) {
                        (*kept, *chosen) = (Some((rank, above)), Some(tag));
                    }
                    if self.go(at + 1, &without(pool, rank)) {
                        return true;
                    }
                }
                false
            }
            TagEvent::Lookup { position, member, above } => {
                let Some(rank) = self.opened.get(position).and_then(|o| pool.iter().position(|place| place == o))
                else {
                    return false;
                };
                let Some(number) = self.numbers.get_mut(position) else { return false };
                *number = Some(rank + above);
                if let Some((group, _)) = member
                    && self.shape.last.get(group) == Some(&at)
                    && !self.points_at_its_tag(group)
                {
                    return false;
                }
                self.go(at + 1, &without(pool, rank))
            }
        }
    }

    fn points_at_its_tag(&self, group: usize) -> bool {
        let Some(Some((rank, above))) = self.ranks.get(group) else { return false };
        match (self.shape.joined(group, &self.numbers), signed(*rank), signed(*above)) {
            (Some(joined), Some(rank), Some(above)) => joined - above == rank,
            _ => false,
        }
    }

    /// The entries a group's joined number can point at, for a group with no other tag checked before its last
    /// lookup. Taking the tag's commitment out of the pool moves the number of each lookup of an entry that lies
    /// deeper: every case of which lookups it moves is tried, and kept if the entry it gives does move those.
    fn aimed(&self, at: usize, group: usize, above: usize, pool: &[usize]) -> Option<Vec<usize>> {
        let members = self.shape.plan.groups.get(group)?.len();
        let (mut ranks, mut entries, mut over) = (vec![0i64; members], vec![0usize; members], vec![0i64; members]);
        let mut left = pool.to_vec();
        for event in self.shape.plan.events.get(at + 1..=*self.shape.last.get(group)?)? {
            let TagEvent::Lookup { position, member, above } = *event else { return None };
            let entry = *self.opened.get(position)?;
            let rank = left.iter().position(|place| *place == entry)?;
            if let Some((_, member)) = member {
                *ranks.get_mut(member)? = signed(rank)?;
                *entries.get_mut(member)? = entry;
                *over.get_mut(member)? = signed(above)?;
            }
            left.remove(rank);
        }
        let mut candidates = Vec::new();
        for moved in 0..1u32 << members {
            let is_moved = |member: usize| moved >> member & 1 == 1;
            let numbers: Vec<i64> =
                (0..members).map(|m| ranks[m] - i64::from(is_moved(m)) + over[m]).collect::<Vec<_>>();
            let Some(aim) = join(*self.shape.joins.get(group)?, &numbers) else { continue };
            let Some(tag) = usize::try_from(aim - signed(above)?).ok().and_then(|rank| pool.get(rank)) else {
                continue;
            };
            if !self.opened.contains(tag) && (0..members).all(|m| (*tag < entries[m]) == is_moved(m)) {
                candidates.push(*tag);
            }
        }
        Some(candidates)
    }
}

struct Counting<'a> {
    shape: &'a Shape,
    opened: &'a [usize],
    tagged: &'a [usize],
    cap: u64,
    found: u64,
    used_openings: Vec<bool>,
    used_tags: Vec<bool>,
    ranks: Vec<Option<(usize, usize)>>,
    numbers: Vec<Option<usize>>,
}

impl Counting<'_> {
    fn go(&mut self, at: usize, pool: &[usize]) {
        if self.found > self.cap {
            return;
        }
        let Some(event) = self.shape.plan.events.get(at) else {
            self.found += 1;
            return;
        };
        match *event {
            TagEvent::Tag { group, above } => {
                for (which, tag) in self.tagged.iter().enumerate() {
                    if self.used_tags.get(which) != Some(&false) {
                        continue;
                    }
                    let Some(rank) = pool.iter().position(|place| place == tag) else { continue };
                    let before = self.ranks.get(group).copied().flatten();
                    self.set_tag(which, group, true, Some((rank, above)));
                    self.go(at + 1, &without(pool, rank));
                    self.set_tag(which, group, false, before);
                }
            }
            TagEvent::Lookup { position, member, above } => {
                for (which, entry) in self.opened.iter().enumerate() {
                    if self.used_openings.get(which) != Some(&false) {
                        continue;
                    }
                    let Some(rank) = pool.iter().position(|place| place == entry) else { continue };
                    let before = self.numbers.get(position).copied().flatten();
                    self.set_number(position, Some(rank + above));
                    let closes = member.is_some_and(|(group, _)| self.shape.last.get(group) == Some(&at));
                    if !closes || member.is_some_and(|(group, _)| self.points_at_its_tag(group)) {
                        self.set_opening(which, true);
                        self.go(at + 1, &without(pool, rank));
                        self.set_opening(which, false);
                    }
                    self.set_number(position, before);
                }
            }
        }
    }

    fn set_tag(&mut self, which: usize, group: usize, used: bool, rank: Option<(usize, usize)>) {
        if let (Some(flag), Some(kept)) = (self.used_tags.get_mut(which), self.ranks.get_mut(group)) {
            (*flag, *kept) = (used, rank);
        }
    }

    fn set_opening(&mut self, which: usize, used: bool) {
        if let Some(flag) = self.used_openings.get_mut(which) {
            *flag = used;
        }
    }

    fn set_number(&mut self, position: usize, number: Option<usize>) {
        if let Some(kept) = self.numbers.get_mut(position) {
            *kept = number;
        }
    }

    fn points_at_its_tag(&self, group: usize) -> bool {
        let Some(Some((rank, above))) = self.ranks.get(group) else { return false };
        match (self.shape.joined(group, &self.numbers), signed(*rank), signed(*above)) {
            (Some(joined), Some(rank), Some(above)) => joined - above == rank,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn list(text: &str) -> Result<Vec<usize>, std::num::ParseIntError> {
        text.split(',').map(str::parse).collect()
    }

    /// 150 random draws of the signer for each of the three published layouts, as `solve_tags` and `arrangements` of
    /// Espresso's `qsb2/p2wsh_tags.py` at 3580b12 answer them (arrangements counted to 7), each of which its model of
    /// the script, `run`, accepts. A line: schedule, joins, commitments, the entry opened at each position, the
    /// entry tagged for each group, each position's witness number, the arrangements; `-` and 0 where no tags fit.
    #[test]
    fn tags_and_arrangements_are_those_of_espressos_model() -> TestResult {
        let (mut fitted, mut refused) = (0, 0);
        for line in include_str!("../tests/fixtures/tags-draws.txt").lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            let [schedule, joins, commitments, opened, tagged, numbers, arrangements] = fields[..] else {
                return Err(format!("a line of {} fields", fields.len()).into());
            };
            let shape = Shape::new(&TagGroups { schedule: schedule.into(), joins: joins.into() }).ok_or("no shape")?;
            let (commitments, opened) = (commitments.parse()?, list(opened)?);
            let fit = shape.fit_places(commitments, &opened);
            if tagged == "-" {
                assert_eq!(fit, None, "{line}");
                refused += 1;
                continue;
            }
            let (tagged, numbers) = (list(tagged)?, list(numbers)?);
            assert_eq!(fit, Some((tagged.clone(), numbers)), "{line}");
            assert_eq!(
                shape.arrangements_of_places(commitments, &opened, &tagged, 6),
                arrangements.parse::<u64>()?,
                "{line}"
            );
            fitted += 1;
        }
        assert_eq!((fitted, refused), (213, 237));
        Ok(())
    }

    #[test]
    fn entries_are_turned_to_places_and_back() -> TestResult {
        let tags = TagGroups { schedule: "AlBllCllllf".into(), joins: "224".into() };
        let shape = Shape::new(&tags).ok_or("no shape")?;
        // The second line of the vectors, its entries counted from the bottom of the pool.
        let flip = |places: &[usize]| places.iter().map(|place| 112 - place).collect::<Vec<_>>();
        let opened = flip(&[38, 10, 3, 77, 75, 103, 40, 82]);
        let fit = shape.fit(113, &opened).ok_or("no tags fit")?;
        assert_eq!(fit.tagged, flip(&[1, 5, 100]));
        assert_eq!(fit.numbers, [38, 10, 3, 75, 72, 96, 35, 74]);
        assert_eq!(shape.arrangements(113, &opened, &fit.tagged, 2), 1);
        assert!(shape.fit(113, &[113, 1, 2, 3, 4, 5, 6, 7]).is_none());
        assert!(shape.fit(113, &[1, 2, 3]).is_none());
        Ok(())
    }
}
