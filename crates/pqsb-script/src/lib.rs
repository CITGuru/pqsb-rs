//! The public side of a quantum-safe Bitcoin lock (PQSB-segwit): its script, its output and its address.
//!
//! A lock is a P2WSH script that commits to a list of secret scalars by their hashes and to an ordinary key. This
//! crate builds that script from the commitments, reads one back, and gives its output script and address. It takes
//! no secret and links no secret-handling code: a lock's scalars, and the search for its spend, are the `pqsb`
//! crate's, which re-exports everything here.
//!
//! The construction is Espresso Systems' PQSB (<https://github.com/EspressoSystems/PQSB>). This crate is an
//! independent implementation written from their paper, *Practical Quantum Safe Bitcoin — Introspection Signatures:
//! Hash-Based One-Time Signatures for Bitcoin Script*, Espresso Systems, December 2026
//! (<https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf>): the script is the one of its
//! appendix "PQSB-segwit implementation". It is not affiliated with or endorsed by Espresso Systems, and it is
//! experimental and unaudited: not for real funds.
//!
//! Any [`LockLayout`] is checked before it is used ([`LockLayout::validate`]), but only the published layouts have
//! been compared with Espresso's own tool.
//!
//! # Example
//!
//! ```
//! use bitcoin::Network;
//! use pqsb_script::{
//!     Lock, LockLayout, build_lock_address, build_lock_script, read_lock_script,
//! };
//!
//! // One commitment, one unpinned position, and a valid compressed secp256k1 point (the generator).
//! let layout = LockLayout { commitments: 1, pins: 0, lengths: vec![59], tags: None };
//! let key = [
//!     0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
//!     0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
//!     0xf8, 0x17, 0x98,
//! ];
//! let lock = Lock { layout, commitments: vec![[0x11; 20]], key };
//!
//! let script = build_lock_script(&lock)?;
//! assert_eq!(read_lock_script(&script)?, lock);
//! assert!(build_lock_address(Network::Testnet4, &script).starts_with("tb1q"));
//! # Ok::<(), pqsb_script::ScriptError>(())
//! ```

use std::collections::HashSet;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::opcodes::all::{
    OP_2DROP, OP_2DUP, OP_3DUP, OP_ABS, OP_ADD, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CODESEPARATOR, OP_DROP,
    OP_EQUALVERIFY, OP_HASH160, OP_OVER, OP_PICK, OP_RIPEMD160, OP_ROLL, OP_SIZE, OP_SUB,
};
use bitcoin::script::Builder;
use bitcoin::secp256k1::PublicKey;
use bitcoin::{Address, Network, Script};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScriptError {
    #[error("not a quantum-safe lock layout: {0}")]
    Layout(String),
    #[error("not a quantum-safe lock: {0}")]
    Lock(String),
    #[error("not a quantum-safe lock script")]
    NotALock,
}

pub const MAX_SCRIPT_OPERATIONS: usize = 201;
pub const MAX_SCRIPT_BYTES: usize = 10_000;
pub const MAX_STANDARD_LOCK_SCRIPT: usize = 3_600;
const ECDSA_BLOCK_BYTES: usize = 15;
/// Allowed short signature lengths: 28 bytes of DER/r/sighash overhead plus 2..=31 bytes for `s` (32 leaves no cell room).
const SHORT_SIGNATURE_BYTES: std::ops::RangeInclusive<u8> = 30..=59;
const MAX_POSITIONS: usize = MAX_SCRIPT_OPERATIONS / 16;
const MAX_COMMITMENTS: usize = MAX_STANDARD_LOCK_SCRIPT / 21;

/// The most groups a schedule names: `A` to `D`.
const MAX_GROUPS: usize = 4;
/// Operations of a position's four signature checks.
const GATE_OPERATIONS: usize = 11;

/// Shape of a lock. Call [`LockLayout::validate`] to check whether it is spendable and relayed.
///
/// There are two kinds of lock. One with pins ties each of its first `pins` positions to a tag of its own. One with
/// tags ties its positions in groups, a tag for each group: `tags` is set and `pins` is zero. They are different
/// scripts, and so different addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockLayout {
    pub commitments: usize,
    pub pins: usize,
    /// Exact byte length required for each position's short signature, in execution order.
    pub lengths: Vec<u8>,
    /// The groups of a lock with tags; `None` for a lock with pins.
    pub tags: Option<TagGroups>,
}

/// How a lock with tags ties its positions in groups (Espresso's "tags over groups").
///
/// Each group's witness numbers are joined into one number, which takes a further commitment out of the pool: that
/// commitment has to be opened by its tag, the SHA-256 of its opening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagGroups {
    /// The script's events in the order it runs them. `A` to `D` check a group's tag; `l` is a lookup of the group
    /// whose number is on top of the stack; `f` is a lookup in no group. Positions are numbered by their lookups.
    pub schedule: String,
    /// A digit for each group, joining the witness numbers `w` of its positions: `2` is `|w0 − w1|`, `3` is
    /// `w0 + w1 − w2`, `4` is `w0 − w1 + w2`.
    pub joins: String,
}

/// One event of a lock with tags, in the order the script runs them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagEvent {
    /// A group's tag is checked. `above` counts the witness numbers lying over the pool once the group's are fetched.
    Tag { group: usize, above: usize },
    /// A position's commitment is taken and its opening checked. `member` is the position's group and its place in
    /// it, `None` for a lookup in no group. `above` counts the witness numbers still lying over the pool.
    Lookup { position: usize, member: Option<(usize, usize)>, above: usize },
}

/// A schedule and its joins, read: see [`TagGroups::plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagPlan {
    pub events: Vec<TagEvent>,
    /// The positions of each group, in the order their witness numbers are joined.
    pub groups: Vec<Vec<usize>>,
    pub positions: usize,
}

impl TagGroups {
    /// Reads the schedule: its events, each group's positions, and the number of positions. Refuses a schedule whose
    /// groups aren't `A`, `B`, .. in order and each once, one without a join of 2, 3 or 4 for each group, and one
    /// whose lookups and groups don't match.
    pub fn plan(&self) -> Result<TagPlan, ScriptError> {
        let invalid = |why: &str| Err(ScriptError::Layout(why.into()));
        let mut sizes = Vec::with_capacity(self.joins.len());
        for join in self.joins.bytes() {
            match join {
                b'2' => sizes.push(2usize),
                b'3' | b'4' => sizes.push(3),
                _ => return invalid("a join of a group that isn't 2, 3 or 4"),
            }
        }
        if sizes.is_empty() || sizes.len() > MAX_GROUPS {
            return invalid("a lock with tags has one to four groups");
        }

        let mut waiting: Vec<(usize, usize)> = Vec::new();
        let mut events = Vec::with_capacity(self.schedule.len());
        let mut groups: Vec<Vec<usize>> = Vec::with_capacity(sizes.len());
        let mut positions = 0;
        for event in self.schedule.bytes() {
            match event {
                b'A'..=b'D' => {
                    let group = usize::from(event - b'A');
                    let Some(size) = sizes.get(group).filter(|_| group == groups.len()) else {
                        return invalid("the groups of a schedule are A, B, .. in order, each once, with a join each");
                    };
                    waiting.extend((0..*size).map(|member| (group, member)));
                    groups.push(vec![0; *size]);
                    events.push(TagEvent::Tag { group, above: waiting.len() });
                }
                b'l' => {
                    let Some((group, member)) = waiting.pop() else {
                        return invalid("a lookup of the schedule has no group");
                    };
                    if let Some(place) = groups.get_mut(group).and_then(|of| of.get_mut(member)) {
                        *place = positions;
                    }
                    events.push(TagEvent::Lookup {
                        position: positions,
                        member: Some((group, member)),
                        above: waiting.len(),
                    });
                    positions += 1;
                }
                b'f' => {
                    events.push(TagEvent::Lookup { position: positions, member: None, above: waiting.len() });
                    positions += 1;
                }
                _ => return invalid("a schedule holds A to D, l and f"),
            }
        }
        if !waiting.is_empty() {
            return invalid("a group of the schedule has lookups left");
        }
        if groups.len() != sizes.len() {
            return invalid("a join for a group the schedule doesn't have");
        }
        Ok(TagPlan { events, groups, positions })
    }

    fn groups(&self) -> usize {
        self.joins.len()
    }
}

impl TagPlan {
    /// The most witness numbers that lie over the pool when a position's commitment is taken.
    fn most_above(&self) -> usize {
        let above = |event: &TagEvent| match event {
            TagEvent::Tag { .. } => 0,
            TagEvent::Lookup { above, .. } => *above,
        };
        self.events.iter().map(above).max().unwrap_or(0)
    }

    fn operations(&self) -> usize {
        let of = |event: &TagEvent| match event {
            TagEvent::Tag { group, .. } => self.groups.get(*group).map_or(0, Vec::len) + 7,
            TagEvent::Lookup { member: Some(_), .. } => 4,
            TagEvent::Lookup { member: None, .. } => 5,
        };
        self.events.iter().map(of).sum()
    }
}

impl LockLayout {
    /// The lock with pins at the 80-bit level: what a wallet hands out unless asked otherwise.
    pub fn level_80() -> Self {
        Self { commitments: 79, pins: 4, lengths: [&[56][..], &[59; 8]].concat(), tags: None }
    }

    /// The lock with tags at the 80-bit level: about twenty times fewer tries to sign than [`LockLayout::level_80`],
    /// for a spend about 120 vB larger. A different script, and so a different address.
    pub fn tags_level_80() -> Self {
        Self::tags_level(80).unwrap_or_else(Self::level_80)
    }

    /// The lock with tags at one of Espresso's published levels (64, 72, 77, 79, 80, 85, 87, 88, 93, 95), or `None`.
    pub fn tags_level(bits: u8) -> Option<Self> {
        let (first, positions, commitments, schedule, joins) = match bits {
            64 => (58, 8, 113, "AllBlCllllf", "422"),
            72 => (57, 8, 113, "AllBlCllllf", "422"),
            77 => (57, 9, 82, "AllBlClllllf", "424"),
            79 => (56, 8, 113, "AlBllCllllf", "224"),
            80 => (56, 8, 113, "AllBlCllllf", "422"),
            85 => (56, 9, 82, "AllBlClllllf", "424"),
            87 => (55, 8, 113, "AlBllCllllf", "224"),
            88 => (55, 8, 113, "AllBlCllllf", "422"),
            93 => (55, 9, 82, "AllBlClllllf", "424"),
            95 => (54, 8, 113, "AlBllCllllf", "224"),
            _ => return None,
        };
        let mut lengths = vec![59; positions];
        if let Some(strictest) = lengths.first_mut() {
            *strictest = first;
        }
        Some(Self {
            commitments,
            pins: 0,
            lengths,
            tags: Some(TagGroups { schedule: schedule.into(), joins: joins.into() }),
        })
    }

    /// The most arrangements of its openings and tags a spend may leave to someone who holds only that spend. The
    /// signer releases no spend that leaves more: a level's bound is for a spend within this.
    ///
    /// For a lock with pins it is every order of the unpinned positions. For a lock with tags it is the cap Espresso
    /// publishes with the layout, and 1, the strictest, for any other.
    pub fn max_arrangements(&self) -> u64 {
        let Some(tags) = &self.tags else {
            let unpinned = u64::try_from(self.positions().saturating_sub(self.pins)).unwrap_or(u64::MAX);
            return (1..=unpinned).fold(1u64, u64::saturating_mul);
        };
        match (tags.schedule.as_str(), tags.joins.as_str(), self.commitments) {
            ("AlBllCllllf", "224", 113) => 2,
            ("AllBlClllllf", "424", 82) => 4,
            _ => 1,
        }
    }

    pub fn positions(&self) -> usize {
        self.lengths.len()
    }

    /// Script opcode count, saturating at `usize::MAX` for unvalidated oversized layouts.
    pub fn operations(&self) -> usize {
        if let Some(tags) = &self.tags {
            let Ok(plan) = tags.plan() else { return usize::MAX };
            return self
                .positions()
                .saturating_mul(GATE_OPERATIONS)
                .saturating_add(plan.operations())
                .saturating_add(self.unused().div_ceil(2))
                .saturating_add(1);
        }
        let pins = self.pins.saturating_mul(6).saturating_sub(1);
        self.positions()
            .saturating_mul(16)
            .saturating_add(pins)
            .saturating_add(self.unused().div_ceil(2))
            .saturating_add(1)
    }

    /// The tags a spend shows: one for each pinned position, or one for each group.
    fn tags_shown(&self) -> usize {
        self.tags.as_ref().map_or(self.pins, TagGroups::groups)
    }

    fn unused(&self) -> usize {
        self.commitments.saturating_sub(self.positions().saturating_add(self.tags_shown()))
    }

    /// Witness stack items before the lock script.
    pub fn witness_items(&self) -> usize {
        self.positions().saturating_mul(5).saturating_add(self.tags_shown()).saturating_add(1)
    }

    /// Maximum serialized witness size in bytes for a lock script of `script_bytes`.
    pub fn max_witness_bytes(&self, script_bytes: usize) -> usize {
        // A witness number is a place in the pool, and in a lock with tags the numbers lying over the pool besides.
        let above = self.tags.as_ref().and_then(|tags| tags.plan().ok()).map_or(0, |plan| plan.most_above());
        let index = if self.commitments.saturating_add(above) <= 128 { 2 } else { 3 };
        let positions =
            self.lengths.iter().fold(0usize, |sum, length| sum.saturating_add(usize::from(*length) + 1 + 129 + index));
        let script_length = if script_bytes < 0xfd { 1 } else { 3 };
        (1usize + 73 + script_length)
            .saturating_add(positions)
            .saturating_add(self.tags_shown().saturating_mul(33))
            .saturating_add(script_bytes)
    }

    /// Checks consensus, relay, and spendability bounds (pinned layouts need at least `3·pins − 1` commitments).
    pub fn validate(&self) -> Result<(), ScriptError> {
        let invalid = |why: &str| Err(ScriptError::Layout(why.into()));
        if self.lengths.is_empty() {
            return invalid("no positions");
        }
        if self.positions() > MAX_POSITIONS {
            return invalid("more positions than 201 operations allow");
        }
        if self.commitments > MAX_COMMITMENTS {
            return invalid("more commitments than a relayed script holds");
        }
        if let Some(tags) = &self.tags {
            if self.pins != 0 {
                return invalid("pins and tags together: a lock has one or the other");
            }
            if tags.plan()?.positions != self.positions() {
                return invalid("the schedule's lookups aren't the layout's positions");
            }
        }
        if self.pins > self.positions() {
            return invalid("more pins than positions");
        }
        if self.commitments < self.positions() + self.tags_shown() {
            return invalid("fewer commitments than a spend takes");
        }
        if self.pins > 0 && self.commitments < 3 * self.pins - 1 {
            return invalid("fewer commitments than the last pin can reach: no spend exists");
        }
        if self.lengths.iter().any(|d| !SHORT_SIGNATURE_BYTES.contains(d)) {
            return invalid("a short signature length outside 30 to 59 bytes");
        }
        if self.operations() > MAX_SCRIPT_OPERATIONS {
            return invalid("more than 201 operations");
        }
        if self.script_bytes() > MAX_STANDARD_LOCK_SCRIPT {
            return invalid("a script of more than the 3,600 bytes nodes relay");
        }
        Ok(())
    }

    /// Exact byte length of the script [`build_lock_script`] produces, saturating at `usize::MAX`.
    pub fn script_bytes(&self) -> usize {
        if let Some(tags) = &self.tags {
            // The numbers of a lock with tags follow its schedule: the script is built, on commitments of no meaning.
            if self.commitments > MAX_COMMITMENTS || self.positions() > MAX_POSITIONS {
                return usize::MAX;
            }
            let blank = vec![[0u8; 20]; self.commitments];
            return write_tag_script(self, tags, &blank, &[2; 33]).map_or(usize::MAX, |script| script.len());
        }
        let number = |n: usize| match n {
            0..=16 => 1usize,
            17..=127 => 2,
            128..=32_767 => 3,
            _ => 4,
        };
        let pool = self.commitments;
        let mut bytes = pool.saturating_mul(21);
        for position in 1..=self.positions() {
            let twice = pool.saturating_add(position.saturating_mul(2));
            let selection = if position <= self.pins {
                let below = if position > 1 { number(position - 1) + 1 } else { 0 };
                number(twice.saturating_sub(2))
                    + number(twice)
                    + number(twice.saturating_sub(3))
                    + number(twice.saturating_add(1))
                    + 10
                    + below
            } else {
                let depth = pool.saturating_add(position.saturating_mul(3)).saturating_sub(self.pins.saturating_add(3));
                number(depth) + number(depth.saturating_add(1)) + 5
            };
            bytes = bytes.saturating_add(selection);
        }
        let blocks = self.lengths.iter().fold(0usize, |sum, length| sum + 13 + number(usize::from(*length)));
        bytes.saturating_add(self.unused().div_ceil(2)).saturating_add(blocks).saturating_add(35)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lock {
    pub layout: LockLayout,
    /// `HASH160` of each opening, in pool push order.
    pub commitments: Vec<[u8; 20]>,
    pub key: [u8; 33],
}

impl Lock {
    pub fn validate(&self) -> Result<(), ScriptError> {
        self.layout.validate()?;
        self.validate_parts()
    }

    fn validate_parts(&self) -> Result<(), ScriptError> {
        if self.commitments.len() != self.layout.commitments {
            return Err(ScriptError::Lock(format!(
                "a layout of {} commitments was given {}",
                self.layout.commitments,
                self.commitments.len()
            )));
        }
        let mut seen = HashSet::with_capacity(self.commitments.len());
        if !self.commitments.iter().all(|commitment| seen.insert(commitment)) {
            return Err(ScriptError::Lock("a commitment is given twice".into()));
        }
        if !matches!(self.key.first(), Some(2 | 3)) || PublicKey::from_slice(&self.key).is_err() {
            return Err(ScriptError::Lock("the key isn't a compressed point of secp256k1".into()));
        }
        Ok(())
    }
}

pub fn build_lock_script(lock: &Lock) -> Result<Vec<u8>, ScriptError> {
    lock.validate()?;
    write_lock_script(lock)
}

fn write_lock_script(lock: &Lock) -> Result<Vec<u8>, ScriptError> {
    let layout = &lock.layout;
    if let Some(tags) = &layout.tags {
        let script = write_tag_script(layout, tags, &lock.commitments, &lock.key)?;
        if script.len() > MAX_STANDARD_LOCK_SCRIPT {
            return Err(ScriptError::Layout(format!("a lock script of {} bytes isn't relayed", script.len())));
        }
        return Ok(script);
    }
    let depth = |n: usize| i64::try_from(n).map_err(|_| ScriptError::Layout("a stack depth out of range".into()));
    let pool = layout.commitments;
    let mut script = lock.commitments.iter().fold(Builder::new(), Builder::push_slice);

    for position in 1..=layout.positions() {
        if position <= layout.pins {
            script = script
                .push_int(depth(pool + 2 * position - 2)?)
                .push_opcode(OP_PICK)
                .push_opcode(OP_ROLL)
                .push_int(depth(pool + 2 * position)?)
                .push_opcode(OP_PICK)
                .push_opcode(OP_HASH160)
                .push_opcode(OP_EQUALVERIFY)
                .push_int(depth(pool + 2 * position - 3)?)
                .push_opcode(OP_ROLL);
            if position > 1 {
                script = script.push_int(depth(position - 1)?).push_opcode(OP_ADD);
            }
            script = script
                .push_opcode(OP_ROLL)
                .push_int(depth(pool + 2 * position + 1)?)
                .push_opcode(OP_ROLL)
                .push_opcode(OP_RIPEMD160)
                .push_opcode(OP_EQUALVERIFY);
        } else {
            script = script
                .push_int(depth(pool + 3 * position - layout.pins - 3)?)
                .push_opcode(OP_ROLL)
                .push_opcode(OP_ROLL)
                .push_int(depth(pool + 3 * position - layout.pins - 2)?)
                .push_opcode(OP_PICK)
                .push_opcode(OP_HASH160)
                .push_opcode(OP_EQUALVERIFY);
        }
    }
    for _ in 0..layout.unused() / 2 {
        script = script.push_opcode(OP_2DROP);
    }
    if !layout.unused().is_multiple_of(2) {
        script = script.push_opcode(OP_DROP);
    }

    let script = write_gates(script, &layout.lengths).push_slice(lock.key).push_opcode(OP_CHECKSIG).into_bytes();
    if script.len() > MAX_STANDARD_LOCK_SCRIPT {
        return Err(ScriptError::Layout(format!("a lock script of {} bytes isn't relayed", script.len())));
    }
    Ok(script)
}

/// The four signature checks of each position: the same in every kind of lock.
fn write_gates(mut script: Builder, lengths: &[u8]) -> Builder {
    for length in lengths {
        script = script
            .push_opcode(OP_OVER)
            .push_int(3)
            .push_opcode(OP_PICK)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_int(3)
            .push_opcode(OP_PICK)
            .push_opcode(OP_SIZE)
            .push_int(i64::from(*length))
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_OVER)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(OP_CODESEPARATOR)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_opcode(OP_CHECKSIGVERIFY);
    }
    script
}

/// What lies under the pool when the script starts: the witness, apart from the ordinary signature at its bottom.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Under {
    Tag(usize),
    Gate,
    Opening(usize),
    Number(usize),
}

/// The script of a lock with tags. The tags are checked first, each before its group's lookups.
///
/// The witness under the pool, from the bottom: the ordinary signature, a tag for each group, then for each position,
/// the last position first: its short signature, a key, its opening, a key, its number.
fn write_tag_script(
    layout: &LockLayout,
    tags: &TagGroups,
    commitments: &[[u8; 20]],
    key: &[u8; 33],
) -> Result<Vec<u8>, ScriptError> {
    let plan = tags.plan()?;
    let out_of_range = || ScriptError::Layout("a stack depth out of range".into());
    let mut under: Vec<Under> = (0..plan.groups.len()).map(Under::Tag).collect();
    for position in (0..plan.positions).rev() {
        under.extend([Under::Gate, Under::Gate, Under::Opening(position), Under::Gate, Under::Number(position)]);
    }
    // `pool` commitments are left, with `over` witness numbers lying on them.
    let (mut pool, mut over) = (commitments.len(), 0usize);
    let depth = |under: &[Under], pool: usize, over: usize, item: Under| {
        let at = under.iter().position(|other| *other == item).ok_or_else(out_of_range)?;
        i64::try_from(over + pool + under.len() - 1 - at).map_err(|_| out_of_range())
    };
    let taken = |pool: usize| pool.checked_sub(1).ok_or_else(|| ScriptError::Layout("no commitment left".into()));

    let mut script = commitments.iter().fold(Builder::new(), Builder::push_slice);
    for event in &plan.events {
        match *event {
            TagEvent::Tag { group, .. } => {
                for position in plan.groups.get(group).ok_or_else(out_of_range)? {
                    let number = Under::Number(*position);
                    script = script.push_int(depth(&under, pool, over, number)?).push_opcode(OP_ROLL);
                    under.retain(|item| *item != number);
                    over += 1;
                }
                script = match tags.joins.as_bytes().get(group) {
                    Some(b'2') => script.push_opcode(OP_2DUP).push_opcode(OP_SUB).push_opcode(OP_ABS),
                    Some(b'3') => script.push_opcode(OP_3DUP).push_opcode(OP_SUB).push_opcode(OP_ADD),
                    Some(b'4') => script.push_opcode(OP_3DUP).push_opcode(OP_SUB).push_opcode(OP_SUB),
                    _ => return Err(out_of_range()),
                };
                // The joined number takes the tag's commitment, which lies on the group's numbers until it is checked.
                pool = taken(pool)?;
                let tag = Under::Tag(group);
                script = script
                    .push_opcode(OP_ROLL)
                    .push_int(depth(&under, pool, over + 1, tag)?)
                    .push_opcode(OP_ROLL)
                    .push_opcode(OP_RIPEMD160)
                    .push_opcode(OP_EQUALVERIFY);
                under.retain(|item| *item != tag);
            }
            TagEvent::Lookup { position, member, .. } => {
                if member.is_none() {
                    let number = Under::Number(position);
                    script = script.push_int(depth(&under, pool, over, number)?).push_opcode(OP_ROLL);
                    under.retain(|item| *item != number);
                    over += 1;
                }
                // The number on top takes the position's commitment, which lies in its place until it is checked.
                pool = taken(pool)?;
                script = script
                    .push_opcode(OP_ROLL)
                    .push_int(depth(&under, pool, over, Under::Opening(position))?)
                    .push_opcode(OP_PICK)
                    .push_opcode(OP_HASH160)
                    .push_opcode(OP_EQUALVERIFY);
                over = over.checked_sub(1).ok_or_else(out_of_range)?;
            }
        }
    }
    for _ in 0..pool / 2 {
        script = script.push_opcode(OP_2DROP);
    }
    if !pool.is_multiple_of(2) {
        script = script.push_opcode(OP_DROP);
    }
    Ok(write_gates(script, &layout.lengths).push_slice(key).push_opcode(OP_CHECKSIG).into_bytes())
}

/// Parses a lock script and verifies it round-trips byte-for-byte through [`build_lock_script`].
pub fn read_lock_script(script: &[u8]) -> Result<Lock, ScriptError> {
    let not_a_lock = || ScriptError::NotALock;
    if script.len() > MAX_SCRIPT_BYTES {
        return Err(not_a_lock());
    }

    let mut commitments = Vec::new();
    let mut rest = script;
    while let [20, commitment @ ..] = rest {
        let (commitment, after) = commitment.split_at_checked(20).ok_or_else(not_a_lock)?;
        commitments.push(<[u8; 20]>::try_from(commitment).map_err(|_| not_a_lock())?);
        rest = after;
    }

    let (body, tail) = rest.split_at_checked(rest.len().saturating_sub(35)).ok_or_else(not_a_lock)?;
    let [33, key @ .., last] = tail else { return Err(not_a_lock()) };
    if *last != OP_CHECKSIG.to_u8() {
        return Err(not_a_lock());
    }
    let key = <[u8; 33]>::try_from(key).map_err(|_| not_a_lock())?;
    let mut lengths = Vec::new();
    let mut body = body;
    while let Some((before, block)) = body.split_at_checked(body.len().wrapping_sub(ECDSA_BLOCK_BYTES)) {
        match block {
            [first, _, _, _, _, _, size, 1, length, ..] if *first == OP_OVER.to_u8() && *size == OP_SIZE.to_u8() => {
                lengths.push(*length);
                body = before;
            }
            _ => break,
        }
    }
    lengths.reverse();

    let positions = lengths.len();
    let layout = LockLayout { commitments: commitments.len(), pins: 0, lengths, tags: None };
    let mut lock = Lock { layout, commitments, key };
    lock.validate_parts().map_err(|_| not_a_lock())?;
    let rebuilds =
        |lock: &Lock| lock.layout.validate().is_ok() && write_lock_script(lock).is_ok_and(|built| built == script);
    for pins in 0..=positions {
        lock.layout.pins = pins;
        if rebuilds(&lock) {
            return Ok(lock);
        }
    }
    lock.layout.pins = 0;
    lock.layout.tags = read_tag_groups(body);
    if lock.layout.tags.is_some() && rebuilds(&lock) {
        return Ok(lock);
    }
    Err(not_a_lock())
}

/// The schedule and joins that the part of a script between its commitments and its signature checks spells, if it
/// reads as a lock with tags. The caller builds the script again from them: only that says the script is one.
fn read_tag_groups(body: &[u8]) -> Option<TagGroups> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Item {
        Number,
        Op(u8),
    }
    let mut items = Vec::with_capacity(body.len());
    let mut rest = body;
    while let [first, after @ ..] = rest {
        rest = match *first {
            0 | 0x51..=0x60 => {
                items.push(Item::Number);
                after
            }
            length @ 1..=4 => {
                items.push(Item::Number);
                after.get(usize::from(length)..)?
            }
            other => {
                items.push(Item::Op(other));
                after
            }
        };
    }
    let op = |code: bitcoin::Opcode| Item::Op(code.to_u8());
    let (roll, pick, same) = (op(OP_ROLL), op(OP_PICK), op(OP_EQUALVERIFY));
    let checked = [Item::Number, pick, op(OP_HASH160), same];

    let (mut schedule, mut joins) = (String::new(), String::new());
    let mut items = items.as_slice();
    loop {
        if let Some(after) = items.strip_prefix(&[roll]).and_then(|after| after.strip_prefix(&checked)) {
            schedule.push('l');
            items = after;
        } else if let Some(after) =
            items.strip_prefix(&[Item::Number, roll, roll]).and_then(|after| after.strip_prefix(&checked))
        {
            schedule.push('f');
            items = after;
        } else if items.starts_with(&[Item::Number, roll]) {
            let mut fetched = 0;
            while let Some(after) = items.strip_prefix(&[Item::Number, roll]) {
                fetched += 1;
                items = after;
            }
            let [first, sub, last, after @ ..] = items else { return None };
            let join = match (fetched, *first == op(OP_2DUP), *first == op(OP_3DUP), *last) {
                (2, true, _, last) if last == op(OP_ABS) => '2',
                (3, _, true, last) if last == op(OP_ADD) => '3',
                (3, _, true, last) if last == op(OP_SUB) => '4',
                _ => return None,
            };
            if *sub != op(OP_SUB) {
                return None;
            }
            items = after.strip_prefix(&[roll, Item::Number, roll, op(OP_RIPEMD160), same])?;
            schedule.push(char::from(b'A' + u8::try_from(joins.len()).ok().filter(|group| *group < 4)?));
            joins.push(join);
        } else {
            break;
        }
    }
    let drops = items.iter().all(|item| *item == op(OP_2DROP) || *item == op(OP_DROP));
    (drops && !joins.is_empty()).then_some(TagGroups { schedule, joins })
}

pub fn build_lock_output(lock_script: &[u8]) -> Vec<u8> {
    [&[0x00, 0x20][..], &sha256::Hash::hash(lock_script).to_byte_array()].concat()
}

pub fn build_lock_address(network: Network, lock_script: &[u8]) -> String {
    Address::p2wsh(Script::from_bytes(lock_script), network).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout(commitments: usize, pins: usize, lengths: &[u8]) -> LockLayout {
        LockLayout { commitments, pins, lengths: lengths.to_vec(), tags: None }
    }

    #[test]
    fn a_pinned_layout_needs_commitments_for_its_last_pin() {
        for (commitments, pins, positions, valid) in [
            (4, 2, 2, false),
            (5, 2, 2, true),
            (10, 4, 4, false),
            (11, 4, 4, true),
            (16, 6, 6, false),
            (17, 6, 6, true),
            (2, 1, 1, true),
            (1, 1, 1, false),
            (7, 3, 4, false),
            (8, 3, 4, true),
            (1, 0, 1, true),
            (0, 0, 1, false),
        ] {
            let layout = layout(commitments, pins, &vec![59; positions]);
            assert_eq!(layout.validate().is_ok(), valid, "{layout:?}");
        }
    }

    #[test]
    fn counts_of_a_layout_nothing_checked_do_not_overflow() {
        let huge = LockLayout { commitments: usize::MAX, pins: usize::MAX, lengths: vec![59; 4], tags: None };
        assert_eq!(huge.operations(), usize::MAX);
        assert_eq!(huge.witness_items(), usize::MAX);
        assert_eq!(huge.max_witness_bytes(usize::MAX), usize::MAX);
        assert!(huge.validate().is_err());
        assert!(layout(usize::MAX, 0, &[59]).validate().is_err());
        assert!(layout(172, 0, &[59]).validate().is_err());
        assert!(layout(40, 0, &[59; 13]).validate().is_err());
        assert!(
            build_lock_script(&Lock { layout: layout(usize::MAX, 0, &[59]), commitments: vec![], key: [2; 33] })
                .is_err()
        );
    }

    #[test]
    fn operations_count_an_odd_commitment_left_over() {
        assert_eq!(layout(78, 4, &[59; 9]).operations(), 144 + 23 + 33 + 1);
        assert_eq!(layout(79, 4, &[59; 9]).operations(), 144 + 23 + 33 + 1);
        assert_eq!(layout(77, 4, &[59; 9]).operations(), 144 + 23 + 32 + 1);
        assert_eq!(layout(1, 0, &[59]).operations(), 17);
    }

    #[test]
    fn an_index_past_127_takes_another_byte_of_witness() {
        let script = 3_000;
        let small = layout(128, 0, &[58]).max_witness_bytes(script);
        let large = layout(129, 0, &[58]).max_witness_bytes(script);
        assert_eq!(large, small + 1);
        assert_eq!(layout(141, 0, &[58, 58]).max_witness_bytes(script), small + 1 + 58 + 1 + 129 + 3);
    }
}
