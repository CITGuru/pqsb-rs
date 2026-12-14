//! Finding a lock's spend, and its witness.
//!
//! A lock's script reads `h + 1` digests of the spending transaction, one before each `OP_CODESEPARATOR` and one after
//! the last: position `ℓ` tests an opening against the pair `(z_ℓ, z_{ℓ−1})`. No signature can be computed for a given
//! transaction. The signer changes the transaction, here its locktime and the lock input's sequence number, until
//! every position has an opening that passes, each opening used once, the pins or the tags met, and no more
//! arrangements left to a forger than the layout allows.
//!
//! The paper's bound is proved for a nonce of 256 uniform bits in an `OP_RETURN` output. Varying the locktime and the
//! sequence number instead, as here and in Espresso's measured implementation, is by the paper's own words "outside
//! the model of the proof" (its remark on predictable nonces, marked unverified).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use bitcoin::Script;
use bitcoin::Transaction;
use bitcoin::consensus::encode::serialize;
use bitcoin::opcodes::all::OP_CODESEPARATOR;
use bitcoin::script::Instruction;
use k256::Scalar;
use sha2::block_api::compress256;
use sha2::{Digest, Sha256};
use zeroize::{DefaultIsZeroes, Zeroizing};

use crate::Error;
use crate::bytes::{Number, script_number};
use crate::predicate::{
    Constants, SHORT_SIGNATURE_OVERHEAD, challenge, key_scalars, keys, passes, short_signature, to_number, to_scalar,
};
use crate::secrets::LockSecrets;
use crate::tags::Shape;

/// Timestamp locktime floor (long past, so every tried locktime is immediately final).
const FIRST_LOCKTIME: u32 = 500_000_000;
const LOCKTIMES: u32 = 1 << 29;
/// Bit 31 disables BIP 68 relative locktime; `0xffff_ffff` is excluded so locktime stays active.
const NO_RELATIVE_LOCK: u32 = 1 << 31;
const SEQUENCES: std::ops::Range<u32> = 1..NO_RELATIVE_LOCK - 1;
const BATCH: u32 = 1 << 14;
const SIGHASH_ALL: u32 = 1;
const SHA256_INITIAL: [u32; 8] =
    [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19];

#[derive(Debug, Default)]
pub struct SearchControl {
    cancel: AtomicBool,
    tries: AtomicU64,
}

impl SearchControl {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stops the search: it returns [`Error::Cancelled`] and releases nothing, even a spend found at that moment.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    pub fn tries(&self) -> u64 {
        self.tries.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockSpend {
    pub locktime: u32,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
    /// Distinct opening orderings the script would accept from someone holding only this spend's revealed items.
    pub arrangements: u64,
    pub tries: u64,
    /// How many of the lock's earlier spends were cancelled ([`crate::cancel_spend`]).
    pub cancelled: usize,
}

pub(crate) fn find_spend(
    secrets: &LockSecrets,
    tx: &Transaction,
    input: usize,
    amount: u64,
    control: &SearchControl,
) -> Result<LockSpend, Error> {
    if tx.input.get(input).is_none() {
        return Err(Error::NoSuchInput(input));
    }
    let search = Search::new(secrets)?;
    let workers = std::thread::available_parallelism().map_or(1, usize::from);

    for sequence in SEQUENCES {
        let sequence = NO_RELATIVE_LOCK | sequence;
        let contexts = Contexts::new(secrets.script(), tx, input, amount, sequence, &search.separators)?;
        let next = AtomicU64::new(0);
        let found = AtomicBool::new(false);
        let outcome = std::thread::scope(|scope| {
            let handles: Vec<_> =
                (0..workers).map(|_| scope.spawn(|| search.run(&contexts, &next, &found, control))).collect();
            let mut best: Option<Found> = None;
            for handle in handles {
                if let Ok(Some(hit)) = handle.join() {
                    best = Some(match best {
                        Some(earlier) if earlier.locktime <= hit.locktime => earlier,
                        _ => hit,
                    });
                }
            }
            best
        });
        if control.is_cancelled() {
            return Err(Error::Cancelled);
        }
        if let Some(hit) = outcome {
            return search.finish(&contexts, sequence, &hit, control);
        }
    }
    Err(Error::Exhausted)
}

#[derive(Debug, Clone, Copy, Default)]
struct Choice {
    entry: usize,
    signed: usize,
}

impl DefaultIsZeroes for Choice {}

struct Found {
    locktime: u32,
    choices: Zeroizing<Vec<Choice>>,
    indices: Zeroizing<Vec<usize>>,
    tagged: Zeroizing<Vec<usize>>,
    arrangements: u64,
}

struct Search<'a> {
    secrets: &'a LockSecrets,
    constants: &'a Constants,
    signed: Zeroizing<Vec<Scalar>>,
    separators: Vec<usize>,
    order: Vec<usize>,
    filter: Filter,
    /// The groups of a lock with tags.
    shape: Option<Shape>,
    cap: u64,
}

impl<'a> Search<'a> {
    fn new(secrets: &'a LockSecrets) -> Result<Self, Error> {
        let layout = secrets.layout();
        let constants = secrets.constants();
        let mut signed = Zeroizing::new(Vec::with_capacity(2 * layout.commitments));
        for scalar in secrets.scalars() {
            signed.push(scalar);
            signed.push(-scalar);
        }

        let mut separators = vec![0];
        for instruction in Script::from_bytes(secrets.script()).instruction_indices() {
            let (at, instruction) = instruction.map_err(|_| Error::Layout("the script doesn't parse".into()))?;
            if instruction == Instruction::Op(OP_CODESEPARATOR) {
                separators.push(at + 1);
            }
        }
        if separators.len() != layout.positions() + 1 {
            return Err(Error::Layout("the script's separators aren't its positions".into()));
        }

        let mut order: Vec<usize> = (0..layout.positions()).collect();
        order.sort_by_key(|position| layout.lengths.get(*position).copied().unwrap_or(u8::MAX));
        let strictest = *order.first().ok_or_else(|| Error::Layout("no positions".into()))?;
        let strictest_bytes = layout.lengths.get(strictest).map_or(usize::MAX, |d| usize::from(*d));
        let filter = Filter::new(&signed, &constants.half, strictest_bytes);

        let shape = match &layout.tags {
            Some(tags) => Some(Shape::new(tags).ok_or_else(|| Error::Layout("the schedule doesn't read".into()))?),
            None => None,
        };
        Ok(Self { secrets, constants, signed, separators, order, filter, shape, cap: layout.max_arrangements() })
    }

    fn run(&self, contexts: &Contexts, next: &AtomicU64, found: &AtomicBool, control: &SearchControl) -> Option<Found> {
        let strictest = *self.order.first()?;
        let (before, after) = (contexts.preimage(strictest)?, contexts.preimage(strictest + 1)?);
        loop {
            if found.load(Ordering::Relaxed) || control.is_cancelled() {
                return None;
            }
            let start = next.fetch_add(u64::from(BATCH), Ordering::Relaxed);
            if start >= u64::from(LOCKTIMES) {
                return None;
            }
            let start = u32::try_from(start).ok()?;
            for offset in start..start.saturating_add(BATCH).min(LOCKTIMES) {
                let locktime = FIRST_LOCKTIME + offset;
                let (z1, z0) = (before.digest(locktime), after.digest(locktime));
                if !self.filter.may_pass(&z0, &z1) {
                    continue;
                }
                if let Some(hit) = self.try_locktime(contexts, locktime) {
                    control.tries.fetch_add(u64::from(offset - start) + 1, Ordering::Relaxed);
                    found.store(true, Ordering::Relaxed);
                    return Some(hit);
                }
            }
            control.tries.fetch_add(u64::from(BATCH), Ordering::Relaxed);
        }
    }

    fn try_locktime(&self, contexts: &Contexts, locktime: u32) -> Option<Found> {
        let layout = self.secrets.layout();
        let mut digests: Vec<Option<Scalar>> = vec![None; layout.positions() + 1];
        let mut digest = |context: usize| -> Option<Scalar> {
            let slot = digests.get_mut(context)?;
            if slot.is_none() {
                *slot = Some(to_scalar(&contexts.preimage(context)?.digest(locktime)));
            }
            *slot
        };

        let mut candidates: Zeroizing<Vec<Vec<Choice>>> = Zeroizing::new(vec![Vec::new(); layout.positions()]);
        for position in &self.order {
            let (z1, z0) = (digest(*position)?, digest(*position + 1)?);
            let d = challenge(&z0, &z1);
            let length = usize::from(*layout.lengths.get(*position)?);
            let passing = candidates.get_mut(*position)?;
            for (at, signed) in self.signed.iter().enumerate() {
                if passes(&d, signed, length) && key_scalars(self.constants, &z0, &z1, signed).is_some() {
                    passing.push(Choice { entry: at / 2, signed: at });
                }
            }
            if passing.is_empty() {
                return None;
            }
        }

        let mut choices = Zeroizing::new(Vec::with_capacity(layout.positions()));
        let (indices, tagged, arrangements) = self.choose(&candidates, &mut choices)?;
        Some(Found {
            locktime,
            choices,
            indices: Zeroizing::new(indices),
            tagged: Zeroizing::new(tagged),
            arrangements,
        })
    }

    fn choose(&self, candidates: &[Vec<Choice>], choices: &mut Vec<Choice>) -> Option<(Vec<usize>, Vec<usize>, u64)> {
        let Some(passing) = candidates.get(choices.len()) else {
            let entries: Vec<usize> = choices.iter().map(|c| c.entry).collect();
            let layout = self.secrets.layout();
            let (indices, tagged, arrangements) = match &self.shape {
                Some(shape) => {
                    let fit = shape.fit(layout.commitments, &entries)?;
                    let arrangements = shape.arrangements(layout.commitments, &entries, &fit.tagged, self.cap);
                    (fit.numbers, fit.tagged, arrangements)
                }
                None => {
                    let (indices, tagged) = place(layout.commitments, layout.pins, &entries)?;
                    let arrangements = count_arrangements(layout.commitments, layout.pins, &entries, &tagged);
                    (indices, tagged, arrangements)
                }
            };
            return (arrangements <= self.cap).then_some((indices, tagged, arrangements));
        };
        for candidate in passing {
            if choices.iter().any(|c| c.entry == candidate.entry) {
                continue;
            }
            choices.push(*candidate);
            if let Some(placed) = self.choose(candidates, choices) {
                return Some(placed);
            }
            choices.pop();
        }
        None
    }

    fn finish(
        &self,
        contexts: &Contexts,
        sequence: u32,
        hit: &Found,
        control: &SearchControl,
    ) -> Result<LockSpend, Error> {
        let inconsistent = || Error::Layout("a found spend doesn't hold together".into());
        let layout = self.secrets.layout();
        let digest = |context: usize| {
            contexts
                .preimage(context)
                .map(|preimage| to_scalar(&preimage.digest(hit.locktime)))
                .ok_or_else(inconsistent)
        };

        let mut groups: Zeroizing<Vec<Vec<Vec<u8>>>> = Zeroizing::new(Vec::with_capacity(layout.positions()));
        for (position, choice) in hit.choices.iter().enumerate() {
            let (z1, z0) = (digest(position)?, digest(position + 1)?);
            let length = usize::from(*layout.lengths.get(position).ok_or_else(inconsistent)?);
            let signed = self.signed.get(choice.signed).ok_or_else(inconsistent)?;
            let short =
                short_signature(self.constants, &challenge(&z0, &z1), signed, length).ok_or_else(inconsistent)?;
            let (a, b) = keys(self.constants, &z0, &z1, signed).ok_or_else(inconsistent)?;
            let opening = self.secrets.opening(choice.entry).ok_or_else(inconsistent)?.to_vec();
            let index = script_number(*hit.indices.get(position).ok_or_else(inconsistent)?);
            let mut group = Vec::with_capacity(6);
            if position < layout.pins {
                let tagged = *hit.tagged.get(position).ok_or_else(inconsistent)?;
                group.push(self.secrets.tag(tagged).ok_or_else(inconsistent)?.to_vec());
            }
            group.extend([short, a.to_vec(), opening, b.to_vec(), index]);
            groups.push(group);
        }

        // The ordinary signature first, then in a lock with tags the tag of each group, then the positions' items, the
        // last position's first: the script takes the first position's from the top of the stack.
        let last_digest = contexts
            .preimage(layout.positions())
            .map(|preimage| preimage.digest(hit.locktime))
            .ok_or_else(inconsistent)?;
        let mut witness = vec![self.secrets.sign(&last_digest)?];
        if self.shape.is_some() {
            for tagged in hit.tagged.iter() {
                witness.push(self.secrets.tag(*tagged).ok_or_else(inconsistent)?.to_vec());
            }
        }
        witness.extend(std::mem::take(&mut *groups).into_iter().rev().flatten());
        witness.push(self.secrets.script().to_vec());

        Ok(LockSpend {
            locktime: hit.locktime,
            sequence,
            witness,
            arrangements: hit.arrangements,
            tries: control.tries(),
            cancelled: 0,
        })
    }
}

/// What the difference of two digests must look like for any signed scalar to pass a position: ranges of its first
/// eight bytes. It never refuses a pair that passes, and for a short signature of 57 bytes or fewer it refuses all but
/// a sliver of those that don't, at the cost of a subtraction and a lookup. The ranges follow the scalars, so they are
/// wiped when dropped.
///
/// A signed scalar `k` passes when `t = 2(z0 − z1) + k`, folded, has a set length, and so when `|t| < 2^(8b − 1)` for a
/// second number of `b` bytes. Then `z0 − z1` is `−k/2 + t/2` for an even `t` and `−k/2 + (q + 1)/2 + (t − 1)/2` for an
/// odd one: within `2^(8b − 2)` of one of two centres. The filter keeps, around the first eight bytes of each centre,
/// that distance in those bytes' units and four more: one for rounding, one for the wrap at the order (within 2^129 of
/// 2^256), one for digests at or past the order being reduced, and one for the borrow from the bytes below, which
/// the difference of the first eight bytes of each digest doesn't see.
struct Filter {
    ranges: Zeroizing<Vec<(u64, u64)>>,
    coarse: Zeroizing<Vec<u64>>,
}

impl Filter {
    const SLACK: u64 = 4;

    fn new(signed: &[Scalar], half: &Scalar, length: usize) -> Self {
        let everything = || Self::of(vec![(0, u64::MAX)]);
        let Some(bytes) = length.checked_sub(SHORT_SIGNATURE_OVERHEAD).filter(|b| (1..=31).contains(b)) else {
            return everything();
        };
        // 2^(8b − 2), in units of 2^192, rounded up.
        let reach = (8 * bytes - 2).checked_sub(192).map_or(1, |shift| 1u64 << shift) + Self::SLACK;

        let mut ranges = Zeroizing::new(Vec::with_capacity(4 * signed.len()));
        for k in signed {
            let even = -*k * half;
            for centre in [even, even + half] {
                let centre = first_eight_bytes(&Zeroizing::new(to_number(&centre)));
                let (low, high) = (centre.wrapping_sub(reach), centre.wrapping_add(reach));
                if low <= high {
                    ranges.push((low, high));
                } else {
                    ranges.push((0, high));
                    ranges.push((low, u64::MAX));
                }
            }
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
        for (low, high) in ranges.iter().copied() {
            match merged.last_mut() {
                Some(last) if low <= last.1.saturating_add(1) => last.1 = last.1.max(high),
                _ => merged.push((low, high)),
            }
        }
        Self::of(merged)
    }

    fn of(ranges: Vec<(u64, u64)>) -> Self {
        let mut coarse = Zeroizing::new(vec![0u64; 1 << 10]);
        for (low, high) in &ranges {
            for bucket in (low >> 48)..=(high >> 48) {
                if let Some(word) = usize::try_from(bucket >> 6).ok().and_then(|at| coarse.get_mut(at)) {
                    *word |= 1 << (bucket & 63);
                }
            }
        }
        Self { ranges: Zeroizing::new(ranges), coarse }
    }

    fn may_pass(&self, z0: &Number, z1: &Number) -> bool {
        let difference = first_eight_bytes(z0).wrapping_sub(first_eight_bytes(z1));
        let bucket = difference >> 48;
        let coarse = usize::try_from(bucket >> 6).ok().and_then(|at| self.coarse.get(at));
        if coarse.is_none_or(|word| word & (1 << (bucket & 63)) == 0) {
            return false;
        }
        let after = self.ranges.partition_point(|(low, _)| *low <= difference);
        after.checked_sub(1).and_then(|at| self.ranges.get(at)).is_some_and(|(_, high)| difference <= *high)
    }
}

fn first_eight_bytes(n: &Number) -> u64 {
    n.first_chunk::<8>().map_or(0, |bytes| u64::from_be_bytes(*bytes))
}

fn place(commitments: usize, pins: usize, entries: &[usize]) -> Option<(Vec<usize>, Vec<usize>)> {
    let mut pool: Vec<usize> = (0..commitments).rev().collect();
    let (mut indices, mut tagged) = (Vec::with_capacity(entries.len()), Vec::with_capacity(pins));
    for (position, entry) in entries.iter().enumerate() {
        let at = pool.iter().position(|e| e == entry)?;
        pool.remove(at);
        indices.push(at);
        if position < pins {
            let below = at + position;
            let neighbour = *pool.get(below)?;
            if entries.contains(&neighbour) {
                return None;
            }
            pool.remove(below);
            tagged.push(neighbour);
        }
    }
    Some((indices, tagged))
}

fn count_arrangements(commitments: usize, pins: usize, opened: &[usize], tagged: &[usize]) -> u64 {
    fn fill(
        pool: &mut Vec<usize>,
        position: usize,
        pins: usize,
        opened: &[usize],
        used: &mut Vec<usize>,
        tagged: &[usize],
    ) -> u64 {
        if position == pins {
            return 1;
        }
        let mut ways = 0;
        for entry in opened {
            if used.contains(entry) {
                continue;
            }
            let Some(at) = pool.iter().position(|e| e == entry) else { continue };
            pool.remove(at);
            let below = at + position;
            if let Some(neighbour) = pool.get(below).copied().filter(|n| tagged.contains(n)) {
                pool.remove(below);
                used.push(*entry);
                ways += fill(pool, position + 1, pins, opened, used, tagged);
                used.pop();
                pool.insert(below, neighbour);
            }
            pool.insert(at, *entry);
        }
        ways
    }
    let mut pool: Vec<usize> = (0..commitments).rev().collect();
    let free = u64::try_from(opened.len().saturating_sub(pins)).unwrap_or(u64::MAX);
    fill(&mut pool, 0, pins.min(opened.len()), opened, &mut Vec::new(), tagged).saturating_mul((1..=free).product())
}

struct Contexts {
    preimages: Vec<Preimage>,
}

impl Contexts {
    fn new(
        script: &[u8],
        tx: &Transaction,
        input: usize,
        amount: u64,
        sequence: u32,
        separators: &[usize],
    ) -> Result<Self, Error> {
        let spent = tx.input.get(input).ok_or(Error::NoSuchInput(input))?;
        let double = |bytes: &[u8]| Sha256::digest(Sha256::digest(bytes));
        let outpoints: Vec<u8> = tx.input.iter().flat_map(|i| serialize(&i.previous_output)).collect();
        let sequences: Vec<u8> = tx
            .input
            .iter()
            .enumerate()
            .flat_map(|(at, i)| if at == input { sequence } else { i.sequence.0 }.to_le_bytes())
            .collect();
        let outputs: Vec<u8> = tx.output.iter().flat_map(serialize).collect();

        let mut preimages = Vec::with_capacity(separators.len());
        for start in separators {
            let code = script.get(*start..).ok_or_else(|| Error::Layout("a separator past the script".into()))?;
            let mut before_locktime = Vec::with_capacity(160 + code.len());
            before_locktime.extend_from_slice(&tx.version.0.to_le_bytes());
            before_locktime.extend_from_slice(&double(&outpoints));
            before_locktime.extend_from_slice(&double(&sequences));
            before_locktime.extend_from_slice(&serialize(&spent.previous_output));
            before_locktime.extend_from_slice(&serialize(&bitcoin::VarInt(code.len() as u64)));
            before_locktime.extend_from_slice(code);
            before_locktime.extend_from_slice(&amount.to_le_bytes());
            before_locktime.extend_from_slice(&sequence.to_le_bytes());
            before_locktime.extend_from_slice(&double(&outputs));
            let preimage = Preimage::new(&before_locktime);
            preimages.push(preimage.ok_or_else(|| Error::Layout("a preimage too long to hash".into()))?);
        }
        Ok(Self { preimages })
    }

    fn preimage(&self, context: usize) -> Option<&Preimage> {
        self.preimages.get(context)
    }
}

/// BIP 143 preimage hashed up to its locktime, ready to patch 4 locktime bytes and finish SHA-256d.
struct Preimage {
    state: [u32; 8],
    last: [[u8; 64]; 2],
    two: bool,
    locktime_at: usize,
}

impl Preimage {
    fn new(before_locktime: &[u8]) -> Option<Self> {
        let mut state = SHA256_INITIAL;
        let mut whole = before_locktime.chunks_exact(64);
        for block in &mut whole {
            compress256(&mut state, &[<[u8; 64]>::try_from(block).ok()?]);
        }
        let rest = whole.remainder();
        let locktime_at = rest.len();
        let mut buffer = [0u8; 128];
        buffer.get_mut(..locktime_at)?.copy_from_slice(rest);
        buffer.get_mut(locktime_at + 4..locktime_at + 8)?.copy_from_slice(&SIGHASH_ALL.to_le_bytes());
        *buffer.get_mut(locktime_at + 8)? = 0x80;
        let two = locktime_at + 8 + 1 + 8 > 64;
        let end = if two { 128 } else { 64 };
        let bits = u64::try_from(before_locktime.len()).ok()?.checked_add(8)?.checked_mul(8)?;
        buffer.get_mut(end - 8..end)?.copy_from_slice(&bits.to_be_bytes());
        let (first, second) = buffer.split_at(64);
        Some(Self { state, last: [first.try_into().ok()?, second.try_into().ok()?], two, locktime_at })
    }

    fn digest(&self, locktime: u32) -> Number {
        let mut last = self.last;
        for (at, byte) in (self.locktime_at..).zip(locktime.to_le_bytes()) {
            if let Some(place) = last.get_mut(at / 64).and_then(|block| block.get_mut(at % 64)) {
                *place = byte;
            }
        }
        let mut state = self.state;
        match &last {
            [first, _] if !self.two => compress256(&mut state, std::slice::from_ref(first)),
            both => compress256(&mut state, both),
        }

        let mut block = [0u8; 64];
        write_state(&state, &mut block);
        if let Some(end) = block.get_mut(32) {
            *end = 0x80;
        }
        if let Some(length) = block.last_chunk_mut::<8>() {
            *length = 256u64.to_be_bytes();
        }
        let mut state = SHA256_INITIAL;
        compress256(&mut state, &[block]);
        let mut digest = [0u8; 32];
        write_state(&state, &mut digest);
        digest
    }
}

fn write_state(state: &[u32; 8], out: &mut [u8]) {
    for (to, word) in out.chunks_exact_mut(4).zip(state) {
        to.copy_from_slice(&word.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};
    use pqsb_script::{LockLayout, build_lock_output};

    use super::*;
    use crate::bytes::{ORDER, add, number, power_of_two, subtract};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn positions_take_commitments_by_their_place_in_the_pool() {
        assert_eq!(place(5, 0, &[4, 3, 0]), Some((vec![0, 0, 2], vec![])));
        assert_eq!(place(5, 0, &[0, 4]), Some((vec![4, 0], vec![])));
        assert_eq!(place(5, 0, &[2, 2]), None);
    }

    #[test]
    fn a_pin_takes_the_commitment_below() {
        assert_eq!(place(6, 1, &[3, 5]), Some((vec![2, 0], vec![2])));
        assert_eq!(place(6, 2, &[5, 3]), Some((vec![0, 0], vec![4, 1])));
        assert_eq!(place(6, 1, &[0, 5]), None);
        assert_eq!(place(6, 1, &[3, 2]), None);
    }

    #[test]
    fn a_layout_with_fewer_commitments_than_its_last_pin_reaches_has_no_placement() {
        for first in 0..4 {
            for second in (0..4).filter(|entry| *entry != first) {
                assert_eq!(place(4, 2, &[first, second]), None);
            }
        }
        let placements = (0..5)
            .flat_map(|first| (0..5).map(move |second| (first, second)))
            .filter(|(first, second)| first != second && place(5, 2, &[*first, *second]).is_some())
            .count();
        assert_eq!(placements, 4);
    }

    #[test]
    fn the_released_order_is_always_an_arrangement() {
        let entries = [40, 12, 70, 30, 55, 20, 33, 61, 8];
        let (_, tagged) = place(79, 4, &entries).unwrap_or_default();
        assert_eq!(tagged.len(), 4);
        let arrangements = count_arrangements(79, 4, &entries, &tagged);
        assert!(arrangements >= 120);
        assert_eq!(arrangements % 120, 0);
        assert_eq!(count_arrangements(79, 0, &entries, &[]), 362_880);
    }

    #[test]
    fn an_order_whose_pins_miss_the_tags_is_not_an_arrangement() {
        let entries = [10, 20];
        let (_, tagged) = place(30, 2, &entries).unwrap_or_default();
        assert_eq!(tagged, [9, 18]);
        assert_eq!(count_arrangements(30, 2, &entries, &tagged), 1);
    }

    #[test]
    fn the_sequence_number_is_never_final() {
        assert_eq!(NO_RELATIVE_LOCK | SEQUENCES.start, 0x8000_0001);
        assert_eq!(NO_RELATIVE_LOCK | (SEQUENCES.end - 1), 0xffff_fffe);
        assert!(!SEQUENCES.contains(&0x7fff_ffff));
    }

    #[test]
    fn a_preimage_hashed_ahead_gives_sha256_twice() -> TestResult {
        for length in (0..200).chain([1_000, 2_114, 2_115]) {
            let before: Vec<u8> = (0..length).map(|n| (n * 7 + 3) as u8).collect();
            let preimage = Preimage::new(&before).ok_or("no preimage")?;
            for locktime in [0u32, 1, FIRST_LOCKTIME, 0x0102_0304, u32::MAX] {
                let whole = [&before[..], &locktime.to_le_bytes(), &SIGHASH_ALL.to_le_bytes()].concat();
                let expected: Number = Sha256::digest(Sha256::digest(&whole)).into();
                assert_eq!(preimage.digest(locktime), expected, "{length} bytes before the locktime");
            }
        }
        Ok(())
    }

    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self) -> Number {
            self.0 += 1;
            Sha256::digest(self.0.to_le_bytes()).into()
        }
    }

    fn digests_of(z: &Scalar) -> Vec<Number> {
        let reduced = to_number(z);
        [Some(reduced), add(&reduced, &ORDER)].into_iter().flatten().collect()
    }

    #[test]
    fn the_filter_never_refuses_a_pair_that_passes() -> TestResult {
        let constants = Constants::new().ok_or("no constants")?;
        let mut numbers = Numbers(0);
        for length in 55..=59usize {
            let bytes = length - SHORT_SIGNATURE_OVERHEAD;
            let mut signed: Vec<Scalar> = (0..24).map(|_| to_scalar(&numbers.next())).collect();
            signed.extend([
                Scalar::ONE,
                Scalar::from(2u64),
                -Scalar::ONE,
                constants.half,
                constants.half + Scalar::ONE,
            ]);
            signed.extend(signed.clone().iter().map(|k| -*k));
            let filter = Filter::new(&signed, &constants.half, length);
            let exact = |z0: &Number, z1: &Number| {
                let d = challenge(&to_scalar(z0), &to_scalar(z1));
                signed.iter().any(|k| passes(&d, k, length))
            };

            let lowest = power_of_two(8 * bytes - 9);
            let highest = subtract(&power_of_two(8 * bytes - 1), &number(1)).ok_or("highest")?;
            let mut seconds = vec![
                (lowest, true),
                (add(&lowest, &number(1)).ok_or("sum")?, true),
                (highest, true),
                (subtract(&highest, &number(1)).ok_or("difference")?, true),
                (subtract(&lowest, &number(1)).ok_or("difference")?, false),
                (add(&highest, &number(1)).ok_or("sum")?, false),
            ];
            for _ in 0..12 {
                let mut u = numbers.next();
                u[..32 - bytes].fill(0);
                u[32 - bytes] = (u[32 - bytes] & 0x7f) | 0x01;
                seconds.push((u, true));
            }

            let mut checked = 0;
            for k in &signed {
                for (u, in_range) in &seconds {
                    for t in [to_scalar(u), -to_scalar(u)] {
                        let difference = (t - *k) * constants.half;
                        let mut firsts: Vec<Scalar> = vec![
                            Scalar::ZERO,
                            Scalar::ONE,
                            Scalar::from(5u64),
                            -Scalar::ONE,
                            -difference,
                            Scalar::ONE - difference,
                            to_scalar(&[0xff; 32]),
                            to_scalar(&numbers.next()),
                            to_scalar(&numbers.next()),
                        ];
                        let mut ones = numbers.next();
                        ones[8..].fill(0xff);
                        ones[0] &= 0x7f;
                        firsts.push(to_scalar(&ones));
                        for z1 in firsts {
                            let z0 = z1 + difference;
                            for z0 in digests_of(&z0) {
                                for z1 in digests_of(&z1) {
                                    let passing = exact(&z0, &z1);
                                    assert!(passing || !in_range, "a second number of {bytes} bytes must pass");
                                    if passing {
                                        assert!(filter.may_pass(&z0, &z1), "length {length}: refused a passing pair");
                                        checked += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            assert!(checked > 10_000, "length {length}: only {checked} passing pairs were made");

            let (mut let_through, tries) = (0u32, 50_000);
            for _ in 0..tries {
                let (z0, z1) = (numbers.next(), numbers.next());
                let through = filter.may_pass(&z0, &z1);
                assert!(through || !exact(&z0, &z1), "length {length}: refused a passing pair");
                let_through += u32::from(through);
            }
            if length <= 57 {
                assert!(let_through < tries / 100, "length {length}: let {let_through} of {tries} through");
            }
        }
        Ok(())
    }

    #[test]
    fn a_length_the_filter_cannot_reason_about_lets_everything_through() -> TestResult {
        let constants = Constants::new().ok_or("no constants")?;
        let signed = [Scalar::from(7u64)];
        for length in [0, 28, 60, 73, usize::MAX] {
            let filter = Filter::new(&signed, &constants.half, length);
            assert!(filter.may_pass(&[0; 32], &[0xff; 32]));
            assert!(filter.may_pass(&[0x80; 32], &[0x12; 32]));
        }
        Ok(())
    }

    const COIN: u64 = 100_000;

    fn spending() -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 1 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffd),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(COIN - 2_000),
                script_pubkey: ScriptBuf::from_bytes([&[0x00, 0x14][..], &[9; 20]].concat()),
            }],
        }
    }

    fn with_witness(tx: &Transaction, spend: &LockSpend, witness: &[Vec<u8>]) -> Transaction {
        let mut tx = tx.clone();
        tx.lock_time = LockTime::from_consensus(spend.locktime);
        tx.input[0].sequence = Sequence(spend.sequence);
        tx.input[0].witness = Witness::from_slice(witness);
        tx
    }

    fn core_accepts(secrets: &LockSecrets, tx: &Transaction) -> bool {
        bitcoinconsensus::verify(&build_lock_output(secrets.script()), COIN, &serialize(tx), None, 0).is_ok()
    }

    fn group(layout: &LockLayout, position: usize) -> (usize, usize) {
        let size = |p: usize| if p < layout.pins { 6 } else { 5 };
        let after: usize = (position + 1..layout.positions()).map(size).sum();
        (1 + after, size(position))
    }

    #[test]
    fn bitcoin_core_rejects_a_witness_changed_at_its_pins_or_positions() -> TestResult {
        let layout = LockLayout { lengths: vec![59; 9], ..LockLayout::level_80() };
        let secrets = LockSecrets::derive(&[31; 32], &layout)?;
        let tx = spending();
        let spend = find_spend(&secrets, &tx, 0, COIN, &SearchControl::new())?;
        assert!(core_accepts(&secrets, &with_witness(&tx, &spend, &spend.witness)));
        let rejected = |witness: &[Vec<u8>]| !core_accepts(&secrets, &with_witness(&tx, &spend, witness));

        let (first, _) = group(&layout, 0);
        let (second, _) = group(&layout, 1);
        let tag_of = |opening: &[u8]| bitcoin::hashes::sha256::Hash::hash(opening).to_byte_array().to_vec();
        assert_eq!(spend.witness[first].len(), 32);
        assert_eq!(spend.witness[second].len(), 32);

        let mut swapped = spend.witness.clone();
        swapped.swap(first, second);
        assert!(rejected(&swapped));

        let mut own = spend.witness.clone();
        own[first] = tag_of(&spend.witness[first + 3]);
        assert!(rejected(&own));

        let mut others = spend.witness.clone();
        others[first] = tag_of(&spend.witness[second + 3]);
        assert!(rejected(&others));

        let opened: Vec<&Vec<u8>> =
            (0..layout.positions()).map(|p| &spend.witness[group(&layout, p).0 + group(&layout, p).1 - 3]).collect();
        let pinned: Vec<&Vec<u8>> = (0..layout.pins).map(|p| &spend.witness[group(&layout, p).0]).collect();
        let untouched = (0..layout.commitments)
            .filter_map(|entry| Some((secrets.opening(entry)?.to_vec(), secrets.tag(entry)?.to_vec())))
            .find(|(opening, tag)| !opened.contains(&opening) && !pinned.contains(&tag))
            .ok_or("every entry is used")?;
        let mut unspent = spend.witness.clone();
        unspent[first] = untouched.1;
        assert!(rejected(&unspent));

        let index_at = first + 5;
        let index = spend.witness[index_at].first().copied().unwrap_or(0);
        for moved in [index.wrapping_add(1), index.wrapping_sub(1)].into_iter().filter(|moved| *moved < 0x80) {
            let mut shifted = spend.witness.clone();
            shifted[index_at] = script_number(usize::from(moved));
            assert!(rejected(&shifted), "index {index} moved to {moved}");
        }

        let (eighth, size) = group(&layout, 7);
        let (ninth, _) = group(&layout, 8);
        let mut exchanged = spend.witness.clone();
        for item in 0..size {
            exchanged.swap(eighth + item, ninth + item);
        }
        assert!(rejected(&exchanged));
        let mut openings = spend.witness.clone();
        openings.swap(eighth + 2, ninth + 2);
        assert!(rejected(&openings));
        let mut pinned_groups = spend.witness.clone();
        for item in 0..6 {
            pinned_groups.swap(first + item, second + item);
        }
        assert!(rejected(&pinned_groups));

        assert!(!rejected(&spend.witness));
        Ok(())
    }

    #[test]
    fn a_search_stopped_as_it_finds_a_spend_releases_nothing() -> TestResult {
        let layout = LockLayout { commitments: 79, pins: 0, lengths: vec![59], tags: None };
        let secrets = LockSecrets::derive(&[32; 32], &layout)?;
        let control = SearchControl::new();
        assert!(find_spend(&secrets, &spending(), 0, COIN, &control).is_ok());
        control.cancel();
        assert_eq!(find_spend(&secrets, &spending(), 0, COIN, &control), Err(Error::Cancelled));
        Ok(())
    }
}
