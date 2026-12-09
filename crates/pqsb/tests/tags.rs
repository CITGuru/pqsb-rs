//! The lock with tags over groups: found spends against Bitcoin Core's interpreter and the relay rules, and what the
//! script refuses.

mod common;

use bitcoin::hashes::{Hash, sha256};
use bitcoin::{Network, Transaction, Witness};
use common::{COIN, TestResult, core_accepts, simple};
use pqsb::{
    LockLayout, LockSecrets, LockSpend, MemoryRecord, SearchControl, build_lock_address, read_lock_script, spend_lock,
};

/// A published layout with every position at 59 bytes: the same script but for its lengths, found in a moment.
fn quick(level: u8) -> Result<LockLayout, Box<dyn std::error::Error>> {
    let layout = LockLayout::tags_level(level).ok_or("no such level")?;
    Ok(LockLayout { lengths: vec![59; layout.positions()], ..layout })
}

fn spent(seed: u8, layout: &LockLayout) -> Result<(LockSecrets, Transaction, LockSpend), Box<dyn std::error::Error>> {
    let secrets = LockSecrets::derive(&[seed; 32], layout)?;
    let mut tx = simple();
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
    Ok((secrets, tx, spend))
}

fn with_witness(tx: &Transaction, witness: &[Vec<u8>]) -> Transaction {
    let mut changed = tx.clone();
    if let Some(first) = changed.input.first_mut() {
        first.witness = Witness::from_slice(witness);
    }
    changed
}

/// Where a position's five items start: after the ordinary signature and the tags, the last position first.
fn items_of(layout: &LockLayout, position: usize) -> usize {
    let groups = layout.tags.as_ref().map_or(0, |tags| tags.joins.len());
    1 + groups + 5 * (layout.positions() - 1 - position)
}

#[test]
fn bitcoin_core_accepts_a_spend_of_each_layout_within_the_relay_rules() -> TestResult {
    for (seed, level) in [(60, 80), (61, 79), (62, 77)] {
        let layout = quick(level)?;
        let (secrets, tx, spend) = spent(seed, &layout)?;
        assert!(core_accepts(&secrets, &tx, 0, COIN), "level {level}");

        let (script, items) = spend.witness.split_last().ok_or("an empty witness")?;
        assert_eq!(&read_lock_script(script)?, secrets.lock(), "level {level}");
        assert_eq!(items.len(), layout.witness_items(), "level {level}");
        assert!(items.len() <= 100 && items.iter().all(|item| item.len() <= 80), "level {level}");
        assert!(script.len() <= 3_600, "level {level}");
        assert!(tx.input[0].witness.size() <= layout.max_witness_bytes(script.len()), "level {level}");
        assert!((1..=layout.max_arrangements()).contains(&spend.arrangements), "level {level}");

        let groups = layout.tags.as_ref().map_or(0, |tags| tags.joins.len());
        assert_eq!(groups, 3);
        assert!(items[1..=groups].iter().all(|tag| tag.len() == 32), "level {level}");
        for position in 0..layout.positions() {
            let at = items_of(&layout, position);
            let [short, a, opening, b, number] = &items[at..at + 5] else { return Err("five items".into()) };
            assert_eq!(short.len(), 59);
            assert!(a.len() == 33 && b.len() == 33 && opening.len() <= 60);
            assert!(number.len() <= 2 && number.last().is_none_or(|last| last & 0x80 == 0 && *last != 0));
        }

        let mut cheaper = tx.clone();
        cheaper.output[0].value -= bitcoin::Amount::from_sat(1);
        assert!(!core_accepts(&secrets, &cheaper, 0, COIN), "level {level}");
    }
    Ok(())
}

#[test]
fn bitcoin_core_rejects_a_witness_changed_at_its_tags_or_positions() -> TestResult {
    for (seed, level) in [(63, 80), (64, 79), (65, 77)] {
        let layout = quick(level)?;
        let (secrets, tx, spend) = spent(seed, &layout)?;
        let rejected = |witness: &[Vec<u8>]| !core_accepts(&secrets, &with_witness(&tx, witness), 0, COIN);
        assert!(!rejected(&spend.witness));

        // The tags of two groups exchanged, and a tag that is another entry's or no entry's.
        for (one, other) in [(1, 2), (2, 3), (1, 3)] {
            let mut exchanged = spend.witness.clone();
            exchanged.swap(one, other);
            assert!(rejected(&exchanged), "level {level}: tags {one} and {other} exchanged");
        }
        for group in 1..=3 {
            for position in 0..layout.positions() {
                let mut own = spend.witness.clone();
                own[group] =
                    sha256::Hash::hash(&spend.witness[items_of(&layout, position) + 2]).to_byte_array().to_vec();
                assert!(rejected(&own), "level {level}: group {group} shown the tag of position {position}'s opening");
            }
            let mut none = spend.witness.clone();
            none[group] = vec![7; 32];
            assert!(rejected(&none), "level {level}");
        }

        // Any one number moved by one.
        for position in 0..layout.positions() {
            let at = items_of(&layout, position) + 4;
            let number = spend.witness[at].iter().rev().fold(0i64, |n, byte| (n << 8) | i64::from(*byte));
            for moved in [number - 1, number + 1] {
                let mut shifted = spend.witness.clone();
                shifted[at] = bitcoin::script::Builder::new().push_int(moved).into_bytes();
                // `push_int` writes a push: the witness item is its data.
                shifted[at] = match shifted[at].as_slice() {
                    [0] => vec![],
                    [op @ 0x51..=0x60] => vec![op - 0x50],
                    [0x4f] => vec![0x81],
                    [_, data @ ..] => data.to_vec(),
                    [] => vec![],
                };
                assert!(rejected(&shifted), "level {level}: position {position}'s number {number} moved to {moved}");
            }
        }

        // Two positions exchanged: whole, their openings alone, and their openings with their numbers.
        for (one, other) in [(0, 1), (1, 2), (3, 6), (6, 7)] {
            let (one, other) = (items_of(&layout, one), items_of(&layout, other));
            for which in [&[0usize, 1, 2, 3, 4][..], &[2], &[2, 4]] {
                let mut exchanged = spend.witness.clone();
                for item in which {
                    exchanged.swap(one + item, other + item);
                }
                assert!(rejected(&exchanged), "level {level}: items {which:?} exchanged");
            }
        }
    }
    Ok(())
}

#[test]
fn a_lock_with_tags_is_another_lock_than_the_one_with_pins() -> TestResult {
    let seed = [66; 32];
    let pins = LockSecrets::derive(&seed, &LockLayout::level_80())?;
    let tags = LockSecrets::derive(&seed, &LockLayout::tags_level_80())?;
    let again = LockSecrets::derive(&seed, &LockLayout::tags_level_80())?;
    assert_eq!(tags.script(), again.script());
    assert_ne!(
        build_lock_address(Network::Testnet4, pins.script()),
        build_lock_address(Network::Testnet4, tags.script())
    );
    assert_ne!(pins.lock().key, tags.lock().key);
    assert!(tags.lock().commitments.iter().all(|commitment| !pins.lock().commitments.contains(commitment)));
    assert_eq!(tags.lock().commitments.len(), 113);
    assert_eq!(tags.script().len(), 2_686);

    // Another schedule over the same seed, commitments and lengths is another lock too.
    let other = LockSecrets::derive(&seed, &LockLayout::tags_level(79).ok_or("no such level")?)?;
    assert!(tags.lock().commitments.iter().all(|commitment| !other.lock().commitments.contains(commitment)));
    Ok(())
}

#[test]
#[ignore = "the real 80-bit lock with tags: about 2^27.5 tries, seconds on a laptop in release"]
fn level_80_with_tags() -> TestResult {
    for seed in [67u8, 68, 69] {
        let secrets = LockSecrets::derive(&[seed; 32], &LockLayout::tags_level_80())?;
        let mut tx = simple();
        let started = std::time::Instant::now();
        let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
        let seconds = started.elapsed().as_secs_f64();
        println!(
            "level 80 with tags: {} tries in {seconds:.1} s ({:.1} million a second), {} vB",
            spend.tries,
            spend.tries as f64 / seconds / 1e6,
            tx.vsize()
        );
        assert!(core_accepts(&secrets, &tx, 0, COIN));
        assert_eq!(spend.arrangements, 1);
    }
    Ok(())
}

/// The lock with tags of BIP-39's public test phrase at `m/7773'/1'/0'/0'/0'`, whose lock seed is below: its key
/// and commitments as `scripts/derivation_reference.py` gives them, a program written from `docs/derivation.md`
/// with none of this crate's code.
#[test]
fn the_derivation_of_a_lock_with_tags_is_the_reference_s() -> TestResult {
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let mut seed = [0u8; 32];
    let text = "32f0ac2a5221b3a94b0077d7f2065d10e6ed79b70d205617e3ebb79fc5cb5bb7";
    for (byte, at) in seed.iter_mut().zip((0..64).step_by(2)) {
        *byte = u8::from_str_radix(&text[at..at + 2], 16)?;
    }
    let secrets = LockSecrets::derive(&seed, &LockLayout::tags_level_80())?;
    let lock = secrets.lock();
    assert_eq!(hex(&lock.key), "0381d434125cd8c643f7fcaae4abab2b26c0802d8e33f3d513857db4232ba82632");
    assert_eq!(hex(&lock.commitments[0]), "e4d4526b3948432cbafc82c242de1696a2bf3339");
    assert_eq!(hex(&lock.commitments[112]), "ca7c1aad52edc8f9adbe7c3ea8dbfda53560caa1");
    assert_eq!(
        sha256::Hash::hash(&lock.commitments.concat()).to_string(),
        "cdc3076a81a0786839c5e41d9deb9c13ad315f81fb919bd4fcece148b7e057db"
    );
    assert_eq!(
        sha256::Hash::hash(secrets.script()).to_string(),
        "8df5dcedd5841ba0d2276fd014367bde8f26429467dcedfcd681f8a6bbf108cd"
    );
    assert_eq!(
        build_lock_address(Network::Testnet4, secrets.script()),
        "tb1q3h6aemw4ssd6p538dlgpgdnmm68jvs55vlwwmlxks8u2dwl3prxs2uvglz"
    );
    Ok(())
}
