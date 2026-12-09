mod common;

use bitcoin::Transaction;
use bitcoin::secp256k1::PublicKey;
use bitcoin::secp256k1::ecdsa::Signature;
use common::{COIN, TestResult, core_accepts, input, layout, output, simple, spending};
use pqsb::{Error, LockLayout, LockSecrets, LockSpend, MemoryRecord, SearchControl, spend_lock};

type Failure = Box<dyn std::error::Error>;

fn groups<'a>(layout: &LockLayout, witness: &'a [Vec<u8>]) -> Result<Vec<&'a [Vec<u8>]>, Failure> {
    let mut end = witness.len().checked_sub(1).ok_or("an empty witness")?;
    let mut groups = Vec::with_capacity(layout.positions());
    for position in 0..layout.positions() {
        let size = if position < layout.pins { 6 } else { 5 };
        let start = end.checked_sub(size).ok_or("a witness shorter than its layout")?;
        groups.push(witness.get(start..end).ok_or("a witness shorter than its layout")?);
        end = start;
    }
    Ok(groups)
}

fn check_signature(signature: &[u8]) -> TestResult {
    let (sighash, der) = signature.split_last().ok_or("an empty signature")?;
    assert_eq!(*sighash, 1, "SIGHASH_ALL");
    let parsed = Signature::from_der(der)?;
    let mut normalized = parsed;
    normalized.normalize_s();
    assert_eq!(parsed, normalized, "a high second number isn't relayed");
    assert_eq!(&*parsed.serialize_der(), der, "one encoding only");
    Ok(())
}

fn check_compressed_key(key: &[u8]) -> TestResult {
    assert_eq!(key.len(), 33);
    assert!(matches!(key.first(), Some(2 | 3)));
    PublicKey::from_slice(key)?;
    Ok(())
}

fn read_minimal_number(item: &[u8]) -> usize {
    assert!(item.len() <= 2, "an index of {} bytes", item.len());
    if let [.., before, last] = item {
        assert!(*last != 0 || before & 0x80 != 0, "a zero byte nothing needs");
    }
    if let [.., last] = item {
        assert!(last & 0x80 == 0, "a negative index");
        assert!(item.len() > 1 || *last != 0, "zero is the empty string");
    }
    item.iter().rev().fold(0, |n, byte| (n << 8) | usize::from(*byte))
}

fn check_relayed(secrets: &LockSecrets, tx: &Transaction, input: usize) -> TestResult {
    let layout = &secrets.lock().layout;
    let spent = tx.input.get(input).ok_or("no such input")?;
    let witness: Vec<Vec<u8>> = spent.witness.iter().map(<[u8]>::to_vec).collect();
    let (script, items) = witness.split_last().ok_or("an empty witness")?;
    assert_eq!(script, secrets.script());
    assert!(script.len() <= 3_600, "a script of {} bytes", script.len());
    assert!(items.len() <= 100, "{} items", items.len());
    assert_eq!(items.len(), layout.witness_items());
    assert!(items.iter().all(|item| item.len() <= 80), "an item past 80 bytes");
    assert!(spent.witness.size() <= layout.max_witness_bytes(script.len()), "a witness past the layout's bound");
    assert!(tx.weight().to_wu() <= 400_000);

    let ordinary = items.first().ok_or("no ordinary signature")?;
    check_signature(ordinary)?;
    assert!(ordinary.len() <= 73);
    for (position, group) in groups(layout, &witness)?.into_iter().enumerate() {
        let group = match group {
            [tag, rest @ ..] if position < layout.pins => {
                assert_eq!(tag.len(), 32, "a tag");
                rest
            }
            all => all,
        };
        let [short, a, opening, b, index] = group else { return Err("a group that isn't five items".into()) };
        assert_eq!(Some(short.len()), layout.lengths.get(position).map(|length| usize::from(*length)));
        check_signature(short)?;
        check_signature(opening)?;
        assert!(opening.len() <= 60);
        check_compressed_key(a)?;
        check_compressed_key(b)?;
        assert_ne!(a, b);
        assert!(read_minimal_number(index) < layout.commitments);
    }
    Ok(())
}

fn spend_and_check(seed: u8, layout: &LockLayout) -> Result<(LockSpend, Transaction), Failure> {
    let secrets = LockSecrets::derive(&[seed; 32], layout)?;
    let mut tx = simple();
    let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
    assert!(core_accepts(&secrets, &tx, 0, COIN), "{layout:?}");
    check_relayed(&secrets, &tx, 0)?;
    Ok((spend, tx))
}

#[test]
fn spends_are_within_the_relay_rules_at_every_shape_of_layout() -> TestResult {
    for (seed, layout) in [
        (40, layout(59)),
        (41, LockLayout { commitments: 88, pins: 6, lengths: vec![59; 8], tags: None }),
        (42, LockLayout { commitments: 79, pins: 0, lengths: vec![59; 3], tags: None }),
        (43, LockLayout { commitments: 30, pins: 3, lengths: vec![59; 3], tags: None }),
        (44, LockLayout { commitments: 78, ..layout(59) }),
        (45, LockLayout { commitments: 6, pins: 1, lengths: vec![59, 59], tags: None }),
        (46, LockLayout { commitments: 2, pins: 1, lengths: vec![59], tags: None }),
        (47, LockLayout { commitments: 5, pins: 2, lengths: vec![59; 2], tags: None }),
        (48, LockLayout { commitments: 8, pins: 3, lengths: vec![59; 4], tags: None }),
        (49, LockLayout { commitments: 1, pins: 0, lengths: vec![59], tags: None }),
    ] {
        let (spend, _) = spend_and_check(seed, &layout)?;
        let unpinned = u64::try_from(layout.positions() - layout.pins)?;
        assert!(spend.arrangements <= (1..=unpinned).product(), "{layout:?}");
    }
    Ok(())
}

#[test]
fn a_layout_no_spend_could_meet_makes_no_lock() {
    for (commitments, pins, positions) in [(1, 1, 1), (4, 2, 2), (7, 3, 4), (10, 4, 4), (16, 6, 6)] {
        let unspendable = LockLayout { commitments, pins, lengths: vec![59; positions], tags: None };
        assert!(matches!(LockSecrets::derive(&[50; 32], &unspendable), Err(Error::Layout(_))), "{unspendable:?}");
    }
    for refused in [
        LockLayout { pins: 10, ..LockLayout::level_80() },
        LockLayout { lengths: vec![], ..LockLayout::level_80() },
        LockLayout { lengths: vec![29, 59], commitments: 10, pins: 0, tags: None },
        LockLayout { lengths: vec![60], commitments: 10, pins: 0, tags: None },
        LockLayout { commitments: usize::MAX, pins: 0, lengths: vec![59], tags: None },
        LockLayout { commitments: 100, pins: 0, lengths: vec![59; 13], tags: None },
    ] {
        assert!(matches!(LockSecrets::derive(&[50; 32], &refused), Err(Error::Layout(_))), "{refused:?}");
    }
}

#[test]
fn every_position_pinned_at_the_fewest_commitments_is_found() -> TestResult {
    let layout = LockLayout { commitments: 11, pins: 4, lengths: vec![59; 4], tags: None };
    let (spend, _) = spend_and_check(51, &layout)?;
    assert_eq!(spend.arrangements, 1);
    Ok(())
}

#[test]
fn the_strictest_position_need_not_be_the_first() -> TestResult {
    let layout = LockLayout { commitments: 79, pins: 1, lengths: vec![59, 56], tags: None };
    let (spend, tx) = spend_and_check(52, &layout)?;
    assert_eq!(spend.arrangements, 1);
    assert!(spend.tries > 1_000, "{} tries", spend.tries);
    assert_eq!(tx.input.first().and_then(|i| i.witness.nth(1)).map(<[u8]>::len), Some(56));
    Ok(())
}

#[test]
fn level_72_is_found_and_accepted() -> TestResult {
    let (spend, tx) = spend_and_check(53, &layout(57))?;
    assert_eq!(spend.arrangements, 120);
    assert_eq!(tx.input.first().map(|i| i.witness.len()), Some(51));
    Ok(())
}

#[test]
fn a_witness_with_indices_past_127_is_within_the_layouts_bound() -> TestResult {
    let layout = LockLayout { commitments: 141, pins: 0, lengths: vec![58], tags: None };
    let mut long_indices = 0;
    for seed in 60..90 {
        let (spend, _) = spend_and_check(seed, &layout)?;
        let index = spend.witness.iter().rev().nth(1).ok_or("no index")?;
        long_indices += usize::from(index.len() == 2);
    }
    assert!(long_indices > 0, "no spend opened a commitment past place 127");
    Ok(())
}

#[test]
#[ignore = "the search's rate at level 80, over twenty seconds: run in release with --nocapture"]
fn search_rate_at_level_80() -> TestResult {
    let secrets = LockSecrets::derive(&[18; 32], &LockLayout::level_80())?;
    let mut tx = spending(vec![input(1)], vec![output(COIN - 5_300, 9)]);
    let control = SearchControl::new();
    let started = std::time::Instant::now();
    let outcome = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(20));
            control.cancel();
        });
        spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &control)
    });
    let seconds = started.elapsed().as_secs_f64();
    println!("level 80: {:.1} million tries a second over {seconds:.1} s", control.tries() as f64 / seconds / 1e6);
    assert_eq!(outcome, Err(Error::Cancelled));
    Ok(())
}

#[test]
#[ignore = "timings of the real level-64 and level-72 locks: run in release with --nocapture"]
fn levels_64_and_72() -> TestResult {
    for (level, first) in [(64, 58), (72, 57)] {
        for seed in [18u8, 19, 20] {
            let secrets = LockSecrets::derive(&[seed; 32], &layout(first))?;
            let mut tx = spending(vec![input(1)], vec![output(COIN - 5_300, 9)]);
            let started = std::time::Instant::now();
            let spend = spend_lock(&secrets, &mut tx, 0, COIN, &mut MemoryRecord::default(), &SearchControl::new())?;
            let seconds = started.elapsed().as_secs_f64();
            println!(
                "level {level}, seed {seed}: {} tries in {seconds:.3} s ({:.1} million a second)",
                spend.tries,
                spend.tries as f64 / seconds / 1e6
            );
            assert!(core_accepts(&secrets, &tx, 0, COIN));
        }
    }
    Ok(())
}
