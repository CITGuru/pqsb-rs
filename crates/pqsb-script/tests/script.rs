//! Quantum-safe locks against an independent implementation. `tests/fixtures/` holds a lock's funding and its spend
//! as testnet4 mined them (block 164,869): the lock and the spend were made by Espresso Systems' own tool
//! (github.com/EspressoSystems/PQSB at 944bc93), level 80. This crate's script, built from the commitments and key that spend
//! reveals, must match theirs byte for byte, and Bitcoin Core's interpreter (`bitcoinconsensus`, Core 26) must accept
//! the spend, so the vector itself is one the network takes.

use bitcoin::consensus::encode::deserialize;
use bitcoin::{Network, Transaction};
use pqsb_script::{
    Lock, LockLayout, MAX_SCRIPT_OPERATIONS, ScriptError, build_lock_address, build_lock_output, build_lock_script,
    read_lock_script,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LOCK_ADDRESS: &str = "tb1q748jk33j9le4kmqche65kpkmjt3n5cjjcsd63vtdh7ee5snpn50s87xpsa";
const FUNDED_OUTPUT: usize = 1;
const FUNDED_SATS: u64 = 500_000;

fn fixture(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    let hex = std::fs::read_to_string(path)?;
    let hex = hex.trim();
    (0..hex.len()).step_by(2).map(|i| Ok(u8::from_str_radix(hex.get(i..i + 2).ok_or("odd hex")?, 16)?)).collect()
}

fn spend() -> Result<(Vec<u8>, Transaction), Box<dyn std::error::Error>> {
    let raw = fixture("testnet4-spend-9aa7ac2e.hex")?;
    let tx = deserialize(&raw)?;
    Ok((raw, tx))
}

fn spent_script(tx: &Transaction) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(tx.input.first().ok_or("no input")?.witness.last().ok_or("no witness")?.to_vec())
}

#[test]
fn our_script_is_the_one_testnet_mined() -> TestResult {
    let (_, tx) = spend()?;
    let theirs = spent_script(&tx)?;

    let lock = read_lock_script(&theirs)?;
    assert_eq!(lock.layout, LockLayout::level_80());
    assert_eq!(lock.commitments.len(), 79);
    assert_eq!(build_lock_script(&lock)?, theirs);

    assert_eq!(theirs.len(), 1_985);
    assert_eq!(lock.layout.operations(), MAX_SCRIPT_OPERATIONS);
    Ok(())
}

#[test]
fn the_lock_address_is_the_one_that_was_funded() -> TestResult {
    let (_, tx) = spend()?;
    let script = spent_script(&tx)?;
    assert_eq!(build_lock_address(Network::Testnet4, &script), LOCK_ADDRESS);

    let funding: Transaction = deserialize(&fixture("testnet4-funding-8b132735.hex")?)?;
    let funded = funding.output.get(FUNDED_OUTPUT).ok_or("no funded output")?;
    assert_eq!(funded.script_pubkey.as_bytes(), build_lock_output(&script));
    assert_eq!(funded.value.to_sat(), FUNDED_SATS);
    assert_eq!(tx.input.first().ok_or("no input")?.previous_output.txid, funding.compute_txid());
    Ok(())
}

#[test]
fn bitcoin_core_accepts_the_spend() -> TestResult {
    let (raw, tx) = spend()?;
    let output = build_lock_output(&spent_script(&tx)?);
    bitcoinconsensus::verify(&output, FUNDED_SATS, &raw, None, 0)
        .map_err(|e| format!("Bitcoin Core rejects it: {e:?}"))?;
    assert!(bitcoinconsensus::verify(&output, FUNDED_SATS + 1, &raw, None, 0).is_err());
    Ok(())
}

#[test]
fn the_witness_is_within_what_the_layout_allows() -> TestResult {
    let (_, tx) = spend()?;
    let witness = &tx.input.first().ok_or("no input")?.witness;
    let layout = LockLayout::level_80();
    assert_eq!(witness.len(), layout.witness_items() + 1);
    let script = spent_script(&tx)?;
    assert!(witness.size() <= layout.max_witness_bytes(script.len()));
    assert_eq!(layout.max_witness_bytes(script.len()), 3_910);

    let lengths: Vec<usize> = witness.iter().map(<[u8]>::len).collect();
    assert_eq!(lengths.get(45), Some(&56));
    assert_eq!(lengths.get(1), Some(&59));
    Ok(())
}

#[test]
fn a_script_that_differs_anywhere_is_not_read_as_a_lock() -> TestResult {
    let (_, tx) = spend()?;
    let script = spent_script(&tx)?;

    let selections = 79 * 21;
    let mut changed = script.clone();
    *changed.get_mut(selections + 2).ok_or("short script")? ^= 1;
    assert!(read_lock_script(&changed).is_err());

    assert!(read_lock_script(&script[..script.len() - 1]).is_err());
    assert!(read_lock_script(&[]).is_err());
    assert!(read_lock_script(&build_lock_output(&script)).is_err());

    let mut lock = read_lock_script(&script)?;
    *lock.commitments.first_mut().ok_or("no commitments")? = [7; 20];
    let other = build_lock_script(&lock)?;
    assert_ne!(other, script);
    assert_ne!(build_lock_address(Network::Testnet4, &other), LOCK_ADDRESS);
    assert_eq!(read_lock_script(&other)?, lock);
    Ok(())
}

const KEY: [u8; 33] = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b,
    0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

fn lock(layout: LockLayout) -> Lock {
    let commitments = (1..=layout.commitments).map(|n| [u8::try_from(n).unwrap_or(0); 20]).collect();
    Lock { commitments, key: KEY, layout }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use bitcoin::hashes::{Hash, sha256};
    sha256::Hash::hash(bytes).to_string()
}

/// Scripts of Espresso's own builder (`qsb2.p2wsh_pins.script_of` at 944bc93) for the locks of [`lock`], by their
/// SHA-256. Their builder takes the commitments top of the stack first, the reverse of the order here.
#[test]
fn scripts_match_espressos_builder_beyond_the_published_layouts() -> TestResult {
    let level_80 = LockLayout::level_80();
    for (layout, bytes, hash) in [
        (level_80.clone(), 1_985, "3eef0f20edb41505f0ee1a6e02f761348d7ca67fa1ba35bd7766d226e9d49e0e"),
        (
            LockLayout { commitments: 78, ..level_80.clone() },
            1_964,
            "60ab9764b3f209fa83f7f981941cf10c7bee76e4fa5677379d6a5542f6db6178",
        ),
        (
            LockLayout { commitments: 10, pins: 0, lengths: vec![58], tags: None },
            272,
            "b5c12bdf978bda94e97a9fc82395778b55be1a5718b4987bd29a01cd97926ce7",
        ),
        (
            LockLayout { commitments: 2, pins: 0, lengths: vec![59], tags: None },
            100,
            "a06c41cc9c223b21e013c7803dd011b93dc12c8e65378c25f721fde6a0d3b705",
        ),
        (
            LockLayout { commitments: 6, pins: 1, lengths: vec![59, 59], tags: None },
            214,
            "97bfd6b3302f74fa8c240566920337ea9adf5083d3a4dee9a490943deca2413e",
        ),
        (
            LockLayout { commitments: 141, pins: 0, lengths: vec![58], tags: None },
            3_092,
            "f9272005099251ba86ca43ffb20edac9e2c9864e057f3456f8f8fe30076bbe39",
        ),
    ] {
        let lock = lock(layout);
        let script = build_lock_script(&lock)?;
        assert_eq!(script.len(), bytes, "{:?}", lock.layout);
        assert_eq!(sha256_hex(&script), hash, "{:?}", lock.layout);
        assert_eq!(read_lock_script(&script)?, lock);
    }
    Ok(())
}

const NO_POINT: [u8; 33] = {
    let mut key = [0xff; 33];
    key[0] = 2;
    key
};

#[test]
fn a_lock_that_could_never_be_spent_is_refused() -> TestResult {
    let level_80 = LockLayout::level_80();
    for key in [
        NO_POINT,
        [0u8; 33],
        {
            let mut k = KEY;
            k[0] = 4;
            k
        },
        {
            let mut k = KEY;
            k[0] = 0;
            k
        },
    ] {
        let bad = Lock { key, ..lock(level_80.clone()) };
        assert!(matches!(build_lock_script(&bad), Err(ScriptError::Lock(_))), "{key:02x?}");
    }
    let mut twice = lock(level_80.clone());
    twice.commitments[5] = twice.commitments[70];
    assert!(matches!(build_lock_script(&twice), Err(ScriptError::Lock(_))));

    let (_, tx) = spend()?;
    let script = spent_script(&tx)?;
    let mut repeated = script.clone();
    repeated.copy_within(1..21, 22);
    assert_eq!(read_lock_script(&repeated), Err(ScriptError::NotALock));
    let mut no_point = script.clone();
    let key_at = script.len() - 34;
    no_point[key_at..key_at + 33].copy_from_slice(&NO_POINT);
    assert_eq!(read_lock_script(&no_point), Err(ScriptError::NotALock));

    for (commitments, pins, positions) in [(4, 2, 2), (10, 4, 4), (16, 6, 6)] {
        let unspendable = LockLayout { commitments, pins, lengths: vec![59; positions], tags: None };
        assert!(matches!(unspendable.validate(), Err(ScriptError::Layout(_))));
        assert!(matches!(build_lock_script(&lock(unspendable)), Err(ScriptError::Layout(_))));
    }
    assert!(build_lock_script(&lock(LockLayout { commitments: 5, pins: 2, lengths: vec![59; 2], tags: None })).is_ok());
    Ok(())
}

#[test]
fn a_script_too_long_to_run_is_not_read() {
    let commitment = [&[20u8][..], &[7; 20]].concat();
    assert_eq!(read_lock_script(&commitment.repeat(477)), Err(ScriptError::NotALock));
    assert_eq!(read_lock_script(&vec![0x51; 10_001]), Err(ScriptError::NotALock));
    assert_eq!(read_lock_script(&commitment.repeat(172)), Err(ScriptError::NotALock));
}

#[test]
fn layouts_bitcoin_would_refuse_are_refused() -> TestResult {
    let level_80 = LockLayout::level_80();
    assert!(build_lock_script(&lock(level_80.clone())).is_ok());

    assert!(build_lock_script(&lock(LockLayout { commitments: 80, ..level_80.clone() })).is_err());
    assert!(build_lock_script(&lock(LockLayout { commitments: 81, ..level_80.clone() })).is_err());
    assert!(build_lock_script(&lock(LockLayout { pins: 10, ..level_80.clone() })).is_err());
    assert!(build_lock_script(&lock(LockLayout { lengths: vec![], ..level_80.clone() })).is_err());
    assert!(build_lock_script(&lock(LockLayout { lengths: vec![80; 9], ..level_80.clone() })).is_err());
    assert!(build_lock_script(&lock(LockLayout { lengths: vec![60; 9], ..level_80.clone() })).is_err());
    assert!(build_lock_script(&lock(LockLayout { lengths: vec![29; 9], ..level_80.clone() })).is_err());
    let short = Lock { commitments: lock(level_80.clone()).commitments[..78].to_vec(), key: KEY, layout: level_80 };
    assert!(build_lock_script(&short).is_err());

    let level_87 = LockLayout { commitments: 88, pins: 6, lengths: [&[55][..], &[59; 7]].concat(), tags: None };
    assert_eq!(level_87.operations(), MAX_SCRIPT_OPERATIONS);
    let script = build_lock_script(&lock(level_87.clone()))?;
    assert_eq!(script.len(), 2_176);
    assert_eq!(read_lock_script(&script)?.layout, level_87);
    Ok(())
}

/// Scripts of Espresso's builder of the lock with tags (`qsb2.p2wsh_tags.script_of` at 3580b12) at each of its ten
/// levels, by their bytes and SHA-256, with the cap it publishes for each. Commitment `i` is the first 20 bytes of
/// SHA-256 of `pqsb-rs tags vector` and the byte `i`; their builder takes them top of the stack first.
#[test]
fn scripts_of_the_lock_with_tags_match_espressos_builder_at_every_level() -> TestResult {
    use bitcoin::hashes::{Hash, sha256};
    for (level, bytes, hash, cap) in [
        (64, 2_686, "d833b8b13ea28e392e13005ec4b8f4c76c496113c5a85e3d2a8f05bd1cc36b0f", 1),
        (72, 2_686, "1ead2e3447489d85ff0a023d4cd335edac8d887f7e457af5c37a07515f561062", 1),
        (77, 2_036, "d0549d4da05a49828168f0b87eef58f30306ef5aa676ed4245dc17f0380068e2", 4),
        (79, 2_686, "c92ecb8a6a7411b420e620a783abb03b8aaa7bd3bf564a2009fb5da025191a6a", 2),
        (80, 2_686, "ac6b36fb2105d3bf0a7954cc28d5e34aa4810ae4a790aae6513ce383b1563dc8", 1),
        (85, 2_036, "39cf8469c805684459e4aec3b875eeb1862632fdfa3dd15ad2cafecfc91c02d6", 4),
        (87, 2_686, "a9502734e1b4f040b3132905687c5ff0335d742619c2c6a88ff56779a05f8bb1", 2),
        (88, 2_686, "473497ee58b58372d1d1f14f6d4eb1b9d89bb65e4e4d616c9af25893d7e457eb", 1),
        (93, 2_036, "24ba33972815d8f1c60f1b9694875293c2ad1e7a71bce252f6671e69b8048217", 4),
        (95, 2_686, "ba6577671c361940dac4761444609fa20194f8ad0c1c163c1c8d4011ac483b51", 2),
    ] {
        let layout = LockLayout::tags_level(level).ok_or("no such level")?;
        let commitments = (0..layout.commitments)
            .map(|i| {
                let seed = [&b"pqsb-rs tags vector"[..], &[u8::try_from(i)?]].concat();
                Ok(<[u8; 20]>::try_from(&sha256::Hash::hash(&seed).to_byte_array()[..20])?)
            })
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
        let lock = Lock { commitments, key: KEY, layout: layout.clone() };
        let script = build_lock_script(&lock)?;
        assert_eq!(sha256_hex(&script), hash, "level {level}");
        assert_eq!(script.len(), bytes, "level {level}");
        assert_eq!(layout.script_bytes(), bytes, "level {level}");
        assert_eq!(layout.operations(), MAX_SCRIPT_OPERATIONS, "level {level}");
        assert_eq!(layout.max_arrangements(), cap, "level {level}");
        assert_eq!(layout.witness_items(), if layout.positions() == 8 { 44 } else { 49 }, "level {level}");
        assert_eq!(read_lock_script(&script)?, lock, "level {level}");
    }
    assert_eq!(LockLayout::tags_level_80(), LockLayout::tags_level(80).ok_or("no level 80")?);
    assert!(LockLayout::tags_level(81).is_none());
    assert_eq!(LockLayout::level_80().max_arrangements(), 120);
    Ok(())
}

#[test]
fn a_schedule_that_names_no_layout_is_refused() {
    let with = |schedule: &str, joins: &str, positions: usize| LockLayout {
        commitments: 113,
        pins: 0,
        lengths: vec![59; positions],
        tags: Some(pqsb_script::TagGroups { schedule: schedule.into(), joins: joins.into() }),
    };
    assert!(with("AllBlCllllf", "422", 8).validate().is_ok());
    for (schedule, joins, positions) in [
        ("AllBlCllllf", "422", 9),  // a position with no lookup
        ("AllBlCllllf", "42", 8),   // a group with no join
        ("AllBlCllllf", "4222", 8), // a join with no group
        ("AllBlCllllf", "522", 8),  // no such join
        ("BllAlCllllf", "422", 8),  // groups out of order
        ("AllAlCllllf", "422", 8),  // a group twice
        ("AllBlClllf", "422", 7),   // a group's lookup missing
        ("lAllBlClllf", "422", 8),  // a lookup before any group
        ("AllBlCllllx", "422", 8),  // an event that isn't one
        ("ffffffff", "", 8),        // no groups at all
    ] {
        assert!(with(schedule, joins, positions).validate().is_err(), "{schedule} {joins}");
    }
    assert!(LockLayout { pins: 1, ..with("AllBlCllllf", "422", 8) }.validate().is_err());
    assert!(LockLayout { commitments: 10, ..with("AllBlCllllf", "422", 8) }.validate().is_err());
    assert_eq!(with("x", "2", 1).operations(), usize::MAX);
    assert_eq!(with("x", "2", 1).script_bytes(), usize::MAX);
}
