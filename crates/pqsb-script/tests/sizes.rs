use std::collections::BTreeSet;

use pqsb_script::{Lock, LockLayout, MAX_SCRIPT_OPERATIONS, MAX_STANDARD_LOCK_SCRIPT, ScriptError, build_lock_script};

const KEY: [u8; 33] = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b,
    0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

fn lock(layout: &LockLayout) -> Lock {
    let commitments = (0..layout.commitments.min(1_000))
        .map(|n| {
            let mut commitment = [0u8; 20];
            commitment[..8].copy_from_slice(&(n as u64).to_be_bytes());
            commitment
        })
        .collect();
    Lock { commitments, key: KEY, layout: layout.clone() }
}

fn sweep() -> impl Iterator<Item = LockLayout> {
    (1..=13usize).flat_map(|positions| {
        (0..=positions + 1).flat_map(move |pins| {
            (0..=180usize).flat_map(move |commitments| {
                [vec![59; positions], [&[30][..], &vec![56; positions - 1]].concat()]
                    .into_iter()
                    .map(move |lengths| LockLayout { commitments, pins, lengths, tags: None })
            })
        })
    })
}

#[test]
fn a_layout_that_validates_builds_a_script_of_the_size_it_says() {
    let (mut built, mut odd, mut even, mut large, mut pinned_all, mut unpinned) = (0, 0, 0, 0, 0, 0);
    let mut sizes = BTreeSet::new();
    for layout in sweep() {
        let script = build_lock_script(&lock(&layout));
        assert_eq!(layout.validate().is_ok(), script.is_ok(), "{layout:?}: {:?}", layout.validate());
        if let Ok(script) = script {
            assert_eq!(layout.script_bytes(), script.len(), "{layout:?}");
            assert!(script.len() <= MAX_STANDARD_LOCK_SCRIPT);
            assert!(layout.operations() <= MAX_SCRIPT_OPERATIONS);
            let unused = layout.commitments - layout.positions() - layout.pins;
            built += 1;
            odd += usize::from(unused % 2 == 1);
            even += usize::from(unused % 2 == 0);
            large += usize::from(layout.commitments > 128);
            pinned_all += usize::from(layout.pins == layout.positions());
            unpinned += usize::from(layout.pins == 0);
            sizes.insert(script.len());
        }
    }
    assert!(built > 5_000, "{built} layouts built");
    assert!(odd > 1_000 && even > 1_000 && large > 50 && pinned_all > 100 && unpinned > 500);
    assert_eq!(sizes.last(), Some(&MAX_STANDARD_LOCK_SCRIPT), "some layout fills the limit exactly");
}

#[test]
fn a_script_one_byte_past_the_relay_limit_is_refused_by_the_layout_itself() {
    let within_other_rules = |layout: &LockLayout| {
        layout.pins <= layout.positions()
            && layout.commitments >= layout.positions() + layout.pins
            && (layout.pins == 0 || layout.commitments >= 3 * layout.pins - 1)
            && layout.operations() <= MAX_SCRIPT_OPERATIONS
            && layout.positions() <= 12
    };
    let mut over = BTreeSet::new();
    for layout in sweep().filter(within_other_rules) {
        let bytes = layout.script_bytes();
        if bytes > MAX_STANDARD_LOCK_SCRIPT {
            assert!(matches!(layout.validate(), Err(ScriptError::Layout(_))), "{layout:?}: {bytes} bytes");
            assert!(build_lock_script(&lock(&layout)).is_err());
            over.insert(bytes);
        } else {
            assert_eq!(layout.validate(), Ok(()), "{layout:?}: {bytes} bytes");
        }
    }
    assert_eq!(over.first(), Some(&(MAX_STANDARD_LOCK_SCRIPT + 1)), "{over:?}");
}

#[test]
fn the_published_layouts_have_the_sizes_of_their_scripts() {
    assert_eq!(LockLayout::level_80().script_bytes(), 1_985);
    assert_eq!(
        LockLayout { commitments: 88, pins: 6, lengths: [&[55][..], &[59; 7]].concat(), tags: None }.script_bytes(),
        2_176
    );
    assert_eq!(LockLayout { commitments: 141, pins: 0, lengths: vec![58], tags: None }.script_bytes(), 3_092);
    assert_eq!(LockLayout { commitments: 2, pins: 0, lengths: vec![59], tags: None }.script_bytes(), 100);
    assert_eq!(
        LockLayout { commitments: usize::MAX, pins: usize::MAX, lengths: vec![255; 3], tags: None }.script_bytes(),
        usize::MAX
    );
}
