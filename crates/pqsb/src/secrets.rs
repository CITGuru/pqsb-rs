//! A lock's secrets from a seed: its scalars and its ordinary key, and from them its public description.
//!
//! The same seed and layout always give the same lock, so restoring the seed restores the lock. Each scalar lies in a
//! cell of its own, the cells in a secret order, so that the windows the predicate tests around `±s` never overlap:
//! with `L` the widest window of the layout, every two of the `2N` signed scalars are more than `2L` apart around the
//! circle (the paper's section 5.2.1). Each scalar keeps more than 2^200 values of its own.

use bitcoin::hashes::{Hash, hash160, sha256};
use hmac::{Hmac, KeyInit, Mac};
use k256::Scalar;
use k256::ecdsa::SigningKey;
use k256::ecdsa::signature::hazmat::PrehashSigner;
use pqsb_script::{Lock, LockLayout, build_lock_script};
use sha2::Sha512;
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::bytes::{
    Number, ORDER, add, bit_length, der_signature, divide, halve, keep_low_bits, multiply, number, power_of_two,
    subtract,
};
use crate::predicate::{Constants, SHORT_SIGNATURE_OVERHEAD, opening, to_scalar};

const MIN_SCALAR_BITS: usize = 200;

/// A lock's secrets. Never printed, and zeroed when dropped.
pub struct LockSecrets {
    layout: LockLayout,
    scalars: Zeroizing<Vec<Number>>,
    openings: Zeroizing<Vec<Vec<u8>>>,
    key: Zeroizing<[u8; 32]>,
    lock: Lock,
    script: Vec<u8>,
    constants: Constants,
}

impl std::fmt::Debug for LockSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockSecrets").field("layout", &self.layout).finish_non_exhaustive()
    }
}

impl LockSecrets {
    pub fn derive(seed: &[u8; 32], layout: &LockLayout) -> Result<Self, Error> {
        layout.validate()?;
        let invalid = |why: &str| Error::Layout(why.into());
        let constants = Constants::new().ok_or_else(|| invalid("the curve's constants"))?;
        let stream = Stream::new(seed, layout);
        let count = u32::try_from(layout.commitments).map_err(|_| invalid("too many commitments"))?;

        // L is the widest window: a short signature of the longest length the layout asks has a second number of
        // `b` bytes, below 2^(8b − 1).
        let longest = layout.lengths.iter().copied().max().ok_or_else(|| invalid("no positions"))?;
        let bytes = usize::from(longest).checked_sub(SHORT_SIGNATURE_OVERHEAD).filter(|b| (2..=31).contains(b));
        let lowest = power_of_two(8 * bytes.ok_or_else(|| invalid("a short signature length out of range"))? - 1);
        let window = subtract(&lowest, &number(1)).ok_or_else(|| invalid("the window"))?;

        // Scalars lie in L < s ≤ (q − 1) / 2 − L, cut into one cell a commitment. A cell's free part leaves 2L + 1
        // between it and the next.
        let highest = subtract(&halve(&ORDER), &window).ok_or_else(|| invalid("the window is too wide"))?;
        let range = subtract(&highest, &lowest).and_then(|r| add(&r, &number(1)));
        let width = range.and_then(|r| divide(&r, count)).ok_or_else(|| invalid("no room for the scalars"))?;
        let gap = multiply(&window, 2).and_then(|g| add(&g, &number(1))).ok_or_else(|| invalid("the window"))?;
        let free = subtract(&width, &gap).ok_or_else(|| invalid("too many commitments for this window"))?;
        if bit_length(&free) <= MIN_SCALAR_BITS {
            return Err(invalid("the cells are too narrow"));
        }

        let cells = stream.shuffled(count)?;
        let mut scalars = Zeroizing::new(Vec::with_capacity(layout.commitments));
        for (index, cell) in (0u32..).zip(cells.iter()) {
            let within = stream.below(b"scalar", index, &free)?;
            let offset = Zeroizing::new(multiply(&width, *cell).ok_or_else(|| invalid("a scalar out of range"))?);
            let start = Zeroizing::new(add(&lowest, &offset).ok_or_else(|| invalid("a scalar out of range"))?);
            let scalar = Zeroizing::new(add(&start, &within).ok_or_else(|| invalid("a scalar out of range"))?);
            scalars.push(*scalar);
        }

        let key = stream.key()?;
        let signing = SigningKey::from_slice(key.as_slice()).map_err(|_| Error::Signing)?;
        let public: [u8; 33] =
            signing.verifying_key().to_sec1_point(true).as_bytes().try_into().map_err(|_| Error::Signing)?;

        let mut openings: Zeroizing<Vec<Vec<u8>>> = Zeroizing::new(Vec::with_capacity(layout.commitments));
        for scalar in scalars.iter() {
            openings.push(opening(&constants, &to_scalar(scalar)));
        }
        let commitments = openings.iter().map(|o| hash160::Hash::hash(o).to_byte_array()).collect();
        let lock = Lock { layout: layout.clone(), commitments, key: public };
        let script = build_lock_script(&lock)?;
        Ok(Self { layout: layout.clone(), scalars, openings, key, lock, script, constants })
    }

    #[cfg(feature = "bip32")]
    pub fn derive_at(bip39_seed: &[u8; 64], path: &bip32::DerivationPath, layout: &LockLayout) -> Result<Self, Error> {
        Self::derive(&*crate::path::derive_lock_seed(bip39_seed, path)?, layout)
    }

    pub fn lock(&self) -> &Lock {
        &self.lock
    }

    pub fn script(&self) -> &[u8] {
        &self.script
    }

    pub(crate) fn layout(&self) -> &LockLayout {
        &self.layout
    }

    pub(crate) fn constants(&self) -> &Constants {
        &self.constants
    }

    pub(crate) fn scalars(&self) -> impl Iterator<Item = Scalar> + '_ {
        self.scalars.iter().map(to_scalar)
    }

    pub(crate) fn opening(&self, entry: usize) -> Option<&[u8]> {
        self.openings.get(entry).map(Vec::as_slice)
    }

    pub(crate) fn tag(&self, entry: usize) -> Option<[u8; 32]> {
        self.opening(entry).map(|o| sha256::Hash::hash(o).to_byte_array())
    }

    pub(crate) fn sign(&self, digest: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let signing = SigningKey::from_slice(self.key.as_slice()).map_err(|_| Error::Signing)?;
        let signature: k256::ecdsa::Signature = signing.sign_prehash(digest).map_err(|_| Error::Signing)?;
        let bytes = signature.normalize_s().to_bytes();
        let (r, s) = bytes.split_at_checked(32).ok_or(Error::Signing)?;
        let number = |part: &[u8]| Number::try_from(part).map_err(|_| Error::Signing);
        Ok(der_signature(&number(r)?, &number(s)?))
    }
}

struct Stream<'a> {
    seed: &'a [u8; 32],
    layout: Vec<u8>,
}

impl<'a> Stream<'a> {
    fn new(seed: &'a [u8; 32], layout: &LockLayout) -> Self {
        let mut bytes = b"pqsb-rs/v1".to_vec();
        for n in [layout.commitments, layout.pins, layout.lengths.len()] {
            bytes.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
        }
        bytes.extend_from_slice(&layout.lengths);
        // A lock with tags draws from a stream of its own. A lock with pins adds nothing here: its stream is as it was.
        if let Some(tags) = &layout.tags {
            bytes.extend_from_slice(b"tags");
            for text in [&tags.schedule, &tags.joins] {
                bytes.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
                bytes.extend_from_slice(text.as_bytes());
            }
        }
        Self { seed, layout: bytes }
    }

    fn draw(&self, label: &[u8], index: u32, attempt: u32) -> Result<Zeroizing<[u8; 64]>, Error> {
        let mut mac = Hmac::<Sha512>::new_from_slice(self.seed).map_err(|_| Error::Signing)?;
        mac.update(&self.layout);
        mac.update(&[u8::try_from(label.len()).unwrap_or(u8::MAX)]);
        mac.update(label);
        mac.update(&index.to_be_bytes());
        mac.update(&attempt.to_be_bytes());
        let mut out = Zeroizing::new([0u8; 64]);
        let mut drawn = mac.finalize().into_bytes();
        out.copy_from_slice(&drawn);
        drawn.as_mut_slice().zeroize();
        Ok(out)
    }

    fn first_number(bytes: &[u8; 64]) -> Result<Zeroizing<Number>, Error> {
        let half = bytes.get(..32).ok_or(Error::Signing)?;
        Ok(Zeroizing::new(Number::try_from(half).map_err(|_| Error::Signing)?))
    }

    fn below(&self, label: &[u8], index: u32, limit: &Number) -> Result<Zeroizing<Number>, Error> {
        let bits = bit_length(limit);
        for attempt in 0..u32::MAX {
            let drawn = self.draw(label, index, attempt)?;
            let candidate = Zeroizing::new(keep_low_bits(&*Self::first_number(&drawn)?, bits));
            if *candidate < *limit {
                return Ok(candidate);
            }
        }
        Err(Error::Layout("no scalar could be drawn".into()))
    }

    fn shuffled(&self, count: u32) -> Result<Zeroizing<Vec<u32>>, Error> {
        let mut cells = Zeroizing::new((0..count).collect::<Vec<u32>>());
        for last in (1..count).rev() {
            let chosen = self.below(b"cell", last, &number(u64::from(last) + 1))?;
            let chosen = chosen.get(28..).and_then(|low| <[u8; 4]>::try_from(low).ok()).map(u32::from_be_bytes);
            cells.swap(last as usize, chosen.ok_or(Error::Signing)? as usize);
        }
        Ok(cells)
    }

    fn key(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        for attempt in 0..u32::MAX {
            let candidate = Self::first_number(&*self.draw(b"key", 0, attempt)?)?;
            if *candidate != [0u8; 32] && *candidate < ORDER {
                return Ok(candidate);
            }
        }
        Err(Error::Signing)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::subtract;

    fn test_layout() -> LockLayout {
        LockLayout::level_80()
    }

    /// Reference vectors for the seed `[7; 32]`. Python's HMAC-SHA512 and integer arithmetic
    /// supplied the v1 scalars and ordinary key. `EspressoSystems/PQSB` at `944bc93` built the
    /// scripts with `qsb2.p2wsh_pins.PinLock`, which takes the scalars in top-of-stack order
    /// (the reverse of our push order). Each expected value is SHA-256 of that script.
    #[test]
    fn seeded_scripts_match_espresso_at_every_published_segwit_level() -> Result<(), Error> {
        let vectors: &[(u8, usize, usize, &[u8], &str)] = &[
            (
                64,
                79,
                4,
                &[58, 59, 59, 59, 59, 59, 59, 59, 59],
                "fafd76b983e909f56638862c4c5f279113018a8355474a5b38aa57dac591fa2a",
            ),
            (
                72,
                79,
                4,
                &[57, 59, 59, 59, 59, 59, 59, 59, 59],
                "dd593082a2a1ce7de55622746a0e5840c42f41da8a7aa899f4823d3b521f57d2",
            ),
            (
                80,
                79,
                4,
                &[56, 59, 59, 59, 59, 59, 59, 59, 59],
                "0596c58c88c1158a64af08ca4514d284c2f85aa9e6074fb09b1c5aefc394aed4",
            ),
            (
                87,
                88,
                6,
                &[55, 59, 59, 59, 59, 59, 59, 59],
                "73f785b448be0231b54356c61098e201172e023e5cd9c52be2b2b478574bfeb4",
            ),
            (
                88,
                79,
                4,
                &[55, 59, 59, 59, 59, 59, 59, 59, 59],
                "19c3a8f1d9d8051d6a71477cecb474fd8a57badcbb8f4470ed2356a3e98e6fb3",
            ),
            (
                95,
                88,
                6,
                &[55, 58, 59, 59, 59, 59, 59, 59],
                "63e002f39eed6eb45fc5ea35d87e56721282cf5b2a6dccbe33652a47635b1c41",
            ),
        ];
        for &(level, commitments, pins, lengths, expected) in vectors {
            let layout = LockLayout { commitments, pins, lengths: lengths.to_vec(), tags: None };
            let secrets = LockSecrets::derive(&[7; 32], &layout)?;
            assert_eq!(sha256::Hash::hash(secrets.script()).to_string(), expected, "level {level}");
        }
        Ok(())
    }

    #[test]
    fn a_seed_always_gives_the_same_lock() -> Result<(), Error> {
        let one = LockSecrets::derive(&[7; 32], &test_layout())?;
        let again = LockSecrets::derive(&[7; 32], &test_layout())?;
        assert_eq!(one.lock(), again.lock());
        assert_eq!(one.script(), again.script());

        let other = LockSecrets::derive(&[8; 32], &test_layout())?;
        assert_ne!(one.lock().key, other.lock().key);
        assert!(one.lock().commitments.iter().all(|c| !other.lock().commitments.contains(c)));

        let level_72 = LockLayout { lengths: [&[57][..], &[59; 8]].concat(), ..test_layout() };
        let cut = LockSecrets::derive(&[7; 32], &level_72)?;
        assert!(one.lock().commitments.iter().all(|c| !cut.lock().commitments.contains(c)));
        Ok(())
    }

    #[test]
    fn scalars_keep_their_windows_apart() -> Result<(), Box<dyn std::error::Error>> {
        let secrets = LockSecrets::derive(&[3; 32], &test_layout())?;
        let window = subtract(&power_of_two(247), &number(1)).ok_or("window")?;
        let twice = multiply(&window, 2).ok_or("twice")?;
        let half_order = halve(&ORDER);

        let mut sorted: Vec<Number> = secrets.scalars.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted.len(), 79);
        for pair in sorted.windows(2) {
            let [low, high] = pair else { return Err("pair".into()) };
            assert!(subtract(high, low).ok_or("order")? > twice, "two scalars within 2L");
        }
        let (lowest, highest) = (sorted.first().ok_or("none")?, sorted.last().ok_or("none")?);
        assert!(*lowest > window);
        assert!(subtract(&half_order, highest).ok_or("above half the order")? >= window);

        assert_ne!(sorted, secrets.scalars.to_vec());
        Ok(())
    }

    #[test]
    fn commitments_are_the_hashes_of_openings_of_sixty_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let secrets = LockSecrets::derive(&[5; 32], &test_layout())?;
        for (entry, commitment) in secrets.lock().commitments.iter().enumerate() {
            let opening = secrets.opening(entry).ok_or("no opening")?;
            assert!(opening.len() == 59 || opening.len() == 60);
            assert_eq!(opening.last(), Some(&1));
            assert_eq!(hash160::Hash::hash(opening).to_byte_array(), *commitment);
        }
        assert!(format!("{secrets:?}").len() < 200, "secrets are never printed");
        Ok(())
    }

    #[test]
    fn layouts_with_no_room_are_refused() {
        let wide = LockLayout { lengths: vec![73; 9], ..test_layout() };
        assert!(matches!(LockSecrets::derive(&[1; 32], &wide), Err(Error::Layout(_))));
    }
}
