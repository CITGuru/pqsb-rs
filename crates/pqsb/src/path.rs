//! A lock's seed from a seed phrase (the `bip32` and `bip39` features): where a lock sits under a BIP-39 seed, and
//! the 32 bytes [`crate::LockSecrets::derive`] takes for it.
//!
//! The path and the label below are this crate's own conventions, not a standard. Every step of a lock's path is
//! hardened, so a lock's seed comes from the phrase by hashing alone and from no public key: there is no extended
//! public key from which these addresses could be derived.

use bip32::{ChildNumber, DerivationPath, XPrv};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

use crate::Error;

pub const LOCK_PURPOSE: u32 = 7773;

const LOCK_SEED_LABEL: &[u8] = b"pqsb-rs lock seed v1";

/// The path of a lock: `m/7773'/coin'/account'/chain'/index'`, every step hardened. `coin` is SLIP-44's (0 for
/// Bitcoin, 1 for its test networks). Chain 0 holds the addresses shown for deposits, chain 1 the change addresses.
/// Each number must be below 2^31.
pub fn lock_path(coin: u32, account: u32, change: bool, index: u32) -> Result<DerivationPath, Error> {
    let mut path = DerivationPath::default();
    for step in [LOCK_PURPOSE, coin, account, u32::from(change), index] {
        path.push(ChildNumber::new(step, true).map_err(|_| Error::LockPath)?);
    }
    Ok(path)
}

fn check_path(path: &DerivationPath) -> Result<(), Error> {
    if path.is_empty() || path.iter().any(|step| !step.is_hardened()) {
        return Err(Error::LockPath);
    }
    Ok(())
}

/// The seed of the lock at `path` under a BIP-39 seed: the first 32 bytes of HMAC-SHA512, keyed with this crate's
/// label, of the BIP-32 secp256k1 node's private key and chain code. The node's own key is never the seed.
///
/// `path` must have at least one step and every step hardened, or it is refused with [`Error::LockPath`].
pub fn derive_lock_seed(bip39_seed: &[u8; 64], path: &DerivationPath) -> Result<Zeroizing<[u8; 32]>, Error> {
    check_path(path)?;
    let node = XPrv::derive_from_path(bip39_seed, path).map_err(|_| Error::Derivation)?;
    let private = Zeroizing::new(node.to_bytes());
    let chain_code = Zeroizing::new(node.attrs().chain_code);

    let mut mac = Hmac::<Sha512>::new_from_slice(LOCK_SEED_LABEL).map_err(|_| Error::Derivation)?;
    mac.update(private.as_slice());
    mac.update(chain_code.as_slice());
    let stretched = Zeroizing::new(<[u8; 64]>::from(mac.finalize().into_bytes()));
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(stretched.get(..32).ok_or(Error::Derivation)?);
    Ok(seed)
}

/// The seed of the lock at `path` under a BIP-39 seed phrase and its passphrase (empty for none). The phrase must be
/// a valid English BIP-39 phrase, or it is refused with [`Error::Phrase`].
#[cfg(feature = "bip39")]
pub fn derive_lock_seed_from_phrase(
    phrase: &str,
    passphrase: &str,
    path: &DerivationPath,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    check_path(path)?;
    let mnemonic = bip39::Mnemonic::parse(phrase).map_err(|_| Error::Phrase)?;
    let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
    derive_lock_seed(&seed, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[cfg(feature = "bip39")]
    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn every_step_of_a_lock_path_is_hardened() -> TestResult {
        let path = lock_path(1, 0, false, 5)?;
        assert_eq!(path.to_string(), "m/7773'/1'/0'/0'/5'");
        assert!(path.iter().all(|step| step.is_hardened()));
        assert_eq!(lock_path(0, 2, true, 0)?.to_string(), "m/7773'/0'/2'/1'/0'");
        assert_eq!(lock_path(1, 0, false, u32::MAX), Err(Error::LockPath));
        assert_eq!(lock_path(1, 1 << 31, false, 0), Err(Error::LockPath));
        Ok(())
    }

    #[test]
    fn a_seed_and_path_always_give_the_same_lock_seed() -> TestResult {
        let seed = [7u8; 64];
        let path = lock_path(1, 0, false, 0)?;
        assert_eq!(derive_lock_seed(&seed, &path)?, derive_lock_seed(&seed, &path)?);

        let first = derive_lock_seed(&seed, &path)?;
        for other in [
            lock_path(1, 0, false, 1)?,
            lock_path(1, 0, true, 0)?,
            lock_path(1, 1, false, 0)?,
            lock_path(0, 0, false, 0)?,
        ] {
            assert_ne!(derive_lock_seed(&seed, &other)?, first);
        }
        assert_ne!(derive_lock_seed(&[8u8; 64], &path)?, first);
        Ok(())
    }

    #[test]
    fn a_path_with_a_step_that_isnt_hardened_is_refused() -> TestResult {
        let seed = [7u8; 64];
        assert_eq!(derive_lock_seed(&seed, &DerivationPath::default()), Err(Error::LockPath));
        assert_eq!(derive_lock_seed(&seed, &"m".parse()?), Err(Error::LockPath));
        for path in ["m/7773'/1'/0'/0'/0", "m/7773/1'/0'/0'/0'", "m/7773'/1'/0'/0/0'", "m/0"] {
            assert_eq!(derive_lock_seed(&seed, &path.parse()?), Err(Error::LockPath), "{path}");
        }
        assert!(derive_lock_seed(&seed, &"m/7773'".parse()?).is_ok());
        Ok(())
    }

    #[test]
    fn a_lock_derived_at_a_path_is_the_lock_of_that_paths_seed() -> TestResult {
        use crate::{LockLayout, LockSecrets};

        let seed = [7u8; 64];
        let layout = LockLayout::level_80();
        let path = lock_path(1, 0, false, 3)?;
        let at = LockSecrets::derive_at(&seed, &path, &layout)?;
        let by_hand = LockSecrets::derive(&*derive_lock_seed(&seed, &path)?, &layout)?;
        assert_eq!(at.lock(), by_hand.lock());
        assert_eq!(at.script(), by_hand.script());

        let next = LockSecrets::derive_at(&seed, &lock_path(1, 0, false, 4)?, &layout)?;
        assert_ne!(next.script(), at.script());
        assert!(matches!(LockSecrets::derive_at(&seed, &"m/7773'/1'/0'/0'/3".parse()?, &layout), Err(Error::LockPath)));
        assert!(matches!(LockSecrets::derive_at(&seed, &DerivationPath::default(), &layout), Err(Error::LockPath)));
        let unspendable = LockLayout { commitments: 4, pins: 2, lengths: vec![59, 59], tags: None };
        assert!(matches!(LockSecrets::derive_at(&seed, &path, &unspendable), Err(Error::Layout(_))));
        Ok(())
    }

    #[test]
    fn the_lock_seed_is_not_the_nodes_own_key() -> TestResult {
        let seed = [7u8; 64];
        let path = lock_path(1, 0, false, 0)?;
        let node = XPrv::derive_from_path(&seed, &path)?;
        let lock_seed = derive_lock_seed(&seed, &path)?;
        assert_ne!(lock_seed.as_slice(), node.to_bytes().as_slice());
        assert_ne!(lock_seed.as_slice(), node.attrs().chain_code.as_slice());
        Ok(())
    }

    #[cfg(feature = "bip39")]
    #[test]
    fn a_phrase_and_path_always_give_the_same_lock_seed() -> TestResult {
        let path = lock_path(1, 0, false, 0)?;
        let first = derive_lock_seed_from_phrase(PHRASE, "", &path)?;
        assert_eq!(derive_lock_seed_from_phrase(PHRASE, "", &path)?, first);

        let bip39_seed = bip39::Mnemonic::parse(PHRASE)?.to_seed("");
        assert_eq!(derive_lock_seed(&bip39_seed, &path)?, first);

        assert_ne!(derive_lock_seed_from_phrase(PHRASE, "", &lock_path(1, 0, false, 1)?)?, first);
        assert_ne!(derive_lock_seed_from_phrase(PHRASE, "", &lock_path(1, 0, true, 0)?)?, first);
        assert_ne!(derive_lock_seed_from_phrase(PHRASE, "TREZOR", &path)?, first);

        let node = XPrv::derive_from_path(&bip39_seed, &path)?;
        assert_ne!(first.as_slice(), node.to_bytes().as_slice());
        Ok(())
    }

    #[cfg(feature = "bip39")]
    #[test]
    fn a_phrase_that_isnt_one_and_a_soft_path_are_refused() -> TestResult {
        let path = lock_path(1, 0, false, 0)?;
        assert_eq!(derive_lock_seed_from_phrase("abandon abandon abandon", "", &path), Err(Error::Phrase));
        let wrong = PHRASE.replace("about", "abandon");
        assert_eq!(derive_lock_seed_from_phrase(&wrong, "", &path), Err(Error::Phrase));
        assert_eq!(derive_lock_seed_from_phrase(PHRASE, "", &"m/7773'/1'/0'/0'/0".parse()?), Err(Error::LockPath));
        assert_eq!(derive_lock_seed_from_phrase(PHRASE, "", &DerivationPath::default()), Err(Error::LockPath));
        Ok(())
    }

    /// A regression value computed by this implementation, not an independent vector: it only shows that the
    /// derivation hasn't changed. The phrase is BIP-39's public test phrase and guards nothing.
    #[cfg(feature = "bip39")]
    #[test]
    fn the_lock_seed_of_the_test_phrase_has_not_changed() -> TestResult {
        use std::fmt::Write as _;

        let seed = derive_lock_seed_from_phrase(PHRASE, "", &"m/7773'/1'/0'/0'/0'".parse()?)?;
        let mut hex = String::with_capacity(seed.len() * 2);
        for byte in seed.iter() {
            let _ = write!(hex, "{byte:02x}");
        }
        assert_eq!(hex, "32f0ac2a5221b3a94b0077d7f2065d10e6ed79b70d205617e3ebb79fc5cb5bb7");
        Ok(())
    }
}
