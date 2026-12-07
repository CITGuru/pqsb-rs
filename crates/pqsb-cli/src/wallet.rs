//! The wallet's folder: a seed phrase, its passphrase if it has one, the record of the locks that have signed, and
//! the addresses handed out on each network.
//!
//! The phrase and the passphrase are kept as plain text, behind the file's permissions and nothing else.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use bitcoin::Network;
use pqsb::wallet::WalletAddress;
use pqsb::{FileRecord, Wallet as SdkWallet};
use zeroize::Zeroizing;

use crate::Failure;

/// More than any seed, phrase or passphrase file holds. A secret is read into one buffer of this size, so that no
/// copy of it is left behind by a buffer that grew.
const MAX_SECRET_BYTES: usize = 4096;
pub(crate) const STANDARD_INPUT: &str = "-";

#[derive(Debug)]
pub struct Wallet {
    home: PathBuf,
}

impl Wallet {
    pub fn at(home: Option<&Path>) -> Result<Self, Failure> {
        let home = match home {
            Some(given) => given.to_path_buf(),
            None => match std::env::var_os("PQSB_HOME").filter(|set| !set.is_empty()) {
                Some(set) => PathBuf::from(set),
                None => std::env::home_dir().ok_or("no home folder is known: give --home")?.join(".pqsb"),
            },
        };
        Ok(Self { home })
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn sdk(&self, network: Network) -> Result<SdkWallet, Failure> {
        if !self.home.join("phrase").try_exists()? {
            return Err(format!("there is no wallet in {}: `pqsb init` makes one", self.home.display()).into());
        }
        Ok(SdkWallet::open(&self.home, network)?)
    }

    /// Makes the wallet: a new phrase, or the one in `phrase`, which must come with `first_index`, the first index
    /// that phrase has never handed out.
    pub fn init(
        &self,
        phrase: Option<&Path>,
        passphrase: Option<&Path>,
        first_index: Option<u32>,
    ) -> Result<(), Failure> {
        match (phrase.is_some(), first_index) {
            (true, None) => {
                return Err("a restored phrase needs --first-index N: the first index it has never handed out (0 if \
                            it was never used). The wallet uses nothing below it"
                    .into());
            }
            (false, Some(_)) => return Err("--first-index is for a restored phrase: give --phrase-file".into()),
            _ => {}
        }
        if is_standard_input_twice(phrase, passphrase) {
            return Err("standard input can be the phrase or its passphrase, not both".into());
        }
        // Refuse before reading a secret from stdin. Initialization checks again under the wallet lock.
        if self.home.join("phrase").try_exists()? {
            return Err(format!("there is already a wallet in {}", self.home.display()).into());
        }
        let phrase = match phrase {
            Some(file) => {
                let given = read_secret(file)?;
                Some(Zeroizing::new(given.split_whitespace().collect::<Vec<_>>().join(" ")))
            }
            None => None,
        };
        let passphrase = match passphrase {
            Some(file) => {
                let given = read_secret(file)?;
                // A passphrase is every byte of itself: only the line ending an editor adds is taken off.
                let kept = given.strip_suffix('\n').unwrap_or(&given);
                Zeroizing::new(kept.strip_suffix('\r').unwrap_or(kept).to_owned())
            }
            None => Zeroizing::new(String::new()),
        };
        match &phrase {
            Some(words) => {
                SdkWallet::restore(&self.home, Network::Testnet4, words, &passphrase, first_index.unwrap_or(0))?
            }
            None => SdkWallet::create_with_passphrase(&self.home, Network::Testnet4, &passphrase)?,
        };
        Ok(())
    }

    pub fn record(&self) -> Result<FileRecord, Failure> {
        let folder = self.home.join("record");
        // Raw-seed signing can be used without initializing a phrase wallet.
        if !self.home.join("phrase").try_exists()? {
            make_folder(&folder)?;
        }
        Ok(FileRecord::in_folder(&folder)?)
    }

    pub fn locks(&self, network: Network) -> Result<Vec<WalletAddress>, Failure> {
        if !self.home.join("phrase").try_exists()? && !self.home.join(format!("{network}.locks")).try_exists()? {
            return Ok(Vec::new());
        }
        Ok(self.sdk(network)?.addresses()?)
    }
}

fn is_standard_input(path: &Path) -> bool {
    path == Path::new(STANDARD_INPUT)
}

fn is_standard_input_twice(one: Option<&Path>, other: Option<&Path>) -> bool {
    one.is_some_and(is_standard_input) && other.is_some_and(is_standard_input)
}

fn make_folder(folder: &Path) -> Result<(), Failure> {
    if folder.is_dir() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(folder).map_err(|e| format!("{} can't be made: {e}", folder.display()).into())
}

pub fn read_secret(file: &Path) -> Result<Zeroizing<String>, Failure> {
    let mut text = Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES));
    // One byte short of the buffer, so that it never grows and leaves a copy behind.
    let most = u64::try_from(MAX_SECRET_BYTES - 1)?;
    let read = if is_standard_input(file) {
        std::io::stdin().lock().take(most).read_to_string(&mut text)
    } else {
        File::open(file).and_then(|opened| opened.take(most).read_to_string(&mut text))
    };
    read.map_err(|e| format!("{} can't be read: {e}", file.display()))?;
    if text.trim().is_empty() {
        return Err(format!("{} is empty", file.display()).into());
    }
    if u64::try_from(text.len())? >= most {
        return Err(format!("{} is too long: a secret is at most {} bytes", file.display(), most - 1).into());
    }
    Ok(text)
}

pub fn read_seed(file: &Path) -> Result<Zeroizing<[u8; 32]>, Failure> {
    let text = read_secret(file)?;
    Ok(parse_seed(text.trim()).ok_or("the seed must be 64 hex characters (32 bytes)")?)
}

pub fn parse_seed(hex: &str) -> Option<Zeroizing<[u8; 32]>> {
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    for (byte, at) in seed.iter_mut().zip((0..64).step_by(2)) {
        *byte = u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()?;
    }
    Some(seed)
}
