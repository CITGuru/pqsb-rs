//! A local wallet of one-deposit addresses. The folder format and address allocation lock are shared with the CLI.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use zeroize::Zeroizing;

use crate::{
    Error, FileRecord, LockLayout, LockSecrets, SearchControl, SpendRecord, build_lock_address, build_lock_output,
    derive_lock_seed_from_phrase, lock_path, spend_lock,
};

/// A lock under the wallet's phrase. Deposit addresses use account zero and the external chain by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPosition {
    pub account: u32,
    pub change: bool,
    pub index: u32,
}

/// An entry in the wallet's address log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletAddress {
    pub position: LockPosition,
    pub address: String,
}

/// A BIP-39 wallet using a local folder for its phrase, issued addresses, and durable signing record.
#[derive(Debug)]
pub struct Wallet {
    folder: PathBuf,
    network: Network,
}

impl Wallet {
    /// Creates a new wallet with a randomly generated 24-word phrase. An existing wallet is refused.
    pub fn create(folder: impl AsRef<Path>, network: Network) -> Result<Self, Error> {
        Self::initialize(folder, network, None, "", 0)
    }

    /// Creates a new wallet whose generated phrase has a BIP-39 passphrase, which is part of every address.
    pub fn create_with_passphrase(folder: impl AsRef<Path>, network: Network, passphrase: &str) -> Result<Self, Error> {
        Self::initialize(folder, network, None, passphrase, 0)
    }

    /// Restores a wallet from an English phrase and its BIP-39 passphrase (`""` for none).
    ///
    /// A phrase restores keys, not the record of which locks have signed, and a lock that signs twice is no longer
    /// safe. `first_unused_index` is the first index this phrase has never handed out, on any account, chain or
    /// network: the wallet issues, derives and spends nothing below it. Give 0 only for a phrase that was never
    /// used. To keep spending earlier locks, reopen the original folder, which has their record.
    pub fn restore(
        folder: impl AsRef<Path>,
        network: Network,
        phrase: &str,
        passphrase: &str,
        first_unused_index: u32,
    ) -> Result<Self, Error> {
        Self::initialize(folder, network, Some(phrase), passphrase, first_unused_index)
    }

    fn initialize(
        folder: impl AsRef<Path>,
        network: Network,
        phrase: Option<&str>,
        passphrase: &str,
        first_index: u32,
    ) -> Result<Self, Error> {
        let generated;
        let phrase = match phrase {
            Some(phrase) => phrase,
            None => {
                generated = new_phrase()?;
                &generated
            }
        };
        if phrase.len() > MAX_SECRET_BYTES || passphrase.len() > MAX_SECRET_BYTES {
            return Err(Error::Wallet("phrase or passphrase is too long".into()));
        }
        derive_lock_seed_from_phrase(phrase, passphrase, &lock_path(0, 0, false, 0)?)?;
        let folder = folder.as_ref();
        private_folder(folder)?;
        let wallet = Self { folder: fs::canonicalize(folder).map_err(at(folder))?, network };
        let _held = wallet.hold()?;
        let phrase_file = wallet.folder.join("phrase");
        if phrase_file.try_exists().map_err(at(&phrase_file))? {
            return Err(Error::Wallet(format!("there is already a wallet in {}", folder.display())));
        }
        let passphrase_file = wallet.folder.join("passphrase");
        if passphrase_file.try_exists().map_err(at(&passphrase_file))? {
            return Err(Error::Wallet("a passphrase exists without a phrase".into()));
        }
        let first_index_file = wallet.folder.join(FIRST_INDEX_FILE);
        if first_index_file.try_exists().map_err(at(&first_index_file))? {
            return Err(Error::Wallet("a first index exists without a phrase".into()));
        }
        private_folder(&wallet.folder.join("record"))?;
        if first_index > 0 {
            write_private(&first_index_file, &format!("{first_index}\n"))?;
        }
        let check_file = wallet.folder.join(CHECK_FILE);
        if check_file.try_exists().map_err(at(&check_file))? {
            return Err(Error::Wallet("a fingerprint exists without a phrase".into()));
        }
        write_private(&check_file, &format!("{}\n", fingerprint(phrase.trim(), passphrase)?))?;
        if !passphrase.is_empty() {
            write_private(&passphrase_file, passphrase)?;
        }
        write_private(&phrase_file, phrase)?;
        sync_directory(&wallet.folder)?;
        Ok(wallet)
    }

    /// Opens an initialized folder, including one created by the CLI. Requires its existing signing record.
    pub fn open(folder: impl AsRef<Path>, network: Network) -> Result<Self, Error> {
        let folder = folder.as_ref();
        if !folder.join("phrase").is_file() {
            return Err(Error::Wallet(format!("there is no wallet in {}", folder.display())));
        }
        let wallet = Self { folder: fs::canonicalize(folder).map_err(at(folder))?, network };
        wallet.record()?;
        Ok(wallet)
    }

    fn record(&self) -> Result<FileRecord, Error> {
        FileRecord::in_folder(&self.folder.join("record"))
    }

    /// The first index this wallet may use: 0, or what [`Wallet::restore`] was given. A file that can't be read is
    /// an error, never a zero.
    pub fn first_index(&self) -> Result<u32, Error> {
        let path = self.folder.join(FIRST_INDEX_FILE);
        match fs::read_to_string(&path) {
            Ok(text) => text
                .strip_suffix('\n')
                .and_then(|number| number.parse().ok())
                .ok_or_else(|| Error::Wallet(format!("{} is damaged", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(at(&path)(e)),
        }
    }

    fn check_index(&self, index: u32) -> Result<(), Error> {
        let first = self.first_index()?;
        if index < first {
            return Err(Error::Wallet(format!(
                "index {index} may have signed before this phrase was restored: this wallet starts at index {first}"
            )));
        }
        Ok(())
    }

    fn hold(&self) -> Result<File, Error> {
        let path = self.folder.join("held");
        let file = private_options().write(true).create(true).truncate(false).open(&path).map_err(at(&path))?;
        file.lock().map_err(at(&path))?;
        Ok(file)
    }

    /// The phrase and its passphrase, checked against the wallet's fingerprint if it has one: a phrase or passphrase
    /// file that was changed gives other locks, and is refused before any of them is used.
    fn secrets(&self) -> Result<(Zeroizing<String>, Zeroizing<String>), Error> {
        let phrase_file = self.folder.join("phrase");
        let phrase = read_private(&phrase_file).map_err(at(&phrase_file))?;
        let passphrase_file = self.folder.join("passphrase");
        let passphrase = match read_private(&passphrase_file) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Zeroizing::new(String::new()),
            Err(e) => return Err(at(&passphrase_file)(e)),
        };
        let check_file = self.folder.join(CHECK_FILE);
        match fs::read_to_string(&check_file) {
            Ok(saved) if saved.trim_end() == fingerprint(phrase.trim(), &passphrase)? => {}
            Ok(_) => {
                return Err(Error::Wallet(
                    "the phrase or passphrase file is not the one this wallet was made with: its addresses would \
                     differ"
                        .into(),
                ));
            }
            // A wallet made before fingerprints has none.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(at(&check_file)(e)),
        }
        Ok((phrase, passphrase))
    }

    /// Reserves a fresh level-80 deposit address, saving its position before returning it. Its lock is the lock
    /// with pins, [`LockLayout::level_80`].
    pub fn next_address(&self) -> Result<String, Error> {
        Ok(self.reserve_address(0, false, None, &LockLayout::level_80())?.address)
    }

    /// Reserves a fresh level-80 deposit address whose lock is the lock with tags, [`LockLayout::tags_level_80`]:
    /// it signs in seconds where the lock with pins takes minutes, and it is the newer and less tried of the two.
    pub fn next_tags_address(&self) -> Result<String, Error> {
        Ok(self.reserve_address(0, false, None, &LockLayout::tags_level_80())?.address)
    }

    /// Which level-80 lock an issued address is: the lock with pins or the lock with tags. An address is one lock
    /// of one kind, so it is found by deriving each and comparing. An address made with any other layout is refused.
    pub fn layout_of(&self, issued: &WalletAddress) -> Result<LockLayout, Error> {
        for layout in [LockLayout::level_80(), LockLayout::tags_level_80()] {
            let secrets = self.lock_secrets(issued.position, &layout)?;
            if build_lock_address(self.network, secrets.script()) == issued.address {
                return Ok(layout);
            }
        }
        Err(Error::Wallet(format!(
            "{} is neither level-80 lock at its position: it has a layout of its own",
            issued.address
        )))
    }

    /// Issues an address on a specific account and chain. Naming an existing index returns its original address.
    pub fn reserve_address(
        &self,
        account: u32,
        change: bool,
        index: Option<u32>,
        layout: &LockLayout,
    ) -> Result<WalletAddress, Error> {
        let _held = self.hold()?;
        let addresses = self.read_addresses(self.network)?;
        let explicit_index = index.is_some();
        let first = self.first_index()?;
        let mut index = match index {
            Some(index) => index,
            None => {
                // Test networks use the same BIP-32 coin type. Their address prefixes can differ for the same lock.
                let mut next = next_index(&addresses, account, change);
                if self.network != Network::Bitcoin {
                    for sibling in [Network::Testnet, Network::Testnet4, Network::Signet, Network::Regtest] {
                        if sibling != self.network {
                            next = next.max(next_index(&self.read_addresses(sibling)?, account, change));
                        }
                    }
                }
                next.max(first)
            }
        };
        let record = self.record()?;
        let entry = loop {
            let position = LockPosition { account, change, index };
            let secrets = self.lock_secrets(position, layout)?;
            let id = sha256::Hash::hash(secrets.script()).to_byte_array();
            // A caller can sign by explicit index without first reserving its address.
            if explicit_index || record.read(&id).map_err(Error::Record)?.is_none() {
                break WalletAddress { position, address: build_lock_address(self.network, secrets.script()) };
            }
            index = index.checked_add(1).ok_or(Error::LockPath)?;
        };
        if let Some(existing) = addresses.iter().find(|old| old.position == entry.position) {
            if existing != &entry {
                return Err(Error::Wallet("the derived address differs from the saved address".into()));
            }
            return Ok(entry);
        }
        let path = self.address_file(self.network);
        let mut file =
            private_options().read(true).write(true).create(true).truncate(false).open(&path).map_err(at(&path))?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(at(&path))?;
        let whole = text.rfind('\n').map_or(0, |end| end + 1);
        file.set_len(whole as u64).map_err(at(&path))?;
        std::io::Seek::seek(&mut file, std::io::SeekFrom::End(0)).map_err(at(&path))?;
        let line = format!("{account} {} {index} {}\n", u32::from(change), entry.address);
        file.write_all(line.as_bytes()).and_then(|()| file.sync_all()).map_err(at(&path))?;
        sync_directory(&self.folder)?;
        Ok(entry)
    }

    pub fn addresses(&self) -> Result<Vec<WalletAddress>, Error> {
        let _held = self.hold()?;
        self.read_addresses(self.network)
    }

    fn address_file(&self, network: Network) -> PathBuf {
        self.folder.join(format!("{network}.locks"))
    }

    fn read_addresses(&self, network: Network) -> Result<Vec<WalletAddress>, Error> {
        let path = self.address_file(network);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(at(&path)(e)),
        };
        let damaged = || Error::Wallet(format!("{} is damaged", path.display()));
        // A last line with no end is one a crash cut short. Its address was never returned, so it was never handed
        // out: it is no entry, and the next address written takes its place.
        let whole = text.rfind('\n').map_or("", |end| text.get(..=end).unwrap_or_default());
        let mut entries = Vec::new();
        for line in whole.lines().filter(|line| !line.trim().is_empty()) {
            let mut parts = line.split_whitespace();
            let mut number = || parts.next().and_then(|part| part.parse::<u32>().ok()).ok_or_else(damaged);
            let (account, chain, index) = (number()?, number()?, number()?);
            let address = parts.next().ok_or_else(damaged)?;
            if chain > 1 || parts.next().is_some() {
                return Err(damaged());
            }
            entries.push(WalletAddress {
                position: LockPosition { account, change: chain == 1, index },
                address: address.to_owned(),
            });
        }
        Ok(entries)
    }

    /// Derives a lock for integrations that build their own transactions.
    pub fn lock_secrets(&self, position: LockPosition, layout: &LockLayout) -> Result<LockSecrets, Error> {
        self.check_index(position.index)?;
        let (phrase, passphrase) = self.secrets()?;
        let path =
            lock_path(u32::from(self.network != Network::Bitcoin), position.account, position.change, position.index)?;
        let seed = derive_lock_seed_from_phrase(phrase.trim(), &passphrase, &path)?;
        LockSecrets::derive(&seed, layout)
    }

    /// Spends one issued level-80 lock's funding output to a destination, less an absolute fee.
    /// The caller checks confirmation and unspent status. The returned transaction is ready for broadcast.
    ///
    /// The lock may be of either kind: which it is, is found from the address ([`Wallet::layout_of`]).
    ///
    /// The search takes minutes for a lock with pins and seconds for one with tags: `control` counts its tries and
    /// can stop it from another thread, which leaves the lock unsigned. Refused before the lock signs: a fee of zero or of more than half the output, a destination
    /// that would get dust, and a destination that is the lock itself or a lock of this wallet that has signed.
    /// [`Wallet::max_spend_vsize`] is the size to count a fee rate on.
    pub fn spend(
        &self,
        funding: &Transaction,
        vout: u32,
        destination: &str,
        fee: Amount,
        control: &SearchControl,
    ) -> Result<Transaction, Error> {
        let paid = funding.output.get(vout as usize).and_then(|coin| {
            Address::from_script(&coin.script_pubkey, self.network).ok().map(|address| address.to_string())
        });
        let issued = self.addresses()?;
        // An output that isn't an issued address, or is one of a layout of its own, is refused below.
        let layout = match issued.iter().find(|entry| Some(&entry.address) == paid.as_ref()).map(|d| self.layout_of(d))
        {
            Some(Ok(layout)) => layout,
            Some(Err(Error::Wallet(_))) | None => LockLayout::level_80(),
            Some(Err(why)) => return Err(why),
        };
        self.spend_with_layout(funding, vout, destination, fee, &layout, control)
    }

    /// The most virtual bytes a spend made by [`Wallet::spend`] to `destination` can take: multiply by a fee rate
    /// for a fee that is enough whatever the search finds.
    pub fn max_spend_vsize(&self, destination: &str, layout: &LockLayout) -> Result<u64, Error> {
        let invalid = |why: &str| Error::Transaction(why.into());
        let to = destination
            .parse::<Address<_>>()
            .map_err(|_| invalid("invalid destination address"))?
            .require_network(self.network)
            .map_err(|_| invalid("destination is for another network"))?
            .script_pubkey();
        layout.validate()?;
        // Version, input and output counts, and locktime: 10 bytes. An input without its witness: 41. An output: its
        // value, the length of its script, and its script.
        let bare = 10 + 41 + 8 + 1 + to.len();
        let witness = layout.max_witness_bytes(layout.script_bytes());
        let weight = bare.saturating_mul(4).saturating_add(2).saturating_add(witness);
        Ok(u64::try_from(weight.div_ceil(4)).unwrap_or(u64::MAX))
    }

    /// Spends a deposit issued with a custom layout.
    pub fn spend_with_layout(
        &self,
        funding: &Transaction,
        vout: u32,
        destination: &str,
        fee: Amount,
        layout: &LockLayout,
        control: &SearchControl,
    ) -> Result<Transaction, Error> {
        let invalid = |why: &str| Error::Transaction(why.into());
        let coin =
            funding.output.get(vout as usize).ok_or_else(|| invalid("the funding transaction has no such output"))?;
        let address = Address::from_script(&coin.script_pubkey, self.network)
            .map_err(|_| invalid("the funding output has no wallet address"))?
            .to_string();
        let issued = self.addresses()?;
        let deposit = issued
            .iter()
            .find(|entry| entry.address == address)
            .ok_or_else(|| invalid("the funding output is not an issued wallet address"))?;
        let secrets = self.lock_secrets(deposit.position, layout)?;
        if coin.script_pubkey.as_bytes() != build_lock_output(secrets.script()) {
            return Err(invalid("the funding output differs from the derived lock"));
        }
        let to = destination
            .parse::<Address<_>>()
            .map_err(|_| invalid("invalid destination address"))?
            .require_network(self.network)
            .map_err(|_| invalid("destination is for another network"))?
            .script_pubkey();
        if to == coin.script_pubkey {
            return Err(invalid("the destination is the lock being spent"));
        }

        let record = self.record()?;
        for entry in &issued {
            let Ok(own) = entry.address.parse::<Address<_>>() else { continue };
            let own = own.assume_checked().script_pubkey();
            if own != to {
                continue;
            }
            let id: [u8; 32] = own
                .as_bytes()
                .get(2..)
                .and_then(|program| program.try_into().ok())
                .ok_or_else(|| invalid("an issued address is not a lock's"))?;
            if record.read(&id).map_err(Error::Record)?.is_some() {
                return Err(invalid("the destination is a lock of this wallet that has already signed"));
            }
        }
        if fee == Amount::ZERO {
            return Err(invalid("the fee must be positive"));
        }
        if fee > coin.value / 2 {
            return Err(invalid("the fee is more than half the funding output's value"));
        }
        let value = coin.value.checked_sub(fee).ok_or_else(|| invalid("the fee exceeds the funding output's value"))?;
        if value < to.minimal_non_dust() {
            return Err(invalid("the destination output would be dust"));
        }
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(funding.compute_txid(), vout),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
                witness: Witness::new(),
            }],
            output: vec![TxOut { value, script_pubkey: to }],
        };
        spend_lock(&secrets, &mut tx, 0, coin.value.to_sat(), &mut self.record()?, control)?;
        Ok(tx)
    }
}

fn next_index(addresses: &[WalletAddress], account: u32, change: bool) -> u32 {
    addresses
        .iter()
        .map(|a| a.position)
        .filter(|p| p.account == account && p.change == change)
        .map(|p| p.index.saturating_add(1))
        .max()
        .unwrap_or(0)
}

const MAX_SECRET_BYTES: usize = 4094;
const FIRST_INDEX_FILE: &str = "first-index";
const CHECK_FILE: &str = "fingerprint";

/// What tells one phrase and passphrase from another without telling either: the SHA-256 of a label and the lock
/// seed at a path no lock uses, the last index of the last account's change chain on the main network.
fn fingerprint(phrase: &str, passphrase: &str) -> Result<String, Error> {
    use std::fmt::Write as _;

    const LAST: u32 = (1 << 31) - 1;
    let seed = derive_lock_seed_from_phrase(phrase, passphrase, &lock_path(0, LAST, true, LAST)?)?;
    let mut hashed = sha256::Hash::engine();
    bitcoin::hashes::HashEngine::input(&mut hashed, b"pqsb-rs wallet fingerprint v1");
    bitcoin::hashes::HashEngine::input(&mut hashed, seed.as_slice());
    let digest = sha256::Hash::from_engine(hashed).to_byte_array();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

fn at(path: &Path) -> impl Fn(std::io::Error) -> Error {
    move |error| Error::Wallet(format!("{}: {error}", path.display()))
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

fn new_phrase() -> Result<Zeroizing<String>, Error> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(entropy.as_mut_slice()).map_err(|e| Error::Wallet(e.to_string()))?;
    let mnemonic = bip39::Mnemonic::from_entropy(entropy.as_slice()).map_err(|_| Error::Phrase)?;
    let mut phrase = Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES));
    for word in mnemonic.words() {
        if !phrase.is_empty() {
            phrase.push(' ');
        }
        phrase.push_str(word);
    }
    Ok(phrase)
}

fn read_private(path: &Path) -> std::io::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::with_capacity(MAX_SECRET_BYTES + 1));
    File::open(path)?.take((MAX_SECRET_BYTES + 1) as u64).read_to_string(&mut text)?;
    if text.len() > MAX_SECRET_BYTES || text.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid wallet secret file length"));
    }
    Ok(text)
}

fn private_folder(path: &Path) -> Result<(), Error> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path).map_err(at(path))
}

fn write_private(path: &Path, text: &str) -> Result<(), Error> {
    let parent = path.parent().ok_or_else(|| Error::Wallet("missing wallet folder".into()))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(at(parent))?;
    temp.write_all(text.as_bytes()).and_then(|()| temp.as_file().sync_all()).map_err(at(path))?;
    temp.persist_noclobber(path).map_err(|e| at(path)(e.error))?;
    Ok(())
}

fn sync_directory(_path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    File::open(_path).and_then(|dir| dir.sync_all()).map_err(at(_path))?;
    Ok(())
}
