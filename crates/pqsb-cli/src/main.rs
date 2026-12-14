//! `pqsb`: a wallet of level-80 locks. It keeps a seed phrase and the record of the locks that have signed in one
//! folder, hands out a new address for each deposit, and spends a lock's coin. It asks an Esplora server for the coin
//! and sends the spend through it, when asked to.
//!
//! Secrets are read from files or standard input, never from the command line, which the shell keeps in its history
//! and shows to other processes. Only public data is printed: addresses, and signed transactions.
//!
//! The construction and this implementation are experimental and unaudited. The main network is there to be asked
//! for, and never the default.

mod chain;
mod wallet;

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize_hex, serialize, serialize_hex};
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use clap::{Args, Parser, Subcommand, ValueEnum};
use pqsb::{
    LockLayout, LockSecrets, LockSpend, SearchControl, SpendRecord, build_lock_address, build_lock_output,
    cancel_spend, spend_lock, spend_lock_multi,
};

use crate::chain::{Coin, Server};
use crate::wallet::{STANDARD_INPUT, Wallet, read_seed};
use pqsb::lock_path;
use pqsb::wallet::LockPosition as Place;

type Failure = Box<dyn std::error::Error>;

#[derive(Debug, Parser)]
#[command(
    name = "pqsb",
    version,
    about = "Quantum-safe Bitcoin locks (PQSB-segwit): a wallet of them",
    after_help = "Experimental and unaudited: not for funds you can't lose. A lock signs once, takes one deposit, and \
                  its spend can't be fee-bumped."
)]
struct Cli {
    /// The network. It also sets a lock's path under the phrase: coin 0 on bitcoin, 1 on the test networks
    #[arg(long, global = true, value_enum, default_value_t = Net::Testnet4)]
    network: Net,
    /// The wallet's folder [default: $PQSB_HOME, or ~/.pqsb]
    #[arg(long, global = true, value_name = "FOLDER")]
    home: Option<PathBuf>,
    /// The Esplora server asked for a lock's coin and sent its spend, as the address of its API [default:
    /// $PQSB_SERVER, or mempool.space's for the network; none on regtest]
    #[arg(long, global = true, value_name = "URL")]
    server: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Make the wallet: a new seed phrase of 24 words, or one you have
    Init(InitArgs),
    /// Print a new lock's address. Pay it one coin, once
    Address(PlaceArgs),
    /// List the addresses handed out, and which of their locks have signed
    List,
    /// Send a lock's whole coin to an address, less the fee, and print the signed transaction. Takes minutes
    Spend(SpendArgs),
    /// Sign a transaction built elsewhere, and print it. Takes minutes
    Sign(SignArgs),
    /// Send a signed transaction to the network through the server
    Broadcast(BroadcastArgs),
    /// Cancel the transaction a lock signed but that was never broadcast, so the lock can sign another
    Cancel(CancelArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Net {
    /// The main network: real funds, on code nobody has audited
    #[value(alias = "mainnet")]
    Bitcoin,
    Testnet4,
    Testnet,
    Signet,
    Regtest,
}

impl Net {
    fn coin(self) -> u32 {
        u32::from(self != Self::Bitcoin)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Testnet4 => "testnet4",
            Self::Testnet => "testnet",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    fn public_server(self) -> Option<&'static str> {
        match self {
            Self::Bitcoin => Some("https://mempool.space/api"),
            Self::Testnet4 => Some("https://mempool.space/testnet4/api"),
            Self::Testnet => Some("https://mempool.space/testnet/api"),
            Self::Signet => Some("https://mempool.space/signet/api"),
            Self::Regtest => None,
        }
    }
}

impl From<Net> for Network {
    fn from(net: Net) -> Self {
        match net {
            Net::Bitcoin => Self::Bitcoin,
            Net::Testnet4 => Self::Testnet4,
            Net::Testnet => Self::Testnet,
            Net::Signet => Self::Signet,
            Net::Regtest => Self::Regtest,
        }
    }
}

#[derive(Debug, Args)]
struct InitArgs {
    /// A file holding a BIP-39 seed phrase to restore (- for standard input), in place of a new one
    #[arg(long, value_name = "FILE")]
    phrase_file: Option<PathBuf>,
    /// A file holding the phrase's passphrase (- for standard input): everything in it but one last line ending. It
    /// is kept in the wallet, and it is part of every address
    #[arg(long, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
    /// With --phrase-file: the first index the phrase has never handed out, on any account or network (0 if it was
    /// never used). A phrase restores no record of which locks have signed, so the wallet uses nothing below it
    #[arg(long, value_name = "N")]
    first_index: Option<u32>,
}

#[derive(Debug, Args)]
struct PlaceArgs {
    /// The lock's index on its chain. Without one, `address` takes the next not handed out
    #[arg(long)]
    index: Option<u32>,
    /// The account under the phrase [default: 0]
    #[arg(long)]
    account: Option<u32>,
    /// The chain of change addresses, not the chain of deposit addresses
    #[arg(long)]
    change: bool,
    /// A file holding a lock's own 32-byte seed as 64 hex characters (- for standard input), in place of the
    /// wallet's phrase: one seed is one lock
    #[arg(long, value_name = "FILE", conflicts_with_all = ["index", "account", "change"])]
    seed_file: Option<PathBuf>,
    /// The kind of lock: `pins` [the default], or `tags`, which signs in seconds, not minutes, makes a spend about
    /// 120 vB larger, and is the newer and less tried of the two. They are different addresses. With --from, the
    /// kind is found from the address
    #[arg(long, value_enum, value_name = "KIND")]
    kind: Option<Kind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Kind {
    Pins,
    Tags,
}

impl Kind {
    fn layout(self) -> LockLayout {
        match self {
            Self::Pins => LockLayout::level_80(),
            Self::Tags => LockLayout::tags_level_80(),
        }
    }

    /// The layouts a lock named without its kind may have: with pins first, the default.
    fn layouts(kind: Option<Self>) -> Vec<LockLayout> {
        kind.map_or_else(|| vec![Self::Pins.layout(), Self::Tags.layout()], |kind| vec![kind.layout()])
    }
}

#[derive(Debug, Args)]
struct LockArgs {
    /// The lock's address, as `address` printed it and `list` shows it
    #[arg(long, value_name = "ADDRESS")]
    from: Option<String>,
    #[command(flatten)]
    place: PlaceArgs,
}

#[derive(Debug, Args)]
struct SpendArgs {
    #[command(flatten)]
    lock: LockArgs,
    /// The lock's coin: the transaction that paid the address and which of its outputs, as TXID:N. Without one, the
    /// server is asked for the one coin at the lock's address
    #[arg(long, value_name = "TXID:N")]
    coin: Option<OutPoint>,
    /// What the coin is worth, in satoshis: with it, the server isn't asked about the coin. A wrong amount gives a
    /// spend Bitcoin rejects, and the lock has then signed
    #[arg(long, value_name = "SATS", requires = "coin")]
    amount: Option<u64>,
    /// The address that gets the coin, less the fee and what --pay sends elsewhere
    #[arg(long, value_name = "ADDRESS")]
    to: String,
    /// Another output: an address and what it gets, in satoshis. May be given more than once
    #[arg(long, value_name = "ADDRESS=SATS")]
    pay: Vec<String>,
    /// The fee, in satoshis
    #[arg(long, value_name = "SATS", conflicts_with = "fee_rate", required_unless_present = "fee_rate")]
    fee: Option<u64>,
    /// The fee, in satoshis a virtual byte of the largest the spend can be (about 1,060 vB, or 1,180 for a lock with
    /// tags)
    #[arg(long, value_name = "SATS/VB")]
    fee_rate: Option<f64>,
    /// Let the fee be more than half the coin. Without it, such a fee is refused before the lock signs
    #[arg(long)]
    allow_high_fee: bool,
    /// Send the signed transaction to the network through the server
    #[arg(long)]
    broadcast: bool,
    /// Sign even if the lock already signed another transaction that was never broadcast, cancelling it
    #[arg(long)]
    multi: bool,
}

#[derive(Debug, Args)]
struct SignArgs {
    #[command(flatten)]
    lock: LockArgs,
    /// The unsigned transaction in hex, or - to read it from standard input. Its inputs, their sequence numbers and
    /// its outputs are signed as they stand: only its locktime and the lock input's sequence number are set
    #[arg(value_name = "TX")]
    tx: String,
    /// Which of the transaction's inputs spends the lock's coin
    #[arg(long, default_value_t = 0)]
    input: usize,
    /// What the lock's coin is worth, in satoshis. Without it, the server is asked for the coin's transaction. A
    /// wrong amount gives a spend Bitcoin rejects, and the lock has then signed
    #[arg(long, value_name = "SATS")]
    amount: Option<u64>,
    /// Send the signed transaction to the network through the server
    #[arg(long)]
    broadcast: bool,
    /// Sign even if the lock already signed another transaction that was never broadcast, cancelling it
    #[arg(long)]
    multi: bool,
}

#[derive(Debug, Args)]
struct CancelArgs {
    #[command(flatten)]
    lock: LockArgs,
    /// Cancel without checking with the server that the lock's coin is unspent
    #[arg(long)]
    offline: bool,
}

#[derive(Debug, Args)]
struct BroadcastArgs {
    /// The signed transaction in hex, or - to read it from standard input
    #[arg(value_name = "TX")]
    tx: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("pqsb: {why}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<(), Failure> {
    let wallet = Wallet::at(cli.home.as_deref())?;
    let net = cli.network;
    let server = || server_of(cli.server.as_deref(), net);
    if net == Net::Bitcoin && !matches!(cli.command, Command::Init(_)) {
        eprintln!("warning: the main network. This is experimental and unaudited: funds sent to a lock may be lost");
    }
    match &cli.command {
        Command::Init(init) => {
            wallet.init(init.phrase_file.as_deref(), init.passphrase_file.as_deref(), init.first_index)?;
            let home = wallet.home().display();
            eprintln!("the wallet is in {home}");
            eprintln!("its seed phrase is in {home}/phrase, as plain text: copy it somewhere safe, it is every lock");
            eprintln!("its record of the locks that have signed is in {home}/record: a lock whose entry is lost can");
            eprintln!("sign twice, so keep the folder, and never spend a lock from two copies of the wallet");
            if init.phrase_file.is_some() {
                eprintln!("a restored phrase comes without its record: don't spend a lock it may have spent before");
            }
        }
        Command::Address(place) => {
            let layout = place.kind.unwrap_or(Kind::Pins).layout();
            println!("{}", address(&wallet, net, &layout, place)?);
        }
        Command::List => list(&wallet, net)?,
        Command::Spend(spend) => {
            let secrets = find_lock(&wallet, net, &Kind::layouts(spend.lock.place.kind), &spend.lock)?;
            let through = if spend.broadcast { Some(server()?) } else { None };
            let coin = match (spend.coin, spend.amount) {
                (Some(outpoint), Some(amount)) => Coin { outpoint, amount },
                (wanted, _) => {
                    let (asked, address) = (server()?, build_lock_address(net.into(), secrets.script()));
                    eprintln!("asking {} for the coin at {address}", asked.name());
                    asked.coin(&address, &build_lock_output(secrets.script()), wanted)?
                }
            };
            let mut record = wallet.record()?;
            let tx = send(&secrets, net, spend, &coin, &mut record)?;
            println!("{}", serialize_hex(&tx));
            publish(through.as_ref(), &tx)?;
        }
        Command::Sign(sign) => {
            if sign.tx == STANDARD_INPUT
                && sign.lock.place.seed_file.as_deref().is_some_and(|file| file.as_os_str() == STANDARD_INPUT)
            {
                return Err("standard input can be the transaction or the seed, not both".into());
            }
            let mut tx = read_transaction(&sign.tx)?;
            check_unsigned(&tx, sign.input)?;
            let secrets = find_lock(&wallet, net, &Kind::layouts(sign.lock.place.kind), &sign.lock)?;
            let through = if sign.broadcast { Some(server()?) } else { None };
            let amount = match sign.amount {
                Some(amount) => amount,
                None => {
                    let spent = tx.input.get(sign.input).ok_or("the transaction has no such input")?.previous_output;
                    let asked = server()?;
                    eprintln!("asking {} for the coin {spent}", asked.name());
                    asked.amount(spent, &build_lock_output(secrets.script()))?
                }
            };
            let mut record = wallet.record()?;
            let request = Request { input: sign.input, amount, network: net.into(), multi: sign.multi };
            sign_transaction(&secrets, &mut tx, &request, &mut record)?;
            println!("{}", serialize_hex(&tx));
            publish(through.as_ref(), &tx)?;
        }
        Command::Cancel(args) => {
            let secrets = find_lock(&wallet, net, &Kind::layouts(args.lock.place.kind), &args.lock)?;
            let asked = if args.offline { None } else { Some(server()?) };
            cancel(&secrets, net, asked.as_ref(), &mut wallet.record()?)?;
        }
        Command::Broadcast(broadcast) => {
            let tx = read_transaction(&broadcast.tx)?;
            let through = server()?;
            let txid = through.broadcast(&tx)?;
            eprintln!("sent through {}", through.name());
            println!("{txid}");
        }
    }
    Ok(())
}

fn read_transaction(given: &str) -> Result<Transaction, Failure> {
    let mut text = String::new();
    let hex = if given == STANDARD_INPUT {
        std::io::stdin().lock().read_to_string(&mut text).map_err(|e| format!("standard input can't be read: {e}"))?;
        &text
    } else {
        given
    };
    Ok(deserialize_hex(hex.trim()).map_err(|e| format!("the transaction can't be read: {e}"))?)
}

fn check_unsigned(tx: &Transaction, lock_input: usize) -> Result<(), Failure> {
    for (at, input) in tx.input.iter().enumerate() {
        if at != lock_input && !(input.witness.is_empty() && input.script_sig.is_empty()) {
            return Err(format!(
                "input {at} is signed already: the lock signs first, since its search sets the locktime every \
                 signature covers. Give the transaction unsigned, and no more than one lock an input of it"
            )
            .into());
        }
    }
    Ok(())
}

fn server_of(given: Option<&str>, net: Net) -> Result<Server, Failure> {
    let set = std::env::var("PQSB_SERVER").ok().filter(|set| !set.trim().is_empty());
    match given.or(set.as_deref()).or(net.public_server()) {
        Some(base) => Server::at(base),
        None => Err(format!("no server is known for {}: give --server URL, an Esplora API", net.name()).into()),
    }
}

fn publish(through: Option<&Server>, tx: &Transaction) -> Result<(), Failure> {
    let Some(through) = through else {
        eprintln!("nothing was broadcast: `pqsb broadcast` sends the transaction above, as a node or an explorer does");
        return Ok(());
    };
    let sent = through.broadcast(tx).map_err(|why| {
        format!(
            "the transaction above is signed and wasn't broadcast: {why}
`pqsb broadcast` sends it again as it is"
        )
    })?;
    eprintln!("broadcast through {}: txid {sent}", through.name());
    Ok(())
}

fn address(wallet: &Wallet, net: Net, layout: &LockLayout, place: &PlaceArgs) -> Result<String, Failure> {
    if let Some(file) = &place.seed_file {
        let secrets = LockSecrets::derive(&*read_seed(file)?, layout)?;
        return Ok(build_lock_address(net.into(), secrets.script()));
    }
    let (account, change) = (place.account.unwrap_or(0), place.change);
    let issued = wallet.sdk(net.into())?.reserve_address(account, change, place.index, layout)?;
    eprintln!("lock {}", lock_path(net.coin(), account, change, issued.position.index)?);
    Ok(issued.address)
}

fn lock_name(address: &str) -> Result<[u8; 32], Failure> {
    let script = Address::from_str(address)?.assume_checked().script_pubkey();
    Ok(script.as_bytes().get(2..).unwrap_or_default().try_into()?)
}

fn list(wallet: &Wallet, net: Net) -> Result<(), Failure> {
    let locks = wallet.locks(net.into())?;
    if locks.is_empty() {
        eprintln!("no address has been handed out on {}: `pqsb address` makes one", net.name());
        return Ok(());
    }
    let record = wallet.record()?;
    let sdk = wallet.sdk(net.into())?;
    for lock in locks {
        let name = lock_name(&lock.address)?;
        let signed = if record.read(&name)?.is_some() { "signed" } else { "unsigned" };
        let state = match record.cancelled(&name)?.len() {
            0 => signed.to_owned(),
            n => format!("{signed}, {n} cancelled"),
        };
        let kind = match sdk.layout_of(&lock) {
            Ok(layout) if layout.tags.is_some() => "tags",
            Ok(_) => "pins",
            Err(pqsb::Error::Wallet(_)) => "other",
            Err(why) => return Err(why.into()),
        };
        println!(
            "{}\t{}\t{state}\t{kind}",
            lock_path(net.coin(), lock.position.account, lock.position.change, lock.position.index)?,
            lock.address
        );
    }
    Ok(())
}

/// The lock the arguments name, in the first of `layouts` whose address is the one given with --from, or in the
/// first of them when no address is given.
fn find_lock(wallet: &Wallet, net: Net, layouts: &[LockLayout], lock: &LockArgs) -> Result<LockSecrets, Failure> {
    let args = &lock.place;
    // A seed on standard input is read once, whatever the layouts tried.
    let seed = args.seed_file.as_deref().map(read_seed).transpose()?;
    let place = match (&seed, &lock.from, args.index) {
        (Some(_), _, _) => None,
        (None, _, Some(index)) => Some(Place { account: args.account.unwrap_or(0), change: args.change, index }),
        (None, Some(from), None) => {
            let known = wallet.locks(net.into())?;
            let found = known.iter().find(|known| known.address == *from).ok_or_else(|| {
                format!("{from} isn't an address this wallet handed out on {}: see `pqsb list`", net.name())
            })?;
            Some(found.position)
        }
        (None, None, None) => return Err("say which lock: --from ADDRESS, --index N or --seed-file FILE".into()),
    };
    let mut others = Vec::with_capacity(layouts.len());
    for layout in layouts {
        let secrets = match (&seed, place) {
            (Some(seed), _) => LockSecrets::derive(seed, layout)?,
            (None, Some(place)) => wallet.sdk(net.into())?.lock_secrets(place, layout)?,
            (None, None) => return Err("say which lock: --from ADDRESS, --index N or --seed-file FILE".into()),
        };
        let address = build_lock_address(net.into(), secrets.script());
        match &lock.from {
            Some(from) if *from != address => others.push(address),
            _ => return Ok(secrets),
        }
    }
    let from = lock.from.as_deref().unwrap_or_default();
    Err(format!("{from} isn't that lock's address, which is {}", others.join(", or with tags ")).into())
}

fn send(
    secrets: &LockSecrets,
    net: Net,
    spend: &SpendArgs,
    coin: &Coin,
    record: &mut dyn SpendRecord,
) -> Result<Transaction, Failure> {
    let network = Network::from(net);
    let script_of = |option: &str, address: &str| -> Result<ScriptBuf, Failure> {
        Ok(Address::from_str(address)
            .map_err(|e| format!("{option} {address} isn't an address: {e}"))?
            .require_network(network)
            .map_err(|_| format!("{option} {address} isn't an address of {}", net.name()))?
            .script_pubkey())
    };
    let mut output = Vec::with_capacity(spend.pay.len() + 1);
    let mut paid = 0u64;
    for pay in &spend.pay {
        let (address, sats) = pay.split_once('=').ok_or(format!("--pay {pay} isn't ADDRESS=SATS"))?;
        let sats: u64 = sats.parse().map_err(|_| format!("--pay {pay} isn't ADDRESS=SATS"))?;
        paid = paid.saturating_add(sats);
        output.push(TxOut { value: Amount::from_sat(sats), script_pubkey: script_of("--pay", address)? });
    }
    output.push(TxOut { value: Amount::ZERO, script_pubkey: script_of("--to", &spend.to)? });
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_LOCKTIME_NO_RBF,
            witness: Witness::new(),
        }],
        output,
    };

    let fee = match (spend.fee, spend.fee_rate) {
        (Some(fee), _) => fee,
        (None, Some(rate)) => fee_at(rate, max_virtual_bytes(secrets, &tx))?,
        (None, None) => return Err("give --fee or --fee-rate".into()),
    };
    let rest = coin
        .amount
        .checked_sub(fee)
        .and_then(|left| left.checked_sub(paid))
        .ok_or(format!("the fee, {fee} sat, and what --pay sends, {paid} sat, are more than the coin"))?;
    if fee == 0 {
        return Err("the fee is 0 sat: nodes wouldn't relay the spend, and the lock can't sign another".into());
    }
    if fee > coin.amount / 2 && !spend.allow_high_fee {
        return Err(format!(
            "the fee, {fee} sat, is more than half the coin's {} sat: --allow-high-fee if it is meant",
            coin.amount
        )
        .into());
    }
    if let Some(last) = tx.output.last_mut() {
        last.value = Amount::from_sat(rest);
    }
    for output in &tx.output {
        let (sats, least) = (output.value.to_sat(), output.script_pubkey.minimal_non_dust().to_sat());
        if sats < least {
            return Err(format!("an output would get {sats} sat: nodes relay no less than {least} sat to it").into());
        }
    }

    let request = Request { input: 0, amount: coin.amount, network, multi: spend.multi };
    sign_transaction(secrets, &mut tx, &request, record)?;
    Ok(tx)
}

fn max_virtual_bytes(secrets: &LockSecrets, tx: &Transaction) -> u64 {
    let witness = secrets.lock().layout.max_witness_bytes(secrets.script().len());
    let weight = serialize(tx).len().saturating_mul(4).saturating_add(2).saturating_add(witness);
    u64::try_from(weight.div_ceil(4)).unwrap_or(u64::MAX)
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn fee_at(rate: f64, virtual_bytes: u64) -> Result<u64, Failure> {
    if !rate.is_finite() || rate < 0.0 {
        return Err("--fee-rate must be a number, zero or more".into());
    }
    // A few thousand bytes are exact as a float, and the product is bounded before it is a whole number again.
    let fee = (rate * virtual_bytes as f64).ceil();
    if fee > Amount::MAX_MONEY.to_sat() as f64 {
        return Err("--fee-rate is more than all the money there is".into());
    }
    Ok(fee as u64)
}

#[derive(Debug, Clone, Copy)]
struct Request {
    input: usize,
    amount: u64,
    network: Network,
    multi: bool,
}

/// Cancels the lock's signed, unbroadcast transaction. With `server`, refuses if the lock's coin is gone.
fn cancel(
    secrets: &LockSecrets,
    net: Net,
    server: Option<&Server>,
    record: &mut dyn SpendRecord,
) -> Result<(), Failure> {
    let address = build_lock_address(net.into(), secrets.script());
    let lock = lock_name(&address)?;
    if record.read(&lock)?.is_none() {
        return Err(format!("{address} has signed no transaction to cancel").into());
    }
    if let Some(server) = server {
        eprintln!("asking {} whether the coin at {address} is still there", server.name());
        server.coin(&address, &build_lock_output(secrets.script()), None).map_err(|why| {
            format!(
                "{why}. Its signed transaction may have been broadcast, and cancelling it would only weaken the lock: \
                 --offline to cancel without asking"
            )
        })?;
    }
    if !cancel_spend(secrets.script(), None, record)? {
        return Err(format!("{address} has signed no transaction to cancel").into());
    }
    eprintln!("the transaction {address} signed is cancelled: the lock can sign another");
    eprintln!("its protection against a quantum computer holds only if no copy of the cancelled one survived");
    Ok(())
}

fn sign_transaction(
    secrets: &LockSecrets,
    tx: &mut Transaction,
    request: &Request,
    record: &mut dyn SpendRecord,
) -> Result<LockSpend, Failure> {
    let own = build_lock_output(secrets.script());
    if tx.output.iter().any(|output| output.script_pubkey.as_bytes() == own.as_slice()) {
        return Err("an output pays the lock that is spending: it signs once, and couldn't spend that coin".into());
    }
    let paid = tx.output.iter().fold(0u64, |paid, output| paid.saturating_add(output.value.to_sat()));
    if tx.input.len() == 1 && paid == request.amount {
        return Err("the fee is 0 sat: nodes wouldn't relay the spend, and the lock can't sign another".into());
    }
    describe(secrets, tx, request);
    let control = SearchControl::new();
    let done = AtomicBool::new(false);
    let started = Instant::now();
    let spend = std::thread::scope(|scope| {
        scope.spawn(|| report(&control, &done, started));
        let _finished = Finished(&done);
        if request.multi {
            spend_lock_multi(secrets, tx, request.input, request.amount, record, &control)
        } else {
            spend_lock(secrets, tx, request.input, request.amount, record, &control)
        }
    })
    .inspect_err(|why| {
        if *why == pqsb::Error::AlreadySigned {
            eprintln!("it signed another transaction: if that one was never broadcast, `pqsb cancel` or --multi");
        }
    })?;
    if spend.cancelled > 0 {
        eprintln!(
            "warning: this lock signed {} other transaction(s) that were cancelled: it is protected against a quantum \
             computer only if no copy of them survived",
            spend.cancelled
        );
    }

    if spend.tries == 0 {
        eprintln!("this lock had already signed this transaction: this is its recorded spend");
    } else {
        eprintln!("found after {} tries in {:.1} s", spend.tries, started.elapsed().as_secs_f64());
    }
    eprintln!("locktime {}, sequence {:#010x}, {} vB", spend.locktime, spend.sequence, tx.vsize());
    eprintln!("txid {}", tx.compute_txid());
    Ok(spend)
}

fn describe(secrets: &LockSecrets, tx: &Transaction, request: &Request) {
    eprintln!("lock {}", build_lock_address(request.network, secrets.script()));
    if let Some(spent) = tx.input.get(request.input) {
        eprintln!("spends input {}: {} of {} sat", request.input, spent.previous_output, request.amount);
    }
    let mut paid = 0u64;
    for output in &tx.output {
        paid = paid.saturating_add(output.value.to_sat());
        let to = Address::from_script(&output.script_pubkey, request.network)
            .map_or_else(|_| format!("script {:x}", output.script_pubkey), |address| address.to_string());
        eprintln!("pays {} sat to {to}", output.value.to_sat());
    }
    if tx.input.len() == 1
        && let Some(fee) = request.amount.checked_sub(paid)
    {
        eprintln!("fee {fee} sat");
    }
    eprintln!("the lock signs once: stopping before a spend is found leaves it unsigned");
}

struct Finished<'a>(&'a AtomicBool);

impl Drop for Finished<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn report(control: &SearchControl, done: &AtomicBool, started: Instant) {
    let terminal = std::io::stderr().is_terminal();
    let every = Duration::from_secs(if terminal { 1 } else { 30 });
    let mut last = Instant::now();
    let mut shown = false;
    while !done.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
        if last.elapsed() < every {
            continue;
        }
        last = Instant::now();
        let (tries, seconds) = (control.tries(), started.elapsed().as_secs_f64());
        // Lossy past 2^53 tries, which is fine for a rate.
        #[allow(clippy::cast_precision_loss)]
        let rate = tries as f64 / seconds / 1e6;
        let line = format!("searching: {tries} tries in {seconds:.0} s ({rate:.1} million a second)");
        if terminal {
            eprint!("\r{line}");
            let _ = std::io::stderr().flush();
            shown = true;
        } else {
            eprintln!("{line}");
        }
    }
    if shown {
        eprintln!();
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::Txid;
    use bitcoin::hashes::Hash;
    use pqsb::{Error, derive_lock_seed_from_phrase, lock_path};

    use super::*;
    use crate::chain::tests::{Sent, pretend};
    use crate::wallet::parse_seed;

    type TestResult = Result<(), Failure>;

    const COIN: u64 = 100_000;
    const PHRASE: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn quick_layout() -> LockLayout {
        LockLayout { lengths: vec![59; 9], ..LockLayout::level_80() }
    }

    fn place_args(index: Option<u32>) -> PlaceArgs {
        PlaceArgs { index, account: None, change: false, seed_file: None, kind: None }
    }

    fn lock_args(from: Option<&str>, index: Option<u32>) -> LockArgs {
        LockArgs { from: from.map(str::to_owned), place: place_args(index) }
    }

    fn restored() -> Result<(tempfile::TempDir, Wallet), Failure> {
        let folder = tempfile::tempdir()?;
        let phrase = folder.path().join("given");
        std::fs::write(&phrase, format!("  {}\n", PHRASE.replace(' ', "  ")))?;
        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        wallet.init(Some(&phrase), None, Some(0))?;
        Ok((folder, wallet))
    }

    fn ordinary(network: Network) -> String {
        let script = ScriptBuf::from_bytes([&[0x00, 0x14][..], &[9; 20]].concat());
        Address::from_script(&script, network).map(|address| address.to_string()).unwrap_or_default()
    }

    fn spend_args(from: &str, fee: Option<u64>, fee_rate: Option<f64>) -> SpendArgs {
        SpendArgs {
            lock: lock_args(Some(from), None),
            coin: None,
            amount: None,
            to: ordinary(Network::Testnet4),
            pay: Vec::new(),
            fee,
            fee_rate,
            allow_high_fee: false,
            broadcast: false,
            multi: false,
        }
    }

    fn coin() -> Coin {
        Coin { outpoint: OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 1 }, amount: COIN }
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn a_seed_is_64_hex_characters_and_nothing_else() {
        assert_eq!(parse_seed(&"0f".repeat(32)).as_deref(), Some(&[0x0f; 32]));
        assert_eq!(parse_seed(&"0F".repeat(32)).as_deref(), Some(&[0x0f; 32]));
        assert!(parse_seed(&"0f".repeat(31)).is_none());
        assert!(parse_seed(&"+f".repeat(32)).is_none());
        assert!(parse_seed(&"0g".repeat(32)).is_none());
    }

    #[test]
    fn a_new_wallet_has_a_phrase_of_24_words_and_is_never_replaced() -> TestResult {
        let folder = tempfile::tempdir()?;
        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        assert!(address(&wallet, Net::Testnet4, &LockLayout::level_80(), &place_args(None)).is_err());

        wallet.init(None, None, None)?;
        let phrase = std::fs::read_to_string(wallet.home().join("phrase"))?;
        assert_eq!(phrase.split(' ').count(), 24);
        assert!(wallet.home().join("record").is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(wallet.home().join("phrase"))?.permissions().mode() & 0o777, 0o600);
            assert_eq!(std::fs::metadata(wallet.home())?.permissions().mode() & 0o777, 0o700);
        }

        assert!(wallet.init(None, None, None).is_err());
        assert_eq!(std::fs::read_to_string(wallet.home().join("phrase"))?, phrase);
        let other = Wallet::at(Some(&folder.path().join("other")))?;
        other.init(None, None, None)?;
        assert_ne!(std::fs::read_to_string(other.home().join("phrase"))?, phrase);
        Ok(())
    }

    #[test]
    fn what_isn_t_a_phrase_makes_no_wallet() -> TestResult {
        let folder = tempfile::tempdir()?;
        let words = folder.path().join("words");
        std::fs::write(&words, "not a seed phrase")?;
        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        assert!(wallet.init(Some(&words), None, Some(0)).is_err());
        assert!(wallet.init(Some(&folder.path().join("none")), None, Some(0)).is_err());
        assert!(!wallet.home().exists());
        Ok(())
    }

    #[test]
    fn a_passphrase_left_behind_or_cut_short_makes_no_wallet() -> TestResult {
        let folder = tempfile::tempdir()?;
        let phrase = folder.path().join("given");
        std::fs::write(&phrase, PHRASE)?;

        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        std::fs::create_dir(wallet.home())?;
        std::fs::write(wallet.home().join("passphrase"), "old")?;
        let why = wallet.init(Some(&phrase), None, Some(0)).err().map(|why| why.to_string()).unwrap_or_default();
        assert!(why.contains("without a phrase"), "{why}");
        assert!(!wallet.home().join("phrase").exists());

        let long = folder.path().join("long");
        std::fs::write(&long, "x".repeat(5_000))?;
        let other = Wallet::at(Some(&folder.path().join("other")))?;
        let why = other.init(Some(&phrase), Some(&long), Some(0)).err().map(|why| why.to_string()).unwrap_or_default();
        assert!(why.contains("too long"), "{why}");
        assert!(!other.home().exists());
        std::fs::write(&long, "x".repeat(4_000))?;
        other.init(Some(&phrase), Some(&long), Some(0))?;
        assert_eq!(std::fs::read_to_string(other.home().join("passphrase"))?.len(), 4_000);
        Ok(())
    }

    #[test]
    fn a_restored_phrase_starts_at_the_index_it_is_given() -> TestResult {
        let folder = tempfile::tempdir()?;
        let phrase = folder.path().join("given");
        std::fs::write(&phrase, PHRASE)?;
        let layout = quick_layout();

        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        let why = wallet.init(Some(&phrase), None, None).err().map(|why| why.to_string()).unwrap_or_default();
        assert!(why.contains("--first-index"), "{why}");
        assert!(wallet.init(None, None, Some(3)).is_err());
        assert!(!wallet.home().exists());

        wallet.init(Some(&phrase), None, Some(3))?;
        let seed = derive_lock_seed_from_phrase(PHRASE, "", &lock_path(1, 0, false, 3)?)?;
        let third = build_lock_address(Network::Testnet4, LockSecrets::derive(&seed, &layout)?.script());
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(None))?, third);
        assert!(address(&wallet, Net::Testnet4, &layout, &place_args(Some(2))).is_err());
        assert!(find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(None, Some(0))).is_err());
        let other = PlaceArgs { account: Some(1), ..place_args(None) };
        address(&wallet, Net::Testnet4, &layout, &other)?;
        assert_eq!(wallet.locks(Network::Testnet4)?.iter().map(|lock| lock.position.index).collect::<Vec<_>>(), [3, 3]);
        Ok(())
    }

    #[test]
    fn a_lock_named_by_its_address_is_found_in_its_kind() -> TestResult {
        let (_folder, wallet) = restored()?;
        let net = Net::Testnet4;
        let pins = address(&wallet, net, &Kind::Pins.layout(), &place_args(None))?;
        let tags = address(&wallet, net, &Kind::Tags.layout(), &place_args(None))?;
        assert_ne!(pins, tags);

        let either = Kind::layouts(None);
        assert_eq!(either, [LockLayout::level_80(), LockLayout::tags_level_80()]);
        let found = find_lock(&wallet, net, &either, &lock_args(Some(&tags), None))?;
        assert!(found.lock().layout.tags.is_some());
        assert_eq!(build_lock_address(net.into(), found.script()), tags);
        let found = find_lock(&wallet, net, &either, &lock_args(Some(&pins), None))?;
        assert!(found.lock().layout.tags.is_none());

        // By index alone a lock is the one with pins unless its kind is given.
        let by_index = find_lock(&wallet, net, &either, &lock_args(None, Some(1)))?;
        assert!(by_index.lock().layout.tags.is_none());
        let by_kind = find_lock(&wallet, net, &Kind::layouts(Some(Kind::Tags)), &lock_args(None, Some(1)))?;
        assert_eq!(build_lock_address(net.into(), by_kind.script()), tags);

        // The wrong kind for an address is refused, as is an address that is neither kind at its index.
        let wrong = find_lock(&wallet, net, &Kind::layouts(Some(Kind::Pins)), &lock_args(Some(&tags), None));
        assert!(wrong.is_err());
        let neither = find_lock(&wallet, net, &either, &lock_args(Some(&pins), Some(1)));
        assert!(neither.is_err_and(|why| why.to_string().contains("or with tags")));
        Ok(())
    }

    #[test]
    fn a_fee_past_half_the_coin_is_refused_unless_it_is_meant() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;

        let high = spend_args(&from, Some(COIN / 2 + 1), None);
        let why = send(&secrets, Net::Testnet4, &high, &coin(), &mut wallet.record()?);
        let why = why.err().map(|why| why.to_string()).unwrap_or_default();
        assert!(why.contains("--allow-high-fee"), "{why}");
        assert_eq!(std::fs::read_dir(wallet.home().join("record"))?.count(), 0);

        let meant = SpendArgs { allow_high_fee: true, ..high };
        let tx = send(&secrets, Net::Testnet4, &meant, &coin(), &mut wallet.record()?)?;
        assert_eq!(tx.output.first().map(|output| output.value.to_sat()), Some(COIN - COIN / 2 - 1));
        Ok(())
    }

    #[test]
    fn a_spend_with_no_fee_is_refused() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;
        let refused = |why: Result<Failure, Failure>| why.is_ok_and(|why| why.to_string().contains("the fee is 0 sat"));

        for spend in [spend_args(&from, Some(0), None), spend_args(&from, None, Some(0.0))] {
            let sent = send(&secrets, Net::Testnet4, &spend, &coin(), &mut wallet.record()?);
            assert!(refused(sent.map(|_| "it was signed".into()).or_else(Ok)));
        }
        let mut outside = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { previous_output: coin().outpoint, ..TxIn::default() }],
            output: vec![TxOut { value: Amount::from_sat(COIN), script_pubkey: ScriptBuf::from_bytes(vec![0x51]) }],
        };
        let request = Request { input: 0, amount: COIN, network: Network::Testnet4, multi: false };
        let signed = sign_transaction(&secrets, &mut outside, &request, &mut wallet.record()?);
        assert!(refused(signed.map(|_| "it was signed".into()).or_else(Ok)));
        assert_eq!(std::fs::read_dir(wallet.home().join("record"))?.count(), 0);
        Ok(())
    }

    #[test]
    fn a_lock_pays_nothing_back_to_itself() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;

        let back = SpendArgs { to: from.clone(), ..spend_args(&from, Some(2_000), None) };
        let paid = SpendArgs { pay: vec![format!("{from}=30000")], ..spend_args(&from, Some(2_000), None) };
        for spend in [back, paid] {
            let why = send(&secrets, Net::Testnet4, &spend, &coin(), &mut wallet.record()?);
            let why = why.err().map(|why| why.to_string()).unwrap_or_default();
            assert!(why.contains("pays the lock that is spending"), "{why}");
        }
        assert_eq!(std::fs::read_dir(wallet.home().join("record"))?.count(), 0);
        Ok(())
    }

    #[test]
    fn a_transaction_signed_elsewhere_already_is_refused() -> TestResult {
        let mut tx = funding(&[0x51]);
        tx.input.push(TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([2; 32]), vout: 0 },
            ..TxIn::default()
        });
        check_unsigned(&tx, 0)?;
        check_unsigned(&tx, 1)?;
        if let Some(first) = tx.input.first_mut() {
            first.witness = Witness::from_slice(&[vec![1u8]]);
        }
        check_unsigned(&tx, 0)?;
        assert!(check_unsigned(&tx, 1).is_err());
        if let Some(first) = tx.input.first_mut() {
            first.witness = Witness::new();
            first.script_sig = ScriptBuf::from_bytes(vec![0x51]);
        }
        assert!(check_unsigned(&tx, 1).is_err());
        Ok(())
    }

    #[test]
    fn each_address_is_the_next_lock_of_the_phrase_and_is_remembered() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = LockLayout::level_80();
        let of = |coin, account, change, index| -> Result<String, Failure> {
            let seed = derive_lock_seed_from_phrase(PHRASE, "", &lock_path(coin, account, change, index)?)?;
            let network = if coin == 0 { Network::Bitcoin } else { Network::Testnet4 };
            Ok(build_lock_address(network, LockSecrets::derive(&seed, &layout)?.script()))
        };

        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(None))?, of(1, 0, false, 0)?);
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(None))?, of(1, 0, false, 1)?);
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(Some(5)))?, of(1, 0, false, 5)?);
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(Some(5)))?, of(1, 0, false, 5)?);
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(None))?, of(1, 0, false, 6)?);
        let other = PlaceArgs { account: Some(2), change: true, ..place_args(None) };
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &other)?, of(1, 2, true, 0)?);
        assert_eq!(address(&wallet, Net::Bitcoin, &layout, &place_args(None))?, of(0, 0, false, 0)?);

        let places: Vec<_> = wallet.locks(Network::Testnet4)?.iter().map(|lock| lock.position.index).collect();
        assert_eq!(places, [0, 1, 5, 6, 0]);
        assert_eq!(wallet.locks(Network::Bitcoin)?.len(), 1);
        Ok(())
    }

    #[test]
    fn a_passphrase_is_part_of_every_address() -> TestResult {
        let folder = tempfile::tempdir()?;
        let (phrase, passphrase) = (folder.path().join("phrase"), folder.path().join("passphrase"));
        std::fs::write(&phrase, PHRASE)?;
        std::fs::write(&passphrase, " two words \r\n")?;
        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        wallet.init(Some(&phrase), Some(&passphrase), Some(0))?;

        let layout = LockLayout::level_80();
        let seed = derive_lock_seed_from_phrase(PHRASE, " two words ", &lock_path(1, 0, false, 0)?)?;
        let expected = build_lock_address(Network::Testnet4, LockSecrets::derive(&seed, &layout)?.script());
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &place_args(None))?, expected);
        Ok(())
    }

    #[test]
    fn a_raw_seed_gives_its_one_lock_and_needs_no_wallet() -> TestResult {
        let folder = tempfile::tempdir()?;
        let seed_file = folder.path().join("seed");
        std::fs::write(&seed_file, format!("{}\n", "07".repeat(32)))?;
        let wallet = Wallet::at(Some(&folder.path().join("wallet")))?;
        let layout = LockLayout::level_80();
        let of_seed = || PlaceArgs { seed_file: Some(seed_file.clone()), ..place_args(None) };

        let script = LockSecrets::derive(&[7; 32], &layout)?.script().to_vec();
        let expected = build_lock_address(Network::Testnet4, &script);
        assert_eq!(address(&wallet, Net::Testnet4, &layout, &of_seed())?, expected);
        assert!(wallet.locks(Network::Testnet4)?.is_empty());

        let lock = LockArgs { from: Some(expected), place: of_seed() };
        assert_eq!(find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock)?.script(), script);
        let wrong = LockArgs { from: Some(ordinary(Network::Testnet4)), place: of_seed() };
        assert!(find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &wrong).is_err());

        for (name, text) in [("empty", "\n"), ("short", "0707")] {
            std::fs::write(&seed_file, text)?;
            assert!(address(&wallet, Net::Testnet4, &layout, &of_seed()).is_err(), "{name}");
        }
        Ok(())
    }

    #[test]
    fn a_lock_is_found_by_its_address_or_its_index_and_no_other_way() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let first = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let second = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let find = |from: Option<&str>, index| {
            find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(from, index))
                .map(|secrets| build_lock_address(Network::Testnet4, secrets.script()))
        };

        assert_eq!(find(Some(&second), None)?, second);
        assert_eq!(find(None, Some(0))?, first);
        assert_eq!(find(Some(&second), Some(1))?, second);
        assert!(find(Some(&second), Some(0)).is_err());
        assert!(find(Some(&ordinary(Network::Testnet4)), None).is_err());
        assert!(find(None, None).is_err());
        assert!(
            find_lock(&wallet, Net::Signet, std::slice::from_ref(&layout), &lock_args(Some(&first), None)).is_err()
        );
        Ok(())
    }

    #[test]
    fn a_spend_is_one_bitcoin_core_accepts_and_the_lock_signs_no_other() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let unspent = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;

        let tx = send(&secrets, Net::Testnet4, &spend_args(&from, Some(2_000), None), &coin(), &mut wallet.record()?)?;
        assert_eq!(tx.output.first().map(|output| output.value.to_sat()), Some(COIN - 2_000));
        let lock_output = build_lock_output(secrets.script());
        assert!(bitcoinconsensus::verify(&lock_output, COIN, &serialize(&tx), None, 0).is_ok());

        let again =
            send(&secrets, Net::Testnet4, &spend_args(&from, Some(2_000), None), &coin(), &mut wallet.record()?)?;
        assert_eq!(again, tx);

        let refused =
            send(&secrets, Net::Testnet4, &spend_args(&from, Some(3_000), None), &coin(), &mut wallet.record()?);
        let refused = refused.err().and_then(|why| why.downcast::<Error>().ok());
        assert_eq!(refused.as_deref(), Some(&Error::AlreadySigned));

        let mut outside = tx.clone();
        outside.lock_time = LockTime::ZERO;
        for input in &mut outside.input {
            input.witness = Witness::new();
            input.sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
        }
        let request = Request { input: 0, amount: COIN, network: Network::Testnet4, multi: false };
        assert_eq!(sign_transaction(&secrets, &mut outside, &request, &mut wallet.record()?)?.tries, 0);
        assert_eq!(outside, tx);

        let record = wallet.record()?;
        assert!(record.read(&lock_name(&from)?)?.is_some());
        assert!(record.read(&lock_name(&unspent)?)?.is_none());

        let multi = SpendArgs { multi: true, ..spend_args(&from, Some(3_000), None) };
        let other = send(&secrets, Net::Testnet4, &multi, &coin(), &mut wallet.record()?)?;
        assert_ne!(other, tx);
        assert!(bitcoinconsensus::verify(&lock_output, COIN, &serialize(&other), None, 0).is_ok());
        assert_eq!(wallet.record()?.cancelled(&lock_name(&from)?)?.len(), 1);

        cancel(&secrets, Net::Testnet4, None, &mut wallet.record()?)?;
        assert!(wallet.record()?.read(&lock_name(&from)?)?.is_none());
        assert!(cancel(&secrets, Net::Testnet4, None, &mut wallet.record()?).is_err(), "nothing left to cancel");
        let third =
            send(&secrets, Net::Testnet4, &spend_args(&from, Some(4_000), None), &coin(), &mut wallet.record()?)?;
        assert!(bitcoinconsensus::verify(&lock_output, COIN, &serialize(&third), None, 0).is_ok());
        assert_eq!(wallet.record()?.cancelled(&lock_name(&from)?)?.len(), 2);
        Ok(())
    }

    #[test]
    fn cancel_refuses_a_lock_whose_coin_the_server_no_longer_shows() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;
        let script = build_lock_output(secrets.script());
        send(&secrets, Net::Testnet4, &spend_args(&from, Some(2_000), None), &coin(), &mut wallet.record()?)?;

        let paid = funding(&script);
        let (server, _sent) = serving("[]".to_owned(), &paid)?;
        assert!(cancel(&secrets, Net::Testnet4, Some(&server), &mut wallet.record()?).is_err());
        assert!(wallet.record()?.read(&lock_name(&from)?)?.is_some());
        let (server, _sent) = serving(listing(paid.compute_txid(), 1, COIN, true), &paid)?;
        cancel(&secrets, Net::Testnet4, Some(&server), &mut wallet.record()?)?;
        assert!(wallet.record()?.read(&lock_name(&from)?)?.is_none());
        Ok(())
    }

    fn funding(script: &[u8]) -> Transaction {
        let pays = |sats, script: &[u8]| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(script.to_vec()),
        };
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn { previous_output: coin().outpoint, ..TxIn::default() }],
            output: vec![pays(5_000, &[0x51]), pays(COIN, script)],
        }
    }

    fn serving(listed: String, given: &Transaction) -> Result<(Server, Sent), Failure> {
        let given = serialize_hex(given);
        pretend(Box::new(move |method, path, body| match (method, path) {
            ("GET", path) if path.starts_with("/address/") && path.ends_with("/utxo") => (200, listed.clone()),
            ("GET", path) if path.starts_with("/tx/") && path.ends_with("/hex") => (200, given.clone()),
            ("POST", "/tx") => match deserialize_hex::<Transaction>(body) {
                Ok(tx) => (200, tx.compute_txid().to_string()),
                Err(_) => (400, "not a transaction".into()),
            },
            _ => (404, "nothing here".into()),
        }))
    }

    fn listing(txid: Txid, vout: u32, sats: u64, confirmed: bool) -> String {
        format!(r#"[{{"txid":"{txid}","vout":{vout},"value":{sats},"status":{{"confirmed":{confirmed}}}}}]"#)
    }

    #[test]
    fn a_spend_finds_its_coin_on_the_server_and_is_sent_through_it() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;
        let script = build_lock_output(secrets.script());
        let paid = funding(&script);
        let txid = paid.compute_txid();
        let (server, sent) = serving(listing(txid, 1, COIN, true), &paid)?;

        let found = server.coin(&from, &script, None)?;
        assert_eq!(found, Coin { outpoint: OutPoint { txid, vout: 1 }, amount: COIN });
        assert_eq!(server.coin(&from, &script, Some(found.outpoint))?, found);
        assert_eq!(server.amount(found.outpoint, &script)?, COIN);
        assert!(server.coin(&from, &script, Some(OutPoint { txid, vout: 0 })).is_err());
        assert!(server.amount(OutPoint { txid, vout: 0 }, &script).is_err());
        assert!(server.amount(OutPoint { txid, vout: 2 }, &script).is_err());

        let tx = send(&secrets, Net::Testnet4, &spend_args(&from, Some(2_000), None), &found, &mut wallet.record()?)?;
        assert_eq!(tx.input.first().map(|input| input.previous_output), Some(found.outpoint));
        assert!(bitcoinconsensus::verify(&script, COIN, &serialize(&tx), None, 0).is_ok());

        publish(None, &tx)?;
        assert!(sent.lock().map_err(|_| "the server stopped")?.is_empty());
        publish(Some(&server), &tx)?;
        assert_eq!(*sent.lock().map_err(|_| "the server stopped")?, [serialize_hex(&tx)]);
        Ok(())
    }

    #[test]
    fn a_coin_the_server_is_wrong_about_is_refused_before_the_lock_signs() -> TestResult {
        let secrets = LockSecrets::derive(&[7; 32], &quick_layout())?;
        let from = build_lock_address(Network::Testnet4, secrets.script());
        let script = build_lock_output(secrets.script());
        let paid = funding(&script);
        let txid = paid.compute_txid();
        let elsewhere = funding(&[0x51]);

        let cases = [
            ("no coin", "[]".to_owned(), &paid),
            ("a coin still in flight", listing(txid, 1, COIN, false), &paid),
            ("an amount its transaction doesn't pay", listing(txid, 1, COIN + 1, true), &paid),
            ("another transaction than the coin's", listing(txid, 1, COIN, true), &elsewhere),
            ("a coin that pays another script", listing(elsewhere.compute_txid(), 1, COIN, true), &elsewhere),
            ("a list that isn't one", "<html>".to_owned(), &paid),
        ];
        for (name, listed, given) in cases {
            let (server, _sent) = serving(listed, given)?;
            assert!(server.coin(&from, &script, None).is_err(), "{name}");
        }
        let two =
            format!("{},{}", listing(txid, 1, COIN, true).trim_end_matches(']'), &listing(txid, 0, 5_000, true)[1..]);
        let (server, _sent) = serving(two, &paid)?;
        assert!(server.coin(&from, &script, None).is_err());
        assert_eq!(server.coin(&from, &script, Some(OutPoint { txid, vout: 1 }))?.amount, COIN);
        Ok(())
    }

    #[test]
    fn a_transaction_the_server_refuses_isn_t_called_broadcast() -> TestResult {
        let tx = funding(&[0x51]);
        let refusing: [(&str, u16, String); 3] = [
            ("a refusal", 400, "sendrawtransaction RPC error: bad-txns-inputs-missingorspent".into()),
            ("another txid", 200, "02".repeat(32)),
            ("no txid", 200, String::new()),
        ];
        for (name, status, said) in refusing {
            let words = said.clone();
            let (server, _sent) = pretend(Box::new(move |_, _, _| (status, words.clone())))?;
            let why = publish(Some(&server), &tx).err().map(|why| why.to_string()).unwrap_or_default();
            assert!(why.contains("wasn't broadcast") && why.contains(&said), "{name}: {why}");
        }
        let nowhere = Server::at("http://127.0.0.1:1")?;
        assert!(publish(Some(&nowhere), &tx).is_err());
        assert!(nowhere.coin("address", &[], None).is_err());
        Ok(())
    }

    #[test]
    fn the_server_is_the_one_given_or_the_network_s() -> TestResult {
        assert_eq!(server_of(Some("http://127.0.0.1:3002/"), Net::Regtest)?.name(), "http://127.0.0.1:3002");
        assert_eq!(server_of(Some("http://127.0.0.1:3002"), Net::Bitcoin)?.name(), "http://127.0.0.1:3002");
        assert!(server_of(Some("nowhere"), Net::Testnet4).is_err());
        for net in [Net::Bitcoin, Net::Testnet4, Net::Testnet, Net::Signet] {
            assert!(net.public_server().is_some_and(|base| Server::at(base).is_ok()), "{}", net.name());
        }
        assert!(Net::Regtest.public_server().is_none());
        Ok(())
    }

    #[test]
    fn a_fee_rate_pays_for_the_largest_the_spend_can_be() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;

        let tx = send(&secrets, Net::Testnet4, &spend_args(&from, None, Some(2.5)), &coin(), &mut wallet.record()?)?;
        let fee = COIN - tx.output.first().map_or(0, |output| output.value.to_sat());
        let size = u64::try_from(tx.vsize())?;
        assert!(fee * 2 >= size * 5, "{fee} sat for {size} vB");
        assert!(fee * 2 <= (size + 4) * 5 + 2, "{fee} sat for {size} vB");

        assert_eq!(fee_at(1.0, 1_060)?, 1_060);
        assert_eq!(fee_at(0.1, 1_061)?, 107);
        assert_eq!(fee_at(0.0, 1_060)?, 0);
        for rate in [-1.0, f64::NAN, f64::INFINITY, 1e18] {
            assert!(fee_at(rate, 1_060).is_err(), "{rate}");
        }
        Ok(())
    }

    #[test]
    fn a_spend_pays_what_it_is_told_and_the_rest_to_one_address() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let (second, third) = (
            address(&wallet, Net::Testnet4, &layout, &place_args(None))?,
            address(&wallet, Net::Testnet4, &layout, &place_args(None))?,
        );
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;

        let spend = SpendArgs {
            pay: vec![format!("{second}=30000"), format!("{third}=20000")],
            ..spend_args(&from, Some(2_000), None)
        };
        let tx = send(&secrets, Net::Testnet4, &spend, &coin(), &mut wallet.record()?)?;
        let outputs: Vec<_> = tx
            .output
            .iter()
            .map(|output| {
                let to = Address::from_script(&output.script_pubkey, Network::Testnet4);
                (to.map(|address| address.to_string()).unwrap_or_default(), output.value.to_sat())
            })
            .collect();
        assert_eq!(outputs, [(second, 30_000), (third, 20_000), (ordinary(Network::Testnet4), COIN - 52_000)]);
        let lock_output = build_lock_output(secrets.script());
        assert!(bitcoinconsensus::verify(&lock_output, COIN, &serialize(&tx), None, 0).is_ok());
        Ok(())
    }

    #[test]
    fn a_spend_nodes_wouldn_t_relay_is_refused_before_the_lock_signs() -> TestResult {
        let (_folder, wallet) = restored()?;
        let layout = quick_layout();
        let from = address(&wallet, Net::Testnet4, &layout, &place_args(None))?;
        let secrets = find_lock(&wallet, Net::Testnet4, std::slice::from_ref(&layout), &lock_args(Some(&from), None))?;

        let cases = [
            ("a fee past the coin", spend_args(&from, Some(COIN + 1), None)),
            ("dust left to pay", spend_args(&from, Some(COIN - 100), None)),
            ("no fee", spend_args(&from, None, None)),
            (
                "more paid than the coin holds",
                SpendArgs { pay: vec![format!("{from}=99000")], ..spend_args(&from, Some(2_000), None) },
            ),
            ("dust paid", SpendArgs { pay: vec![format!("{from}=100")], ..spend_args(&from, Some(2_000), None) }),
            ("a payment of no amount", SpendArgs { pay: vec![from.clone()], ..spend_args(&from, Some(2_000), None) }),
            (
                "a payment to nowhere",
                SpendArgs { pay: vec!["nowhere=5000".into()], ..spend_args(&from, Some(2_000), None) },
            ),
            ("what isn't an address", SpendArgs { to: "nowhere".into(), ..spend_args(&from, Some(2_000), None) }),
            (
                "another network's address",
                SpendArgs { to: ordinary(Network::Bitcoin), ..spend_args(&from, Some(2_000), None) },
            ),
        ];
        for (name, spend) in cases {
            assert!(send(&secrets, Net::Testnet4, &spend, &coin(), &mut wallet.record()?).is_err(), "{name}");
        }
        assert_eq!(std::fs::read_dir(wallet.home().join("record"))?.count(), 0);
        Ok(())
    }
}
