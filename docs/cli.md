# The `pqsb` command line

`pqsb` is a wallet of level-80 locks. It keeps a seed phrase and the record of the locks that have signed in one folder, hands out a new address for each deposit, finds the coin paid to a lock, verifies every spend with Bitcoin Core's script interpreter (`consensus-check`), and builds, signs, and broadcasts its spend.

> [!WARNING]
> **Experimental and unaudited. Not for funds you can't lose.** A lock signs once, takes one deposit, and its spend can't be fee-bumped. The [README](../README.md) has the construction's limits in full.

## Install

Requires **Rust 1.94.1+** and a **C++ compiler** (for `libbitcoinconsensus`).

```sh
cargo install pqsb-cli                  # installs `pqsb` from crates.io
# or from a local checkout:
cargo install --path crates/pqsb-cli
```

## Quick workflows

### Deposit and spend (online via Esplora)

```sh
pqsb init                    # a new phrase of 24 words, kept in ~/.pqsb (testnet4 by default)
pqsb address                 # a new lock's address: pay it one coin, once
pqsb list                    # the addresses handed out, and which have signed

# Once the payment has confirmed: send the lock's whole coin to an address, less the fee. Takes minutes.
pqsb spend --from tb1q... --to tb1q... --fee-rate 2 --broadcast > signed.hex
```

`spend` asks the server for the coin at the lock's address, builds the transaction, searches for its spend, prints the signed transaction in hex, and sends it. Keep `signed.hex`: if the broadcast fails, `pqsb broadcast - < signed.hex` sends the same transaction again.

### Offline spend & separate broadcast

```sh
pqsb spend --from tb1q... --coin <txid>:<n> --amount 100000 --to tb1q... --fee-rate 2 > signed.hex
pqsb broadcast - < signed.hex
```

### Restore a phrase or sign an external transaction

```sh
# Restore a phrase starting at the first index never handed out on any network/account
pqsb init --phrase-file phrase.txt --first-index 20

# Sign input 0 of an unsigned transaction built elsewhere
pqsb sign --from tb1q... --input 0 --amount 100000 - < unsigned.hex > signed.hex
```

## Global options

Every command accepts:

| Option | What it sets |
|---|---|
| `--network NETWORK` | `testnet4` unless given. `testnet`, `signet` and `regtest` are the other test networks, and `bitcoin` (or `mainnet`) is the main network, which prints a warning on standard error |
| `--home FOLDER` | The wallet's folder: this, or `$PQSB_HOME`, or `~/.pqsb` |
| `--server URL` | The Esplora server: this, or `$PQSB_SERVER`, or mempool.space's for the network. See [The server](#the-server) |

The network is part of a lock's path—coin `0'` on the main network and `1'` on every test network—so one phrase gives different locks across mainnet and testnets.

## Commands

| Command | Summary |
|---|---|
| [`init`](#init) | Create a wallet folder with a new 24-word phrase, or restore an existing phrase with `--first-index` |
| [`address`](#address) | Issue and record the next deposit address (or derive a specific index or raw seed) |
| [`list`](#list) | List issued addresses on the current network with their path, `signed`/`unsigned` status and kind |
| [`spend`](#spend) | Build, sign, print, and optionally broadcast a single-input spend of a lock's coin |
| [`sign`](#sign) | Sign one lock input of an unsigned transaction built elsewhere |
| [`broadcast`](#broadcast) | Broadcast a signed transaction through the Esplora server |
| [`cancel`](#cancel) | Cancel the transaction a lock signed that was never broadcast, so it can sign another |

### `init`

Makes the wallet's folder, with a new phrase of 24 words. A wallet that is already there is never replaced.

| Option | What it does |
|---|---|
| `--phrase-file FILE` | Restores the BIP-39 phrase in the file (`-` for standard input) in place of making one. Needs `--first-index` |
| `--first-index N` | With `--phrase-file`: the first index the phrase has never handed out, on any account or network (`0` if it was never used). The wallet hands out, finds and spends nothing below it |
| `--passphrase-file FILE` | Gives the phrase a BIP-39 passphrase: everything in the file but one last line ending. It is kept in the wallet and is part of every address |

A phrase, a passphrase, or a raw seed is at most 4,094 bytes: a longer file is refused, not cut short. A folder that holds a `passphrase` and no `phrase`, as an `init` that was stopped leaves, is refused until the file is moved away.

`init` doesn't print the phrase: copy the `phrase` file somewhere safe. A restored phrase comes without its record of the locks that have signed, which is why it must say where it starts: a lock below `--first-index` may have signed already, and the wallet won't touch it. Its coin can only be spent from the original folder.

### `address`

Prints the next lock's address on standard output and remembers it. Its path goes to standard error.

| Option | What it does |
|---|---|
| `--index N` | The lock at that index, in place of the next not handed out |
| `--account N` | The account under the phrase, `0` unless given |
| `--change` | The chain of change addresses, not the chain of deposit addresses |
| `--seed-file FILE` | The address of a raw 32-byte seed's one lock (64 hex characters in the file, `-` for standard input), with no wallet. It can't be combined with the three above |
| `--kind pins\|tags` | The kind of lock. `pins` is the default. `tags` is Espresso's newer lock: it signs in seconds, not minutes, and its spend is about 120 vB larger |

The two kinds are different locks: the same index, or the same raw seed, gives a different address in each. The lock with tags has had far less use, on this code and on Espresso's, so `pins` stays the default. `spend` and `sign` take `--kind` too. With `--from` they don't need it: the kind is found from the address. With `--index` or `--seed-file` alone, the lock is the one with pins unless `--kind tags` is given.

Two `address` commands at once wait for one another, so each gets its own address. Automatic allocation skips indexes already issued on another test network because all test networks share coin type `1'`.

A lock of the phrase is at `m/7773'/coin'/account'/chain'/index'` (see [derivation.md](derivation.md)). A raw seed has no path, and gives the same lock on every network, at each network's own address.

### `list`

Prints one line for each address handed out on the network: the lock's path, its address, `signed` or `unsigned`, and its kind (`pins`, `tags`, or `other` for a layout of its own), separated by tabs. The kind column is new in 0.2.

### `spend`

Builds the transaction that spends a lock's coin, signs it, and prints it in hex. It has one input, the lock's coin, and sends the whole coin: a lock signs once, so there is no change left at the lock.

| Option | What it does |
|---|---|
| `--from ADDRESS` | The lock, by an address `list` shows. Or name it by `--index` (with `--account` and `--change`), or by `--seed-file` |
| `--to ADDRESS` | Required. The address that gets the coin, less the fee and what `--pay` sends elsewhere |
| `--pay ADDRESS=SATS` | Another output of that many satoshis, before `--to`'s. May be given more than once |
| `--fee SATS` | The fee, in satoshis. One of `--fee` and `--fee-rate` is required |
| `--fee-rate SATS/VB` | The fee, in satoshis a virtual byte, counted on the largest the spend can be (about 1,060 vB) |
| `--coin TXID:N` | The lock's coin. Without it, the server is asked for the one coin at the lock's address |
| `--amount SATS` | What the coin is worth. It needs `--coin`, and with both the server isn't asked about the coin |
| `--allow-high-fee` | Lets the fee be more than half the coin, which is refused without it |
| `--broadcast` | Sends the signed transaction through the server once it is printed |
| `--multi` | Signs even if the lock signed another transaction that was never broadcast, cancelling that one ([`cancel`](#cancel)) |

How the coin is found:

| Given | What happens |
|---|---|
| Neither `--coin` nor `--amount` | The server lists the coins at the address. There must be exactly one, and it must be confirmed |
| `--coin` only | The coin must be among those the server lists at the address, and confirmed. Use it to choose among several |
| `--coin` and `--amount` | No lookup. Nothing checks that the coin exists or is worth that |

`spend` refuses, before the lock signs, what nodes wouldn't relay: more paid than the coin holds, an output below the dust limit, or an address of another network. It also refuses a fee of more than half the coin unless `--allow-high-fee` is given, and an output that pays the lock being spent, which could never spend it. A fee of `0` is refused; a fee that is above `0` and still too low to relay is not.

### `sign`

Signs a transaction built elsewhere, for any shape `spend` doesn't build: several inputs, or outputs it can't describe. The transaction is given in hex as the argument, or on standard input when the argument is `-`. Its inputs, their sequence numbers and its outputs are signed as they stand. Only its locktime and the lock input's sequence number are set.

| Option | What it does |
|---|---|
| `--from`, `--index`, `--account`, `--change`, `--seed-file` | The lock, as for `spend` |
| `--input N` | Which of the transaction's inputs spends the lock's coin, `0` unless given |
| `--amount SATS` | What the lock's coin is worth. Without it, the server is asked for the coin's transaction |
| `--broadcast` | Sends the signed transaction through the server once it is printed |
| `--multi` | Signs even if the lock signed another transaction that was never broadcast, cancelling that one ([`cancel`](#cancel)) |

The lock signs first. Its search sets the transaction's locktime, which every signature covers, so a transaction with another input already signed is refused: give it unsigned and sign the other inputs afterwards. For the same reason one transaction can't spend two locks. An output that pays the lock being spent is refused, as in `spend`, and so is a transaction whose one input leaves no fee.

Looking up the amount doesn't check that the coin is unspent or confirmed: the transaction was built elsewhere, and that is its builder's to know.

### `broadcast`

Sends a signed transaction, given in hex or on standard input (`-`), through the server, and prints its txid. It needs no wallet and reads no secret.

```sh
pqsb broadcast - < signed.hex
```

### `cancel`

Cancels the transaction a lock signed and that was never broadcast: its spend is wiped from the record, a note that the lock signed before is kept (`list` shows `unsigned, 1 cancelled`), and the lock can sign another transaction. `spend` and `sign` with `--multi` do the same as they sign the other transaction, once its spend is found.

| Option | What it does |
|---|---|
| `--from`, `--index`, `--account`, `--change`, `--seed-file` | The lock, as for `spend` |
| `--offline` | Cancels without asking the server. Without it, the server must still show the lock's coin unspent |

```sh
pqsb cancel --from tb1q...
```

A lock signs once because two of its spends for different transactions show enough of its openings to forge a third with a quantum computer. A cancelled transaction that was never sent and has no copy left shows nothing, so the next spend is as safe as a first. One that was broadcast, or copied somewhere (a file, a backup), does: after cancelling it the lock is protected like an ordinary address, by its ordinary signature, and not against a quantum computer. So `cancel` refuses a lock whose coin the server no longer shows, and `--multi` is never for a transaction that was broadcast.

## The server

A lock's coin is looked up, and its spend sent, through an [Esplora](https://github.com/Blockstream/esplora/blob/master/API.md) server, named by the address of its API.

| Network | Server when none is given |
|---|---|
| `bitcoin` | `https://mempool.space/api` |
| `testnet4` | `https://mempool.space/testnet4/api` |
| `testnet` | `https://mempool.space/testnet/api` |
| `signet` | `https://mempool.space/signet/api` |
| `regtest` | None: give `--server` or set `$PQSB_SERVER` |

The server is contacted only when a coin or an amount has to be looked up, or a transaction broadcast, and standard error names it first. `init`, `address` and `list` never contact it.

- **It learns the address asked about**, and from where. To tell a public server nothing, give `--coin` and `--amount` and send the transaction yourself, or run your own server.
- **It is trusted on whether the coin exists, is confirmed and is unspent, and on nothing else.** What the coin is worth is read from its own transaction, which must hash to the coin's txid and pay the lock. A server that lies about the rest can't take the coin, but it can have the lock sign a spend of a coin that isn't there, and the lock has then signed.
- **A coin must be confirmed** to be found by its address: a payment still in flight can be replaced. To spend one as it is, give `--coin` and `--amount`.
- **With several coins at one address**, `spend` lists them and asks for `--coin`. The lock signs once, and can't spend the others afterwards.
- **A signed transaction is printed before it is sent.** If the server refuses it or can't be reached, the command fails, and the lock has signed. The same command again, or `pqsb broadcast`, sends the same transaction with no second search.

The requests made are `GET /address/ADDRESS/utxo`, `GET /tx/TXID/hex` and `POST /tx`.

## What is printed where

Standard output carries only an address, the list, a signed transaction in hex, or a broadcast transaction's txid, so it can be redirected or piped. Everything else goes to standard error: what is being signed (the lock's address, the coin, each output, and the fee when the lock's input is the only one), how the search is going, the spend it found, and whether it was broadcast.

A command that fails prints `pqsb: ` and the reason on standard error, prints nothing on standard output unless a transaction was already signed, and exits with a status other than zero.

## The wallet's folder

The folder format is shared with the Rust `Wallet` API (see [architecture.md](architecture.md#4-wallet-folder-layout-and-invariants)).

| File | What it holds |
|---|---|
| `phrase` | The seed phrase, as plain text, readable by its owner only |
| `passphrase` | The phrase's passphrase, if it has one, kept the same way |
| `record/` | One file for each lock that has signed: its spend |
| `NETWORK.locks` | The addresses handed out on that network, one a line |
| `first-index` | In a restored wallet, the first index it may use |
| `fingerprint` | A hash that tells whether `phrase` and `passphrase` are the ones the wallet was made with. It reveals neither |
| `held` | Empty. Locked while `address` runs, so that two at once don't hand out one address |

- **The phrase is kept as plain text**, behind the file's permissions and nothing else. So is a passphrase.
- **No secret is an argument**, which the shell would keep in its history and show to other processes. A phrase, a passphrase or a raw seed is read from a file, or from standard input when the file is `-`.
- **A phrase or passphrase file that is changed is refused.** It would give other addresses than the ones handed out, so every command that derives a lock checks the two against `fingerprint` first.
- **An address line a crash cut short is dropped.** Its address was never printed, so the next `address` writes over it.
- **Keep the folder, and keep one copy in use.** A lock whose entry in `record` is lost can sign twice.

## Signing once

- Stopping a command before a spend is found leaves the lock unsigned.
- Once a spend is found it is on record: the same command again prints the same transaction without a search, and any other transaction for that lock is refused.
- A different fee, output or coin is a different transaction. Decide them before the search starts.
- A wrong `--amount` gives a spend Bitcoin rejects, and the lock has then signed.

---

**Related docs:** [README](../README.md) · [Docs index](README.md) · [Wallet guide](wallet.md) · [SDK guide](sdk.md) · [Protocol spec](protocol.md) · [Derivation spec](derivation.md) · [Architecture](architecture.md)
