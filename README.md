# pqsb-rs

Native Rust implementation of **PQSB-segwit**: quantum-safe, hash-based one-time signatures verified by standard Bitcoin Script, with no soft fork. A lock is an ordinary P2WSH address whose spend remains its owner's alone even if elliptic-curve signatures break.

This is an independent implementation written from the paper by **Espresso Systems**:

- **Paper:** [*Practical Quantum Safe Bitcoin — Introspection Signatures: Hash-Based One-Time Signatures for Bitcoin Script*](https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf) (December 2026)
- **Reference repo:** [EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB)

> [!WARNING]
> **Experimental and unaudited — use testnet coins only.**
>
> This repository is not affiliated with or endorsed by Espresso Systems and has not been audited. It is written from their paper; the one part that follows their MIT-licensed code closely is the tag fitting of the lock with tags (`crates/pqsb/src/tags.rs`, after `qsb2/p2wsh_tags.py`). Key derivation from a seed is this repository's own unreviewed design and may change (changing addresses for a given seed). The paper itself notes that it has "not formally established when a security level is sufficient for Bitcoin." Do not use this for real funds.

## Quick start

Requires Rust **1.94.1+** (edition 2024).

### Command-line wallet (`pqsb`)

```sh
cargo install pqsb-cli    # or from a local checkout: cargo install --path crates/pqsb-cli

pqsb init          # create a 24-word wallet in ~/.pqsb (testnet4 by default)
pqsb address       # issue a fresh lock address (send one coin, once)
pqsb list          # show issued addresses, signed/unsigned status and kind

# Optional: Espresso's newer lock with tags signs in seconds, not minutes. A different address.
pqsb address --kind tags

# Spend the whole coin to an address, less fee (takes minutes at level 80).
pqsb spend --from tb1q... --to tb1q... --fee-rate 2 --broadcast > signed.hex

# Offline alternative: specify the coin and amount, then broadcast yourself or later.
pqsb spend --from tb1q... --coin <txid>:<vout> --amount 100000 --to tb1q... --fee-rate 2 > signed.hex
pqsb broadcast - < signed.hex
```

### Rust wallet (`pqsb` with `features = ["wallet"]`)

The folder-backed `Wallet` manages BIP-39 keys, address allocation, and the signed-once record (sharing the exact same folder layout as `pqsb-cli`):

```rust
use bitcoin::{Amount, Network, Transaction};
use pqsb::{SearchControl, Wallet};

let wallet = Wallet::create("testnet-wallet", Network::Testnet4)?;
let deposit = wallet.next_address()?;
println!("Send one Testnet4 deposit to {deposit}");

// Later, given the confirmed funding transaction and output index (`vout`):
let signed: Transaction =
    wallet.spend(&funding_tx, vout, "tb1q...", Amount::from_sat(2_000), &SearchControl::new())?;
```

Try the offline example (creates a temporary wallet, issues an address, reopens it; append `-- --spend` to run a level-80 search):

```sh
cargo run --release -p pqsb --features wallet --example wallet_payment
```

### Low-level SDK (`pqsb`)

For custom transaction shapes (multiple inputs/outputs), custom `SpendRecord` backends, or search progress/cancellation, use `LockSecrets` and `spend_lock` directly:

```rust
use bitcoin::{Network, Transaction};
use pqsb::{Error, LockLayout, LockSecrets, MemoryRecord, SearchControl, build_lock_address, spend_lock};

fn receive_and_spend(seed: &[u8; 32], mut tx: Transaction, amount: u64) -> Result<Transaction, Error> {
    let secrets = LockSecrets::derive(seed, &LockLayout::level_80())?;
    let address = build_lock_address(Network::Testnet4, secrets.script());
    println!("Send one coin to {address}");

    // `tx` must spend that coin at input 0, with final inputs, sequence numbers, and outputs.
    // `spend_lock` searches for a valid locktime + input-0 sequence and writes the witness.
    let mut record = MemoryRecord::default(); // use `FileRecord` for anything durable
    let control = SearchControl::new();       // supports `cancel()` and `tries()` from another thread
    spend_lock(&secrets, &mut tx, 0, amount, &mut record, &control)?;
    Ok(tx)
}
```

Other runnable examples:

```sh
# Fast end-to-end SDK example using a test lock (completes in < 1 s)
cargo run --release -p pqsb --features bip39,file-record --example wallet

# Print a level-80 testnet4 address from a raw 32-byte hex seed or BIP-39 phrase
cargo run -p pqsb --example address -- 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
cargo run -p pqsb --features bip39 --example address -- \
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about" 0
```

## Hard limits

These are inherent to the PQSB construction, not implementation limitations:

- **One spend per lock.** Signing a second, different transaction reveals more secret scalars and breaks the security level. `spend_lock` persists the spend to its `SpendRecord` *before* returning it and refuses any second, different request.
- **One deposit per address.** Two coins paid to the same address would require two spends of one lock.
- **One lock per transaction.** Two locks would need to satisfy the predicate at the same locktime/sequence, squaring the search work. Ordinary inputs alongside one lock, and multiple outputs, are fine.
- **No fee bumping.** Any change to the transaction (including fee or outputs) is a different spend of the lock.
- **Minutes to sign** at level 80 with the default lock (~3.7 billion expected tries on CPU; see [Performance](#performance)). The newer lock with tags signs in seconds (~185 million expected tries).
- **Large spends.** A level-80 spend is ~1,060 vB, or ~1,180 vB for a lock with tags.
- **Single holder only.** The secret scalars belong to one signer; locks cannot be shared or multisig.

## How it works

This repository implements **PQSB-segwit** (not the legacy bare-script construction).

A level-80 lock (`LockLayout::level_80()`) is a P2WSH script committing to **79 secret scalars** (by their hashes) and an ordinary secp256k1 key. To spend, the signer opens **9** of the 79 scalars (with 4 pins) and searches for a transaction `lock_time` and lock-input `sequence` where Bitcoin's own signature checks accept those 9 openings for this transaction. The signer chooses from 79 scalars while an attacker who sees a spend has only the 9 revealed openings; that gap in search work is the signature's security.

### Two kinds of lock

| | Lock with pins (default) | Lock with tags (new in 0.2) |
|---|---|---|
| Layout | `LockLayout::level_80()` | `LockLayout::tags_level_80()` |
| Commitments / positions | 79 / 9, with 4 pins | 113 / 8, in 3 groups with a tag each |
| Expected tries to sign | ~2^31.8 (minutes on a laptop) | ~2^27.5 (seconds on a laptop) |
| Spend size | ~1,060 vB | ~1,180 vB |
| Get one | `pqsb address`, `Wallet::next_address` | `pqsb address --kind tags`, `Wallet::next_tags_address` |

Espresso published the lock with tags on 7 December 2026 and no longer makes the lock with pins. Both are supported here, and a lock with pins already funded is spent as before. Pins stays the default because the lock with tags is newer and less tried: by Espresso's own notes no lock with tags had been funded on mainnet when it was published, and part of its analysis is simulated, not proved. The two are different scripts, so the same seed or wallet index gives a different address in each. See [docs/protocol.md](docs/protocol.md#the-lock-with-tags-over-groups).

Signing is therefore a search that *finishes* the transaction by setting its locktime and the lock input's sequence number. The script also ends with a standard ECDSA check against the lock's secp256k1 key, so against classical attackers a lock is at least as strong as an ordinary P2WSH output.

### Security levels and proof caveats

- **What "80 bits" means:** It is the paper's classical forgery target against an *unconfirmed* spend—a forger who has seen one spend needs roughly 2^80 tries (each a few SHA-256 evaluations) to forge another transaction from the same openings. It is a count of classical tries, not a key size or a claim about quantum attacks (which the paper analyses separately). Before a spend is broadcast, no opening is public; the paper estimates unspent coins at ~150 bits.
- **Departure from the paper's proof:** The paper proves its bound for a uniform 256-bit nonce placed in an `OP_RETURN` output. Like Espresso's measured implementation, this crate varies `lock_time` and the lock input's `sequence` instead—which the paper flags as "outside the model of the proof" (*Predictable nonces; unverified*). Its rough estimate that predictable nonces do not help an attacker for this predicate is unverified, so the stated level applies to the paper's formal signing model rather than the nonce search run here.
- **Custom layouts:** `LockLayout` is public data and validates every shape against Bitcoin consensus, standard relay limits, and spendability (requiring at least `3·pins − 1` commitments when pinned). Only Espresso's published SegWit levels and several small shapes have been cross-checked against Espresso's tool; a custom layout that passes validation will run and be accepted by Bitcoin Core, but evaluating its security level from the paper is up to the caller.

See [docs/protocol.md](docs/protocol.md) for the script, witness stack, four-check ECDSA predicate, pins, and search filter.

## Code Structure

The workspace separates public script handling from secret-handling code, and denies `unsafe_code`, `clippy::unwrap_used`, and `clippy::expect_used` across all crates:

| Crate | Responsibility | Key dependencies |
|---|---|---|
| `pqsb-script` | Public-only side: `LockLayout`, `Lock`, `build_lock_script`, `read_lock_script`, `build_lock_output`, `build_lock_address`, `ScriptError`. Links no secret-handling code. | `bitcoin`, `thiserror` |
| `pqsb` | Signer side: `LockSecrets`, CPU search (`spend_lock`, `SearchControl`), signed-once records (`SpendRecord`, `MemoryRecord`, `FileRecord`), BIP-32/BIP-39 derivation, and `Wallet`. Re-exports all of `pqsb-script`. | `pqsb-script`, `k256`, `sha2`, `hmac`, `zeroize` |
| `pqsb-cli` | The `pqsb` binary: local level-80 wallet over `Wallet`/`FileRecord`, plus Esplora coin lookup and broadcast. | `pqsb`, `bitcoin`, `clap`, `zeroize`, `minreq`, `serde_json` |

### `pqsb` feature flags

| Feature | Enables |
|---|---|
| *(default)* | Raw 32-byte seed derivation (`LockSecrets::derive`), `spend_lock`, `MemoryRecord`, and all `pqsb-script` exports |
| `bip32` | Hardened derivation `m/7773'/coin'/account'/chain'/index'` (`lock_path`, `derive_lock_seed`, `LockSecrets::derive_at`) |
| `bip39` | English BIP-39 phrase derivation (`derive_lock_seed_from_phrase`); implies `bip32` |
| `file-record` | Durable one-file-per-lock `FileRecord` with atomic non-clobbering writes and directory fsync |
| `consensus-check` | Verifies every newly found spend with Bitcoin Core's `libbitcoinconsensus` before recording it (requires a C++ compiler) |
| `wallet` | Folder-backed `Wallet` API (shared format with `pqsb-cli`); implies `bip39`, `file-record`, `consensus-check` |

Every BIP-32 path step must be hardened (purpose `7773'` and HMAC label `pqsb-rs lock seed v1` are this crate's own conventions, not a standard). Because all steps are hardened, no xpub exists and watch-only derivation is not possible. See [docs/derivation.md](docs/derivation.md) for the full byte-by-byte specification, test vectors, and a standalone Python reference.

## Command-line Wallet (`pqsb`)

| Command | Summary |
|---|---|
| `init` | Create the wallet folder (`--home`, `$PQSB_HOME`, or `~/.pqsb`) with a new 24-word phrase, or restore one via `--phrase-file` / `--passphrase-file` (a restored phrase also needs `--first-index N`, the first index it has never handed out). Never overwrites an existing wallet. |
| `address` | Print the next deposit address and record it (or target a specific `--index`/`--account`/`--change`, or a raw 32-byte `--seed-file` with no wallet; `--kind tags` for the newer lock with tags). |
| `list` | List issued locks on the active network with derivation path, address, `signed`/`unsigned` status, and kind (`pins` or `tags`). |
| `spend` | Build a single-input spend of a lock's coin (sending everything less `--fee`/`--fee-rate` and any `--pay ADDRESS=SATS` outputs to `--to`), sign it, print hex, and optionally `--broadcast`. |
| `sign` | Sign a transaction built elsewhere (hex or `-` on stdin) at `--input N`, preserving all inputs/outputs and setting only `lock_time` and input `N`'s sequence. |
| `broadcast` | Broadcast a signed transaction (hex or `-` on stdin) through the Esplora server and print its txid. Needs no wallet. |

Key operational notes (see [docs/cli.md](docs/cli.md) for every flag, I/O stream rule, and wallet file detail):

- **Networks:** `--network` defaults to `testnet4` (also supports `testnet`, `signet`, `regtest`, and `bitcoin`/`mainnet` with a warning on stderr). Mainnet uses SLIP-44 coin `0'`; test networks share coin `1'`.
- **Esplora server:** Uses `--server`, `$PQSB_SERVER`, or mempool.space's API for the network (none for `regtest`). Contacted only for coin/amount lookups or broadcast. Funding amounts and scripts are verified against the raw funding transaction, so the server is trusted only on whether a coin exists, is confirmed, and is unspent. Pass `--coin` and `--amount` and omit `--broadcast` to stay completely offline.
- **Secrets & durability:** The phrase (and optional passphrase) are stored as owner-only plain-text files inside the wallet folder. Secrets are never accepted as CLI arguments (only via file or `-` on stdin). Keep the whole folder intact and run only one active copy—a restored phrase comes without its `record/`, and losing an entry in `record/` allows a lock to sign twice.

## Documentation

See [docs/README.md](docs/README.md) for the full documentation.

## Verification & testing

```sh
cargo test --workspace --all-features
cargo test --workspace --release --all-features -- --ignored --nocapture   # timed real level-64/72/80 searches (minutes)
```

What the test suite checks:

- **Byte-for-byte parity with Espresso's tool:** `crates/pqsb-script/tests/fixtures/` contains a level-80 lock's funding transaction and mined testnet4 spend created by Espresso's tool (`9aa7ac2edc6c42a525ac28e1f7a3094b0eef596a97bd46bbbb9d3cbee86bc6c8`). `pqsb-script` reproduces its exact script and address. Scripts for all six published SegWit levels and edge-case shapes (odd leftover commitments, zero pins, >128 commitments) match Espresso's builder by SHA-256.
- **Bitcoin Core script execution:** Every spend found in tests (and the testnet4 fixture) is verified against `bitcoinconsensus` (Bitcoin Core 26's interpreter), and mutated witnesses (swapped tags, shifted indices, wrong pin tags, exchanged groups) are asserted to fail.
- **Relay policy:** Generated spends are checked against standard relay rules (low-S signatures, compressed keys, witness items <= 80 B, <= 100 witness items, minimal `CScriptNum`, script <= 3,600 B, witness within layout bound).
- **Search filter soundness:** The fast 8-byte difference pre-filter is tested against the exact predicate across every strictest length (55–59 bytes) on random digests and boundary cases to ensure zero false negatives.
- **Signed-once durability:** Covers idempotent replays, rejection of modified inputs/outputs/amounts, pre-signing rejection of invalid transactions, zeroization and fail-closed behavior on write errors, and concurrent `FileRecord` writers.
- **Seed derivation & CLI server:** Covers deterministic hardened derivation, rejection of soft/empty paths, a pinned regression vector, and mock Esplora server scenarios (unconfirmed/missing/multiple UTXOs, script/amount mismatches, refused broadcasts).

### Live spends

#### Testnet4

Thirteen level-80 spends signed by the `pqsb` binary have been mined on testnet4. Each spends one lock; transactions 3–7 were broadcast as an unconfirmed chain and mined together, as were 8 and 9, and 10–13. Transactions 9 and 11–13 spend locks with tags; the others spend locks with pins.

| # | Transaction | Spends | Outputs (sat) | Fee (sat) | Size (vB) | Search | Block |
|---|---|---|---|---|---|---|---|
| 1 | [`baeafb81…447d`](https://mempool.space/testnet4/tx/baeafb811c27da651f9126794b5b53e39cce59886c177b55cb3a28374cb5447d) | wallet lock 0 | lock 1: 497,856 | 2,144 | 1,072 | 3.27bn tries, 263 s | 165162 |
| 2 | [`6f408097…b5c0`](https://mempool.space/testnet4/tx/6f408097e36d16802d49ec314cf703bc7127d53544e5d320e92c03c1ae8db5c0) | wallet lock 1 | lock 3: 247,808; P2WPKH: 247,808 | 2,240 | 1,103 | 1.52bn tries, 108 s | 165167 |
| 3 | [`b92cab82…f2cd`](https://mempool.space/testnet4/tx/b92cab824481167eaf10fbd6981d10ced96b005c0a59af4c7d4cdf923ddaf2cd) | wallet lock 3 | lock 2: 80,000; lock 4: 80,000; lock 5: 85,492 | 2,316 | 1,158 | 7.40bn tries, 497 s | 165170 |
| 4 | [`1ea8d980…c658`](https://mempool.space/testnet4/tx/1ea8d9806f26e8dc4e1d6f95f3f08ba2621f76ca0fe0ddc48c52ce3bcca0c658) | wallet lock 2 (`sign`) | P2WPKH: 77,800 | 2,200 | 1,060 | 2.40bn tries, 178 s | 165170 |
| 5 | [`2802e5d7…a507`](https://mempool.space/testnet4/tx/2802e5d77a1be88b7c517db23e0f00a4fe7de040cb445396a6f0bb343278a507) | wallet lock 4 | raw-seed lock: 77,856 | 2,144 | 1,072 | 3.80bn tries, 291 s | 165170 |
| 6 | [`d0c28ef3…8a55`](https://mempool.space/testnet4/tx/d0c28ef3cc0c676bc7077b9dc9635134d6e899a0e4493381f3ed2e972dbb8a55) | raw-seed lock (`--seed-file`) | P2WPKH: 75,736 | 2,120 | 1,060 | 4.30bn tries, 333 s | 165170 |
| 7 | [`16b50a98…dbbf`](https://mempool.space/testnet4/tx/16b50a984702a04b3abe1496eed27a451d049d951b2bc0d032451ae4fed7dbbf) | wallet lock 5 | lock 6: 83,192 | 2,300 | 1,072 | 4.55bn tries, 365 s | 165170 |
| 8 | [`dba7fc7c…8b21`](https://mempool.space/testnet4/tx/dba7fc7cb7501212fe118dd7b7eedb664bb950066ca7beb04651daec7eac8b21) | wallet lock 6 | lock 7 (tags): 81,048 | 2,144 | 1,072 | 4.32bn tries, 110 s | 165405 |
| 9 | [`c7613091…0d85`](https://mempool.space/testnet4/tx/c761309160f10f664931dd1585186503ca1061b3b2b23dcfca91f60523d80d85) | wallet lock 7 (**tags**) | lock 8: 78,664 | 2,384 | 1,192 | 0.74bn tries, 16 s | 165405 |
| 10 | [`91b26792…b97d`](https://mempool.space/testnet4/tx/91b26792c4ecf741b7cbb6d2dd1916348308723d13286ce201aa46dfcd3ab97d) | wallet lock 8 | lock 9 (tags): 76,520 | 2,144 | 1,072 | 9.58bn tries, 249 s | 165575 |
| 11 | [`fd3d8161…27a4`](https://mempool.space/testnet4/tx/fd3d8161db067d43718eb1827e16fc706e092ac917df13708d5d04c0725127a4) | wallet lock 9 (**tags**) | lock 10 (tags): 74,136 | 2,384 | 1,191 | 0.06bn tries, 1.6 s | 165575 |
| 12 | [`f604e802…d416`](https://mempool.space/testnet4/tx/f604e802e36f4ad7e5bdf598a85946b832ef09fa71b0e2e23f021ad94c9fd416) | wallet lock 10 (**tags**) | lock 11 (tags): 71,752 | 2,384 | 1,191 | 0.33bn tries, 7.1 s | 165575 |
| 13 | [`61febc10…3afb`](https://mempool.space/testnet4/tx/61febc10ad0bf85481d2054c1cf564ebb4b7dc2f11cacf6c93f84ddbff6d3afb) | wallet lock 11 (**tags**) | lock 12 (tags): 69,368 | 2,384 | 1,192 | 0.08bn tries, 1.7 s | 165575 |

#### Mainnet

Three level-80 spends signed by the `pqsb` binary have been mined on mainnet, as small trials. Transactions 2 and 3 were broadcast as an unconfirmed chain and mined together; transaction 3 is the first mainnet spend of a lock with tags. The warning at the top of this README still stands: do not use this for real funds.

| # | Transaction | Spends | Outputs (sat) | Fee (sat) | Size (vB) | Search | Block |
|---|---|---|---|---|---|---|---|
| 1 | [`d06ccf9e…6d33`](https://mempool.space/tx/d06ccf9e0722a76b87d3da49680dd76f1ee27e5b37f18880e1f9e407bd086d33) | wallet lock 0 | lock 1: 27,686; P2WPKH: 27,686 | 1,656 | 1,103 | 9.96bn tries, 253 s | 979100 |
| 2 | [`3e6c214c…02b7`](https://mempool.space/tx/3e6c214c770bf3c59ae5796f48e3a812baf8c1325b71e7602d79ed2b065502b7) | wallet lock 1 | lock 2 (tags): 25,542 | 2,144 | 1,072 | 1.18bn tries, 32 s | 979363 |
| 3 | [`b6040228…7974`](https://mempool.space/tx/b604022814d565473967bc76170610c476967aab54215ba5656321e83e357974) | wallet lock 2 (**tags**) | lock 3: 23,158 | 2,384 | 1,191 | 0.10bn tries, 2.4 s | 979363 |

Search times are from one laptop run each; the expected number of tries at level 80 is about 3.7bn for a lock with pins and about 0.19bn for a lock with tags.

## Performance

The search runs on CPU across all available cores. Each try computes two double-SHA-256 digests and a table lookup, and costs about the same in both kinds of lock: what differs is how many tries a spend needs.

| Level | Lock with pins | Lock with tags |
|---|---|---|
| 64 | ~2^15.8 | ~2^11.5 |
| 72 | ~2^23.8 | ~2^19.5 |
| 80 | ~2^31.8 (~3.7 billion) | ~2^27.5 (~185 million) |

These are expected tries; the number for any one spend varies widely. At level 80 the lock with tags needs about 20 times fewer, for a spend about 120 vB larger.

### Level 80, pins against tags

Release builds on an **Apple M1 Pro (10 cores)** on 7 December 2026, with the machine in ordinary use (load average about 7 to 13):

| Lock | Spend | Tries | Wall time | Throughput |
|---|---|---|---|---|
| Pins | Testnet4 transaction 8 | 4.32 billion | 110 s | 39.3 M tries/s |
| Tags | Testnet4 transaction 9 | 738 million | 15.9 s | 46.4 M tries/s |
| Tags | Test spend 1 | 150 million | 3.3 s | 45.3 M tries/s |
| Tags | Test spend 2 | 178 million | 4.3 s | 41.9 M tries/s |
| Tags | Test spend 3 | 282 million | 6.9 s | 40.7 M tries/s |

At about 40 million tries a second, the expected time to sign is about 90 seconds for a lock with pins and about 5 seconds for a lock with tags. The three test spends are `level_80_with_tags` in `crates/pqsb/tests/tags.rs`.

### Under heavy load

Measured on the same machine on 6 December 2026 while it was heavily loaded by unrelated work (load average > 300), locks with pins only. They are conservative lower bounds:

| Level | Tries | Wall time | Throughput |
|---|---|---|---|
| Level 80 (1 spend) | 4.43 billion | 291 s | 15.2 M tries/s |
| Level 80 (20 s samples, ×2) | — | 20 s | 13.6 – 14.9 M tries/s |
| Level 72 (3 spends) | 0.04 – 45 million | 0.004 – 4.2 s | 9 – 21 M tries/s |
| Level 64 (3 spends) | 34,000 – 233,000 | 0.008 – 0.033 s | — |

For rough context only (not benchmarked under identical conditions), Espresso's CPU solver ran at ~26–29 M tries/s on the same machine on other days, and Espresso reports 85 M tries/s for its SHA-instruction build on a MacBook M3's 8 cores.

## License

Licensed under the [MIT License](LICENSE).


The PQSB construction, security analysis, and reference implementation belong to [Espresso Systems](https://github.com/EspressoSystems/PQSB). This repository is an independent Rust implementation and is not affiliated with or endorsed by them.
