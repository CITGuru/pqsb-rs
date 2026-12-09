# Workspace architecture, safety boundaries and record durability

This guide introduces how `pqsb-rs` is structured to keep a **stateful one-time signature scheme** safe in practice—covering crate boundaries, the signed-once gate, crash-safe on-disk durability, memory zeroization, what the CLI trusts when talking to an Esplora server, and how both lock kinds share the same safety boundaries.

## Why this architecture looks the way it does

Ordinary Bitcoin signatures (ECDSA and Schnorr) are **stateless**: you can re-sign a transaction with a higher fee or replace an unconfirmed spend without weakening the key.

PQSB is **stateful**: a lock's security level holds for **one** spend. Releasing witnesses for two different transactions reveals more of the lock's secret scalars and breaks its forgery resistance—even if it happens by accident after a crash, a concurrent process race, a bad transaction draft, or a restored backup.

The workspace is therefore built around three defensive principles:

1. **Isolate secrets from public script code:** `pqsb-script` handles layouts, scripts, and P2WSH addresses with zero secret-handling dependencies.
2. **Make the signed-once gate impossible to bypass:** `find_spend` is crate-private (`pub(crate)`). Every witness must pass through `spend_lock`, which commits the spend to a durable `SpendRecord` *before* mutating the caller's transaction.
3. **Fail closed on ambiguity:** Damaged record files, unreadable `first-index` files, altered `phrase`/`passphrase` files, or a failed `libbitcoinconsensus` check never fall back to signing—they refuse and leave the lock unsigned.

Across the entire workspace, `unsafe_code`, `clippy::unwrap_used`, and `clippy::expect_used` are denied.

---

## 1. Crate boundaries and feature gates

```text
pqsb-script   (public only: LockLayout, TagGroups, Lock, build/read_lock_script, P2WSH output & address)
     ▲
     │ re-exported in full
   pqsb       (LockSecrets, find_spend [pub(crate)], tags fit [pub(crate)], spend_lock, SpendRecord, MemoryRecord)
     │         ├─ bip32           hardened derivation (m/7773'/...)
     │         ├─ bip39           English BIP-39 phrases (implies bip32)
     │         ├─ file-record     one-file-per-lock FileRecord
     │         ├─ consensus-check pre-record bitcoinconsensus::verify
     │         └─ wallet          folder-backed Wallet (implies bip39, file-record, consensus-check)
     ▲
     │ depends on pqsb[wallet]
 pqsb-cli     (`pqsb` binary: wallet commands + Esplora client over minreq/rustls)
```

- **`pqsb-script`** depends only on `bitcoin` and `thiserror`. Explorers, watch-only trackers, and script verifiers can depend on `pqsb-script` alone without linking any secret-handling code.
- **`pqsb`** keeps both `find_spend` (`crates/pqsb/src/spend.rs`) and the tag-group fitter (`crates/pqsb/src/tags.rs`) crate-private. The sole public function that returns a spend is `spend_lock` (`crates/pqsb/src/record/mod.rs`), which requires a `&mut dyn SpendRecord`.
- **`pqsb-cli`** wraps `pqsb`'s `Wallet` API and adds an Esplora client (`crates/pqsb-cli/src/chain.rs`).

---

## 2. The signed-once gate (`spend_lock`)

Every spend request flows through five sequential stages before a single witness byte reaches `tx`:

```text
spend_lock(secrets, &mut tx, input, amount, record, control)
   │
   ├─ 1. check_request()          invalid tx / >400k WU / 2nd lock ──▶ Err(Transaction / NoSuchInput)  [unsigned]
   ├─ 2. digest_request()         canonical request hash (tx + input + amount)
   ├─ 3. record.read(&lock_id)    hit + same request  ───────────────▶ replay recorded spend (tries=0)
   │                              hit + diff request  ───────────────▶ Err(AlreadySigned)
   │                              I/O or parse error  ───────────────▶ Err(Record)                     [fail closed]
   ├─ 4. find_spend() + verify    cancelled ─────────────────────────▶ zeroize witness, Err(Cancelled) [unsigned]
   │                              consensus-check fails ─────────────▶ zeroize witness, Err(Rejected)  [unsigned]
   └─ 5. record.write(&lock_id)   Ok ────────────────────────────────▶ apply witness to tx, return Ok
                                  Err ───────────────────────────────▶ zeroize witness, re-read record to reconcile
```

1. **Pre-signing validation (`check_request`):** Before touching the record or starting a search, rejects transactions Bitcoin would refuse regardless of witness:
   - empty inputs or empty outputs;
   - out-of-range `input` index;
   - any null/coinbase outpoint (`OutPoint::is_null`) or duplicate outpoint;
   - any output or sum of outputs above `21,000,000 BTC`, or `amount == 0` / `amount > 21,000,000 BTC`;
   - single-input transaction paying more than `amount`;
   - another input already carrying a signed PQSB lock witness (changing `lock_time` would invalidate that lock's spend);
   - non-empty `script_sig` on the lock input;
   - worst-case transaction weight exceeding `400,000` WU (`max_weight`: base bytes × 4 + 2-byte SegWit marker/flag + `max_witness_bytes` for the lock input + `witness.size()` for every other input, including 1 byte per empty witness).
2. **Request binding (`digest_request`):** Hashes a canonicalized copy of `tx` (`lock_time = 0`, lock input's `sequence = 0`, all `script_sig` and `witness` cleared) together with `input` and `amount`. Re-submitting the exact same unsigned—or already-signed—transaction reproduces the same digest; changing any input, output, fee, input index, or amount produces a different digest.
3. **Record lookup:** Reads `record.read(&lock_id)` where `lock_id = SHA256(script)` (the P2WSH witness program). Matching requests replay immediately with `tries == 0`; mismatched requests return `Err(Error::AlreadySigned)` without touching `tx`; unreadable or damaged entries fail closed with `Err(Error::Record(_))`.
4. **Search and consensus pre-check:** `find_spend` runs without mutating `tx`. With `consensus-check` enabled (default in `wallet` and `pqsb-cli`), the candidate spend is verified via `bitcoinconsensus::verify` against the lock's P2WSH output script and `amount` *before* recording. If Bitcoin Core's interpreter rejects it, the witness is zeroized and `Err(Error::Rejected)` is returned with the lock still unsigned.
5. **Commit and reconcile:**
   - If `control.is_cancelled()` became true, the uncommitted witness is zeroized and `Err(Error::Cancelled)` is returned without writing.
   - Otherwise `record.write(&lock_id, &recorded)` executes **before** `tx` is modified.
   - If `write` fails (e.g., a concurrent process won the race for the same lock, or `sync_folder` failed after file creation), the uncommitted `spend.witness` and `recorded.witness` are zeroized immediately and `record.read` is re-checked: if a durable entry now exists, it settles the call (replaying if `request` matches, or returning `AlreadySigned` if another request won); otherwise `Err(Error::Record(_))` is returned and nothing is released.

---

## 3. On-disk `FileRecord` protocol

With the `file-record` feature (`crates/pqsb/src/record/file.rs`), `FileRecord::in_folder(dir)?` verifies `dir` exists and is a directory up front, and stores **one immutable JSON file per lock** at `<dir>/<lock_id_hex>.json`:

- **No shared file:** Concurrent handles or processes spending different locks never contend on or rewrite each other's entries, and the store never grows into a monolithic file.
- **Size cap:** `MAX_ENTRY_BYTES = 256 KiB` is enforced on both write and read (far larger than any valid P2WSH witness, preventing unbounded memory allocation).
- **Atomic create-without-replace:** `write` checks `symlink_metadata`, writes JSON to a `.pending-*.tmp` file in the same directory with mode `0o600` (on Unix), flushes, calls `sync_all`, and publishes via `NamedTempFile::persist_noclobber` (atomic non-clobbering link/rename; fails if another writer already created `<lock_id_hex>.json`).
- **Directory durability on write *and* read:** On Unix, `sync_folder()` calls `fsync` on the record directory after `persist_noclobber` **and** inside `read()` before returning any existing entry. Even if an earlier writer crashed after naming the file but before syncing the directory, no subsequent retry can release the witness until the directory entry itself is synced to disk. (Non-Unix platforms without directory `fsync` rely on file-level `sync_all`.)
- **Integrity checks on read:** `Entry` uses `#[serde(deny_unknown_fields)]`, strict ASCII hex parsing, and verifies `entry.lock == hex(lock_id)`. Damaged, truncated, oversized, or mismatched files return an error rather than `Ok(None)`.
- **Cleanup of abandoned pending files (`wipe_abandoned`):** When `FileRecord::in_folder` opens a directory, it scans for `.pending-*.tmp` files older than 10 minutes (`600 s`)—left behind if a writer was killed mid-commit—overwrites their bytes with zeros, syncs, and removes them so uncommitted witness openings do not linger on disk.

---

## 4. Wallet folder layout and invariants

The Rust `Wallet` (`crates/pqsb/src/wallet.rs`) and `pqsb-cli` share the exact same directory format (`$PQSB_HOME`, default `~/.pqsb`, directory mode `0o700` on Unix):

```text
~/.pqsb/
├── phrase            # 0o600, plain-text 24-word BIP-39 mnemonic (never printed, never replaced)
├── passphrase        # 0o600, optional plain-text BIP-39 passphrase (only created if non-empty)
├── fingerprint       # 0o600, SHA-256 over a reserved path's lock seed; detects phrase/passphrase tampering
├── first-index       # 0o600, optional floor index in restored wallets (refuses indexes below it)
├── <network>.locks   # 0o600, append-only log: `<account> <chain> <index> <address>` per issued lock (either kind)
├── held              # 0o600, empty file locked via OS file lock to serialize address allocation & init
└── record/           # 0o700, `FileRecord` directory containing one `<lock_hex>.json` per signed lock
```

Key wallet invariants:

- **Tamper detection (`fingerprint`):** On creation, the wallet computes `SHA256("pqsb-rs wallet fingerprint v1" ‖ lock_seed(m/7773'/0'/2147483647'/1'/2147483647'))` and writes it to `fingerprint`. Every secret read verifies `phrase` and `passphrase` against `fingerprint` before deriving any lock, preventing silent address mismatch if either file is edited, removed, or swapped.
- **Restored-wallet index floor (`first-index`):** Restoring a phrase does **not** restore `record/`. `Wallet::restore` and `pqsb init --phrase-file` require a `first_unused_index` / `--first-index` floor, persisted in `first-index`. Any request to issue, derive, or spend below that index is refused, and a damaged or unreadable `first-index` fails closed rather than defaulting to `0`.
- **Safe address allocation (`held`, `<network>.locks`):**
  - Concurrent `init`, `next_address`, `next_tags_address`, `reserve_address`, and `addresses` calls serialize on an OS file lock on `held`.
  - A trailing partial line left by a crash in `<network>.locks` (missing `\n`) was never returned to any caller; reads ignore it and the next write truncates it before appending and syncing both file and directory.
  - Automatic allocation skips indexes already issued on any other test network (since `testnet`, `testnet4`, `signet`, and `regtest` all share SLIP-44 coin `1'`), and skips any index that already has a `record/` entry.
- **Lock kind detection (no schema change):** `<network>.locks` keeps the same four fields for locks with pins and locks with tags, so a `0.1.0` wallet folder reads unchanged. `Wallet::layout_of` determines the kind by deriving both level-80 locks at the address's position and matching addresses; `Wallet::spend` and the CLI's `--from` do the same, and any address matching neither is refused.
- **Destination safety (`Wallet::spend`):** Before signing, `Wallet::spend` refuses a zero fee, a fee exceeding half the funding output, dust outputs, and any destination that matches the lock being spent *or* any other issued lock of the wallet that already has a `record/` entry.
- **No secrets on the command line:** Secrets (`phrase`, `passphrase`, `--seed-file`) are never accepted as CLI arguments and are read into fixed-capacity `Zeroizing<String>` buffers (capped at `4,094` bytes so the buffer never reallocates and leaves copies behind).

---

## 5. Memory zeroization boundaries

| Category | Handling |
|---|---|
| **Zeroized on drop** | `LockSecrets` (all `N` scalars, openings, ordinary signing key); intermediate scalar derivation buffers (`Stream::below`, HMAC outputs); `Search::signed` (`2N` signed scalars); `Filter` (`ranges` and `coarse` bitmap derived from secret scalars); `Found` (`choices`, `indices`, `tagged`); search `candidates`; in-progress `groups` in `finish()`; uncommitted `spend.witness` on cancellation, consensus rejection (`Error::Rejected`), or write failure; BIP-39 mnemonics and seeds (`bip39` `zeroize` feature); BIP-32 derived node bytes; `Wallet` and `pqsb-cli` secret input buffers |
| **Not secret (not zeroized)** | Public commitments, public keys, lock scripts, addresses, `fingerprint`, and already-recorded witnesses (which are public transaction data once committed) |

**Platform caveats:** Rust's `zeroize` prevents compiler dead-store elimination, but does not lock pages against OS swap (`mlock`), prevent core dumps, or erase OS filesystem remnants (such as copy-on-write blocks or journal entries for plain-text wallet files).

---

## 6. Esplora server trust model (`pqsb-cli`)

`pqsb-cli` contacts an Esplora server (`crates/pqsb-cli/src/chain.rs`, 30 s HTTP timeout) only when a coin/amount lookup or `--broadcast`/`broadcast` is requested:

| Dimension | Behavior |
|---|---|
| **What the server learns** | Queried addresses, txids, and client IP. Passing `--coin` and `--amount` avoids all lookup requests; omitting `--broadcast` keeps signing completely offline. |
| **What `pqsb-cli` verifies** | `Server::amount` fetches the full funding transaction (`/tx/<txid>/hex`), verifies `tx.compute_txid() == outpoint.txid`, verifies `output.script_pubkey` matches the lock's P2WSH script, and checks that the UTXO list's amount matches that transaction output. `Server::broadcast` verifies the server returns the exact expected `tx.compute_txid()`. Unconfirmed UTXOs are rejected by default, and multiple UTXOs at one address require explicit `--coin` selection. |
| **What remains trusted** | Whether a coin is currently unspent and confirmed on the best chain. A dishonest server cannot steal funds directly, but could trick the signer into consuming a lock's one-time signature on a nonexistent or already-spent outpoint. |

---

## 7. Two kinds of lock, one gate

A level-80 lock is either a lock with pins (`LockLayout::level_80()`, the default) or a lock with tags over groups (`LockLayout::tags_level_80()`). The kind lives entirely in the layout: `LockLayout::tags` is `None` for pins and `Some(TagGroups { schedule, joins })` for tags. Nothing in the library types or on-disk wallet format carries a separate kind flag.

| Concern | Where it lives | Shared across both kinds? |
|---|---|---|
| **Script, reader, size & relay limits** | `pqsb-script` (`crates/pqsb-script/src/lib.rs`) | No—each kind has its own builder branch; `read_lock_script` tries pins, then tags, and accepts only a byte-exact rebuild |
| **Scalar derivation** | `crates/pqsb/src/secrets.rs` | No—the pins stream is unchanged, while a tags layout appends its schedule and joins to the draw prefix so one seed yields unrelated locks |
| **Search loop & prefilter** | `crates/pqsb/src/spend.rs` | Yes |
| **Candidate acceptance** | Pins: `spend.rs`; tags: `crates/pqsb/src/tags.rs` (`Shape::fit`, `Shape::arrangements`, crate-private) | No |
| **Signed-once gate & record** | `spend_lock`, `SpendRecord` | Yes—records are keyed by `SHA256(script)`, and the two kinds produce distinct scripts |
| **Wallet folder** | `crates/pqsb/src/wallet.rs` | Yes (see section 4) |

Two safety properties follow from this layout:

- **No second way out:** The tag-group fitter (`tags.rs`) is crate-private just like `find_spend`. A tags witness can only leave the crate through `spend_lock`, after the spend is committed to `SpendRecord`.
- **Signer-enforced arrangement cap (`max_arrangements`):** A candidate hit is accepted only if its openings can be arranged in at most `LockLayout::max_arrangements()` ways. Bitcoin Script cannot enforce this bound, so neither can `consensus-check`: a signer that ignored the cap would still produce a script-valid spend, but with less forgery resistance than the security level claims. For pins the cap is `(positions - pins)!` (`120` at level 80); for tags it is `1` (the strictest value, also used for custom tags layouts), except for the two published group shapes with a larger cap (`2` for `AlBllCllllf`/`224` and `4` for `AllBlClllllf`/`424`).

---

**Related docs:** [README](../README.md) · [Docs index](README.md) · [Wallet guide](wallet.md) · [CLI reference](cli.md) · [SDK guide](sdk.md) · [Protocol spec](protocol.md) · [Derivation spec](derivation.md)
