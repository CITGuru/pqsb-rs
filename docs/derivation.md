# Key & lock derivation (`v1`)

This guide introduces how `pqsb-rs` deterministically derives a PQSB lock from a BIP-39 seed phrase (or a raw 32-byte seed), and then specifies every byte that is hashed so any independent implementation reproduces the exact same lock and address.

> [!WARNING]
> **Custom, unreviewed scheme (`v1`).** This derivation is `pqsb-rs`'s own design—not a BIP, with an unregistered purpose number (`7773'`) and no external review. It may change in future versions (under new version labels). Deterministic derivation restores **keys**, never the signed-once spending record.

## Why PQSB needs its own derivation

In an ordinary Bitcoin wallet, one derivation path produces **one** secp256k1 private key (and an extended public key, or `xpub`, that a watch-only wallet can use to generate addresses).

A **PQSB lock** is structured differently:

- Instead of a single private key, a level-80 lock needs **79 secret scalars** (each committed by hash inside a P2WSH script) plus **1 ordinary secp256k1 fallback key**.
- Those 79 scalars cannot be arbitrary random numbers: their signature windows around `±s` must **never overlap**, and which scalar belongs to which position in the range must stay **secret**.
- Espresso Systems' reference tool generates a lock's scalars from OS randomness and stores them in a file per lock. `pqsb-rs` derives them deterministically from a standard 24-word BIP-39 phrase instead, so one familiar backup can reproduce every lock's keys.

### Design goals

1. **Hash-only derivation of post-quantum secrets:** No public key or elliptic-curve operation is ever used on the path from the seed phrase to the `N` scalars—only SHA-512 / HMAC-SHA512 (and modular addition in hardened BIP-32). The derivation therefore relies on hashes, not the discrete-log assumption that PQSB exists to do without.
2. **Isolation between locks and layouts:** Every lock gets its own domain-separated 32-byte `lock_seed`, and every scalar draw binds the full `LockLayout`. Leaking one lock's seed reveals nothing about sibling locks, the parent BIP-32 node, or other layouts.
3. **No watch-only `xpub`:** Because every BIP-32 step is hardened, no extended public key exists for PQSB addresses. Each address must be derived with the secret present.
4. **Independently reproducible:** Every constant, byte order, and rejection-sampling loop is specified below and verified by a standalone standard-library Python script ([`scripts/derivation_reference.py`](../scripts/derivation_reference.py)).

## Pipeline overview (the four steps)

Depending on how you manage keys, you can enter the pipeline at Step 1, Step 2, or Step 4:

```text
seed phrase + passphrase                      ← Step 1 (`derive_lock_seed_from_phrase` / `Wallet`)
   │  1. BIP-39: PBKDF2-HMAC-SHA512, 2048 rounds
   ▼
BIP-39 seed (64 bytes)                        ← Step 2 (`derive_lock_seed` / `LockSecrets::derive_at`)
   │  2. BIP-32, hardened steps only: m/7773'/coin'/account'/chain'/index'
   ▼
BIP-32 node: private key (32 B) + chain code (32 B)
   │  3. HMAC-SHA512(key = "pqsb-rs lock seed v1", private_key ‖ chain_code)[0..32]
   ▼
lock seed (32 bytes)                          ← Step 4 (`LockSecrets::derive`)
   │  4. Domain-separated HMAC-SHA512 draws, bound to the LockLayout
   ▼
N secret scalars + ordinary secp256k1 key  ──▶  N commitments + pubkey  ──▶  P2WSH script  ──▶  address
```

- **Steps 1–2** follow BIP-39 and BIP-32 unchanged.
- **Steps 3–4** are `pqsb-rs` `v1`. If you manage your own 32-byte secret per lock (e.g. via an HSM or KMS), skip Steps 1–3 and call `LockSecrets::derive(&seed, &layout)` directly.

---

## Step 1: Phrase to BIP-39 seed

Standard BIP-39: the phrase must be a valid English mnemonic (checksum verified), normalized with Unicode NFKD:

```text
bip39_seed = PBKDF2-HMAC-SHA512(
    password = NFKD(phrase),
    salt     = "mnemonic" ‖ NFKD(passphrase),
    rounds   = 2048,
    dkLen    = 64 bytes
)
```

An omitted passphrase is the empty string `""`. Any change to the passphrase yields completely unrelated locks, and there is no way to distinguish a wrong passphrase from a fresh wallet.

## Step 2: BIP-39 seed to hardened BIP-32 node

Standard BIP-32 on secp256k1, starting from the master node (`HMAC-SHA512(key = "Bitcoin seed", data = bip39_seed)`), walking the lock's path:

```text
m / 7773' / coin' / account' / chain' / index'
```

| Step | Value | Meaning |
|---|---|---|
| `purpose` | `7773'` | Fixed purpose number chosen by `pqsb-rs` (`LOCK_PURPOSE`) |
| `coin` | `0'` or `1'` | SLIP-44 coin type: `0'` for Bitcoin mainnet, `1'` for all test networks (`testnet4`, `testnet`, `signet`, `regtest`) |
| `account` | `0'`, `1'`, … | Account index (default `0'`) |
| `chain` | `0'` or `1'` | `0'` for deposit addresses, `1'` for change addresses |
| `index` | `0'`, `1'`, … | Lock index (one address/deposit per index) |

Every step **must** be hardened (below `2^31` before hardening); empty paths and any path containing an unhardened step are refused with `Error::LockPath`. `lock_path(coin, account, change, index)` builds this 5-step convention, while `derive_lock_seed` accepts any non-empty all-hardened path.

Each hardened step computes:

```text
I = HMAC-SHA512(
    key  = parent_chain_code,
    data = 0x00 ‖ parent_private_key ‖ ser32(index + 2^31)
)
child_private_key = (I[0..32] + parent_private_key) mod q
child_chain_code  = I[32..64]
```

where `q` is the order of secp256k1 and `ser32` encodes a 32-bit unsigned integer in big-endian.

## Step 3: Node to 32-byte lock seed

Rather than using the BIP-32 private key directly, `pqsb-rs` hashes both the node's private key and chain code under a versioned domain label:

```text
lock_seed = HMAC-SHA512(
    key  = "pqsb-rs lock seed v1",        # 20 ASCII bytes
    data = private_key ‖ chain_code       # 32-byte big-endian key ‖ 32-byte chain code
)[0..32]
```

Why this extra step matters:

- The BIP-32 node's private key is never exposed or used as a signing key. Even if another tool used the same BIP-32 node, nothing about the lock is revealed; conversely, leaking a `lock_seed` reveals nothing about the node or sibling locks.
- The construction resembles BIP-85 (deriving application entropy from a hardened BIP-32 node via keyed HMAC-SHA512), differing in its label, its inclusion of `chain_code`, and its path.

## Step 4: Lock seed to scalars, commitments, and ordinary key

A lock is always derived for a specific `LockLayout`: `N` commitments, `c` pins, and `h` short-signature lengths `[d_0, …, d_{h-1}]` in script execution order. Because the layout is hashed into every draw, the same 32-byte seed produces completely unrelated locks under different layouts.

### 4.1 Labelled draws and unbiased sampling

Every pseudorandom 256-bit value comes from `draw`, which truncates HMAC-SHA512 to its first 32 bytes (interpreted as a big-endian unsigned integer; the trailing 32 bytes are discarded):

```text
prefix = "pqsb-rs/v1" ‖ ser32(N) ‖ ser32(c) ‖ ser32(h) ‖ lengths     # one byte per d_ℓ
# A lock with tags (c = 0) adds its groups, so it never shares a stream with a lock with pins:
prefix = prefix ‖ "tags" ‖ byte(len(schedule)) ‖ schedule ‖ byte(len(joins)) ‖ joins

draw(label, index, attempt) =
    HMAC-SHA512(
        key  = lock_seed,
        data = prefix ‖ byte(len(label)) ‖ label ‖ ser32(index) ‖ ser32(attempt)
    )[0..32]
```

To sample a uniform integer in `[0, limit)` without modulo bias, `below` masks off unused high bits and uses rejection sampling:

```text
below(label, index, limit):
    for attempt = 0, 1, 2, …
        candidate = draw(label, index, attempt) with all bits at position >= bit_length(limit) cleared
        if candidate < limit:
            return candidate
```

### 4.2 Non-overlapping cells and secret shuffle

PQSB's distance predicate checks a window of radius `L` around every signed scalar `±s_i`. To guarantee that no two windows can ever overlap—and that every scalar stays strictly low-S and clear of `0` and `q/2`—the valid scalar range is partitioned into `N` equal cells with a `2L + 1` safety buffer between neighbouring cells:

```text
         cell 0                 cell 1                        cell N-1
  ├─── free ───┼─ 2L+1 ─┼─── free ───┼─ 2L+1 ─┼  …  ┼─── free ───┼─ 2L+1 ─┤
lowest        +width                                                   highest
```

With `q` the order of secp256k1 and `b = max(lengths) − 28` (the byte width of the longest short signature's `s` value, in `2..=31`):

```text
lowest  = 2^(8b − 1)
L       = lowest − 1                     # widest predicate window
highest = (q − 1) / 2 − L                # keeps ±s away from 0 and q/2
width   = floor((highest − lowest + 1) / N)
free    = width − (2L + 1)
```

Any layout where `bit_length(free) <= 200` is rejected, ensuring each scalar retains more than 2^200 possible values.

Because knowing which cell a commitment sits in would leak information about its scalar, the cell assignments are shuffled using Fisher–Yates from the end down:

```text
cells = [0, 1, …, N − 1]
for last = N − 1 down to 1:
    chosen = below("cell", last, last + 1)
    swap cells[last] and cells[chosen]
```

### 4.3 Scalars, openings, commitments, and pin tags

For each commitment index `i` from `0` to `N − 1` (in the order `build_lock_script` pushes them onto the stack, `0` first):

```text
s_i          = lowest + width · cells[i] + below("scalar", i, free)
opening_i    = DER(r, s_i) ‖ 0x01
commitment_i = HASH160(opening_i)
```

- `r` is the fixed 21-byte x-coordinate of `2⁻¹ · G`: `3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63` (shared by all PQSB locks).
- `opening_i` is the strict DER-encoded ECDSA signature `(r, s_i)` followed by `SIGHASH_ALL` (`0x01`), 59 or 60 bytes long.
- `commitment_i` is the 20-byte `RIPEMD160(SHA256(opening_i))` embedded in the P2WSH script.
- When position `p` is used as a pin, its revealed tag is `SHA256(opening_p)` (so `RIPEMD160(tag) == commitment_p` without exposing `opening_p`).

### 4.4 The ordinary secp256k1 key

The final ECDSA check in the lock script uses a separate secp256k1 key drawn from its own `"key"` domain:

```text
for attempt = 0, 1, 2, …
    key = draw("key", 0, attempt)
    if 0 < key < q:
        return key
```

Its 33-byte compressed public key is placed at the end of the lock script (`<pubkey> OP_CHECKSIG`). Because it is derived under a distinct label, compromising this ordinary ECDSA key reveals nothing about the `N` hash-committed scalars.

Together, `(layout, commitments[0..N], public_key)` completely define the `Lock`: `build_lock_script` produces the P2WSH witness script, and `SHA256(script)` is the witness program inside the lock's Bech32 address.

---

## Restoring a lock & versioning

### What you need to restore addresses

An address is fully determined by four inputs:

1. **Seed phrase** (24-word English BIP-39 mnemonic)
2. **Passphrase** (`""` if none)
3. **Derivation path** (`m/7773'/coin'/account'/chain'/index'`)
4. **Layout** (`LockLayout::level_80()`, the lock with pins, for `pqsb address` and `Wallet::next_address`; `LockLayout::tags_level_80()`, the lock with tags, for `pqsb address --kind tags` and `Wallet::next_tags_address`). The same path gives a different address in each kind

A phrase does **not** restore the record of which locks have signed. Any lock restored without its `record/` must be treated as one that may already have signed—which is why `Wallet::restore` and `pqsb init --phrase-file` require a `first_unused_index` / `--first-index` floor and refuse to issue, derive, or spend locks below it.

### Fixed `v1` constants

Changing any of the following changes every derived address, so any future revision would introduce new version labels (`v2`) while leaving `v1` intact:

| Constant | `v1` value |
|---|---|
| BIP-32 purpose | `7773'` |
| Node → lock seed HMAC key | `"pqsb-rs lock seed v1"` |
| Draw prefix version tag | `"pqsb-rs/v1"` |
| Draw domain labels | `"cell"`, `"scalar"`, `"key"` |

---

## Test vectors & Python reference

Inputs: BIP-39's public test phrase, empty passphrase `""`, and `LockLayout::level_80()` (`N = 79`, `c = 4`, `lengths = [56, 59, 59, 59, 59, 59, 59, 59, 59]`):

```text
phrase   abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

| Field | Testnet (`m/7773'/1'/0'/0'/0'`) | Mainnet (`m/7773'/0'/0'/0'/0'`) |
|---|---|---|
| Lock seed | `32f0ac2a5221b3a94b0077d7f2065d10e6ed79b70d205617e3ebb79fc5cb5bb7` | `84eeeb6f6d19584703d80578c9f717ce6336b7e1983966e628fa2874d9fbb8ac` |
| Ordinary public key | `02a45ddad6ddfacdd335fffa2c14c437c5c9b98911eeb6a114fbecac80730720e9` | `0382629953d668f7ead5f3ce4e89a2b1dc406f4c113b7f42f807481192dd063187` |
| Commitment 0 | `ed32576336f5825234fafe24b74f78d0c9744fde` | `60bcdf90ebb773c37206b2c186b1bc685db9af2a` |
| Commitment 78 | `dd3c15321fa2d0a88cc87f64e582a475d59d04f5` | `16117aa4a777440350e3830cc10cdc1b3c596c44` |
| SHA-256 of all 79 commitments (concatenated) | `991ab415959a9bfc8ff5124288405186a1da3b022bfbcd28f9940e1d31102afe` | `d3d6d8fa72d2802681ab9cf1ce9ca254c770689fffa2e5ca4aa16823c84e7d0d` |
| SHA-256 of lock script | `69fbd9f4b3b997c930c15248b08285cb2aafebf204eab76613ba4c934c0bc061` | `22ec4e9c88b2818a7b14b22d765aee143cf115945ff35c02e3d728a2a2c4dc56` |
| Address | `tb1qd8aana9nhxtujvxp2fytpq59ev42l6ljqn4twesnhfxfxnqtcpsst2s0a6` (testnet4) | `bc1qytkya8ygk2qc57c5kgkhvkhwzs70z9v5tle4cqhr6u529gkym3tqhcnecn` (mainnet) |

[`scripts/derivation_reference.py`](../scripts/derivation_reference.py) implements this specification from scratch using only Python's standard library (zero code from this crate). Run it to verify the lock seed, ordinary public key, and all 79 commitments for both columns above:

```sh
python3 scripts/derivation_reference.py
```

The same phrase and testnet path with `LockLayout::tags_level_80()` (`N = 113`, `c = 0`, `lengths = [56, 59, 59, 59, 59, 59, 59, 59]`, schedule `AllBlCllllf`, joins `422`) give another lock. The lock seed is the same; everything drawn from it differs:

| Field | Testnet (`m/7773'/1'/0'/0'/0'`), lock with tags |
|---|---|
| Ordinary public key | `0381d434125cd8c643f7fcaae4abab2b26c0802d8e33f3d513857db4232ba82632` |
| Commitment 0 | `e4d4526b3948432cbafc82c242de1696a2bf3339` |
| Commitment 112 | `ca7c1aad52edc8f9adbe7c3ea8dbfda53560caa1` |
| SHA-256 of all 113 commitments (concatenated) | `cdc3076a81a0786839c5e41d9deb9c13ad315f81fb919bd4fcece148b7e057db` |
| SHA-256 of lock script | `8df5dcedd5841ba0d2276fd014367bde8f26429467dcedfcd681f8a6bbf108cd` |
| Address | `tb1q3h6aemw4ssd6p538dlgpgdnmm68jvs55vlwwmlxks8u2dwl3prxs2uvglz` (testnet4) |

The reference script prints this lock's key and commitments too, and `crates/pqsb/tests/tags.rs` holds the crate to them.

*(The reference script stops at the commitments and public key, which are everything `build_lock_script` needs to produce the script hash and Bech32 address.)*

---

**Related docs:** [README](../README.md) · [Docs index](README.md) · [Wallet guide](wallet.md) · [CLI reference](cli.md) · [SDK guide](sdk.md) · [Protocol spec](protocol.md) · [Architecture](architecture.md)
