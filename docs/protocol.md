# Protocol: lock script, witness, predicate and search

This guide introduces how **PQSB-segwit** works inside standard Bitcoin Script—with no soft fork—and specifies the exact lock script, witness stack, four-check ECDSA distance predicate, pin mechanism, and CPU search implemented by `pqsb-script` and `pqsb`.

> **Background:** The construction is Espresso Systems' PQSB ([paper](https://github.com/EspressoSystems/PQSB/blob/main/Paper/introspection-pqsb.pdf), sections 5–6 and the *PQSB-segwit implementation* appendix). This repository implements the SegWit (`P2WSH`) construction only, not the legacy bare-script variant.

## The core idea

Standard Bitcoin Script has no `OP_CAT`, no 256-bit arithmetic, and strict consensus/relay caps (201 non-push opcodes, 3,600-byte P2WSH scripts). It cannot inspect a transaction's sighash bytes directly—so how can it verify a hash-based signature?

PQSB turns Bitcoin's existing opcodes (`OP_CHECKSIG`, `OP_CODESEPARATOR`, `OP_HASH160`, `OP_RIPEMD160`, `OP_SIZE`) into a **transaction-bound hash puzzle**:

1. **Commit to a pool of secret scalars:** A lock script embeds `N` 20-byte `HASH160` commitments (`N = 79` at level 80), each hiding a secret scalar `s_j` wrapped in a pre-formatted DER signature `open_j = (r, s_j) ‖ 0x01` with a fixed public `r`.
2. **Measure the sighash with four ECDSA checks:** Each of the `h` spending positions (`h = 9` at level 80) sits across an `OP_CODESEPARATOR`, giving two distinct BIP-143 sighashes (`z1` before, `z0` after) for the exact same transaction. Four `OP_CHECKSIGVERIFY` checks with two throwaway public keys `A, B` force a companion signature `short = (r, u) ‖ 0x01` to satisfy `±u ≡ 2(z0 − z1) ± s_j (mod q)`. Checking `OP_SIZE == d_ℓ` on `short` therefore tests whether `s_j` lands inside a narrow window around `±2(z0 − z1)`.
3. **Asymmetry between signer and forger:** Signing is a **search** over the transaction's `sequence` and `lock_time` until `h` distinct scalars from the pool of `N` satisfy all `h` positions (~2^31.8 tries at level 80). Once broadcast, a forger only sees the `h = 9` revealed openings—not the full pool of 79—and **pins** restrict how those 9 openings can be reordered. Forging a *different* transaction from those 9 openings takes ~2^80 tries.
4. **Classical fallback:** The script finishes with an ordinary `<key> OP_CHECKSIG`, so against any classical attacker a lock is at least as strong as a normal P2WSH address.
5. **One-time use:** Revealing openings for a second, different transaction hands a forger more scalars from the pool and breaks the security level—which is why a lock must sign once.

### End-to-end flow

```text
LockSecrets (N scalars + ordinary key)
   │  build_lock_script / build_lock_address
   ▼
P2WSH funding output  ──▶  Unsigned spending tx (final inputs & outputs)
                                │  find_spend: vary (sequence, lock_time)
                                │  BIP-143 midstates + 2-stage Filter + exact predicate + pin check
                                ▼
                           Witness stack (openings, short sigs, keys A/B, pin tags, ordinary sig)
                                │  consensus-check (optional) + SpendRecord.write()
                                ▼
                           Signed transaction verified by standard Bitcoin Script
```

---

## 1. Lock layout and validation limits

A lock's shape is public data described by `LockLayout { commitments: N, pins: c, lengths: [d_0, …, d_{h-1}], tags }`. There are two kinds of lock: one **with pins** (`tags: None`, described first below) and one **with tags over groups** (`tags: Some(..)` and `c = 0`, described in [section 4](#the-lock-with-tags-over-groups)). They are different scripts, and so different addresses.

For a lock with pins:

- `N` (`commitments`): number of 20-byte commitments pushed by the script (the pool, indexed `0` to `N − 1` from bottom to top).
- `h = lengths.len()`: number of positions opened by a spend, in script execution order (`0` to `h − 1`).
- `c` (`pins`): number of pinned positions (always the first `c` positions, `0..c`).
- `d_ℓ` (`30..=59`): exact byte length required for position `ℓ`'s short DER signature (including the `SIGHASH_ALL` byte `0x01`). Smaller `d_ℓ` means a tighter window and more search work.

`LockLayout::validate` enforces every Bitcoin consensus, P2WSH standardness, and spendability bound up front:

| Rule | Bound | Why |
|---|---|---|
| Positions | `1 <= h <= 12` | Each position costs 16 opcodes; 13 positions already exceed 201 |
| Pins | `c <= h` | At most one pin per opened position |
| Pool size | `N >= h + c` | A spend consumes `h` openings and `c` pinned commitments |
| Pin reach | `c == 0 \|\| N >= 3c − 1` | At the last pinned position (`i = c − 1`), `2i + 1` pool items are already gone and the pin reaches stack depth `>= i`, requiring `i < N − 2i − 1` |
| Short lengths | `30 <= d_ℓ <= 59` | 28 bytes of DER framing + 21-byte `r` + `SIGHASH_ALL`, plus `1..=31` bytes of `s` (leaving room between scalar windows) |
| Operations | `operations() <= 201` | Bitcoin consensus non-push opcode limit (`16h + (6c − 1 if c > 0) + ceil((N − h − c)/2) + 1`) |
| Script size | `script_bytes() <= 3,600` | Bitcoin Core P2WSH relay limit (`MAX_STANDARD_LOCK_SCRIPT`) |

`Lock::validate` additionally verifies `commitments.len() == N`, that all `N` commitments are distinct (so one opening cannot satisfy two positions), and that `key` is a valid compressed secp256k1 point (`0x02`/`0x03` prefix and on-curve).

---

## 2. Witness stack and lock script

A lock address is a standard SegWit v0 P2WSH address (`OP_0 <SHA256(script)>`).

### Witness stack (bottom to top)

```text
[ ordinary_sig ]                                                    ← consumed last by `<key> OP_CHECKSIG`
[ short_{h-1}, A_{h-1}, open_{h-1}, B_{h-1}, idx_{h-1} ]            ← unpinned position (5 items)
  …
[ tag_{c-1}, short_{c-1}, A_{c-1}, open_{c-1}, B_{c-1}, idx_{c-1} ] ← pinned position (6 items)
  …
[ tag_0, short_0, A_0, open_0, B_0, idx_0 ]                         ← first position (top of witness)
[ lock_script ]                                                     ← P2WSH witnessScript
```

What each witness item is:

| Item | Size | Role |
|---|---|---|
| `idx_ℓ` | 1–3 B | Minimal `CScriptNum` pool depth selecting which commitment opens position `ℓ` (1–2 B for `N <= 128`, up to 3 B for `N > 128`) |
| `open_ℓ` | 59–60 B | Strict DER signature `(r, s_j) ‖ 0x01` whose `HASH160` equals the selected `commitment_j` |
| `short_ℓ` | `d_ℓ` B | Strict DER signature `(r, u_ℓ) ‖ 0x01` of exact length `d_ℓ`, proving `s_j` passed position `ℓ`'s distance window |
| `A_ℓ`, `B_ℓ` | 33 B each | Compressed secp256k1 throwaway public keys tying `(open_ℓ, short_ℓ)` to `(z0, z1)` |
| `tag_ℓ` | 32 B | `SHA256(open_p)` of the pinned commitment `p` (`RIPEMD160(tag_ℓ) == commitment_p`), revealing a preimage proof without revealing `open_p` |
| `ordinary_sig` | ~71–72 B | Standard low-S ECDSA signature under the lock's ordinary secp256k1 key |

### Script structure

`build_lock_script` emits five sections in order:

1. **Commitments (`N` pushes):** Pushes `commitment_0` through `commitment_{N-1}` (each 20 bytes, 21 bytes encoded). `commitment_{N-1}` sits on top of the stack (pool depth `0`).
2. **Selections (`h` blocks):** Walks down the witness stack, verifying each chosen commitment and removing it from the pool so it cannot be reused:
   - **Pinned positions (`i = 1..=c`):** `OP_PICK` copies `idx`, `OP_ROLL` pulls the chosen commitment from the pool, `OP_PICK` copies `open`, and `OP_HASH160 OP_EQUALVERIFY` checks it. The original `idx` is rolled out, incremented by `i − 1` (for `i > 1`), and `OP_ROLL` pulls the pinned commitment `i − 1` slots below it; its `tag` is rolled out and checked with `OP_RIPEMD160 OP_EQUALVERIFY`.
   - **Unpinned positions (`i = c+1..=h`):** `OP_ROLL` consumes `idx`, pulls the chosen commitment from the pool, `OP_PICK` copies `open`, and `OP_HASH160 OP_EQUALVERIFY` checks it.
3. **Cleanup drops:** `floor(unused / 2)` copies of `OP_2DROP`, plus one `OP_DROP` if `unused = N − h − c` is odd. If any selection or pin failed to remove an item from the pool, a 20-byte commitment remains on top of the stack and fails the first ECDSA block.
4. **ECDSA blocks (`h` blocks):** For each position `ℓ` with required short length `d_ℓ`, operating on `(short, A, open, B)` at the top of the stack (`B` on top), where `z1 = digest(ℓ)` is the BIP-143 sighash before this block's `OP_CODESEPARATOR` and `z0 = digest(ℓ + 1)` is the sighash immediately after it:
   ```text
   OP_OVER 3 OP_PICK OP_CHECKSIGVERIFY        # check(open, A) under z1
   3 OP_PICK OP_SIZE <d_ℓ> OP_EQUALVERIFY     # len(short) == d_ℓ
   OP_OVER OP_CHECKSIGVERIFY                  # check(short, B) under z1
   OP_CODESEPARATOR                           # advance BIP-143 scriptCode: z1 -> z0
   OP_CHECKSIGVERIFY                          # check(open, B) under z0
   OP_CHECKSIGVERIFY                          # check(short, A) under z0
   ```
5. **Ordinary signature check:** `<key (33 bytes)> OP_CHECKSIG`, verified under `digest(h)` (after the final `OP_CODESEPARATOR`).

`read_lock_script` parses a script back into a `Lock` and accepts it **only** if re-encoding via `build_lock_script` yields the exact same bytes (canonical round-trip check).

---

## 3. The four-check ECDSA distance predicate

Every opening `open = (r, s) ‖ 0x01` and every short signature `short = (r, u) ‖ 0x01` uses the same public 21-byte `r` coordinate derived from `κ = 2⁻¹ mod q`:

```text
κ = 2⁻¹      (mod q)
R = κ · G
r = x(R) = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63
```

### Why the four checks measure distance

An ECDSA signature `(r, s)` with nonce point `±R` (`R = κ·G`) verifies on digest `z` under public key `P = p·G` when `r·p + z ≡ ±s·κ (mod q)`. Given digests `(z0, z1)` reduced modulo `q` and signed scalar `k = e·s` (`e ∈ {+1, −1}`), set:

```text
d = (z0 − z1) / κ = 2(z0 − z1)    (mod q)
t = d + k                         (mod q)
u = min(t, q − t)
```

and define the two public key scalars:

```text
a = (k·κ − z1) / r     (mod q)       ⇒  A = a · G
b = (−k·κ − z0) / r    (mod q)       ⇒  B = b · G
```

Substituting `a` and `b` into the four ECDSA equations shows why all four checks pass simultaneously:

```text
r·a + z1 =  k·κ                         ⇒  open  = (r, s) verifies under A at z1
r·b + z0 = −k·κ                         ⇒  open  = (r, s) verifies under B at z0
r·a + z0 =  k·κ + (z0 − z1) =  t·κ      ⇒  short = (r, u) verifies under A at z0
r·b + z1 = −k·κ − (z0 − z1) = −t·κ      ⇒  short = (r, u) verifies under B at z1
```

Notice that `A` and `B` hold no secrets—anyone given `open` and `(z0, z1)` can compute them. Conversely, any witness satisfying all four checks with shared `r` eliminates `a` and `b` and pins `±u ≡ 2(z0 − z1) ± s (mod q)`.

### Exact pass conditions

A signed scalar `k` passes position `ℓ` (required length `d_ℓ`, `s`-integer width `b = d_ℓ − 28` bytes) if and only if:

1. `u != 0` and its minimal DER integer encoding is **exactly `b` bytes** (meaning `u < 2^(8b − 1)` and, for `b > 1`, `u >= 2^(8(b − 1) − 1)`).
2. Neither `a` nor `b` is `0 mod q` (avoiding the point at infinity, which `OP_CHECKSIG` rejects).

Because `b <= 31`, `short = (r, u) ‖ 0x01` has exact length `28 + b = d_ℓ` bytes and automatically satisfies Bitcoin's low-S relay rule (`u <= (q − 1)/2`).

---

## 4. Pins and arrangements

Without pins, a forger who observes `h` revealed openings on a broadcast transaction could try placing them in any of the `h!` orderings on a new transaction (`9! = 362,880` permutations at level 80), multiplying their chance of finding a forgery by `h!`.

**Pins** cut that permutation factor down without exposing any extra openings:

- Each pinned position `i` (`0 <= i < c`) requires a 32-byte `tag_i = SHA256(open_p)` matching the commitment sitting `i` slots below position `i`'s own opening in the remaining pool (after earlier positions' openings and pins have been removed).
- Because `tag_i` reveals `SHA256(open_p)` rather than `open_p`, the forger cannot spend `p` as an opening—only use it as a positional anchor. Any reordering of the `h` revealed openings that shifts pool indices so a pinned position no longer lands on its tagged commitment is rejected by `OP_RIPEMD160 OP_EQUALVERIFY`.
- Before accepting a candidate spend, `find_spend` runs `count_arrangements` over all valid placements of the `h` opened items and requires `arrangements <= (h − c)!` (e.g., `5! = 120` at level 80, `2! = 2` at levels 87 and 95).

### The lock with tags over groups

Espresso's second SegWit lock replaces the pins with **tags over groups**: one tag covers a group of two or three positions. It is what `LockLayout::tags_level_80()` builds. The gates, the digests, the predicate and the search are the same as for the lock with pins; only how the script picks commitments, which search hits can be used, and the witness differ.

A layout with tags is `tags: Some(TagGroups { schedule, joins })`:

- **`schedule`** lists the script's events in the order it runs them. `A` to `D` check a group's tag. `l` is a lookup for the group whose witness number is on top of the stack. `f` is a lookup in no group. Positions are numbered by their lookups.
- **`joins`** has one digit for each group, joining the witness numbers `w` of its positions into one number: `2` is `|w0 − w1|`, `3` is `w0 + w1 − w2`, `4` is `w0 − w1 + w2`.

The script checks every group's tag before that group's lookups:

1. It fetches the group's witness numbers and joins them (`OP_2DUP OP_SUB OP_ABS`, `OP_3DUP OP_SUB OP_ADD` or `OP_3DUP OP_SUB OP_SUB`).
2. The joined number takes one more commitment out of the pool (`OP_ROLL`).
3. That commitment must be opened by its tag, `SHA256(opening)`, checked with `OP_RIPEMD160 OP_EQUALVERIFY`. The opening behind a tag stays secret.
4. Each lookup then uses one of the group's numbers to take a position's commitment and checks its opening with `OP_HASH160 OP_EQUALVERIFY`.

A forger who reorders a group's openings changes the group's numbers, and so needs the tag of whichever entry the joined number then points at. They hold only the tags of one spend.

The witness, bottom to top: the ordinary signature, one 32-byte tag for each group, then five items for each position (the last position first): the short signature, key `A`, the opening, key `B`, and the witness number. A witness number is the commitment's place in the pool plus the count of witness numbers lying over the pool at that moment, so it can exceed `N − 1`.

Two things decide whether a search hit can be used, and `find_spend` checks both before it returns a spend:

- **Tags must fit.** For the openings found, there must be an entry outside them for each group that the joined number points at. About half of all hits have none.
- **The cap.** The spend must leave a forger no more than `LockLayout::max_arrangements()` ways to place its openings and aim its tags: 1, 2 or 4 for the published layouts, and 1 for any other layout with tags. The level's bound holds only for a spend within the cap.

At level 80 about a third of hits pass both (32.7% in Espresso's simulation; not proved). The tag fitting and the count of arrangements follow `solve_tags` and `arrangements` of Espresso's `qsb2/p2wsh_tags.py`, and are tested against 450 draws of it.

---

## 5. CPU search architecture (`find_spend`)

`find_spend` (`crates/pqsb/src/spend.rs`) searches across all available CPU cores over:

- **Sequence numbers** on the lock input: `NO_RELATIVE_LOCK | seq` for `seq` in `1..0x7fff_fffe` (bit 31 set to disable BIP-68 relative timelocks; `0xffff_ffff` excluded so `nLockTime` remains active).
- **Locktimes:** `500_000_000 .. 500_000_000 + 2^29` (historical Unix timestamps from 1985 to 2002—always final under Bitcoin's median-time-past rule).

> **Proof-model note:** The paper proves its security bound for a uniform 256-bit nonce in an `OP_RETURN` output. Varying `sequence` and `lock_time` instead (as both Espresso's measured solver and this crate do) is flagged by the paper as "outside the model of the proof" (*Predictable nonces; unverified*).

To evaluate tens of millions of candidates per second without heap allocation or curve math in the hot loop, `find_spend` uses a five-stage pipeline:

1. **Strictest-first ordering:** Positions are sorted by ascending `d_ℓ` so the narrowest window (lowest pass probability) is checked first.
2. **Precomputed SHA-256 midstates (`Preimage`):** For each `sequence` and each of the `h + 1` BIP-143 `scriptCode` contexts, every full 64-byte SHA-256 block before `nLockTime` is compressed once. Each candidate `lock_time` patches only the 4-byte `nLockTime` into the 1- or 2-block tail and invokes `compress256` directly, followed by one single-block compression for the outer SHA-256.
3. **Two-stage range filter (`Filter`):** For the strictest position (`b = d − 28` in `1..=31`), `|2(z0 − z1) + k| < 2^(8b − 1)` forces `z0 − z1` within `2^(8b − 2)` of either `−k/2` or `−k/2 + (q + 1)/2`. `Filter` precomputes merged inclusive `u64` intervals over the top 8 bytes of `z0 − z1` (padded by `SLACK = 4` units for rounding, `2^256 − q` reduction, and lower-192-bit borrow), indexed by a 65,536-bit coarse bitmap over the top 2 bytes. Almost every candidate is rejected after two `Preimage::digest` calls, one `u64::wrapping_sub`, and a single bit test.
4. **Lazy exact evaluation:** Only candidates passing `Filter::may_pass` hash the remaining `h − 1` contexts on demand and check `passes()` + `key_scalars()` (zero heap allocations, zero elliptic-curve point multiplications).
5. **Deterministic tie-breaking & witness assembly (`finish`):** Worker threads search batches of locktimes in parallel; if multiple threads hit within the same `sequence`, the lowest `lock_time` wins. Only after a valid placement with `arrangements <= (h − c)!` is found does `finish` compute the EC public keys `A_ℓ, B_ℓ`, DER-encode the short signatures, and sign the final digest with the ordinary key (normalized to low-S).

---

## 6. Published SegWit layouts

The six published SegWit layouts from Espresso's `qsb2/p2wsh_pins.py`, cross-checked by script SHA-256 in `crates/pqsb/src/secrets.rs` (with additional edge-case shapes verified against `qsb2.p2wsh_pins.script_of` in `crates/pqsb-script/tests/script.rs`):

| Level (classical) | `N` | `c` | `h` | `lengths` | Ops | Script bytes | Max witness bytes | Max arrangements |
|---|---|---|---|---|---:|---:|---:|---:|
| 64 | 79 | 4 | 9 | `[58, 59×8]` | 201 | 1,985 | 3,912 | 120 |
| 72 | 79 | 4 | 9 | `[57, 59×8]` | 201 | 1,985 | 3,911 | 120 |
| 80 (`LockLayout::level_80`) | 79 | 4 | 9 | `[56, 59×8]` | 201 | 1,985 | 3,910 | 120 |
| 87 | 88 | 6 | 8 | `[55, 59×7]` | 201 | 2,176 | 3,975 | 2 |
| 88 | 79 | 4 | 9 | `[55, 59×8]` | 201 | 1,985 | 3,909 | 120 |
| 95 | 88 | 6 | 8 | `[55, 58, 59×6]` | 201 | 2,176 | 3,974 | 2 |

The ten published layouts with tags from Espresso's `qsb2/p2wsh_tags.py` (at `3580b12`), cross-checked by script SHA-256 against `qsb2.p2wsh_tags.script_of` in `crates/pqsb-script/tests/script.rs` (`LockLayout::tags_level(bits)`):

| Level (classical) | `N` | `h` | Schedule, joins | `lengths` | Ops | Script bytes | Max witness bytes | Max arrangements | Signer's tries |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| 64 | 113 | 8 | `AllBlCllllf` `422` | `[58, 59×7]` | 201 | 2,686 | 4,389 | 1 | 2^11.5 |
| 72 | 113 | 8 | `AllBlCllllf` `422` | `[57, 59×7]` | 201 | 2,686 | 4,388 | 1 | 2^19.5 |
| 77 | 82 | 9 | `AllBlClllllf` `424` | `[57, 59×8]` | 201 | 2,036 | 3,929 | 4 | 2^24.9 |
| 79 | 113 | 8 | `AlBllCllllf` `224` | `[56, 59×7]` | 201 | 2,686 | 4,387 | 2 | 2^27.0 |
| 80 (`LockLayout::tags_level_80`) | 113 | 8 | `AllBlCllllf` `422` | `[56, 59×7]` | 201 | 2,686 | 4,387 | 1 | 2^27.5 |
| 85 | 82 | 9 | `AllBlClllllf` `424` | `[56, 59×8]` | 201 | 2,036 | 3,928 | 4 | 2^32.9 |
| 87 | 113 | 8 | `AlBllCllllf` `224` | `[55, 59×7]` | 201 | 2,686 | 4,386 | 2 | 2^35.0 |
| 88 | 113 | 8 | `AllBlCllllf` `422` | `[55, 59×7]` | 201 | 2,686 | 4,386 | 1 | 2^35.5 |
| 93 | 82 | 9 | `AllBlClllllf` `424` | `[55, 59×8]` | 201 | 2,036 | 3,927 | 4 | 2^40.9 |
| 95 | 113 | 8 | `AlBllCllllf` `224` | `[54, 59×7]` | 201 | 2,686 | 4,385 | 2 | 2^43.0 |

The signer's tries are Espresso's figures. At level 80 the lock with tags needs about 20 times fewer tries than the lock with pins (2^27.5 against 2^31.8), for a spend of about 1,180 vB against 1,060. Espresso no longer makes the lock with pins. By their own notes, no lock with tags had been funded on mainnet when it was published, the part of hits kept is simulated, and their Lean proof covers the `AllBlCllllf` `422` layout only.

`pqsb-cli` and `Wallet::next_address` use `LockLayout::level_80()`, the lock with pins, by default. `pqsb address --kind tags` and `Wallet::next_tags_address` hand out `LockLayout::tags_level_80()`. `Wallet::spend` and `pqsb spend --from` find an address's kind from the address. Custom validated layouts can be used via `Wallet::reserve_address`/`Wallet::spend_with_layout` or the low-level SDK.

---

**Related docs:** [README](../README.md) · [Docs index](README.md) · [Wallet guide](wallet.md) · [CLI reference](cli.md) · [SDK guide](sdk.md) · [Derivation spec](derivation.md) · [Architecture](architecture.md)
