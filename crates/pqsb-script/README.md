# pqsb-script

The public side of a quantum-safe Bitcoin lock (PQSB-segwit): its script, its output and its address, built from its commitments.

This crate takes no secret and links no secret-handling code. Use it where only public data is handled, such as a watcher, an indexer or an address checker. To derive a lock from a seed and to spend it, use [`pqsb`](https://crates.io/crates/pqsb), which re-exports everything here.

> **Experimental and unaudited. Use testnet coins only.**
> An independent implementation of [Espresso Systems' PQSB](https://github.com/EspressoSystems/PQSB), written from their paper. It is not affiliated with or endorsed by Espresso Systems.

## What it does

- `LockLayout` describes a lock's shape. `LockLayout::level_80()` is the 80-bit lock with pins, and `LockLayout::tags_level_80()` the newer 80-bit lock with tags over groups. Every layout is checked against Bitcoin's consensus and relay limits before it is used.
- `Lock` is a layout, its commitments and its ordinary secp256k1 key.
- `build_lock_script` makes a lock's script, and `read_lock_script` reads one back.
- `build_lock_output` and `build_lock_address` give the P2WSH output script and the address that pay it.

## Example

```toml
[dependencies]
pqsb-script = "0.2"
bitcoin = "0.32"
```

```rust
use bitcoin::Network;
use pqsb_script::{Lock, LockLayout, build_lock_address, build_lock_script, read_lock_script};

// One commitment, one unpinned position, and a valid compressed secp256k1 point (the generator).
let layout = LockLayout { commitments: 1, pins: 0, lengths: vec![59], tags: None };
let key = [
    0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
    0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
    0xf8, 0x17, 0x98,
];
let lock = Lock { layout, commitments: vec![[0x11; 20]], key };

let script = build_lock_script(&lock)?;
assert_eq!(read_lock_script(&script)?, lock);
assert!(build_lock_address(Network::Testnet4, &script).starts_with("tb1q"));
```

## Checked against Espresso's tool

The tests reproduce, byte for byte, the script and address of a level-80 lock made and spent on testnet4 by Espresso's own tool. Scripts for all six published SegWit levels match Espresso's builder by SHA-256. A custom layout that passes validation will be accepted by Bitcoin, but its security level is for the caller to work out from the paper.

## More

- [Project README](https://github.com/citguru/pqsb-rs#readme): what a lock is, its hard limits, and the security caveats.
- [The protocol](https://github.com/citguru/pqsb-rs/blob/main/docs/protocol.md): the script, the witness and the predicate.

## License

[MIT](https://github.com/citguru/pqsb-rs/blob/main/LICENSE)
