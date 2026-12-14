# pqsb-cli

The `pqsb` command: a wallet of quantum-safe Bitcoin locks (PQSB-segwit), their addresses and their spends.

A lock is an ordinary P2WSH address whose spend is a hash-based one-time signature, checked by today's Bitcoin Script with no soft fork.

> **Experimental and unaudited. Use testnet coins only.**
> An independent implementation of [Espresso Systems' PQSB](https://github.com/EspressoSystems/PQSB), written from their paper. It is not affiliated with or endorsed by Espresso Systems.

## Install

Needs Rust 1.94.1 or later and a C++ compiler.

```sh
cargo install pqsb-cli
```

The binary is called `pqsb`.

## Use

```sh
pqsb init          # make a 24-word wallet in ~/.pqsb (testnet4 by default)
pqsb address       # a fresh lock address: send it one coin, once
pqsb list          # the addresses handed out, and which have signed

# Spend the whole coin to an address, less the fee. Takes minutes.
pqsb spend --from tb1q... --to tb1q... --fee-rate 2 --broadcast > signed.hex

# Offline: name the coin and its amount, and broadcast later.
pqsb spend --from tb1q... --coin <txid>:<vout> --amount 100000 --to tb1q... --fee-rate 2 > signed.hex
pqsb broadcast - < signed.hex
```

| Command | What it does |
|---|---|
| `init` | Makes the wallet folder with a new phrase, or restores one from `--phrase-file` with `--first-index N` |
| `address` | Prints the next deposit address and records it. `--kind tags` gives the newer lock that signs in seconds |
| `list` | Lists the locks handed out, each `signed` or `unsigned`, with its kind |
| `spend` | Builds, signs and prints a spend of one lock's coin; `--broadcast` sends it |
| `sign` | Signs a transaction built elsewhere at `--input N` |
| `broadcast` | Sends a signed transaction through the Esplora server |
| `cancel` | Cancels a signed transaction that was never broadcast, so the lock can sign another (`--multi` on `spend` and `sign` does it while signing) |

## Before you use it

- **A lock signs once, and takes one deposit.** Never send a second coin to an address.
- **No fee bumping.** A changed transaction is a different spend, which the lock refuses.
- **Keep the whole wallet folder, and run one copy of it.** Its `record/` is what stops a lock signing twice; a phrase restored elsewhere comes without it.
- **The phrase is stored as plain text**, behind the file's permissions and nothing else.

## More

- [Every command and flag](https://github.com/citguru/pqsb-rs/blob/main/docs/cli.md), including networks, the server and the wallet's files.
- [Project README](https://github.com/citguru/pqsb-rs#readme): how a lock works, its limits and the security caveats.
- [`pqsb`](https://crates.io/crates/pqsb): the library this tool is built on.

## License

[MIT](https://github.com/citguru/pqsb-rs/blob/main/LICENSE)
