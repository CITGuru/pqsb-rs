use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use bitcoin::Network;
use pqsb::{LockLayout, LockSecrets, build_lock_address, derive_lock_seed_from_phrase, lock_path};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEED_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const UNSIGNED: &str = "02000000010101010101010101010101010101010101010101010101010101010101010101\
                        0100000000fdffffff01b07e010000000000160014090909090909090909090909090909090909090900000000";
const COIN: &str = "0101010101010101010101010101010101010101010101010101010101010101:1";
const ORDINARY: &str = "tb1qpyysjzgfpyysjzgfpyysjzgfpyysjzgfp83h38";
const NOWHERE: &str = "http://127.0.0.1:1";

fn pqsb(home: &Path, arguments: &[&str], standard_input: &str) -> Result<Output, std::io::Error> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqsb"))
        .arg("--home")
        .arg(home)
        .args(arguments)
        .env_remove("PQSB_SERVER")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(standard_input.as_bytes())?;
    }
    child.wait_with_output()
}

fn text(bytes: Vec<u8>) -> Result<String, std::string::FromUtf8Error> {
    String::from_utf8(bytes)
}

fn seed() -> [u8; 32] {
    let mut seed = [0; 32];
    for (byte, n) in seed.iter_mut().zip(0u8..) {
        *byte = n;
    }
    seed
}

fn lock_of_phrase(coin: u32, index: u32, network: Network) -> Result<String, Box<dyn std::error::Error>> {
    let seed = derive_lock_seed_from_phrase(PHRASE, "", &lock_path(coin, 0, false, index)?)?;
    Ok(build_lock_address(network, LockSecrets::derive(&seed, &LockLayout::level_80())?.script()))
}

#[test]
fn a_wallet_hands_out_a_new_address_each_time_and_lists_them() -> TestResult {
    let folder = tempfile::tempdir()?;
    let home = folder.path().join("wallet");

    let before = pqsb(&home, &["address"], "")?;
    assert!(!before.status.success());
    assert!(text(before.stderr)?.contains("pqsb init"));

    let init = pqsb(&home, &["init", "--phrase-file", "-", "--first-index", "0"], PHRASE)?;
    assert!(init.status.success());
    assert!(init.stdout.is_empty());
    assert!(!text(init.stderr)?.contains("abandon"));
    assert!(!pqsb(&home, &["init"], "")?.status.success());

    for index in 0..2 {
        let address = pqsb(&home, &["address"], "")?;
        assert!(address.status.success());
        assert_eq!(text(address.stdout)?, format!("{}\n", lock_of_phrase(1, index, Network::Testnet4)?));
        assert_eq!(text(address.stderr)?, format!("lock m/7773'/1'/0'/0'/{index}'\n"));
    }
    for (name, index) in [("bitcoin", 0), ("mainnet", 1)] {
        let main = pqsb(&home, &["address", "--network", name], "")?;
        assert!(main.status.success());
        assert_eq!(text(main.stdout)?, format!("{}\n", lock_of_phrase(0, index, Network::Bitcoin)?));
        assert!(text(main.stderr)?.starts_with("warning: the main network"));
    }

    // A lock with tags takes the next index: another lock, and another address, than the one with pins there.
    let tags_seed = derive_lock_seed_from_phrase(PHRASE, "", &lock_path(1, 0, false, 2)?)?;
    let with_tags =
        build_lock_address(Network::Testnet4, LockSecrets::derive(&tags_seed, &LockLayout::tags_level_80())?.script());
    assert_ne!(with_tags, lock_of_phrase(1, 2, Network::Testnet4)?);
    let tags = pqsb(&home, &["address", "--kind", "tags"], "")?;
    assert!(tags.status.success());
    assert_eq!(text(tags.stdout)?, format!("{with_tags}\n"));
    assert_eq!(text(tags.stderr)?, "lock m/7773'/1'/0'/0'/2'\n");
    assert!(!pqsb(&home, &["address", "--kind", "pines"], "")?.status.success());

    let list = pqsb(&home, &["list"], "")?;
    assert!(list.status.success());
    let mut expected: String = (0..2)
        .map(|index| {
            let address = lock_of_phrase(1, index, Network::Testnet4)?;
            Ok(format!("m/7773'/1'/0'/0'/{index}'\t{address}\tunsigned\tpins\n"))
        })
        .collect::<Result<_, Box<dyn std::error::Error>>>()?;
    expected.push_str(&format!("m/7773'/1'/0'/0'/2'\t{with_tags}\tunsigned\ttags\n"));
    assert_eq!(text(list.stdout)?, expected);

    let none = pqsb(&home, &["list", "--network", "regtest"], "")?;
    assert!(none.status.success());
    assert!(none.stdout.is_empty());
    Ok(())
}

#[test]
fn addresses_asked_for_at_once_are_all_different() -> TestResult {
    let folder = tempfile::tempdir()?;
    let home = folder.path().join("wallet");
    assert!(pqsb(&home, &["init", "--phrase-file", "-", "--first-index", "0"], PHRASE)?.status.success());

    let asking: Vec<_> = (0..6)
        .map(|_| {
            std::thread::spawn({
                let home = home.clone();
                move || pqsb(&home, &["address"], "")
            })
        })
        .collect();
    let mut given = std::collections::BTreeSet::new();
    for asked in asking {
        let output = asked.join().map_err(|_| "a command stopped")??;
        assert!(output.status.success(), "{}", text(output.stderr)?);
        given.insert(text(output.stdout)?);
    }
    assert_eq!(given.len(), 6);
    let listed = text(pqsb(&home, &["list"], "")?.stdout)?;
    assert_eq!(listed.lines().count(), 6);
    Ok(())
}

#[test]
fn a_new_wallet_s_phrase_is_kept_and_never_printed() -> TestResult {
    let folder = tempfile::tempdir()?;
    let home = folder.path().join("wallet");
    let init = pqsb(&home, &["init"], "")?;
    assert!(init.status.success());
    let phrase = std::fs::read_to_string(home.join("phrase"))?;
    assert_eq!(phrase.split(' ').count(), 24);
    let said = text(init.stderr)?;
    assert!(init.stdout.is_empty());
    assert!(!said.contains(&phrase));

    let address = pqsb(&home, &["address"], "")?;
    assert!(address.status.success());
    assert!(text(address.stdout)?.starts_with("tb1q"));
    Ok(())
}

#[test]
fn a_raw_seed_gives_its_address_without_a_wallet() -> TestResult {
    let secrets = LockSecrets::derive(&seed(), &LockLayout::level_80())?;
    let folder = tempfile::tempdir()?;
    let home = folder.path().join("wallet");
    let file = folder.path().join("seed");
    std::fs::write(&file, SEED_HEX)?;
    let file = file.to_str().ok_or("a path that isn't text")?;

    let from_file = pqsb(&home, &["address", "--seed-file", file], "")?;
    assert!(from_file.status.success());
    assert_eq!(text(from_file.stdout)?, format!("{}\n", build_lock_address(Network::Testnet4, secrets.script())));
    assert!(from_file.stderr.is_empty());

    let from_input = pqsb(&home, &["address", "--seed-file", "-", "--network", "regtest"], SEED_HEX)?;
    assert!(from_input.status.success());
    assert_eq!(text(from_input.stdout)?, format!("{}\n", build_lock_address(Network::Regtest, secrets.script())));
    assert!(!home.exists());
    Ok(())
}

#[test]
fn what_can_t_be_done_fails_without_printing_a_secret_or_signing() -> TestResult {
    let folder = tempfile::tempdir()?;
    let home = folder.path().join("wallet");
    assert!(pqsb(&home, &["init", "--phrase-file", "-", "--first-index", "0"], PHRASE)?.status.success());
    let first = text(pqsb(&home, &["address"], "")?.stdout)?;
    let first = first.trim();
    let file = folder.path().join("seed");
    std::fs::write(&file, SEED_HEX)?;
    let file = file.to_str().ok_or("a path that isn't text")?;
    let unsigned: String = UNSIGNED.split_whitespace().collect();
    let spend = ["spend", "--coin", COIN, "--amount", "100000", "--to", ORDINARY];

    let cases: Vec<(&str, Vec<&str>, &str)> = vec![
        ("a network there isn't", vec!["address", "--network", "litecoin"], ""),
        ("a seed and an index", vec!["address", "--seed-file", file, "--index", "1"], ""),
        ("a seed that isn't one", vec!["address", "--seed-file", "-"], "not a seed"),
        ("a spend of no lock", [&spend[..], &["--fee", "2000"]].concat(), ""),
        ("a spend with no fee", [&spend[..], &["--from", first]].concat(), ""),
        ("a spend with two fees", [&spend[..], &["--from", first, "--fee", "2000", "--fee-rate", "2"]].concat(), ""),
        ("a spend from an address not handed out", [&spend[..], &["--from", ORDINARY, "--fee", "2000"]].concat(), ""),
        ("a spend that leaves dust", [&spend[..], &["--from", first, "--fee", "99900"]].concat(), ""),
        (
            "a spend to another network's address",
            vec![
                "spend",
                "--coin",
                COIN,
                "--amount",
                "100000",
                "--from",
                first,
                "--fee",
                "2000",
                "--to",
                "bc1qpyysjzgfpyysjzgfpyysjzgfpyysjzgfqu2j5w",
            ],
            "",
        ),
        (
            "a coin that isn't one",
            vec!["spend", "--coin", "here", "--amount", "100000", "--to", ORDINARY, "--from", first, "--fee", "2000"],
            "",
        ),
        (
            "an amount without its coin",
            vec!["spend", "--amount", "100000", "--to", ORDINARY, "--from", first, "--fee", "2000"],
            "",
        ),
        (
            "a coin to look up on a server that isn't there",
            vec!["spend", "--server", NOWHERE, "--to", ORDINARY, "--from", first, "--fee", "2000"],
            "",
        ),
        (
            "a coin to look up with no server",
            vec!["spend", "--network", "regtest", "--index", "0", "--to", ORDINARY, "--fee", "2000"],
            "",
        ),
        (
            "a spend to broadcast with no server",
            [&spend[..], &["--network", "regtest", "--index", "0", "--fee", "2000", "--broadcast"]].concat(),
            "",
        ),
        (
            "a spend to broadcast through what isn't a server",
            [&spend[..], &["--from", first, "--fee", "2000", "--broadcast", "--server", "nowhere"]].concat(),
            "",
        ),
        (
            "an amount to look up on a server that isn't there",
            vec!["sign", "--server", NOWHERE, "--from", first, &unsigned],
            "",
        ),
        ("a broadcast with no server", vec!["broadcast", "--network", "regtest", &unsigned], ""),
        ("a broadcast through a server that isn't there", vec!["broadcast", "--server", NOWHERE, &unsigned], ""),
        ("a broadcast of what isn't a transaction", vec!["broadcast", "--server", NOWHERE, "zz"], ""),
        ("a signature of no lock", vec!["sign", "--amount", "100000", &unsigned], ""),
        ("a transaction that isn't one", vec!["sign", "--from", first, "--amount", "100000", "zz"], ""),
        (
            "an input the transaction lacks",
            vec!["sign", "--from", first, "--amount", "100000", "--input", "3", &unsigned],
            "",
        ),
        ("standard input asked for twice", vec!["sign", "--seed-file", "-", "--amount", "100000", "-"], SEED_HEX),
    ];
    for (name, arguments, input) in cases {
        let output = pqsb(&home, &arguments, input)?;
        assert!(!output.status.success(), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
        let said = text(output.stderr)?;
        assert!(!said.contains(SEED_HEX) && !said.contains("abandon"), "{name}");
    }
    let other = folder.path().join("other");
    let refused = pqsb(&other, &["init", "--phrase-file", "-", "--first-index", "0"], SEED_HEX)?;
    assert!(!refused.status.success());
    assert!(!text(refused.stderr)?.contains(SEED_HEX));
    assert!(!other.exists());
    assert_eq!(std::fs::read_dir(home.join("record"))?.count(), 0);
    Ok(())
}

#[test]
fn a_transaction_is_broadcast_through_the_server_given() -> TestResult {
    use std::io::{BufRead, BufReader, Read};

    let unsigned: String = UNSIGNED.split_whitespace().collect();
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let server = format!("http://{}/api", listener.local_addr()?);
    let heard = std::thread::spawn(move || -> Result<(String, String), std::io::Error> {
        let (mut stream, _) = listener.accept()?;
        let mut reader = BufReader::new(&mut stream);
        let (mut first, mut length) = (String::new(), 0usize);
        reader.read_line(&mut first)?;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line)?;
            if line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body)?;
        let body = String::from_utf8_lossy(&body).into_owned();
        let said = bitcoin::consensus::encode::deserialize_hex::<bitcoin::Transaction>(&body)
            .map(|tx| tx.compute_txid().to_string())
            .unwrap_or_default();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{said}", said.len())?;
        Ok((first, body))
    });

    let folder = tempfile::tempdir()?;
    let sent = pqsb(&folder.path().join("wallet"), &["broadcast", "--server", &server, "-"], &unsigned)?;
    let (first, body) = heard.join().map_err(|_| "the server stopped")??;
    assert!(first.starts_with("POST /api/tx "), "{first}");
    assert_eq!(body, unsigned);
    assert!(sent.status.success(), "{}", text(sent.stderr)?);
    let expected = bitcoin::consensus::encode::deserialize_hex::<bitcoin::Transaction>(&unsigned)?.compute_txid();
    assert_eq!(text(sent.stdout)?, format!("{expected}\n"));
    Ok(())
}

#[test]
fn sdk_and_cli_reserve_addresses_in_the_same_wallet() -> TestResult {
    let folder = tempfile::tempdir()?;
    let home = folder.path().join("wallet");
    let wallet = pqsb::Wallet::create(&home, Network::Testnet4)?;
    let first = wallet.next_address()?;
    let command = pqsb(&home, &["address"], "")?;
    assert!(command.status.success());
    let second = text(command.stdout)?.trim().to_owned();
    assert_ne!(first, second);
    let issued = wallet.addresses()?;
    assert_eq!(issued.len(), 2);
    assert_eq!((&issued[0].address, &issued[1].address), (&first, &second));
    Ok(())
}
