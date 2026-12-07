//! The chain, as an Esplora server tells it: the coins at an address, a transaction, and a way to send one.
//!
//! The server learns which address is asked about, and from where. It is trusted on whether a coin exists, is
//! confirmed and is unspent, and on nothing else: what a coin is worth and what it pays are read from its own
//! transaction, which must hash to the coin's txid.

use std::str::FromStr;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{OutPoint, Transaction, Txid};

use crate::Failure;

const TIMEOUT_SECONDS: u64 = 30;
const MAX_REFUSAL_CHARACTERS: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub amount: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Listed {
    coin: Coin,
    confirmed: bool,
}

#[derive(Debug)]
pub struct Server {
    base: String,
}

impl Server {
    pub fn at(base: &str) -> Result<Self, Failure> {
        let base = base.trim().trim_end_matches('/');
        let rest = base.strip_prefix("https://").or_else(|| base.strip_prefix("http://"));
        if rest.is_none_or(|rest| rest.is_empty() || rest.contains(char::is_whitespace)) {
            return Err(format!("the server {base} isn't an http or https address").into());
        }
        Ok(Self { base: base.to_owned() })
    }

    pub fn name(&self) -> &str {
        &self.base
    }

    pub fn coin(&self, address: &str, script: &[u8], wanted: Option<OutPoint>) -> Result<Coin, Failure> {
        let listed = parse_coins(&self.get(&format!("/address/{address}/utxo"))?)?;
        let chosen = choose(address, &listed, wanted)?;
        if !chosen.confirmed {
            return Err(format!(
                "the coin {} at {address} isn't confirmed yet: wait for its block (or give --coin and --amount to \
                 spend it as it is)",
                chosen.coin.outpoint
            )
            .into());
        }
        let amount = self.amount(chosen.coin.outpoint, script)?;
        if amount != chosen.coin.amount {
            return Err(format!(
                "{} lists the coin {} at {} sat, and its transaction pays {amount} sat",
                self.base, chosen.coin.outpoint, chosen.coin.amount
            )
            .into());
        }
        Ok(chosen.coin)
    }

    pub fn amount(&self, outpoint: OutPoint, script: &[u8]) -> Result<u64, Failure> {
        let hex = self.get(&format!("/tx/{}/hex", outpoint.txid))?;
        let tx: Transaction =
            deserialize_hex(&hex).map_err(|e| format!("{} gave a transaction that can't be read: {e}", self.base))?;
        if tx.compute_txid() != outpoint.txid {
            return Err(format!("{} gave another transaction than {}", self.base, outpoint.txid).into());
        }
        let output = usize::try_from(outpoint.vout)
            .ok()
            .and_then(|at| tx.output.get(at))
            .ok_or_else(|| format!("the transaction {} has no output {}", outpoint.txid, outpoint.vout))?;
        if output.script_pubkey.as_bytes() != script {
            return Err(format!("the coin {outpoint} doesn't pay this lock").into());
        }
        Ok(output.value.to_sat())
    }

    pub fn broadcast(&self, tx: &Transaction) -> Result<Txid, Failure> {
        let url = format!("{}/tx", self.base);
        let response = minreq::post(&url)
            .with_body(serialize_hex(tx))
            .with_timeout(TIMEOUT_SECONDS)
            .send()
            .map_err(|e| format!("{url} can't be reached: {e}"))?;
        let said = answer(&url, &response)?;
        let txid = tx.compute_txid();
        if Txid::from_str(&said).ok() != Some(txid) {
            return Err(format!("{url} answered {} where the txid {txid} was expected", shortened(&said)).into());
        }
        Ok(txid)
    }

    fn get(&self, path: &str) -> Result<String, Failure> {
        let url = format!("{}{path}", self.base);
        let response = minreq::get(&url)
            .with_timeout(TIMEOUT_SECONDS)
            .send()
            .map_err(|e| format!("{url} can't be reached: {e}"))?;
        answer(&url, &response)
    }
}

fn answer(url: &str, response: &minreq::Response) -> Result<String, Failure> {
    let said = response.as_str().map_err(|e| format!("{url} gave an answer that can't be read: {e}"))?.trim();
    if !(200..300).contains(&response.status_code) {
        return Err(format!("{url} refused ({}): {}", response.status_code, shortened(said)).into());
    }
    Ok(said.to_owned())
}

fn shortened(said: &str) -> String {
    match said.char_indices().nth(MAX_REFUSAL_CHARACTERS) {
        Some((end, _)) => format!("{}...", said.get(..end).unwrap_or_default()),
        None => said.to_owned(),
    }
}

fn parse_coins(json: &str) -> Result<Vec<Listed>, Failure> {
    let unreadable = || "the server's list of coins can't be read";
    let list: serde_json::Value = serde_json::from_str(json).map_err(|_| unreadable())?;
    let mut coins = Vec::new();
    for entry in list.as_array().ok_or_else(unreadable)? {
        let txid = entry.get("txid").and_then(|txid| txid.as_str()).and_then(|txid| Txid::from_str(txid).ok());
        let vout = entry.get("vout").and_then(serde_json::Value::as_u64).and_then(|vout| u32::try_from(vout).ok());
        let amount = entry.get("value").and_then(serde_json::Value::as_u64);
        let confirmed =
            entry.get("status").and_then(|status| status.get("confirmed")).and_then(serde_json::Value::as_bool);
        let (Some(txid), Some(vout), Some(amount), Some(confirmed)) = (txid, vout, amount, confirmed) else {
            return Err(unreadable().into());
        };
        coins.push(Listed { coin: Coin { outpoint: OutPoint { txid, vout }, amount }, confirmed });
    }
    Ok(coins)
}

fn choose(address: &str, listed: &[Listed], wanted: Option<OutPoint>) -> Result<Listed, Failure> {
    if let Some(wanted) = wanted {
        return listed
            .iter()
            .find(|listed| listed.coin.outpoint == wanted)
            .copied()
            .ok_or_else(|| format!("{wanted} isn't an unspent coin at {address}").into());
    }
    match listed {
        [] => Err(format!("there is no unspent coin at {address}").into()),
        [only] => Ok(*only),
        several => {
            use std::fmt::Write as _;

            let mut why = format!("there are {} coins at {address}, and its lock signs once:", several.len());
            for listed in several {
                let _ = write!(why, "\n  {} of {} sat", listed.coin.outpoint, listed.coin.amount);
            }
            why.push_str("\nchoose one with --coin: the lock can't spend the others afterwards");
            Err(why.into())
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    use super::*;

    type TestResult = Result<(), Failure>;

    pub type Answers = dyn Fn(&str, &str, &str) -> (u16, String) + Send + Sync;
    pub type Sent = Arc<Mutex<Vec<String>>>;

    pub fn pretend(answers: Box<Answers>) -> Result<(Server, Sent), Failure> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let server = Server::at(&format!("http://{}/api/", listener.local_addr()?))?;
        let sent = Arc::new(Mutex::new(Vec::new()));
        let kept = Arc::clone(&sent);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(&mut stream);
                let (mut first, mut length) = (String::new(), 0usize);
                if reader.read_line(&mut first).is_err() {
                    continue;
                }
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':')
                        && name.eq_ignore_ascii_case("content-length")
                    {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0; length];
                if reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let body = String::from_utf8_lossy(&body).into_owned();
                let mut parts = first.split_whitespace();
                let (method, path) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
                let (status, said) = answers(method, path.strip_prefix("/api").unwrap_or("outside the API"), &body);
                if let Ok(mut kept) = kept.lock()
                    && method == "POST"
                {
                    kept.push(body);
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} Said\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{said}",
                    said.len()
                );
            }
        });
        Ok((server, sent))
    }

    fn outpoint(byte: u8, vout: u32) -> OutPoint {
        use bitcoin::hashes::Hash;
        OutPoint { txid: Txid::from_byte_array([byte; 32]), vout }
    }

    fn listed(byte: u8, amount: u64, confirmed: bool) -> Listed {
        Listed { coin: Coin { outpoint: outpoint(byte, 0), amount }, confirmed }
    }

    #[test]
    fn a_server_is_an_http_address() -> TestResult {
        assert_eq!(Server::at(" https://mempool.space/testnet4/api/ ")?.name(), "https://mempool.space/testnet4/api");
        assert_eq!(Server::at("http://127.0.0.1:3000")?.name(), "http://127.0.0.1:3000");
        for not in ["", "mempool.space/api", "ftp://mempool.space", "https://", "https://a b"] {
            assert!(Server::at(not).is_err(), "{not}");
        }
        Ok(())
    }

    #[test]
    fn a_list_of_coins_is_read_whole_or_not_at_all() -> TestResult {
        let txid = "01".repeat(32);
        let one =
            format!(r#"{{"txid":"{txid}","vout":2,"value":100000,"status":{{"confirmed":true,"block_height":7}}}}"#);
        let unconfirmed = format!(r#"{{"txid":"{txid}","vout":0,"value":5,"status":{{"confirmed":false}}}}"#);
        let coins = parse_coins(&format!("[{one},{unconfirmed}]"))?;
        assert_eq!(coins.len(), 2);
        assert_eq!(coins.first().map(|listed| (listed.coin, listed.confirmed)), {
            Some((Coin { outpoint: OutPoint { txid: Txid::from_str(&txid)?, vout: 2 }, amount: 100_000 }, true))
        });
        assert_eq!(coins.get(1).map(|listed| listed.confirmed), Some(false));
        assert!(parse_coins("[]")?.is_empty());

        let no_status = format!(r#"[{{"txid":"{txid}","vout":2,"value":100000}}]"#);
        let negative = format!(r#"[{{"txid":"{txid}","vout":2,"value":-1,"status":{{"confirmed":true}}}}]"#);
        let short = r#"[{"txid":"0101","vout":2,"value":1,"status":{"confirmed":true}}]"#;
        for not in ["", "{}", "<html>", &no_status, &negative, short] {
            assert!(parse_coins(not).is_err(), "{not}");
        }
        Ok(())
    }

    #[test]
    fn the_coin_to_spend_is_the_only_one_or_the_one_named() -> TestResult {
        let (one, other) = (listed(1, 100_000, true), listed(2, 50_000, false));
        assert_eq!(choose("address", &[one], None)?, one);
        assert_eq!(choose("address", &[one, other], Some(other.coin.outpoint))?, other);
        assert!(choose("address", &[], None).is_err());
        assert!(choose("address", &[one], Some(outpoint(3, 0))).is_err());
        assert!(choose("address", &[one], Some(outpoint(1, 1))).is_err());

        let several = choose("address", &[one, other], None).err().map(|why| why.to_string()).unwrap_or_default();
        assert!(several.contains(&one.coin.outpoint.to_string()) && several.contains("--coin"), "{several}");
        Ok(())
    }

    #[test]
    fn a_long_refusal_is_cut_short() {
        assert_eq!(shortened("no"), "no");
        let long = "é".repeat(MAX_REFUSAL_CHARACTERS + 5);
        assert_eq!(shortened(&long).chars().count(), MAX_REFUSAL_CHARACTERS + 3);
    }
}
