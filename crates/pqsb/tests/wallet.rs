#![cfg(feature = "wallet")]

mod common;

use bitcoin::{Address, Amount, Network, OutPoint, TxOut};
use common::{COIN, TestResult, core_accepts, input, layout, output, spending};
use pqsb::{Error, SearchControl, Wallet};

#[test]
fn a_wallet_spends_the_issued_output_and_replays_it_after_reopening() -> TestResult {
    let folder = tempfile::tempdir()?;
    let net = Network::Testnet4;
    let wallet = Wallet::create(folder.path(), net)?;
    let layout = layout(59);
    let deposit = wallet.reserve_address(1, true, None, &layout)?;
    let script = deposit.address.parse::<Address<_>>()?.require_network(net)?.script_pubkey();
    let funding = spending(
        vec![input(7)],
        vec![output(15_000, 9), TxOut { value: Amount::from_sat(COIN), script_pubkey: script }],
    );
    let to = Address::from_script(&output(COIN, 3).script_pubkey, net)?.to_string();
    let mainnet = Address::from_script(&output(COIN, 4).script_pubkey, Network::Bitcoin)?.to_string();
    let fee = Amount::from_sat(2_000);
    for (vout, destination, fee) in [
        (1, deposit.address.as_str(), fee),
        (1, mainnet.as_str(), fee),
        (0, to.as_str(), fee),
        (2, to.as_str(), fee),
        (1, &to, Amount::ZERO),
        (1, &to, Amount::from_sat(COIN + 1)),
        (1, &to, Amount::from_sat(COIN - 1)),
    ] {
        assert!(matches!(
            wallet.spend_with_layout(&funding, vout, destination, fee, &layout, &SearchControl::new()),
            Err(Error::Transaction(_))
        ));
    }
    assert!(matches!(wallet.spend(&funding, 1, &to, fee, &SearchControl::new()), Err(Error::Transaction(_))));
    assert_eq!(std::fs::read_dir(folder.path().join("record"))?.count(), 0);

    let signed = wallet.spend_with_layout(&funding, 1, &to, fee, &layout, &SearchControl::new())?;
    assert_eq!(signed.input[0].previous_output, OutPoint::new(funding.compute_txid(), 1));
    assert_eq!(signed.output, [output(COIN - fee.to_sat(), 3)]);
    assert!(core_accepts(&wallet.lock_secrets(deposit.position, &layout)?, &signed, 0, COIN));
    let reopened = Wallet::open(folder.path(), net)?;
    assert_eq!(reopened.spend_with_layout(&funding, 1, &to, fee, &layout, &SearchControl::new())?, signed);
    assert_eq!(
        reopened.spend_with_layout(&funding, 1, &to, Amount::from_sat(3_000), &layout, &SearchControl::new()),
        Err(Error::AlreadySigned)
    );
    Ok(())
}

#[test]
fn test_networks_share_deposit_indexes_and_a_missing_record_is_refused() -> TestResult {
    let folder = tempfile::tempdir()?;
    let first = Wallet::create(folder.path(), Network::Testnet4)?;
    let address = first.next_address()?;
    let signet = Wallet::open(folder.path(), Network::Signet)?;
    assert_ne!(address, signet.next_address()?);
    assert_eq!(signet.addresses()?[0].position.index, 1);

    std::fs::rename(folder.path().join("record"), folder.path().join("unavailable"))?;
    assert!(matches!(Wallet::open(folder.path(), Network::Testnet4), Err(Error::Record(_))));
    assert!(matches!(first.next_address(), Err(Error::Record(_))));
    Ok(())
}

const PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn funding(address: &str, net: Network) -> Result<bitcoin::Transaction, Box<dyn std::error::Error>> {
    let script = address.parse::<Address<_>>()?.require_network(net)?.script_pubkey();
    Ok(spending(vec![input(7)], vec![TxOut { value: Amount::from_sat(COIN), script_pubkey: script }]))
}

#[test]
fn a_restored_phrase_never_signs_a_lock_it_may_have_signed_before() -> TestResult {
    let (old, new) = (tempfile::tempdir()?, tempfile::tempdir()?);
    let net = Network::Testnet4;
    let layout = layout(59);
    let control = SearchControl::new();
    let to = Address::from_script(&output(COIN, 3).script_pubkey, net)?.to_string();
    let fee = Amount::from_sat(2_000);

    let first = Wallet::restore(old.path(), net, PHRASE, "", 0)?;
    let signed = first.reserve_address(0, false, None, &layout)?;
    let unsigned = first.reserve_address(0, false, None, &layout)?;
    first.spend_with_layout(&funding(&signed.address, net)?, 0, &to, fee, &layout, &control)?;

    let restored = Wallet::restore(new.path(), net, PHRASE, "", 2)?;
    assert_eq!(restored.first_index()?, 2);
    assert_eq!(restored.reserve_address(0, false, None, &layout)?.position.index, 2);
    assert_eq!(restored.reserve_address(1, true, None, &layout)?.position.index, 2);
    for index in [0, 1] {
        assert!(matches!(restored.reserve_address(0, false, Some(index), &layout), Err(Error::Wallet(_))));
        assert!(matches!(restored.lock_secrets(signed.position, &layout), Err(Error::Wallet(_))));
    }
    for old_address in [&signed.address, &unsigned.address] {
        let again = restored.spend_with_layout(&funding(old_address, net)?, 0, &to, fee, &layout, &control);
        assert!(matches!(again, Err(Error::Transaction(_))));
    }
    assert_eq!(std::fs::read_dir(new.path().join("record"))?.count(), 0);
    assert_eq!(Wallet::open(new.path(), net)?.first_index()?, 2);
    std::fs::write(new.path().join("first-index"), "two")?;
    assert!(matches!(restored.next_address(), Err(Error::Wallet(_))));
    Ok(())
}

#[test]
fn a_spend_is_refused_for_a_fee_past_half_or_a_destination_that_has_signed() -> TestResult {
    let folder = tempfile::tempdir()?;
    let net = Network::Testnet4;
    let layout = layout(59);
    let control = SearchControl::new();
    let wallet = Wallet::create(folder.path(), net)?;
    let to = Address::from_script(&output(COIN, 3).script_pubkey, net)?.to_string();
    let fee = Amount::from_sat(2_000);
    let (first, second, third) = (
        wallet.reserve_address(0, false, None, &layout)?,
        wallet.reserve_address(0, false, None, &layout)?,
        wallet.reserve_address(0, false, None, &layout)?,
    );

    let high = wallet.spend_with_layout(
        &funding(&first.address, net)?,
        0,
        &to,
        Amount::from_sat(COIN / 2 + 1),
        &layout,
        &control,
    );
    assert!(matches!(high, Err(Error::Transaction(why)) if why.contains("half")));
    assert_eq!(std::fs::read_dir(folder.path().join("record"))?.count(), 0);

    wallet.spend_with_layout(&funding(&first.address, net)?, 0, &second.address, fee, &layout, &control)?;
    let stranded = wallet.spend_with_layout(&funding(&second.address, net)?, 0, &first.address, fee, &layout, &control);
    assert!(matches!(stranded, Err(Error::Transaction(why)) if why.contains("already signed")));
    assert_eq!(std::fs::read_dir(folder.path().join("record"))?.count(), 1);

    control.cancel();
    let stopped = wallet.spend_with_layout(&funding(&third.address, net)?, 0, &to, fee, &layout, &control);
    assert_eq!(stopped, Err(Error::Cancelled));
    assert_eq!(std::fs::read_dir(folder.path().join("record"))?.count(), 1);

    let signed =
        wallet.spend_with_layout(&funding(&third.address, net)?, 0, &to, fee, &layout, &SearchControl::new())?;
    let most = wallet.max_spend_vsize(&to, &layout)?;
    let size = u64::try_from(signed.vsize())?;
    assert!(size <= most && most <= size + 4, "{size} vB of at most {most}");
    Ok(())
}

#[test]
fn a_phrase_or_passphrase_that_was_changed_is_refused() -> TestResult {
    let folder = tempfile::tempdir()?;
    let net = Network::Testnet4;
    let wallet = Wallet::create_with_passphrase(folder.path(), net, "first")?;
    let address = wallet.next_address()?;

    let (phrase, passphrase) = (folder.path().join("phrase"), folder.path().join("passphrase"));
    let kept = std::fs::read_to_string(&phrase)?;
    std::fs::remove_file(&passphrase)?;
    assert!(matches!(wallet.next_address(), Err(Error::Wallet(why)) if why.contains("not the one")));
    std::fs::write(&passphrase, "second")?;
    assert!(matches!(wallet.next_address(), Err(Error::Wallet(why)) if why.contains("not the one")));
    let position = wallet.addresses()?[0].position;
    assert!(matches!(wallet.lock_secrets(position, &pqsb::LockLayout::level_80()), Err(Error::Wallet(_))));
    std::fs::write(&passphrase, "first")?;
    std::fs::remove_file(&phrase)?;
    std::fs::write(&phrase, PHRASE)?;
    assert!(matches!(wallet.next_address(), Err(Error::Wallet(why)) if why.contains("not the one")));

    std::fs::write(&phrase, kept)?;
    assert_eq!(wallet.addresses()?.len(), 1);
    assert_ne!(wallet.next_address()?, address);
    assert_eq!(wallet.addresses()?.len(), 2);
    Ok(())
}

#[test]
fn an_address_a_crash_cut_short_is_written_over() -> TestResult {
    let folder = tempfile::tempdir()?;
    let wallet = Wallet::create(folder.path(), Network::Testnet4)?;
    let first = wallet.next_address()?;
    let log = folder.path().join("testnet4.locks");
    let whole = std::fs::read_to_string(&log)?;

    std::fs::write(&log, format!("{whole}0 0 1 tb1q"))?;
    assert_eq!(wallet.addresses()?.len(), 1);
    let second = wallet.next_address()?;
    let listed = wallet.addresses()?;
    assert_eq!(listed.iter().map(|entry| entry.position.index).collect::<Vec<_>>(), [0, 1]);
    assert_eq!(
        listed.iter().map(|entry| entry.address.as_str()).collect::<Vec<_>>(),
        [first.as_str(), second.as_str()]
    );
    assert!(std::fs::read_to_string(&log)?.ends_with('\n'));

    std::fs::write(&log, format!("{whole}nonsense\n"))?;
    assert!(matches!(wallet.next_address(), Err(Error::Wallet(why)) if why.contains("testnet4.locks")));
    Ok(())
}

#[cfg(unix)]
#[test]
fn the_wallet_s_files_are_their_owner_s_only() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let folder = tempfile::tempdir()?;
    std::fs::set_permissions(folder.path(), std::fs::Permissions::from_mode(0o755))?;
    let wallet = Wallet::create_with_passphrase(folder.path(), Network::Testnet4, "a passphrase")?;
    wallet.next_address()?;
    for file in ["phrase", "passphrase", "fingerprint", "held", "testnet4.locks"] {
        let mode = std::fs::metadata(folder.path().join(file))?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{file}");
    }
    Ok(())
}

#[test]
fn a_wallet_hands_out_and_spends_a_lock_with_tags() -> TestResult {
    let folder = tempfile::tempdir()?;
    let net = Network::Testnet4;
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let wallet = Wallet::restore(folder.path(), net, phrase, "", 0)?;
    let pins = wallet.next_address()?;
    let tags = wallet.next_tags_address()?;
    assert_ne!(pins, tags);

    let issued = wallet.addresses()?;
    let [first, second] = issued.as_slice() else { return Err("two addresses".into()) };
    assert_eq!((first.position.index, second.position.index), (0, 1));
    assert_eq!(wallet.layout_of(first)?, pqsb::LockLayout::level_80());
    assert_eq!(wallet.layout_of(second)?, pqsb::LockLayout::tags_level_80());
    let custom = wallet.reserve_address(0, false, None, &layout(59))?;
    assert!(matches!(wallet.layout_of(&custom), Err(Error::Wallet(_))));
    // Naming the tags lock's index again gives its address, and the lock with pins there is refused.
    assert_eq!(wallet.reserve_address(0, false, Some(1), &pqsb::LockLayout::tags_level_80())?.address, tags);
    assert!(matches!(wallet.reserve_address(0, false, Some(1), &pqsb::LockLayout::level_80()), Err(Error::Wallet(_))));

    // `spend` finds the kind from the address: the real level-80 lock with tags, seconds of search.
    let script = tags.parse::<Address<_>>()?.require_network(net)?.script_pubkey();
    let funding = spending(vec![input(7)], vec![TxOut { value: Amount::from_sat(COIN), script_pubkey: script }]);
    let to = Address::from_script(&output(COIN, 3).script_pubkey, net)?.to_string();
    let signed = wallet.spend(&funding, 0, &to, Amount::from_sat(2_400), &SearchControl::new())?;
    let secrets = wallet.lock_secrets(second.position, &pqsb::LockLayout::tags_level_80())?;
    assert!(core_accepts(&secrets, &signed, 0, COIN));
    let most = wallet.max_spend_vsize(&to, &pqsb::LockLayout::tags_level_80())?;
    assert!(signed.vsize() as u64 <= most && most <= 1_185, "{} vB of at most {most}", signed.vsize());
    Ok(())
}
