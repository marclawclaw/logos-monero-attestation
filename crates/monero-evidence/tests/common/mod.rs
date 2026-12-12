#![allow(dead_code)]

use curve25519_dalek::EdwardsPoint;
use monero_evidence::sim::{SimTx, SimWallet};
use monero_oxide::{
    block::{Block, BlockHeader},
    transaction::{Input, NotPruned, Pruned, Timelock, Transaction, TransactionPrefix},
};
use monero_wallet::{interface::ScannableBlock, Scanner, ViewPair, WalletOutput};
use zeroize::Zeroizing;

pub fn rng() -> rand::rngs::StdRng {
    use rand::SeedableRng;
    rand::rngs::StdRng::seed_from_u64(7)
}

/// Scan `tx` with monero-wallet's scanner, as `wallet`'s view key would.
pub fn wallet_scan(wallet: &SimWallet, tx: &SimTx, subaddresses: &[(u32, u32)]) -> Vec<WalletOutput> {
    let pruned = Transaction::<Pruned>::read(&mut tx.evidence.pruned_tx.as_slice()).unwrap();
    let miner: Transaction<NotPruned> = Transaction::V2 {
        prefix: TransactionPrefix {
            additional_timelock: Timelock::None,
            inputs: vec![Input::Gen(1)],
            outputs: vec![],
            extra: vec![],
        },
        proofs: None,
    };
    let header = BlockHeader { hardfork_version: 16, hardfork_signal: 16, timestamp: 0, previous: [0; 32], nonce: 0 };
    let block = Block::new(header, miner, vec![tx.hash]).unwrap();
    let pair = ViewPair::new(
        monero_oxide::ed25519::Point::from(EdwardsPoint::mul_base(&wallet.spend_secret)),
        Zeroizing::new(monero_oxide::ed25519::Scalar::from(wallet.view_secret)),
    )
    .unwrap();
    let mut scanner = Scanner::new(pair);
    for &(a, i) in subaddresses {
        scanner.register_subaddress(monero_wallet::address::SubaddressIndex::new(a, i).unwrap());
    }
    scanner
        .scan(ScannableBlock { block, transactions: vec![pruned], output_index_for_first_ringct_output: Some(0) })
        .unwrap()
        .ignore_additional_timelock()
}

pub fn subaddress(wallet: &SimWallet, account: u32, index: u32) -> monero_evidence::keys::Address {
    let pair = ViewPair::new(
        monero_oxide::ed25519::Point::from(EdwardsPoint::mul_base(&wallet.spend_secret)),
        Zeroizing::new(monero_oxide::ed25519::Scalar::from(wallet.view_secret)),
    )
    .unwrap();
    let a = pair.subaddress(
        monero_wallet::address::Network::Mainnet,
        monero_wallet::address::SubaddressIndex::new(account, index).unwrap(),
    );
    monero_evidence::keys::Address {
        spend: a.spend().compress().to_bytes(),
        view: a.view().compress().to_bytes(),
        subaddress: true,
    }
}
