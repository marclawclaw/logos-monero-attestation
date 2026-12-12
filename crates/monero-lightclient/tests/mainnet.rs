//! Checks against real mainnet data (see tools/fetch_fixtures.py).

use std::cell::Cell;

use monero_lightclient::{
    block::InclusionProof,
    chain::{seed_height, ChainView, CheckpointEntry, HeaderChain, PowVerifier},
    merkle,
    tx::{parse_extra_keys, TxEvidence},
    Error, Hash,
};
use monero_oxide::{block::Block, transaction::Transaction};
use serde_json::Value;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/mainnet-3800000.json")).unwrap()
}

fn h32(v: &Value) -> Hash {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn blocks(f: &Value) -> Vec<(u64, Block, Value)> {
    f["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| {
            let blob = hex::decode(b["blob"].as_str().unwrap()).unwrap();
            (b["height"].as_u64().unwrap(), Block::read(&mut blob.as_slice()).unwrap(), b.clone())
        })
        .collect()
}

#[test]
fn transactions_hash_to_their_ids() {
    let f = fixture();
    for t in f["transactions"].as_array().unwrap() {
        let full = hex::decode(t["hex"].as_str().unwrap()).unwrap();
        let ev = TxEvidence::from_full_tx(&full).unwrap();
        assert!(ev.pruned_tx.len() < full.len() / 2);
        let tx = ev.parse().unwrap();
        assert_eq!(tx.hash, h32(&t["hash"]));
        // The extra parser reads the keys the way monero-wallet does.
        let parsed = Transaction::<monero_oxide::transaction::NotPruned>::read(&mut full.as_slice()).unwrap();
        let extra = &parsed.prefix().extra;
        let theirs = monero_wallet::extra::Extra::read(&mut extra.as_slice()).unwrap().keys().unwrap();
        let ours = parse_extra_keys(extra);
        assert_eq!(ours.0, theirs.0.iter().map(|p| p.compress().to_bytes()).collect::<Vec<_>>());
        assert_eq!(ours.1, theirs.1.map(|v| v.iter().map(|p| p.compress().to_bytes()).collect::<Vec<_>>()));
        // Changing the prunable hash changes the id, so the proof data is bound.
        let mut other = ev.clone();
        other.prunable_hash[0] ^= 1;
        assert_ne!(other.parse().unwrap().hash, tx.hash);
    }
}

#[test]
fn inclusion_proofs_recompute_block_hashes() {
    let f = fixture();
    for (_, block, b) in blocks(&f) {
        assert_eq!(block.hash(), h32(&b["hash"]));
        for (i, tx) in block.transactions.iter().enumerate().step_by(7) {
            let proof = InclusionProof::from_block(&block, tx).unwrap();
            assert_eq!(proof.tx_index, i as u64 + 1);
            assert_eq!(proof.block(tx).unwrap().hash, block.hash());
            let mut wrong = proof.clone();
            wrong.tx_count += 1;
            assert_ne!(wrong.block(tx).map(|b| b.hash), Ok(block.hash()));
        }
    }
}

/// Accepts any PoW but records the difficulty the chain asked for.
struct Recording(Cell<u128>);
impl PowVerifier for Recording {
    fn verify(&self, _: &Hash, _: &[u8], difficulty: u128) -> bool {
        self.0.set(difficulty);
        true
    }
}

fn checkpointed_chain(f: &Value) -> (HeaderChain, Vec<(u64, Block, Value)>) {
    let bs = blocks(f);
    let first = bs[0].0;
    let checkpoint: Vec<CheckpointEntry> = f["headers"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|h| h["height"].as_u64().unwrap() < first)
        .map(|h| CheckpointEntry {
            height: h["height"].as_u64().unwrap(),
            hash: h32(&h["hash"]),
            timestamp: h["timestamp"].as_u64().unwrap(),
            cumulative_difficulty: h["cumulative_difficulty"]
                .as_u64()
                .map(u128::from)
                .unwrap_or_else(|| h["cumulative_difficulty"].as_f64().unwrap() as u128),
        })
        .collect();
    let seeds: Vec<(u64, Hash)> =
        bs.iter().map(|(_, _, b)| (b["seed_height"].as_u64().unwrap(), h32(&b["seed_hash"]))).collect();
    (HeaderChain::from_checkpoint(&checkpoint, &seeds).unwrap(), bs)
}

fn header_parts(block: &Block) -> (Vec<u8>, Hash, u64) {
    let mut leaves = vec![block.miner_transaction().hash()];
    leaves.extend_from_slice(&block.transactions);
    (block.header.serialize(), merkle::root(&leaves).unwrap(), leaves.len() as u64)
}

fn header_number(f: &Value, height: u64, key: &str) -> u128 {
    let h = f["headers"].as_array().unwrap().iter().find(|h| h["height"].as_u64() == Some(height)).unwrap();
    // serde_json keeps large integers as u64 where they fit; the fixture values do.
    u128::from(h[key].as_u64().expect("fits u64"))
}

#[test]
fn light_client_recomputes_difficulty_and_places_transactions() {
    let f = fixture();
    let (mut chain, bs) = checkpointed_chain(&f);
    for (height, block, b) in &bs {
        assert!(seed_height(*height) == b["seed_height"].as_u64().unwrap());
        let (header, root, count) = header_parts(block);
        let pow = Recording(Cell::new(0));
        let hash = chain.submit_header(&header, &root, count, &pow).unwrap();
        assert_eq!(hash, h32(&b["hash"]));
        assert_eq!(pow.0.get(), header_number(&f, *height, "difficulty"));
        assert_eq!(
            chain.get(&hash).unwrap().cumulative_difficulty,
            header_number(&f, *height, "cumulative_difficulty")
        );
    }
    let (h0, b0, _) = &bs[0];
    let tx = b0.transactions[3];
    let at = chain.verify_inclusion(&tx, &InclusionProof::from_block(b0, &tx).unwrap()).unwrap();
    assert_eq!((at.height, at.confirmations), (*h0, 2));
}

#[test]
fn light_client_rejects_bad_pow_and_orphans() {
    struct Reject;
    impl PowVerifier for Reject {
        fn verify(&self, _: &Hash, _: &[u8], _: u128) -> bool {
            false
        }
    }
    let f = fixture();
    let (mut chain, bs) = checkpointed_chain(&f);
    let (header, root, count) = header_parts(&bs[0].1);
    assert_eq!(chain.submit_header(&header, &root, count, &Reject), Err(Error::BadProofOfWork));
    // Block H+1 before H: parent unknown.
    let (header, root, count) = header_parts(&bs[1].1);
    assert_eq!(chain.submit_header(&header, &root, count, &Recording(Cell::new(0))), Err(Error::UnknownParent));
}

#[cfg(feature = "randomx")]
#[test]
fn randomx_proof_of_work_is_valid() {
    use monero_lightclient::{difficulty::check_pow, randomx::RandomX};
    let f = fixture();
    let (mut chain, bs) = checkpointed_chain(&f);
    let rx = RandomX::new();
    for (height, block, b) in &bs {
        let (header, root, count) = header_parts(block);
        chain.submit_header(&header, &root, count, &rx).unwrap();
        // A different nonce does not meet the difficulty.
        let mut tweaked = block.header.clone();
        tweaked.nonce ^= 1;
        let blob = monero_lightclient::block::hash_block(&tweaked.serialize(), &root, count).unwrap().pow_blob;
        let pow = rx.hash(&h32(&b["seed_hash"]), &blob).unwrap();
        assert!(!check_pow(&pow, header_number(&f, *height, "difficulty")));
    }
}
