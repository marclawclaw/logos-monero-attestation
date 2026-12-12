//! The step machine against the reference C++ library (`randomx-rs`): random
//! keys and inputs, and mainnet blocks.

use monero_lightclient::{block::hash_block, difficulty::check_pow, merkle};
use monero_oxide::block::Block;
use monero_randomx::{cache, hash};
use rand::{rngs::StdRng, Rng, SeedableRng};
use randomx_rs::{RandomXCache, RandomXFlag, RandomXVM};
use serde_json::Value;

fn reference_vm(key: &[u8]) -> RandomXVM {
    let flags = RandomXFlag::get_recommended_flags();
    RandomXVM::new(flags, Some(RandomXCache::new(flags, key).unwrap()), None).unwrap()
}

#[test]
fn random_keys_and_inputs_match_the_reference() {
    let mut rng = StdRng::seed_from_u64(0x7a786d72);
    // A Monero-sized key and the longest key the machine takes. (randomx-rs
    // refuses empty inputs.)
    for key_len in [32, 60] {
        let key: Vec<u8> = (0..key_len).map(|_| rng.gen()).collect();
        let (ours, _) = cache(&key).unwrap();
        let theirs = reference_vm(&key);
        for input_len in [1, 76, 200, rng.gen_range(1..400)] {
            let input: Vec<u8> = (0..input_len).map(|_| rng.gen()).collect();
            assert_eq!(
                hash(&ours, &input).0.to_vec(),
                theirs.calculate_hash(&input).unwrap(),
                "key {key_len}, input {input_len}"
            );
        }
    }
}

#[test]
fn mainnet_blocks_match_the_reference_and_meet_their_difficulty() {
    // The fixture of monero-lightclient's mainnet tests (see tools/fetch_fixtures.py).
    let f: Value =
        serde_json::from_str(include_str!("../../monero-lightclient/tests/fixtures/mainnet-3800000.json")).unwrap();
    let blocks = f["blocks"].as_array().unwrap();
    let seed = hex::decode(blocks[0]["seed_hash"].as_str().unwrap()).unwrap();
    let (ours, _) = cache(&seed).unwrap();
    let theirs = reference_vm(&seed);
    for b in blocks {
        assert_eq!(hex::decode(b["seed_hash"].as_str().unwrap()).unwrap(), seed, "one seed epoch");
        let blob = hex::decode(b["blob"].as_str().unwrap()).unwrap();
        let block = Block::read(&mut blob.as_slice()).unwrap();
        let mut leaves = vec![block.miner_transaction().hash()];
        leaves.extend_from_slice(&block.transactions);
        let pow_blob = hash_block(&block.header.serialize(), &merkle::root(&leaves).unwrap(), leaves.len() as u64)
            .unwrap()
            .pow_blob;
        let (r, _) = hash(&ours, &pow_blob);
        assert_eq!(r.to_vec(), theirs.calculate_hash(&pow_blob).unwrap(), "height {}", b["height"]);
        let height = b["height"].as_u64().unwrap();
        let header = f["headers"].as_array().unwrap().iter().find(|h| h["height"].as_u64() == Some(height)).unwrap();
        let difficulty = u128::from(header["difficulty"].as_u64().unwrap());
        assert!(check_pow(&r, difficulty), "height {height}");
        // The fixture's block hash binds the blob.
        assert_eq!(hex::encode(block.hash()), b["hash"].as_str().unwrap());
    }
}
