//! Synthetic Monero transactions and header chains, for tests and demos.
//!
//! The transactions have well-formed prefixes and RingCT bases, so wallets and
//! the bridge's checks read them as they would read real ones, but their
//! prunable part (ring signatures, range proofs) does not exist: its hash is
//! random. The chains skip proof of work. Never use these as real evidence.

use alloc::{collections::BTreeMap, vec, vec::Vec};

use curve25519_dalek::{EdwardsPoint, Scalar};
use monero_oxide::{
    block::BlockHeader,
    ed25519::CompressedPoint,
    ringct::{EncryptedAmount, PrunedRctProofs, RctBase, RctType},
    transaction::{Input, Output, Pruned, Timelock, Transaction, TransactionPrefix},
};
use rand_core::{CryptoRng, RngCore};

use crate::{
    block::InclusionProof,
    chain::{seed_height, CheckpointEntry, HeaderChain, PowVerifier},
    key_image::{key_image, one_time_secret, KeyImageProof},
    keys::Address,
    merkle,
    payment::{commit, OutputProof, OutputSecrets},
    tx::TxEvidence,
    util::{keccak256, write_varint},
    Hash,
};

fn random_scalar(rng: &mut (impl RngCore + CryptoRng)) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// A wallet holding a standard address's secret keys.
#[derive(Clone, Debug)]
pub struct SimWallet {
    /// The spend secret `b`.
    pub spend_secret: Scalar,
    /// The view secret `a`.
    pub view_secret: Scalar,
}

impl SimWallet {
    /// A fresh wallet.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        SimWallet { spend_secret: random_scalar(rng), view_secret: random_scalar(rng) }
    }

    /// The wallet's standard address.
    pub fn address(&self) -> Address {
        Address::standard(
            EdwardsPoint::mul_base(&self.spend_secret).compress().to_bytes(),
            EdwardsPoint::mul_base(&self.view_secret).compress().to_bytes(),
        )
    }

    /// The one-time secret key of output `index` of `tx`, received at the standard address.
    pub fn output_secret(&self, tx: &SimTx, index: u32) -> Scalar {
        let r = &tx.tx_pubkeys[index as usize];
        let r = crate::keys::decode_point(r).expect("valid tx public key");
        one_time_secret(&self.view_secret, &self.spend_secret, &r, index)
    }

    /// A message signature with the spend key, as the wallet RPC's `sign` makes.
    pub fn sign(&self, message: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> crate::message::MessageSignature {
        crate::message::MessageSignature::sign(&self.address(), &self.spend_secret, message, rng)
    }

    /// The key image and its proof for output `index` of `tx`.
    pub fn key_image_proof(
        &self,
        tx: &SimTx,
        index: u32,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> (Hash, KeyImageProof) {
        let (_, ki, proof) = KeyImageProof::prove(&self.output_secret(tx, index), rng);
        (ki, proof)
    }
}

/// A random valid key image, for an input whose real output is irrelevant.
pub fn random_key_image(rng: &mut (impl RngCore + CryptoRng)) -> Hash {
    key_image(&random_scalar(rng))
}

/// A synthetic transaction and the secrets behind it.
#[derive(Clone, Debug)]
pub struct SimTx {
    /// The evidence to submit.
    pub evidence: TxEvidence,
    /// The transaction hash.
    pub hash: Hash,
    /// For each output, the transaction secret key used to form it.
    pub secrets: Vec<Hash>,
    /// For each output, the transaction public key a wallet derives it with.
    pub tx_pubkeys: Vec<Hash>,
    /// The one-time output keys.
    pub one_time_keys: Vec<Hash>,
    /// The address each output pays.
    pub payees: Vec<Address>,
    /// The transaction key as `get_tx_key` returns it: the main secret key,
    /// then the additional keys if any.
    pub tx_key: Vec<u8>,
}

impl SimTx {
    /// The payment proof for output `index`, made for `message`.
    pub fn prove_output(&self, index: u32, message: &Hash, rng: &mut (impl RngCore + CryptoRng)) -> OutputProof {
        let tx = self.evidence.parse().expect("valid synthetic tx");
        let r = Scalar::from_canonical_bytes(self.secrets[index as usize]).expect("canonical");
        OutputProof::prove(&tx, index, &r, &self.payees[index as usize], message, rng).expect("own output")
    }
}

impl SimTx {
    /// The recipient's payment proof for output `index`, made with the view
    /// secret of `wallet`, which it pays.
    pub fn prove_received(
        &self,
        index: u32,
        wallet: &SimWallet,
        message: &Hash,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> OutputProof {
        let tx = self.evidence.parse().expect("valid synthetic tx");
        OutputProof::prove_received(&tx, index, &wallet.view_secret, &wallet.address(), message, rng)
            .expect("own output")
    }
}

/// Builds a [`SimTx`].
#[derive(Clone, Debug, Default)]
pub struct SimTxBuilder {
    key_images: Vec<Hash>,
    payments: Vec<(Address, u64)>,
    /// Outputs that are change, with the sending wallet's view secret.
    change: Vec<(usize, Scalar)>,
    fee: u64,
    unlock_time: u64,
    additional_keys: bool,
    subaddress_main_key: bool,
    omit_main_key: bool,
    corrupt_amount: Option<u32>,
    corrupt_view_tag: Option<u32>,
}

impl SimTxBuilder {
    /// An empty transaction with a fee of 30_000_000 piconero.
    pub fn new() -> Self {
        SimTxBuilder { fee: 30_000_000, ..Default::default() }
    }
    /// Spend an output with this key image.
    pub fn spend(mut self, key_image: Hash) -> Self {
        self.key_images.push(key_image);
        self
    }
    /// Add an output paying `amount` to `to`.
    pub fn pay(mut self, to: Address, amount: u64) -> Self {
        self.payments.push((to, amount));
        self
    }
    /// Set the fee.
    pub fn fee(mut self, fee: u64) -> Self {
        self.fee = fee;
        self
    }
    /// Set an `unlock_time` (as a block height).
    pub fn unlock_time(mut self, height: u64) -> Self {
        self.unlock_time = height;
        self
    }
    /// Use one additional transaction key per output (forced when paying a subaddress).
    pub fn additional_keys(mut self) -> Self {
        self.additional_keys = true;
        self
    }
    /// Send `amount` back to `wallet`'s standard address as change, derived as
    /// wallet2 derives change: with the sender's own view key and the
    /// transaction public key (`aR`), so it is scannable whatever `R` is.
    pub fn change(mut self, wallet: &SimWallet, amount: u64) -> Self {
        self.change.push((self.payments.len(), wallet.view_secret));
        self.payments.push((wallet.address(), amount));
        self
    }
    /// Pay a single subaddress the way wallet2 does: the main key is `rD` for
    /// the subaddress's spend key `D`, with no additional keys. Outputs to
    /// other addresses are then unscannable, as in wallet2.
    pub fn subaddress_main_key(mut self) -> Self {
        self.subaddress_main_key = true;
        self
    }
    /// Leave the main transaction key (tag 0x01) out of `extra`.
    pub fn omit_main_key(mut self) -> Self {
        self.omit_main_key = true;
        self
    }
    /// Encrypt a wrong amount for output `index`, so it no longer opens its commitment.
    pub fn corrupt_amount(mut self, index: u32) -> Self {
        self.corrupt_amount = Some(index);
        self
    }
    /// Write a wrong view tag for output `index`.
    pub fn corrupt_view_tag(mut self, index: u32) -> Self {
        self.corrupt_view_tag = Some(index);
        self
    }

    /// Build the transaction. Panics without inputs or outputs.
    pub fn build(self, rng: &mut (impl RngCore + CryptoRng)) -> SimTx {
        assert!(!self.key_images.is_empty() && !self.payments.is_empty());
        let additional =
            self.additional_keys || (!self.subaddress_main_key && self.payments.iter().any(|(a, _)| a.subaddress));
        let main_secret = random_scalar(rng);
        let main_base = match self.payments.iter().find(|(a, _)| a.subaddress && self.subaddress_main_key) {
            Some((a, _)) => a.decode().expect("valid address").0,
            None => curve25519_dalek::constants::ED25519_BASEPOINT_POINT,
        };
        let main_pubkey = (main_secret * main_base).compress().to_bytes();

        let mut secrets = Vec::new();
        let mut tx_pubkeys = Vec::new();
        let mut additional_pubkeys = Vec::new();
        let mut outputs = Vec::new();
        let mut encrypted_amounts = Vec::new();
        let mut commitments = Vec::new();
        let mut one_time_keys = Vec::new();
        let mut additional_secrets = Vec::new();
        for (i, (to, amount)) in self.payments.iter().enumerate() {
            let i = i as u32;
            let (spend, view) = to.decode().expect("valid address");
            let (r, pubkey) = if additional {
                let r = random_scalar(rng);
                let pubkey = if to.subaddress { r * spend } else { EdwardsPoint::mul_base(&r) };
                let pubkey = pubkey.compress().to_bytes();
                additional_pubkeys.push(pubkey);
                additional_secrets.push(r);
                (r, pubkey)
            } else {
                (main_secret, main_pubkey)
            };
            let derivation = match self.change.iter().find(|(c, _)| *c == i as usize) {
                Some((_, a)) => a * crate::keys::decode_point(&pubkey).expect("valid key"),
                None => r * view,
            };
            let secrets_i = OutputSecrets::derive(&derivation.mul_by_cofactor(), i);
            let key = (EdwardsPoint::mul_base(&secrets_i.shared) + spend).compress().to_bytes();
            let pad = secrets_i.amount_pad();
            let shown = if self.corrupt_amount == Some(i) { amount + 1 } else { *amount };
            let mut enc = shown.to_le_bytes();
            for j in 0..8 {
                enc[j] ^= pad[j];
            }
            let view_tag = secrets_i.view_tag ^ u8::from(self.corrupt_view_tag == Some(i));
            outputs.push(Output { amount: None, key: CompressedPoint::from(key), view_tag: Some(view_tag) });
            encrypted_amounts.push(EncryptedAmount::Compact { amount: enc });
            commitments
                .push(CompressedPoint::from(commit(&secrets_i.commitment_mask(), *amount).compress().to_bytes()));
            one_time_keys.push(key);
            secrets.push(r.to_bytes());
            tx_pubkeys.push(pubkey);
        }

        let mut extra = Vec::new();
        if !self.omit_main_key {
            extra.push(1u8);
            extra.extend_from_slice(&main_pubkey);
        }
        if additional {
            extra.push(4);
            write_varint(additional_pubkeys.len() as u64, &mut extra);
            for k in &additional_pubkeys {
                extra.extend_from_slice(k);
            }
        }
        let inputs = self
            .key_images
            .iter()
            .map(|ki| Input::ToKey { amount: None, key_offsets: vec![1; 16], key_image: CompressedPoint::from(*ki) })
            .collect();
        let tx: Transaction<Pruned> = Transaction::V2 {
            prefix: TransactionPrefix {
                additional_timelock: if self.unlock_time == 0 {
                    Timelock::None
                } else {
                    Timelock::Block(self.unlock_time as usize)
                },
                inputs,
                outputs,
                extra,
            },
            proofs: Some(PrunedRctProofs {
                rct_type: RctType::ClsagBulletproofPlus,
                base: RctBase { fee: self.fee, pseudo_outs: vec![], encrypted_amounts, commitments },
            }),
        };
        let mut prunable_hash = [0u8; 32];
        rng.fill_bytes(&mut prunable_hash);
        let evidence = TxEvidence { pruned_tx: tx.serialize(), prunable_hash };
        let hash = tx.hash_with_prunable_hash(prunable_hash).expect("version 2");
        let mut tx_key = main_secret.to_bytes().to_vec();
        for r in &additional_secrets {
            tx_key.extend_from_slice(r.as_bytes());
        }
        let payees = self.payments.iter().map(|(a, _)| *a).collect();
        SimTx { evidence, hash, secrets, tx_pubkeys, one_time_keys, payees, tx_key }
    }
}

/// A [`PowVerifier`] that accepts everything. For synthetic chains only.
pub struct UncheckedPow;

impl PowVerifier for UncheckedPow {
    fn verify(&self, _: &Hash, _: &[u8], _: u128) -> bool {
        true
    }
}

/// A synthetic chain: a [`HeaderChain`] plus the blocks mined on it.
pub struct SimChain {
    /// The light client tracking the chain.
    pub chain: HeaderChain,
    blocks: BTreeMap<Hash, (Vec<u8>, Vec<Hash>)>,
    tx_blocks: BTreeMap<Hash, Hash>,
    nonce: u32,
}

impl Default for SimChain {
    fn default() -> Self {
        Self::new()
    }
}

/// Seconds between synthetic blocks.
pub const SIM_BLOCK_TIME: u64 = 120;

impl SimChain {
    /// The hash [`SimChain::new`] gives its checkpoint block at `height` (and
    /// seed blocks below it).
    pub fn checkpoint_hash(height: u64) -> Hash {
        keccak256(height.to_le_bytes())
    }

    /// A chain checkpointed at height 3,000,000 with 735 blocks of difficulty
    /// 1000, with the default fork bound.
    pub fn new() -> Self {
        Self::with_max_fork_depth(crate::chain::DEFAULT_MAX_FORK_DEPTH)
    }

    /// [`SimChain::new`] under another attestation id, as a second source of
    /// chain state would be.
    pub fn with_attestation(mut self, attestation: Hash) -> Self {
        self.chain = self.chain.with_attestation(attestation);
        self
    }

    /// [`SimChain::new`] following `network`.
    pub fn on_network(network: crate::keys::Network) -> Self {
        Self::build(network, crate::chain::DEFAULT_MAX_FORK_DEPTH)
    }

    /// [`SimChain::new`] whose forks may start up to `max_fork_depth` blocks deep.
    pub fn with_max_fork_depth(max_fork_depth: u64) -> Self {
        Self::build(crate::keys::Network::Mainnet, max_fork_depth)
    }

    fn build(network: crate::keys::Network, max_fork_depth: u64) -> Self {
        let base = 3_000_000u64;
        let n = crate::difficulty::DIFFICULTY_BLOCKS_COUNT as u64;
        let checkpoint: Vec<CheckpointEntry> = (0..n)
            .map(|i| CheckpointEntry {
                height: base + i,
                hash: keccak256((base + i).to_le_bytes()),
                timestamp: 1_700_000_000 + i * SIM_BLOCK_TIME,
                cumulative_difficulty: u128::from(i + 1) * 1000,
            })
            .collect();
        let seeds: Vec<(u64, Hash)> = (base..base + 100_000)
            .map(seed_height)
            .filter(|&h| h < base)
            .map(|h| (h, keccak256(h.to_le_bytes())))
            .collect();
        let chain =
            HeaderChain::from_checkpoint_on(network, &checkpoint, &seeds, max_fork_depth).expect("valid checkpoint");
        SimChain { chain, blocks: BTreeMap::new(), tx_blocks: BTreeMap::new(), nonce: 0 }
    }

    /// Mine a block with `txs` on the main chain's tip.
    pub fn mine(&mut self, txs: &[Hash]) -> Hash {
        let tip = self.chain.tip().hash;
        self.mine_on(tip, txs)
    }

    /// Mine `n` empty blocks on the tip.
    pub fn mine_empty(&mut self, n: u64) {
        for _ in 0..n {
            self.mine(&[]);
        }
    }

    /// Mine a block with `txs` on `parent`, which may be off the main chain.
    pub fn mine_on(&mut self, parent: Hash, txs: &[Hash]) -> Hash {
        self.mine_with(parent, SIM_BLOCK_TIME, txs, &UncheckedPow).expect("valid synthetic header")
    }

    /// Mine a block with `txs` on `parent`, `seconds` after it, checked by `pow`.
    pub fn mine_with(
        &mut self,
        parent: Hash,
        seconds: u64,
        txs: &[Hash],
        pow: &impl PowVerifier,
    ) -> Result<Hash, crate::Error> {
        let parent = *self.chain.get(&parent).expect("known parent");
        self.nonce += 1;
        let header = BlockHeader {
            hardfork_version: 16,
            hardfork_signal: 16,
            timestamp: parent.timestamp + seconds,
            previous: parent.hash,
            nonce: self.nonce,
        }
        .serialize();
        let mut leaves = vec![keccak256([&parent.hash[..], &self.nonce.to_le_bytes()].concat())];
        leaves.extend_from_slice(txs);
        let root = merkle::root(&leaves).expect("not empty");
        let hash = self.chain.submit_header(&header, &root, leaves.len() as u64, pow)?;
        for tx in txs {
            self.tx_blocks.insert(*tx, hash);
        }
        self.blocks.insert(hash, (header, leaves));
        Ok(hash)
    }

    /// What submits the block `hash` mined here: its header, transaction
    /// root and transaction count.
    pub fn submission(&self, hash: &Hash) -> (Vec<u8>, Hash, u64) {
        let (header, leaves) = &self.blocks[hash];
        (header.clone(), merkle::root(leaves).expect("not empty"), leaves.len() as u64)
    }

    /// The inclusion proof for `tx_hash` in the block it was last mined in.
    pub fn prove(&self, tx_hash: &Hash) -> InclusionProof {
        self.prove_in(&self.tx_blocks[tx_hash], tx_hash)
    }

    /// The inclusion proof for `tx_hash` in `block`.
    pub fn prove_in(&self, block: &Hash, tx_hash: &Hash) -> InclusionProof {
        let (header, leaves) = &self.blocks[block];
        InclusionProof::from_leaves(header.clone(), leaves, tx_hash).expect("tx in block")
    }
}
