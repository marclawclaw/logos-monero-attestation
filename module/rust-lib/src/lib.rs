//! `monero_attestation_module`: Monero on LEZ, as a Logos core module.
//!
//! A state attestation program is a Monero light client on LEZ: anyone
//! submits block headers to it, and other programs read from it which blocks
//! are on Monero's main chain. The zXMR bridge reads one, and so could any
//! program that takes XMR (a token sale, say: `docs/xmr-sale.md`). This
//! module does the generic work around such a program, for any of them:
//!
//! * from the node ([`Node`], the `monero_node_module`): blocks, the
//!   inclusion evidence of a transaction (its pruned form, its block and its
//!   Merkle path, [`Evidence`]), and a checkpoint to start an attestation;
//! * to and from LEZ ([`Lez`], the `lez_core` module): relaying headers to an
//!   attestation ([`MoneroAttestation::relay`]), reading its root (tip,
//!   published config, stall history: [`MoneroAttestation::head`]), and
//!   checking where it places a transaction and how deep
//!   ([`MoneroAttestation::place`]);
//! * a relayer's standing on a fraud-proof attestation: its stake, the
//!   header claims it made and those that finalized, and the account it
//!   says it relays for ([`MoneroAttestation::relayer`]), which the
//!   configured account sets for itself ([`MoneroAttestation::set_acts_for`]).
//!
//! It knows nothing of any program that reads the attestation. A program's
//! own client (`zxmr_module` for the bridge) asks it for evidence and builds
//! its proofs on top: payment proofs, key images and whatever its program
//! checks.
//!
//! [`MoneroAttestation`] holds the node, LEZ and the [`Config`]. It is pure:
//! the Logos glue (behind the default `logos_module` feature) implements the
//! traits with the generated module clients, and the tests implement them
//! with a regtest node and an attestation program held in memory.
//!
//! On a `FraudProof` attestation it relays on a stake, watches every pending
//! claim and plays the disputes a person starts ([`duties`]).
//!
//! Before it sends anything to the configured attestation it checks that
//! the program deployed there is the reviewed build this module ships with,
//! and immutable ([`program_check`]): it refuses to send otherwise.

use std::collections::BTreeSet;

use borsh::{BorshDeserialize, BorshSerialize};
use monero_attestation_types::{
    claim_key, claims_at_key, dry_run, main_key, pending_key, record_account, stake_key, AttestationMessage, ClaimId,
    ClaimState, PendingBlock, PowMode, Work, WorkClaim,
};
pub use monero_attestation_types::{state_account, AccountId, AttestationHead, Checkpoint, Stake, StakeStatus};
pub use monero_lightclient::{
    block::InclusionProof,
    chain::{ChainView, Inclusion},
    keys::Network,
    tx::TxEvidence,
    Hash,
};
use monero_lightclient::{
    chain::{seed_height, CheckpointEntry},
    difficulty::DIFFICULTY_BLOCKS_COUNT,
    merkle,
};
use monero_lightclient::{
    chain::{tags as chain_tags, HeaderEntry},
    store::{StoredKey, Table},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod duties;
pub mod gate;
pub mod guard;
pub mod inclusion;
pub mod jobs;
pub mod program_check;
pub mod relaying;
pub mod view;

#[cfg(feature = "logos_module")]
mod glue;

/// Errors cross the module boundary as text.
pub type Result<T> = std::result::Result<T, String>;

/// A monerod, through `monero_node_module`'s escape hatches.
pub trait Node {
    /// A `/json_rpc` method; returns its `result`.
    fn json_rpc(&self, method: &str, params: Value) -> Result<Value>;
    /// Another endpoint (`/get_transactions`, say); returns the reply.
    fn endpoint(&self, path: &str, body: Value) -> Result<Value>;

    /// The node's height: its number of blocks.
    fn count(&self) -> Result<u64> {
        u64_field(&self.json_rpc("get_block_count", serde_json::json!({}))?, "count")
    }

    /// The block at `height` on the node's main chain.
    fn block(&self, height: u64) -> Result<Block> {
        let r = self.json_rpc("get_block", serde_json::json!({ "height": height }))?;
        let blob = hex::decode(str_field(&r, "blob")?).map_err(|e| e.to_string())?;
        let block = monero_oxide::block::Block::read(&mut blob.as_slice()).map_err(|e| e.to_string())?;
        let mut tx_hashes = vec![block.miner_transaction().hash()];
        tx_hashes.extend_from_slice(&block.transactions);
        let hash = block.hash();
        if let Some(h) = r["block_header"]["hash"].as_str() {
            if crate::hash(h)? != hash {
                return Err(format!("the node's block {height} does not hash to its header's hash"));
            }
        }
        Ok(Block { height, hash, header: block.header.serialize(), tx_hashes })
    }

    /// The hash of the block at `height` on the node's main chain.
    fn hash_at(&self, height: u64) -> Result<Hash> {
        let r = self.json_rpc("get_block_header_by_height", serde_json::json!({ "height": height }))?;
        hash(str_field(&r["block_header"], "hash")?)
    }
}

/// LEZ, through the `lez_core` module.
pub trait Lez {
    /// Send a public transaction: `message` delivered to the actor at
    /// `accounts[root]`, each account acting under the program in
    /// `actor_programs` at the same index.
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value>;
    /// A public account as `get_account_public` returns it:
    /// `{ nonce, actor_states: [{ program, data }] }`, hex. `Ok(Value::Null)`
    /// when lez_core answers nothing, which it does for a missing account and
    /// for a failed read alike (no wallet open, any wallet error): a reader
    /// that must tell them apart treats `Null` as unread.
    fn account(&self, id: &str) -> Result<Value>;
    /// Whether LEZ's wallet is open (and holds an account): `Some(false)` is
    /// what a read answering nothing means, when it was a closed wallet and
    /// not a missing account. `None`: not known (the default).
    fn wallet_open(&self) -> Result<Option<bool>> {
        Ok(None)
    }
    /// The time to date a message with, in milliseconds: the wall clock
    /// [`CLOCK_MARGIN_MS`] back, so the block that includes it is stamped
    /// after it.
    fn now_ms(&self) -> Result<u64> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?;
        Ok(u64::try_from(now.as_millis()).map_err(|e| e.to_string())?.saturating_sub(CLOCK_MARGIN_MS))
    }
}

/// The stored key of the attestation's header entry of block `hash`.
fn entry_key(hash: &Hash) -> StoredKey {
    Table::<Hash, HeaderEntry>::stored_key(chain_tags::ENTRY, hash)
}

/// The most heights one [`MoneroAttestation::headers`] reads.
pub const MAX_HEADER_HEIGHTS: u64 = 32;

/// What an attestation holds at a height ([`MoneroAttestation::headers`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedHeight {
    pub height: u64,
    /// Its main chain's block there, if final.
    pub block: Option<FinalBlock>,
    /// The pending header claims there.
    pub claims: Vec<PendingHeader>,
}

/// A main-chain block: its hash and its header's timestamp (seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalBlock {
    pub hash: Hash,
    pub timestamp: u64,
}

/// A pending header claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingHeader {
    pub claim: ClaimId,
    /// The claimed block's hash, and its header's timestamp (seconds).
    pub hash: Hash,
    pub timestamp: u64,
    /// The staked relayer who claimed it.
    pub relayer: AccountId,
    /// When its window started (the attestation's clock), if counting.
    pub claimed_at: Option<u64>,
    /// When its window ends if no dispute pauses it; `None` while paused.
    pub window_ends_at: Option<u64>,
    /// Disputes open on it.
    pub disputes: u32,
}

impl AttestedHeight {
    /// As the module's `headers` returns it; `ours` marks the claims of
    /// `me`, the configured account.
    pub fn to_json(&self, me: Option<&AccountId>) -> Value {
        serde_json::json!({
            "height": self.height,
            "block": self.block.map(|b| serde_json::json!({ "hash": hex::encode(b.hash), "timestamp": b.timestamp })),
            "claims": self.claims.iter().map(|c| serde_json::json!({
                "claim": hex::encode(c.claim),
                "hash": hex::encode(c.hash),
                "timestamp": c.timestamp,
                "relayer": hex::encode(c.relayer),
                "ours": me == Some(&c.relayer),
                "claimedAt": c.claimed_at,
                "windowEndsAt": c.window_ends_at,
                "disputes": c.disputes,
            })).collect::<Vec<_>>(),
        })
    }
}

/// How far behind the wall clock a message is dated. The programs accept it
/// in blocks stamped within two minutes after that time.
pub const CLOCK_MARGIN_MS: u64 = 5_000;

/// What the module is pointed at. Persisted by the glue.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    /// `mainnet`, `stagenet`, `testnet` or `regtest`: the node's network.
    pub network: String,
    /// The LEZ account that signs and pays for relayed headers, as hex;
    /// empty if this module only reads.
    pub account: String,
    /// The attestation program `relay` feeds and `attestation("")` reads, as
    /// hex; empty if none.
    pub attestation: String,
    /// Relay on its own, as the configured account: on a `FraudProof`
    /// attestation, claim the node's headers in batches and finalize them
    /// ([`duties`]); on an `Unchecked` one, submit them. Off by default.
    pub auto_relay: bool,
    /// Answer disputes on its own, as the configured account: defend its
    /// claims when challenged and play the disputes it started, sending
    /// each move ([`duties`]). Off by default: no transaction for a dispute
    /// is sent without a person's call (`respond`); the module still reads
    /// what awaits an answer (`awaiting`).
    pub auto_defend: bool,
    /// Check the configured attestation's pending claims against the node
    /// and RandomX on its own, announcing each forged one
    /// (`fraud_detected`). It never challenges on its own: a person does
    /// (`challenge`). Off by default.
    pub auto_watch: bool,
    /// Headers per `ClaimHeaders` (0: [`duties::DEFAULT_BATCH`]).
    pub batch: u64,
    /// The image id the attestation program must have, as hex, for a devnet
    /// that deploys its own build; empty for the reviewed build this module
    /// ships with ([`program_check::ATTESTATION_IMAGE_ID`]).
    pub expected_image_id: String,
    /// Accept a mutable attestation program, for a devnet. Off by default:
    /// a program its deployer can replace is refused.
    pub allow_mutable: bool,
}

impl Config {
    /// The chain network: regtest blocks count as mainnet's, and regtest
    /// addresses are mainnet's.
    pub fn network(&self) -> Result<Network> {
        match self.network.as_str() {
            "mainnet" | "regtest" => Ok(Network::Mainnet),
            "stagenet" => Ok(Network::Stagenet),
            "testnet" => Ok(Network::Testnet),
            other => Err(format!("unknown network {other:?}")),
        }
    }

    /// The account that relays.
    pub fn account_id(&self) -> Result<AccountId> {
        if self.account.is_empty() {
            return Err("no LEZ account configured".into());
        }
        hash(&self.account).map_err(|e| format!("account: {e}"))
    }

    /// The configured attestation program.
    pub fn attestation(&self) -> Result<AccountId> {
        if self.attestation.is_empty() {
            return Err("no attestation program configured".into());
        }
        hash(&self.attestation).map_err(|e| format!("attestation: {e}"))
    }

    /// Check what can be checked without a node or LEZ.
    pub fn check(&self) -> Result<()> {
        self.network()?;
        if !self.account.is_empty() {
            self.account_id()?;
        }
        if !self.attestation.is_empty() {
            self.attestation()?;
        }
        if !self.expected_image_id.is_empty() {
            hash(&self.expected_image_id).map_err(|e| format!("expectedImageId: {e}"))?;
        }
        Ok(())
    }
}

/// A block as the light client sees it: its header and its transactions'
/// hashes, the Merkle tree's leaves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Block {
    /// Its height.
    pub height: u64,
    /// Its hash.
    pub hash: Hash,
    /// The serialized header.
    pub header: Vec<u8>,
    /// Its transactions' hashes, miner transaction first.
    pub tx_hashes: Vec<Hash>,
}

impl Block {
    /// The root of its transactions' Merkle tree.
    pub fn tx_root(&self) -> Result<Hash> {
        merkle::root(&self.tx_hashes).ok_or_else(|| "a block has a miner transaction".into())
    }
}

/// A transaction in a block, as any program that checks Monero evidence
/// takes it: the pruned transaction, its block's header and its Merkle path.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    /// The pruned transaction.
    pub tx: TxEvidence,
    /// Its place in the block.
    pub inclusion: InclusionProof,
    /// The block's height.
    pub height: u64,
    /// The block's hash.
    pub block_hash: Hash,
    /// Blocks on the node's main chain from this block to its tip, inclusive.
    pub confirmations: u64,
}

/// The module's logic over a node and LEZ.
pub struct MoneroAttestation<N, L> {
    /// The Monero node.
    pub node: N,
    /// LEZ.
    pub lez: L,
    /// Where things are.
    pub config: Config,
}

impl<N: Node, L: Lez> MoneroAttestation<N, L> {
    /// The node's height: the number of blocks.
    pub fn height(&self) -> Result<u64> {
        self.node.count()
    }

    /// The block at `height` on the node's main chain.
    pub fn block(&self, height: u64) -> Result<Block> {
        self.node.block(height)
    }

    /// A confirmed transaction with its inclusion proof.
    pub fn evidence(&self, txid: &str) -> Result<Evidence> {
        let tx_hash = hash(txid)?;
        let r = self.node.endpoint("/get_transactions", serde_json::json!({ "txs_hashes": [txid] }))?;
        let t = r["txs"].get(0).ok_or_else(|| format!("transaction {txid} not found"))?;
        if t["in_pool"].as_bool() == Some(true) {
            return Err(format!("transaction {txid} is not in a block yet"));
        }
        let blob = hex::decode(str_field(t, "as_hex")?).map_err(|e| e.to_string())?;
        let tx = TxEvidence::from_full_tx(&blob).map_err(|e| format!("{e:?}"))?;
        if tx.parse().map_err(|e| format!("{e:?}"))?.hash != tx_hash {
            return Err("the node returned another transaction".into());
        }
        let height = u64_field(t, "block_height")?;
        let block = self.block(height)?;
        let inclusion = InclusionProof::from_leaves(block.header, &block.tx_hashes, &tx_hash)
            .ok_or("the transaction is not in its block")?;
        let confirmations = self.height()?.saturating_sub(height);
        Ok(Evidence { tx, inclusion, height, block_hash: block.hash, confirmations })
    }

    /// A checkpoint ending at `top`, to start an attestation program on the
    /// configured network, refusing forks deeper than `max_fork_depth`.
    pub fn checkpoint(&self, top: u64, max_fork_depth: u64) -> Result<Checkpoint> {
        let count = DIFFICULTY_BLOCKS_COUNT as u64;
        let start = (top + 1).checked_sub(count).ok_or("not enough blocks for a checkpoint")?;
        let r = self
            .node
            .json_rpc("get_block_headers_range", serde_json::json!({ "start_height": start, "end_height": top }))?;
        let entries = r["headers"]
            .as_array()
            .ok_or("no headers")?
            .iter()
            .map(|h| {
                Ok(CheckpointEntry {
                    height: u64_field(h, "height")?,
                    hash: hash(str_field(h, "hash")?)?,
                    timestamp: u64_field(h, "timestamp")?,
                    cumulative_difficulty: difficulty(h)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        // The seeds of the next epochs' headers that fall below the checkpoint.
        let heights: BTreeSet<u64> =
            [top + 1, top + 1 + 2048].iter().map(|&h| seed_height(h)).filter(|&h| h < start).collect();
        let mut seeds = Vec::new();
        for h in heights {
            seeds.push((h, self.node.hash_at(h)?));
        }
        Ok(Checkpoint { entries, seeds, max_fork_depth, network: self.config.network()? })
    }

    /// The root of the attestation program `attestation`: its chain's tip,
    /// its published config and its stall history.
    pub fn head(&self, attestation: &AccountId) -> Result<AttestationHead> {
        let data = self
            .actor_state(&state_account(attestation), attestation)?
            .ok_or_else(|| format!("attestation {} is not initialized", hex::encode(attestation)))?;
        borsh::from_slice(&data).map_err(|e| format!("attestation root: {e}"))
    }

    /// The configured attestation's tip height.
    pub fn tip_height(&self) -> Result<u64> {
        Ok(self.head(&self.config.attestation()?)?.chain.tip.height)
    }

    /// Where the attestation program `attestation` places the transaction
    /// `tx_hash` proven by `inclusion`: its block on the attestation's main
    /// chain and its confirmations there, as a program reading the
    /// attestation would see them. Fails if the attestation does not place
    /// it (its block not relayed yet, off the main chain or pruned).
    pub fn place(&self, attestation: &AccountId, tx_hash: &Hash, inclusion: &InclusionProof) -> Result<Inclusion> {
        let head = self.head(attestation)?;
        let (placed, _, _) =
            dry_run(&head, |key| self.record_of(attestation, key), |a| a.verify_inclusion(tx_hash, inclusion))
                .map_err(|e| format!("dry run: {e:?}"))?;
        placed.map_err(|e| format!("the attestation does not place it: {e:?}"))
    }

    /// Start the configured attestation program, once, from `checkpoint`
    /// (borsh of a [`Checkpoint`], as [`Self::checkpoint`] gives it) with
    /// proofs of work checked as `pow` says. Anyone may; the configured
    /// account sends it. Its own actor takes the message and hands it to the
    /// attestation's root by naming the root's seed, which admits the root:
    /// `lez_core`'s generic send cannot attach the root PDA's evidence the
    /// program would otherwise need. The records the checkpoint starts with
    /// are declared with it.
    pub fn initialize(&self, checkpoint: &[u8], pow: PowMode) -> Result<()> {
        let attestation = self.config.attestation()?;
        let caller = self.config.account_id()?;
        let root = state_account(&attestation);
        if self.actor_state(&root, &attestation)?.is_some() {
            return Err(format!("the attestation {} is initialized already", hex::encode(attestation)));
        }
        let now = self.lez.now_ms()?;
        let cp: Checkpoint = borsh::from_slice(checkpoint).map_err(|e| format!("checkpoint: {e}"))?;
        let started = cp.start(pow, now).map_err(|e| format!("refused: {e:?}"))?;
        let mut actors = vec![(caller, attestation, true), (root, attestation, false)];
        actors.extend(
            started.records().into_iter().map(|(key, _)| (record_account(&attestation, &key), attestation, false)),
        );
        self.send(actors, &AttestationMessage::Initialize { checkpoint: checkpoint.to_vec(), now, pow })?;
        Ok(())
    }

    /// Submit the block header at `height` to the configured attestation
    /// program, as the configured account: anyone may. Returns the block's
    /// hash.
    pub fn submit_header(&self, height: u64) -> Result<Hash> {
        let attestation = self.config.attestation()?;
        let caller = self.config.account_id()?;
        let block = self.block(height)?;
        let tx_root = block.tx_root()?;
        let tx_count = block.tx_hashes.len() as u64;
        let now = self.lez.now_ms()?;
        let head = self.head(&attestation)?;
        let header = block.header;
        let (out, _, claims) = dry_run(
            &head,
            |key| self.record_of(&attestation, key),
            |a| a.submit_header(&header, &tx_root, tx_count, now),
        )
        .map_err(|e| format!("dry run: {e:?}"))?;
        let hash = out.map_err(|e| format!("refused: {e:?}"))?;
        let mut actors = vec![(state_account(&attestation), attestation, false), (caller, attestation, true)];
        actors.extend(claims.iter().map(|cl| (record_account(&attestation, &cl.key), attestation, false)));
        self.send(actors, &AttestationMessage::Submit { now, header, tx_root, tx_count, claims })?;
        Ok(hash)
    }

    /// Submit the blocks the configured attestation has not seen, up to
    /// `max_blocks` of them: the heights sent, `[from, to)`.
    pub fn relay(&self, max_blocks: u64) -> Result<(u64, u64)> {
        let from = self.tip_height()? + 1;
        let to = self.height()?.min(from.saturating_add(max_blocks)).max(from);
        for height in from..to {
            self.submit_header(height).map_err(|e| format!("header {height}: {e}"))?;
        }
        Ok((from, to))
    }

    /// The relayer `relayer`'s stake record on the attestation program
    /// `attestation`: its stake and status, its pending claims, the header
    /// claims it made and those whose finalizing added their block, and the
    /// account it says it relays for. `None` if it has no stake (never
    /// staked, or withdrew: the counts go with the record).
    pub fn relayer(&self, attestation: &AccountId, relayer: &AccountId) -> Result<Option<Stake>> {
        match self.record_of(attestation, &stake_key(relayer))? {
            Some(bytes) => borsh::from_slice(&bytes).map(Some).map_err(|e| format!("stake record: {e}")),
            None => Ok(None),
        }
    }

    /// What the attestation program `attestation` holds at each height from
    /// `from` to `to` (at most [`MAX_HEADER_HEIGHTS`]): its main chain's
    /// block there if final, and the pending header claims there (a
    /// `FraudProof` attestation's), each with its relayer and window. A
    /// final block's claim record goes when it is finalized, so who relayed
    /// it is not kept; an `Unchecked` attestation records no relayer at all.
    pub fn headers(&self, attestation: &AccountId, from: u64, to: u64) -> Result<Vec<AttestedHeight>> {
        if to < from || to - from >= MAX_HEADER_HEIGHTS {
            return Err(format!("heights {from} to {to}: give 1 to {MAX_HEADER_HEIGHTS}, lowest first"));
        }
        let head = self.head(attestation)?;
        let tip = head.chain.tip;
        let fraud = match head.config.pow {
            monero_attestation_types::PowMode::FraudProof(p) => Some(p),
            monero_attestation_types::PowMode::Unchecked => None,
        };
        let now = if fraud.is_some() { self.lez.now_ms()? } else { 0 };
        let mut out = Vec::new();
        for height in from..=to {
            let block = if height == tip.height {
                Some(FinalBlock { hash: tip.hash, timestamp: tip.timestamp })
            } else if height < tip.height {
                match self.decoded::<Hash>(attestation, &main_key(height), "main")? {
                    Some(hash) => {
                        let entry: Option<HeaderEntry> =
                            self.decoded(attestation, &entry_key(&hash), "header entry")?;
                        Some(FinalBlock { hash, timestamp: entry.map_or(0, |e| e.timestamp) })
                    }
                    None => None,
                }
            } else {
                None
            };
            let mut claims = Vec::new();
            if let Some(p) = fraud {
                let ids: Vec<ClaimId> =
                    self.decoded(attestation, &claims_at_key(height), "claims at a height")?.unwrap_or_default();
                for id in ids {
                    let Some(w) = self.decoded::<WorkClaim>(attestation, &claim_key(&id), "claim")? else { continue };
                    let Work::Header { block: hash, .. } = w.work else { continue };
                    if w.state != ClaimState::Pending {
                        continue;
                    }
                    let pending: Option<PendingBlock> =
                        self.decoded(attestation, &pending_key(&hash), "pending block")?;
                    claims.push(PendingHeader {
                        claim: id,
                        hash,
                        timestamp: pending.map_or(0, |b| b.entry.timestamp),
                        relayer: w.claimant,
                        claimed_at: w.clock.running_since.map(|s| s.saturating_sub(w.clock.elapsed)),
                        window_ends_at: w
                            .clock
                            .running_since
                            .map(|_| now.saturating_add(p.challenge_window.saturating_sub(w.clock.elapsed_at(now)))),
                        disputes: w.open,
                    });
                }
            }
            out.push(AttestedHeight { height, block, claims });
        }
        Ok(out)
    }

    fn decoded<T: BorshDeserialize>(&self, attestation: &AccountId, key: &[u8], what: &str) -> Result<Option<T>> {
        self.record_of(attestation, key)?
            .map(|b| borsh::from_slice(&b).map_err(|e| format!("{what} record: {e}")))
            .transpose()
    }

    /// Name the account the configured account relays for on the
    /// configured attestation (`None`: none), as the configured account:
    /// the attestation's half of a relayer link, which another program's
    /// records name back. The account must be staked there.
    pub fn set_acts_for(&self, acts_for: Option<AccountId>) -> Result<()> {
        let attestation = self.config.attestation()?;
        let relayer = self.config.account_id()?;
        let head = self.head(&attestation)?;
        let (out, _, claims) =
            dry_run(&head, |key| self.record_of(&attestation, key), |a| a.set_acts_for(&relayer, acts_for))
                .map_err(|e| format!("dry run: {e:?}"))?;
        out.map_err(|e| format!("refused: {e:?}"))?;
        let mut actors = vec![(state_account(&attestation), attestation, false), (relayer, attestation, true)];
        actors.extend(claims.iter().map(|cl| (record_account(&attestation, &cl.key), attestation, false)));
        self.send(actors, &AttestationMessage::SetActsFor { relayer, acts_for, claims })?;
        Ok(())
    }

    /// Send `message` to the actor `actors[0]`, declaring each actor as
    /// `(account, program, signs)`.
    pub(crate) fn send(
        &self,
        actors: Vec<(AccountId, AccountId, bool)>,
        message: &impl BorshSerialize,
    ) -> Result<Value> {
        self.lez.send(
            actors.iter().map(|a| hex::encode(a.0)).collect(),
            0,
            actors.iter().map(|a| a.2).collect(),
            borsh::to_vec(message).map_err(|e| e.to_string())?,
            actors.iter().map(|a| hex::encode(a.1)).collect(),
        )
    }

    /// The stored value of the attestation program `attestation`'s record at
    /// `key` (a header, a height, …), if any.
    pub fn record(&self, attestation: &AccountId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.record_of(attestation, key)
    }

    pub(crate) fn record_of(&self, program: &AccountId, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.actor_state(&record_account(program, key), program)
    }

    /// `program`'s state on `account`, if it has any.
    fn actor_state(&self, account: &AccountId, program: &AccountId) -> Result<Option<Vec<u8>>> {
        actor_state(&self.lez, account, program)
    }
}

/// A relayer's standing as the module's calls give it (`relayer`).
pub fn relayer_json(relayer: &AccountId, stake: Option<&Stake>) -> Value {
    let Some(s) = stake else {
        return serde_json::json!({ "relayer": hex::encode(relayer), "staked": false });
    };
    let (status, since) = match s.status {
        StakeStatus::Active => ("active", None),
        StakeStatus::Leaving { since } => ("leaving", Some(since)),
        StakeStatus::Slashed => ("slashed", None),
    };
    let mut v = serde_json::json!({
        "relayer": hex::encode(relayer),
        "staked": true,
        "amount": s.amount.to_string(),
        "status": status,
        "pending": s.pending,
        "claimed": s.claimed,
        "finalized": s.finalized,
        "actsFor": s.acts_for.map(hex::encode),
    });
    if let Some(since) = since {
        v["since"] = since.into();
    }
    v
}

/// `program`'s state on `account`, read through `lez`, if it has any.
pub fn actor_state(lez: &impl Lez, account: &AccountId, program: &AccountId) -> Result<Option<Vec<u8>>> {
    state_on(&lez.account(&hex::encode(account))?, program)
}

/// `program`'s state on `a`, an account as [`Lez::account`] gives it, if it
/// has any.
pub fn state_on(a: &Value, program: &AccountId) -> Result<Option<Vec<u8>>> {
    let program = hex::encode(program);
    let Some(states) = a["actor_states"].as_array() else { return Ok(None) };
    let Some(state) = states.iter().find(|s| s["program"].as_str().is_some_and(|p| p.eq_ignore_ascii_case(&program)))
    else {
        return Ok(None);
    };
    let data = hex::decode(str_field(state, "data")?).map_err(|e| e.to_string())?;
    Ok((!data.is_empty()).then_some(data))
}

/// A 32-byte value from hex.
pub fn hash(s: &str) -> Result<Hash> {
    let bytes = hex::decode(s).map_err(|e| e.to_string())?;
    bytes.try_into().map_err(|_| "expected 32 bytes".into())
}

fn str_field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key].as_str().ok_or_else(|| format!("missing {key}"))
}

fn u64_field(v: &Value, key: &str) -> Result<u64> {
    v[key].as_u64().ok_or_else(|| format!("missing {key}"))
}

/// A header's cumulative difficulty: monerod gives the low 64 bits, and the
/// whole value as hex in `wide_cumulative_difficulty`.
fn difficulty(h: &Value) -> Result<u128> {
    match h["wide_cumulative_difficulty"].as_str() {
        Some(w) => u128::from_str_radix(w.trim_start_matches("0x"), 16).map_err(|e| e.to_string()),
        None => u64_field(h, "cumulative_difficulty").map(u128::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs_are_checked() {
        let ok = Config {
            network: "regtest".into(),
            account: hex::encode([1u8; 32]),
            attestation: String::new(),
            ..Config::default()
        };
        assert_eq!(ok.check(), Ok(()));
        assert_eq!(ok.network(), Ok(Network::Mainnet));
        assert!(ok.attestation().is_err());
        assert!(Config { network: "moon".into(), ..ok.clone() }.check().is_err());
        assert!(Config { account: "12".into(), ..ok.clone() }.check().is_err());
        // A read-only module needs no account.
        assert_eq!(Config { account: String::new(), ..ok }.check(), Ok(()));
    }

    #[test]
    fn evidence_round_trips_as_borsh() {
        let e = Evidence {
            tx: TxEvidence { pruned_tx: vec![1, 2, 3], prunable_hash: [4; 32] },
            inclusion: InclusionProof { header: vec![5; 40], tx_count: 3, tx_index: 1, branch: vec![[6; 32]] },
            height: 7,
            block_hash: [8; 32],
            confirmations: 9,
        };
        assert_eq!(borsh::from_slice::<Evidence>(&borsh::to_vec(&e).unwrap()).unwrap(), e);
    }
}
