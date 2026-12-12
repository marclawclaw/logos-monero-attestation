//! Logos module glue for `monero_attestation_module` (Rust-first authoring).
//!
//! The builder derives the `.lidl` contract from the
//! [`MoneroAttestationModule`] trait. Every method returns a JSON string,
//! `{ "ok": true, "result": … }` or `{ "ok": false, "error": … }`, written
//! with [`crate::view`]: `u128`s as decimal strings, bytes (hashes,
//! accounts, headers) as hex.
//!
//! The adapters below implement [`Node`] and [`Lez`] with the generated
//! clients of `monero_node_module` and `lez_core`.

use std::path::PathBuf;

use serde_json::{json, Value};

use crate::{view, Config, Evidence, Lez, MoneroAttestation, Node, Result};

pub trait MoneroAttestationModule: Send + 'static {
    /// Store the module's config: `{ network, account, attestation }`
    /// (network `mainnet`|`stagenet`|`testnet`|`regtest`; `account`, the LEZ
    /// account that signs relayed headers, and `attestation`, the program
    /// `relay` feeds and `attestation("")` reads, in hex, each may be empty).
    fn configure(&mut self, config_json: String) -> String;
    /// The stored config.
    fn get_config(&mut self) -> String;

    /// The node's height: its number of blocks.
    fn height(&mut self) -> String;
    /// The block at `height` on the node's main chain: `{ height, hash,
    /// header, txHashes, txRoot }`, the transaction hashes miner first.
    fn block(&mut self, height: u64) -> String;
    /// A transaction's inclusion evidence, from the node: the pruned
    /// transaction (`tx`), its place in its block (`inclusion`: header,
    /// transaction count and index, Merkle branch), `height`, `blockHash`,
    /// `confirmations` on the node, `borsh` (the whole as borsh, hex, for
    /// another module to decode) and, if an attestation is configured,
    /// `attested`: where that attestation places it (`{ blockHash, height,
    /// timestamp, confirmations }`), or null and `attestedError`.
    fn evidence(&mut self, txid: String) -> String;
    /// A light-client checkpoint ending at height `top`, to start an
    /// attestation program, refusing forks deeper than `max_fork_depth`
    /// blocks: its tip, and its borsh (hex), as the attestation program's
    /// `Initialize` carries it.
    fn checkpoint(&mut self, top: u64, max_fork_depth: u64) -> String;

    /// An attestation program's root (`program` in hex, or empty for the
    /// configured one): its tip (`chain`), its published config and its
    /// stall history, with `program` and `configHash`, the hash a program
    /// reading it commits to.
    fn attestation(&mut self, program: String) -> String;
    /// Where attestation `program` (hex, or empty for the configured one)
    /// places transaction `txid`: `{ blockHash, height, timestamp,
    /// confirmations }` as a program reading it would see them.
    fn place(&mut self, program: String, txid: String) -> String;
    /// Submit the block header at `height` to the configured attestation,
    /// as the configured account: `{ hash }`.
    fn submit_header(&mut self, height: u64) -> String;
    /// Submit up to `max_blocks` block headers the configured attestation
    /// program has not seen: `{ from, to }`, the heights sent.
    fn relay(&mut self, max_blocks: u64) -> String;
    /// A relayer's standing on attestation `program` (hex, or empty for the
    /// configured one): `relayer` in hex, or empty for the configured
    /// account. `{ relayer, staked: false }` if it has no stake, else also
    /// `amount` (string), `status` (`active`, `leaving` with `since`, or
    /// `slashed`), `pending` (claims), `claimed` and `finalized` (header
    /// claims made, and those whose finalizing added their block) and
    /// `actsFor` (the account it says it relays for, hex, or null).
    fn relayer(&mut self, program: String, relayer: String) -> String;
    /// Name the account the configured account relays for on the configured
    /// attestation (hex, or empty for none), as the configured account,
    /// which must be staked there: `{ actsFor }`.
    fn set_acts_for(&mut self, acts_for: String) -> String;

    fn on_context_ready(&mut self, _ctx: &RustModuleContext) {}
}

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

/// `monero_node_module`, for the configured network.
struct NodeClient {
    network: String,
}

impl Node for NodeClient {
    fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        let r = modules()
            .monero_node_module
            .raw_json_rpc(&self.network, method, &params.to_string())
            .map_err(|e| format!("monero_node_module: {e}"))?;
        unwrap_ok(&r)
    }

    fn endpoint(&self, path: &str, body: Value) -> Result<Value> {
        let r = modules()
            .monero_node_module
            .raw_endpoint(&self.network, path.trim_start_matches('/'), &body.to_string())
            .map_err(|e| format!("monero_node_module: {e}"))?;
        unwrap_ok(&r)
    }
}

/// How long `lez_core` may take to simulate and send a transaction, or to
/// see it in a block.
const LEZ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// `lez_core`.
struct LezClient;

impl Lez for LezClient {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        // The first funded signer pays, with the wallet's default fees. The
        // wallet simulates the transaction first and refuses one that would
        // revert; it answers `{ success, tx_hash, error, … }` once the
        // sequencer took it.
        let modules = modules();
        let lez = &modules.lez_core;
        let r = lez
            .send_generic_public_transaction_with_timeout(
                &accounts,
                root,
                &signers,
                &message,
                "",
                &actor_programs,
                "",
                false,
                LEZ_TIMEOUT,
            )
            .map_err(|e| format!("lez_core: {e}"))?;
        let sent: Value = serde_json::from_str(&r).map_err(|e| format!("lez_core: bad reply {r:?}: {e}"))?;
        let hash = match (sent["success"].as_bool(), sent["tx_hash"].as_str()) {
            (Some(true), Some(hash)) if !hash.is_empty() => hash.to_owned(),
            _ => return Err(format!("lez_core: not sent: {}", sent["error"].as_str().unwrap_or(&r))),
        };
        // Wait for its block: the next header's dry run must see what this
        // one wrote, and its nonce.
        if !lez.poll_transaction_status_with_timeout(&hash, LEZ_TIMEOUT).map_err(|e| format!("lez_core: {e}"))? {
            return Err(format!("lez_core: transaction {hash} not included"));
        }
        let tx = lez.get_transaction(&hash).map_err(|e| format!("lez_core: {e}"))?;
        let tx: Value = serde_json::from_str(&tx).unwrap_or(Value::Null);
        if tx["receipt"]["success"].as_bool() == Some(false) {
            return Err(format!("lez_core: transaction {hash} reverted: {}", tx["receipt"]));
        }
        Ok(sent)
    }

    fn account(&self, id: &str) -> Result<Value> {
        let r = modules().lez_core.get_account_public(id).map_err(|e| format!("lez_core: {e}"))?;
        if r.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&r).map_err(|e| e.to_string())
    }
}

/// A module's answer: `{ ok, result }` or `{ ok: false, error }` (the Rust
/// modules' JSON strings), `{ success, value, error }` (a C++ module's
/// `LogosResult`, as the SDK hands it over), or anything else as it is.
fn unwrap_ok(s: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(s).map_err(|e| format!("bad reply: {e}"))?;
    let error = |v: &Value| v["error"].as_str().map(str::to_owned).unwrap_or_else(|| v["error"].to_string());
    match (v["ok"].as_bool(), v["success"].as_bool()) {
        (Some(true), _) => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
        (None, Some(true)) => Ok(v.get("value").cloned().unwrap_or(Value::Null)),
        (Some(false), _) | (None, Some(false)) => Err(error(&v)),
        (None, None) => Ok(v),
    }
}

fn ok(result: Value) -> String {
    json!({ "ok": true, "result": result }).to_string()
}

fn err(msg: impl std::fmt::Display) -> String {
    json!({ "ok": false, "error": msg.to_string() }).to_string()
}

fn reply(r: Result<Value>) -> String {
    match r {
        Ok(v) => ok(v),
        Err(e) => err(e),
    }
}

/// `value` as the module's JSON ([`view`]).
fn json_of<T: serde::Serialize + ?Sized>(value: &T) -> Result<Value> {
    view::to_json(value, None)
}

#[derive(Default)]
struct MoneroAttestationModuleImpl {
    config: Config,
    path: Option<PathBuf>,
}

impl MoneroAttestationModuleImpl {
    fn chain(&self) -> MoneroAttestation<NodeClient, LezClient> {
        MoneroAttestation {
            node: NodeClient { network: self.config.network.clone() },
            lez: LezClient,
            config: self.config.clone(),
        }
    }

    /// `program` in hex, or the configured attestation if empty.
    fn program(&self, program: &str) -> Result<crate::AccountId> {
        if program.is_empty() {
            self.config.attestation()
        } else {
            crate::hash(program).map_err(|e| format!("program: {e}"))
        }
    }

    fn evidence_json(&self, e: &Evidence) -> Result<Value> {
        let mut v = json_of(e)?;
        v["borsh"] = Value::String(hex::encode(borsh::to_vec(e).map_err(|e| e.to_string())?));
        if !self.config.attestation.is_empty() {
            let tx_hash = e.tx.parse().map_err(|e| format!("{e:?}"))?.hash;
            match self.config.attestation().and_then(|a| self.chain().place(&a, &tx_hash, &e.inclusion)) {
                Ok(placed) => v["attested"] = inclusion_json(&placed),
                Err(error) => {
                    v["attested"] = Value::Null;
                    v["attestedError"] = Value::String(error);
                }
            }
        }
        Ok(v)
    }
}

fn inclusion_json(i: &crate::Inclusion) -> Value {
    json!({
        "blockHash": hex::encode(i.block_hash),
        "height": i.height,
        "timestamp": i.timestamp,
        "confirmations": i.confirmations,
    })
}

impl MoneroAttestationModule for MoneroAttestationModuleImpl {
    fn on_context_ready(&mut self, ctx: &RustModuleContext) {
        let path = PathBuf::from(&ctx.instance_persistence_path).join("monero_attestation.json");
        if let Some(c) = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok()) {
            self.config = c;
        }
        self.path = Some(path);
    }

    fn configure(&mut self, config_json: String) -> String {
        let config: Config = match serde_json::from_str(&config_json) {
            Ok(c) => c,
            Err(e) => return err(format!("bad config: {e}")),
        };
        if let Err(e) = config.check() {
            return err(e);
        }
        if let Some(path) = &self.path {
            if let Err(e) = std::fs::write(path, serde_json::to_string_pretty(&config).expect("serializable")) {
                return err(format!("cannot save the config: {e}"));
            }
        }
        self.config = config;
        ok(Value::Null)
    }

    fn get_config(&mut self) -> String {
        reply(serde_json::to_value(&self.config).map_err(|e| e.to_string()))
    }

    fn height(&mut self) -> String {
        reply(self.chain().height().map(Value::from))
    }

    fn block(&mut self, height: u64) -> String {
        let run = || {
            let b = self.chain().block(height)?;
            Ok(json!({
                "height": b.height,
                "hash": hex::encode(b.hash),
                "header": hex::encode(&b.header),
                "txRoot": hex::encode(b.tx_root()?),
                "txHashes": b.tx_hashes.iter().map(hex::encode).collect::<Vec<_>>(),
            }))
        };
        reply(run())
    }

    fn evidence(&mut self, txid: String) -> String {
        reply(self.chain().evidence(&txid).and_then(|e| self.evidence_json(&e)))
    }

    fn checkpoint(&mut self, top: u64, max_fork_depth: u64) -> String {
        let run = || -> Result<Value> {
            let cp = self.chain().checkpoint(top, max_fork_depth)?;
            let tip = cp.entries.last().ok_or("an empty checkpoint")?;
            Ok(json!({
                "height": tip.height,
                "hash": hex::encode(tip.hash),
                "network": format!("{:?}", cp.network),
                "maxForkDepth": cp.max_fork_depth,
                "borsh": hex::encode(borsh::to_vec(&cp).map_err(|e| e.to_string())?),
            }))
        };
        reply(run())
    }

    fn attestation(&mut self, program: String) -> String {
        let run = || {
            let program = self.program(&program)?;
            let head = self.chain().head(&program)?;
            let mut v = json_of(&head)?;
            v["program"] = Value::String(hex::encode(program));
            v["configHash"] = Value::String(hex::encode(head.config.hash()));
            Ok(v)
        };
        reply(run())
    }

    fn place(&mut self, program: String, txid: String) -> String {
        let run = || {
            let program = self.program(&program)?;
            let chain = self.chain();
            let e = chain.evidence(&txid)?;
            let tx_hash = crate::hash(&txid)?;
            Ok(inclusion_json(&chain.place(&program, &tx_hash, &e.inclusion)?))
        };
        reply(run())
    }

    fn submit_header(&mut self, height: u64) -> String {
        reply(self.chain().submit_header(height).map(|h| json!({ "hash": hex::encode(h) })))
    }

    fn relay(&mut self, max_blocks: u64) -> String {
        reply(self.chain().relay(max_blocks).map(|(from, to)| json!({ "from": from, "to": to })))
    }

    fn relayer(&mut self, program: String, relayer: String) -> String {
        let run = || {
            let program = self.program(&program)?;
            let relayer = if relayer.is_empty() {
                self.config.account_id()?
            } else {
                crate::hash(&relayer).map_err(|e| format!("relayer: {e}"))?
            };
            Ok(crate::relayer_json(&relayer, self.chain().relayer(&program, &relayer)?.as_ref()))
        };
        reply(run())
    }

    fn set_acts_for(&mut self, acts_for: String) -> String {
        let run = || {
            let acts_for = if acts_for.is_empty() {
                None
            } else {
                Some(crate::hash(&acts_for).map_err(|e| format!("actsFor: {e}"))?)
            };
            self.chain().set_acts_for(acts_for)?;
            Ok(json!({ "actsFor": acts_for.map(hex::encode) }))
        };
        reply(run())
    }
}

#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    install::<MoneroAttestationModuleImpl>();
}
