//! The module end to end on a Monero regtest node: a real `monerod` stands in
//! for `monero_node_module`, and an in-memory LEZ for the sequencer: it keeps
//! an attestation program's root and records as accounts and runs the
//! headers the module relays as the program would, checking the accounts
//! each message declares.
//!
//! Needs `monerod` and `monero-wallet-rpc` on `PATH`:
//! `cargo test --no-default-features --test regtest -- --ignored`.

mod node;

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use monero_attestation_module::{
    state_account, view, AccountId, Config, Lez, MoneroAttestation, Network, Node, Result,
};
use monero_attestation_types::{applies, record_account, Attestation, AttestationMessage, Checkpoint, PowMode};
use monero_lightclient::store::Partial;
use node::Regtest;
use serde_json::{json, Value};

const ATTESTATION: AccountId = *b"attestationattestationattestatio";
const RELAYER: AccountId = [7; 32];

/// monerod over RPC, as `monero_node_module` would reach it.
struct RpcNode(Rc<Regtest>);

impl Node for RpcNode {
    fn json_rpc(&self, method: &str, params: Value) -> Result<Value> {
        Ok(self.0.rpc(method, params))
    }

    fn endpoint(&self, path: &str, body: Value) -> Result<Value> {
        self.0.endpoint(path, body)
    }
}

/// No node: for the calls that need none.
struct NoNode;

impl Node for NoNode {
    fn json_rpc(&self, method: &str, _: Value) -> Result<Value> {
        Err(format!("no node for {method}"))
    }

    fn endpoint(&self, path: &str, _: Value) -> Result<Value> {
        Err(format!("no node for {path}"))
    }
}

/// LEZ with an attestation program in memory: its root and one account per
/// record.
#[derive(Clone, Default)]
struct MemoryLez(Rc<RefCell<Store>>);

#[derive(Default)]
struct Store {
    root: Vec<u8>,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Headers submitted.
    submitted: usize,
}

impl MemoryLez {
    /// An attestation program started from `checkpoint`.
    fn new(checkpoint: &Checkpoint) -> Self {
        Self::of(&checkpoint.start(PowMode::Unchecked, now()).unwrap())
    }

    /// The attestation program holding `att`.
    fn of(att: &Attestation) -> Self {
        let lez = MemoryLez::default();
        let mut s = lez.0.borrow_mut();
        s.root = borsh::to_vec(&att.head()).unwrap();
        s.records = att.records().into_iter().filter_map(|(k, v)| Some((k, v?))).collect();
        drop(s);
        lez
    }

    /// Run a `Submit` or a `SetActsFor` as the program does: on its claims
    /// alone, each of which must be declared and hold what the record holds.
    fn submit(&self, declared: &[(String, String)], signers: &[bool], m: AttestationMessage) -> Result<Value> {
        let claims = m.claims().ok_or("no claims")?.to_vec();
        let program = hex::encode(ATTESTATION);
        assert_eq!(declared[0], (hex::encode(state_account(&ATTESTATION)), program.clone()));
        assert_eq!((&declared[1], signers[1]), (&(hex::encode(RELAYER), program.clone()), true), "the relayer signs");
        let mut s = self.0.borrow_mut();
        for c in &claims {
            if !declared.contains(&(hex::encode(record_account(&ATTESTATION, &c.key)), program.clone())) {
                return Err(format!("record {:02x?} not declared", c.key));
            }
            if c.value.as_ref() != s.records.get(&c.key) {
                return Err(format!("claim on {:02x?} is stale", c.key));
            }
        }
        let mut att = Attestation::partial(borsh::from_slice(&s.root).unwrap());
        for c in &claims {
            att.load(&c.key, c.value.as_deref()).map_err(|e| format!("{e:?}"))?;
        }
        att.make_strict();
        match m {
            AttestationMessage::Submit { now, header, tx_root, tx_count, .. } => {
                att.submit_header(&header, &tx_root, tx_count, now).map(|_| ())
            }
            AttestationMessage::SetActsFor { relayer, acts_for, .. } => {
                assert_eq!(relayer, RELAYER);
                att.set_acts_for(&relayer, acts_for)
            }
            m => return Err(format!("the module sends only Submit and SetActsFor, not {m:?}")),
        }
        .map_err(|e| format!("{e:?}"))?;
        let mut changes = Vec::new();
        att.changes(&mut changes);
        for (key, _, write) in applies(&claims, changes).map_err(|k| format!("unclaimed {k:02x?}"))? {
            match write {
                monero_attestation_types::Write::Keep => {}
                monero_attestation_types::Write::Put(v) => {
                    s.records.insert(key, v);
                }
                monero_attestation_types::Write::Delete => {
                    s.records.remove(&key);
                }
            }
        }
        s.root = borsh::to_vec(&att.head()).unwrap();
        s.submitted += 1;
        Ok(Value::Null)
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

impl Lez for MemoryLez {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        assert_eq!(root, 0);
        let declared: Vec<(String, String)> = accounts.into_iter().zip(actor_programs).collect();
        self.submit(&declared, &signers, borsh::from_slice(&message).map_err(|e| e.to_string())?)
    }

    fn now_ms(&self) -> Result<u64> {
        Ok(now())
    }

    fn account(&self, id: &str) -> Result<Value> {
        let s = self.0.borrow();
        let data = if id == hex::encode(state_account(&ATTESTATION)) {
            Some(s.root.clone())
        } else {
            s.records.iter().find(|(k, _)| hex::encode(record_account(&ATTESTATION, k)) == id).map(|(_, v)| v.clone())
        };
        Ok(match data {
            Some(d) => {
                json!({ "nonce": "0", "actor_states": [{ "program": hex::encode(ATTESTATION), "data": hex::encode(d) }] })
            }
            None => Value::Null,
        })
    }
}

#[test]
#[ignore = "needs monerod and monero-wallet-rpc; run with --ignored"]
fn the_module_relays_and_places_a_payment() {
    let mut regtest = Regtest::start("attestation-module");
    let payer = regtest.wallet("payer");
    let payee = regtest.wallet("payee");
    regtest.mine(800, &payer.address);
    let node = Rc::new(regtest);
    let config = |attestation: &str| Config {
        network: "regtest".into(),
        account: hex::encode(RELAYER),
        attestation: attestation.into(),
        ..Config::default()
    };

    // A checkpoint from the node starts the attestation.
    let reader = MoneroAttestation { node: RpcNode(node.clone()), lez: MemoryLez::default(), config: config("") };
    let top = reader.height().unwrap() - 1;
    let cp = reader.checkpoint(top, 50).unwrap();
    assert_eq!((cp.entries.last().unwrap().height, cp.network), (top, Network::Mainnet));
    let lez = MemoryLez::new(&cp);
    let m =
        MoneroAttestation { node: RpcNode(node.clone()), lez: lez.clone(), config: config(&hex::encode(ATTESTATION)) };
    assert_eq!(m.tip_height().unwrap(), top);

    // A block, as the light client takes it.
    let b = m.block(top).unwrap();
    assert_eq!(
        hex::encode(b.hash),
        node.rpc("get_block_header_by_height", json!({ "height": top }))["block_header"]["hash"]
    );
    assert!(!b.tx_hashes.is_empty());

    // A payment, buried under 10 blocks.
    let (txid, _) = payer.transfer(&[(&payee.address, 1_000_000_000_000)]);
    node.mine(11, &payer.address);
    let e = m.evidence(&txid).unwrap();
    assert_eq!((e.height, e.confirmations), (node.height() - 11, 11));
    // The attestation has not seen its block yet.
    let tx_hash = monero_attestation_module::hash(&txid).unwrap();
    assert!(m.place(&ATTESTATION, &tx_hash, &e.inclusion).is_err());

    // Relay in two rounds; the second sends the rest.
    let (from, to) = m.relay(5).unwrap();
    assert_eq!((from, to), (top + 1, top + 6));
    let (from, to) = m.relay(u64::MAX).unwrap();
    assert_eq!((from, to), (top + 6, node.height()));
    assert_eq!(m.tip_height().unwrap(), node.height() - 1);
    assert_eq!(lez.0.borrow().submitted as u64, node.height() - 1 - top);
    // Nothing left to relay.
    assert_eq!(m.relay(10).unwrap(), (node.height(), node.height()));

    // The attestation places the payment where the node does.
    let placed = m.place(&ATTESTATION, &tx_hash, &e.inclusion).unwrap();
    assert_eq!((placed.height, placed.block_hash, placed.confirmations), (e.height, e.block_hash, 11));

    // Its root, as the module writes it: hashes in hex, difficulty as a string.
    let head = view::to_json(&m.head(&ATTESTATION).unwrap(), None).unwrap();
    assert_eq!(head["chain"]["tip"]["height"], node.height() - 1);
    assert!(head["chain"]["tip"]["hash"].as_str().is_some_and(|h| h.len() == 64));
    assert!(head["chain"]["tip"]["cumulative_difficulty"].as_str().is_some());
    // Evidence round-trips as the borsh another module decodes.
    let back: monero_attestation_module::Evidence = borsh::from_slice(&borsh::to_vec(&e).unwrap()).unwrap();
    assert_eq!(back, e);
}

/// A relayer's standing on a fraud-proof attestation, read from its stake
/// record, and the account it relays for, set by the module as the
/// configured account.
#[test]
fn a_relayer_reads_and_sets_whom_it_relays_for() {
    let sim = monero_lightclient::sim::SimChain::new();
    let params = monero_attestation_types::FraudProofParams {
        machine: [1; 32],
        challenge_window: 1000,
        response_window: 1000,
        stake: 5000,
        burn_bps: 5000,
        withdraw_delay: 1000,
        challenger_bond: 100,
        split: 16,
    };
    let mut att = Attestation::from_chain(sim.chain, PowMode::FraudProof(params), 1000, now());
    att.stake(&RELAYER, now()).unwrap();
    let lez = MemoryLez::of(&att);
    let config = Config {
        network: "regtest".into(),
        account: hex::encode(RELAYER),
        attestation: hex::encode(ATTESTATION),
        ..Config::default()
    };
    let m = MoneroAttestation { node: NoNode, lez: lez.clone(), config };

    let s = m.relayer(&ATTESTATION, &RELAYER).unwrap().unwrap();
    assert_eq!((s.amount, s.pending, s.claimed, s.finalized, s.acts_for), (5000, 0, 0, 0, None));
    assert_eq!(m.relayer(&ATTESTATION, &[9; 32]).unwrap(), None);
    let bridge = [0xb7; 32];
    m.set_acts_for(Some(bridge)).unwrap();
    assert_eq!(lez.0.borrow().submitted, 1);
    let s = m.relayer(&ATTESTATION, &RELAYER).unwrap().unwrap();
    assert_eq!(s.acts_for, Some(bridge));
    let v = monero_attestation_module::relayer_json(&RELAYER, Some(&s));
    assert_eq!(v["actsFor"], hex::encode(bridge));
    assert_eq!(
        (v["staked"].as_bool(), v["status"].as_str(), v["amount"].as_str()),
        (Some(true), Some("active"), Some("5000"))
    );
    assert_eq!(monero_attestation_module::relayer_json(&[9; 32], None)["staked"], false);
    m.set_acts_for(None).unwrap();
    assert_eq!(m.relayer(&ATTESTATION, &RELAYER).unwrap().unwrap().acts_for, None);
}
