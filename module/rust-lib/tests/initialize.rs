//! `MoneroAttestation::initialize`: what it sends to start an attestation
//! program, and when it refuses.
//!
//! The attestation program's root is a PDA with no account yet, and
//! `lez_core`'s generic send cannot attach the root PDA's admission
//! evidence. So the configured account's own actor takes the message first
//! (it signs, so the transaction admits it) and the program hands it on to
//! the root by naming the root's seed. The module declares the account as
//! the root of the transaction, then the attestation's root and the records
//! the checkpoint starts with.

use std::cell::{Cell, RefCell};

use monero_attestation_module::{hash, Config, Lez, MoneroAttestation, Node, Result};
use monero_attestation_types::{devnet, record_account, state_account, AttestationMessage, Checkpoint, PowMode};
use serde_json::{json, Value};

const ATT: [u8; 32] = [0xa7; 32];
const ME: [u8; 32] = [0x11; 32];

struct NoNode;

impl Node for NoNode {
    fn json_rpc(&self, method: &str, _: Value) -> Result<Value> {
        Err(format!("no node: {method}"))
    }

    fn endpoint(&self, path: &str, _: Value) -> Result<Value> {
        Err(format!("no node: {path}"))
    }
}

type Sent = (Vec<String>, u64, Vec<bool>, Vec<u8>, Vec<String>);

#[derive(Default)]
struct Recorder {
    sent: RefCell<Vec<Sent>>,
    initialized: Cell<bool>,
}

impl Lez for &Recorder {
    fn send(
        &self,
        accounts: Vec<String>,
        root: u64,
        signers: Vec<bool>,
        message: Vec<u8>,
        actor_programs: Vec<String>,
    ) -> Result<Value> {
        self.sent.borrow_mut().push((accounts, root, signers, message, actor_programs));
        Ok(json!({ "success": true }))
    }

    fn account(&self, id: &str) -> Result<Value> {
        if self.initialized.get() && id == hex::encode(state_account(&ATT)) {
            return Ok(json!({ "nonce": "0", "actor_states": [{ "program": hex::encode(ATT), "data": "00" }] }));
        }
        Ok(Value::Null)
    }

    fn now_ms(&self) -> Result<u64> {
        Ok(devnet::checkpoint().entries.last().unwrap().timestamp * 1000 + 1000)
    }
}

fn module(lez: &Recorder) -> MoneroAttestation<NoNode, &Recorder> {
    MoneroAttestation {
        node: NoNode,
        lez,
        config: Config {
            network: "mainnet".into(),
            account: hex::encode(ME),
            attestation: hex::encode(ATT),
            ..Config::default()
        },
    }
}

#[test]
fn initialize_goes_through_the_signers_own_actor_with_the_records_declared() {
    let lez = Recorder::default();
    let cp: Checkpoint = devnet::checkpoint();
    let bytes = borsh::to_vec(&cp).unwrap();
    module(&lez).initialize(&bytes, PowMode::Unchecked).unwrap();

    let sent = lez.sent.borrow();
    let [(accounts, root, signers, message, programs)] = sent.as_slice() else { panic!("one transaction") };
    // The message goes to the account's own actor, which signs.
    assert_eq!((*root, accounts[0].as_str(), signers[0]), (0, hex::encode(ME).as_str(), true));
    // The attestation's root and each record are declared, unsigned, under the attestation.
    assert_eq!((accounts[1].as_str(), signers[1]), (hex::encode(state_account(&ATT)).as_str(), false));
    let now = devnet::checkpoint().entries.last().unwrap().timestamp * 1000 + 1000;
    let records = cp.start(PowMode::Unchecked, now).unwrap().records();
    assert!(!records.is_empty());
    for (key, _) in &records {
        assert!(accounts.contains(&hex::encode(record_account(&ATT, key))), "record {key:02x?} declared");
    }
    assert_eq!(accounts.len(), 2 + records.len());
    assert!(signers[1..].iter().all(|s| !s));
    assert!(programs.iter().all(|p| p == &hex::encode(ATT)));
    // The message is the checkpoint and the mode, dated as the module dates a send.
    let AttestationMessage::Initialize { checkpoint, now: at, pow } = borsh::from_slice(message).unwrap() else {
        panic!("an Initialize")
    };
    assert_eq!((checkpoint, at, pow), (bytes, now, PowMode::Unchecked));
    assert_eq!(hash(&accounts[0]).unwrap(), ME);
}

#[test]
fn an_initialized_attestation_is_not_started_again_and_a_bad_checkpoint_sends_nothing() {
    let lez = Recorder::default();
    let bytes = borsh::to_vec(&devnet::checkpoint()).unwrap();
    assert!(module(&lez).initialize(b"not a checkpoint", PowMode::Unchecked).unwrap_err().contains("checkpoint"));
    lez.initialized.set(true);
    let e = module(&lez).initialize(&bytes, PowMode::Unchecked).unwrap_err();
    assert!(e.contains("initialized already"), "{e}");
    assert!(lez.sent.borrow().is_empty());
    // No attestation configured, or no account: nothing to start or to start it with.
    lez.initialized.set(false);
    let mut m = module(&lez);
    m.config.attestation.clear();
    assert!(m.initialize(&bytes, PowMode::Unchecked).is_err());
}
