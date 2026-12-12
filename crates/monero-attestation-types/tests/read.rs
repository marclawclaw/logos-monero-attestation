//! Reading the attestation from another program: an `Expect` holds only
//! while the root does not move; an `ExpectAtLeast` of an inclusion holds
//! as headers land, and fails once the block leaves the main chain.
#![cfg(feature = "devnet")]

use std::collections::BTreeMap;

use monero_attestation_types::{
    at_least_checks, devnet::Relay, dry_run, expect_at_least, main_key, AtLeast, Attestation, AttestationClaims,
    AttestationHead, AttestationMessage, Claim, PowMode,
};
use monero_lightclient::{chain::ChainView, store::StoredKey, Error};

/// An attestation as the program keeps it: the root and the records.
struct Program {
    head: AttestationHead,
    records: BTreeMap<StoredKey, Vec<u8>>,
}

impl Program {
    fn of(att: &Attestation) -> Self {
        Program { head: att.head(), records: att.records().into_iter().map(|(k, v)| (k, v.unwrap())).collect() }
    }

    fn root(&self) -> Vec<u8> {
        borsh::to_vec(&self.head).unwrap()
    }

    /// Whether each record holds its claim, as the records' `Check`s see it.
    fn holds(&self, claims: &[Claim]) -> bool {
        claims.iter().all(|c| self.records.get(&c.key) == c.value.as_ref())
    }

    /// Whether the root takes the message, as the guest does.
    fn takes(&self, m: &AttestationMessage) -> Result<(), AtLeast> {
        match m {
            AttestationMessage::Expect { root, claims } => {
                if *root != self.root() || !self.holds(claims) {
                    return Err(AtLeast::BadClaims);
                }
                Ok(())
            }
            AttestationMessage::ExpectAtLeast { config, min_tip_height, main, claims } => {
                let checks = at_least_checks(&self.head, config, *min_tip_height, main, claims)?;
                if self.holds(&checks) {
                    Ok(())
                } else {
                    Err(AtLeast::BadClaims)
                }
            }
            m => panic!("{m:?}"),
        }
    }
}

/// LEZ time, past the devnet chain's blocks (milliseconds).
const NOW: u64 = (monero_attestation_types::devnet::START + 1_000_000) * 1000;

/// A private-style read, built on the state as it was and landing after
/// another header: `Expect` goes stale, `ExpectAtLeast` still passes, with
/// confirmations only grown. A reorganisation that takes the block off the
/// main chain fails it.
#[test]
fn an_inclusion_read_holds_as_headers_land() {
    let cp = monero_attestation_types::devnet::checkpoint();
    let mut att = cp.start(PowMode::Unchecked, NOW).unwrap();
    let mut relay = Relay::at(&cp);
    let tx = [0x42; 32];
    let h = relay.next(&[tx]);
    let block = relay.last;
    att.submit_header(&h.header, &h.tx_root, h.tx_count, NOW).unwrap();

    // The read, as a program's dry run makes it: the block is the tip, so
    // it uses no record at all.
    let program = Program::of(&att);
    let proof = relay.prove_in(&block, &tx).unwrap();
    let fetch = |k: &[u8]| Ok::<_, ()>(program.records.get(k).cloned());
    let (place, _, claims) = dry_run(&program.head, fetch, |a| a.verify_inclusion(&tx, &proof)).unwrap();
    let place = place.unwrap();
    assert_eq!(place.confirmations, 1);
    let read = AttestationClaims { root: program.root(), claims };
    let exact = AttestationMessage::Expect { root: read.root.clone(), claims: read.claims.clone() };
    let at_least = expect_at_least(&read, vec![(place.height, place.block_hash)]).unwrap();
    assert_eq!(program.takes(&exact), Ok(()));
    assert_eq!(program.takes(&at_least), Ok(()));
    // What the reading program computed holds on the view it was given.
    assert_eq!(read.view().unwrap().verify_inclusion(&tx, &proof), Ok(place));

    // Another header lands while the read is proven.
    let next = relay.next(&[]);
    att.submit_header(&next.header, &next.tx_root, next.tx_count, NOW).unwrap();
    let program = Program::of(&att);
    assert_eq!(program.takes(&exact), Err(AtLeast::BadClaims), "the exact read is stale");
    assert_eq!(program.takes(&at_least), Ok(()), "the read still holds");
    assert_eq!(att.verify_inclusion(&tx, &proof).unwrap().confirmations, 2);

    // A read of a config other than the attestation's is malformed; one
    // needing a higher tip is refused.
    let AttestationMessage::ExpectAtLeast { config, min_tip_height, main, claims } = at_least.clone() else {
        unreachable!()
    };
    assert_eq!(at_least_checks(&program.head, &[0; 32], min_tip_height, &main, &claims), Err(AtLeast::WrongConfig));
    assert_eq!(
        at_least_checks(&program.head, &config, min_tip_height + 2, &main, &claims),
        Err(AtLeast::Refused(Error::TipTooLow))
    );
    // A main-chain claim the read makes itself must agree.
    let wrong = vec![Claim { key: main_key(place.height), value: Some(vec![0; 32]) }];
    assert_eq!(at_least_checks(&program.head, &config, min_tip_height, &main, &wrong), Err(AtLeast::BadClaims));

    // A heavier fork from below the block takes it off the main chain.
    let mut fork = Relay::at(&cp);
    for _ in 0..3 {
        let f = fork.next(&[]);
        att.submit_header(&f.header, &f.tx_root, f.tx_count, NOW).unwrap();
    }
    assert_eq!(att.chain().tip().hash, fork.last);
    let program = Program::of(&att);
    assert_eq!(program.takes(&at_least), Err(AtLeast::BadClaims), "the block left the main chain");
}
