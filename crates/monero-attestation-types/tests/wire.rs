//! The attestation's wire format: message tags stay put as messages are
//! added, and the vault and burn sink are the accounts the guest uses.

use monero_attestation_types::{
    burn_account, burn_seed, pda, state_account, vault_account, AttestationMessage, CacheWork, Claim, HeaderWork,
    PowMode,
};
use monero_lightclient::fraud::CacheCommit;

fn tag(m: &AttestationMessage) -> u8 {
    borsh::to_vec(m).unwrap()[0]
}

#[test]
fn message_tags_are_stable() {
    use AttestationMessage::*;
    let c = || vec![Claim { key: vec![1], value: None }];
    let d = ([1; 32], [2; 32]);
    let messages = [
        Initialize { checkpoint: vec![], now: 0, pow: PowMode::Unchecked },
        Submit { now: 0, header: vec![], tx_root: [0; 32], tx_count: 1, claims: c() },
        Prune { blocks: vec![], claims: c() },
        Expect { root: vec![], claims: c() },
        Apply { key: vec![], expect: None, write: monero_attestation_types::Write::Keep },
        Check { key: vec![], value: None },
        Stake { relayer: [1; 32], now: 0, claims: c() },
        Unstake { relayer: [1; 32], now: 0, claims: c() },
        Withdraw { relayer: [1; 32], now: 0, claims: c() },
        ClaimCache {
            claimant: [1; 32],
            now: 0,
            work: CacheWork { key: [0; 32], commit: CacheCommit { root: [0; 32], programs: [0; 32] }, steps: 1 },
            programs: vec![],
            claims: c(),
        },
        ClaimHeader {
            claimant: [1; 32],
            now: 0,
            header: vec![],
            tx_root: [0; 32],
            tx_count: 1,
            work: HeaderWork { r: [0; 32], steps: 1, cache: [0; 32], parent: None },
            claims: c(),
        },
        Challenge { challenger: [2; 32], now: 0, claim: [1; 32], claims: c() },
        Bisect { caller: [1; 32], now: 0, dispute: d, roots: vec![], claims: c() },
        Choose { caller: [2; 32], now: 0, dispute: d, index: 0, claims: c() },
        OneStep { caller: [1; 32], now: 0, dispute: d, witness: vec![], claims: c() },
        Concede { caller: [1; 32], now: 0, dispute: d, claims: c() },
        Timeout { now: 0, dispute: d, claims: c() },
        CloseDispute { dispute: d, claims: c() },
        Finalize { now: 0, claim: [1; 32], claims: c() },
        DropClaim { claim: [1; 32], claims: c() },
        ProveStep {
            caller: [1; 32],
            now: 0,
            dispute: d,
            from: [3; 32],
            witness: vec![],
            programs: Some((CacheCommit { root: [0; 32], programs: [0; 32] }, vec![])),
            claims: c(),
        },
        StepVerdict {
            caller: [1; 32],
            now: 0,
            dispute: d,
            verdict: monero_attestation_types::StepVerdict {
                machine: [0; 32],
                from: [3; 32],
                to: [4; 32],
                cache: None,
            },
            claims: c(),
        },
        SetActsFor { relayer: [1; 32], acts_for: Some([7; 32]), claims: c() },
        ClaimHeaders {
            claimant: [1; 32],
            now: 0,
            headers: vec![monero_attestation_types::ClaimedHeader {
                header: vec![],
                tx_root: [0; 32],
                tx_count: 1,
                work: HeaderWork { r: [0; 32], steps: 1, cache: [0; 32], parent: None },
            }],
            claims: c(),
        },
        FinalizeAll { now: 0, ids: vec![[1; 32]], claims: c() },
        ExpectAtLeast { config: [0; 32], min_tip_height: 1, main: vec![(1, [2; 32])], claims: c() },
        AdmitBurnSink,
    ];
    // Tags 0 to 21 were v0.1's, 22 to 25 v0.2's; v0.3 appended the rest.
    assert_eq!(tag(&messages[21]), 21);
    assert_eq!(tag(&messages[25]), 25);
    for (i, m) in messages.iter().enumerate() {
        assert_eq!(usize::from(tag(m)), i, "{m:?}");
        let back: AttestationMessage = borsh::from_slice(&borsh::to_vec(m).unwrap()).unwrap();
        assert_eq!(&back, m);
        let claims = m.claims();
        assert_eq!(
            claims.is_some(),
            !matches!(m, Initialize { .. } | Apply { .. } | Check { .. } | AdmitBurnSink),
            "{m:?}"
        );
        assert!(claims.is_none_or(|c| c.len() == 1));
    }
}

#[test]
fn the_vault_is_the_root_and_the_burn_sink_is_its_own_pda() {
    let program = [9; 32];
    assert_eq!(vault_account(&program), state_account(&program));
    assert_eq!(burn_account(&program), pda(&program, &burn_seed()));
    assert_ne!(burn_account(&program), vault_account(&program));
    assert_eq!(&burn_seed()[..5], b"burn\0");
}

#[test]
fn the_finalize_event_selector_is_its_name_hashed() {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(b"monero_attestation::HeaderFinalized");
    assert_eq!(monero_attestation_types::HEADER_FINALIZED[..], h[..8]);
}
