//! `FinalizeAll`'s batch: a send the wallet refuses for want of cycles is sent
//! again with half the claims, and the size that went through is remembered
//! (`duties::finalize_in_steps`), against a sender that refuses above a size.
//!
//! `cargo test --no-default-features --test finalize_batch`

use monero_attestation_module::duties::{finalize_in_steps, out_of_cycles, FinalizeNote, FINALIZE_BATCH};
use monero_attestation_types::ClaimId;

/// What lez_core says when the wallet's simulation runs out of cycles.
const REFUSED: &str = "lez_core: not sent: send_generic_public_transaction: wallet FFI error 26";

fn claims(n: usize) -> Vec<ClaimId> {
    (0..n).map(|i| [i as u8 + 1; 32]).collect()
}

/// A sender that refuses more than `cap` claims, remembering each try.
struct Wallet {
    cap: usize,
    tries: Vec<Vec<ClaimId>>,
}

impl Wallet {
    fn send(&mut self, ids: &[ClaimId]) -> Result<usize, String> {
        self.tries.push(ids.to_vec());
        if ids.len() > self.cap {
            Err(REFUSED.to_owned())
        } else {
            Ok(ids.len())
        }
    }

    fn sizes(&self) -> Vec<usize> {
        self.tries.iter().map(Vec::len).collect()
    }
}

#[test]
fn the_refusal_is_recognised_whatever_words_say_it() {
    assert!(out_of_cycles(REFUSED));
    assert!(out_of_cycles("send_generic_public_transaction: wallet FFI error 26"));
    assert!(out_of_cycles("SimulatedRevert(\"Execution exceeded its cycle budget of 16435 cycles\")"));
    assert!(out_of_cycles("Execution exceeded its cycle budget of 17231 cycles"));
    assert!(!out_of_cycles("lez_core: not sent: send_generic_public_transaction: wallet FFI error 2"));
    assert!(!out_of_cycles("wallet FFI error 260"), "26 followed by a digit is another code");
    assert!(!out_of_cycles("lez_core: transaction abc not included"));
    assert!(!out_of_cycles("finalizing refused: NotFinalYet"));
}

/// The sizes a batch is tried at from `start` down, until one is at most `cap`.
fn halving(start: usize, cap: usize) -> Vec<usize> {
    let mut sizes = vec![start];
    while *sizes.last().unwrap() > cap.max(1) {
        sizes.push((sizes.last().unwrap() / 2).max(1));
    }
    sizes
}

/// One pass: finalize what is ready, through `w`.
fn pass(note: &mut FinalizeNote, ready: &[ClaimId], w: &mut Wallet) -> Result<usize, String> {
    finalize_in_steps(note, ready, |ids| w.send(ids)).map(|(n, _)| n)
}

#[test]
fn a_refused_batch_is_sent_again_with_half_the_claims_the_oldest() {
    let ready = claims(4 * FINALIZE_BATCH);
    let mut note = FinalizeNote::default();
    let mut w = Wallet { cap: 3, tries: Vec::new() };
    let n = pass(&mut note, &ready, &mut w).unwrap();
    let expected = halving(FINALIZE_BATCH, 3);
    assert_eq!(w.sizes(), expected);
    assert_eq!(n, *expected.last().unwrap());
    for t in &w.tries {
        assert_eq!(t[..], ready[..t.len()], "each try holds the oldest claims");
    }
    // What went through is where the next pass starts, doubled by the
    // success (a full batch proves a bigger one may do).
    assert_eq!(note.batch(), (2 * n).min(FINALIZE_BATCH));
    assert!(note.json().is_null());
}

#[test]
fn a_batch_grows_back_by_doubling_after_full_successes_up_to_the_limit() {
    let ready = claims(4 * FINALIZE_BATCH);
    let mut note = FinalizeNote::default();
    // Refused down to one claim, which goes through.
    let mut w = Wallet { cap: 1, tries: Vec::new() };
    assert_eq!(pass(&mut note, &ready, &mut w).unwrap(), 1);
    assert_eq!(note.batch(), 2);
    // The wallet takes any now: each pass is full, and doubles the next.
    let mut w = Wallet { cap: usize::MAX, tries: Vec::new() };
    let mut sizes = Vec::new();
    for _ in 0..8 {
        sizes.push(pass(&mut note, &ready, &mut w).unwrap());
    }
    let mut want = vec![2];
    while *want.last().unwrap() < FINALIZE_BATCH {
        want.push((want.last().unwrap() * 2).min(FINALIZE_BATCH));
    }
    want.resize(8, FINALIZE_BATCH);
    assert_eq!(sizes, want);
    assert!(sizes.iter().all(|n| *n <= FINALIZE_BATCH), "never above the limit: {sizes:?}");
    assert!(w.tries.iter().all(|t| t.len() <= FINALIZE_BATCH));
}

#[test]
fn a_pass_with_fewer_claims_ready_than_the_batch_does_not_grow_it() {
    let mut note = FinalizeNote::default();
    let mut w = Wallet { cap: 1, tries: Vec::new() };
    pass(&mut note, &claims(FINALIZE_BATCH), &mut w).unwrap();
    let batch = note.batch();
    assert_eq!(batch, 2);
    // One claim went through and was not a full batch: nothing proven.
    let mut w = Wallet { cap: usize::MAX, tries: Vec::new() };
    assert_eq!(pass(&mut note, &claims(1), &mut w).unwrap(), 1);
    assert_eq!(note.batch(), batch);
    // Fewer ready than the batch, and refused: halved from what was tried.
    let mut w = Wallet { cap: 1, tries: Vec::new() };
    assert_eq!(pass(&mut note, &claims(2), &mut w).unwrap(), 1);
    assert_eq!(w.sizes(), [2, 1]);
}

#[test]
fn one_claim_refused_is_the_error_and_the_batch_stays_at_one() {
    let ready = claims(2 * FINALIZE_BATCH);
    let mut note = FinalizeNote::default();
    let mut w = Wallet { cap: 0, tries: Vec::new() };
    let e = pass(&mut note, &ready, &mut w).unwrap_err();
    assert_eq!(e, REFUSED, "the wallet's own words");
    assert_eq!(w.sizes(), halving(FINALIZE_BATCH, 0), "down to 1, and no further");
    assert_eq!(*w.sizes().last().unwrap(), 1);
    assert_eq!(note.batch(), 1);
    // The next pass starts from one: a single try.
    let mut w = Wallet { cap: 0, tries: Vec::new() };
    pass(&mut note, &ready, &mut w).unwrap_err();
    assert_eq!(w.sizes(), [1]);
    // The wallet takes one: it goes through, and the batch grows again.
    let mut w = Wallet { cap: 1, tries: Vec::new() };
    assert_eq!(pass(&mut note, &ready, &mut w).unwrap(), 1);
    assert_eq!(note.batch(), 2);
}

#[test]
fn only_a_refusal_for_cycles_is_tried_again() {
    let ready = claims(FINALIZE_BATCH);
    for other in [
        "lez_core: not sent: send_generic_public_transaction: wallet FFI error 2",
        "lez_core: transaction abc not included",
        "finalizing refused: NotFinalYet",
        "lez_core: call timed out",
    ] {
        let mut note = FinalizeNote::default();
        let mut tries = 0;
        let r = finalize_in_steps(&mut note, &ready, |_| -> Result<(), String> {
            tries += 1;
            Err(other.to_owned())
        });
        assert_eq!(r.unwrap_err(), other);
        assert_eq!(tries, 1, "{other}: no second send");
        assert_eq!(note.batch(), FINALIZE_BATCH, "{other}: the batch is not shrunk by what is not a cycle refusal");
    }
}

#[test]
fn a_failure_is_kept_for_the_status_until_a_finalizing_goes_through() {
    let ready = claims(FINALIZE_BATCH);
    let mut note = FinalizeNote::default();
    assert!(note.json().is_null(), "nothing failed yet");
    note.failed(REFUSED.to_owned(), 5, 1_000);
    note.failed(REFUSED.to_owned(), 7, 2_000);
    let v = note.json();
    assert_eq!(v["error"], REFUSED);
    assert_eq!(v["failures"], 2);
    assert_eq!(v["since"], 1_000, "since the first of the failures in a row");
    assert_eq!(v["waiting"], 7);
    assert_eq!(v["batch"], FINALIZE_BATCH);
    let mut w = Wallet { cap: usize::MAX, tries: Vec::new() };
    pass(&mut note, &ready, &mut w).unwrap();
    assert!(note.json().is_null(), "a finalizing went through");
}
