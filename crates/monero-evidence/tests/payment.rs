//! Payment proofs on synthetic transactions, cross-checked with monero-wallet's scanner.

mod common;

use common::{rng, subaddress, wallet_scan};
use curve25519_dalek::{constants::EIGHT_TORSION, EdwardsPoint};
use monero_evidence::{
    key_image::key_image,
    keys::decode_point,
    payment::{message, verify_payment, OutputProof},
    sim::{random_key_image, SimTxBuilder, SimWallet},
    Error,
};

fn msg() -> [u8; 32] {
    message(b"test", b"deposit 1")
}

#[test]
fn proof_matches_what_the_wallet_sees() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let bob = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 1_234_567_890_123)
        .pay(bob.address(), 42)
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    assert_eq!(parsed.hash, tx.hash);

    let paid = verify_payment(&parsed, &tx.prove_output(0, &msg(), &mut rng), &alice.address(), &msg()).unwrap();
    assert_eq!(paid.amount, 1_234_567_890_123);
    assert_eq!(paid.one_time_key, tx.one_time_keys[0]);

    // monero-wallet finds the same output with the same amount, and its
    // one-time secret gives the key image the bridge would register.
    let seen = wallet_scan(&alice, &tx, &[]);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].index_in_transaction(), 0);
    assert_eq!(seen[0].commitment().amount, paid.amount);
    let x = alice.spend_secret + seen[0].key_offset().into();
    assert_eq!(alice.output_secret(&tx, 0), x);
    assert_eq!(EdwardsPoint::mul_base(&x).compress().to_bytes(), paid.one_time_key);
    let _ = key_image(&x);

    let paid_bob = verify_payment(&parsed, &tx.prove_output(1, &msg(), &mut rng), &bob.address(), &msg()).unwrap();
    assert_eq!(paid_bob.amount, 42);
    assert_eq!(wallet_scan(&bob, &tx, &[])[0].commitment().amount, 42);
}

#[test]
fn additional_keys_and_subaddresses() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let sub = subaddress(&alice, 0, 3);
    let reserve = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(sub, 5_000)
        .pay(reserve.address(), 7_000)
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    assert!(parsed.additional_public_keys.is_some());
    let p0 = tx.prove_output(0, &msg(), &mut rng);
    assert_eq!(verify_payment(&parsed, &p0, &sub, &msg()).unwrap().amount, 5_000);
    let p1 = tx.prove_output(1, &msg(), &mut rng);
    assert_eq!(verify_payment(&parsed, &p1, &reserve.address(), &msg()).unwrap().amount, 7_000);
    let seen = wallet_scan(&alice, &tx, &[(0, 3)]);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].commitment().amount, 5_000);
    let seen = wallet_scan(&reserve, &tx, &[]);
    assert_eq!(reserve.output_secret(&tx, 1), reserve.spend_secret + seen[0].key_offset().into());
}

#[test]
fn proving_from_get_tx_key_output() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let sub = subaddress(&alice, 1, 0);
    let bob = SimWallet::random(&mut rng);
    for additional in [false, true] {
        let mut b = SimTxBuilder::new().spend(random_key_image(&mut rng)).pay(bob.address(), 9).pay(alice.address(), 8);
        if additional {
            b = b.pay(sub, 7);
        }
        let tx = b.build(&mut rng);
        let parsed = tx.evidence.parse().unwrap();
        for (i, (to, amount)) in [(bob.address(), 9), (alice.address(), 8), (sub, 7)].into_iter().enumerate() {
            if !additional && i == 2 {
                continue;
            }
            let p = OutputProof::prove_from_tx_key(&parsed, i as u32, &tx.tx_key, &to, &msg(), &mut rng).unwrap();
            assert_eq!(verify_payment(&parsed, &p, &to, &msg()).unwrap().amount, amount);
        }
        // Not Bob's output.
        assert!(OutputProof::prove_from_tx_key(&parsed, 1, &tx.tx_key, &bob.address(), &msg(), &mut rng).is_err());
        assert_eq!(
            OutputProof::prove_from_tx_key(&parsed, 0, &tx.tx_key[..31], &bob.address(), &msg(), &mut rng),
            Err(Error::NonCanonicalScalar)
        );
    }
}

#[test]
fn a_proof_is_bound_to_its_message_output_and_address() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let bob = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(bob.address(), 200)
        .additional_keys()
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    let proof = tx.prove_output(0, &msg(), &mut rng);
    // Another message: the proof cannot be replayed for another purpose.
    let other = message(b"test", b"deposit 2");
    assert_eq!(verify_payment(&parsed, &proof, &alice.address(), &other), Err(Error::BadPaymentProof));
    // Another address.
    assert_eq!(verify_payment(&parsed, &proof, &bob.address(), &msg()), Err(Error::BadPaymentProof));
    // Another output.
    let mut moved = proof;
    moved.index = 1;
    assert_eq!(verify_payment(&parsed, &moved, &alice.address(), &msg()), Err(Error::TxPublicKeyNotFound));
    moved.tx_pubkey = tx.tx_pubkeys[1];
    assert_eq!(verify_payment(&parsed, &moved, &alice.address(), &msg()), Err(Error::BadPaymentProof));
    // A forged derivation.
    let mut forged = proof;
    forged.derivation = EdwardsPoint::mul_base(&curve25519_dalek::Scalar::ONE).compress().to_bytes();
    assert_eq!(verify_payment(&parsed, &forged, &alice.address(), &msg()), Err(Error::BadPaymentProof));
    // A torsioned derivation with the same responses.
    let mut torsioned = proof;
    torsioned.derivation = (decode_point(&proof.derivation).unwrap() + EIGHT_TORSION[1]).compress().to_bytes();
    assert_eq!(verify_payment(&parsed, &torsioned, &alice.address(), &msg()), Err(Error::BadPaymentProof));
    // Unreduced response.
    let mut unreduced = proof;
    unreduced.s = [0xff; 32];
    assert_eq!(verify_payment(&parsed, &unreduced, &alice.address(), &msg()), Err(Error::NonCanonicalScalar));
    // Out of range.
    let mut far = proof;
    far.index = 2;
    assert_eq!(verify_payment(&parsed, &far, &alice.address(), &msg()), Err(Error::OutputIndexOutOfRange));
}

#[test]
fn amount_and_view_tag_must_be_usable_by_the_recipient() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let other = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(other.address(), 1)
        .corrupt_amount(0)
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    let p = tx.prove_output(0, &msg(), &mut rng);
    assert_eq!(verify_payment(&parsed, &p, &alice.address(), &msg()), Err(Error::CommitmentMismatch));

    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(other.address(), 1)
        .corrupt_view_tag(0)
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    let p = tx.prove_output(0, &msg(), &mut rng);
    assert_eq!(verify_payment(&parsed, &p, &alice.address(), &msg()), Err(Error::ViewTagMismatch));
    // The wallet indeed skips it.
    assert!(wallet_scan(&alice, &tx, &[]).is_empty());
}

#[test]
fn torsioned_or_invalid_address_is_rejected() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(alice.address(), 100)
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    let p = tx.prove_output(0, &msg(), &mut rng);
    let mut torsioned = alice.address();
    torsioned.spend = (decode_point(&torsioned.spend).unwrap() + EIGHT_TORSION[1]).compress().to_bytes();
    assert_eq!(verify_payment(&parsed, &p, &torsioned, &msg()), Err(Error::TorsionedPoint));
    let mut identity = alice.address();
    identity.view = EdwardsPoint::default().compress().to_bytes();
    assert_eq!(verify_payment(&parsed, &p, &identity, &msg()), Err(Error::IdentityPoint));
}

#[test]
fn timelocks_are_flagged_and_trailing_bytes_rejected() {
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(alice.address(), 100)
        .unlock_time(10_000_000)
        .build(&mut rng);
    assert!(tx.evidence.parse().unwrap().timelocked);

    let mut tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(alice.address(), 100)
        .build(&mut rng);
    tx.evidence.pruned_tx.push(0);
    assert_eq!(tx.evidence.parse(), Err(Error::TrailingBytes));
}

#[test]
fn address_strings() {
    use monero_evidence::keys::{Address, Network};
    // Monero's donation address.
    let s = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    let a = Address::parse(Network::Mainnet, s).unwrap();
    assert!(!a.subaddress);
    assert_eq!(Address::parse(Network::Stagenet, s), Err(Error::InvalidAddress));
}

#[test]
fn subaddress_paid_with_the_main_key() {
    // wallet2's usual shape for a single subaddress destination: R = rD, no additional keys.
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let sub = subaddress(&alice, 2, 5);
    let tx =
        SimTxBuilder::new().spend(random_key_image(&mut rng)).pay(sub, 4_000).subaddress_main_key().build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    assert!(parsed.additional_public_keys.is_none());
    let p = tx.prove_output(0, &msg(), &mut rng);
    assert_eq!(verify_payment(&parsed, &p, &sub, &msg()).unwrap().amount, 4_000);
    let p = OutputProof::prove_from_tx_key(&parsed, 0, &tx.tx_key, &sub, &msg(), &mut rng).unwrap();
    assert_eq!(verify_payment(&parsed, &p, &sub, &msg()).unwrap().amount, 4_000);
    let seen = wallet_scan(&alice, &tx, &[(2, 5)]);
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].commitment().amount, 4_000);
}

#[test]
fn change_of_a_subaddress_payment_is_proven_by_the_receiver() {
    // Paying a single subaddress publishes R = rD; the sender's change is
    // derived as aR, so r cannot prove it, but the sender's view key can.
    let mut rng = rng();
    let (alice, reserve) = (SimWallet::random(&mut rng), SimWallet::random(&mut rng));
    let sub = subaddress(&alice, 0, 1);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(sub, 4_000)
        .change(&reserve, 6_000)
        .subaddress_main_key()
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    let own = reserve.address();
    assert!(OutputProof::prove_from_tx_key(&parsed, 1, &tx.tx_key, &own, &msg(), &mut rng).is_err());
    let p = tx.prove_received(1, &reserve, &msg(), &mut rng);
    assert!(p.by_receiver);
    assert_eq!(verify_payment(&parsed, &p, &own, &msg()).unwrap().amount, 6_000);
    // Bound to its message, and only the view key's owner can make it.
    assert_eq!(verify_payment(&parsed, &p, &own, &[9; 32]), Err(Error::BadPaymentProof));
    let stranger = SimWallet::random(&mut rng);
    assert!(OutputProof::prove_received(&parsed, 1, &stranger.view_secret, &own, &msg(), &mut rng).is_err());
    // A sender proof relabelled as a receiver proof does not verify.
    let sent = tx.prove_output(0, &msg(), &mut rng);
    let relabelled = OutputProof { by_receiver: true, ..sent };
    assert!(verify_payment(&parsed, &relabelled, &sub, &msg()).is_err());
    // A receiver proof also works for an ordinary payment.
    let plain = SimTxBuilder::new().spend(random_key_image(&mut rng)).pay(own, 1_000).build(&mut rng);
    let p = plain.prove_received(0, &reserve, &msg(), &mut rng);
    assert_eq!(verify_payment(&plain.evidence.parse().unwrap(), &p, &own, &msg()).unwrap().amount, 1_000);
}

#[test]
fn additional_keys_without_a_main_key_are_ignored() {
    // Wallets skip a transaction with no tag 0x01 key, so its outputs never
    // reach the reserve: they must not count as paid.
    let mut rng = rng();
    let alice = SimWallet::random(&mut rng);
    let bob = SimWallet::random(&mut rng);
    let tx = SimTxBuilder::new()
        .spend(random_key_image(&mut rng))
        .pay(alice.address(), 100)
        .pay(bob.address(), 1)
        .additional_keys()
        .omit_main_key()
        .build(&mut rng);
    let parsed = tx.evidence.parse().unwrap();
    assert!(parsed.tx_public_keys.is_empty() && parsed.additional_public_keys.is_none());
    let r = curve25519_dalek::Scalar::from_canonical_bytes(tx.secrets[0]).unwrap();
    assert_eq!(OutputProof::prove(&parsed, 0, &r, &alice.address(), &msg(), &mut rng), Err(Error::TxPublicKeyNotFound));
    assert!(wallet_scan(&alice, &tx, &[]).is_empty());
}
