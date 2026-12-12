//! Key image proofs.

mod common;

use common::rng;
use curve25519_dalek::{constants::EIGHT_TORSION, EdwardsPoint, Scalar};
use monero_evidence::{
    key_image::{key_image, KeyImageProof},
    keys::decode_point,
    Error,
};

fn random_x() -> Scalar {
    let mut r = rng();
    let mut wide = [0u8; 64];
    rand::RngCore::fill_bytes(&mut r, &mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

#[test]
fn proves_and_verifies() {
    let x = random_x();
    let (p, ki, proof) = KeyImageProof::prove(&x, &mut rng());
    assert_eq!(ki, key_image(&x));
    proof.verify(&p, &ki).unwrap();
    assert_eq!(KeyImageProof::from_bytes(&proof.to_bytes()), proof);
}

#[test]
fn wrong_key_or_image_fails() {
    let x = random_x();
    let (p, ki, proof) = KeyImageProof::prove(&x, &mut rng());
    let (p2, ki2, _) = KeyImageProof::prove(&(x + Scalar::ONE), &mut rng());
    assert_eq!(proof.verify(&p2, &ki), Err(Error::BadKeyImageProof));
    assert_eq!(proof.verify(&p, &ki2), Err(Error::BadKeyImageProof));
    let mut bad = proof;
    bad.r[0] ^= 1;
    assert_eq!(bad.verify(&p, &ki), Err(Error::BadKeyImageProof));
    // A non-canonical response is refused (s + l encodes the same scalar).
    let mut unreduced = proof;
    unreduced.r = [0xff; 32];
    assert_eq!(unreduced.verify(&p, &ki), Err(Error::BadKeyImageProof));
}

#[test]
fn torsioned_key_image_is_refused() {
    // A key image with a torsion component would never match the one a real
    // spend publishes, so registering it would hide the spend.
    let x = random_x();
    let (p, ki, proof) = KeyImageProof::prove(&x, &mut rng());
    for t in &EIGHT_TORSION[1..] {
        let bad = (decode_point(&ki).unwrap() + t).compress().to_bytes();
        assert_eq!(proof.verify(&p, &bad), Err(Error::InvalidKeyImage));
    }
    assert_eq!(proof.verify(&p, &EdwardsPoint::default().compress().to_bytes()), Err(Error::InvalidKeyImage));
}

/// monero-oxide's one-member ring signature check, which `verify` replaces
/// with a direct one.
fn by_ring_signature(proof: &KeyImageProof, one_time_key: &[u8; 32], key_image: &[u8; 32]) -> bool {
    use monero_oxide::{ed25519::CompressedPoint, ring_signatures::RingSignature};
    let ki_ok = monero_evidence::keys::decode_public_key(key_image).is_ok() && decode_point(one_time_key).is_ok();
    let sig = proof.to_bytes();
    let Ok(sig) = RingSignature::read(1, &mut sig.as_slice()) else { return false };
    ki_ok && sig.verify(key_image, &[CompressedPoint::from(*one_time_key)], &CompressedPoint::from(*key_image))
}

#[test]
fn verification_matches_monero_oxide() {
    let mut r = rng();
    for i in 0..40u8 {
        let x = random_x() + Scalar::from(u64::from(i));
        let (p, ki, proof) = KeyImageProof::prove(&x, &mut r);
        let (p2, ki2, proof2) = KeyImageProof::prove(&(x + Scalar::ONE), &mut r);
        let mut flipped = proof;
        flipped.c[usize::from(i) % 32] ^= 1 << (i % 8);
        let torsioned = (decode_point(&ki).unwrap() + EIGHT_TORSION[usize::from(i % 7) + 1]).compress().to_bytes();
        for (proof, p, ki) in [
            (proof, p, ki),
            (proof, p2, ki),
            (proof, p, ki2),
            (proof2, p, ki),
            (flipped, p, ki),
            (proof, p, torsioned),
            (proof, ki, p),
        ] {
            assert_eq!(proof.verify(&p, &ki).is_ok(), by_ring_signature(&proof, &p, &ki));
        }
    }
}

#[test]
fn proof_does_not_transfer_to_another_output() {
    // The same secret on another one-time key gives another key image.
    let x = random_x();
    let (p, ki, proof) = KeyImageProof::prove(&x, &mut rng());
    let other_p = (decode_point(&p).unwrap() + EdwardsPoint::mul_base(&Scalar::ONE)).compress().to_bytes();
    assert!(proof.verify(&other_p, &ki).is_err());
}
