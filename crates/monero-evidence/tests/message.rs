//! Message signatures with a wallet's spend key.

use monero_evidence::{message::MessageSignature, sim::SimWallet, Error};
use rand::{rngs::StdRng, SeedableRng};

#[test]
fn a_spend_key_signature_verifies_only_for_its_message_and_address() {
    let mut rng = StdRng::seed_from_u64(7);
    let wallet = SimWallet::random(&mut rng);
    let other = SimWallet::random(&mut rng);
    let sig = wallet.sign(b"hello", &mut rng);
    assert_eq!(sig.verify(&wallet.address(), b"hello"), Ok(()));
    assert_eq!(sig.verify(&wallet.address(), b"hellp"), Err(Error::BadSignature));
    assert_eq!(sig.verify(&other.address(), b"hello"), Err(Error::BadSignature));
    // The string form round-trips; anything else is malformed.
    let s = sig.encode();
    assert!(s.starts_with("SigV2"));
    assert_eq!(MessageSignature::parse(&s), Ok(sig));
    assert_eq!(MessageSignature::parse(&s[1..]), Err(Error::MalformedSignature));
    assert_eq!(MessageSignature::parse("SigV1abc"), Err(Error::MalformedSignature));
}
