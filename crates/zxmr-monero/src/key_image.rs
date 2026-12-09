//! Key image correctness proofs.
//!
//! An output with one-time key `P = xG` is spent by publishing its key image
//! `I = x Hp(P)`. If the bridge knows `I` before the spend, the spend is
//! visible. The proof that `I` belongs to `P` is a one-member CryptoNote ring
//! signature over the message `I`: a discrete-log equality proof of
//! `log_G P = log_Hp(P) I`. This is exactly the signature `wallet2` attaches to
//! each key image in `export_key_images`, so an operator running a stock
//! Monero wallet can produce it.
//!
//! FCMP++ keeps the key image `x Hp(P)` but changes how outputs are spent;
//! this proof will need to be rechecked against it.

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::{EdwardsPoint, Scalar};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    keys::{decode_point, decode_public_key, decode_scalar},
    payment::OutputSecrets,
    util::{hash_to_point, hash_to_scalar},
    Error, Hash,
};

/// A key image correctness proof: the `(c, r)` signature of a signed key image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct KeyImageProof {
    /// The challenge.
    pub c: Hash,
    /// The response.
    pub r: Hash,
}

impl KeyImageProof {
    /// The proof from the 64-byte signature `wallet2` exports (`c || r`).
    pub fn from_bytes(sig: &[u8; 64]) -> Self {
        KeyImageProof { c: sig[..32].try_into().expect("32 bytes"), r: sig[32..].try_into().expect("32 bytes") }
    }

    /// The 64-byte signature (`c || r`).
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.c);
        out[32..].copy_from_slice(&self.r);
        out
    }

    /// Verify that `key_image` is the key image of the output with one-time key `one_time_key`.
    ///
    /// Both points must be canonical; the key image must also be torsion-free
    /// and not the identity, as Monero requires of a spend. A torsioned key
    /// image would not match the one a real spend publishes, hiding the spend.
    pub fn verify(&self, one_time_key: &Hash, key_image: &Hash) -> Result<(), Error> {
        use curve25519_dalek::traits::VartimeMultiscalarMul;
        // The one-member ring signature over the message `I`, as monero-oxide's
        // `RingSignature::verify` checks it, with the key image's torsion
        // checked once and the arithmetic in variable time (all public):
        // c == Hs(I || cP + sG || sHp(P) + cI).
        let p = decode_point(one_time_key)?;
        let ki = decode_public_key(key_image).map_err(|_| Error::InvalidKeyImage)?;
        let c = decode_scalar(&self.c).map_err(|_| Error::BadKeyImageProof)?;
        let s = decode_scalar(&self.r).map_err(|_| Error::BadKeyImageProof)?;
        let l = EdwardsPoint::vartime_double_scalar_mul_basepoint(&c, &p, &s);
        let r = EdwardsPoint::vartime_multiscalar_mul([s, c], [hash_to_point(one_time_key), ki]);
        let mut buf = [0u8; 96];
        buf[..32].copy_from_slice(key_image);
        buf[32..64].copy_from_slice(l.compress().as_bytes());
        buf[64..].copy_from_slice(r.compress().as_bytes());
        if hash_to_scalar(&buf) == c {
            Ok(())
        } else {
            Err(Error::BadKeyImageProof)
        }
    }

    /// Prove the key image of the output whose one-time secret key is `x`.
    ///
    /// Returns the one-time key, the key image and the proof.
    pub fn prove(x: &Scalar, rng: &mut (impl RngCore + CryptoRng)) -> (Hash, Hash, Self) {
        let one_time_key = EdwardsPoint::mul_base(x).compress().to_bytes();
        let hp = hash_to_point(&one_time_key);
        let key_image = (x * hp).compress().to_bytes();
        let mut wide = zeroize::Zeroizing::new([0u8; 64]);
        rng.fill_bytes(wide.as_mut());
        let k = zeroize::Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        let k = &*k;
        let mut buf = [0u8; 96];
        buf[..32].copy_from_slice(&key_image);
        buf[32..64].copy_from_slice(EdwardsPoint::mul_base(k).compress().as_bytes());
        buf[64..].copy_from_slice((k * hp).compress().as_bytes());
        let c = hash_to_scalar(&buf);
        let r = k - c * x;
        (one_time_key, key_image, KeyImageProof { c: c.to_bytes(), r: r.to_bytes() })
    }
}

/// The key image of the output with one-time secret key `x`.
pub fn key_image(x: &Scalar) -> Hash {
    let one_time_key = EdwardsPoint::mul_base(x).compress().to_bytes();
    (x * hash_to_point(&one_time_key)).compress().to_bytes()
}

/// The one-time secret key `x = Hs(8aR || i) + b` of output `index` received
/// at a standard address with view secret `a` and spend secret `b`, where `R`
/// is the transaction public key used for the output.
pub fn one_time_secret(view_secret: &Scalar, spend_secret: &Scalar, tx_pubkey: &EdwardsPoint, index: u32) -> Scalar {
    OutputSecrets::derive(&(view_secret * tx_pubkey).mul_by_cofactor(), index).shared + spend_secret
}
