//! Point and scalar decoding, and Monero addresses.

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    traits::IsIdentity,
    Scalar,
};
use serde::{Deserialize, Serialize};

use crate::{Error, Hash};

/// Decode a canonically encoded Ed25519 point (torsion allowed).
pub fn decode_point(bytes: &Hash) -> Result<EdwardsPoint, Error> {
    if !is_canonical_encoding(bytes) {
        return Err(Error::InvalidPoint);
    }
    CompressedEdwardsY(*bytes).decompress().ok_or(Error::InvalidPoint)
}

/// Whether decompressing `bytes`, if it succeeds, yields a point that
/// compresses back to `bytes`: `y` is reduced, and the sign bit is clear when
/// `x = 0` (`y = ±1`), as `-0` is `0`. Checked on the bytes, which costs
/// nothing next to the field inversion a re-compression takes.
fn is_canonical_encoding(bytes: &Hash) -> bool {
    let sign = bytes[31] >> 7 == 1;
    let mut y = *bytes;
    y[31] &= 0x7f;
    // p = 2^255 - 19: y is unreduced iff y >= p, i.e. its bytes above the
    // lowest are all 0xff (0x7f at the top) and its lowest is at least 0xed.
    let unreduced = y[0] >= 0xed && y[1..31].iter().all(|&b| b == 0xff) && y[31] == 0x7f;
    if unreduced {
        return false;
    }
    if sign {
        // x = 0 exactly when y = 1 or y = p - 1.
        let mut one = [0u8; 32];
        one[0] = 1;
        let mut minus_one = [0xffu8; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        if y == one || y == minus_one {
            return false;
        }
    }
    true
}

/// Decode a public key: canonical, torsion-free and not the identity.
///
/// A torsion component in a key that the bridge stores would let its owner
/// pay to, or spend from, a key whose bytes differ from the registered ones.
pub fn decode_public_key(bytes: &Hash) -> Result<EdwardsPoint, Error> {
    let point = decode_point(bytes)?;
    if point.is_identity() {
        return Err(Error::IdentityPoint);
    }
    if !point.is_torsion_free() {
        return Err(Error::TorsionedPoint);
    }
    Ok(point)
}

/// Decode a canonical scalar.
pub fn decode_scalar(bytes: &Hash) -> Result<Scalar, Error> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes)).ok_or(Error::NonCanonicalScalar)
}

/// The Monero network an address string belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
#[borsh(use_discriminant = true)]
#[repr(u8)]
pub enum Network {
    /// Mainnet.
    Mainnet = 0,
    /// Testnet.
    Testnet = 1,
    /// Stagenet.
    Stagenet = 2,
}

/// A Monero address: a standard address or a subaddress.
///
/// Integrated addresses are not supported: a payment ID is not checked by any
/// proof, so a payment to one would be indistinguishable from a payment to the
/// plain address.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, BorshSerialize, BorshDeserialize, Serialize, Deserialize,
)]
pub struct Address {
    /// The public spend key (for a subaddress, its `D`).
    pub spend: Hash,
    /// The public view key (for a subaddress, its `C`).
    pub view: Hash,
    /// Whether this is a subaddress, which changes how the transaction public key is formed.
    pub subaddress: bool,
}

impl Address {
    /// A standard address from its two public keys.
    pub fn standard(spend: Hash, view: Hash) -> Self {
        Address { spend, view, subaddress: false }
    }

    /// Decode both keys, checking that each is canonical, torsion-free and not the identity.
    ///
    /// `monero-wallet-rpc` refuses to send to an address with a torsioned key,
    /// so a redemption to such an address could not be paid and would let the
    /// user claim the operator's collateral.
    pub fn decode(&self) -> Result<(EdwardsPoint, EdwardsPoint), Error> {
        Ok((decode_public_key(&self.spend)?, decode_public_key(&self.view)?))
    }

    /// Both keys as points, for an address that has already passed
    /// [`Address::decode`]: only their encodings are checked again. Skips the
    /// torsion checks, two scalar multiplications that dominate a proof's
    /// cost in the RISC Zero guest.
    pub fn points(&self) -> Result<(EdwardsPoint, EdwardsPoint), Error> {
        Ok((decode_point(&self.spend)?, decode_point(&self.view)?))
    }

    /// Parse a base58 address string for `network`.
    ///
    /// Standard addresses and subaddresses are accepted; integrated and
    /// featured addresses are refused.
    pub fn parse(network: Network, s: &str) -> Result<Self, Error> {
        use monero_address::{AddressType, MoneroAddress, Network as N};
        let network = match network {
            Network::Mainnet => N::Mainnet,
            Network::Testnet => N::Testnet,
            Network::Stagenet => N::Stagenet,
        };
        let addr = MoneroAddress::from_str(network, s).map_err(|_| Error::InvalidAddress)?;
        let subaddress = match addr.kind() {
            AddressType::Legacy => false,
            AddressType::Subaddress => true,
            _ => return Err(Error::InvalidAddress),
        };
        let out =
            Address { spend: addr.spend().compress().to_bytes(), view: addr.view().compress().to_bytes(), subaddress };
        out.decode()?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definition the byte check replaces: decompress, then re-compress.
    fn by_recompression(bytes: &Hash) -> Option<EdwardsPoint> {
        CompressedEdwardsY(*bytes).decompress().filter(|p| p.compress().to_bytes() == *bytes)
    }

    #[test]
    fn canonical_check_matches_recompression() {
        let mut cases: Vec<Hash> = Vec::new();
        // Every unreduced y (p .. 2^255 - 1) and the values just below p,
        // with either sign.
        for low in 0xe0..=0xffu8 {
            let mut y = [0xffu8; 32];
            y[0] = low;
            y[31] = 0x7f;
            cases.push(y);
            y[31] = 0xff;
            cases.push(y);
        }
        // y = 1 and y = p - 1 (x = 0), y = 0, and their neighbours, with either sign.
        for base in [[0u8; 32], {
            let mut m = [0xffu8; 32];
            m[0] = 0xec;
            m[31] = 0x7f;
            m
        }] {
            for d in 0..4u8 {
                let mut y = base;
                y[0] = y[0].wrapping_add(d);
                cases.push(y);
                y[31] |= 0x80;
                cases.push(y);
            }
        }
        // Pseudo-random bytes (an xorshift stream) and real points.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..2000 {
            let mut b = [0u8; 32];
            for chunk in b.chunks_mut(8) {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                chunk.copy_from_slice(&state.to_le_bytes());
            }
            cases.push(b);
            cases.push(EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(b)).compress().to_bytes());
        }
        for t in curve25519_dalek::constants::EIGHT_TORSION {
            let b = t.compress().to_bytes();
            cases.push(b);
            let mut flipped = b;
            flipped[31] ^= 0x80;
            cases.push(flipped);
        }
        for b in &cases {
            assert_eq!(decode_point(b).ok(), by_recompression(b), "{b:02x?}");
        }
    }

    #[test]
    fn non_canonical_points_are_refused() {
        // y = p + 1 encodes the identity non-canonically.
        let mut bytes = [0xffu8; 32];
        bytes[0] = 0xee;
        bytes[31] = 0x7f;
        assert_eq!(decode_point(&bytes), Err(Error::InvalidPoint));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(decode_point(&one).is_ok());
        assert_eq!(decode_public_key(&one), Err(Error::IdentityPoint));
    }
}
