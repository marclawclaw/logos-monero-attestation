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
    let point = CompressedEdwardsY(*bytes).decompress().ok_or(Error::InvalidPoint)?;
    if point.compress().to_bytes() != *bytes {
        return Err(Error::InvalidPoint);
    }
    Ok(point)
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
