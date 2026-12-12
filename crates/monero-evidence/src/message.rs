//! Monero message signatures, as `wallet2::sign_message` makes them (the
//! wallet RPC's `sign`, version 2).
//!
//! The message is hashed with the domain `MoneroMessageSignature`, the
//! address's spend and view public keys, the key used (0 for the spend key, 1
//! for the view key) and the message's length, and signed with a Schnorr
//! signature `(c, r)`: `c = Hs(hash || P || rG + cP)`. A signature with the
//! spend key shows that whoever made it controls the address's funds.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::{traits::IsIdentity, EdwardsPoint, Scalar};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    keys::{decode_public_key, decode_scalar, Address},
    util::{hash_to_scalar, keccak256, write_varint},
    Error, Hash,
};

const DOMAIN: &[u8] = b"MoneroMessageSignature\0";
const PREFIX: &str = "SigV2";
/// The mode byte for a signature with the spend key.
const SPEND_KEY: u8 = 0;

/// A version 2 message signature made with an address's spend key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct MessageSignature {
    /// The challenge.
    pub c: Hash,
    /// The response.
    pub r: Hash,
}

impl MessageSignature {
    /// Parse the string a wallet returns (`SigV2` and 64 bytes in Monero's base58).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let body = s.strip_prefix(PREFIX).ok_or(Error::MalformedSignature)?;
        let bytes = monero_base58::decode(body).ok_or(Error::MalformedSignature)?;
        let bytes: [u8; 64] = bytes.try_into().map_err(|_| Error::MalformedSignature)?;
        Ok(MessageSignature { c: bytes[..32].try_into().expect("32"), r: bytes[32..].try_into().expect("32") })
    }

    /// The string a wallet would return.
    pub fn encode(&self) -> alloc::string::String {
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(&self.c);
        bytes.extend_from_slice(&self.r);
        alloc::format!("{PREFIX}{}", monero_base58::encode(&bytes))
    }

    /// Verify that the owner of `address`'s spend key signed `message`.
    pub fn verify(&self, address: &Address, message: &[u8]) -> Result<(), Error> {
        decode_public_key(&address.spend)?;
        self.verify_to_checked(address, message)
    }

    /// [`MessageSignature::verify`] for an address that has already passed
    /// [`Address::decode`]: the spend key is not checked for torsion again.
    pub fn verify_to_checked(&self, address: &Address, message: &[u8]) -> Result<(), Error> {
        let (public, _) = address.points()?;
        let c = decode_scalar(&self.c)?;
        let r = decode_scalar(&self.r)?;
        let comm = EdwardsPoint::vartime_double_scalar_mul_basepoint(&c, &public, &r);
        if comm.is_identity() {
            return Err(Error::BadSignature);
        }
        if challenge(&message_hash(address, message), &address.spend, &comm) == c {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }

    /// Sign `message` for `address` with its spend secret key.
    pub fn sign(
        address: &Address,
        spend_secret: &Scalar,
        message: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Self {
        let mut wide = zeroize::Zeroizing::new([0u8; 64]);
        rng.fill_bytes(wide.as_mut());
        let k = zeroize::Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        let c = challenge(&message_hash(address, message), &address.spend, &EdwardsPoint::mul_base(&k));
        let r = *k - c * spend_secret;
        MessageSignature { c: c.to_bytes(), r: r.to_bytes() }
    }
}

/// `wallet2`'s message hash, for the spend key.
fn message_hash(address: &Address, message: &[u8]) -> Hash {
    let mut data = Vec::with_capacity(DOMAIN.len() + 65 + 10 + message.len());
    data.extend_from_slice(DOMAIN);
    data.extend_from_slice(&address.spend);
    data.extend_from_slice(&address.view);
    data.push(SPEND_KEY);
    write_varint(message.len() as u64, &mut data);
    data.extend_from_slice(message);
    keccak256(&data)
}

fn challenge(hash: &Hash, public: &Hash, comm: &EdwardsPoint) -> Scalar {
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(hash);
    buf[32..64].copy_from_slice(public);
    buf[64..].copy_from_slice(comm.compress().as_bytes());
    hash_to_scalar(&buf)
}
