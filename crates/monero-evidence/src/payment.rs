//! Payment proofs: an output of a transaction pays an address an amount.
//!
//! The sender knows the transaction secret key `r` for the output (what
//! `get_tx_key` returns). The recipient's wallet derives everything about the
//! output from the key derivation `8rA = 8aR`. A proof gives `D = rA` with a
//! discrete-log equality proof that `log_base R = log_A D` (base `G`, or the
//! subaddress spend key `D_sub`), so anyone can recompute the one-time key,
//! view tag, amount and commitment mask without learning `r`, as
//! `check_tx_proof` does with Monero's own `OutProofV2`.
//!
//! The recipient can prove the same with its view key `a` instead, as
//! Monero's `InProofV2` does: `D = aR` with `log_G A = log_R D`. This works
//! whatever the transaction key's form, which matters for change: a wallet
//! paying a single subaddress publishes `R = rD_sub`, and its change back to
//! its own standard address can then only be proven by the receiver.
//!
//! The equality proof commits to a caller-chosen message (and to the
//! transaction and output), so a proof made for one purpose (a given deposit,
//! say) cannot be replayed for another. Revealing `r` instead would let anyone
//! who sees it claim the payment.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::{EdwardsPoint, Scalar};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    keys::{decode_point, decode_scalar, Address},
    tx::Tx,
    util::{generator_h, hash_to_scalar, keccak256, write_varint},
    Error, Hash,
};

/// A domain-separated message for an [`OutputProof`].
pub fn message(domain: &[u8], data: &[u8]) -> Hash {
    let mut buf = Vec::with_capacity(1 + domain.len() + data.len());
    buf.push(u8::try_from(domain.len()).expect("short domain"));
    buf.extend_from_slice(domain);
    buf.extend_from_slice(data);
    keccak256(&buf)
}

/// A proof that output `index` of a transaction pays an address: its key
/// derivation `derivation`, proven by the sender (who knows `r`) or by the
/// recipient (who knows the view key `a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct OutputProof {
    /// The output's index in the transaction.
    pub index: u32,
    /// The transaction public key used for the output (`rG`, or `rD` for a subaddress).
    pub tx_pubkey: Hash,
    /// `rA = aR`, where `A` is the recipient's view key.
    pub derivation: Hash,
    /// Proven by the recipient with its view key (`log_G A = log_R D`),
    /// rather than by the sender (`log_base R = log_A D`). Only for standard
    /// addresses.
    pub by_receiver: bool,
    /// The equality proof's challenge.
    pub c: Hash,
    /// The equality proof's response.
    pub s: Hash,
}

/// An output proven to pay an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct PaidOutput {
    /// The output's index in the transaction.
    pub index: u32,
    /// The one-time output key.
    pub one_time_key: Hash,
    /// The amount, in piconero.
    pub amount: u64,
}

/// The per-output secrets shared by sender and recipient.
pub struct OutputSecrets {
    /// The view tag.
    pub view_tag: u8,
    /// `Hs(8rA || i)`, the scalar added to the spend key.
    pub shared: Scalar,
}

impl OutputSecrets {
    /// Derive the secrets from the key derivation `8rA` (equivalently `8aR`).
    pub fn derive(derivation: &EdwardsPoint, index: u32) -> Self {
        let mut buf = Vec::with_capacity(8 + 32 + 5);
        buf.extend_from_slice(b"view_tag");
        buf.extend_from_slice(derivation.compress().as_bytes());
        write_varint(u64::from(index), &mut buf);
        let view_tag = keccak256(&buf)[0];
        let shared = hash_to_scalar(&buf[8..]);
        OutputSecrets { view_tag, shared }
    }

    /// The 8-byte pad that encrypts the amount.
    pub fn amount_pad(&self) -> [u8; 8] {
        let mut buf = [0u8; 6 + 32];
        buf[..6].copy_from_slice(b"amount");
        buf[6..].copy_from_slice(self.shared.as_bytes());
        keccak256(buf)[..8].try_into().expect("8 bytes")
    }

    /// The commitment mask.
    pub fn commitment_mask(&self) -> Scalar {
        let mut buf = [0u8; 15 + 32];
        buf[..15].copy_from_slice(b"commitment_mask");
        buf[15..].copy_from_slice(self.shared.as_bytes());
        hash_to_scalar(&buf)
    }
}

/// The Pedersen commitment `mask*G + amount*H`.
pub fn commit(mask: &Scalar, amount: u64) -> EdwardsPoint {
    EdwardsPoint::mul_base(mask) + Scalar::from(amount) * generator_h()
}

/// The proof's challenge over the four statement points, given by their
/// canonical encodings, and the two commitments.
fn challenge(
    by_receiver: bool,
    message: &Hash,
    tx_hash: &Hash,
    index: u32,
    points: [&Hash; 4],
    commitments: [&EdwardsPoint; 2],
) -> Scalar {
    let mut buf = Vec::with_capacity(20 + 32 * 8 + 5);
    buf.extend_from_slice(if by_receiver { b"zXMR output proof v1 in" } else { b"zXMR output proof v1 ou" });
    buf.extend_from_slice(message);
    buf.extend_from_slice(tx_hash);
    write_varint(u64::from(index), &mut buf);
    for p in points {
        buf.extend_from_slice(p);
    }
    for p in commitments {
        buf.extend_from_slice(p.compress().as_bytes());
    }
    hash_to_scalar(&buf)
}

/// The base point of the transaction public key for a payment to `to`.
fn base_of(to: &Address, spend: &EdwardsPoint) -> EdwardsPoint {
    if to.subaddress {
        *spend
    } else {
        curve25519_dalek::constants::ED25519_BASEPOINT_POINT
    }
}

/// Whether `tx_pubkey` is one a wallet scans output `index` with.
fn scans_with(tx: &Tx, index: u32, tx_pubkey: &Hash) -> bool {
    tx.tx_public_keys.contains(tx_pubkey)
        || tx.additional_public_keys.as_ref().and_then(|keys| keys.get(index as usize)).is_some_and(|k| k == tx_pubkey)
}

impl OutputProof {
    /// Prove output `index` of `tx` pays `to`, given the secret `r` it was formed with.
    pub fn prove(
        tx: &Tx,
        index: u32,
        r: &Scalar,
        to: &Address,
        message: &Hash,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        if *r == Scalar::ZERO {
            return Err(Error::ZeroScalar);
        }
        let (spend, view) = to.decode()?;
        let base = base_of(to, &spend);
        let tx_pubkey = r * base;
        let derivation = r * view;
        if !scans_with(tx, index, &tx_pubkey.compress().to_bytes()) {
            return Err(Error::TxPublicKeyNotFound);
        }
        let mut wide = zeroize::Zeroizing::new([0u8; 64]);
        rng.fill_bytes(wide.as_mut());
        let k = zeroize::Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        let tx_pubkey_bytes = tx_pubkey.compress().to_bytes();
        let derivation_bytes = derivation.compress().to_bytes();
        let c = challenge(
            false,
            message,
            &tx.hash,
            index,
            [&base.compress().to_bytes(), &to.view, &tx_pubkey_bytes, &derivation_bytes],
            [&(*k * base), &(*k * view)],
        );
        let s = *k - c * r;
        Ok(OutputProof {
            index,
            tx_pubkey: tx_pubkey_bytes,
            derivation: derivation_bytes,
            by_receiver: false,
            c: c.to_bytes(),
            s: s.to_bytes(),
        })
    }

    /// Prove output `index` of `tx` pays the standard address `to`, as its
    /// recipient, with its secret view key. The transaction public key is
    /// found among those the wallet would scan the output with.
    pub fn prove_received(
        tx: &Tx,
        index: u32,
        view_secret: &Scalar,
        to: &Address,
        message: &Hash,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        if to.subaddress {
            return Err(Error::InvalidAddress);
        }
        let (_, view) = to.decode()?;
        if EdwardsPoint::mul_base(view_secret) != view {
            return Err(Error::BadPaymentProof);
        }
        let g = curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
        let candidates =
            tx.tx_public_keys.iter().chain(tx.additional_public_keys.as_ref().and_then(|k| k.get(index as usize)));
        let mut last = Error::TxPublicKeyNotFound;
        for key in candidates {
            let tx_pubkey = decode_point(key)?;
            let derivation = view_secret * tx_pubkey;
            let mut wide = zeroize::Zeroizing::new([0u8; 64]);
            rng.fill_bytes(wide.as_mut());
            let k = zeroize::Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
            let derivation = derivation.compress().to_bytes();
            let c = challenge(
                true,
                message,
                &tx.hash,
                index,
                [&g.compress().to_bytes(), &to.view, key, &derivation],
                [&(*k * g), &(*k * tx_pubkey)],
            );
            let proof = OutputProof {
                index,
                tx_pubkey: *key,
                derivation,
                by_receiver: true,
                c: c.to_bytes(),
                s: (*k - c * view_secret).to_bytes(),
            };
            match verify_payment(tx, &proof, to, message) {
                Ok(_) => return Ok(proof),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Prove output `index` pays `to` from the transaction key as
    /// `get_tx_key` returns it: the main secret key followed by the additional
    /// keys, 32 bytes each. The key that formed the output is found by trying
    /// the main key and the additional key at `index`.
    pub fn prove_from_tx_key(
        tx: &Tx,
        index: u32,
        tx_key: &[u8],
        to: &Address,
        message: &Hash,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        if tx_key.is_empty() || !tx_key.len().is_multiple_of(32) {
            return Err(Error::NonCanonicalScalar);
        }
        let keys: Vec<Hash> = tx_key.chunks(32).map(|c| c.try_into().expect("32 bytes")).collect();
        let candidates = [Some(&keys[0]), keys.get(index as usize + 1)];
        let mut last = Error::TxPublicKeyNotFound;
        for key in candidates.into_iter().flatten() {
            match decode_scalar(key).and_then(|r| Self::prove(tx, index, &r, to, message, rng)) {
                Ok(proof) => match verify_payment(tx, &proof, to, message) {
                    Ok(_) => return Ok(proof),
                    Err(e) => last = e,
                },
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// Check that output `proof.index` of `tx` pays `to`, with a proof made for
/// `message`, and return its amount.
///
/// Checks, in order: `to`'s keys are valid ([`Address::decode`]); the
/// transaction public key is one a wallet would scan this output with; the
/// equality proof holds; the one-time key is `Hs(8rA || i)G + B`; the view tag
/// matches (else the recipient's wallet would skip the output); and the
/// decrypted amount opens the output's commitment.
pub fn verify_payment(tx: &Tx, proof: &OutputProof, to: &Address, message: &Hash) -> Result<PaidOutput, Error> {
    to.decode()?;
    verify_payment_to_checked(tx, proof, to, message)
}

/// [`verify_payment`] for an address that has already passed
/// [`Address::decode`], as every address the bridge stores has: its keys are
/// not checked for torsion again.
///
/// All the arithmetic is on public values, so it runs in variable time.
pub fn verify_payment_to_checked(
    tx: &Tx,
    proof: &OutputProof,
    to: &Address,
    message: &Hash,
) -> Result<PaidOutput, Error> {
    use curve25519_dalek::{constants::ED25519_BASEPOINT_COMPRESSED, traits::VartimeMultiscalarMul};
    let (spend, view) = to.points()?;
    let index = proof.index;
    let out = tx.outputs.get(index as usize).ok_or(Error::OutputIndexOutOfRange)?;
    if !scans_with(tx, index, &proof.tx_pubkey) {
        return Err(Error::TxPublicKeyNotFound);
    }
    let tx_pubkey = decode_point(&proof.tx_pubkey)?;
    let derivation = decode_point(&proof.derivation)?;
    let c = decode_scalar(&proof.c)?;
    let s = decode_scalar(&proof.s)?;
    let g = ED25519_BASEPOINT_COMPRESSED.to_bytes();
    let (base, a1, a2) = if proof.by_receiver {
        // The view key is the secret: log_G A = log_R D.
        if to.subaddress {
            return Err(Error::BadPaymentProof);
        }
        (
            g,
            EdwardsPoint::vartime_double_scalar_mul_basepoint(&c, &view, &s),
            EdwardsPoint::vartime_multiscalar_mul([s, c], [tx_pubkey, derivation]),
        )
    } else if to.subaddress {
        // The transaction key is the secret, with the subaddress's spend key
        // as base: log_B R = log_A D.
        (
            to.spend,
            EdwardsPoint::vartime_multiscalar_mul([s, c], [spend, tx_pubkey]),
            EdwardsPoint::vartime_multiscalar_mul([s, c], [view, derivation]),
        )
    } else {
        // The transaction key is the secret: log_G R = log_A D.
        (
            g,
            EdwardsPoint::vartime_double_scalar_mul_basepoint(&c, &tx_pubkey, &s),
            EdwardsPoint::vartime_multiscalar_mul([s, c], [view, derivation]),
        )
    };
    let statement = [&base, &to.view, &proof.tx_pubkey, &proof.derivation];
    if challenge(proof.by_receiver, message, &tx.hash, index, statement, [&a1, &a2]) != c {
        return Err(Error::BadPaymentProof);
    }

    // Multiplying by the cofactor also clears any torsion a prover added to `derivation`.
    let secrets = OutputSecrets::derive(&derivation.mul_by_cofactor(), index);
    let one_time_key = EdwardsPoint::mul_base(&secrets.shared) + spend;
    if one_time_key.compress().to_bytes() != out.key {
        return Err(Error::OutputKeyMismatch);
    }
    if let Some(tag) = out.view_tag {
        if tag != secrets.view_tag {
            return Err(Error::ViewTagMismatch);
        }
    }
    let pad = secrets.amount_pad();
    let mut amount = [0u8; 8];
    for i in 0..8 {
        amount[i] = out.encrypted_amount[i] ^ pad[i];
    }
    let amount = u64::from_le_bytes(amount);
    // mask G from the basepoint table, and amount H over the amount's bits
    // only: this variable-time multiplication skips leading zeros, where the
    // general multiscalar one always runs 256 doublings.
    let opened = EdwardsPoint::mul_base(&secrets.commitment_mask())
        + EdwardsPoint::vartime_double_scalar_mul_basepoint(&Scalar::from(amount), &generator_h(), &Scalar::ZERO);
    if opened.compress().to_bytes() != out.commitment {
        return Err(Error::CommitmentMismatch);
    }
    Ok(PaidOutput { index, one_time_key: out.key, amount })
}
