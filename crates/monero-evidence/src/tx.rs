//! Monero transactions as evidence.
//!
//! A transaction is submitted pruned: its prefix and RingCT base, which hold
//! everything the bridge reads, plus the hash of the prunable part (ring
//! signatures and range proofs). The transaction hash commits to all three, so
//! once the hash is shown to be in a block, the prefix and base are bound to
//! it. The verifier never parses CLSAG or Bulletproofs+ data.

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use monero_oxide::{
    ringct::{EncryptedAmount, RctType},
    transaction::{Input, NotPruned, Pruned, Timelock, Transaction},
};
use serde::{Deserialize, Serialize};

use crate::{
    util::{read_varint, take, take_hash},
    Error, Hash,
};

/// A transaction as submitted to the bridge.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize, Serialize, Deserialize)]
pub struct TxEvidence {
    /// The pruned transaction: prefix and RingCT base.
    pub pruned_tx: Vec<u8>,
    /// Keccak-256 of the prunable RingCT data.
    pub prunable_hash: Hash,
}

/// An output of a parsed transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    /// The one-time output key.
    pub key: Hash,
    /// The view tag, if the output carries one.
    pub view_tag: Option<u8>,
    /// The amount, encrypted with the shared secret.
    pub encrypted_amount: [u8; 8],
    /// The Pedersen commitment to the amount.
    pub commitment: Hash,
}

/// The fields of a transaction the bridge reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    /// The transaction hash.
    pub hash: Hash,
    /// The key image of each input, in order.
    pub key_images: Vec<Hash>,
    /// The outputs, in order.
    pub outputs: Vec<TxOutput>,
    /// The fee, in piconero.
    pub fee: u64,
    /// Every transaction public key (`extra` tag 0x01), in order.
    pub tx_public_keys: Vec<Hash>,
    /// The first set of additional public keys (`extra` tag 0x04), if any.
    pub additional_public_keys: Option<Vec<Hash>>,
    /// Whether it carries a non-zero `unlock_time`. Its outputs are then not
    /// spendable at once, so a verifier must not count them as received; but
    /// it still spends its inputs, and a theft may use one.
    pub timelocked: bool,
}

impl TxEvidence {
    /// Build evidence from a full (unpruned) transaction blob, as `get_transactions` returns it.
    pub fn from_full_tx(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = bytes;
        let tx = Transaction::<NotPruned>::read(&mut r).map_err(|_| Error::MalformedTransaction)?;
        if !r.is_empty() {
            return Err(Error::TrailingBytes);
        }
        let prunable_hash = tx.prunable_hash().ok_or(Error::UnsupportedTransactionVersion)?;
        let pruned: Transaction<Pruned> = tx.into();
        Ok(TxEvidence { pruned_tx: pruned.serialize(), prunable_hash })
    }

    /// Parse the evidence and compute the transaction hash.
    ///
    /// Accepted: version 2, non-coinbase, RingCT with compact encrypted amounts
    /// (every type since Bulletproofs v2). An `unlock_time` is reported in
    /// [`Tx::timelocked`], not refused: the transaction may be a theft.
    pub fn parse(&self) -> Result<Tx, Error> {
        let mut r = self.pruned_tx.as_slice();
        let tx = Transaction::<Pruned>::read(&mut r).map_err(|_| Error::MalformedTransaction)?;
        if !r.is_empty() {
            return Err(Error::TrailingBytes);
        }
        let hash = tx.hash_with_prunable_hash(self.prunable_hash).ok_or(Error::UnsupportedTransactionVersion)?;
        let Transaction::V2 { prefix, proofs } = &tx else {
            return Err(Error::UnsupportedTransactionVersion);
        };
        let proofs = proofs.as_ref().ok_or(Error::CoinbaseTransaction)?;
        match proofs.rct_type {
            RctType::MlsagBulletproofsCompactAmount | RctType::ClsagBulletproof | RctType::ClsagBulletproofPlus => {}
            _ => return Err(Error::UnsupportedRctType),
        }
        let timelocked = prefix.additional_timelock != Timelock::None;
        let mut key_images = Vec::with_capacity(prefix.inputs.len());
        for input in &prefix.inputs {
            match input {
                Input::ToKey { amount: None, key_image, .. } => key_images.push(key_image.to_bytes()),
                Input::ToKey { .. } => return Err(Error::MalformedTransaction),
                Input::Gen(_) => return Err(Error::CoinbaseTransaction),
            }
        }
        if key_images.is_empty() {
            return Err(Error::CoinbaseTransaction);
        }
        let base = &proofs.base;
        if base.encrypted_amounts.len() != prefix.outputs.len() || base.commitments.len() != prefix.outputs.len() {
            return Err(Error::MalformedTransaction);
        }
        let mut outputs = Vec::with_capacity(prefix.outputs.len());
        for ((out, enc), commitment) in prefix.outputs.iter().zip(&base.encrypted_amounts).zip(&base.commitments) {
            let EncryptedAmount::Compact { amount } = enc else {
                return Err(Error::UnsupportedRctType);
            };
            if out.amount.unwrap_or(0) != 0 {
                return Err(Error::MalformedTransaction);
            }
            outputs.push(TxOutput {
                key: out.key.to_bytes(),
                view_tag: out.view_tag,
                encrypted_amount: *amount,
                commitment: commitment.to_bytes(),
            });
        }
        let (tx_public_keys, additional_public_keys) = parse_extra_keys(&prefix.extra);
        Ok(Tx { hash, key_images, outputs, fee: base.fee, tx_public_keys, additional_public_keys, timelocked })
    }
}

const MAX_TX_EXTRA_NONCE_SIZE: u64 = 255;

/// The transaction public keys in `extra`, read the way `wallet2` reads them.
///
/// Fields are read in order until one fails to parse; the rest is ignored, as
/// a wallet would ignore it. Every tag 0x01 key is returned, and only the first
/// tag 0x04 set (a wallet scans with all of the former and the first of the
/// latter). Without a tag 0x01 key a wallet skips the transaction altogether,
/// so the additional keys are then dropped too: an output only they could
/// open would never reach the recipient's wallet.
pub fn parse_extra_keys(extra: &[u8]) -> (Vec<Hash>, Option<Vec<Hash>>) {
    let mut keys = Vec::new();
    let mut additional: Option<Vec<Hash>> = None;
    let mut buf = extra;
    while let Some((&tag, rest)) = buf.split_first() {
        buf = rest;
        let ok = match tag {
            // Padding: zeroes to the end, at most 255 bytes including the tag.
            0 => {
                let ok = buf.len() < 255 && buf.iter().all(|&b| b == 0);
                buf = &[];
                ok
            }
            1 => take_hash(&mut buf).map(|k| keys.push(k)).is_some(),
            2 => read_varint(&mut buf)
                .filter(|&n| n <= MAX_TX_EXTRA_NONCE_SIZE)
                .and_then(|n| take(&mut buf, n as usize))
                .is_some(),
            3 => (|| {
                let field_len = read_varint(&mut buf)?;
                let before = buf.len();
                read_varint(&mut buf)?;
                take(&mut buf, 32)?;
                let used = (before - buf.len()) as u64;
                take(&mut buf, usize::try_from(field_len.checked_sub(used)?).ok()?)
            })()
            .is_some(),
            4 => (|| {
                let n = usize::try_from(read_varint(&mut buf)?).ok()?;
                if n > buf.len() / 32 {
                    return None;
                }
                let mut set = Vec::with_capacity(n);
                for _ in 0..n {
                    set.push(take_hash(&mut buf)?);
                }
                if additional.is_none() {
                    additional = Some(set);
                }
                Some(())
            })()
            .is_some(),
            0xDE => read_varint(&mut buf).and_then(|n| take(&mut buf, usize::try_from(n).ok()?)).is_some(),
            _ => false,
        };
        if !ok {
            break;
        }
    }
    if keys.is_empty() {
        additional = None;
    }
    (keys, additional)
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: Hash = [1; 32];
    const K2: Hash = [2; 32];

    fn extra(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn extra_vectors() {
        // Additional keys alone are ignored, as wallets skip such a transaction.
        assert_eq!(parse_extra_keys(&extra(&[&[4, 1], &K2])), (vec![], None));
        assert_eq!(parse_extra_keys(&extra(&[&[4, 1], &K2, &[1], &K1])), (vec![K1], Some(vec![K2])));
        // Only the first additional set counts.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[4, 1], &K1, &[4, 1], &K2])), (vec![K1], Some(vec![K1])));
        // Every main key counts.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[1], &K2])), (vec![K1, K2], None));
        // A nonce of at most 255 bytes is skipped; a longer one stops parsing.
        let n255 = [7u8; 255];
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[2, 0xff, 0x01], &n255, &[1], &K2])).0, vec![K1, K2]);
        let n256 = [7u8; 256];
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[2, 0x80, 0x02], &n256, &[1], &K2])).0, vec![K1]);
        // A non-canonical varint stops parsing.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[2, 0x80, 0x00], &[1], &K2])).0, vec![K1]);
        // Minergate (0xDE) and merge-mining (3) fields are skipped.
        assert_eq!(parse_extra_keys(&extra(&[&[0xDE, 2, 9, 9, 1], &K1])).0, vec![K1]);
        assert_eq!(parse_extra_keys(&extra(&[&[3, 33, 0], &K2, &[1], &K1])).0, vec![K1]);
        // A merge-mining field shorter than its contents stops parsing.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[3, 32, 0], &K2, &[1], &K2])).0, vec![K1]);
        // An unknown tag stops parsing.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[5], &[1], &K2])).0, vec![K1]);
        // A truncated key is dropped.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[1], &K2[..31]])).0, vec![K1]);
        // Padding ends the field list.
        assert_eq!(parse_extra_keys(&extra(&[&[1], &K1, &[0, 0, 0]])).0, vec![K1]);
    }
}
