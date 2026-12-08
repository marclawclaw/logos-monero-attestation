use alloc::vec::Vec;

use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    Scalar,
};

use crate::Hash;

pub(crate) use monero_oxide::primitives::keccak256;

/// Monero's `Hs`: Keccak-256 reduced modulo the group order.
pub(crate) fn hash_to_scalar(data: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak256(data))
}

/// Monero's varint (LEB128).
pub(crate) fn write_varint(mut n: u64, out: &mut Vec<u8>) {
    while n >= 0x80 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Read a varint, rejecting non-canonical encodings and overflow.
pub(crate) fn read_varint(buf: &mut &[u8]) -> Option<u64> {
    let mut n: u64 = 0;
    for i in 0..10 {
        let (&b, rest) = buf.split_first()?;
        *buf = rest;
        let bits = u64::from(b & 0x7f);
        if i == 9 && bits > 1 {
            return None;
        }
        n |= bits << (7 * i);
        if b & 0x80 == 0 {
            // A trailing zero byte after the first is a non-canonical encoding.
            if b == 0 && i > 0 {
                return None;
            }
            return Some(n);
        }
    }
    None
}

pub(crate) fn take<'a>(buf: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if buf.len() < n {
        return None;
    }
    let (head, rest) = buf.split_at(n);
    *buf = rest;
    Some(head)
}

pub(crate) fn take_hash(buf: &mut &[u8]) -> Option<Hash> {
    take(buf, 32).map(|b| b.try_into().expect("32 bytes"))
}

/// Monero's `H` generator for amount commitments.
pub(crate) fn generator_h() -> EdwardsPoint {
    CompressedEdwardsY(monero_oxide::ed25519::CompressedPoint::H.to_bytes()).decompress().expect("H is a valid point")
}

/// Monero's `Hp`: hash to a point in the prime-order subgroup.
pub(crate) fn hash_to_point(bytes: &Hash) -> EdwardsPoint {
    monero_oxide::ed25519::Point::biased_hash(*bytes).into()
}
