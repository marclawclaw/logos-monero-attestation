//! Monero's difficulty rules (since hard fork 2).

use alloc::vec::Vec;

use crate::wide::{div_wide, mul_wide};

/// Target block time, in seconds.
pub const TARGET_SECONDS: u128 = 120;
/// Blocks the difficulty is computed over.
pub const DIFFICULTY_WINDOW: usize = 720;
/// The most recent blocks left out of the window.
pub const DIFFICULTY_LAG: usize = 15;
/// Outlying timestamps cut from each end of the sorted window.
pub const DIFFICULTY_CUT: usize = 60;
/// Blocks needed to compute the next difficulty.
pub const DIFFICULTY_BLOCKS_COUNT: usize = DIFFICULTY_WINDOW + DIFFICULTY_LAG;

/// The difficulty of the next block, from the timestamps and cumulative
/// difficulties of the previous [`DIFFICULTY_BLOCKS_COUNT`] blocks, oldest first.
///
/// Port of `next_difficulty` in monerod's `difficulty.cpp`. Returns `None`
/// where monerod returns 0 (overflow), which makes the block invalid.
pub fn next_difficulty(timestamps: &[u64], cumulative_difficulties: &[u128]) -> Option<u128> {
    if timestamps.len() != cumulative_difficulties.len() {
        return None;
    }
    let length = timestamps.len().min(DIFFICULTY_WINDOW);
    if length <= 1 {
        return Some(1);
    }
    let mut sorted: Vec<u64> = timestamps[..length].to_vec();
    sorted.sort_unstable();
    let kept = DIFFICULTY_WINDOW - 2 * DIFFICULTY_CUT;
    let (cut_begin, cut_end) = if length <= kept {
        (0, length)
    } else {
        let begin = (length - kept).div_ceil(2);
        (begin, begin + kept)
    };
    let time_span = u128::from((sorted[cut_end - 1] - sorted[cut_begin]).max(1));
    let total_work = cumulative_difficulties[cut_end - 1].checked_sub(cumulative_difficulties[cut_begin])?;
    // total_work * target fits in 256 bits; the result must fit in 128.
    let (hi, lo) = mul_wide(total_work, TARGET_SECONDS);
    let (lo, carry) = lo.overflowing_add(time_span - 1);
    let hi = hi + u128::from(carry);
    if hi >= time_span {
        return None;
    }
    Some(div_wide(hi, lo, time_span).0)
}

/// Whether `hash`, read as a little-endian 256-bit number, meets `difficulty`:
/// `hash * difficulty < 2^256` (monerod's `check_hash`).
pub fn check_pow(hash: &[u8; 32], difficulty: u128) -> bool {
    if difficulty == 0 {
        return false;
    }
    let limbs: [u64; 4] = core::array::from_fn(|i| u64::from_le_bytes(hash[i * 8..i * 8 + 8].try_into().expect("8")));
    let d = [difficulty as u64, (difficulty >> 64) as u64];
    // Schoolbook multiply into 6 limbs; any non-zero limb above the 4th is an overflow.
    let mut out = [0u64; 6];
    for (i, &a) in limbs.iter().enumerate() {
        let mut carry: u128 = 0;
        for (j, &b) in d.iter().enumerate() {
            let cur = u128::from(out[i + j]) + u128::from(a) * u128::from(b) + carry;
            out[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + 2;
        while carry != 0 && k < 6 {
            let cur = u128::from(out[k]) + carry;
            out[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    out[4] == 0 && out[5] == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_boundary() {
        let mut max = [0xffu8; 32];
        assert!(check_pow(&max, 1));
        assert!(!check_pow(&max, 2));
        max[31] = 0x7f;
        assert!(check_pow(&max, 2));
        assert!(!check_pow(&max, 3));
        assert!(check_pow(&[0u8; 32], u128::MAX));
        assert!(!check_pow(&[0u8; 32], 0));
        // 2^255 * 2^65 overflows into the sixth limb only.
        let mut high = [0u8; 32];
        high[31] = 0x80;
        assert!(!check_pow(&high, 1 << 65));
        assert!(check_pow(&high, 1));
        assert!(!check_pow(&high, 2));
    }

    #[test]
    fn timestamps_are_sorted_before_the_cut() {
        let n = DIFFICULTY_WINDOW;
        let ts: Vec<u64> = (0..n as u64).map(|i| 1_000_000 + i * 120).collect();
        let cd: Vec<u128> = (1..=n as u128).map(|i| i * 1000).collect();
        assert_eq!(next_difficulty(&ts, &cd), Some(1000));
        // Out-of-order timestamps at the cut positions give the same result.
        let mut shuffled = ts.clone();
        shuffled.swap(DIFFICULTY_CUT, n - 1);
        shuffled.swap(n - 1 - DIFFICULTY_CUT, 0);
        assert_eq!(next_difficulty(&shuffled, &cd), Some(1000));
        assert_eq!(next_difficulty(&ts[1..], &cd), None);
    }
}
