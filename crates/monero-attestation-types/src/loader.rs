//! A deployed program's header, as LEZ v0.4.1's program loader keeps it,
//! and the check a client makes before it trusts a program: the image id it
//! reviewed, and immutable.
//!
//! The loader (`lee/program_loader`) keeps, as its actor state on each
//! program's account (the actor `(program, PROGRAM_LOADER)`), the borsh of
//! `LoaderEntry::Header(ProgramHeader { image_id, program_first_segment,
//! immutable })`. Its `image_id` is recomputed from the bytecode at deploy
//! time, never taken from the deployer; `immutable` can never be cleared.
//! The layout is mirrored here so a client can decode it without LEZ's
//! crates; `program/smoke` checks it against LEZ's own encoding.

use borsh::BorshDeserialize;

use crate::{AccountId, Hash};

/// The program loader's account id (LEZ's `PROGRAM_LOADER_ACCOUNT_ID`).
pub const PROGRAM_LOADER: AccountId = [0xFE; 32];

/// A program's header, as the loader keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshDeserialize)]
pub struct ProgramHeader {
    /// The image id of its bytecode, as risc0's eight words.
    pub image_id: [u32; 8],
    /// The account holding its first bytecode segment.
    pub program_first_segment: AccountId,
    /// Once true, never updated again.
    pub immutable: bool,
}

impl ProgramHeader {
    /// The image id as 32 bytes, each word little-endian: the form LEZ's
    /// tools and this repository's `image_id` print in hex.
    pub fn image_id_bytes(&self) -> Hash {
        let mut out = [0u8; 32];
        for (i, w) in self.image_id.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

#[derive(BorshDeserialize)]
#[allow(dead_code)]
struct ProgramSegment {
    bytecode: alloc::vec::Vec<u8>,
    next_segment: Option<AccountId>,
}

#[derive(BorshDeserialize)]
#[allow(dead_code)]
enum LoaderEntry {
    Header(ProgramHeader),
    Segment(ProgramSegment),
}

/// The header in the loader's actor state `data` on a program's account,
/// or `None` if it holds none (a segment, nothing, or something else).
pub fn program_header(data: &[u8]) -> Option<ProgramHeader> {
    match borsh::from_slice::<LoaderEntry>(data).ok()? {
        LoaderEntry::Header(h) => Some(h),
        LoaderEntry::Segment(_) => None,
    }
}

/// Why a deployed program fails the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderMismatch {
    /// The account holds no program header: nothing deployed there.
    NotAProgram,
    /// Its image id is not the one expected: other code.
    WrongImageId,
    /// Its deployer can still replace its code.
    Mutable,
}

/// Check the loader's actor state `data` on a program's account: a header
/// whose image id is `expected` and that is immutable (unless
/// `allow_mutable`, for a devnet). The header, if there is one, either way.
pub fn check_header(
    data: &[u8],
    expected: &Hash,
    allow_mutable: bool,
) -> (Option<ProgramHeader>, Result<(), HeaderMismatch>) {
    let Some(h) = program_header(data) else { return (None, Err(HeaderMismatch::NotAProgram)) };
    let verdict = if h.image_id_bytes() != *expected {
        Err(HeaderMismatch::WrongImageId)
    } else if !h.immutable && !allow_mutable {
        Err(HeaderMismatch::Mutable)
    } else {
        Ok(())
    };
    (Some(h), verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(image: [u32; 8], immutable: bool) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0u8]; // LoaderEntry::Header
        for w in image {
            v.extend_from_slice(&w.to_le_bytes());
        }
        v.extend_from_slice(&[7; 32]);
        v.push(u8::from(immutable));
        v
    }

    #[test]
    fn checks_image_and_immutability() {
        let image = [1, 2, 3, 4, 5, 6, 7, 0xdead_beef];
        let data = header(image, true);
        let h = program_header(&data).expect("a header");
        assert_eq!(h.image_id, image);
        assert_eq!(&h.image_id_bytes()[28..], &[0xef, 0xbe, 0xad, 0xde]);
        let id = h.image_id_bytes();
        assert_eq!(check_header(&data, &id, false).1, Ok(()));
        assert_eq!(check_header(&data, &[0; 32], false).1, Err(HeaderMismatch::WrongImageId));
        let mutable = header(image, false);
        assert_eq!(check_header(&mutable, &id, false).1, Err(HeaderMismatch::Mutable));
        assert_eq!(check_header(&mutable, &id, true).1, Ok(()));
        assert_eq!(check_header(&[], &id, true).1, Err(HeaderMismatch::NotAProgram));
        let mut segment = alloc::vec![1u8];
        segment.extend_from_slice(&0u32.to_le_bytes());
        segment.push(0);
        assert_eq!(check_header(&segment, &id, true).1, Err(HeaderMismatch::NotAProgram));
    }
}
