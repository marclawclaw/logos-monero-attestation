use core::fmt;

/// Why a piece of Monero evidence was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A point is not a canonical Ed25519 encoding.
    InvalidPoint,
    /// A point has a torsion component.
    TorsionedPoint,
    /// A point is the identity.
    IdentityPoint,
    /// A scalar is not reduced modulo the group order.
    NonCanonicalScalar,
    /// A scalar is zero where a secret is expected.
    ZeroScalar,
    /// An address string could not be parsed, or is of an unsupported kind.
    InvalidAddress,
    /// The transaction bytes could not be parsed.
    MalformedTransaction,
    /// Bytes are left over after the transaction.
    TrailingBytes,
    /// Only version 2 (RingCT) transactions are accepted.
    UnsupportedTransactionVersion,
    /// The transaction is a miner (coinbase) transaction.
    CoinbaseTransaction,
    /// The RingCT type does not use compact (8-byte) encrypted amounts.
    UnsupportedRctType,
    /// The transaction has a non-zero `unlock_time`.
    Timelocked,
    /// The output index is out of range.
    OutputIndexOutOfRange,
    /// No transaction public key in `extra` matches the secret key given.
    TxPublicKeyNotFound,
    /// The payment proof's equality proof does not verify (wrong secret, or made for another message).
    BadPaymentProof,
    /// The output's one-time key does not pay the address.
    OutputKeyMismatch,
    /// The output's view tag does not match, so the recipient's wallet would not see it.
    ViewTagMismatch,
    /// The decrypted amount does not open the output's commitment.
    CommitmentMismatch,
    /// The key image is not a canonical, torsion-free, non-identity point.
    InvalidKeyImage,
    /// The key image proof does not verify.
    BadKeyImageProof,
    /// A message signature is not a `SigV2` string of 64 bytes.
    MalformedSignature,
    /// A message signature does not verify.
    BadSignature,
    /// The block header bytes could not be parsed.
    MalformedHeader,
    /// The Merkle branch does not fit the transaction count and index.
    BadMerkleProof,
    /// The block is not known to the light client.
    UnknownBlock,
    /// The block is known but not on the heaviest chain.
    NotInMainChain,
    /// The header's parent is not known.
    UnknownParent,
    /// Not enough ancestors are known to check the header.
    InsufficientHistory,
    /// The header's hard fork version is older than RandomX.
    UnsupportedHardFork,
    /// The header's timestamp is below the median of the previous 60 blocks.
    TimestampTooEarly,
    /// A header's timestamp is more than two hours after the caller's clock.
    TimestampTooLate,
    /// The difficulty computation overflowed.
    DifficultyOverflow,
    /// The proof of work does not meet the difficulty.
    BadProofOfWork,
    /// The RandomX seed block is not known.
    UnknownSeed,
    /// The checkpoint is too short or its heights are not consecutive, or
    /// the fork bound is not below the kept history.
    BadCheckpoint,
    /// The header's branch starts deeper below the main tip than the client
    /// allows.
    ForkTooDeep,
    /// A block to prune is on the main chain, or its branch is still within
    /// the fork bound.
    NotPrunable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
