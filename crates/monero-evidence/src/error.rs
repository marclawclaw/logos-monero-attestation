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
    /// The attestation's proof-of-work mode does not take this message:
    /// headers go through claims under `FraudProof`, and claims and disputes
    /// exist only there.
    WrongPowMode,
    /// The attestation's fraud-proof parameters are out of range.
    BadFraudProofParams,
    /// The step machine is not the one the attestation's config names.
    WrongMachine,
    /// A claim of zero steps, which cannot be disputed.
    ZeroSteps,
    /// No pending or final claim has this id.
    UnknownClaim,
    /// A claim with this id exists, or existed and was closed.
    ClaimExists,
    /// The header's cache claim is unknown, rejected, or for another seed.
    BadCacheClaim,
    /// The header's parent is pending, and the parent claim named is not a
    /// pending claim of it.
    BadParentClaim,
    /// The block is final already: there is nothing to claim.
    AlreadyFinal,
    /// The claim's challenge window has passed: it can no longer be
    /// challenged.
    ChallengeWindowClosed,
    /// The claim cannot become final yet: its window has not passed, a
    /// dispute on it is open, or its cache claim or parent is not final.
    NotFinalYet,
    /// The claim cannot be dropped: neither its parent claim nor its cache
    /// claim was closed under it.
    NotDroppable,
    /// No open dispute has this id.
    UnknownDispute,
    /// This challenger already has a dispute open on the claim.
    DisputeExists,
    /// The dispute is open on a claim that is still pending.
    DisputeLive,
    /// The sender is not the party whose move it is.
    NotYourMove,
    /// The move does not fit the dispute: the wrong number of roots, a
    /// sub-range out of range, or a witness before the range is one step.
    BadMove,
    /// The move's deadline has passed.
    DeadlinePassed,
    /// The move's deadline has not passed: nobody has timed out.
    DeadlineNotPassed,
    /// The witness does not match the state it steps from.
    BadWitness,
    /// A cache claim's programs are not those its commitments name.
    BadPrograms,
    /// The relayer has a stake already, or had one slashed.
    StakeExists,
    /// The relayer has no stake it may claim on: none, or it is leaving.
    NotStaked,
    /// The relayer's stake was slashed.
    StakeSlashed,
    /// The stake cannot be withdrawn yet: the relayer has not unstaked, the
    /// delay has not passed, or a claim of its is pending.
    StakeLocked,
    /// The claim is to be dropped (its claimant was slashed, or it relies on
    /// a rejected claim): it can be neither challenged, won by a timeout,
    /// nor finalized.
    ClaimDroppable,
    /// A step checked elsewhere does not step from the dispute's agreed
    /// root: the dispute moved since, or it is another's.
    StaleStep,
    /// A batch holds nothing.
    EmptyBatch,
    /// The attestation's tip is lower than the read needs.
    TipTooLow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}
