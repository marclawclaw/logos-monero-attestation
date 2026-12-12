//! A state attestation: its config and hash, its stall history, and header
//! submission through it.

use monero_lightclient::{
    attestation::{Attestation, AttestationConfig, PowMode, StallHistory, MAX_STALLS},
    chain::{ChainView, FUTURE_TIME_LIMIT, KEEP_HEADERS},
    keys::Network,
    sim::{SimChain, UncheckedPow},
};

/// Every field of the config is in its hash: a curator who checked one
/// config cannot be handed another under the same hash.
#[test]
fn the_config_hash_covers_every_field() {
    let att = Attestation::from_chain(SimChain::new().chain, PowMode::Unchecked, 1000, 0);
    let c = *att.config();
    assert_eq!(att.config_hash(), c.hash());
    assert_eq!(att.attestation(), c.hash());
    assert_eq!((c.retention, c.max_fork_depth, c.network), (KEEP_HEADERS, 50, Network::Mainnet));
    let mut changed = vec![
        AttestationConfig { network: Network::Stagenet, ..c },
        AttestationConfig { max_fork_depth: 49, ..c },
        AttestationConfig { retention: 1, ..c },
        AttestationConfig { second: 1, ..c },
    ];
    for f in [
        |c: &mut AttestationConfig| c.checkpoint.height += 1,
        |c: &mut AttestationConfig| c.checkpoint.hash[0] ^= 1,
        |c: &mut AttestationConfig| c.checkpoint.cumulative_difficulty += 1,
    ] {
        let mut d = c;
        f(&mut d);
        changed.push(d);
    }
    for d in changed {
        assert_ne!(d.hash(), c.hash(), "{d:?}");
    }
    // The same chain started the same way has the same config: what tells
    // two such deployments apart is the program's account.
    let again = Attestation::from_chain(SimChain::new().chain, PowMode::Unchecked, 1000, 99);
    assert_eq!(again.config_hash(), att.config_hash());
}

/// The history keeps, for any lag, when the tip last caught up after falling
/// further behind than that.
#[test]
fn the_stall_history_answers_for_any_lag() {
    let mut s = StallHistory::starting(0);
    // Behind by 100 at 1000, then by 10 at 2000, then by 50 at 3000.
    s.advance(1000, 900, 950);
    s.advance(2000, 1990, 2000);
    s.advance(3000, 2950, 2960);
    assert_eq!(s.advanced_at, 3000);
    assert_eq!(s.caught_up_since(5), 3000);
    assert_eq!(s.caught_up_since(10), 3000);
    assert_eq!(s.caught_up_since(49), 3000);
    assert_eq!(s.caught_up_since(50), 1000);
    assert_eq!(s.caught_up_since(99), 1000);
    assert_eq!(s.caught_up_since(100), 0);
    // A tip that does not advance changes nothing.
    s.advance(4000, 2960, 2960);
    assert_eq!(s.advanced_at, 3000);
    // Bounded: the longest stalls are kept.
    let mut s = StallHistory::starting(0);
    for i in 0..(2 * MAX_STALLS as u64) {
        let now = 1_000_000 * (i + 1);
        s.advance(now, now - (1000 - i), now);
    }
    assert_eq!(s.stalls.len(), MAX_STALLS);
    assert_eq!(s.caught_up_since(0), 1_000_000 * 2 * MAX_STALLS as u64);
}

/// Headers go through the attestation on its clock: a header from the
/// future is refused, and an advancing tip records when it advanced and how
/// far behind it had been.
#[test]
fn headers_advance_the_tip_and_record_stalls() {
    let mut miner = SimChain::new();
    let start = miner.chain.tip().timestamp;
    let mut att = Attestation::from_chain(miner.chain.clone(), PowMode::Unchecked, 1000, start * 1000);
    let tip = miner.chain.tip().hash;
    let block = miner.mine_with(tip, 3 * 3600, &[], &UncheckedPow).unwrap();
    let (header, root, count) = miner.submission(&block);
    let at = miner.chain.tip().timestamp;
    let too_early = (at - FUTURE_TIME_LIMIT - 1) * 1000;
    assert_eq!(att.submit_header(&header, &root, count, too_early), Err(monero_lightclient::Error::TimestampTooLate));
    let now = at * 1000 + 5000;
    assert_eq!(att.submit_header(&header, &root, count, now), Ok(block));
    assert_eq!(att.tip_time(), at * 1000);
    assert_eq!(att.stalls().advanced_at, now);
    assert_eq!(att.stalls().caught_up_since(0), now);
    // The head carries it all; a partial attestation built from it agrees.
    let head = att.head();
    assert_eq!(head.config, *att.config());
    let partial = Attestation::partial(head.clone());
    assert_eq!((partial.config_hash(), partial.stalls()), (att.config_hash(), att.stalls()));
    assert_eq!(partial.head(), head);
}
