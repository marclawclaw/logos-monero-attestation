//! Knowing a transaction is in a block, without holding `lez_core`.
//!
//! `lez_core`'s `poll_transaction_status` locks the wallet and waits, on the
//! module's one thread, until the transaction is in a block: 15 to 30 s on a
//! devnet, minutes at worst. While it waits `lez_core` answers nothing else,
//! so every read of LEZ (this module's, the attestation's, the LEZ App's) times
//! out, and a sender with one transaction per header keeps it frozen.
//!
//! What this module asks instead is short calls, repeated from its own thread
//! with its own sleep between them: the nonce of the account that signed. A
//! public transaction advances the nonce of each account that signs it (the
//! payer's too: a payer that is not among the signers co-signs), when a block
//! includes it, and also when the program refuses it there (a refused action
//! "reverts, keeping the fee and burning the signers' replay nonces": LEZ's
//! `settle_charged_transaction`). So a nonce above what it was before the send
//! says the transaction is in a block, and the nonce says nothing of how it
//! went: what the transaction did is `lez_core`'s `get_transaction`, asked once
//! after.
//!
//! One transaction at a time per account is what makes the comparison exact:
//! [`crate::guard::Guarded`]'s lane for the sends of this module. A send of
//! another wallet user from the same account in the same moment would read as
//! this one's inclusion.

use std::time::{Duration, Instant};

use serde_json::Value;

use crate::Result;

/// How often the nonce is read while a transaction is waited for.
pub const PACE: Duration = Duration::from_secs(2);

/// Time, so the waits can be tried without waiting.
pub trait Clock {
    /// Time since the wait began.
    fn elapsed(&self) -> Duration;
    /// Let `d` pass: sleep, on the caller's own thread.
    fn sleep(&self, d: Duration);
}

/// The wall clock.
pub struct Wall(Instant);

impl Wall {
    pub fn start() -> Self {
        Self(Instant::now())
    }
}

impl Clock for Wall {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The accounts a send advances the nonce of: those that sign it, and `payer`
/// (hex, empty for none), which `lez_core` adds as a co-signer when it is not
/// among them.
pub fn signing<'a>(accounts: &'a [String], signers: &'a [bool], payer: &'a str) -> impl Iterator<Item = &'a str> {
    accounts
        .iter()
        .zip(signers)
        .filter(|(_, signs)| **signs)
        .map(|(a, _)| a.as_str())
        .chain((!payer.is_empty()).then_some(payer))
}

/// The nonce of an account as `lez_core` reads it (`get_account_public`:
/// `{ "nonce": "<decimal>", … }`): 0 for one LEZ does not have (null), which is
/// what its first signature uses.
pub fn nonce_of(account: &Value) -> Result<u128> {
    match &account["nonce"] {
        Value::Null => Ok(0),
        Value::String(s) => s.trim().parse().map_err(|e| format!("lez_core: nonce {s:?}: {e}")),
        Value::Number(n) => n.as_u64().map(u128::from).ok_or_else(|| format!("lez_core: nonce {n}")),
        other => Err(format!("lez_core: nonce {other}")),
    }
}

/// The signers of a send and their nonces before it: the transaction is in a
/// block once one of them is higher.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Watch(Vec<(String, u128)>);

impl Watch {
    /// Read the nonces of `accounts` (hex; duplicates once) with `read`: before the send.
    pub fn before<S: AsRef<str>>(
        accounts: impl IntoIterator<Item = S>,
        mut read: impl FnMut(&str) -> Result<Value>,
    ) -> Result<Self> {
        let mut watched: Vec<(String, u128)> = Vec::new();
        for id in accounts {
            let id = id.as_ref();
            if !watched.iter().any(|(w, _)| w == id) {
                watched.push((id.to_owned(), nonce_of(&read(id)?)?));
            }
        }
        Ok(Self(watched))
    }

    /// Nothing to compare: a send with no signer (the wallet refuses one).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a signer's nonce is above what it was.
    pub fn advanced(&self, mut read: impl FnMut(&str) -> Result<Value>) -> Result<bool> {
        for (id, before) in &self.0 {
            if nonce_of(&read(id)?)? > *before {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Ask `done` every `every`, from this thread, until it says yes or `within`
/// is up (it is asked once more then): whether it said yes. A question that
/// fails (`lez_core` slow, the wallet being used) is asked again; it is an error
/// only when not one was ever answered.
pub fn wait_until(
    clock: &impl Clock,
    every: Duration,
    within: Duration,
    mut done: impl FnMut() -> Result<bool>,
) -> Result<bool> {
    let mut answered = false;
    let mut last_error = None;
    loop {
        match done() {
            Ok(true) => return Ok(true),
            Ok(false) => answered = true,
            Err(e) => last_error = Some(e),
        }
        let left = within.saturating_sub(clock.elapsed());
        if left.is_zero() {
            break;
        }
        clock.sleep(every.min(left));
    }
    match (answered, last_error) {
        (false, Some(e)) => Err(e),
        _ => Ok(false),
    }
}

/// Whether the transaction `hash`, sent after `watch` was taken, is in a block
/// within `within`: the signers' nonces, read from here every [`PACE`].
/// `poll` is `lez_core`'s own wait (it holds `lez_core` for the whole wait),
/// used only for a send with no signer to read.
pub fn included(
    watch: &Watch,
    hash: &str,
    mut read: impl FnMut(&str) -> Result<Value>,
    poll: impl FnOnce(&str) -> Result<bool>,
    clock: &impl Clock,
    within: Duration,
) -> Result<bool> {
    if watch.is_empty() {
        return poll(hash);
    }
    wait_until(clock, PACE, within, || watch.advanced(&mut read))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use serde_json::json;

    use super::*;

    /// Time that passes only by sleeping, and what was slept.
    #[derive(Default)]
    struct Fake {
        now: Cell<Duration>,
        slept: RefCell<Vec<Duration>>,
    }

    impl Clock for Fake {
        fn elapsed(&self) -> Duration {
            self.now.get()
        }

        fn sleep(&self, d: Duration) {
            self.slept.borrow_mut().push(d);
            self.now.set(self.now.get() + d);
        }
    }

    type Nonces = Vec<(&'static str, u128)>;
    type OnRead<'a> = Box<dyn Fn(usize, &mut Nonces) + 'a>;

    /// LEZ's accounts, by id, read one at a time: each read counted, and the
    /// nonces moved by `on_read(n)` (the n-th read overall).
    struct World<'a> {
        nonces: RefCell<Nonces>,
        reads: Cell<usize>,
        on_read: OnRead<'a>,
    }

    impl<'a> World<'a> {
        fn new(nonces: &[(&'static str, u128)], on_read: impl Fn(usize, &mut Nonces) + 'a) -> Self {
            Self { nonces: RefCell::new(nonces.to_vec()), reads: Cell::new(0), on_read: Box::new(on_read) }
        }

        fn read(&self, id: &str) -> Result<Value> {
            let n = self.reads.get() + 1;
            self.reads.set(n);
            (self.on_read)(n, &mut self.nonces.borrow_mut());
            Ok(match self.nonces.borrow().iter().find(|(a, _)| *a == id) {
                Some((_, nonce)) => json!({ "nonce": nonce.to_string(), "actor_states": [] }),
                None => Value::Null,
            })
        }
    }

    const WITHIN: Duration = Duration::from_secs(180);

    fn never(_: &str) -> Result<bool> {
        panic!("the blocking poll holds lez_core: it must not be asked while there is a signer to read")
    }

    #[test]
    fn a_transaction_lands_when_its_signers_nonce_goes_up() {
        let clock = Fake::default();
        // The nonce moves at the fourth read overall (one was the baseline).
        let world = World::new(&[("aa", 7)], |n, nonces| {
            if n >= 4 {
                nonces[0].1 = 8;
            }
        });
        let watch = Watch::before(["aa"], |id| world.read(id)).unwrap();
        assert_eq!(world.reads.get(), 1);
        assert!(included(&watch, "ab12", |id| world.read(id), never, &clock, WITHIN).unwrap());
        // Three reads after the baseline, the third saw it: two sleeps of the pace between them, from this thread.
        assert_eq!(world.reads.get(), 4);
        assert_eq!(*clock.slept.borrow(), vec![PACE, PACE]);
    }

    #[test]
    fn a_transaction_that_never_lands_ends_at_the_deadline_with_no_error() {
        let clock = Fake::default();
        let world = World::new(&[("aa", 7)], |_, _| {});
        let watch = Watch::before(["aa"], |id| world.read(id)).unwrap();
        let landed = included(&watch, "ab12", |id| world.read(id), never, &clock, Duration::from_secs(10)).unwrap();
        assert!(!landed);
        assert_eq!(clock.elapsed(), Duration::from_secs(10), "it waited for the deadline, no longer");
        // 0, 2, 4, 6, 8 and 10 s.
        assert_eq!(world.reads.get(), 1 + 6);
    }

    #[test]
    fn the_last_sleep_is_cut_to_the_deadline() {
        let clock = Fake::default();
        let r = wait_until(&clock, PACE, Duration::from_secs(5), || Ok(false));
        assert_eq!(r, Ok(false));
        assert_eq!(*clock.slept.borrow(), vec![PACE, PACE, Duration::from_secs(1)]);
    }

    #[test]
    fn a_nonce_that_is_not_above_the_old_one_is_not_a_landing() {
        let clock = Fake::default();
        // Another signer's nonce moved: not ours.
        let world = World::new(&[("aa", 7), ("bb", 1)], |n, nonces| {
            if n >= 3 {
                nonces[1].1 = 2;
            }
        });
        let watch = Watch::before(["aa"], |id| world.read(id)).unwrap();
        assert!(!included(&watch, "h", |id| world.read(id), never, &clock, Duration::from_secs(6)).unwrap());
    }

    #[test]
    fn any_signer_landing_is_the_transaction_landing() {
        let clock = Fake::default();
        let world = World::new(&[("aa", 7), ("bb", 1)], |n, nonces| {
            if n >= 5 {
                nonces[1].1 = 2;
            }
        });
        // Two signers, one twice in the list: read once each.
        let watch = Watch::before(["aa", "bb", "aa"], |id| world.read(id)).unwrap();
        assert_eq!(world.reads.get(), 2);
        assert!(included(&watch, "h", |id| world.read(id), never, &clock, WITHIN).unwrap());
    }

    #[test]
    fn an_account_lez_does_not_have_yet_starts_at_nonce_zero() {
        // A new account signs with nonce 0: LEZ has it after the first block.
        assert_eq!(nonce_of(&Value::Null), Ok(0));
        let clock = Fake::default();
        let world = World::new(&[], |n, nonces| {
            if n >= 3 {
                nonces.push(("new", 1));
            }
        });
        let watch = Watch::before(["new"], |id| world.read(id)).unwrap();
        assert!(included(&watch, "h", |id| world.read(id), never, &clock, WITHIN).unwrap());
    }

    #[test]
    fn the_accounts_a_send_advances_are_its_signers_and_its_payer() {
        let accounts = ["aa".to_owned(), "bb".to_owned(), "cc".to_owned()];
        let signers = [true, false, true];
        let all: Vec<_> = signing(&accounts, &signers, "pp").collect();
        assert_eq!(all, ["aa", "cc", "pp"]);
        // No payer configured: the signers alone. No signer at all: the payer, which co-signs.
        assert_eq!(signing(&accounts, &signers, "").collect::<Vec<_>>(), ["aa", "cc"]);
        assert_eq!(signing(&accounts, &[false; 3], "pp").collect::<Vec<_>>(), ["pp"]);
    }

    #[test]
    fn nonces_are_read_as_lez_core_writes_them() {
        assert_eq!(nonce_of(&json!({ "nonce": "340282366920938463463374607431768211455" })), Ok(u128::MAX));
        assert_eq!(nonce_of(&json!({ "nonce": 5 })), Ok(5));
        assert!(nonce_of(&json!({ "nonce": "x" })).is_err());
        assert!(nonce_of(&json!({ "nonce": [] })).is_err());
    }

    #[test]
    fn reads_that_fail_are_asked_again() {
        let clock = Fake::default();
        let fails = Cell::new(2);
        let done = || {
            if fails.get() > 0 {
                fails.set(fails.get() - 1);
                Err("lez_core: no answer".to_owned())
            } else {
                Ok(true)
            }
        };
        assert_eq!(wait_until(&clock, PACE, WITHIN, done), Ok(true));
    }

    #[test]
    fn a_lez_core_that_never_answers_is_an_error_not_a_time_out() {
        let clock = Fake::default();
        let r = wait_until(&clock, PACE, Duration::from_secs(4), || Err("lez_core: no answer".into()));
        assert_eq!(r, Err("lez_core: no answer".to_owned()));
        // One that answered "not yet" before it went silent is a wait that ran out.
        let first = Cell::new(true);
        let r = wait_until(&clock, PACE, Duration::from_secs(4), || {
            if first.replace(false) {
                Ok(false)
            } else {
                Err("lez_core: no answer".into())
            }
        });
        assert_eq!(r, Ok(false));
    }

    #[test]
    fn a_baseline_that_cannot_be_read_stops_the_send_before_it() {
        let r = Watch::before(["aa"], |_| Err("lez_core: no answer".to_owned()));
        assert_eq!(r, Err("lez_core: no answer".to_owned()));
    }

    #[test]
    fn a_send_with_no_signer_falls_back_to_lez_cores_own_wait() {
        let clock = Fake::default();
        let watch = Watch::before(Vec::<String>::new(), |_| panic!("nothing to read")).unwrap();
        assert!(watch.is_empty());
        let read = |_: &str| -> Result<Value> { panic!("nothing to read") };
        assert_eq!(included(&watch, "ab12", read, |h| Ok(h == "ab12"), &clock, WITHIN), Ok(true));
        assert!(clock.slept.borrow().is_empty());
    }
}
