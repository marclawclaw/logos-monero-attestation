//! The bounds on every call out: a call that gets no answer ends in an error
//! at its limit, the helper that made it is counted until it ends, too many of
//! them stop further calls at once, a long call is said to be long, and the
//! locks and loops around them do not wait for good.
//!
//! `cargo test --no-default-features --test guard`

use std::{
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use monero_attestation_module::{
    guard::{is_unreachable, Lane, Policy, Remote},
    jobs::{lock_for, run_worker},
};

fn quick() -> Policy {
    Policy {
        read: Duration::from_millis(200),
        send: Duration::from_millis(200),
        lane_wait: Duration::from_millis(100),
        read_warn_after: Duration::from_millis(50),
        send_warn_after: Duration::from_millis(50),
        warn_every: Duration::from_millis(50),
        max_outstanding: 2,
    }
}

const NEVER: Duration = Duration::from_secs(3600);

fn silent() -> Remote {
    Remote::new("lez_core", quick()).logging_to(|_| {})
}

#[test]
fn a_call_that_answers_is_answered_and_one_that_fails_says_why() {
    let r = silent();
    assert_eq!(r.call("read", Duration::from_secs(5), NEVER, || Ok(7)), Ok(7));
    assert_eq!(
        r.call::<u8>("read", Duration::from_secs(5), NEVER, || Err("no such account".into())),
        Err("no such account".into())
    );
    let e = r.call::<u8>("read", Duration::from_secs(5), NEVER, || panic!("boom")).unwrap_err();
    assert!(e.contains("panicked"), "{e}");
    assert_eq!(r.outstanding(), 0);
}

#[test]
fn a_call_that_never_answers_is_an_error_at_its_limit_and_counted_until_it_ends() {
    let r = silent();
    let (release, hold) = mpsc::channel::<()>();
    let t = Instant::now();
    let e = r
        .call::<u8>("get_account_public", Duration::from_millis(150), NEVER, move || {
            let _ = hold.recv();
            Ok(1)
        })
        .unwrap_err();
    let took = t.elapsed();
    assert!(e.contains("lez_core: no answer within 0 s (get_account_public)"), "{e}");
    assert!(took >= Duration::from_millis(140) && took < Duration::from_secs(2), "{took:?}");
    assert_eq!(r.outstanding(), 1, "the call waits on, and says so");
    release.send(()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while r.outstanding() > 0 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn too_many_calls_waiting_stop_the_next_at_once_and_recovery_lets_them_through() {
    let r = silent();
    let releases: Vec<_> = (0..2)
        .map(|_| {
            let (tx, rx) = mpsc::channel::<()>();
            let e = r
                .call::<u8>("read", Duration::from_millis(50), NEVER, move || {
                    let _ = rx.recv();
                    Ok(0)
                })
                .unwrap_err();
            assert!(e.contains("no answer within"), "{e}");
            tx
        })
        .collect();
    assert_eq!(r.outstanding(), 2);
    let (third, took) = {
        let t = Instant::now();
        (r.call("read", Duration::from_secs(5), NEVER, || Ok(1u8)), t.elapsed())
    };
    let e = third.unwrap_err();
    assert!(e.contains("not answering") && e.contains("not tried") && took < Duration::from_millis(40), "{e} {took:?}");
    assert_eq!(r.outstanding(), 2, "the refused call is not counted");
    for tx in releases {
        tx.send(()).unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while r.outstanding() > 0 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(r.call("read", Duration::from_secs(5), NEVER, || Ok(1u8)), Ok(1));
}

static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[test]
fn a_long_call_is_said_to_be_long_and_a_given_up_one_is_said_too() {
    let r = Remote::new("lez_core", quick()).logging_to(|l| LINES.lock().unwrap().push(l.to_owned()));
    // Slow, but it answers: the watchdog speaks while it waits.
    let v = r
        .call("send", Duration::from_secs(5), Duration::from_millis(60), || {
            thread::sleep(Duration::from_millis(280));
            Ok(3u8)
        })
        .unwrap();
    assert_eq!(v, 3);
    let lines = LINES.lock().unwrap().clone();
    assert!(lines.len() >= 3, "{lines:?}");
    assert!(
        lines[0].starts_with("watchdog: send to lez_core has taken ") && lines[0].contains("gives up after 5 s"),
        "{lines:?}"
    );
    // Given up: the last line says so.
    LINES.lock().unwrap().clear();
    let (release, hold) = mpsc::channel::<()>();
    r.call::<u8>("send", Duration::from_millis(120), Duration::from_millis(30), move || {
        let _ = hold.recv();
        Ok(0)
    })
    .unwrap_err();
    let lines = LINES.lock().unwrap().clone();
    assert!(lines.last().unwrap().contains("gave up after 0 s with no answer"), "{lines:?}");
    release.send(()).unwrap();
}

#[test]
fn the_lane_goes_one_at_a_time_and_a_waiter_gives_up() {
    let lane = Lane::new();
    let held = lane.acquire(Duration::from_millis(10)).expect("free");
    assert!(lane.busy());
    let t = Instant::now();
    assert!(lane.acquire(Duration::from_millis(80)).is_none());
    assert!(t.elapsed() >= Duration::from_millis(70));
    thread::scope(|s| {
        let waiter = s.spawn(|| lane.acquire(Duration::from_secs(5)).is_some());
        thread::sleep(Duration::from_millis(30));
        drop(held);
        assert!(waiter.join().unwrap());
    });
    assert!(!lane.busy());
}

#[test]
fn a_lock_is_waited_for_a_while_and_a_poisoned_one_is_taken() {
    let m = Arc::new(Mutex::new(5));
    let g = m.lock().unwrap();
    let t = Instant::now();
    let e = lock_for(&m, Duration::from_millis(80)).unwrap_err();
    assert!(e.starts_with("busy:") && t.elapsed() >= Duration::from_millis(70), "{e}");
    assert!(is_unreachable(&e), "a busy lock is tried again");
    drop(g);
    assert_eq!(*lock_for(&m, Duration::from_millis(80)).unwrap(), 5);
    // A thread that panicked holding it leaves it poisoned: still usable.
    let m2 = Arc::clone(&m);
    let _ = thread::spawn(move || {
        let _g = m2.lock().unwrap();
        panic!("a pass panicked");
    })
    .join();
    assert!(m.is_poisoned());
    assert_eq!(*lock_for(&m, Duration::from_millis(80)).unwrap(), 5);
}

#[test]
fn the_duties_loop_goes_on_after_a_pass_panics() {
    let passes = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    run_worker(Duration::from_millis(10), &stop, || {
        let n = passes.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 2 {
            panic!("a pass fell over");
        }
        if n == 4 {
            stop.store(true, Ordering::SeqCst);
        }
    });
    assert_eq!(passes.load(Ordering::SeqCst), 4, "the pass after the panic ran, and the loop ended when told to");
}

#[test]
fn what_says_a_module_did_not_answer() {
    for e in [
        "lez_core: no answer within 30 s (get_account_public)",
        "lez_core: not answering (64 calls are waiting for it): send not tried",
        "lez_core: Method call lez_core.get_account_public() failed: {\"code\":\"object_unavailable\"}",
        "lez_core: another transaction has been in flight for over 120 s: not answering, this one not sent",
        "monero_node_module: callRemoteMethod timed out",
    ] {
        assert!(is_unreachable(e), "{e}");
    }
    for e in [
        "lez_core: not sent: the sequencer refused",
        "header 5: bad proof of work",
        "the configured account is not staked",
    ] {
        assert!(!is_unreachable(e), "{e}");
    }
}
