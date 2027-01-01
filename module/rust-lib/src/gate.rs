//! Who may call what: one table over every method `monero_attestation_module` exports.
//!
//! This module holds the key of an account that signs, stakes, challenges, spends gas and starts
//! work that goes on by itself (a relayer's), and Logos lets any installed module call any other.
//! So each call reads its caller (`logos_rust_sdk::current_caller()`, in `glue.rs`) and asks this
//! table:
//!
//! * [`Access::Open`]: a read of the node, of LEZ or of what the module is set to. Any caller.
//! * [`Access::Only`]: anything that signs, spends, configures, or starts or stops what the module
//!   does on its own. Only the modules that call it today, by their exact names (the lists
//!   below), and the host when the node was started with [`ALLOW_HOST_ENV`] set to `1`. A method
//!   no module calls today has an empty list: only that host.
//!
//! **The host's anchor is refused by default.** It is what `logoscore` and `logosctl` present, but
//! also what any other app's view presents on a Basecamp that gives its plugins the host's identity
//! (the protocol pinned here seeds nothing, but the host that loads a plugin decides), and Logos
//! does not tell the two apart. A server relayer driven from a shell allows the host explicitly,
//! when the node starts, with the environment variable set for the node's process; never in an app's
//! own run.
//!
//! A caller that cannot be named (`Unknown`: no dispatch, a document this build cannot read, an arm
//! a newer Logos added) is refused, and so is a method the table does not list: a method added
//! without a line here is refused until it has one. There is no wildcard. The tests below read the
//! contract in `glue.rs` and fail for a method that has no line, or a line with no method, and for a
//! method of `glue.rs` that does not ask the table first.

/// The zXMR bridge's module: it reads this module's node and attestation, and sets its account
/// when the person chooses the relayer's (`configure`).
pub const ZXMR_MODULE: &str = "zxmr_module";

/// The zXMR app's backend module (`zxmr/ui/metadata.json`: `zxmr_ui_backend`, the core module the
/// view's calls go through): what the person clicked on the Relay pages and the Deploy page.
pub const ZXMR_UI_BACKEND: &str = "zxmr_ui_backend";

/// The environment variable that lets the host's anchor (a shell: `logoscore`, `logosctl`) call what
/// signs, spends or configures. Read once, when the module starts: it is set for the node's process
/// by whoever starts the node (`1` allows; anything else, or nothing, does not).
pub const ALLOW_HOST_ENV: &str = "MONERO_ATTESTATION_ALLOW_HOST";

/// Whether the host is allowed, from the environment this process started with.
pub fn host_allowed() -> bool {
    static ALLOWED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ALLOWED.get_or_init(|| std::env::var(ALLOW_HOST_ENV).is_ok_and(|v| v.trim() == "1"))
}

/// Who is calling, as `logos_rust_sdk::LogosCaller` says (kept apart from the SDK so that the table
/// is tested without it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Caller {
    Unknown,
    /// The host's anchor: a shell (`logoscore`, `logosctl`), or any app's view on a host that gives
    /// plugins its identity. Not a module.
    Host,
    Module(String),
    Derived {
        parent: String,
        leaf: String,
    },
    Operator(String),
}

impl Caller {
    /// Who, in a sentence.
    pub fn describe(&self) -> String {
        match self {
            Caller::Unknown => "a caller that could not be named".to_owned(),
            Caller::Host => "the host (a shell, or another app's screen)".to_owned(),
            Caller::Module(n) => format!("the module {n}"),
            Caller::Derived { parent, leaf } => format!("{parent}'s {leaf}"),
            Caller::Operator(n) => format!("the operator token {n}"),
        }
    }
}

/// Who may call a method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// A read: any caller.
    Open,
    /// These modules, by exact name, and the host if the operator allowed it. Empty: the host only.
    Only(&'static [&'static str]),
}

use Access::{Only, Open};

/// What the bridge's module and the app's backend both call.
const BRIDGE_AND_APP: &[&str] = &[ZXMR_MODULE, ZXMR_UI_BACKEND];
/// What only the app's backend calls (the Relay and Deploy pages).
const APP: &[&str] = &[ZXMR_UI_BACKEND];
/// What no module calls today: a server relayer's shell, when the operator allowed it.
const SHELL: &[&str] = &[];

/// Every exported method, and who may call it. Who calls each was read in `zxmr` (module/ and ui/)
/// and in `logos-xmr-fundraise` (which calls none: it reads Monero from `monero_node_module`).
pub const METHODS: &[(&str, Access)] = &[
    // The config. `zxmr_module` sets the relayer's `account` through `configure`; the app's Relay
    // pages set the attestation, the account and `autoRelay` through it, and `autoDefend` through
    // `set_auto_defend`. `set_auto_relay` has no caller: the app switches `autoRelay` with `configure`.
    ("configure", Only(BRIDGE_AND_APP)),
    ("get_config", Open),
    ("set_auto_defend", Only(APP)),
    ("set_auto_relay", Only(SHELL)),
    // Reads of the program, the node and the attestation.
    ("program_check", Open),
    ("height", Open),
    ("block", Open),
    ("evidence", Open),
    ("checkpoint", Open),
    ("attestation", Open),
    ("place", Open),
    ("relayer", Open),
    ("headers", Open),
    ("suspicious_headers", Open),
    ("dispute_status", Open),
    ("disputes", Open),
    ("awaiting", Open),
    ("push_status", Open),
    // Sends: the Deploy page starts the attestation; the Relay pages push, stake and unstake,
    // withdraw, challenge and answer disputes. A shell relays headers by hand (`relay`,
    // `submit_header`), names the account it relays for and runs the duties once.
    ("initialize", Only(APP)),
    ("submit_header", Only(SHELL)),
    ("relay", Only(SHELL)),
    ("set_acts_for", Only(SHELL)),
    ("push_headers", Only(APP)),
    ("push_cancel", Only(APP)),
    ("step_aside", Only(APP)),
    ("stake", Only(APP)),
    ("unstake", Only(APP)),
    ("withdraw", Only(APP)),
    ("challenge", Only(APP)),
    ("respond", Only(APP)),
    ("tick", Only(SHELL)),
];

/// The access of `method`; none for a method the table does not list.
pub fn access_of(method: &str) -> Option<Access> {
    METHODS.iter().find(|(m, _)| *m == method).map(|(_, a)| *a)
}

/// Whether `caller` may call `method`; the refusal, in words, when not.
pub fn admit(method: &str, caller: &Caller, allow_host: bool) -> Result<(), String> {
    match access_of(method) {
        Some(Open) => Ok(()),
        Some(Only(modules)) => match caller {
            Caller::Module(n) if modules.contains(&n.as_str()) => Ok(()),
            Caller::Host if allow_host => Ok(()),
            Caller::Host => Err(format!(
                "monero_attestation_module refused {method}: it signs, spends or changes what the module does, so only {}, not the host (a shell, or another app's screen). \
                 A server relayer driven from a shell allows the host with {ALLOW_HOST_ENV}=1 when the node starts.",
                who(modules)
            )),
            other => Err(format!(
                "monero_attestation_module refused {method}: it signs, spends or changes what the module does, so only {} may call it, not {}.",
                who(modules),
                other.describe()
            )),
        },
        None => Err(format!(
            "monero_attestation_module refused {method}: it is not a method this module lists for any caller."
        )),
    }
}

/// The modules that may call, in words.
fn who(modules: &[&str]) -> String {
    match modules {
        [] => "a shell the operator allowed".to_owned(),
        [one] => format!("the module {one} may call it"),
        many => format!("the modules {} may call it", many.join(" and ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(n: &str) -> Caller {
        Caller::Module(n.to_owned())
    }

    /// The method names of the contract in `glue.rs` (the trait's, in order).
    fn contract() -> Vec<String> {
        let src = include_str!("glue.rs");
        let from = src.find("pub trait MoneroAttestationModule:").expect("the trait");
        let to = src[from..].find("fn on_context_ready").expect("its last method") + from;
        src[from..to]
            .lines()
            .filter_map(|l| l.strip_prefix("    fn "))
            .filter_map(|l| l.split('(').next())
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn every_exported_method_has_exactly_one_line_and_every_line_a_method() {
        let methods = contract();
        assert!(methods.len() >= 30, "the contract was read: {methods:?}");
        for m in &methods {
            assert_eq!(METHODS.iter().filter(|(n, _)| n == m).count(), 1, "{m} has no single line in gate::METHODS");
        }
        for (n, _) in METHODS {
            assert!(methods.contains(&(*n).to_owned()), "gate::METHODS names {n}, which the module does not export");
        }
    }

    #[test]
    fn every_method_of_the_glue_asks_the_table_first() {
        let src = include_str!("glue.rs");
        let from = src.find("impl MoneroAttestationModule for MoneroAttestationModuleImpl").expect("the impl");
        let body = &src[from..];
        for m in contract() {
            let at = body.find(&format!("    fn {m}(")).unwrap_or_else(|| panic!("{m} is not implemented"));
            let first = body[at..].lines().nth(1).expect("a body").trim();
            assert_eq!(first, format!("gate!(\"{m}\");"), "{m} does not start with gate!(\"{m}\") in the glue");
        }
    }

    #[test]
    fn a_read_is_open_to_any_caller_even_one_that_cannot_be_named() {
        for caller in [Caller::Unknown, Caller::Host, module("some_module"), Caller::Operator("x".into())] {
            for m in [
                "get_config",
                "program_check",
                "height",
                "block",
                "evidence",
                "checkpoint",
                "attestation",
                "place",
                "relayer",
                "headers",
                "suspicious_headers",
                "dispute_status",
                "disputes",
                "awaiting",
                "push_status",
            ] {
                assert_eq!(admit(m, &caller, false), Ok(()), "{m} for {caller:?}");
            }
        }
    }

    #[test]
    fn what_signs_spends_or_configures_is_for_the_modules_that_call_it_and_the_allowed_shell() {
        let closed: Vec<&str> = METHODS.iter().filter(|(_, a)| *a != Open).map(|(m, _)| *m).collect();
        assert_eq!(closed.len(), 16, "a new closed method is a decision: {closed:?}");
        for m in &closed {
            let Some(Only(allowed)) = access_of(m) else { unreachable!() };
            // Each listed module is admitted, by its exact name only.
            for name in allowed {
                assert_eq!(admit(m, &module(name), false), Ok(()), "{m} for {name}");
            }
            // The host is refused unless the operator allowed it when starting the node.
            let refused = admit(m, &Caller::Host, false).expect_err(&format!("{m} for the host"));
            assert!(
                refused.contains("not the host") && refused.contains("MONERO_ATTESTATION_ALLOW_HOST=1"),
                "{refused}"
            );
            assert_eq!(admit(m, &Caller::Host, true), Ok(()), "{m} for the host the operator allowed");
            for other in [
                module("monero_wallet_backend"),
                module("zxmr_ui"),
                module("zxmr_ui_backend_x"),
                module("zxmr_module_"),
                module(""),
                Caller::Unknown,
                Caller::Operator(ZXMR_UI_BACKEND.into()),
                Caller::Derived { parent: ZXMR_UI_BACKEND.into(), leaf: "x".into() },
            ] {
                for allow in [false, true] {
                    // Allowing the host admits no other kind of caller.
                    let refused = admit(m, &other, allow).expect_err(&format!("{m} for {other:?}"));
                    assert!(refused.starts_with(&format!("monero_attestation_module refused {m}:")), "{refused}");
                }
            }
        }
    }

    #[test]
    fn the_bridge_may_set_the_relayers_account_and_nothing_else_that_signs() {
        // zxmr_module calls `configure` (Choose the relayer's account) and reads; nothing else.
        let bridge = module(ZXMR_MODULE);
        let may: Vec<&str> =
            METHODS.iter().filter(|(m, a)| *a != Open && admit(m, &bridge, false).is_ok()).map(|(m, _)| *m).collect();
        assert_eq!(may, ["configure"]);
        // The app's backend: the Relay and Deploy pages' calls.
        let app = module(ZXMR_UI_BACKEND);
        let may: Vec<&str> =
            METHODS.iter().filter(|(m, a)| *a != Open && admit(m, &app, false).is_ok()).map(|(m, _)| *m).collect();
        assert_eq!(
            may,
            [
                "configure",
                "set_auto_defend",
                "initialize",
                "push_headers",
                "push_cancel",
                "step_aside",
                "stake",
                "unstake",
                "withdraw",
                "challenge",
                "respond"
            ]
        );
        // What no module calls is a shell's, when the operator allowed it.
        for m in ["set_auto_relay", "submit_header", "relay", "set_acts_for", "tick"] {
            assert!(admit(m, &app, false).is_err() && admit(m, &bridge, false).is_err(), "{m}");
            assert_eq!(admit(m, &Caller::Host, true), Ok(()));
        }
    }

    #[test]
    fn a_method_the_table_does_not_list_is_refused_to_everyone() {
        for caller in [Caller::Host, module(ZXMR_UI_BACKEND)] {
            assert!(admit("a_new_method", &caller, true).unwrap_err().contains("not a method this module lists"));
        }
    }
}
