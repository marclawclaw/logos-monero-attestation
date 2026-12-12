//! Is the attestation program this module talks to the reviewed build, and
//! can nobody replace it?
//!
//! LEZ's program loader keeps each program's header (its image id and
//! whether it is immutable) on the program's account
//! ([`monero_attestation_types::loader`]). The module reads it once, when
//! the attestation is known (at startup or `configure`), and passes only a
//! program whose image id is [`ATTESTATION_IMAGE_ID`] (the reproducible
//! build of the guest at this module's release, which CI checks) and that
//! is immutable. A devnet that deploys its own build names its image id
//! (`expectedImageId`) and may accept a mutable program (`allowMutable`);
//! the check then says so, it is never skipped.

use monero_attestation_types::loader::{check_header, HeaderMismatch, PROGRAM_LOADER};
use serde::Serialize;

use crate::{actor_state, AccountId, Config, Hash, Lez, Result};

/// The image id of the attestation guest this module ships with: the
/// reproducible (risc0 Docker) build of `program/methods/guest` at this
/// release, as hex of its eight little-endian words. CI's `guest-docker`
/// job rebuilds it and fails if it differs.
pub const ATTESTATION_IMAGE_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// What the check found, as the module reports it (`program_check`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramCheck {
    /// The program checked, hex.
    pub program: String,
    /// Passed: the module sends to it.
    pub ok: bool,
    /// `ok`, `not_a_program`, `wrong_image_id`, `mutable`, or `unreadable`
    /// (LEZ could not be read: checked again on the next call).
    pub code: String,
    /// Why it failed, in words; empty if it passed.
    pub reason: String,
    /// The deployed image id, hex, if there is a header.
    pub image_id: Option<String>,
    /// The image id required, hex.
    pub expected: String,
    /// `shipped` (this module's reviewed build) or `override`
    /// (`expectedImageId`, a devnet's own build).
    pub expected_from: String,
    /// Whether the deployed header is immutable, if there is one.
    pub immutable: Option<bool>,
    /// A mutable program accepted (`allowMutable`, a devnet).
    pub allow_mutable: bool,
}

impl ProgramCheck {
    /// Final: anything but an unreadable LEZ.
    pub fn settled(&self) -> bool {
        self.code != "unreadable"
    }

    /// Whether this check is of `config`'s attestation, under its settings.
    pub fn is_for(&self, config: &Config) -> bool {
        self.program.eq_ignore_ascii_case(&config.attestation)
            && self.expected.eq_ignore_ascii_case(&expected(config).map(|(e, _)| hex::encode(e)).unwrap_or_default())
            && self.allow_mutable == config.allow_mutable
    }
}

/// The image id `config` requires, and where it comes from.
pub fn expected(config: &Config) -> Result<(Hash, &'static str)> {
    if config.expected_image_id.is_empty() {
        Ok((crate::hash(ATTESTATION_IMAGE_ID)?, "shipped"))
    } else {
        Ok((crate::hash(&config.expected_image_id)?, "override"))
    }
}

/// Check `program` through `lez` against `config`'s expectations.
pub fn check(lez: &impl Lez, program: &AccountId, config: &Config) -> Result<ProgramCheck> {
    let (want, from) = expected(config)?;
    let mut c = ProgramCheck {
        program: hex::encode(program),
        ok: false,
        code: String::new(),
        reason: String::new(),
        image_id: None,
        expected: hex::encode(want),
        expected_from: from.into(),
        immutable: None,
        allow_mutable: config.allow_mutable,
    };
    let data = match actor_state(lez, program, &PROGRAM_LOADER) {
        Ok(d) => d.unwrap_or_default(),
        Err(e) => {
            c.code = "unreadable".into();
            c.reason = format!("cannot read the program's header from LEZ yet: {e}");
            return Ok(c);
        }
    };
    let (header, verdict) = check_header(&data, &want, config.allow_mutable);
    c.image_id = header.map(|h| hex::encode(h.image_id_bytes()));
    c.immutable = header.map(|h| h.immutable);
    let which = if from == "shipped" { "this module's reviewed build" } else { "the configured expectedImageId" };
    (c.code, c.reason) = match verdict {
        Ok(()) => ("ok".into(), String::new()),
        Err(HeaderMismatch::NotAProgram) => {
            ("not_a_program".into(), format!("no program is deployed at {}", c.program))
        }
        Err(HeaderMismatch::WrongImageId) => (
            "wrong_image_id".into(),
            format!(
                "the program at {} runs other code: image id {}, not {which}'s {}",
                c.program,
                c.image_id.as_deref().unwrap_or("?"),
                c.expected
            ),
        ),
        Err(HeaderMismatch::Mutable) => {
            ("mutable".into(), format!("the program at {} is mutable: its deployer can replace its code", c.program))
        }
    };
    c.ok = c.code == "ok";
    Ok(c)
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    /// One account: the loader's state on it, if any.
    struct OneProgram(Option<Vec<u8>>);

    impl Lez for OneProgram {
        fn send(&self, _: Vec<String>, _: u64, _: Vec<bool>, _: Vec<u8>, _: Vec<String>) -> Result<Value> {
            Err("no sends".into())
        }
        fn account(&self, _: &str) -> Result<Value> {
            Ok(match &self.0 {
                Some(d) => json!({ "nonce": "0", "actor_states": [
                    { "program": hex::encode(PROGRAM_LOADER), "data": hex::encode(d) },
                ] }),
                None => Value::Null,
            })
        }
    }

    /// The loader's `LoaderEntry::Header` of a program with image id `id`.
    fn header(id: &Hash, immutable: bool) -> Vec<u8> {
        let mut v = vec![0u8];
        v.extend_from_slice(id);
        v.extend_from_slice(&[9; 32]);
        v.push(u8::from(immutable));
        v
    }

    #[test]
    fn passes_only_the_expected_immutable_build() {
        let program = [0xa7; 32];
        let shipped = crate::hash(ATTESTATION_IMAGE_ID).unwrap();
        let config = Config { attestation: hex::encode(program), ..Config::default() };
        let run = |lez: OneProgram, config: &Config| check(&lez, &program, config).unwrap();

        let c = run(OneProgram(Some(header(&shipped, true))), &config);
        assert!(c.ok && c.code == "ok" && c.expected_from == "shipped" && c.immutable == Some(true), "{c:?}");
        assert!(c.is_for(&config));

        let c = run(OneProgram(Some(header(&shipped, false))), &config);
        assert_eq!((c.ok, c.code.as_str()), (false, "mutable"));
        let devnet = Config { allow_mutable: true, ..config.clone() };
        assert!(run(OneProgram(Some(header(&shipped, false))), &devnet).ok);
        assert!(!c.is_for(&devnet), "a change of settings checks again");

        let other = [0x11; 32];
        let c = run(OneProgram(Some(header(&other, true))), &config);
        assert_eq!((c.ok, c.code.as_str()), (false, "wrong_image_id"));
        assert_eq!(c.image_id, Some(hex::encode(other)));
        let own = Config { expected_image_id: hex::encode(other), ..config.clone() };
        let c = run(OneProgram(Some(header(&other, true))), &own);
        assert!(c.ok && c.expected_from == "override", "{c:?}");

        let c = run(OneProgram(None), &config);
        assert_eq!((c.ok, c.code.as_str(), c.settled()), (false, "not_a_program", true));
    }
}
