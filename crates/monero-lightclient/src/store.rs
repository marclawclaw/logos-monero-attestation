//! Keyed state that can be loaded in part.
//!
//! A LEZ program cannot hold the bridge in one account: decoding and
//! re-encoding it all on every message costs more than the message itself. So
//! each record lives in an account of its own, and a message carries only the
//! records it touches. A [`Table`] is a map that knows which of its keys it
//! holds:
//!
//! * A *complete* table holds every key: a key it lacks is absent. This is the
//!   in-memory bridge of tests and simulations.
//! * A *partial* table holds the keys [`Table::load`]ed into it, each with its
//!   value or as known to be absent. Using any other key records a *miss* and
//!   answers as if the key were absent, so the run must be discarded. A client
//!   runs an instruction against a partial state, loads what it missed and runs
//!   it again until nothing is missed ([`run_loading`]): the keys the last run
//!   used are those the program needs.
//! * A *strict* table is a partial table in a program: using a key it was not
//!   given panics, naming the key, so a message that leaves out a record it
//!   needs fails.
//!
//! Every table remembers the value each key had before its first change, so a
//! run can report exactly what it changed ([`Partial::changes`]), and its
//! container can fold the change of a record into totals kept elsewhere
//! ([`Table::changed`]).
//!
//! A record's stored key is the table's one-byte tag followed by the borsh
//! encoding of its key, and its stored value is the borsh encoding of the
//! value; an absent record has no stored value.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::cell::RefCell;

use borsh::{BorshDeserialize, BorshSerialize};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A stored key: a table's tag, then the borsh encoding of the record's key.
pub type StoredKey = Vec<u8>;

/// A change a run made: the stored key and the new stored value (`None` when
/// the record was removed).
pub type StoredChange = (StoredKey, Option<Vec<u8>>);

/// Why stored bytes could not be loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// No table has the key's tag.
    UnknownTag,
    /// The key or the value does not decode.
    Malformed,
    /// The state is complete: it cannot be loaded into.
    NotPartial,
}

/// The keys a partial run used.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Misses {
    /// The stored keys it used without having them.
    pub keys: Vec<StoredKey>,
    /// Every stored key it used, had or not.
    pub touched: Vec<StoredKey>,
    /// Whether the run walked a whole table, which only a complete state can.
    pub scanned: bool,
}

impl Misses {
    /// Whether the run had everything it used.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && !self.scanned
    }
}

/// State made of tables, loadable in part.
pub trait Partial {
    /// Load a stored record into the matching table: `value` is its stored
    /// value, or `None` if it is absent.
    fn load(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError>;
    /// Add the keys this run used, and those it used without having them.
    fn misses(&self, out: &mut Misses);
    /// Make every table strict (see the module documentation).
    fn make_strict(&mut self);
    /// Add the records this run changed.
    fn changes(&self, out: &mut Vec<StoredChange>);
}

#[derive(Clone, Debug)]
struct Used<K> {
    missed: BTreeSet<K>,
    touched: BTreeSet<K>,
    scanned: bool,
}

impl<K> Default for Used<K> {
    fn default() -> Self {
        Used { missed: BTreeSet::new(), touched: BTreeSet::new(), scanned: false }
    }
}

/// A map from `K` to `V` that may hold only some of its keys.
#[derive(Clone, Debug)]
pub struct Table<K, V> {
    entries: BTreeMap<K, V>,
    /// The keys whose value or absence is known; `None` when all are.
    known: Option<BTreeSet<K>>,
    used: RefCell<Used<K>>,
    /// The value each changed key had before its first change.
    before: BTreeMap<K, Option<V>>,
    /// When strict, the table's tag, for the panic.
    strict: Option<u8>,
}

impl<K: Ord, V> Default for Table<K, V> {
    fn default() -> Self {
        Table {
            entries: BTreeMap::new(),
            known: None,
            used: RefCell::new(Used::default()),
            before: BTreeMap::new(),
            strict: None,
        }
    }
}

impl<K: Ord + Clone + core::fmt::Debug, V: Clone + PartialEq> Table<K, V> {
    /// An empty complete table.
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty partial table: it knows no key yet.
    pub fn partial() -> Self {
        Table { known: Some(BTreeSet::new()), ..Self::default() }
    }

    /// Whether the table holds only some of its keys.
    pub fn is_partial(&self) -> bool {
        self.known.is_some()
    }

    /// Make a partial table strict: using a key it was not given panics,
    /// naming `tag` and the key.
    pub fn make_strict(&mut self, tag: u8) {
        if self.is_partial() {
            self.strict = Some(tag);
        }
    }

    fn note(&self, key: &K) {
        if let Some(known) = &self.known {
            if let Some(tag) = self.strict {
                assert!(known.contains(key), "record {tag:#04x} {key:?} is used but was not supplied");
                return;
            }
            let mut used = self.used.borrow_mut();
            if !known.contains(key) {
                used.missed.insert(key.clone());
            }
            used.touched.insert(key.clone());
        }
    }

    fn remember(&mut self, key: &K) {
        if !self.before.contains_key(key) {
            self.before.insert(key.clone(), self.entries.get(key).cloned());
        }
    }

    /// The value at `key`.
    pub fn get(&self, key: &K) -> Option<&V> {
        self.note(key);
        self.entries.get(key)
    }

    /// Whether `key` has a value.
    pub fn contains_key(&self, key: &K) -> bool {
        self.note(key);
        self.entries.contains_key(key)
    }

    /// The value at `key`, to change.
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.note(key);
        self.remember(key);
        self.entries.get_mut(key)
    }

    /// Set the value at `key`, returning the old one.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.note(&key);
        self.remember(&key);
        self.entries.insert(key, value)
    }

    /// Remove the value at `key`, returning it.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        self.note(key);
        self.remember(key);
        self.entries.remove(key)
    }

    /// Set every value.
    pub fn extend(&mut self, entries: impl IntoIterator<Item = (K, V)>) {
        for (k, v) in entries {
            self.insert(k, v);
        }
    }

    /// Every value, in key order. A partial table cannot list its values:
    /// the run is marked as having needed a complete state.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        if self.is_partial() {
            self.used.borrow_mut().scanned = true;
        }
        self.entries.values()
    }

    /// Every entry, in key order; see [`Table::values`].
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        if self.is_partial() {
            self.used.borrow_mut().scanned = true;
        }
        self.entries.iter()
    }

    /// The keys changed since the last [`Table::settle`], with their value
    /// before the first change and now.
    pub fn changed(&self) -> impl Iterator<Item = (&K, Option<&V>, Option<&V>)> {
        self.before.iter().map(|(k, old)| (k, old.as_ref(), self.entries.get(k)))
    }

    /// Forget the changes: what the table holds now is its new starting point.
    pub fn settle(&mut self) {
        self.before.clear();
    }

    /// Load `key` into a partial table, with its value or as absent.
    pub fn load(&mut self, key: K, value: Option<V>) -> Result<(), StoreError> {
        let known = self.known.as_mut().ok_or(StoreError::NotPartial)?;
        known.insert(key.clone());
        match value {
            Some(v) => self.entries.insert(key, v),
            None => self.entries.remove(&key),
        };
        Ok(())
    }
}

impl<K: Ord + Clone + core::fmt::Debug, V: Clone + PartialEq> core::ops::Index<&K> for Table<K, V> {
    type Output = V;

    /// The value at `key`, which must have one.
    fn index(&self, key: &K) -> &V {
        self.get(key).expect("no value at the key")
    }
}

/// A table of keys alone: a set.
impl<K: Ord + Clone + core::fmt::Debug> Table<K, ()> {
    /// Whether `key` is in the set.
    pub fn contains(&self, key: &K) -> bool {
        self.contains_key(key)
    }

    /// Add `key`; whether it was new.
    pub fn add(&mut self, key: K) -> bool {
        self.insert(key, ()).is_none()
    }

    /// Add every key.
    pub fn add_all(&mut self, keys: impl IntoIterator<Item = K>) {
        for k in keys {
            self.add(k);
        }
    }
}

impl<K, V> Table<K, V>
where
    K: Ord + Clone + core::fmt::Debug + BorshSerialize + BorshDeserialize,
    V: Clone + PartialEq + BorshSerialize + BorshDeserialize,
{
    /// The stored key of `key` in the table tagged `tag`.
    pub fn stored_key(tag: u8, key: &K) -> StoredKey {
        let mut out = alloc::vec![tag];
        key.serialize(&mut out).expect("writing to a vector cannot fail");
        out
    }

    /// [`Table::load`] from stored bytes: `key` without its tag.
    pub fn load_stored(&mut self, key: &[u8], value: Option<&[u8]>) -> Result<(), StoreError> {
        let k = K::try_from_slice(key).map_err(|_| StoreError::Malformed)?;
        let v = value.map(V::try_from_slice).transpose().map_err(|_| StoreError::Malformed)?;
        self.load(k, v)
    }

    /// Add the keys used without being known, as stored keys under `tag`.
    pub fn stored_misses(&self, tag: u8, out: &mut Misses) {
        let used = self.used.borrow();
        out.keys.extend(used.missed.iter().map(|k| Self::stored_key(tag, k)));
        out.touched.extend(used.touched.iter().map(|k| Self::stored_key(tag, k)));
        out.scanned |= used.scanned;
    }

    /// Add every record the table holds, as stored keys and values.
    pub fn stored_records(&self, tag: u8, out: &mut Vec<StoredChange>) {
        for (k, v) in &self.entries {
            out.push((Self::stored_key(tag, k), Some(borsh::to_vec(v).expect("writing to a vector cannot fail"))));
        }
    }

    /// Add the records whose value differs from before the first change.
    pub fn stored_changes(&self, tag: u8, out: &mut Vec<StoredChange>) {
        for (k, old, new) in self.changed() {
            if old != new {
                let value = new.map(|v| borsh::to_vec(v).expect("writing to a vector cannot fail"));
                out.push((Self::stored_key(tag, k), value));
            }
        }
    }
}

/// Stored as its entries alone: a decoded table is complete.
impl<K: BorshSerialize, V: BorshSerialize> BorshSerialize for Table<K, V> {
    /// The entries as a map is encoded (a `u32` count, then each key and
    /// value in order), which borsh refuses for sets (`V = ()`).
    fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
        let len = u32::try_from(self.entries.len()).map_err(|_| borsh::io::ErrorKind::InvalidData)?;
        BorshSerialize::serialize(&len, writer)?;
        for (k, v) in &self.entries {
            BorshSerialize::serialize(k, writer)?;
            BorshSerialize::serialize(v, writer)?;
        }
        Ok(())
    }
}

impl<K: BorshDeserialize + Ord, V: BorshDeserialize> BorshDeserialize for Table<K, V> {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let len = u32::deserialize_reader(reader)?;
        let mut entries = BTreeMap::new();
        for _ in 0..len {
            let k = K::deserialize_reader(reader)?;
            let v = V::deserialize_reader(reader)?;
            entries.insert(k, v);
        }
        Ok(Table { entries, ..Table::default() })
    }
}

impl<K: Serialize, V: Serialize> Serialize for Table<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.entries.serialize(s)
    }
}

impl<'de, K: Deserialize<'de> + Ord, V: Deserialize<'de>> Deserialize<'de> for Table<K, V> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let entries = <BTreeMap<K, V> as Deserialize>::deserialize(d)?;
        Ok(Table { entries, ..Table::default() })
    }
}

/// What [`run_loading`] returns: `f`'s result, the state it left, and the
/// records it used.
pub type Loaded<T, S> = (T, S, Vec<StoredChange>);

/// Run `f` on a partial state, loading what it misses until it misses
/// nothing: a client's dry run, which learns the records a program running `f`
/// needs.
///
/// `fresh` builds an empty partial state; each run starts from a fresh one
/// with the records loaded so far, as `f` may change it. `fetch` reads a
/// stored record (`None` if absent). Returns what `f` returned on the last run,
/// the state it left, and the records that run used, with their stored values
/// at the start: exactly what the program needs, no more.
///
/// A run that misses a record goes on as if it were absent, which can take it
/// down a path the program never takes, even into a panic; with the `std`
/// feature, a panic in a run that missed a record counts as a miss.
pub fn run_loading<S: Partial, T, E>(
    mut fresh: impl FnMut() -> S,
    mut fetch: impl FnMut(&[u8]) -> Result<Option<Vec<u8>>, E>,
    mut f: impl FnMut(&mut S) -> T,
) -> Result<Loaded<T, S>, RunError<E>> {
    let mut loaded: BTreeMap<StoredKey, Option<Vec<u8>>> = BTreeMap::new();
    loop {
        let mut state = fresh();
        for (k, v) in &loaded {
            state.load(k, v.as_deref()).map_err(RunError::Store)?;
        }
        let out = run_once(&mut state, &mut f);
        let mut misses = Misses::default();
        state.misses(&mut misses);
        if misses.scanned {
            return Err(RunError::Scanned);
        }
        if misses.keys.is_empty() {
            let Some(out) = out else {
                // A panic with nothing missed: the program would panic too.
                return Err(RunError::Panicked);
            };
            let used: BTreeSet<StoredKey> = misses.touched.into_iter().collect();
            let records = loaded.into_iter().filter(|(k, _)| used.contains(k)).collect();
            return Ok((out, state, records));
        }
        for k in misses.keys {
            if let alloc::collections::btree_map::Entry::Vacant(e) = loaded.entry(k) {
                let v = fetch(e.key()).map_err(RunError::Fetch)?;
                e.insert(v);
            }
        }
    }
}

#[cfg(feature = "std")]
fn run_once<S, T>(state: &mut S, f: &mut impl FnMut(&mut S) -> T) -> Option<T> {
    std::panic::catch_unwind(core::panic::AssertUnwindSafe(|| f(state))).ok()
}

#[cfg(not(feature = "std"))]
fn run_once<S, T>(state: &mut S, f: &mut impl FnMut(&mut S) -> T) -> Option<T> {
    Some(f(state))
}

/// Why [`run_loading`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunError<E> {
    /// A fetched record does not load.
    Store(StoreError),
    /// The run walked a whole table.
    Scanned,
    /// Fetching a record failed.
    Fetch(E),
    /// The run panicked with every record it used at hand.
    Panicked,
}
