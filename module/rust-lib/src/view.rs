//! Records as JSON for clients written in anything, JavaScript included.
//!
//! [`to_json`] is serde's JSON of a value with three changes:
//!
//! * a `u128` or `i128` is a decimal string: JavaScript reads JSON numbers
//!   as doubles, exact only to 2^53 (smaller integers stay numbers);
//! * bytes (`[u8; N]`, `Vec<u8>`: hashes, accounts, keys, blobs) are a hex
//!   string, map keys included, so that a map keyed by account is keyed by
//!   its hex;
//! * a Monero address (`monero_lightclient::keys::Address`) is its base58 string on
//!   the network given, as a wallet pays to it.
//!
//! Enums are externally tagged, as serde's JSON has them (`"Active"`,
//! `{ "Paid": { … } }`). An empty `Vec<u8>` stays `[]`: nothing tells it
//! apart from another empty list.

use monero_lightclient::keys::{Address, Network};
use serde::ser::{self, Serialize};
use serde_json::{Map, Value};

/// `value` as JSON, with amounts, bytes and addresses as the module
/// documentation says. Addresses are encoded for `network`; with none, they
/// stay `{ spend, view, subaddress }` (keys in hex).
pub fn to_json<T: Serialize + ?Sized>(value: &T, network: Option<Network>) -> Result<Value, String> {
    value.serialize(Ser { network }).map_err(|e| e.0)
}

/// The base58 string of `address` on `network`.
pub fn address_string(address: &Address, network: Network) -> String {
    // The network bytes of a standard address and a subaddress.
    let (standard, sub) = match network {
        Network::Mainnet => (18u8, 42u8),
        Network::Testnet => (53, 63),
        Network::Stagenet => (24, 36),
    };
    let mut data = vec![if address.subaddress { sub } else { standard }];
    data.extend_from_slice(&address.spend);
    data.extend_from_slice(&address.view);
    monero_base58::encode_check(data)
}

/// Why a value could not be written.
#[derive(Debug)]
pub struct Error(String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

type R = Result<Value, Error>;

#[derive(Clone, Copy)]
struct Ser {
    network: Option<Network>,
}

impl ser::Serializer for Ser {
    type Ok = Value;
    type Error = Error;
    type SerializeSeq = Seq;
    type SerializeTuple = Seq;
    type SerializeTupleStruct = Seq;
    type SerializeTupleVariant = Variant<Seq>;
    type SerializeMap = MapSer;
    type SerializeStruct = Struct;
    type SerializeStructVariant = Variant<Struct>;

    fn serialize_bool(self, v: bool) -> R {
        Ok(Value::Bool(v))
    }
    fn serialize_i8(self, v: i8) -> R {
        Ok(v.into())
    }
    fn serialize_i16(self, v: i16) -> R {
        Ok(v.into())
    }
    fn serialize_i32(self, v: i32) -> R {
        Ok(v.into())
    }
    fn serialize_i64(self, v: i64) -> R {
        Ok(v.into())
    }
    fn serialize_i128(self, v: i128) -> R {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_u8(self, v: u8) -> R {
        Ok(v.into())
    }
    fn serialize_u16(self, v: u16) -> R {
        Ok(v.into())
    }
    fn serialize_u32(self, v: u32) -> R {
        Ok(v.into())
    }
    fn serialize_u64(self, v: u64) -> R {
        Ok(v.into())
    }
    fn serialize_u128(self, v: u128) -> R {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_f32(self, v: f32) -> R {
        Ok(f64::from(v).into())
    }
    fn serialize_f64(self, v: f64) -> R {
        Ok(v.into())
    }
    fn serialize_char(self, v: char) -> R {
        Ok(Value::String(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> R {
        Ok(Value::String(v.to_owned()))
    }
    fn serialize_bytes(self, v: &[u8]) -> R {
        Ok(Value::String(hex::encode(v)))
    }
    fn serialize_none(self) -> R {
        Ok(Value::Null)
    }
    fn serialize_some<T: Serialize + ?Sized>(self, v: &T) -> R {
        v.serialize(self)
    }
    fn serialize_unit(self) -> R {
        Ok(Value::Null)
    }
    fn serialize_unit_struct(self, _: &'static str) -> R {
        Ok(Value::Null)
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, variant: &'static str) -> R {
        Ok(Value::String(variant.to_owned()))
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, v: &T) -> R {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        v: &T,
    ) -> R {
        let mut m = Map::new();
        m.insert(variant.to_owned(), v.serialize(self)?);
        Ok(Value::Object(m))
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Seq, Error> {
        Ok(Seq::new(self, len))
    }
    fn serialize_tuple(self, len: usize) -> Result<Seq, Error> {
        Ok(Seq::new(self, Some(len)))
    }
    fn serialize_tuple_struct(self, _: &'static str, len: usize) -> Result<Seq, Error> {
        Ok(Seq::new(self, Some(len)))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Variant<Seq>, Error> {
        Ok(Variant { name: variant, inner: Seq::new(self, Some(len)) })
    }
    fn serialize_map(self, _: Option<usize>) -> Result<MapSer, Error> {
        Ok(MapSer { ser: self, map: Map::new(), key: None })
    }
    fn serialize_struct(self, name: &'static str, _: usize) -> Result<Struct, Error> {
        Ok(Struct { ser: self, name, map: Map::new() })
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Variant<Struct>, Error> {
        Ok(Variant { name: variant, inner: Struct { ser: self, name: variant, map: Map::new() } })
    }
}

/// A list. While every element is a `u8`, it is kept as bytes and written as
/// hex.
struct Seq {
    ser: Ser,
    bytes: Option<Vec<u8>>,
    values: Vec<Value>,
}

impl Seq {
    fn new(ser: Ser, len: Option<usize>) -> Self {
        Seq { ser, bytes: Some(Vec::with_capacity(len.unwrap_or(0))), values: Vec::new() }
    }

    fn push<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Error> {
        if let Some(bytes) = &mut self.bytes {
            if let Ok(b) = v.serialize(ByteProbe) {
                bytes.push(b);
                return Ok(());
            }
            self.values = bytes.drain(..).map(Value::from).collect();
            self.bytes = None;
        }
        self.values.push(v.serialize(self.ser)?);
        Ok(())
    }

    fn finish(self) -> R {
        Ok(match self.bytes {
            Some(bytes) if !bytes.is_empty() => Value::String(hex::encode(bytes)),
            _ => Value::Array(self.values),
        })
    }
}

impl ser::SerializeSeq for Seq {
    type Ok = Value;
    type Error = Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Error> {
        self.push(v)
    }
    fn end(self) -> R {
        self.finish()
    }
}

impl ser::SerializeTuple for Seq {
    type Ok = Value;
    type Error = Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Error> {
        self.push(v)
    }
    fn end(self) -> R {
        self.finish()
    }
}

impl ser::SerializeTupleStruct for Seq {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Error> {
        self.push(v)
    }
    fn end(self) -> R {
        self.finish()
    }
}

/// A struct. An `Address` is written as its string when a network is given.
struct Struct {
    ser: Ser,
    name: &'static str,
    map: Map<String, Value>,
}

impl Struct {
    fn finish(self) -> R {
        if let (Some(network), "Address") = (self.ser.network, self.name) {
            if let Some(a) = address_of(&self.map) {
                return Ok(Value::String(address_string(&a, network)));
            }
        }
        Ok(Value::Object(self.map))
    }
}

/// An `Address` back from its fields as [`Ser`] wrote them.
fn address_of(m: &Map<String, Value>) -> Option<Address> {
    let key = |k: &str| -> Option<[u8; 32]> { hex::decode(m.get(k)?.as_str()?).ok()?.try_into().ok() };
    if m.len() != 3 {
        return None;
    }
    Some(Address { spend: key("spend")?, view: key("view")?, subaddress: m.get("subaddress")?.as_bool()? })
}

impl ser::SerializeStruct for Struct {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, v: &T) -> Result<(), Error> {
        self.map.insert(key.to_owned(), v.serialize(self.ser)?);
        Ok(())
    }
    fn end(self) -> R {
        self.finish()
    }
}

/// A tuple or struct variant: `{ variant: … }`.
struct Variant<I> {
    name: &'static str,
    inner: I,
}

impl<I> Variant<I> {
    fn wrap(name: &str, v: Value) -> R {
        let mut m = Map::new();
        m.insert(name.to_owned(), v);
        Ok(Value::Object(m))
    }
}

impl ser::SerializeTupleVariant for Variant<Seq> {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Error> {
        self.inner.push(v)
    }
    fn end(self) -> R {
        Self::wrap(self.name, self.inner.finish()?)
    }
}

impl ser::SerializeStructVariant for Variant<Struct> {
    type Ok = Value;
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, v: &T) -> Result<(), Error> {
        ser::SerializeStruct::serialize_field(&mut self.inner, key, v)
    }
    fn end(self) -> R {
        Self::wrap(self.name, Value::Object(self.inner.map))
    }
}

/// A map. Keys become strings: a string as it is, a number or bool as
/// written, bytes as hex.
struct MapSer {
    ser: Ser,
    map: Map<String, Value>,
    key: Option<String>,
}

impl ser::SerializeMap for MapSer {
    type Ok = Value;
    type Error = Error;
    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        self.key = Some(match key.serialize(self.ser)? {
            Value::String(s) => s,
            v @ (Value::Number(_) | Value::Bool(_)) => v.to_string(),
            other => return Err(Error(format!("a map key must be a string, number or bytes, not {other}"))),
        });
        Ok(())
    }
    fn serialize_value<T: Serialize + ?Sized>(&mut self, v: &T) -> Result<(), Error> {
        let key = self.key.take().ok_or_else(|| Error("a map value without its key".into()))?;
        self.map.insert(key, v.serialize(self.ser)?);
        Ok(())
    }
    fn end(self) -> R {
        Ok(Value::Object(self.map))
    }
}

/// Succeeds only on a `u8`: tells bytes from other lists.
struct ByteProbe;

macro_rules! not_a_byte {
    ($($f:ident($($t:ty),*)),* $(,)?) => {
        $(fn $f(self, $(_: $t),*) -> Result<u8, Error> { Err(Error(String::new())) })*
    };
}

impl ser::Serializer for ByteProbe {
    type Ok = u8;
    type Error = Error;
    type SerializeSeq = ser::Impossible<u8, Error>;
    type SerializeTuple = ser::Impossible<u8, Error>;
    type SerializeTupleStruct = ser::Impossible<u8, Error>;
    type SerializeTupleVariant = ser::Impossible<u8, Error>;
    type SerializeMap = ser::Impossible<u8, Error>;
    type SerializeStruct = ser::Impossible<u8, Error>;
    type SerializeStructVariant = ser::Impossible<u8, Error>;

    fn serialize_u8(self, v: u8) -> Result<u8, Error> {
        Ok(v)
    }

    not_a_byte! {
        serialize_bool(bool), serialize_i8(i8), serialize_i16(i16), serialize_i32(i32), serialize_i64(i64),
        serialize_i128(i128), serialize_u16(u16), serialize_u32(u32), serialize_u64(u64), serialize_u128(u128),
        serialize_f32(f32), serialize_f64(f64), serialize_char(char), serialize_str(&str), serialize_bytes(&[u8]),
        serialize_none(), serialize_unit(), serialize_unit_struct(&'static str),
        serialize_unit_variant(&'static str, u32, &'static str),
    }

    fn serialize_some<T: Serialize + ?Sized>(self, _: &T) -> Result<u8, Error> {
        Err(Error(String::new()))
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, _: &T) -> Result<u8, Error> {
        Err(Error(String::new()))
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<u8, Error> {
        Err(Error(String::new()))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        Err(Error(String::new()))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
        Err(Error(String::new()))
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Error> {
        Err(Error(String::new()))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        Err(Error(String::new()))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
        Err(Error(String::new()))
    }
    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Error> {
        Err(Error(String::new()))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        Err(Error(String::new()))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde::Serialize;
    use serde_json::json;

    use super::*;

    #[derive(Serialize)]
    enum Status {
        Active,
        Paid { tx_hash: [u8; 32], index: u32 },
        Moved([u8; 2], u64),
        Held(u128),
    }

    #[derive(Serialize)]
    struct Record {
        id: u64,
        amount: u128,
        small: u64,
        owner: [u8; 32],
        blob: Vec<u8>,
        empty: Vec<u8>,
        hashes: Vec<[u8; 32]>,
        pairs: Vec<(u64, u64)>,
        by_owner: BTreeMap<[u8; 32], u64>,
        by_id: BTreeMap<u64, bool>,
        to: Address,
        statuses: Vec<Status>,
        maybe: Option<u128>,
    }

    // A mainnet address of the repository's tests, and its keys.
    const ADDRESS: &str =
        "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    #[test]
    fn amounts_are_strings_bytes_hex_addresses_strings() {
        let to = Address::parse(Network::Mainnet, ADDRESS).unwrap();
        let r = Record {
            id: 7,
            amount: u128::MAX,
            small: 3,
            owner: [0xab; 32],
            blob: vec![1, 2, 255],
            empty: vec![],
            hashes: vec![[1; 32], [2; 32]],
            pairs: vec![(1, 2)],
            by_owner: [([0xcd; 32], 5)].into(),
            by_id: [(9, true)].into(),
            to,
            statuses: vec![
                Status::Active,
                Status::Paid { tx_hash: [3; 32], index: 1 },
                Status::Moved([4, 5], 6),
                Status::Held(10),
            ],
            maybe: None,
        };
        let v = to_json(&r, Some(Network::Mainnet)).unwrap();
        assert_eq!(
            v,
            json!({
                "id": 7,
                "amount": u128::MAX.to_string(),
                "small": 3,
                "owner": "ab".repeat(32),
                "blob": "0102ff",
                "empty": [],
                "hashes": ["01".repeat(32), "02".repeat(32)],
                "pairs": [[1, 2]],
                "by_owner": { "cd".repeat(32): 5 },
                "by_id": { "9": true },
                "to": ADDRESS,
                "statuses": [
                    "Active",
                    { "Paid": { "tx_hash": "03".repeat(32), "index": 1 } },
                    { "Moved": ["0405", 6] },
                    { "Held": "10" },
                ],
                "maybe": null,
            })
        );
        // Without a network, an address keeps its keys.
        let v = to_json(&to, None).unwrap();
        assert_eq!(v, json!({ "spend": hex::encode(to.spend), "view": hex::encode(to.view), "subaddress": false }));
    }

    #[test]
    fn addresses_encode_as_wallets_write_them() {
        // From the repository's tests (module/rust-lib/tests/data): a
        // standard address and a subaddress.
        for s in [
            ADDRESS,
            "41jZTxZwkdXPMNcvBEMFTwBupMzLKzoMxBxsNzdKvu4wfDRffcAF6GU2vzWDqLa4gxgeMkdqkRNFj85fc3Ts6dJZPuoydKm",
            "8Bh2T3wQjo9NZKt2WsEQKMKgN1PJLcvPqb5a6UN7akpkXsxrF3Y34ed4ENvGDqquVxDsD9RrRRoKu1gziXCR5aHeHQFD4UT",
        ] {
            let a = Address::parse(Network::Mainnet, s).unwrap();
            assert_eq!(address_string(&a, Network::Mainnet), s);
        }
    }
}
