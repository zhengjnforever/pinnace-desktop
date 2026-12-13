//! The CBOR profile of `Host/Protocol/v1.md` section 5, for control messages. A message is a map from its case's index
//! to a map from each field's index to the field's value. Indices count from 0 in declaration order, so the serde
//! derives on the message types supply them; a case with unnamed fields numbers them the same way, so `Text(String)`
//! is `{12: {0: text}}`. Values go through a `Value` tree, which keeps the serializer and the
//! deserializer simple: the parser builds a tree, and the derives read or write it.

use std::fmt;

use serde::de::value::{MapDeserializer, SeqDeserializer};
use serde::de::{self, DeserializeOwned, DeserializeSeed, EnumAccess, IntoDeserializer, VariantAccess, Visitor};
use serde::ser::{self, Impossible};
use serde::{Deserializer, Serialize, Serializer};

/// How deeply items may nest. Control messages are nowhere near this deep.
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    fn new(message: &str) -> Self {
        Error(message.to_owned())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Error(message.to_string())
    }
}

impl de::Error for Error {
    fn custom<T: fmt::Display>(message: T) -> Self {
        Error(message.to_string())
    }
}

/// One CBOR data item, as the serde impls see it.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Unsigned(u64),
    /// A negative integer. Its argument `n` is the value `-1 - n`, as CBOR defines it.
    Negative(u64),
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Bool(bool),
    Array(Vec<Value>),
    /// Entries in key order, keys unique.
    Map(Vec<(u64, Value)>),
}

pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    write(&value.serialize(ValueSerializer)?, &mut bytes);
    Ok(bytes)
}

pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    let mut parser = Parser { bytes, at: 0 };
    let value = parser.item(0)?;
    if parser.at != bytes.len() {
        return Err(Error::new("bytes follow the message"));
    }
    T::deserialize(value)
}

/// A byte string field: `#[serde(with = "cbor::bytes")]`. Serde would otherwise write a `Vec<u8>` as an array of
/// numbers.
pub mod bytes {
    use serde::{Deserializer, Serializer};

    use super::ByteVisitor;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        deserializer.deserialize_byte_buf(ByteVisitor)
    }
}

/// An optional byte string field: `#[serde(with = "cbor::optional_bytes")]`, with the field skipped when it is `None`.
pub mod optional_bytes {
    use serde::{Deserializer, Serializer};

    use super::OptionalByteVisitor;

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => super::bytes::serialize(bytes, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
        deserializer.deserialize_option(OptionalByteVisitor)
    }
}

/// A list of byte string fields: `#[serde(with = "cbor::byte_lists")]`. Each item is a byte string, not an array of
/// numbers.
pub mod byte_lists {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    struct Item<'a>(&'a [u8]);

    impl Serialize for Item<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            super::bytes::serialize(self.0, serializer)
        }
    }

    struct Owned(Vec<u8>);

    impl<'de> Deserialize<'de> for Owned {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::bytes::deserialize(deserializer).map(Owned)
        }
    }

    pub fn serialize<S: Serializer>(lists: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(lists.iter().map(|bytes| Item(bytes)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Ok(Vec::<Owned>::deserialize(deserializer)?.into_iter().map(|Owned(bytes)| bytes).collect())
    }
}

struct ByteVisitor;

impl<'de> Visitor<'de> for ByteVisitor {
    type Value = Vec<u8>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a byte string")
    }

    fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Vec<u8>, E> {
        Ok(value)
    }
}

struct OptionalByteVisitor;

impl<'de> Visitor<'de> for OptionalByteVisitor {
    type Value = Option<Vec<u8>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a byte string or nothing")
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
        deserializer.deserialize_byte_buf(ByteVisitor).map(Some)
    }
}

// Writing. Each item takes the shortest form its argument fits in, and a float takes single precision when that is
// exact. A map's keys are written in the order the derive gives them, which is ascending. There is no null: an absent
// field is left out, and the serializer refuses to write one.

fn write(value: &Value, bytes: &mut Vec<u8>) {
    match value {
        Value::Unsigned(argument) => head(0, *argument, bytes),
        Value::Negative(argument) => head(1, *argument, bytes),
        Value::Float(float) => float_item(*float, bytes),
        Value::Bytes(string) => {
            head(2, string.len() as u64, bytes);
            bytes.extend_from_slice(string);
        }
        Value::Text(string) => {
            head(3, string.len() as u64, bytes);
            bytes.extend_from_slice(string.as_bytes());
        }
        Value::Bool(false) => bytes.push(0xF4),
        Value::Bool(true) => bytes.push(0xF5),
        Value::Array(items) => {
            head(4, items.len() as u64, bytes);
            items.iter().for_each(|item| write(item, bytes));
        }
        Value::Map(entries) => {
            head(5, entries.len() as u64, bytes);
            entries.iter().for_each(|(key, value)| {
                head(0, *key, bytes);
                write(value, bytes);
            });
        }
    }
}

fn head(major: u8, argument: u64, bytes: &mut Vec<u8>) {
    let initial = major << 5;
    match argument {
        0..=23 => bytes.push(initial | argument as u8),
        24..=0xFF => bytes.extend([initial | 24, argument as u8]),
        0x100..=0xFFFF => {
            bytes.push(initial | 25);
            bytes.extend_from_slice(&(argument as u16).to_be_bytes());
        }
        0x1_0000..=0xFFFF_FFFF => {
            bytes.push(initial | 26);
            bytes.extend_from_slice(&(argument as u32).to_be_bytes());
        }
        _ => {
            bytes.push(initial | 27);
            bytes.extend_from_slice(&argument.to_be_bytes());
        }
    }
}

/// The bits of the one NaN the profile has, a single-precision quiet NaN.
const NAN: u32 = 0x7FC0_0000;

/// NaN has many bit patterns and one encoding, so whichever it is, it is written as the one.
fn float_item(value: f64, bytes: &mut Vec<u8>) {
    let single = value as f32;
    if value.is_nan() {
        bytes.push(0xFA);
        bytes.extend_from_slice(&NAN.to_be_bytes());
    } else if f64::from(single) == value {
        bytes.push(0xFA);
        bytes.extend_from_slice(&single.to_be_bytes());
    } else {
        bytes.push(0xFB);
        bytes.extend_from_slice(&value.to_be_bytes());
    }
}

/// Reading. A value has one encoding and the parser takes no other: it refuses an integer or length longer than it
/// needs to be, a double that a single holds, a NaN other than the one, and what the profile leaves out, which is
/// indefinite lengths, tags, half-precision floats, and every simple value but false and true.
struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn item(&mut self, depth: usize) -> Result<Value, Error> {
        if depth >= MAX_DEPTH {
            return Err(Error::new("the message nests too deeply"));
        }
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 0x1F);
        if major == 7 {
            return self.simple(info);
        }
        let argument = self.argument(info)?;
        Ok(match major {
            0 => Value::Unsigned(argument),
            1 => Value::Negative(argument),
            2 => Value::Bytes(self.take(argument)?.to_vec()),
            3 => Value::Text(String::from_utf8(self.take(argument)?.to_vec()).map_err(|_| Error::new("text is not UTF-8"))?),
            4 => Value::Array((0..argument).map(|_| self.item(depth + 1)).collect::<Result<_, _>>()?),
            5 => Value::Map(self.map(argument, depth + 1)?),
            _ => return Err(Error::new("tags are not part of the profile")),
        })
    }

    /// Keys must ascend strictly, which also rules out a repeated key.
    fn map(&mut self, count: u64, depth: usize) -> Result<Vec<(u64, Value)>, Error> {
        let entries = (0..count).map(|_| self.entry(depth)).collect::<Result<Vec<_>, _>>()?;
        if entries.windows(2).any(|pair| pair[0].0 >= pair[1].0) {
            return Err(Error::new("map keys are not ascending"));
        }
        Ok(entries)
    }

    fn entry(&mut self, depth: usize) -> Result<(u64, Value), Error> {
        let Value::Unsigned(key) = self.item(depth)? else {
            return Err(Error::new("map keys are unsigned integers"));
        };
        Ok((key, self.item(depth)?))
    }

    /// An item's argument, in the shortest form that holds it.
    fn argument(&mut self, info: u8) -> Result<u64, Error> {
        let (value, least) = match info {
            0..=23 => (u64::from(info), 0),
            24 => (u64::from(self.take(1)?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            _ => return Err(Error::new("indefinite lengths are not part of the profile")),
        };
        if value < least {
            return Err(Error::new("an integer is longer than it needs to be"));
        }
        Ok(value)
    }

    fn simple(&mut self, info: u8) -> Result<Value, Error> {
        match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            26 => {
                let single = f32::from_be_bytes(self.array()?);
                if single.is_nan() && single.to_bits() != NAN {
                    return Err(Error::new("NaN has one encoding"));
                }
                Ok(Value::Float(f64::from(single)))
            }
            27 => {
                let double = f64::from_be_bytes(self.array()?);
                if double.is_nan() || f64::from(double as f32) == double {
                    return Err(Error::new("a double that a single holds is written as a single"));
                }
                Ok(Value::Float(double))
            }
            _ => Err(Error::new("only false, true and floats are simple values here")),
        }
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut array = [0; N];
        array.copy_from_slice(self.take(N as u64)?);
        Ok(array)
    }

    fn take(&mut self, count: u64) -> Result<&[u8], Error> {
        let remaining = self.bytes.len() - self.at;
        if count > remaining as u64 {
            return Err(Error::new("the message ends inside an item"));
        }
        let start = self.at;
        self.at += count as usize;
        Ok(&self.bytes[start..self.at])
    }
}

// Serializing into a `Value`. A struct's entries are numbered by position; `skip_field` takes a number for a field
// that is left out, so the fields after it keep their declaration indices.

struct ValueSerializer;

impl Serializer for ValueSerializer {
    type Ok = Value;
    type Error = Error;
    type SerializeSeq = Items;
    type SerializeTuple = Impossible<Value, Error>;
    type SerializeTupleStruct = Impossible<Value, Error>;
    type SerializeTupleVariant = Impossible<Value, Error>;
    type SerializeMap = Impossible<Value, Error>;
    type SerializeStruct = Fields;
    type SerializeStructVariant = Fields;

    fn serialize_bool(self, value: bool) -> Result<Value, Error> {
        Ok(Value::Bool(value))
    }

    fn serialize_i8(self, value: i8) -> Result<Value, Error> {
        self.serialize_i64(i64::from(value))
    }

    fn serialize_i16(self, value: i16) -> Result<Value, Error> {
        self.serialize_i64(i64::from(value))
    }

    fn serialize_i32(self, value: i32) -> Result<Value, Error> {
        self.serialize_i64(i64::from(value))
    }

    fn serialize_i64(self, value: i64) -> Result<Value, Error> {
        Ok(match u64::try_from(value) {
            Ok(unsigned) => Value::Unsigned(unsigned),
            Err(_) => Value::Negative(value.unsigned_abs() - 1),
        })
    }

    fn serialize_u8(self, value: u8) -> Result<Value, Error> {
        self.serialize_u64(u64::from(value))
    }

    fn serialize_u16(self, value: u16) -> Result<Value, Error> {
        self.serialize_u64(u64::from(value))
    }

    fn serialize_u32(self, value: u32) -> Result<Value, Error> {
        self.serialize_u64(u64::from(value))
    }

    fn serialize_u64(self, value: u64) -> Result<Value, Error> {
        Ok(Value::Unsigned(value))
    }

    fn serialize_f32(self, value: f32) -> Result<Value, Error> {
        self.serialize_f64(f64::from(value))
    }

    fn serialize_f64(self, value: f64) -> Result<Value, Error> {
        Ok(Value::Float(value))
    }

    fn serialize_char(self, value: char) -> Result<Value, Error> {
        self.serialize_str(value.encode_utf8(&mut [0; 4]))
    }

    fn serialize_str(self, value: &str) -> Result<Value, Error> {
        Ok(Value::Text(value.to_owned()))
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<Value, Error> {
        Ok(Value::Bytes(value.to_vec()))
    }

    /// An absent field is skipped by its struct, never written.
    fn serialize_none(self) -> Result<Value, Error> {
        Err(Error::new("null is not part of the profile"))
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Value, Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, Error> {
        Err(Error::new("null is not part of the profile"))
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, Error> {
        Err(Error::new("null is not part of the profile"))
    }

    /// A field-less enum is its case index, as an unsigned integer.
    fn serialize_unit_variant(self, _name: &'static str, index: u32, _variant: &'static str) -> Result<Value, Error> {
        Ok(Value::Unsigned(u64::from(index)))
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _name: &'static str, value: &T) -> Result<Value, Error> {
        value.serialize(self)
    }

    /// A case with one unnamed field: `{index: {0: value}}`.
    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<Value, Error> {
        Ok(Value::Map(vec![(u64::from(index), Value::Map(vec![(0, value.serialize(ValueSerializer)?)]))]))
    }

    fn serialize_seq(self, length: Option<usize>) -> Result<Items, Error> {
        Ok(Items(Vec::with_capacity(length.unwrap_or(0))))
    }

    fn serialize_tuple(self, _length: usize) -> Result<Impossible<Value, Error>, Error> {
        Err(Error::new("tuples are not part of the profile"))
    }

    fn serialize_tuple_struct(self, _name: &'static str, _length: usize) -> Result<Impossible<Value, Error>, Error> {
        Err(Error::new("tuple structs are not part of the profile"))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        _variant: &'static str,
        _length: usize,
    ) -> Result<Impossible<Value, Error>, Error> {
        Err(Error::new("a case has one unnamed field or named ones"))
    }

    fn serialize_map(self, _length: Option<usize>) -> Result<Impossible<Value, Error>, Error> {
        Err(Error::new("maps are written as structs"))
    }

    fn serialize_struct(self, _name: &'static str, length: usize) -> Result<Fields, Error> {
        Ok(Fields { case: None, entries: Vec::with_capacity(length), next: 0 })
    }

    /// A case with fields: `{index: {field: value}}`. A case without any is `{index: {}}`.
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        index: u32,
        _variant: &'static str,
        length: usize,
    ) -> Result<Fields, Error> {
        Ok(Fields { case: Some(u64::from(index)), entries: Vec::with_capacity(length), next: 0 })
    }
}

struct Items(Vec<Value>);

impl ser::SerializeSeq for Items {
    type Ok = Value;
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.0.push(value.serialize(ValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        Ok(Value::Array(self.0))
    }
}

struct Fields {
    case: Option<u64>,
    entries: Vec<(u64, Value)>,
    next: u64,
}

impl Fields {
    fn finish(self) -> Value {
        let fields = Value::Map(self.entries);
        match self.case {
            Some(case) => Value::Map(vec![(case, fields)]),
            None => fields,
        }
    }
}

impl ser::SerializeStruct for Fields {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, _key: &'static str, value: &T) -> Result<(), Error> {
        let value = value.serialize(ValueSerializer)?;
        self.entries.push((self.next, value));
        self.next += 1;
        Ok(())
    }

    fn skip_field(&mut self, _key: &'static str) -> Result<(), Error> {
        self.next += 1;
        Ok(())
    }

    fn end(self) -> Result<Value, Error> {
        Ok(self.finish())
    }
}

impl ser::SerializeStructVariant for Fields {
    type Ok = Value;
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Error> {
        ser::SerializeStruct::serialize_field(self, key, value)
    }

    fn skip_field(&mut self, key: &'static str) -> Result<(), Error> {
        ser::SerializeStruct::skip_field(self, key)
    }

    fn end(self) -> Result<Value, Error> {
        Ok(self.finish())
    }
}

// Deserializing from a `Value`. A map's entries are handed to the derives in order, and the derives match them by
// index, which is what `visit_u64` receives.

impl IntoDeserializer<'_, Error> for Value {
    type Deserializer = Value;

    fn into_deserializer(self) -> Value {
        self
    }
}

impl<'de> Deserializer<'de> for Value {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Value::Unsigned(value) => visitor.visit_u64(value),
            Value::Negative(argument) => match i64::try_from(argument) {
                Ok(argument) => visitor.visit_i64(-1 - argument),
                Err(_) => visitor.visit_i128(-1 - i128::from(argument)),
            },
            Value::Float(value) => visitor.visit_f64(value),
            Value::Bytes(value) => visitor.visit_byte_buf(value),
            Value::Text(value) => visitor.visit_string(value),
            Value::Bool(value) => visitor.visit_bool(value),
            Value::Array(items) => visitor.visit_seq(SeqDeserializer::new(items.into_iter())),
            Value::Map(entries) => visitor.visit_map(MapDeserializer::new(entries.into_iter())),
        }
    }

    /// A field that is there has a value: an absent one is left out, and its struct gives it `None`.
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }

    /// A float is a float item: an integer doesn't stand in for one.
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Value::Float(value) => visitor.visit_f64(value),
            _ => Err(Error::new("a float is written as a float")),
        }
    }

    /// Text is a text string: serde's own `String` would also take a byte string.
    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self {
            Value::Text(text) => visitor.visit_string(text),
            _ => Err(Error::new("text is a text string")),
        }
    }

    /// A struct is a map of its fields: the derives would also read an array of them.
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        match self {
            Value::Map(_) => self.deserialize_any(visitor),
            _ => Err(Error::new("a struct is a map of its fields")),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _name: &'static str, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_newtype_struct(self)
    }

    /// A case is `{index: body}`, or just `index` for a field-less enum.
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let (case, body) = match self {
            Value::Unsigned(case) => (case, None),
            Value::Map(entries) => match <[(u64, Value); 1]>::try_from(entries) {
                Ok([(case, body)]) => (case, Some(body)),
                Err(_) => return Err(Error::new("a message has exactly one case")),
            },
            _ => return Err(Error::new("a message is a case index or a map from one")),
        };
        visitor.visit_enum(Case { case, body })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 char str bytes byte_buf
        unit unit_struct seq tuple tuple_struct map identifier ignored_any
    }
}

struct Case {
    case: u64,
    body: Option<Value>,
}

impl<'de> EnumAccess<'de> for Case {
    type Error = Error;
    type Variant = Body;

    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Body), Error> {
        Ok((seed.deserialize(self.case.into_deserializer())?, Body(self.body)))
    }
}

struct Body(Option<Value>);

impl<'de> VariantAccess<'de> for Body {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        match self.0 {
            None => Ok(()),
            Some(_) => Err(Error::new("a field-less case has no body")),
        }
    }

    /// A case's one unnamed field is keyed 0, as a named one would be.
    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        match self.0.map(|body| match body {
            Value::Map(entries) => <[(u64, Value); 1]>::try_from(entries).ok(),
            _ => None,
        }) {
            Some(Some([(0, value)])) => seed.deserialize(value),
            _ => Err(Error::new("a case's unnamed field is keyed 0")),
        }
    }

    fn tuple_variant<V: Visitor<'de>>(self, _length: usize, _visitor: V) -> Result<V::Value, Error> {
        Err(Error::new("a case has one unnamed field or named ones"))
    }

    fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, Error> {
        match self.0 {
            Some(body) => body.deserialize_struct("", fields, visitor),
            None => Err(Error::new("a case with fields needs a body")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_take_their_shortest_form() {
        assert_eq!(to_vec(&0u32).unwrap(), [0x00]);
        assert_eq!(to_vec(&23u8).unwrap(), [0x17]);
        assert_eq!(to_vec(&24u8).unwrap(), [0x18, 0x18]);
        assert_eq!(to_vec(&1180u32).unwrap(), [0x19, 0x04, 0x9C]);
        assert_eq!(to_vec(&180_000_000u64).unwrap(), [0x1A, 0x0A, 0xBA, 0x95, 0x00]);
        assert_eq!(to_vec(&-1i64).unwrap(), [0x20]);
        assert_eq!(to_vec(&-25i32).unwrap(), [0x38, 0x18]);
    }

    #[test]
    fn floats_take_single_precision_only_when_exact() {
        assert_eq!(to_vec(&0.75f64).unwrap(), [0xFA, 0x3F, 0x40, 0x00, 0x00]);
        assert_eq!(to_vec(&0.1f64).unwrap(), [0xFB, 0x3F, 0xB9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9A]);
    }

    #[test]
    fn floats_have_one_form() {
        assert_eq!(from_slice::<f64>(&[0xFA, 0x3F, 0xC0, 0x00, 0x00]).unwrap(), 1.5);
        assert_eq!(from_slice::<f64>(&[0xFB, 0x3F, 0xB9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9A]).unwrap(), 0.1);
        assert_eq!(from_slice::<i64>(&[0x20]).unwrap(), -1);
        // An integer, a half, and a double that a single holds.
        assert!(from_slice::<f64>(&[0x01]).is_err());
        assert!(from_slice::<f64>(&[0xF9, 0x3C, 0x00]).is_err());
        assert!(from_slice::<f64>(&[0xFB, 0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
        // A float where an integer goes.
        assert!(from_slice::<u32>(&[0xFA, 0x3F, 0x80, 0x00, 0x00]).is_err());
    }

    #[test]
    fn nan_has_one_encoding() {
        assert_eq!(to_vec(&f64::NAN).unwrap(), [0xFA, 0x7F, 0xC0, 0x00, 0x00]);
        assert_eq!(to_vec(&-f64::NAN).unwrap(), [0xFA, 0x7F, 0xC0, 0x00, 0x00]);
        assert_eq!(to_vec(&f64::from_bits(0x7FF8_0000_0000_0001)).unwrap(), [0xFA, 0x7F, 0xC0, 0x00, 0x00]);
        assert!(from_slice::<f64>(&[0xFA, 0x7F, 0xC0, 0x00, 0x00]).unwrap().is_nan());
        assert!(from_slice::<f64>(&[0xFA, 0x7F, 0xC0, 0x00, 0x01]).is_err());
        assert!(from_slice::<f64>(&[0xFA, 0xFF, 0xC0, 0x00, 0x00]).is_err());
        assert!(from_slice::<f64>(&[0xFB, 0x7F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
    }

    #[test]
    fn integers_and_lengths_longer_than_they_need_are_refused() {
        assert_eq!(from_slice::<u32>(&[0x18, 0x18]).unwrap(), 24);
        assert_eq!(from_slice::<u32>(&[0x19, 0x01, 0x00]).unwrap(), 256);
        assert!(from_slice::<u32>(&[0x18, 0x17]).is_err());
        assert!(from_slice::<u32>(&[0x19, 0x00, 0xFF]).is_err());
        assert!(from_slice::<u32>(&[0x1A, 0x00, 0x00, 0xFF, 0xFF]).is_err());
        assert!(from_slice::<u64>(&[0x1B, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(from_slice::<i64>(&[0x38, 0x00]).is_err());
        assert!(from_slice::<String>(&[0x78, 0x01, b'a']).is_err());
        assert!(from_slice::<Vec<u8>>(&[0x98, 0x01, 0x00]).is_err());
    }

    #[test]
    fn there_is_no_null() {
        assert!(from_slice::<Option<u32>>(&[0xF6]).is_err());
        assert!(to_vec(&None::<u32>).is_err());
        assert!(to_vec(&()).is_err());
        assert_eq!(to_vec(&Some(7u32)).unwrap(), [0x07]);
    }

    #[test]
    fn refuses_what_the_profile_leaves_out() {
        assert!(from_slice::<u32>(&[0x9F, 0x01, 0xFF]).is_err());
        assert!(from_slice::<u32>(&[0xC1, 0x01]).is_err());
        assert!(from_slice::<u32>(&[0xF7]).is_err());
        assert!(from_slice::<u32>(&[0x01, 0x02]).is_err());
        assert!(from_slice::<u32>(&[0x18]).is_err());
    }

    #[test]
    fn refuses_nesting_past_the_limit() {
        let mut bytes = vec![0x81; MAX_DEPTH + 1];
        bytes.push(0x00);
        assert!(from_slice::<Vec<Vec<u8>>>(&bytes).is_err());
    }
}
