//! What reading a recording may take, and a decoder of chunk payloads that
//! holds to it.
//!
//! A recording from someone else says how large its chunks are, and zstd
//! makes up to 32 768 bytes of each byte it decompresses: a file of 33 KB
//! could ask for a gigabyte. So every file has a budget, which its numbers
//! are held to before anything is allocated for them.
//!
//! # The budget
//!
//! A file of `n` bytes may take [`PER_BYTE`] times `n`, or [`FLOOR`] if
//! that is more (see [`of_file`]):
//!
//! - the chunks it lists, other than captures of memory contents, may
//!   decompress to that much in all, so that reading the whole recording
//!   once decompresses no more;
//! - reading one chunk may take that much: its bytes once decompressed,
//!   then what they decode into, charged as they are decoded, and what is
//!   made of that (the events of a chunk of events).
//!
//! Of the recordings at hand, two were read whole, a compile's (172 MB)
//! and a minute of the busy test program (49 MB), and thirteen measured
//! by their chunks' headers, of formats 27 to 30. Their chunks but
//! captures decompress to at most 8.5 times their file, the largest to
//! 1.43 times it. A chunk of events decodes into at most 22 times its
//! bytes, the events made of it included, and a keyframe into at most 2.8
//! times: reading one chunk would take at most about 15 times its file,
//! for a chunk of events of `cargo` that compresses 127 times. 1 024 times
//! leaves room for chunks that compress better still. The floor lets a
//! small recording be read whatever it holds (the test fixture of 2.6 KB
//! takes 22 KB), and keeps what one made by hand may take to 32 MiB.
//!
//! A capture of memory contents is read alone, when it is shown, and holds
//! at most [`MAX_CAPTURE_BYTES`] of memory, which may be zeros and
//! compress to nothing: it may take [`CAPTURE`], whatever the file's size.
//!
//! # Charging
//!
//! [`decode`] reads a payload through a serde decoder that charges what
//! each value will take in memory: a list its elements' size, from its
//! count before any element is read; a map each entry; a string or a block
//! of bytes its length. Values inside a structure are in its own size. Heap
//! allocations the decoded types make on their own (a hash table's slack, a
//! boxed value, the groups the heap keeps its page records in) are not
//! charged: what is read takes about the budget, not exactly. A decoder
//! that refuses keeps its text: postcard keeps none of the text of an
//! error a type makes, so each refusal is noted here on its way through.
//!
//! Every payload is decoded here, so it is here that the types are told
//! which version of the format it was stored in (see `mlv_core::stored`).
//!
//! The meter costs every value a pass through it: all the events of a
//! minute of the busy test program take a fifth longer to decode through
//! it. A payload of at most a [`MOST_PER_BYTE`]th of its budget, which the
//! meter could not refuse whatever it holds, is decoded by postcard alone,
//! as are all the events and keyframes of the recordings measured; it goes
//! through the meter only if it is refused, for the meter's words.
//!
//! # Redacting
//!
//! A recording read for others to see (see `crate::redact`) goes through the
//! meter whatever its size: every string passes there, and leaves as the
//! redaction makes it. What a string may become depends on the field it is
//! the value of, so the meter notes the name of each field of a structure
//! before its value is decoded. The strings of a list inside it have its name
//! too.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt;
use std::mem::size_of;

use mlv_core::contents::MAX_CAPTURE_BYTES;
use mlv_core::stored;
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

use crate::redact::Redaction;

/// What a file may take for each of its bytes.
pub(crate) const PER_BYTE: u64 = 1024;

/// What any file may take, however small.
pub(crate) const FLOOR: u64 = 32 << 20;

/// What a chunk holding a capture of memory contents may take: its bytes,
/// decompressed and then decoded, and room for its runs and label.
pub(crate) const CAPTURE: u64 = 2 * MAX_CAPTURE_BYTES + (16 << 20);

/// What reading a file of `len` bytes may take (see the module's
/// documentation).
pub(crate) fn of_file(len: u64) -> u64 {
    len.saturating_mul(PER_BYTE).max(FLOOR)
}

/// What a string costs beyond its bytes: the counts of a shared one.
const STRING: u64 = 16;

/// Decodes `raw`, stored in `version` of the format, as a `T`, which must
/// take all of it and no more than `budget` bytes of memory (see the
/// module's documentation). The error says what was wrong.
pub(crate) fn decode<'de, T: Deserialize<'de>>(raw: &'de [u8], version: u32, budget: u64) -> Result<T, String> {
    decode_leaving(raw, version, budget).map(|(value, _)| value)
}

/// The most the meter charges a byte of a payload, with what is made of
/// it. Charged most for their size are the events that say least, six
/// bytes stored, each charged its stored form and the event made of it,
/// about 130 bytes, and empty names, one byte each, charged a pointer and
/// a shared string's counts, 32 bytes.
pub(crate) const MOST_PER_BYTE: u64 = 64;

/// [`decode`], and what is left of `budget`, for what is then made of the
/// value: all of it when the payload is too small to need the meter.
pub(crate) fn decode_leaving<'de, T: Deserialize<'de>>(
    raw: &'de [u8],
    version: u32,
    budget: u64,
) -> Result<(T, u64), String> {
    if (raw.len() as u64).saturating_mul(MOST_PER_BYTE) <= budget {
        let mut de = postcard::Deserializer::from_bytes(raw);
        if let Ok(value) = stored::reading(version, || T::deserialize(&mut de))
            && de.finalize().is_ok_and(|rest| rest.is_empty())
        {
            return Ok((value, budget));
        }
    }
    metered(raw, version, budget)
}

/// [`decode_leaving`], each string as `redaction` leaves it, if there is one.
pub(crate) fn decode_redacted<'de, T: Deserialize<'de>>(
    raw: &'de [u8],
    version: u32,
    budget: u64,
    redaction: Option<&Redaction>,
) -> Result<(T, u64), String> {
    if redaction.is_none() {
        decode_leaving(raw, version, budget)
    } else {
        through_meter(raw, version, budget, redaction)
    }
}

/// [`decode_leaving`] through the meter.
pub(crate) fn metered<'de, T: Deserialize<'de>>(raw: &'de [u8], version: u32, budget: u64) -> Result<(T, u64), String> {
    through_meter(raw, version, budget, None)
}

fn through_meter<'de, T: Deserialize<'de>>(
    raw: &'de [u8],
    version: u32,
    budget: u64,
    redaction: Option<&Redaction>,
) -> Result<(T, u64), String> {
    let meter = Meter { budget, left: Cell::new(budget), why: RefCell::new(None), redaction, field: Cell::new(None) };
    let mut de = postcard::Deserializer::from_bytes(raw);
    let value = stored::reading(version, || T::deserialize(Metered { de: &mut de, meter: &meter }));
    let value = value.map_err(|r| r.0.into_string())?;
    let rest = de.finalize().map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err(format!("{} bytes follow what it holds", rest.len()));
    }
    Ok((value, meter.left.get()))
}

/// What decoding may still take, the first refusal's text, and what the
/// strings go through.
struct Meter<'r> {
    budget: u64,
    left: Cell<u64>,
    why: RefCell<Option<Box<str>>>,
    redaction: Option<&'r Redaction>,
    /// The field whose value is being decoded.
    field: Cell<Option<&'static str>>,
}

impl Meter<'_> {
    /// `text` as the redaction leaves it: `None` where it changes nothing.
    #[inline]
    fn redacted(&self, text: &str) -> Option<String> {
        match self.redaction?.text(text, self.field.get()) {
            Cow::Owned(left) => Some(left),
            Cow::Borrowed(left) => (left != text).then(|| left.to_string()),
        }
    }

    #[inline]
    fn charge(&self, bytes: u64) -> Result<(), Refusal> {
        match self.left.get().checked_sub(bytes) {
            Some(left) => {
                self.left.set(left);
                Ok(())
            }
            None => Err(Refusal(format!("it decodes into more than the {} bytes it may take", self.budget).into())),
        }
    }

    /// `refusal` as an error of the decoder underneath, its text noted.
    #[cold]
    fn pass<E: de::Error>(&self, refusal: Refusal) -> E {
        let mut why = self.why.borrow_mut();
        if why.is_none() {
            *why = Some(refusal.0.clone());
        }
        E::custom(refusal.0)
    }

    /// An error of the decoder underneath as a refusal: the text noted, if
    /// one was, since this one has lost it, or else its own.
    #[cold]
    fn back(&self, e: impl fmt::Display) -> Refusal {
        Refusal(self.why.borrow().clone().unwrap_or_else(|| e.to_string().into()))
    }
}

/// Why a payload was refused, in words. Boxed: every value decoded returns
/// a result through each layer, which a pointer keeps small.
#[derive(Debug)]
struct Refusal(Box<str>);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

impl de::Error for Refusal {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Refusal(msg.to_string().into())
    }
}

/// A decoder that charges what it decodes to its meter.
struct Metered<'m, D> {
    de: D,
    meter: &'m Meter<'m>,
}

/// Methods that hand the decoder underneath a visitor that charges, for
/// values held inline (`inline`) or elements a list or map holds apart.
macro_rules! metered {
    ($($method:ident($($arg:ident: $ty:ty),*) inline: $inline:expr;)*) => {$(
        #[inline]
        fn $method<V: Visitor<'de>>(self, $($arg: $ty,)* visitor: V) -> Result<V::Value, Refusal> {
            let meter = self.meter;
            let watch = Watch { visitor, meter, inline: $inline, fields: &[] };
            self.de.$method($($arg,)* watch).map_err(|e| meter.back(e))
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Metered<'_, D> {
    type Error = Refusal;

    metered! {
        deserialize_any() inline: true;
        deserialize_bool() inline: true;
        deserialize_i8() inline: true;
        deserialize_i16() inline: true;
        deserialize_i32() inline: true;
        deserialize_i64() inline: true;
        deserialize_i128() inline: true;
        deserialize_u8() inline: true;
        deserialize_u16() inline: true;
        deserialize_u32() inline: true;
        deserialize_u64() inline: true;
        deserialize_u128() inline: true;
        deserialize_f32() inline: true;
        deserialize_f64() inline: true;
        deserialize_char() inline: true;
        deserialize_str() inline: true;
        deserialize_string() inline: true;
        deserialize_bytes() inline: true;
        deserialize_byte_buf() inline: true;
        deserialize_option() inline: true;
        deserialize_unit() inline: true;
        deserialize_unit_struct(name: &'static str) inline: true;
        deserialize_newtype_struct(name: &'static str) inline: true;
        deserialize_seq() inline: false;
        deserialize_tuple(len: usize) inline: true;
        deserialize_tuple_struct(name: &'static str, len: usize) inline: true;
        deserialize_map() inline: false;
        deserialize_enum(name: &'static str, variants: &'static [&'static str]) inline: true;
        deserialize_identifier() inline: true;
        deserialize_ignored_any() inline: true;
    }

    #[inline]
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Refusal> {
        let meter = self.meter;
        let watch = Watch { visitor, meter, inline: true, fields };
        self.de.deserialize_struct(name, fields, watch).map_err(|e| meter.back(e))
    }

    fn is_human_readable(&self) -> bool {
        self.de.is_human_readable()
    }
}

/// A visitor that charges what it is shown, and hands it on.
struct Watch<'m, V> {
    visitor: V,
    meter: &'m Meter<'m>,
    /// Elements of a list or a map shown to it are inside a structure.
    inline: bool,
    /// The names of those elements, if they are a structure's fields.
    fields: &'static [&'static str],
}

/// Visits of plain values: handed on, their refusals with their text.
macro_rules! plain {
    ($($method:ident($ty:ty);)*) => {$(
        #[inline]
        fn $method<E: de::Error>(self, v: $ty) -> Result<V::Value, E> {
            let meter = self.meter;
            self.visitor.$method::<Refusal>(v).map_err(|r| meter.pass(r))
        }
    )*};
}

/// Visits of bytes: their length charged, then handed on.
macro_rules! bytes {
    ($($method:ident($ty:ty);)*) => {$(
        #[inline]
        fn $method<E: de::Error>(self, v: $ty) -> Result<V::Value, E> {
            let meter = self.meter;
            meter.charge(v.len() as u64).map_err(|r| meter.pass::<E>(r))?;
            self.visitor.$method::<Refusal>(v).map_err(|r| meter.pass(r))
        }
    )*};
}

/// Visits of strings: their length charged, then handed on as the redaction
/// leaves them.
macro_rules! strings {
    ($($method:ident($ty:ty);)*) => {$(
        #[inline]
        fn $method<E: de::Error>(self, v: $ty) -> Result<V::Value, E> {
            let meter = self.meter;
            meter.charge(v.len() as u64 + STRING).map_err(|r| meter.pass::<E>(r))?;
            match meter.redacted(&v) {
                None => self.visitor.$method::<Refusal>(v),
                Some(left) => self.visitor.visit_string::<Refusal>(left),
            }
            .map_err(|r| meter.pass(r))
        }
    )*};
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Watch<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.visitor.expecting(f)
    }

    plain! {
        visit_bool(bool);
        visit_i8(i8);
        visit_i16(i16);
        visit_i32(i32);
        visit_i64(i64);
        visit_i128(i128);
        visit_u8(u8);
        visit_u16(u16);
        visit_u32(u32);
        visit_u64(u64);
        visit_u128(u128);
        visit_f32(f32);
        visit_f64(f64);
        visit_char(char);
    }

    strings! {
        visit_str(&str);
        visit_borrowed_str(&'de str);
        visit_string(String);
    }

    bytes! {
        visit_bytes(&[u8]);
        visit_borrowed_bytes(&'de [u8]);
        visit_byte_buf(Vec<u8>);
    }

    #[inline]
    fn visit_none<E: de::Error>(self) -> Result<V::Value, E> {
        let meter = self.meter;
        self.visitor.visit_none::<Refusal>().map_err(|r| meter.pass(r))
    }

    #[inline]
    fn visit_unit<E: de::Error>(self) -> Result<V::Value, E> {
        let meter = self.meter;
        self.visitor.visit_unit::<Refusal>().map_err(|r| meter.pass(r))
    }

    #[inline]
    fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        let meter = self.meter;
        self.visitor.visit_some(Metered { de, meter }).map_err(|r| meter.pass(r))
    }

    #[inline]
    fn visit_newtype_struct<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        let meter = self.meter;
        self.visitor.visit_newtype_struct(Metered { de, meter }).map_err(|r| meter.pass(r))
    }

    #[inline]
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        let meter = self.meter;
        let elements = Elements { seq, meter, charged: self.inline, fields: self.fields.iter() };
        self.visitor.visit_seq(elements).map_err(|r| meter.pass(r))
    }

    #[inline]
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        let meter = self.meter;
        self.visitor.visit_map(Entries { map, meter }).map_err(|r| meter.pass(r))
    }

    #[inline]
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        let meter = self.meter;
        self.visitor.visit_enum(Variants { data, meter }).map_err(|r| meter.pass(r))
    }
}

/// The elements of a list, charged at once from its count when it is a
/// list of its own (`charged` false until then), or not at all when it is
/// the fields of a structure.
struct Elements<'m, A> {
    seq: A,
    meter: &'m Meter<'m>,
    charged: bool,
    /// The names of the elements left, if they are a structure's fields.
    fields: std::slice::Iter<'static, &'static str>,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Elements<'_, A> {
    type Error = Refusal;

    #[inline]
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Refusal> {
        let meter = self.meter;
        if let Some(&field) = self.fields.next() {
            meter.field.set(Some(field));
        }
        if !self.charged {
            let size = size_of::<T::Value>() as u64;
            // A count larger than the bytes left gives no hint, and fails
            // once they run out: an element at a time until then.
            match self.seq.size_hint() {
                Some(n) => {
                    meter.charge((n as u64).saturating_mul(size))?;
                    self.charged = true;
                }
                None => meter.charge(size)?,
            }
        }
        self.seq.next_element_seed(Seeded { seed, meter }).map_err(|e| meter.back(e))
    }

    fn size_hint(&self) -> Option<usize> {
        self.seq.size_hint()
    }
}

/// The entries of a map, each charged its key and its value.
struct Entries<'m, A> {
    map: A,
    meter: &'m Meter<'m>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Entries<'_, A> {
    type Error = Refusal;

    #[inline]
    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Refusal> {
        let meter = self.meter;
        meter.charge(size_of::<K::Value>() as u64)?;
        self.map.next_key_seed(Seeded { seed, meter }).map_err(|e| meter.back(e))
    }

    #[inline]
    fn next_value_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<T::Value, Refusal> {
        let meter = self.meter;
        meter.charge(size_of::<T::Value>() as u64)?;
        self.map.next_value_seed(Seeded { seed, meter }).map_err(|e| meter.back(e))
    }

    fn size_hint(&self) -> Option<usize> {
        self.map.size_hint()
    }
}

/// An enum's variant, and what it holds.
struct Variants<'m, A> {
    data: A,
    meter: &'m Meter<'m>,
}

impl<'de, 'm, A: EnumAccess<'de>> EnumAccess<'de> for Variants<'m, A> {
    type Error = Refusal;
    type Variant = Variant<'m, A::Variant>;

    #[inline]
    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self::Variant), Refusal> {
        let meter = self.meter;
        let (value, variant) = self.data.variant_seed(Seeded { seed, meter }).map_err(|e| meter.back(e))?;
        Ok((value, Variant { variant, meter }))
    }
}

struct Variant<'m, A> {
    variant: A,
    meter: &'m Meter<'m>,
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Variant<'_, A> {
    type Error = Refusal;

    #[inline]
    fn unit_variant(self) -> Result<(), Refusal> {
        let meter = self.meter;
        self.variant.unit_variant().map_err(|e| meter.back(e))
    }

    #[inline]
    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, Refusal> {
        let meter = self.meter;
        self.variant.newtype_variant_seed(Seeded { seed, meter }).map_err(|e| meter.back(e))
    }

    #[inline]
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Refusal> {
        let meter = self.meter;
        let watch = Watch { visitor, meter, inline: true, fields: &[] };
        self.variant.tuple_variant(len, watch).map_err(|e| meter.back(e))
    }

    #[inline]
    fn struct_variant<V: Visitor<'de>>(self, fields: &'static [&'static str], visitor: V) -> Result<V::Value, Refusal> {
        let meter = self.meter;
        self.variant.struct_variant(fields, Watch { visitor, meter, inline: true, fields }).map_err(|e| meter.back(e))
    }
}

/// A seed whose value is decoded through the meter.
struct Seeded<'m, S> {
    seed: S,
    meter: &'m Meter<'m>,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Seeded<'_, S> {
    type Value = S::Value;

    #[inline]
    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<S::Value, D::Error> {
        let meter = self.meter;
        self.seed.deserialize(Metered { de, meter }).map_err(|r| meter.pass(r))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    type Value = (Vec<String>, BTreeMap<u32, Vec<u64>>, Option<(u8, String)>);

    /// The meter reads what postcard reads, charging what it makes: less
    /// room than that refuses the payload, saying so, and so do bytes
    /// after what it holds. A payload small enough for postcard alone
    /// reads the same, charged nothing.
    #[test]
    fn the_meter_reads_what_postcard_reads_and_charges_it() {
        let value: Value = (
            vec!["a".into(), String::new()],
            [(1, vec![2, 3]), (4, vec![])].into(),
            Some((5, "longer than the rest".into())),
        );
        let raw = postcard::to_stdvec(&value).unwrap();
        let (read, left) = metered::<Value>(&raw, 1, 1 << 20).unwrap();
        assert_eq!(read, value);
        let charged = (1 << 20) - left;
        assert!(charged > 100, "the strings, the lists and the map's entries: {charged}");
        let refused = metered::<Value>(&raw, 1, charged - 1).unwrap_err();
        assert!(refused.starts_with("it decodes into more than the"), "{refused}");
        let mut longer = raw.clone();
        longer.push(0);
        assert_eq!(metered::<Value>(&longer, 1, 1 << 20).unwrap_err(), "1 bytes follow what it holds");
        assert_eq!(decode_leaving::<Value>(&longer, 1, u64::MAX).unwrap_err(), "1 bytes follow what it holds");
        assert_eq!(decode_leaving::<Value>(&raw, 1, u64::MAX).unwrap(), (value, u64::MAX));
    }

    /// A value a type refuses keeps the type's words, which postcard alone
    /// would lose, whether the payload needed the meter or not.
    #[test]
    fn a_refusal_keeps_its_words() {
        #[derive(Debug)]
        struct Odd;
        impl<'de> Deserialize<'de> for Odd {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Odd, D::Error> {
                match u8::deserialize(d)? {
                    n if n % 2 == 1 => Ok(Odd),
                    n => Err(de::Error::custom(format!("{n} is even"))),
                }
            }
        }
        let raw = postcard::to_stdvec(&vec![1u8, 3, 4]).unwrap();
        assert_eq!(decode::<Vec<Odd>>(&raw, 1, u64::MAX).unwrap_err(), "4 is even");
        assert_eq!(metered::<Vec<Odd>>(&raw, 1, 1 << 20).unwrap_err(), "4 is even");
        assert!(decode::<Vec<Odd>>(&postcard::to_stdvec(&vec![1u8, 3]).unwrap(), 1, u64::MAX).is_ok());
    }

    /// A type decoded with or without the meter knows which version it is
    /// of, and only while it is decoded.
    #[test]
    fn what_is_decoded_knows_its_version() {
        #[derive(Debug, PartialEq, Deserialize)]
        struct Held {
            #[serde(deserialize_with = "stored::since::<5, _, _>")]
            added: u8,
            last: u8,
        }
        let held = |added, last| Ok((Held { added, last }, u64::MAX));
        assert_eq!(decode_leaving(&[7], 4, u64::MAX), held(0, 7));
        assert_eq!(metered(&[7], 4, u64::MAX).map(|(h, _)| (h, u64::MAX)), held(0, 7));
        assert_eq!(decode_leaving(&[7, 8], 5, u64::MAX), held(7, 8));
        assert_eq!(decode_leaving(&[7, 8], stored::NEWEST, u64::MAX), held(7, 8));
        assert!(postcard::from_bytes::<Held>(&[7, 8]).is_err(), "nobody said");
    }
}
