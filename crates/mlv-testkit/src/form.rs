//! The form in which serde reads a type, as text: each structure's fields in
//! their order with their types, and each enum's variants with their numbers.
//!
//! # What for
//!
//! postcard writes the fields of a structure one after the other, and of an
//! enum the number of its variant. Nothing in the bytes says which field is
//! which. So a field added, moved or taken out makes what was written before
//! unreadable, or readable as something else, and the compiler says nothing.
//! A test that keeps the form as text and compares it with the form read now
//! does.
//!
//! # How
//!
//! [`Form::read`] decodes a value from real bytes, as any reader of them
//! would, with the decoders written by hand among the types. It notes what
//! each type asks of the decoder underneath.
//!
//! What the value does not have is not seen: the elements of a list that is
//! always empty, the variants of an enum that no value has.
//! [`Form::unseen`] lists them, so that a test can ask for a value that has
//! everything. A field that asks the decoder for nothing is one that the
//! version read does not have, and the text leaves it out.
//!
//! [`Form::strings`] gives the strings read, by the field they are in.

use std::any::type_name;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::de::{
    Deserialize, DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess, VariantAccess, Visitor,
};

/// The form of the values read so far.
#[derive(Debug, Default)]
pub struct Form {
    /// What was read, by the name it was given, in order.
    roots: RefCell<Vec<(&'static str, Shape)>>,
    /// The structures and enums among it, by their whole name.
    types: RefCell<BTreeMap<&'static str, Kind>>,
    /// The fields being read, the innermost last.
    place: RefCell<Vec<String>>,
    strings: RefCell<BTreeMap<String, Vec<String>>>,
}

/// What a place holds.
#[derive(Clone, Debug, Default, PartialEq)]
enum Shape {
    /// No value had anything there.
    #[default]
    Unseen,
    /// A field that asked the decoder for nothing.
    Absent,
    /// A variant that holds nothing.
    Unit,
    Plain(&'static str),
    Option(Box<Shape>),
    List(Box<Shape>),
    Map(Box<(Shape, Shape)>),
    Tuple(Vec<Shape>),
    Fields(Vec<(&'static str, Shape)>),
    /// A structure or an enum, by its whole name.
    Named(&'static str),
}

#[derive(Clone, Debug)]
enum Kind {
    Struct(Shape),
    Enum(Vec<(&'static str, Shape)>),
}

impl Shape {
    /// Takes in what another value had at the same place.
    fn merge(&mut self, other: Shape) {
        match (&mut *self, other) {
            (_, Shape::Unseen) => {}
            (Shape::Unseen, other) => *self = other,
            (Shape::Option(a), Shape::Option(b)) | (Shape::List(a), Shape::List(b)) => a.merge(*b),
            (Shape::Map(a), Shape::Map(b)) => {
                let (key, value) = *b;
                a.0.merge(key);
                a.1.merge(value);
            }
            (Shape::Tuple(a), Shape::Tuple(b)) if a.len() == b.len() => {
                a.iter_mut().zip(b).for_each(|(a, b)| a.merge(b));
            }
            (Shape::Fields(a), Shape::Fields(b)) if a.len() == b.len() => {
                a.iter_mut().zip(b).for_each(|(a, b)| a.1.merge(b.1));
            }
            (a, b) => assert_eq!(*a, b, "one place is read in two forms"),
        }
    }

    /// The places nothing was seen at, each as `place` and what leads to it
    /// from there.
    fn unseen(&self, place: &str, out: &mut Vec<String>) {
        match self {
            Shape::Unseen => out.push(place.to_string()),
            Shape::Option(s) | Shape::List(s) => s.unseen(place, out),
            Shape::Map(m) => {
                m.0.unseen(place, out);
                m.1.unseen(place, out);
            }
            Shape::Tuple(all) => all.iter().for_each(|s| s.unseen(place, out)),
            Shape::Fields(all) => all.iter().for_each(|(name, s)| s.unseen(&format!("{place}.{name}"), out)),
            Shape::Absent | Shape::Unit | Shape::Plain(_) | Shape::Named(_) => {}
        }
    }
}

impl Form {
    /// Decodes a `T` from `de` and notes its form, as what `root` names.
    pub fn read<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        &self,
        root: &'static str,
        de: D,
    ) -> Result<T, D::Error> {
        let slot = RefCell::default();
        let value = T::deserialize(Reads { de, form: self, slot: &slot })?;
        let mut roots = self.roots.borrow_mut();
        match roots.iter_mut().find(|(name, _)| *name == root) {
            Some((_, shape)) => shape.merge(slot.take()),
            None => roots.push((root, slot.take())),
        }
        Ok(value)
    }

    /// What was read, a line for each name given, then each structure and
    /// enum by name, a line for each field and variant. What no value had is
    /// left out, or is `_` inside a type.
    pub fn text(&self) -> String {
        let types = self.types.borrow();
        let names = short_names(types.keys().copied());
        let mut out = String::new();
        for (root, shape) in self.roots.borrow().iter() {
            out += &format!("{root}: {}\n", Told(shape, &names));
        }
        let mut sorted: Vec<(&String, &Kind)> = types.iter().map(|(name, kind)| (&names[name], kind)).collect();
        sorted.sort_by_key(|(name, _)| *name);
        for (name, kind) in sorted {
            match kind {
                Kind::Struct(Shape::Fields(fields)) => {
                    out += &format!("\nstruct {name}\n");
                    for (field, shape) in fields.iter().filter(|(_, s)| *s != Shape::Absent) {
                        out += &format!("  {field}: {}\n", Told(shape, &names));
                    }
                }
                Kind::Struct(shape @ Shape::Tuple(_)) => out += &format!("\nstruct {name}{}\n", Told(shape, &names)),
                Kind::Struct(shape) => out += &format!("\nstruct {name}({})\n", Told(shape, &names)),
                Kind::Enum(variants) => {
                    out += &format!("\nenum {name}\n");
                    for (i, (variant, shape)) in variants.iter().enumerate() {
                        match shape {
                            Shape::Unseen => {}
                            Shape::Unit => out += &format!("  {i} {variant}\n"),
                            Shape::Fields(_) => out += &format!("  {i} {variant} {}\n", Told(shape, &names)),
                            Shape::Tuple(_) => out += &format!("  {i} {variant}{}\n", Told(shape, &names)),
                            shape => out += &format!("  {i} {variant}({})\n", Told(shape, &names)),
                        }
                    }
                }
            }
        }
        out
    }

    /// The fields and variants of which no value had anything: `Type.field`
    /// for a list that was always empty, `Type.Variant` for a variant.
    pub fn unseen(&self) -> Vec<String> {
        let types = self.types.borrow();
        let names = short_names(types.keys().copied());
        let mut out = Vec::new();
        for (root, shape) in self.roots.borrow().iter() {
            shape.unseen(root, &mut out);
        }
        for (name, kind) in types.iter() {
            match kind {
                Kind::Struct(shape) => shape.unseen(&names[name], &mut out),
                Kind::Enum(variants) => {
                    variants.iter().for_each(|(v, shape)| shape.unseen(&format!("{}.{v}", names[name]), &mut out));
                }
            }
        }
        out
    }

    /// The strings read, by the field each was in: `Type.field`, or
    /// `Type.Variant.field`.
    pub fn strings(&self) -> BTreeMap<String, Vec<String>> {
        self.strings.borrow().clone()
    }

    fn define(&self, name: &'static str, shape: Shape) {
        match self.types.borrow_mut().entry(name).or_insert(Kind::Struct(Shape::Unseen)) {
            Kind::Struct(known) => known.merge(shape),
            Kind::Enum(_) => panic!("{name} is read as a structure and as an enum"),
        }
    }

    fn define_variant(&self, name: &'static str, variants: &'static [&'static str], at: usize, shape: Shape) {
        let unseen = || Kind::Enum(variants.iter().map(|v| (*v, Shape::Unseen)).collect());
        match self.types.borrow_mut().entry(name).or_insert_with(unseen) {
            Kind::Enum(known) => known[at].1.merge(shape),
            Kind::Struct(_) => panic!("{name} is read as a structure and as an enum"),
        }
    }

    /// Runs `read` with `place` for the field being read.
    fn at<T>(&self, place: String, read: impl FnOnce() -> T) -> T {
        self.place.borrow_mut().push(place);
        let read = read();
        self.place.borrow_mut().pop();
        read
    }

    fn string(&self, text: &str) {
        let place = self.place.borrow().last().cloned().unwrap_or_default();
        self.strings.borrow_mut().entry(place).or_default().push(text.to_string());
    }
}

/// The last part of each whole name, `Vma` for `mlv_core::vma::Vma`, with the
/// module before it where two would be the same.
fn short_names<'a>(names: impl Iterator<Item = &'a str>) -> HashMap<&'a str, String> {
    let names: Vec<&str> = names.collect();
    let last = |name: &str, n: usize| {
        let parts: Vec<&str> = name.split("::").collect();
        parts[parts.len().saturating_sub(n)..].join("::")
    };
    let shared = |name: &str| names.iter().filter(|other| last(other, 1) == last(name, 1)).count() > 1;
    names.iter().map(|name| (*name, last(name, if shared(name) { 2 } else { 1 }))).collect()
}

/// A type's name without its module, for the place of a field.
fn bare(name: &'static str) -> &'static str {
    name.rsplit("::").next().unwrap_or(name)
}

/// A shape in words, with the names of the types.
struct Told<'a>(&'a Shape, &'a HashMap<&'a str, String>);

impl fmt::Display for Told<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let Told(shape, names) = self;
        let told = |s| Told(s, names);
        match shape {
            Shape::Unseen | Shape::Absent => f.write_str("_"),
            Shape::Unit => f.write_str("()"),
            Shape::Plain(name) => f.write_str(name),
            Shape::Option(s) => write!(f, "option {}", told(s)),
            Shape::List(s) => write!(f, "[{}]", told(s)),
            Shape::Map(m) => write!(f, "{{{} => {}}}", told(&m.0), told(&m.1)),
            // An array: as many of one type.
            Shape::Tuple(all) if all.len() > 4 && all.iter().all(|s| *s == all[0]) => {
                write!(f, "[{}; {}]", told(&all[0]), all.len())
            }
            Shape::Tuple(all) => {
                let all: Vec<String> = all.iter().map(|s| told(s).to_string()).collect();
                write!(f, "({})", all.join(", "))
            }
            Shape::Fields(fields) => {
                let there = fields.iter().filter(|(_, s)| *s != Shape::Absent);
                let all: Vec<String> = there.map(|(name, s)| format!("{name}: {}", told(s))).collect();
                write!(f, "{{ {} }}", all.join(", "))
            }
            Shape::Named(name) => f.write_str(&names[name]),
        }
    }
}

/// A decoder that notes in `slot` what it is asked for.
struct Reads<'f, D> {
    de: D,
    form: &'f Form,
    slot: &'f RefCell<Shape>,
}

impl<D> Reads<'_, D> {
    fn note(&self, shape: Shape) {
        self.slot.borrow_mut().merge(shape);
    }
}

/// Methods for values that hold no others.
macro_rules! plain {
    ($($method:ident => $name:literal;)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
            self.note(Shape::Plain($name));
            self.de.$method(visitor)
        }
    )*};
}

/// Methods for text, which is kept.
macro_rules! text {
    ($($method:ident;)*) => {$(
        fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
            self.note(Shape::Plain("string"));
            self.de.$method(Watch { visitor, form: self.form, parts: Parts::None })
        }
    )*};
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Reads<'_, D> {
    type Error = D::Error;

    plain! {
        deserialize_any => "any";
        deserialize_bool => "bool";
        deserialize_i8 => "i8";
        deserialize_i16 => "i16";
        deserialize_i32 => "i32";
        deserialize_i64 => "i64";
        deserialize_i128 => "i128";
        deserialize_u8 => "u8";
        deserialize_u16 => "u16";
        deserialize_u32 => "u32";
        deserialize_u64 => "u64";
        deserialize_u128 => "u128";
        deserialize_f32 => "f32";
        deserialize_f64 => "f64";
        deserialize_char => "char";
        deserialize_bytes => "bytes";
        deserialize_byte_buf => "bytes";
        deserialize_unit => "unit";
        deserialize_identifier => "identifier";
        deserialize_ignored_any => "any";
    }

    text! {
        deserialize_str;
        deserialize_string;
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        let inner = RefCell::default();
        let value = self.de.deserialize_option(Watch { visitor, form: self.form, parts: Parts::Inner(&inner) })?;
        self.slot.borrow_mut().merge(Shape::Option(Box::new(inner.take())));
        Ok(value)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, D::Error> {
        self.note(Shape::Unit);
        self.de.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(self, name: &'static str, visitor: V) -> Result<V::Value, D::Error> {
        let (inner, whole) = (RefCell::default(), type_name::<V::Value>());
        let watch = Watch { visitor, form: self.form, parts: Parts::Inner(&inner) };
        let value = self.form.at(bare(whole).into(), || self.de.deserialize_newtype_struct(name, watch))?;
        self.form.define(whole, inner.take());
        self.slot.borrow_mut().merge(Shape::Named(whole));
        Ok(value)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        let inner = RefCell::default();
        let value = self.de.deserialize_seq(Watch { visitor, form: self.form, parts: Parts::Inner(&inner) })?;
        self.slot.borrow_mut().merge(Shape::List(Box::new(inner.take())));
        Ok(value)
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, D::Error> {
        let each = RefCell::default();
        let value = self.de.deserialize_tuple(len, Watch { visitor, form: self.form, parts: Parts::Each(&each) })?;
        self.slot.borrow_mut().merge(Shape::Tuple(each.take()));
        Ok(value)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (each, whole) = (RefCell::default(), type_name::<V::Value>());
        let watch = Watch { visitor, form: self.form, parts: Parts::Each(&each) };
        let value = self.form.at(bare(whole).into(), || self.de.deserialize_tuple_struct(name, len, watch))?;
        self.form.define(whole, Shape::Tuple(each.take()));
        self.slot.borrow_mut().merge(Shape::Named(whole));
        Ok(value)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        let entry = RefCell::default();
        let value = self.de.deserialize_map(Watch { visitor, form: self.form, parts: Parts::Entry(&entry) })?;
        self.slot.borrow_mut().merge(Shape::Map(Box::new(entry.take())));
        Ok(value)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let (read, whole) = (RefCell::default(), type_name::<V::Value>());
        let of = bare(whole).to_string();
        let watch = Watch { visitor, form: self.form, parts: Parts::Fields { of, fields, read: &read } };
        let value = self.de.deserialize_struct(name, fields, watch)?;
        self.form.define(whole, Shape::Fields(read.take()));
        self.slot.borrow_mut().merge(Shape::Named(whole));
        Ok(value)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, D::Error> {
        let whole = type_name::<V::Value>();
        let watch = Watch { visitor, form: self.form, parts: Parts::Variants { whole, variants } };
        let value = self.de.deserialize_enum(name, variants, watch)?;
        self.slot.borrow_mut().merge(Shape::Named(whole));
        Ok(value)
    }

    fn is_human_readable(&self) -> bool {
        self.de.is_human_readable()
    }
}

/// What a visitor is shown, and where its form is noted.
enum Parts<'f> {
    /// Nothing that holds others.
    None,
    /// One thing, or a list of like things.
    Inner(&'f RefCell<Shape>),
    /// So many things, each of its own form.
    Each(&'f RefCell<Vec<Shape>>),
    /// The entries of a map.
    Entry(&'f RefCell<(Shape, Shape)>),
    /// The fields of `of`, a structure or a variant.
    Fields { of: String, fields: &'static [&'static str], read: &'f RefCell<Vec<(&'static str, Shape)>> },
    /// One of the variants of the enum `whole`.
    Variants { whole: &'static str, variants: &'static [&'static str] },
}

/// A visitor that shows `visitor` what it is shown, through decoders that
/// note their form.
struct Watch<'f, V> {
    visitor: V,
    form: &'f Form,
    parts: Parts<'f>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Watch<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.visitor.expecting(f)
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<V::Value, E> {
        self.form.string(v);
        self.visitor.visit_str(v)
    }

    fn visit_borrowed_str<E: Error>(self, v: &'de str) -> Result<V::Value, E> {
        self.form.string(v);
        self.visitor.visit_borrowed_str(v)
    }

    fn visit_string<E: Error>(self, v: String) -> Result<V::Value, E> {
        self.form.string(&v);
        self.visitor.visit_string(v)
    }

    fn visit_none<E: Error>(self) -> Result<V::Value, E> {
        self.visitor.visit_none()
    }

    fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        match self.parts {
            Parts::Inner(slot) => self.visitor.visit_some(Reads { de, form: self.form, slot }),
            _ => Err(D::Error::custom("an option where none was asked for")),
        }
    }

    fn visit_newtype_struct<D: Deserializer<'de>>(self, de: D) -> Result<V::Value, D::Error> {
        match self.parts {
            Parts::Inner(slot) => self.visitor.visit_newtype_struct(Reads { de, form: self.form, slot }),
            _ => Err(D::Error::custom("a structure where none was asked for")),
        }
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<V::Value, A::Error> {
        self.visitor.visit_seq(Elements { seq, form: self.form, parts: self.parts })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<V::Value, A::Error> {
        match self.parts {
            Parts::Entry(entry) => self.visitor.visit_map(Entries { map, form: self.form, entry }),
            _ => Err(A::Error::custom("a map where none was asked for")),
        }
    }

    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<V::Value, A::Error> {
        match self.parts {
            Parts::Variants { whole, variants } => {
                self.visitor.visit_enum(Variants { data, form: self.form, whole, variants })
            }
            _ => Err(A::Error::custom("an enum where none was asked for")),
        }
    }
}

/// The elements of a list or of a tuple, or a structure's fields.
struct Elements<'f, A> {
    seq: A,
    form: &'f Form,
    parts: Parts<'f>,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for Elements<'_, A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, A::Error> {
        let (form, slot) = (self.form, RefCell::default());
        let seeded = Seeded { seed, form, slot: &slot };
        let value = match &self.parts {
            Parts::Fields { of, fields, read } => {
                let Some(field) = fields.get(read.borrow().len()) else { return Ok(None) };
                form.at(format!("{of}.{field}"), || self.seq.next_element_seed(seeded))?
            }
            _ => self.seq.next_element_seed(seeded)?,
        };
        if value.is_none() {
            return Ok(None);
        }
        match &self.parts {
            Parts::Inner(all) => all.borrow_mut().merge(slot.take()),
            Parts::Each(each) => each.borrow_mut().push(slot.take()),
            Parts::Fields { fields, read, .. } => {
                let shape = match slot.take() {
                    Shape::Unseen => Shape::Absent,
                    shape => shape,
                };
                let field = fields[read.borrow().len()];
                read.borrow_mut().push((field, shape));
            }
            _ => return Err(A::Error::custom("a list where none was asked for")),
        }
        Ok(value)
    }

    fn size_hint(&self) -> Option<usize> {
        self.seq.size_hint()
    }
}

/// The entries of a map.
struct Entries<'f, A> {
    map: A,
    form: &'f Form,
    entry: &'f RefCell<(Shape, Shape)>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for Entries<'_, A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, A::Error> {
        let slot = RefCell::default();
        let key = self.map.next_key_seed(Seeded { seed, form: self.form, slot: &slot })?;
        self.entry.borrow_mut().0.merge(slot.take());
        Ok(key)
    }

    fn next_value_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<T::Value, A::Error> {
        let slot = RefCell::default();
        let value = self.map.next_value_seed(Seeded { seed, form: self.form, slot: &slot })?;
        self.entry.borrow_mut().1.merge(slot.take());
        Ok(value)
    }

    fn size_hint(&self) -> Option<usize> {
        self.map.size_hint()
    }
}

/// An enum's variant, and what it holds.
struct Variants<'f, A> {
    data: A,
    form: &'f Form,
    whole: &'static str,
    variants: &'static [&'static str],
}

impl<'de, 'f, A: EnumAccess<'de>> EnumAccess<'de> for Variants<'f, A> {
    type Error = A::Error;
    type Variant = Content<'f, A::Variant>;

    fn variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<(S::Value, Self::Variant), A::Error> {
        let Variants { data, form, whole, variants } = self;
        let number = Cell::new(None);
        let (value, variant) = data.variant_seed(Numbered { seed, number: &number })?;
        let at = number.get().ok_or_else(|| A::Error::custom("a variant without a number"))?;
        Ok((value, Content { variant, form, whole, variants, at }))
    }
}

struct Content<'f, A> {
    variant: A,
    form: &'f Form,
    whole: &'static str,
    variants: &'static [&'static str],
    at: usize,
}

impl<A> Content<'_, A> {
    /// What names the variant, for the places of the strings in it.
    fn place(&self) -> String {
        format!("{}.{}", bare(self.whole), self.variants[self.at])
    }
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for Content<'_, A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), A::Error> {
        self.form.define_variant(self.whole, self.variants, self.at, Shape::Unit);
        self.variant.unit_variant()
    }

    fn newtype_variant_seed<S: DeserializeSeed<'de>>(self, seed: S) -> Result<S::Value, A::Error> {
        let (form, slot, place) = (self.form, RefCell::default(), self.place());
        let seeded = Seeded { seed, form, slot: &slot };
        let value = form.at(place, || self.variant.newtype_variant_seed(seeded))?;
        form.define_variant(self.whole, self.variants, self.at, slot.take());
        Ok(value)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, A::Error> {
        let (form, each, place) = (self.form, RefCell::default(), self.place());
        let watch = Watch { visitor, form, parts: Parts::Each(&each) };
        let value = form.at(place, || self.variant.tuple_variant(len, watch))?;
        form.define_variant(self.whole, self.variants, self.at, Shape::Tuple(each.take()));
        Ok(value)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, A::Error> {
        let (form, read, of) = (self.form, RefCell::default(), self.place());
        let watch = Watch { visitor, form, parts: Parts::Fields { of, fields, read: &read } };
        let value = self.variant.struct_variant(fields, watch)?;
        form.define_variant(self.whole, self.variants, self.at, Shape::Fields(read.take()));
        Ok(value)
    }
}

/// A seed whose value is decoded by a decoder that notes its form.
struct Seeded<'f, S> {
    seed: S,
    form: &'f Form,
    slot: &'f RefCell<Shape>,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Seeded<'_, S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<S::Value, D::Error> {
        self.seed.deserialize(Reads { de, form: self.form, slot: self.slot })
    }
}

/// A seed for an enum's variant that notes the number it is chosen by, and
/// the decoder and the visitor it does that through.
struct Numbered<'f, S> {
    seed: S,
    number: &'f Cell<Option<usize>>,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for Numbered<'_, S> {
    type Value = S::Value;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<S::Value, D::Error> {
        self.seed.deserialize(Numbered { seed: de, number: self.number })
    }
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for Numbered<'_, D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, D::Error> {
        self.seed.deserialize_identifier(Numbered { seed: visitor, number: self.number })
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit unit_struct
        newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
}

impl<'de, V: Visitor<'de>> Visitor<'de> for Numbered<'_, V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.seed.expecting(f)
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<V::Value, E> {
        self.number.set(usize::try_from(v).ok());
        self.seed.visit_u64(v)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Session {
        name: String,
        at: Option<(u64, u32)>,
        marks: Vec<Mark>,
        sizes: BTreeMap<u32, Vec<u8>>,
        counts: [u16; 8],
        flags: Flags,
    }

    #[derive(Serialize, Deserialize)]
    struct Flags(u8);

    #[derive(Serialize, Deserialize)]
    enum Mark {
        Start,
        Named(String),
        Pair(u64, i64),
        Range {
            from: u64,
            to: u64,
            /// Came with a version later than the one read.
            #[serde(deserialize_with = "nothing")]
            later: Vec<u8>,
        },
        Later,
    }

    fn nothing<'de, D: Deserializer<'de>>(_: D) -> Result<Vec<u8>, D::Error> {
        Ok(Vec::new())
    }

    /// As [`Session`] was written: without the field that came later.
    #[derive(Serialize)]
    enum MarkBefore {
        Start,
        Named(String),
        Pair(u64, i64),
        Range { from: u64, to: u64 },
    }

    fn read(form: &Form, marks: Vec<MarkBefore>) -> Session {
        let sizes: BTreeMap<u32, Vec<u8>> = [(7, vec![1])].into();
        let written = ("first", Some((5u64, 6u32)), marks, sizes, [3u16; 8], 9u8);
        let raw = postcard::to_stdvec(&written).unwrap();
        form.read("session", &mut postcard::Deserializer::from_bytes(&raw)).unwrap()
    }

    /// The form names every field and variant a value had, in their order,
    /// and reads the value as it is; what no value had is listed, until one has
    /// it. A field the version read does not have is left out.
    #[test]
    fn the_form_is_what_the_types_read() {
        let form = Form::default();
        let session = read(&form, vec![MarkBefore::Range { from: 1, to: 2 }, MarkBefore::Named("a".into())]);
        assert_eq!((session.name.as_str(), session.at, session.flags.0), ("first", Some((5, 6)), 9));
        assert!(
            matches!(&session.marks[..], [Mark::Range { from: 1, to: 2, later }, Mark::Named(_)] if later.is_empty())
        );
        let text = "\
session: Session

struct Flags(u8)

enum Mark
  1 Named(string)
  3 Range { from: u64, to: u64 }

struct Session
  name: string
  at: option (u64, u32)
  marks: [Mark]
  sizes: {u32 => [u8]}
  counts: [u16; 8]
  flags: Flags
";
        assert_eq!(form.text(), text);
        assert_eq!(form.unseen(), ["Mark.Start", "Mark.Pair", "Mark.Later"]);
        read(&form, vec![MarkBefore::Start, MarkBefore::Pair(3, -4)]);
        assert_eq!(form.unseen(), ["Mark.Later"]);
        assert!(form.text().contains("  0 Start\n  1 Named(string)\n  2 Pair(u64, i64)\n"), "{}", form.text());
        let strings = form.strings();
        assert_eq!(strings["Session.name"], ["first", "first"]);
        assert_eq!(strings["Mark.Named"], ["a"]);
    }

    /// Two types of one name are told apart by their module.
    #[test]
    fn types_of_one_name_keep_their_module() {
        let names = short_names(["core::heap::Tally", "core::ledger::Tally", "core::vma::Vma"].into_iter());
        let names: Vec<&str> =
            ["core::heap::Tally", "core::ledger::Tally", "core::vma::Vma"].map(|n| &*names[n]).into();
        assert_eq!(names, ["heap::Tally", "ledger::Tally", "Vma"]);
    }
}
