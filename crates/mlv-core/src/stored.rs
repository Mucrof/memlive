//! What recordings hold of this crate's types, and how one of those types may
//! change without leaving the recordings made before unreadable.
//!
//! # The stored form
//!
//! A recording holds the events and the model as postcard writes the types
//! themselves: of a structure its fields one after the other, of an enum the
//! number of its variant and then what that holds. The bytes do not say which
//! field is which. So the types are the format: a field added, moved or taken
//! out is a new version of it (`mlv_format::file::VERSION`).
//!
//! Recordings are always written in the newest version, which costs the writer
//! nothing beyond what postcard does. Older ones are read by the same types.
//! Where a version differs from the one before, the type says so at the
//! field, and asks which version is being read.
//!
//! # Changing a stored type
//!
//! Raise the version, and then:
//!
//! - **A field added**, anywhere in a structure or a variant:
//!   `#[serde(deserialize_with = "stored::since::<34, _, _>")]` if it came with
//!   version 34. An older recording is read as if the field had its default,
//!   which must be true of it: an `Option` where an older one cannot tell.
//! - **A field taken out**: the field stays, as a `()`, with
//!   `#[serde(skip_serializing, deserialize_with = "stored::until::<34, Old, _>")]`,
//!   where `Old` is the type it had. An older recording's value is read
//!   and dropped.
//! - **A field whose type changed**:
//!   `#[serde(deserialize_with = "stored::changed::<34, Old, _, _>")]`, where
//!   the new type is made `From<Old>`.
//! - **A variant added**: at the end of its enum, for the numbers of the
//!   others to stay. One that nothing makes any more stays where it is.
//! - **Another representation of a whole type**: a `Deserialize` written by hand
//!   that asks [`reads_since`].
//! - **A change in memory alone** is no new version: a field that is not
//!   stored has `#[serde(skip)]`, and a type that is kept in another way than
//!   it is stored writes and reads its stored form by hand, as the heap's
//!   page records do.
//!
//! The tests of `mlv-format`'s `forms` fail until this is done, and say what
//! else a new version needs. They read a recording of each version, and
//! compare the form of what it holds with the one written down for it.
//!
//! # Which version is being read
//!
//! serde has no way to hand it to the types, so it is kept for the thread,
//! for as long as [`reading`] runs. There is none otherwise, and a field that
//! asks for it then fails to decode: a decoder that forgot to say which
//! version it reads must not take an old recording for a new one.

use std::cell::Cell;

use serde::{Deserialize, Deserializer};

/// The version of what this build wrote itself, whatever its number.
pub const NEWEST: u32 = u32::MAX;

thread_local! {
    static READING: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Runs `read`, in which this thread decodes what was stored in `version` of
/// the format.
pub fn reading<T>(version: u32, read: impl FnOnce() -> T) -> T {
    /// Also when `read` panics.
    struct Before(Option<u32>);

    impl Drop for Before {
        fn drop(&mut self) {
            READING.set(self.0);
        }
    }

    let _before = Before(READING.replace(Some(version)));
    read()
}

/// Whether what this thread is decoding was stored in `version` of the format
/// or a later one; an error if nobody said what it is decoding.
#[inline]
pub fn reads_since<E: serde::de::Error>(version: u32) -> Result<bool, E> {
    match READING.get() {
        Some(read) => Ok(read >= version),
        None => Err(E::custom("decoded without saying which version of the format it was stored in")),
    }
}

/// Decodes a field every version has, for the first of a payload: so that
/// no payload decodes before it was said which version it is of, even if
/// nothing in it differs between them.
#[inline]
pub fn told<'de, T, D>(de: D) -> Result<T, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    reads_since(0)?;
    T::deserialize(de)
}

/// Decodes a field that came with version `N` of the format: of an older one,
/// its default.
#[inline]
pub fn since<'de, const N: u32, T, D>(de: D) -> Result<T, D::Error>
where
    T: Deserialize<'de> + Default,
    D: Deserializer<'de>,
{
    if reads_since(N)? { T::deserialize(de) } else { Ok(T::default()) }
}

/// Decodes a field that went with version `N` of the format: of an older one,
/// the `Old` it was, which is dropped.
#[inline]
pub fn until<'de, const N: u32, Old, D>(de: D) -> Result<(), D::Error>
where
    Old: Deserialize<'de>,
    D: Deserializer<'de>,
{
    if reads_since(N)? { Ok(()) } else { Old::deserialize(de).map(drop) }
}

/// Decodes a field whose type changed with version `N` of the format: of an
/// older one, from the `Old` it was.
#[inline]
pub fn changed<'de, const N: u32, Old, T, D>(de: D) -> Result<T, D::Error>
where
    Old: Deserialize<'de>,
    T: Deserialize<'de> + From<Old>,
    D: Deserializer<'de>,
{
    if reads_since(N)? { T::deserialize(de) } else { Old::deserialize(de).map(T::from) }
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::*;
    use crate::stored;

    /// A type as version 3 has it. Version 2 brought `note`, and version 3
    /// took `kept` out, and gave `size` a type of its own.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Block {
        addr: u64,
        #[serde(deserialize_with = "stored::since::<2, _, _>")]
        note: Option<String>,
        #[serde(skip_serializing, deserialize_with = "stored::until::<3, Vec<u16>, _>")]
        kept: (),
        #[serde(deserialize_with = "stored::changed::<3, u32, _, _>")]
        size: Size,
        tid: u32,
    }

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Size {
        pages: u32,
        rest: u32,
    }

    impl From<u32> for Size {
        fn from(bytes: u32) -> Size {
            Size { pages: bytes / 4096, rest: bytes % 4096 }
        }
    }

    fn read(version: u32, raw: &[u8]) -> Result<Vec<Block>, postcard::Error> {
        reading(version, || postcard::from_bytes(raw))
    }

    /// Each version is read by the same types: what it did not have yet is
    /// the default, what is gone is passed over, and what was another type is
    /// made of it. Two in a row, so that each takes exactly its bytes.
    #[test]
    fn every_version_is_read_by_the_newest_type() {
        let size = |pages, rest| Size { pages, rest };
        let block =
            |addr, note: Option<&str>, size, tid| Block { addr, note: note.map(Into::into), kept: (), size, tid };
        let first = postcard::to_stdvec(&vec![(7u64, vec![1u16, 2], 5000u32, 9u32), (8, vec![], 10, 4)]).unwrap();
        assert_eq!(read(1, &first).unwrap(), [block(7, None, size(1, 904), 9), block(8, None, size(0, 10), 4)]);
        let second = postcard::to_stdvec(&vec![(7u64, Some("a"), vec![300u16], 5000u32, 9u32)]).unwrap();
        assert_eq!(read(2, &second).unwrap(), [block(7, Some("a"), size(1, 904), 9)]);
        let now = vec![block(7, Some("b"), size(3, 5), 9), block(8, None, size(0, 1), 2)];
        let third = postcard::to_stdvec(&now).unwrap();
        assert_eq!(read(3, &third).unwrap(), now);
        assert_eq!(read(NEWEST, &third).unwrap(), now);
    }

    /// A thread that does not say which version it reads reads none: neither
    /// another thread's nor one read before counts, nor one whose reading
    /// panicked.
    #[test]
    fn a_version_not_told_is_an_error_not_the_newest() {
        let raw = postcard::to_stdvec(&vec![(7u64, vec![1u16, 2], 5000u32, 9u32)]).unwrap();
        let untold = || postcard::from_bytes::<Vec<Block>>(&raw);
        assert!(untold().is_err());
        reading(1, || {
            assert!(untold().is_ok());
            std::thread::scope(|s| assert!(s.spawn(untold).join().unwrap().is_err(), "another thread"));
            assert_eq!(reading(2, || reads_since::<postcard::Error>(2)), Ok(true));
            assert_eq!(reads_since::<postcard::Error>(2), Ok(false), "as before, after reading another");
        });
        assert!(untold().is_err());
        let panicked = std::panic::catch_unwind(|| reading(1, || panic!("while reading")));
        assert!(panicked.is_err() && untold().is_err());
    }
}
