//! library-sites: as `cpp/library_sites.c`, with Rust's library. Each function
//! `uses_*` is the site of what is allocated below it, but for the two that
//! call a trait of the program's own: its implementation is the site there,
//! also for a type of the library.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hint::black_box;
use std::rc::Rc;
use std::sync::Arc;

trait Frame {
    fn own_append(&mut self, bytes: usize);
}

impl Frame for Vec<u8> {
    #[inline(never)]
    fn own_append(&mut self, bytes: usize) {
        keep(vec![7u8; black_box(bytes)]);
        self.push(1);
    }
}

trait Shout {
    fn own_shout(&self) -> String;
}

impl Shout for String {
    #[inline(never)]
    fn own_shout(&self) -> String {
        let mut loud = String::with_capacity(black_box(100));
        loud.push_str(self);
        loud
    }
}

/// Leaves `value` allocated, for the compiler too.
fn keep<T>(value: T) {
    std::mem::forget(black_box(value));
}

macro_rules! uses {
    ($($name:ident $body:block)*) => {
        $(#[inline(never)] fn $name() $body)*

        fn main() {
            $($name();)*
        }
    };
}

uses! {
    uses_own_trait_for_a_vec {
        let mut v = Vec::with_capacity(10);
        v.own_append(100);
        keep(v);
    }
    uses_own_trait_for_a_string { keep(String::from("text").own_shout()) }
    uses_push {
        let mut v = Vec::new();
        for i in 0..100 {
            v.push(i);
        }
        keep(v);
    }
    uses_vec_macro { keep(vec![0u8; black_box(100)]) }
    uses_vec_of_vecs { keep(vec![vec![1u8; 10]; black_box(5)]) }
    uses_collect { keep((0..black_box(100u64)).map(|x| x * 3).collect::<Vec<_>>()) }
    uses_filter { keep((0..black_box(100u64)).filter(|x| x % 3 == 0).collect::<Vec<_>>()) }
    uses_clone { keep(black_box(&vec![vec![1u8; 10]; 5]).clone()) }
    uses_to_vec { keep(black_box(&[1u8; 100][..]).to_vec()) }
    uses_reserve {
        let mut v = vec![1u8];
        v.reserve(black_box(1000));
        keep(v);
    }
    uses_shrink {
        let mut v = Vec::with_capacity(black_box(1000));
        v.push(1u8);
        v.shrink_to_fit();
        keep(v);
    }
    uses_sort {
        let mut v: Vec<u64> = (0..black_box(3000)).map(|x| x * 7919 % 3001).collect();
        v.sort();
        keep(v);
    }
    uses_deque { keep((0..black_box(100u8)).collect::<VecDeque<_>>()) }
    uses_hash_map { keep((0..black_box(100u64)).map(|x| (x, x)).collect::<HashMap<_, _>>()) }
    uses_btree_map {
        let mut m = BTreeMap::new();
        for i in 0..100u64 {
            m.insert(i, i);
        }
        keep(m);
    }
    uses_box { keep(Box::new([black_box(1u64); 10])) }
    uses_rc { keep(Rc::new([black_box(1u64); 10])) }
    uses_arc_str { keep(Arc::<str>::from(black_box("some text"))) }
    uses_to_string { keep(black_box(12_345_678u64).to_string()) }
    uses_to_owned { keep(black_box("some text").to_owned()) }
    uses_format { keep(format!("{}-{}", black_box(1), black_box("some text"))) }
    uses_join { keep(["a", "b", black_box("c")].join(" and ")) }
    uses_read { keep(std::fs::read(black_box("/proc/self/maps"))) }
    uses_channel {
        let (tx, rx) = std::sync::mpsc::channel();
        for i in 0..100u64 {
            tx.send(i).unwrap();
        }
        keep((tx, rx));
    }
    // Its closure allocates in the new thread, and is a site there.
    uses_thread { std::thread::spawn(|| keep(Box::new(black_box(7u64)))).join().unwrap() }
}
