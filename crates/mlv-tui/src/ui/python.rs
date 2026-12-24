//! What the interface says of a Python program: which of its objects memlive does not
//! see, and how to read its allocation sites.

use mlv_core::Model;
use mlv_core::python::is_free_threaded;
use ratatui::text::Line;

use crate::help::{Piece, field};
use crate::ui::dim;

/// The objects of a Python program that memlive does not see.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Missing {
    /// Those of up to 512 bytes (see [`mlv_core::python::ALL_OBJECTS`]).
    Small,
    /// All of them (see [`is_free_threaded`]).
    All,
}

fn missing(model: &Model) -> Option<Missing> {
    if !model.heap().is_of_python() || model.ledger().has_python_objects() {
        return None;
    }
    let all = model.vmas().any(|v| v.name.as_deref().is_some_and(is_free_threaded));
    Some(if all { Missing::All } else { Missing::Small })
}

/// The line that says so under the sites, in at most `width` columns.
pub(super) fn missing_objects(model: &Model, width: u16) -> Option<Line<'static>> {
    let (long, short) = match missing(model)? {
        Missing::Small => (
            " Small Python objects (up to 512 bytes) are missing here. To see them, start the program with --python-objects.",
            " Small Python objects are missing. To see them, start with --python-objects.",
        ),
        Missing::All => (
            " Python objects are missing here, because this free-threaded Python manages their memory itself.",
            " Python objects are missing: a free-threaded Python manages them itself.",
        ),
    };
    Some(Line::styled(if long.len() <= width as usize { long } else { short }, dim()))
}

/// What Help says of a session with a Python program.
pub(super) fn facts(model: &Model) -> Vec<Piece> {
    if !model.heap().is_of_python() {
        return Vec::new();
    }
    let sites = "\"Python itself\" is memory that Python allocated while no Python function was running, most of it as it \
                 started. If a site is a C function, it is part of a C extension of the program, or memlive could not \
                 tell which Python function was running. For example, a library can allocate memory in a thread of its \
                 own";
    let mut facts = vec![field("Python", sites)];
    facts.extend(missing(model).map(|missing| match missing {
        Missing::Small => field(
            "small objects",
            "missing. Python keeps objects of up to 512 bytes in memory that it manages itself. To see them, start the \
             program with --python-objects, which makes it slower",
        ),
        Missing::All => field(
            "Python objects",
            "missing. This Python runs threads at the same time (it is free-threaded), and it manages the memory of all \
             its objects itself. memlive only sees what else it asks malloc for",
        ),
    }));
    facts
}

#[cfg(test)]
mod tests {
    use mlv_core::python::{ALL_OBJECTS, ITSELF};
    use mlv_core::vma::{Perms, Vma, classify};
    use mlv_core::{Body, Event, Source};

    use super::*;

    /// What is said under the sites of a program with this call stack, whose file is
    /// `program`, and whose data comes from `method`, in 120 columns and in 80.
    fn said(stack: u64, program: &str, method: &str) -> Vec<String> {
        let perms = Perms::parse("r-xp").unwrap();
        let (dev, name, kind) = ((8, 1), Some(program.into()), classify(perms, 1, Some(program)));
        let vma = Vma { start: 0x40_0000, end: 0x80_0000, perms, offset: 0, dev, inode: 1, name, kind };
        let mut model = Model::default();
        let bodies = [
            Body::map(vma),
            Body::Collection { method: method.into() },
            Body::Stack { id: 1, frames: vec![stack, 0x1000], cut: false },
        ];
        for body in bodies {
            model.apply(Event { ts_ns: 1, tid: 7, src: Source::Agent, body });
        }
        let lines = [120, 80].into_iter().filter_map(|width| missing_objects(&model, width).map(|line| (width, line)));
        lines
            .map(|(width, line)| (width as usize, line.to_string()))
            .inspect(|(w, l)| assert!(l.len() <= *w))
            .map(|(_, l)| l)
            .collect()
    }

    #[test]
    fn a_session_says_which_python_objects_are_missing() {
        let with_option = |lines: Vec<String>| lines.iter().filter(|line| line.contains("--python-objects.")).count();
        assert_eq!(with_option(said(ITSELF, "/usr/bin/python3.14", "agent (malloc, mmap)")), 2);
        // No option shows these.
        let free_threaded = said(ITSELF, "/usr/bin/python3.14t", "agent (malloc, mmap)");
        assert!(free_threaded.iter().all(|line| line.contains("free-threaded")) && free_threaded.len() == 2);
        assert_eq!(with_option(free_threaded), 0);
        assert!(said(ITSELF, "/usr/bin/python3.14", &format!("agent (malloc, {ALL_OBJECTS})")).is_empty());
        assert!(said(0x2000, "/usr/bin/python3.12", "agent (malloc, mmap)").is_empty(), "not known to be Python");
    }
}
