//! What somebody means who leaves out memlive's command, as in `memlive ./server -v`.
//!
//! Without its command memlive starts no program, watches none and opens no file. The
//! error names the full command instead, for the user to run.

use std::ffi::{OsStr, OsString};
use std::path::Path;

/// The tip for a command line that begins with no command of memlive's. `words` are what
/// comes after memlive's own name.
pub(super) fn tip(words: &[OsString]) -> Option<String> {
    let words = words.strip_prefix(&[OsString::from("--")]).unwrap_or(words);
    let first = words.first()?;
    let all = words.iter().map(|word| quoted(word)).collect::<Vec<_>>().join(" ");
    let number = first.to_str().and_then(|word| word.parse::<u32>().ok());
    if Path::new(first).extension().is_some_and(|extension| extension == "mlvr") {
        Some(format!("to open a recording, run: memlive replay {all}"))
    } else if !cfg!(feature = "collect") {
        None
    } else if let Some(pid) = number {
        Some(format!("to watch process {pid}, run: memlive attach {all}"))
    } else if names_a_program(first) {
        Some(format!("to start a program, run: memlive run -- {all}"))
    } else {
        None
    }
}

/// Whether `word` names a program that is there, or a path where none is: that may be a
/// slip. Other files are something else, such as a core file.
#[cfg(feature = "collect")]
fn names_a_program(word: &OsStr) -> bool {
    match mlv_proc::launch::resolve(&word.to_os_string()) {
        Ok(_) => true,
        Err(e) => e.is_missing() && word.as_encoded_bytes().contains(&b'/'),
    }
}

#[cfg(not(feature = "collect"))]
fn names_a_program(_: &OsStr) -> bool {
    false
}

/// `word` as a shell takes it for one word.
pub(super) fn quoted(word: &OsStr) -> String {
    let word = word.to_string_lossy();
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+,:@%=".contains(c);
    match !word.is_empty() && word.chars().all(plain) {
        true => word.into_owned(),
        false => format!("'{}'", word.replace('\'', r"'\''")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tip_for(words: &[&str]) -> Option<String> {
        tip(&words.iter().map(OsString::from).collect::<Vec<_>>())
    }

    /// The tip is the full command, for the shell to take as it is.
    #[cfg(feature = "collect")]
    #[test]
    fn the_tip_is_the_full_command() {
        let is = |words: &[&str], tip: &str| assert_eq!(tip_for(words).as_deref(), Some(tip), "{words:?}");
        is(&["/bin/sh", "-c", "echo it's me"], r"to start a program, run: memlive run -- /bin/sh -c 'echo it'\''s me'");
        is(&["sh"], "to start a program, run: memlive run -- sh");
        is(&["--", "./no-such-program", ""], "to start a program, run: memlive run -- ./no-such-program ''");
        is(&["1234", "--no-dvr"], "to watch process 1234, run: memlive attach 1234 --no-dvr");
        is(&["my run.mlvr"], "to open a recording, run: memlive replay 'my run.mlvr'");
    }

    /// The error that ends memlive has this tip, and no other: clap takes a path for a slip
    /// in the name of a command.
    #[cfg(feature = "collect")]
    #[test]
    fn the_error_names_the_full_command() {
        use clap::Parser;
        let args = ["memlive", "./server", "-v"].map(OsString::from);
        let e = crate::cli::with_tip(crate::cli::Cli::try_parse_from(&args).err().expect("an error"), &args);
        let text = e.to_string();
        assert!(text.contains("tip: to start a program, run: memlive run -- ./server -v"), "{text}");
        assert_eq!(text.matches("tip: ").count(), 1, "{text}");
    }

    /// A word that is no program is left to the tips for a slip in a command's name, and
    /// so is a file that is there and cannot run.
    #[test]
    fn nothing_is_made_up_for_other_words() {
        for words in [&["atach", "12"][..], &["/etc/passwd"], &["--"], &[]] {
            assert_eq!(tip_for(words), None, "{words:?}");
        }
    }
}
