//! What is particular to bash.
//!
//! zsh and fish take a word as it is, and quote it when they put it into the command line.
//! bash puts what a completion function answers into the line as it stands. The name of a
//! process is another program's word, and one can be called `$(rm x)`. So the words for
//! bash are quoted here ([`Typed::completed`]).
//!
//! bash also takes `=` and `:` for the end of a word while it completes, and replaces only
//! what is behind the last of them, or behind a quote that is open. So the line is split
//! here once more, as bash splits it to run the command ([`Line::split`]).

/// A command line up to the cursor.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Line {
    /// The words before the one at the cursor, without their quotes.
    pub(super) before: Vec<String>,
    /// Where in the line these words begin, and then the one at the cursor.
    pub(super) starts: Vec<usize>,
    pub(super) typed: Typed,
    /// Whether the word at the cursor is a file that a `<` or `>` before it names.
    pub(super) names_a_file: bool,
}

/// What is there of the word at the cursor.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Typed {
    /// The word without its quotes.
    pub(super) word: String,
    /// The start of it that bash keeps.
    kept: String,
    /// The quote that is open where the part begins that bash replaces.
    quote: Option<char>,
}

impl Line {
    /// Splits `line`, of which bash is about to replace the end, `part`. None if only bash
    /// can tell the words, as with `$HOME` or `$(cat file)`.
    pub(super) fn split(line: &str, part: &str) -> Option<Line> {
        const BLANKS: [char; 2] = [' ', '\t'];
        const ARROWS: [char; 3] = ['<', '>', '&'];
        let (mut before, mut starts) = (Vec::new(), Vec::new());
        let mut names_a_file = false;
        let mut rest = line.trim_start_matches(BLANKS);
        loop {
            let start = line.len() - rest.len();
            let word = Word::read(rest)?;
            let behind = &rest[word.len..];
            if behind.is_empty() {
                starts.push(start);
                let mut kept = Word::read(rest.strip_suffix(part)?)?;
                if kept.quote.is_none() && part.starts_with(['\'', '"']) {
                    // Older versions of bash-completion count the quote that opens here to
                    // the part, but bash keeps it.
                    kept = Word::read(&rest[..rest.len() - part.len() + 1])?;
                }
                let typed = Typed { word: word.text, kept: kept.text, quote: kept.quote };
                return Some(Line { before, starts, typed, names_a_file });
            }
            // The 2 of `2>file` is no word of the command, and neither is the file.
            let belongs_to_arrow = behind.starts_with(ARROWS) && word.text.bytes().all(|b| b.is_ascii_digit());
            if word.len > 0 && !names_a_file && !belongs_to_arrow {
                before.push(word.text);
                starts.push(start);
            }
            let next = behind.trim_start_matches(BLANKS);
            rest = next.trim_start_matches(ARROWS).trim_start_matches(BLANKS);
            names_a_file = next.starts_with(ARROWS);
        }
    }
}

/// Which of the words of `line` begins at the byte `start`. `words` are those before the one
/// at the cursor, split as bash does while it completes.
pub(super) fn number_of_word(line: &str, words: &[String], start: usize) -> usize {
    let mut rest = line;
    for (n, word) in words.iter().enumerate() {
        let Some(at) = rest.find(word.as_str()) else { break };
        rest = &rest[at..];
        if line.len() - rest.len() >= start {
            return n;
        }
        rest = &rest[word.len()..];
    }
    words.len()
}

impl Typed {
    /// What bash has to put in the place of its part to make the word at the cursor `word`.
    /// None if what is typed is not the start of `word`.
    pub(super) fn completed(&self, word: &str) -> Option<String> {
        let rest = word.starts_with(&self.word).then(|| word.strip_prefix(&self.kept))??;
        let mut quoted = String::new();
        for c in rest.chars() {
            match (self.quote, c) {
                (Some('\''), '\'') => quoted.push_str(r"'\''"),
                // A backslash in double quotes keeps the history away, but stays in the word.
                (Some('"'), '!') => quoted.push_str(r#""\!""#),
                (Some('"'), '$' | '`' | '"' | '\\') => quoted.extend(['\\', c]),
                (None, _) if !is_plain(c) => quoted.extend(['\\', c]),
                _ => quoted.push(c),
            }
        }
        // bash closes the quote, except where the last character is one: it takes that for
        // the closing one.
        quoted.extend(self.quote.filter(|&quote| quoted.ends_with(quote)));
        Some(quoted)
    }
}

/// Whether `c` stands for itself anywhere in a word.
fn is_plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || !c.is_ascii() || "%+,-./:=@_".contains(c)
}

/// A word at the start of a text.
struct Word {
    /// The word without its quotes.
    text: String,
    /// The quote that is still open at its end.
    quote: Option<char>,
    /// How many bytes it takes, with its quotes.
    len: usize,
}

impl Word {
    /// The word that `text` begins with. None if only bash can tell what it is.
    fn read(text: &str) -> Option<Word> {
        let mut word = Word { text: String::new(), quote: None, len: text.len() };
        let mut rest = text.chars();
        loop {
            let left = rest.as_str().len();
            let is_escaped = |c: &char| "$`\"\\".contains(*c);
            match (word.quote, rest.next()) {
                (_, None) => return Some(word),
                (None, Some(' ' | '\t' | '<' | '>' | '&')) => {
                    word.len = text.len() - left;
                    return Some(word);
                }
                (None, Some(';' | '|' | '(' | ')' | '\n')) | (None | Some('"'), Some('$' | '`')) => return None,
                (Some(open), Some(c)) if c == open => word.quote = None,
                (None, Some(quote @ ('\'' | '"'))) => word.quote = Some(quote),
                (None, Some('\\')) => word.text.extend(rest.next()),
                (Some('"'), Some('\\')) if rest.clone().next().as_ref().is_some_and(is_escaped) => {
                    word.text.extend(rest.next());
                }
                (_, Some(c)) => word.text.push(c),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use mlv_testkit::{Need, skip};

    use super::*;

    /// The words before the cursor, and what is typed of the one there.
    fn split<'a>(line: &'a str, part: &str) -> Option<(Vec<&'a str>, String)> {
        let split = Line::split(line, part)?;
        // Each word that is not quoted is found where it is said to begin.
        let found = |(word, &start): (&String, &usize)| line[start..].get(..word.len());
        let words = split.before.iter().zip(&split.starts).filter_map(found).collect();
        assert_eq!(split.starts.len(), split.before.len() + 1);
        Some((words, split.typed.word))
    }

    #[test]
    fn a_line_is_split_as_bash_splits_it_to_run_it() {
        let is = |line, part, words: &[&str], typed: &str| {
            assert_eq!(split(line, part), Some((words.to_vec(), typed.to_string())), "{line}");
        };
        is("memlive attach fi", "fi", &["memlive", "attach"], "fi");
        is("  memlive attach ", "", &["memlive", "attach"], "");
        is("memlive export --format=ht", "ht", &["memlive", "export"], "--format=ht");
        is(r"memlive attach tmux:\ s", r"\ s", &["memlive", "attach"], "tmux: s");
        is(r#"memlive attach a"b c"\'d'e"#, "e", &["memlive", "attach"], "ab c'de");
        is(r#"memlive attach "a\"b\c!"#, r#"a\"b\c!"#, &["memlive", "attach"], r#"a"b\c!"#);
        is("memlive attach '$(a) `b`", "$(a) `b`", &["memlive", "attach"], "$(a) `b`");
        // An arrow, its number and its file are no words.
        is("memlive run 2>err.log -- x", "x", &["memlive", "run", "--"], "x");
        is("memlive run >a 2>&1 <b x", "x", &["memlive", "run"], "x");
        is("memlive run 2 &> a x", "x", &["memlive", "run", "2"], "x");
        assert!(Line::split("memlive run 2>er", "er").is_some_and(|line| line.names_a_file));
        assert!(Line::split("memlive run 2> ", "").is_some_and(|line| line.names_a_file));
        assert!(Line::split("memlive run 2>er x", "x").is_some_and(|line| !line.names_a_file));
        // Only bash knows these words.
        for line in ["memlive core $HOME/x", "memlive core \"$x", "memlive core `x", "memlive core $(x", "a <(b"] {
            assert_eq!(Line::split(line, "x"), None, "{line}");
        }
    }

    /// bash counts the words that it splits at `=` and `:` too.
    #[test]
    fn a_word_is_found_among_those_that_bash_counts() {
        let line = "memlive run --alloc-via=agent -- ./run ./run ";
        let words = ["memlive", "run", "--alloc-via", "=", "agent", "--", "./run", "./run"].map(String::from);
        let split = Line::split(line, "").unwrap();
        let numbers: Vec<usize> = split.starts.iter().map(|&at| number_of_word(line, &words, at)).collect();
        assert_eq!(numbers, [0, 1, 2, 5, 6, 7, 8]);
    }

    /// What replaces `part` in `line` makes the word at the cursor `word`.
    fn completed(line: &str, part: &str, word: &str) -> Option<String> {
        Line::split(line, part).unwrap().typed.completed(word)
    }

    #[test]
    fn only_what_bash_replaces_is_answered() {
        let is = |line, part, word, answer: Option<&str>| {
            assert_eq!(completed(line, part, word).as_deref(), answer, "{line} {word}");
        };
        is("m attach fi", "fi", "firefox", Some("firefox"));
        is("m attach fi", "fi", "chrome", None);
        is("m export --format=ht", "ht", "--format=html", Some("html"));
        is("m export --format=ht", "--format=ht", "--format=html", Some("--format=html"));
        is(r"m attach tmux:\ s", r"\ s", "tmux: server", Some(r"\ server"));
        is("m attach 'tmux: s", " s", "tmux: server", Some(" server"));
        is(r#"m attach we"b c"#, "b c", "web content", Some("b content"));
        // The part with the quote that is open, and with another one inside.
        is(r#"m attach "web c"#, r#""web c"#, "web content", Some("web content"));
        is(r#"m attach "'x"#, "'x", "'xy z", Some("'xy z"));
    }

    /// Whatever a process is called, bash runs memlive with this very name, and nothing else:
    /// after a word that is not quoted, and after either quote.
    #[test]
    fn bash_takes_each_name_for_one_word() {
        let names = [
            "firefox",
            "$(touch x)",
            "`touch x`",
            "Web Content",
            "a'b",
            "a\"b",
            "'",
            "\"",
            "!",
            "a!b!",
            "a\\",
            "\\\\n",
            "~root",
            "#x",
            "*",
            "{a,b}",
            "[ab]?",
            "a;b&c|d<e>f(g)",
            "$HOME ${HOME} $((1+1))",
            "=x^y%z",
            "naïve 名前",
            " a  b ",
        ];
        for open in ["", "'", "\""] {
            let mut script = String::from("set -o history -o histexpand\nshopt -s nullglob\n");
            for name in names {
                let mut answer = completed(&format!("m attach {open}"), "", name).unwrap();
                if !answer.ends_with(open) || open.is_empty() {
                    answer.push_str(open);
                }
                script += &format!("printf '%s\\0' {open}{answer}\n");
            }
            let bash = std::process::Command::new("bash").args(["--norc", "-c", &script]).output();
            let Ok(bash) = bash else { return skip(Need::Shells, "bash is not installed") };
            let words = String::from_utf8(bash.stdout).unwrap();
            assert_eq!(words.split_terminator('\0').collect::<Vec<_>>(), names, "{open} {script}");
        }
    }
}
