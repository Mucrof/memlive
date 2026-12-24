//! The programs that run on this computer, each with its processes and with a
//! number, by which the picture of the RAM tells their pages apart (see
//! [`mlv_core::computer::Program`]).
//!
//! Processes whose programs have the same name count together. It is the name of
//! the program's file, since a process can call itself anything, and Firefox does
//! so for each of its parts. A file whose name has no letter in it, as where a
//! program is installed under its version, says nothing: the name is then the one
//! that the process has.

use std::collections::HashMap;
use std::path::Path;

use mlv_core::computer::{OTHER_OWNER, Program};
use mlv_core::pages::PAGE_SIZE;

/// A process with memory in RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Process {
    pub(crate) pid: u32,
    /// The name of its program.
    pub(crate) name: String,
    /// The memory that it has in RAM, with what it shares.
    pub(crate) rss: u64,
}

/// The processes that have memory in RAM now. Threads of the kernel have none, nor has a
/// process that has ended and was not waited for yet.
pub(crate) fn processes() -> Vec<Process> {
    let Ok(all) = std::fs::read_dir("/proc") else { return Vec::new() };
    let pids = all.flatten().filter_map(|entry| entry.file_name().to_str()?.parse().ok());
    pids.filter_map(process).collect()
}

fn process(pid: u32) -> Option<Process> {
    let base = format!("/proc/{pid}");
    let statm = std::fs::read_to_string(format!("{base}/statm")).ok()?;
    let rss = statm.split(' ').nth(1)?.parse::<u64>().ok()? * PAGE_SIZE;
    if rss == 0 {
        return None;
    }
    let file = std::fs::read_link(format!("{base}/exe")).unwrap_or_default();
    // The kernel cuts a long name, also in the middle of a character.
    let comm =
        || String::from_utf8_lossy(&std::fs::read(format!("{base}/comm")).unwrap_or_default()).trim().to_string();
    Some(Process { pid, name: name_of(&file).unwrap_or_else(comm), rss })
}

/// What the program in `file` is called, if the name of the file says it.
fn name_of(file: &Path) -> Option<String> {
    let name = file.file_name()?.to_string_lossy();
    // What the kernel adds once the file is gone, as after an update.
    let name = name.strip_suffix(" (deleted)").unwrap_or(&name);
    name.contains(char::is_alphabetic).then(|| name.to_string())
}

/// The numbers of the programs. A program keeps its number as long as one of its processes
/// runs.
#[derive(Default)]
pub(crate) struct Numbers {
    /// The number of each name, and whether its last process had ended before the latest
    /// look.
    of: HashMap<String, (u8, bool)>,
}

impl Numbers {
    /// The programs of the processes that run now, those with the most memory first, for a look
    /// at their pages. After them come those that have ended since the look before: the picture
    /// still has their pages until this one is over, so nobody gets their numbers before the
    /// next.
    pub(crate) fn of(&mut self, processes: Vec<Process>) -> Vec<Program> {
        let mut by_name: HashMap<String, (u64, Vec<Process>)> = HashMap::new();
        for process in processes {
            let (rss, all) = by_name.entry(process.name.clone()).or_default();
            *rss += process.rss;
            all.push(process);
        }
        self.of.retain(|name, (_, ended)| by_name.contains_key(name) || !std::mem::replace(ended, true));
        let mut running: Vec<(String, (u64, Vec<Process>))> = by_name.into_iter().collect();
        running.sort_by(|(a, (rss_a, _)), (b, (rss_b, _))| rss_b.cmp(rss_a).then_with(|| a.cmp(b)));
        let mut taken = [false; OTHER_OWNER as usize];
        self.of.values().for_each(|(owner, _)| taken[*owner as usize] = true);
        let mut free = (0..OTHER_OWNER).filter(|&owner| !taken[owner as usize]);

        let mut programs: Vec<Program> = Vec::new();
        let mut others: Vec<Process> = Vec::new();
        for (name, (_, mut processes)) in running {
            processes.sort_by_key(|p| std::cmp::Reverse(p.rss));
            let known = self.of.get(&name).map(|(owner, _)| *owner).or_else(|| free.next());
            let Some(owner) = known else {
                others.append(&mut processes);
                continue;
            };
            self.of.insert(name.clone(), (owner, false));
            programs.push(Program { owner, name, processes: processes.iter().map(|p| p.pid).collect() });
        }
        if !others.is_empty() {
            let processes = others.iter().map(|p| p.pid).collect();
            programs.push(Program { owner: OTHER_OWNER, name: "other programs".into(), processes });
        }
        let ended = self.of.iter().filter(|(_, (_, ended))| *ended);
        programs.extend(ended.map(|(name, (owner, _))| Program {
            owner: *owner,
            name: name.clone(),
            processes: vec![],
        }));
        programs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(pid: u32, name: &str, mib: u64) -> Process {
        Process { pid, name: name.into(), rss: mib << 20 }
    }

    #[test]
    fn a_program_has_the_name_of_its_file() {
        let name = |file: &str| name_of(Path::new(file));
        assert_eq!(name("/usr/lib/firefox/firefox-bin").as_deref(), Some("firefox-bin"));
        assert_eq!(name("/opt/server (deleted)").as_deref(), Some("server"));
        assert_eq!(name("/home/me/.local/share/tool/versions/2.1.0"), None);
        assert_eq!(name(""), None, "a file that memlive may not see");
    }

    /// The processes of one program count together, and the one with the most memory comes
    /// first.
    #[test]
    fn programs_are_told_by_their_names() {
        let mut numbers = Numbers::default();
        let of =
            |owner, name: &str, processes: &[u32]| Program { owner, name: name.into(), processes: processes.into() };
        let shell = process(1, "sh", 2);
        let first = numbers.of(vec![shell.clone(), process(7, "firefox", 300), process(8, "firefox", 900)]);
        assert_eq!(first, [of(0, "firefox", &[8, 7]), of(1, "sh", &[1])]);
        // A larger one comes, and each keeps its number.
        let java = process(9, "java", 5000);
        let second = numbers.of(vec![shell.clone(), process(7, "firefox", 300), java.clone()]);
        assert_eq!(second, [of(2, "java", &[9]), of(0, "firefox", &[7]), of(1, "sh", &[1])]);
        // The number of one that has ended is free after the look that finds its pages gone.
        let vim = process(10, "vim", 4000);
        let third = numbers.of(vec![shell.clone(), java.clone(), vim.clone()]);
        assert_eq!(third, [of(2, "java", &[9]), of(3, "vim", &[10]), of(1, "sh", &[1]), of(0, "firefox", &[])]);
        let fourth = numbers.of(vec![shell, java, vim, process(11, "top", 1)]);
        assert_eq!(fourth[3], of(0, "top", &[11]));
        assert_eq!(fourth.len(), 4);
    }

    /// There are only so many numbers: the smallest programs share the last one.
    #[test]
    fn the_smallest_of_too_many_programs_share_a_number() {
        let mut numbers = Numbers::default();
        let all: Vec<Process> = (0..300).map(|i| process(1000 + i, &format!("p{i:03}"), 1000 - i as u64)).collect();
        let programs = numbers.of(all.clone());
        assert_eq!(programs.len(), OTHER_OWNER as usize + 1);
        let others = programs.last().unwrap();
        assert_eq!((others.owner, others.processes.len()), (OTHER_OWNER, 300 - OTHER_OWNER as usize));
        assert_eq!(others.processes[0], 1000 + OTHER_OWNER as u32);
        assert_eq!(numbers.of(all), programs, "and so it stays");
    }

    #[test]
    fn this_process_is_among_them() {
        let own = processes().into_iter().find(|p| p.pid == std::process::id()).expect("not in the list");
        assert!(own.rss > 1 << 20 && own.name.starts_with("mlv_proc"), "{own:?}");
    }
}
