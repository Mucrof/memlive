//! The hex view's memory, read by the collector.
//!
//! The interface reads each page it shows as it draws, a few times a second,
//! and a key waits for that. Serve on this machine answers within a
//! millisecond. Through ssh an answer takes a round trip, and while a busy
//! program fills the link it comes behind all that is under way, seconds
//! later. So only an answer that comes soon is waited for. Otherwise the bytes
//! that came last are shown, in step with the events, which come the same way;
//! the answer is taken up when the page is next drawn.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use mlv_core::memory::MemoryReader;
use mlv_core::pages::PAGE_SIZE;
use mlv_format::wire::{Reply, Request};

use crate::remote::lock;
use crate::remote::view::{Client, GONE};

/// How long bytes are taken for the present ones: a frame reads a page more
/// than once.
const FRESH: Duration = Duration::from_millis(50);

/// How long a frame waits for a page it has bytes of already, and how long for
/// one it has nothing of.
const KNOWN: Duration = Duration::from_millis(10);
const UNKNOWN: Duration = Duration::from_millis(300);

/// Once a page did not come in time, no frame waits for one for this long:
/// scrolling through many would wait for each.
const SLOW: Duration = Duration::from_secs(2);

/// Bytes are not shown for longer than this after they came, unless newer ones
/// confirm them: the connection may hang.
const STALE: Duration = Duration::from_secs(10);

/// The memory of process `pid`, read through `client`.
pub(super) struct RemoteMemory {
    client: Arc<Client>,
    pid: u32,
    pages: Mutex<Pages>,
}

#[derive(Default)]
struct Pages {
    /// Those shown lately.
    shown: HashMap<u64, Page>,
    /// When a page last did not come in time.
    slow: Option<Instant>,
}

struct Page {
    /// When it was last shown.
    used: Instant,
    /// What the last answer said, and when it came.
    known: Option<(Instant, Result<Vec<u8>, String>)>,
    /// When the next answer was asked for, and where it comes.
    asked: Option<(Instant, mpsc::Receiver<Reply>)>,
}

impl RemoteMemory {
    pub(super) fn new(client: Arc<Client>, pid: u32) -> RemoteMemory {
        RemoteMemory { client, pid, pages: Mutex::default() }
    }

    /// What is known of the page at `addr`, asked for anew unless it just came.
    fn page(&self, addr: u64) -> Result<Vec<u8>, String> {
        let now = Instant::now();
        let Pages { shown, slow } = &mut *lock(&self.pages);
        shown.retain(|_, page| now.duration_since(page.used) < STALE);
        let page = shown.entry(addr).or_insert(Page { used: now, known: None, asked: None });
        page.used = now;
        page.take(Duration::ZERO);
        if let Some((came, known)) = &page.known
            && came.elapsed() < FRESH
        {
            return known.clone();
        }
        if page.asked.is_none() {
            let ask = |id| Request::Read { id, addr, len: PAGE_SIZE as u32 };
            page.asked = Some((now, self.client.begin(self.pid, ask)?.1));
        }
        let known = page.known.as_ref().is_some_and(|(came, _)| came.elapsed() < STALE);
        let wait = match slow {
            _ if known => KNOWN,
            Some(since) if since.elapsed() < SLOW => Duration::ZERO,
            _ => UNKNOWN,
        };
        if page.take(wait) {
            *slow = None;
        } else if !known {
            if wait == UNKNOWN {
                *slow = Some(Instant::now());
            }
            let asked = page.asked.as_ref().map_or(Duration::ZERO, |(at, _)| at.elapsed());
            // What a line of the hex view has room for.
            return Err(format!("still loading ({:.1} s)", asked.as_secs_f64()));
        }
        page.known.as_ref().map_or(Err(GONE.into()), |(_, known)| known.clone())
    }
}

impl Page {
    /// Takes up the answer, if it comes within `time`.
    fn take(&mut self, time: Duration) -> bool {
        let Some((_, answer)) = &self.asked else { return false };
        let known = match answer.recv_timeout(time) {
            Ok(Reply::Memory(bytes)) => bytes,
            Ok(_) => Err("memlive serve sent an unexpected answer".into()),
            Err(mpsc::RecvTimeoutError::Timeout) => return false,
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(GONE.into()),
        };
        self.asked = None;
        self.known = Some((Instant::now(), known));
        true
    }
}

impl MemoryReader for RemoteMemory {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<usize, String> {
        let mut read = 0;
        while read < buf.len() {
            let at = addr + read as u64;
            let page = at - at % PAGE_SIZE;
            let bytes = match self.page(page) {
                Ok(bytes) => bytes,
                Err(_) if read > 0 => break,
                Err(e) => return Err(e),
            };
            let Some(from) = bytes.get((at - page) as usize..).filter(|b| !b.is_empty()) else { break };
            let n = from.len().min(buf.len() - read);
            buf[read..read + n].copy_from_slice(&from[..n]);
            read += n;
            if bytes.len() < PAGE_SIZE as usize {
                break;
            }
        }
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use mlv_format::wire::{self, ToServer, ToViewer};

    use super::*;
    use crate::remote::view::tests::connected;

    const PAGE: usize = PAGE_SIZE as usize;

    /// The word at the start of the page at `addr`, as the hex view reads it.
    fn word(memory: &RemoteMemory, addr: u64) -> Result<u64, String> {
        let mut buf = [0; PAGE];
        assert_eq!(memory.read(addr, &mut buf)?, PAGE);
        Ok(u64::from_le_bytes(buf[..8].try_into().unwrap()))
    }

    /// Over a slow connection a frame does not wait for what it shows: a page
    /// comes a while after it was first drawn, and is then shown until a newer
    /// answer is there. Waited for, each page would hold the interface, and the
    /// keys with it, for the whole delay, at every frame.
    #[test]
    fn a_slow_connection_does_not_hold_the_interface() {
        const DELAY: Duration = Duration::from_millis(700);
        let (client, reader, mut theirs) = connected();
        // Answers DELAY after it was asked, the number of the answer in every
        // page, until the viewer goes.
        let collector = std::thread::spawn(move || {
            let mut asked = 0u64;
            while let Ok(ToServer::For { pid: 7, request: Request::Read { id, len, .. } }) =
                wire::read_request(&mut theirs)
            {
                assert_eq!(len as usize, PAGE);
                std::thread::sleep(DELAY);
                asked += 1;
                let bytes = [&asked.to_le_bytes()[..], &vec![0; PAGE - 8]].concat();
                // The viewer goes while one is under way.
                let reply = ToViewer::Reply { id, reply: Reply::Memory(Ok(bytes)) };
                let _ = wire::write_frame(&mut theirs, &reply);
            }
            asked
        });
        let memory = RemoteMemory::new(client.clone(), 7);
        let begin = Instant::now();
        let (mut longest, mut shown) = (Duration::ZERO, Vec::new());
        while begin.elapsed() < DELAY * 5 {
            let frame = Instant::now();
            match word(&memory, 0x1000) {
                Ok(n) => shown.push(n),
                Err(e) => assert!(shown.is_empty() && e.starts_with("still loading"), "{shown:?}: {e}"),
            }
            longest = longest.max(frame.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(longest < DELAY, "a frame waited {longest:?}, as long as its answer takes");
        assert!(shown.is_sorted() && shown.first() == Some(&1) && shown.last() >= Some(&3), "{shown:?}");
        client.shut();
        assert!(collector.join().unwrap() < 10, "asked again while an answer was under way");
        reader.join().unwrap();
        assert_eq!(word(&memory, 0x2000), Err(GONE.into()));
    }

    /// Where answers come at once, a frame shows what the program has now, not
    /// what the frame before was told; and one question does for all it reads of
    /// a page.
    #[test]
    fn a_fast_connection_shows_the_present() {
        let (client, reader, mut theirs) = connected();
        let collector = std::thread::spawn(move || {
            let mut asked = 0u64;
            while let Ok(ToServer::For { request: Request::Read { id, .. }, .. }) = wire::read_request(&mut theirs) {
                asked += 1;
                let answer = match asked {
                    3 => Err("the program has ended".into()),
                    n => Ok([&n.to_le_bytes()[..], &vec![0; PAGE - 8]].concat()),
                };
                wire::write_frame(&mut theirs, &ToViewer::Reply { id, reply: Reply::Memory(answer) }).unwrap();
            }
        });
        let memory = RemoteMemory::new(client.clone(), 7);
        for n in [Ok(1), Ok(2), Err("the program has ended".to_string())] {
            assert_eq!(word(&memory, 0x1000), n);
            assert_eq!(word(&memory, 0x1000), n, "asked twice within a frame");
            std::thread::sleep(FRESH * 2);
        }
        client.shut();
        collector.join().unwrap();
        reader.join().unwrap();
    }
}
