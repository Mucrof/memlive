//! Prints what a program's memory in RAM consisted of, from a recording: the
//! list that `mlv_tui::ram_list` makes, the exact sums, and how long it took to
//! count them. `cargo run --release -p mlv-tui --example ram_list FILE [SECONDS]
//! [WIDTH]`. SECONDS count from the start of the recording. Without them, or with
//! `end`, it is the end.

use std::time::Instant;

use mlv_core::ram::{Part, Ram, RamCount};
use mlv_format::{Player, Reader};
use mlv_tui::ram_list::RamList;

/// How many pages a step looks at.
const STEP: usize = 1024;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let file = args.next().ok_or("usage: ram_list FILE [SECONDS] [WIDTH]")?;
    let at = args.next().filter(|at| at != "end").map(|at| at.parse::<f64>()).transpose()?;
    let width = args.next().map_or(Ok(80), |width| width.parse())?;
    let mut player = Player::new(Reader::open(file.as_ref())?);
    // The names of the newest call stacks come a little after the stacks.
    player.go_to_named_end()?;
    if let Some(at) = at {
        let start = player.time_range().map_or(0, |(start, _)| start);
        player.seek_time(start + (at * 1e9) as u64)?;
    }
    let kept = player.reader().header().filter.clone();
    let model = player.model();

    let started = Instant::now();
    let ram = Ram::of(model, kept.is_some());
    let took = started.elapsed();
    let started = Instant::now();
    let mut count = RamCount::new(model, kept.is_some());
    let (mut steps, mut longest, mut done) = (0, started.elapsed(), false);
    while !done {
        let started = Instant::now();
        done = count.step(model, STEP);
        longest = longest.max(started.elapsed());
        steps += 1;
    }
    assert_eq!(count.finish(), ram, "in steps and at once");
    let started = Instant::now();
    let list = RamList::of(&ram, model, kept.as_deref());
    let named = started.elapsed();

    for line in list.lines(width) {
        println!("{}", line.text);
    }
    println!();
    for part in Part::ALL {
        println!("{:>13} B  {part:?}", ram.bytes(part));
    }
    println!("{:>13} B  in all; the kernel says {} B", ram.total(), model.counters().rss);
    println!(
        "{} blocks counted in {took:.2?}, or in {steps} steps of {STEP} pages, the longest {longest:.2?}. The words \
         took {named:.2?}.",
        model.heap().len()
    );
    Ok(())
}
