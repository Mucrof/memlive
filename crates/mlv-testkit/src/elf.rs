//! ELF files that no tool at hand makes, for the tests of those that read them:
//! a built one with sections changed, added or taken away.

/// The flag of a section whose contents are compressed.
pub const COMPRESSED: u64 = 0x800;

const HEADER: usize = 64;

/// The flags and the contents of a section; nothing for one to take away.
type Change<'a> = Option<(u64, &'a [u8])>;

/// `file`, a 64-bit ELF file, with each section of `changes` in place of the one
/// of its name, or added.
pub fn with_sections(file: &[u8], changes: &[(&str, Change)]) -> Vec<u8> {
    let u64_at = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap()) as usize;
    let u16_at = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap()) as usize;
    let u32_of = |h: &[u8], at: usize| u32::from_le_bytes(h[at..at + 4].try_into().unwrap()) as usize;
    let table = u64_at(40);
    let mut headers: Vec<Vec<u8>> = file[table..].chunks(HEADER).take(u16_at(60)).map(<[u8]>::to_vec).collect();
    let mut out = file.to_vec();
    let strings = u16_at(62);
    let place = |h: &[u8]| {
        let at = |i: usize| u64::from_le_bytes(h[i..i + 8].try_into().unwrap()) as usize;
        at(24)..at(24) + at(32)
    };
    let mut names = file[place(&headers[strings])].to_vec();
    let put = |out: &mut Vec<u8>, header: &mut Vec<u8>, contents: &[u8]| {
        out.resize(out.len().next_multiple_of(16), 0);
        header[24..32].copy_from_slice(&(out.len() as u64).to_le_bytes());
        header[32..40].copy_from_slice(&(contents.len() as u64).to_le_bytes());
        out.extend_from_slice(contents);
    };
    for (name, change) in changes {
        let is_it = |h: &Vec<u8>| names[u32_of(h, 0)..].split(|&b| b == 0).next() == Some(name.as_bytes());
        let at = headers.iter().position(is_it);
        let Some((flags, contents)) = change else {
            // A section of no kind: the numbers of the others stay.
            headers[at.expect("the section to take away")].fill(0);
            continue;
        };
        let at = at.unwrap_or_else(|| {
            let mut header = vec![0; HEADER];
            header[..4].copy_from_slice(&(names.len() as u32).to_le_bytes());
            header[4] = 1;
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            headers.push(header);
            headers.len() - 1
        });
        headers[at][8..16].copy_from_slice(&flags.to_le_bytes());
        put(&mut out, &mut headers[at], contents);
    }
    put(&mut out, &mut headers[strings], &names);
    out.resize(out.len().next_multiple_of(16), 0);
    let table = out.len() as u64;
    out[40..48].copy_from_slice(&table.to_le_bytes());
    out[60..62].copy_from_slice(&(headers.len() as u16).to_le_bytes());
    out.extend(headers.concat());
    out
}

/// The contents of section `name` of `file`.
pub fn section<'a>(file: &'a [u8], name: &str) -> &'a [u8] {
    let u64_at = |at: usize| u64::from_le_bytes(file[at..at + 8].try_into().unwrap()) as usize;
    let u16_at = |at: usize| u16::from_le_bytes(file[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
    let header = |i: usize| u64_at(40) + i * HEADER;
    let contents = |i: usize| &file[u64_at(header(i) + 24)..][..u64_at(header(i) + 32)];
    let names = contents(u16_at(62));
    let is_it = |i: &usize| names[u32_at(header(*i))..].split(|&b| b == 0).next() == Some(name.as_bytes());
    contents((0..u16_at(60)).find(is_it).unwrap_or_else(|| panic!("no section {name}")))
}

/// `contents` compressed as a section of flag [`COMPRESSED`] has them: `kind` is
/// 1 for zlib and 2 for zstd, `stream` what it makes of them.
pub fn compressed(kind: u32, contents: &[u8], stream: &[u8]) -> Vec<u8> {
    let header = [(kind as u64).to_le_bytes(), (contents.len() as u64).to_le_bytes(), 1u64.to_le_bytes()].concat();
    [&header, stream].concat()
}
