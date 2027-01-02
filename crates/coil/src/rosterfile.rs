use pagemap::table::{GRANULE, sum_of};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::{PAGE_SIZE, get_u64, push_u64};
use crate::hands::share;
use crate::io::{CORRUPT_META, Error, File, read_full, write_all};
use crate::map::{Live, PAGE_NUMBERS};
use crate::roster::{FLOOR, Group, Roster, floor_of, push_group, read_group};

const MAGIC: u64 = 0x3150_554f_5247_4c43;
const HEAD: usize = 40;
const CHUNK: usize = 1 << 20;
const FILLS: u64 = 1 << 20;
const ENTRY: usize = 24;
const HANDS: usize = 32;
const MOST_CHUNKS: u64 = 1 << 24;
const TORN: Error = Error::Corrupt(CORRUPT_META);

#[derive(Clone, Copy)]
enum Piece {
    Groups,
    Fills { first: u64 },
}

struct Chunk {
    piece: Piece,
    at: u64,
    len: usize,
    sum: u64,
}

struct Writer<'a> {
    fd: &'a File,
    at: u64,
    dir: Vec<u8>,
}

impl Writer<'_> {
    fn push(&mut self, piece: Piece, bytes: &[u8]) -> Result<(), Error> {
        write_all(self.fd.0, bytes, self.at)?;
        let kind = match piece {
            Piece::Groups => 0,
            Piece::Fills { first } => first + 1,
        };
        for value in [kind, bytes.len() as u64, sum_of(bytes)] {
            push_u64(&mut self.dir, value);
        }
        self.at += bytes.len() as u64;
        Ok(())
    }
}

pub fn write(fd: &File, at: u64, roster: &Roster, live: &Live) -> Result<u64, Error> {
    let mut out = Writer { fd, at: at + HEAD as u64, dir: Vec::new() };
    let mut chunk = Vec::with_capacity(CHUNK + PAGE_SIZE);
    for storage in 0..roster.numbers() {
        for group in roster.groups(storage) {
            push_group(&mut chunk, storage, group).ok_or(TORN)?;
            if chunk.len() >= CHUNK {
                out.push(Piece::Groups, chunk.as_slice())?;
                chunk.clear();
            }
        }
    }
    if !chunk.is_empty() {
        out.push(Piece::Groups, chunk.as_slice())?;
    }
    let pages = live.granules() * GRANULE;
    for first in (0..pages).step_by(FILLS as usize) {
        live.fills(first, FILLS.min(pages - first) as usize, &mut chunk);
        let len = chunk.iter().rposition(|fill| *fill != 0).map_or(0, |at| at + 1);
        if let Some(bytes) = chunk.get(..len).filter(|bytes| !bytes.is_empty()) {
            out.push(Piece::Fills { first }, bytes)?;
        }
    }
    let Writer { at: dir_at, dir, .. } = out;
    write_all(fd.0, dir.as_slice(), dir_at)?;
    let mut head = Vec::with_capacity(HEAD);
    for value in [MAGIC, (dir.len() / ENTRY) as u64, dir_at, sum_of(dir.as_slice())] {
        push_u64(&mut head, value);
    }
    let sum = sum_of(head.as_slice());
    push_u64(&mut head, sum);
    write_all(fd.0, head.as_slice(), at)?;
    Ok(dir_at + dir.len() as u64)
}

fn read_exact(fd: i32, at: u64, len: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0u8; len];
    if read_full(fd, bytes.as_mut_slice(), at)? == len { Ok(bytes) } else { Err(TORN) }
}

fn read_summed(fd: i32, at: u64, len: usize, sum: u64) -> Result<Vec<u8>, Error> {
    let bytes = read_exact(fd, at, len)?;
    if sum_of(bytes.as_slice()) == sum { Ok(bytes) } else { Err(TORN) }
}

fn directory(fd: i32, at: u64) -> Result<(Vec<Chunk>, u64), Error> {
    let head = read_exact(fd, at, HEAD)?;
    let [magic, count, dir_at, dir_sum, sum] = [0, 8, 16, 24, 32].map(|from| get_u64(head.as_slice(), from));
    if magic != MAGIC || sum != sum_of(head.get(..32).ok_or(TORN)?) || count > MOST_CHUNKS {
        return Err(TORN);
    }
    let dir = read_summed(fd, dir_at, count as usize * ENTRY, dir_sum)?;
    let mut next = at + HEAD as u64;
    let mut chunks = Vec::with_capacity(count as usize);
    for entry in dir.chunks_exact(ENTRY) {
        let piece = match get_u64(entry, 0) {
            0 => Piece::Groups,
            after => Piece::Fills { first: after - 1 },
        };
        let len = get_u64(entry, 8);
        chunks.push(Chunk { piece, at: next, len: len as usize, sum: get_u64(entry, 16) });
        next += len;
    }
    Ok((chunks, dir_at + dir.len() as u64))
}

fn read_chunk(fd: i32, chunk: &Chunk, live: &Live) -> Result<Vec<(u32, Group)>, Error> {
    let bytes = read_summed(fd, chunk.at, chunk.len, chunk.sum)?;
    let mut groups = Vec::new();
    match chunk.piece {
        Piece::Fills { first } => (first..).zip(bytes.iter()).for_each(|(page, fill)| live.set_fill(page, *fill)),
        Piece::Groups => {
            let mut blob = bytes.as_slice();
            while !blob.is_empty() {
                let (storage, group, rest) = read_group(blob).ok_or(TORN)?;
                groups.push((storage, group.ok_or(TORN)?));
                blob = rest;
            }
        }
    }
    Ok(groups)
}

pub fn load(fd: i32, at: u64, live: &Live) -> Result<(Roster, u64), Error> {
    let (chunks, end) = directory(fd, at)?;
    let mut groups: Vec<(u32, Group)> = Vec::new();
    for chunk in share(HANDS, chunks, |chunk| read_chunk(fd, &chunk, live))? {
        groups.extend(chunk?);
    }
    if !groups.is_sorted_by_key(|(storage, _)| *storage) {
        return Err(TORN);
    }
    Ok((gathered(groups.as_slice())?, end))
}

pub fn gathered(groups: &[(u32, Group)]) -> Result<Roster, Error> {
    let runs: Vec<&[(u32, Group)]> = groups.chunk_by(|one, next| one.0 as usize / FLOOR == next.0 as usize / FLOOR).collect();
    let numbers: Vec<usize> = runs.iter().filter_map(|run| run.first()).map(|(storage, _)| *storage as usize / FLOOR).collect();
    let mut floors = Vec::new();
    for (number, floor) in numbers.into_iter().zip(share(HANDS, runs, floor_of)?) {
        while floors.len() < number {
            floors.push(floor_of(&[]).ok_or(TORN)?);
        }
        floors.push(floor.ok_or(TORN)?);
    }
    Ok(Roster::from_floors(floors))
}

pub struct Claims {
    pub next: u64,
    pub free: Vec<u32>,
    pub leftover: Vec<u32>,
    pub vacant: Vec<u32>,
    pub filters: usize,
}

fn claim(groups: &[&Group], seen: &[AtomicU64], live: &Live) -> Option<usize> {
    let sound = groups.iter().flat_map(|group| group.pages()).all(|page| {
        let bit = 1u64 << (page % 64);
        let fresh = seen.get(page as usize / 64).is_some_and(|word| word.fetch_or(bit, Ordering::Relaxed) & bit == 0);
        fresh && live.load(page as u64) != 0
    });
    sound.then(|| groups.iter().filter(|group| group.filter() != 0).count())
}

pub fn claims(roster: &Roster, live: &Live) -> Result<Claims, Error> {
    let top = (live.granules() * GRANULE).min(PAGE_NUMBERS);
    let seen: Vec<AtomicU64> = (0..top.div_ceil(64)).map(|_| AtomicU64::new(0)).collect();
    let numbers: Vec<u32> = (0..roster.numbers()).collect();
    let groups: Vec<&Group> = share(HANDS, numbers.chunks(FLOOR).collect(), |numbers| numbers.iter().flat_map(|storage| roster.groups(*storage)).collect::<Vec<&Group>>())?.concat();
    let each = groups.len().div_ceil(HANDS * 4).max(1);
    let filters = share(HANDS, groups.chunks(each).collect(), |groups| claim(groups, seen.as_slice(), live))?.into_iter().sum::<Option<usize>>();
    let filters = filters.filter(|_| roster.is_whole()).ok_or(TORN)?;
    let mut found = Claims { next: 1, free: Vec::new(), leftover: Vec::new(), vacant: Vec::new(), filters };
    for (index, word) in seen.iter().enumerate() {
        let (first, named) = (index as u64 * 64, word.load(Ordering::Relaxed));
        for page in (first.max(1)..first + 64).filter(|page| named >> (page % 64) & 1 == 0) {
            let part = if live.load(page) != 0 { &mut found.leftover } else { &mut found.free };
            part.push(page as u32);
        }
        if named != 0 {
            found.next = first + 64 - named.leading_zeros() as u64;
        }
    }
    found.next = found.next.max(found.leftover.last().map_or(1, |page| *page as u64 + 1));
    found.free.truncate(found.free.partition_point(|page| (*page as u64) < found.next));
    found.free.reverse();
    found.vacant = (1..roster.numbers()).rev().filter(|storage| roster.get(*storage).is_none()).collect();
    Ok(found)
}
