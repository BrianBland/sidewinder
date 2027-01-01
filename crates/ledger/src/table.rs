use seglog::bytes::{push_count, push_u32, push_u64, Reader};
use seglog::file::File;
use seglog::{read_piece, Error, Gate, Pieces};
use zstd::{Decoder, Encoder};

const CHUNK: usize = 4_000;
const MOST_CHUNK: usize = 1 << 26;
const FENCE: usize = 12;

struct Fence {
    print: u32,
    place: u64,
}

pub struct Table {
    fences: Vec<Fence>,
    end: u64,
}

pub fn print_of(tag: u64) -> u32 {
    (tag >> 32) as u32
}

fn rows_of(some: &[(u32, u32)], out: &mut Vec<u8>) {
    let (mut rows, mut before) = (Vec::new(), 0u32);
    for (_, row) in some {
        push_count(&mut rows, row.saturating_sub(before) as u64);
        before = *row;
    }
    push_count(out, rows.len() as u64);
    out.extend_from_slice(rows.as_slice());
}

impl Table {
    pub fn press<G: Gate>(mut posts: Vec<(u32, u32)>, encoder: &mut Encoder, pieces: &mut Pieces<'_, G>) -> Result<Table, Error> {
        posts.sort_unstable();
        posts.dedup();
        let mut table = Table { fences: Vec::new(), end: 0 };
        let mut rest = posts.as_slice();
        while let Some((first, _)) = rest.first().copied() {
            let (mut chunk, mut before) = (Vec::new(), first);
            while let Some((print, _)) = rest.first().copied().filter(|_| chunk.len() < CHUNK) {
                let count = rest.partition_point(|post| post.0 == print);
                push_count(&mut chunk, print.saturating_sub(before) as u64);
                rows_of(rest.get(..count).unwrap_or(&[]), &mut chunk);
                rest = rest.get(count.max(1)..).unwrap_or(&[]);
                before = print;
            }
            let mut packed = Vec::new();
            encoder.compress(chunk.as_slice(), None, &mut packed);
            let place = pieces.add(packed.as_slice())?;
            table.fences.push(Fence { print: first, place });
            table.end = place.saturating_add(packed.len() as u64).saturating_add(8);
        }
        Ok(table)
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        push_u64(out, self.end);
        push_u32(out, self.fences.len() as u32);
        for fence in self.fences.iter() {
            push_u32(out, fence.print);
            push_u64(out, fence.place);
        }
    }

    pub fn read(reader: &mut Reader) -> Option<Table> {
        let (end, count) = (reader.u64()?, reader.u32()? as usize);
        if count > reader.left() / FENCE {
            return None;
        }
        let mut fences = Vec::with_capacity(count);
        while fences.len() < count {
            fences.push(Fence { print: reader.u32()?, place: reader.u64()? });
        }
        Some(Table { fences, end })
    }

    pub fn rows(&self, file: &File, seed: u64, print: u32) -> Result<Vec<u32>, Error> {
        let Some(at) = self.fences.partition_point(|fence| fence.print <= print).checked_sub(1) else { return Ok(Vec::new()) };
        let Some(fence) = self.fences.get(at) else { return Ok(Vec::new()) };
        let end = self.fences.get(at.saturating_add(1)).map_or(self.end, |next| next.place);
        let piece = read_piece(file, seed, fence.place, end.saturating_sub(fence.place).saturating_sub(8))?;
        let mut chunk = Vec::new();
        if Decoder::new().decompress(piece.as_slice(), None, MOST_CHUNK, &mut chunk).is_err() {
            return Err(Error::Damaged);
        }
        rows_in(chunk.as_slice(), fence.print, print).ok_or(Error::Damaged)
    }
}

fn rows_in(chunk: &[u8], first: u32, print: u32) -> Option<Vec<u32>> {
    let (mut reader, mut reached) = (Reader::new(chunk), first as u64);
    while reader.left() > 0 {
        reached = reached.saturating_add(reader.count()?);
        let some = reader.bytes()?;
        if reached > print as u64 {
            break;
        }
        if reached == print as u64 {
            let (mut rows, mut gaps, mut row) = (Vec::with_capacity(some.len()), Reader::new(some), 0u32);
            while gaps.left() > 0 {
                row = row.saturating_add(gaps.count()? as u32);
                rows.push(row);
            }
            return Some(rows);
        }
    }
    Some(Vec::new())
}
