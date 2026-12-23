use ledger::bytes::{push_u64, put_u64};
use ledger::file::File;
use ledger::filter::Filter;

use crate::chunk::Pen;
use crate::error::Error;
use crate::key::{Key, Word};
use crate::run::{ident, seal, Fence, Index, HASHES, IDENT, SUM, WORD};

const WRITE: usize = 1_048_576;

pub const NEAR: usize = 4096;
pub const FAR: usize = 16_384;

pub trait Gate {
    fn wait(&self) -> bool;
    fn written(&self, fd: i32, offset: u64, len: u64);
}

pub struct Free;

impl Gate for Free {
    fn wait(&self) -> bool {
        true
    }

    fn written(&self, _fd: i32, _offset: u64, _len: u64) {}
}

pub struct Press<'a, G: Gate> {
    gate: &'a G,
    file: Option<&'a File>,
    chain: u64,
    seq: u64,
    seed: u64,
    chunk: usize,
    out: Vec<u8>,
    flushed: u64,
    pen: Pen,
    newest: Option<Key>,
    tags: Vec<u64>,
    twins: bool,
    fences: Vec<Fence>,
    entries: u64,
    base: u64,
    last: u64,
    parent: Word,
    tip: Word,
    gaps: Vec<(u64, u64)>,
    hashes: Vec<u8>,
}

pub struct Pressed {
    pub index: Index,
    pub image: Vec<u8>,
    pub size: u64,
}

impl<'a, G: Gate> Press<'a, G> {
    pub fn new(gate: &'a G, file: Option<&'a File>, chain: u64, seq: u64, seed: u64, chunk: usize, base: u64, parent: Word) -> Press<'a, G> {
        let mut out = Vec::new();
        out.resize(IDENT, 0u8);
        Press {
            gate,
            file,
            chain,
            seq,
            seed,
            chunk,
            out,
            flushed: 0,
            pen: Pen::new(),
            newest: None,
            tags: Vec::new(),
            twins: false,
            fences: Vec::new(),
            entries: 0,
            base,
            last: base,
            parent,
            tip: parent,
            gaps: Vec::new(),
            hashes: Vec::new(),
        }
    }

    fn at(&self) -> u64 {
        self.flushed + self.out.len() as u64
    }

    fn drain(&mut self, least: usize) -> Result<(), Error> {
        let Some(file) = self.file else { return Ok(()) };
        if self.out.len() < least || self.out.is_empty() {
            return Ok(());
        }
        if !self.gate.wait() {
            return Err(Error::Stopped);
        }
        file.write_all(self.out.as_slice(), self.flushed)?;
        self.gate.written(file.fd(), self.flushed, self.out.len() as u64);
        self.flushed += self.out.len() as u64;
        self.out.clear();
        Ok(())
    }

    fn close_chunk(&mut self) -> Result<(), Error> {
        if self.pen.body.is_empty() {
            return Ok(());
        }
        let at = self.at();
        let seal = seal(self.seed, at, self.pen.body.as_slice());
        push_u64(&mut self.out, seal);
        self.out.extend_from_slice(self.pen.body.as_slice());
        self.pen.clear();
        self.drain(WRITE)
    }

    pub fn put(&mut self, key: &Key, block: u64, value: &[u8]) -> Result<(), Error> {
        let known = match &self.newest {
            Some(newest) => {
                self.twins = self.twins || key.is_twin_of(newest);
                *newest == *key
            }
            None => false,
        };
        if self.pen.body.is_empty() {
            let at = self.at();
            self.fences.push(Fence { head: key.head(), at, block: (block - self.base) as u32, fresh: !known });
        }
        if !known {
            self.tags.push(key.tag());
            self.newest = Some(*key);
        }
        self.pen.put(key, block - self.base, value);
        self.entries += 1;
        if self.pen.body.len() >= self.chunk { self.close_chunk() } else { Ok(()) }
    }

    pub fn step(&mut self, number: u64, hash: &Word) {
        if number > self.last + 1 {
            self.gaps.push((self.last + 1, number));
        }
        self.last = number;
        self.tip = *hash;
        self.hashes.extend_from_slice(hash.as_slice());
    }

    pub fn finish(mut self) -> Result<Pressed, Error> {
        self.close_chunk()?;
        let hashes_at = self.at();
        let hashes = std::mem::take(&mut self.hashes);
        let row = (HASHES * WORD) as usize;
        let mut from = 0;
        while from < hashes.len() {
            let to = (from + row).min(hashes.len());
            let seal = seal(self.seed, self.at(), &hashes[from..to]);
            push_u64(&mut self.out, seal);
            self.out.extend_from_slice(&hashes[from..to]);
            from = to;
        }
        let mut filter = Filter::sized(self.tags.len() as u64);
        for tag in self.tags.iter() {
            filter.insert(*tag);
        }
        let index = Index {
            base: self.base,
            last: self.last,
            parent: self.parent,
            tip: self.tip,
            steps: hashes.len() as u64 / WORD,
            keys: self.tags.len() as u64,
            entries: self.entries,
            hashes_at,
            twins: self.twins,
            gaps: std::mem::take(&mut self.gaps),
            fences: std::mem::take(&mut self.fences),
            filter,
        };
        let Some(file) = self.file else {
            let size = self.at();
            return Ok(Pressed { index, image: std::mem::take(&mut self.out), size });
        };
        self.drain(0)?;
        let index_at = self.at();
        let mut bytes = Vec::new();
        bytes.resize(SUM, 0u8);
        index.write(&mut bytes);
        let seal = seal(self.seed, index_at, &bytes[SUM..]);
        put_u64(bytes.as_mut_slice(), 0, seal);
        let index_len = bytes.len() as u64;
        let mut at = 0;
        while at < bytes.len() {
            let to = (at + WRITE).min(bytes.len());
            self.out.extend_from_slice(&bytes[at..to]);
            self.drain(0)?;
            at = to;
        }
        file.sync()?;
        file.write_all(ident(self.chain, self.seq, index_at, index_len).as_slice(), 0)?;
        file.sync()?;
        Ok(Pressed { index, image: Vec::new(), size: index_at + index_len })
    }
}
