use crate::bytes::{fold, sum};
use crate::error::{Error, Flaw};
use crate::file::File;
use crate::log::{seed_of, Row};
use crate::writer::Gate;

pub const HEAD: usize = 88;
const FIELDS: usize = HEAD / 8;
const CHECKED: usize = HEAD - 8;
const MAGIC: u64 = 0x3247_4c4b_4c42_5753;
const VERSION: u64 = 2;
const CHUNK: usize = 1_048_576;
const CHECK: usize = 8;
const MOST_PIECE: u64 = 1 << 32;

#[derive(Clone, Copy)]
pub struct Head {
    pub first: u64,
    pub rows: u64,
    pub lowest: u64,
    index_at: u64,
    index_len: u64,
    index_check: u64,
}

impl Head {
    pub const LOOSE: Head = Head { first: 0, rows: 0, lowest: 0, index_at: 0, index_len: 0, index_check: 0 };

    pub fn write(&self, chain: u64, seq: u64) -> [u8; HEAD] {
        let mut out = [0u8; HEAD];
        let fields = [MAGIC, VERSION, chain, seq, self.first, self.rows, self.lowest, self.index_at, self.index_len, self.index_check];
        let mut rest = out.as_mut_slice();
        for field in fields {
            let Some((place, tail)) = rest.split_first_chunk_mut::<8>() else { break };
            *place = field.to_le_bytes();
            rest = tail;
        }
        let check = out.get(..CHECKED).map_or(0, |checked| sum(MAGIC, checked));
        if let Some(place) = out.last_chunk_mut::<8>() {
            *place = check.to_le_bytes();
        }
        out
    }

    pub fn read(bytes: &[u8; HEAD], chain: u64, seq: u64) -> Result<Head, Flaw> {
        let mut fields = [0u64; FIELDS];
        for (field, place) in fields.iter_mut().zip(bytes.chunks_exact(8)) {
            *field = place.first_chunk::<8>().map_or(0, |place| u64::from_le_bytes(*place));
        }
        let [magic, version, its_chain, its_seq, first, rows, lowest, index_at, index_len, index_check, check] = fields;
        if magic != MAGIC {
            return Err(Flaw::Foreign);
        }
        if bytes.get(..CHECKED).map(|checked| sum(MAGIC, checked)) != Some(check) {
            return Err(Flaw::Damaged);
        }
        if version != VERSION {
            return Err(Flaw::Version(version as u32));
        }
        if its_chain != chain {
            return Err(Flaw::Chain(its_chain));
        }
        if its_seq != seq { Err(Flaw::Damaged) } else { Ok(Head { first, rows, lowest, index_at, index_len, index_check }) }
    }
}

pub struct Dense<R: Row> {
    pub first: u64,
    pub rows: u64,
    pub lowest: u64,
    pub size: u64,
    pub seed: u64,
    pub index: R::Index,
}

fn check_of(seed: u64, place: u64, bytes: &[u8]) -> u64 {
    sum(seed ^ fold(place ^ 0x51f0_38c2_97ad_e46b, 0x9d3c_a1b7_42e8_6f05), bytes)
}

pub fn read_piece(file: &File, seed: u64, place: u64, len: u64) -> Result<Vec<u8>, Error> {
    if len > MOST_PIECE {
        return Err(Error::Damaged);
    }
    let mut piece = Vec::new();
    piece.resize((len as usize).saturating_add(CHECK), 0u8);
    file.read_exact(piece.as_mut_slice(), place)?;
    let check = piece.last_chunk::<CHECK>().map(|check| u64::from_le_bytes(*check));
    piece.truncate(len as usize);
    if check == Some(check_of(seed, place, piece.as_slice())) { Ok(piece) } else { Err(Error::Damaged) }
}

pub struct Pieces<'a, G: Gate> {
    file: &'a File,
    gate: &'a G,
    seed: u64,
    at: u64,
    held: Vec<u8>,
}

impl<'a, G: Gate> Pieces<'a, G> {
    fn new(file: &'a File, gate: &'a G, seed: u64) -> Pieces<'a, G> {
        Pieces { file, gate, seed, at: HEAD as u64, held: Vec::new() }
    }

    fn end(&self) -> u64 {
        self.at.saturating_add(self.held.len() as u64)
    }

    pub fn add(&mut self, piece: &[u8]) -> Result<u64, Error> {
        let place = self.end();
        self.held.extend_from_slice(piece);
        self.held.extend_from_slice(check_of(self.seed, place, piece).to_le_bytes().as_slice());
        if self.held.len() >= CHUNK {
            self.write()?;
        }
        Ok(place)
    }

    fn write(&mut self) -> Result<(), Error> {
        self.gate.wait();
        if !self.gate.goes_on() {
            return Err(Error::Gone);
        }
        self.file.write_all(self.held.as_slice(), self.at)?;
        self.gate.written(self.file.fd(), self.at, self.held.len() as u64);
        self.at = self.end();
        self.held.clear();
        Ok(())
    }
}

pub struct Span {
    pub chain: u64,
    pub seq: u64,
    pub first: u64,
    pub rows: u64,
    pub lowest: u64,
}

pub fn write<R: Row, G: Gate, F: FnOnce(&mut Pieces<'_, G>) -> Result<Vec<u8>, Error>>(file: &File, gate: &G, span: Span, fill: F) -> Result<Dense<R>, Error> {
    let Span { chain, seq, first, rows, lowest } = span;
    let seed = seed_of(chain, seq);
    let mut pieces = Pieces::new(file, gate, seed);
    let index = fill(&mut pieces)?;
    let index_at = pieces.end();
    pieces.held.extend_from_slice(index.as_slice());
    pieces.write()?;
    file.sync()?;
    let head = Head { first, rows, lowest, index_at, index_len: index.len() as u64, index_check: sum(seed, index.as_slice()) };
    let loaded = R::load(index.as_slice()).ok_or(Error::Damaged)?;
    file.write_all(head.write(chain, seq).as_slice(), 0)?;
    file.sync()?;
    Ok(Dense { first, rows, lowest, size: pieces.end(), seed, index: loaded })
}

pub fn load<R: Row>(file: &File, chain: u64, seq: u64) -> Result<Dense<R>, Flaw> {
    let seed = seed_of(chain, seq);
    let mut bytes = [0u8; HEAD];
    file.read_exact(bytes.as_mut_slice(), 0).map_err(Error::flaw)?;
    let Head { first, rows, lowest, index_at, index_len, index_check } = Head::read(&bytes, chain, seq)?;
    if rows == 0 || rows > u32::MAX as u64 || first > 1 << 62 || index_len > MOST_PIECE {
        return Err(Flaw::Damaged);
    }
    let mut index = Vec::new();
    index.resize(index_len as usize, 0u8);
    file.read_exact(index.as_mut_slice(), index_at).map_err(Error::flaw)?;
    if sum(seed, index.as_slice()) != index_check {
        return Err(Flaw::Damaged);
    }
    let size = index_at.saturating_add(index_len);
    Ok(Dense { first, rows, lowest, size, seed, index: R::load(index.as_slice()).ok_or(Flaw::Damaged)? })
}
