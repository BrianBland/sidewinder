use crate::dictionary::DICTIONARY_MAGIC;
use crate::fse::{literal_lengths, match_lengths, offsets, read_description, Kind, MAX_SYMBOLS};
use crate::pack::StateTable;
use crate::sequences::{described, seen_in, Codes, Described, Sequence};
use crate::squeeze::{counts_of, Huffman, BYTES};

pub struct Usual {
    pub literals: Huffman,
    pub offsets: Described,
    pub match_lengths: Described,
    pub literal_lengths: Described,
}

pub struct Tally {
    literals: [u32; BYTES],
    codes: Codes,
}

impl Tally {
    pub fn new() -> Tally {
        Tally { literals: [1; BYTES], codes: Codes::of(&[]) }
    }

    pub fn add(&mut self, literals: &[u8], sequences: &[Sequence]) {
        for (sum, count) in self.literals.iter_mut().zip(counts_of(literals).iter()) {
            *sum = sum.saturating_add(*count);
        }
        let mut codes = Codes::of(sequences);
        self.codes.literals.append(&mut codes.literals);
        self.codes.lengths.append(&mut codes.lengths);
        self.codes.offsets.append(&mut codes.offsets);
    }

    pub fn usual(&self) -> Option<Usual> {
        let (literals, lengths, places) = (literal_lengths(), match_lengths(), offsets());
        Some(Usual {
            literals: Huffman::of(&self.literals)?,
            offsets: described(seen_in(self.codes.offsets.as_slice(), &places).as_slice(), places.max_log)?,
            match_lengths: described(seen_in(self.codes.lengths.as_slice(), &lengths).as_slice(), lengths.max_log)?,
            literal_lengths: described(seen_in(self.codes.literals.as_slice(), &literals).as_slice(), literals.max_log)?,
        })
    }
}

fn read_described(bytes: &mut &[u8], kind: &Kind) -> Option<Described> {
    let mut counts = [0i16; MAX_SYMBOLS];
    let found = read_description(bytes, kind.max_log, kind.codes, &mut counts).ok()?;
    let table = StateTable::of(counts.get(..found.symbols)?, found.log)?;
    Some(Described { table, description: bytes.split_off(..found.consumed)?.to_vec() })
}

impl Usual {
    pub fn read(bytes: &mut &[u8]) -> Option<Usual> {
        *bytes = bytes.strip_prefix(DICTIONARY_MAGIC.to_le_bytes().as_slice())?.get(4..)?;
        let literals = Huffman::read(bytes)?;
        *bytes = bytes.get(literals.description.len()..)?;
        let usual = Usual { literals, offsets: read_described(bytes, &offsets())?, match_lengths: read_described(bytes, &match_lengths())?, literal_lengths: read_described(bytes, &literal_lengths())? };
        *bytes = bytes.get(12..)?;
        Some(usual)
    }

    pub fn write(&self) -> Vec<u8> {
        let mut out = DICTIONARY_MAGIC.to_le_bytes().to_vec();
        out.extend_from_slice([0u8; 4].as_slice());
        for table in [&self.literals.description, &self.offsets.description, &self.match_lengths.description, &self.literal_lengths.description] {
            out.extend_from_slice(table.as_slice());
        }
        for offset in [1u32, 4, 8] {
            out.extend_from_slice(offset.to_le_bytes().as_slice());
        }
        out
    }
}
