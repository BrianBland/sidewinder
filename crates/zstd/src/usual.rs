use crate::dictionary::DICTIONARY_MAGIC;
use crate::fse::{literal_lengths, match_lengths, offsets};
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

impl Usual {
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
