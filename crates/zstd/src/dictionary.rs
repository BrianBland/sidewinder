use crate::Error;
use crate::fse::{
    FseTable, LITERAL_LENGTH_CODES, LITERAL_LENGTH_LOG, MATCH_LENGTH_CODES, MATCH_LENGTH_LOG, MAX_SYMBOLS, OFFSET_CODES,
    OFFSET_LOG, read_description,
};
use crate::huffman::{HuffmanTable, read_table};
use crate::le32;

pub const DICTIONARY_MAGIC: u32 = 0xEC30A437;

pub struct Dictionary {
    pub id: u32,
    pub has_entropy: bool,
    pub huffman: HuffmanTable,
    pub offsets: FseTable,
    pub match_lengths: FseTable,
    pub literal_lengths: FseTable,
    pub repeat: [usize; 3],
    pub content: Vec<u8>,
}

fn read_fse(table: &mut FseTable, bytes: &[u8], at: usize, max_log: u32, limit: usize) -> Result<usize, Error> {
    let mut counts = [0i16; MAX_SYMBOLS];
    let description = read_description(&bytes[at..], max_log, limit, &mut counts)?;
    table.build(&counts[..description.symbols], description.log)?;
    Ok(at + description.consumed)
}

impl Dictionary {
    pub fn parse(bytes: &[u8]) -> Result<Dictionary, Error> {
        let mut dictionary = Dictionary {
            id: 0,
            has_entropy: false,
            huffman: HuffmanTable::new(),
            offsets: FseTable::new(),
            match_lengths: FseTable::new(),
            literal_lengths: FseTable::new(),
            repeat: [1, 4, 8],
            content: Vec::new(),
        };
        if bytes.len() < 8 || le32(bytes, 0) != DICTIONARY_MAGIC {
            dictionary.content.extend_from_slice(bytes);
            return Ok(dictionary);
        }
        dictionary.id = le32(bytes, 4);
        dictionary.has_entropy = true;
        let mut scratch = FseTable::new();
        let mut at = 8;
        at += read_table(&mut dictionary.huffman, &bytes[at..], &mut scratch)?;
        at = read_fse(&mut dictionary.offsets, bytes, at, OFFSET_LOG, OFFSET_CODES)?;
        at = read_fse(&mut dictionary.match_lengths, bytes, at, MATCH_LENGTH_LOG, MATCH_LENGTH_CODES)?;
        at = read_fse(&mut dictionary.literal_lengths, bytes, at, LITERAL_LENGTH_LOG, LITERAL_LENGTH_CODES)?;
        if at + 12 > bytes.len() {
            return Err(Error::Truncated);
        }
        let content_length = bytes.len() - at - 12;
        let mut index = 0;
        while index < 3 {
            let offset = le32(bytes, at + index * 4) as usize;
            if offset == 0 || offset > content_length {
                return Err(Error::Corrupt);
            }
            dictionary.repeat[index] = offset;
            index += 1;
        }
        dictionary.content.extend_from_slice(&bytes[at + 12..]);
        Ok(dictionary)
    }
}
