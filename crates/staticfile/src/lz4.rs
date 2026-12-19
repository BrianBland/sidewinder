use crate::Error;

fn extended(input: &[u8], at: &mut usize, nibble: usize) -> Result<usize, Error> {
    let mut length = nibble;
    if nibble != 15 {
        return Ok(length);
    }
    loop {
        if *at >= input.len() {
            return Err(Error::Lz4);
        }
        let byte = input[*at] as usize;
        *at += 1;
        length += byte;
        if byte != 255 {
            return Ok(length);
        }
        if length > (1 << 30) {
            return Err(Error::Lz4);
        }
    }
}

pub fn decompress_block(input: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    let start = out.len();
    let mut at = 0;
    loop {
        if at >= input.len() {
            return Err(Error::Lz4);
        }
        let token = input[at] as usize;
        at += 1;
        let literal_length = extended(input, &mut at, token >> 4)?;
        if literal_length > input.len() - at {
            return Err(Error::Lz4);
        }
        if out.len() - start + literal_length > limit {
            return Err(Error::RowTooLarge);
        }
        out.extend_from_slice(&input[at..at + literal_length]);
        at += literal_length;
        if at == input.len() {
            return Ok(());
        }
        if at + 2 > input.len() {
            return Err(Error::Lz4);
        }
        let offset = input[at] as usize | (input[at + 1] as usize) << 8;
        at += 2;
        let match_length = extended(input, &mut at, token & 15)? + 4;
        if offset == 0 || offset > out.len() - start {
            return Err(Error::Lz4);
        }
        if out.len() - start + match_length > limit {
            return Err(Error::RowTooLarge);
        }
        let from = out.len() - offset;
        if offset >= match_length {
            out.extend_from_within(from..from + match_length);
        } else {
            let mut copied = 0;
            while copied < match_length {
                let byte = out[from + copied];
                out.push(byte);
                copied += 1;
            }
        }
    }
}
