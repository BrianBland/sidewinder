pub const OFFSET_BYTES: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Truncated,
    OffsetIntoFixedPart,
    OffsetSkipsBytes,
    OffsetsDecreasing,
    OffsetOutOfBounds,
    ListOffsetsMisaligned,
    TooManyItems,
    LengthNotMultipleOfItem,
    TooLong,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Span {
    pub offset: usize,
    pub len: usize,
}

impl Span {
    pub fn end(&self) -> usize {
        self.offset + self.len
    }

    pub fn of<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        &input[self.offset..self.offset + self.len]
    }
}

fn in_bounds(input: &[u8], at: usize, len: usize) -> bool {
    at <= input.len() && len <= input.len() - at
}

pub fn slice<'a>(input: &'a [u8], at: usize, len: usize) -> Result<&'a [u8], Error> {
    if !in_bounds(input, at, len) {
        return Err(Error::Truncated);
    }
    Ok(&input[at..at + len])
}

pub fn fixed<const N: usize>(input: &[u8], at: usize) -> Result<[u8; N], Error> {
    if !in_bounds(input, at, N) {
        return Err(Error::Truncated);
    }
    let mut out = [0u8; N];
    let mut index: usize = 0;
    while index < N {
        out[index] = input[at + index];
        index += 1;
    }
    Ok(out)
}

pub fn uint64(input: &[u8], at: usize) -> Result<u64, Error> {
    let bytes: [u8; 8] = fixed(input, at)?;
    Ok(u64::from_le_bytes(bytes))
}

pub fn offset(input: &[u8], at: usize) -> Result<usize, Error> {
    let bytes: [u8; 4] = fixed(input, at)?;
    Ok(u32::from_le_bytes(bytes) as usize)
}

pub fn uint256_be(input: &[u8], at: usize) -> Result<[u8; 32], Error> {
    if !in_bounds(input, at, 32) {
        return Err(Error::Truncated);
    }
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[31 - index] = input[at + index];
        index += 1;
    }
    Ok(out)
}

pub fn variable_parts<const N: usize>(
    input_len: usize,
    fixed_len: usize,
    offsets: &[usize; N],
) -> Result<[Span; N], Error> {
    let mut parts = [Span { offset: fixed_len, len: 0 }; N];
    if N == 0 {
        if input_len != fixed_len {
            return Err(Error::OffsetSkipsBytes);
        }
        return Ok(parts);
    }
    if input_len < fixed_len {
        return Err(Error::Truncated);
    }
    let mut index: usize = 0;
    let mut previous = fixed_len;
    while index < N {
        let start = offsets[index];
        if start < fixed_len {
            return Err(Error::OffsetIntoFixedPart);
        }
        if index == 0 && start != fixed_len {
            return Err(Error::OffsetSkipsBytes);
        }
        if start > input_len {
            return Err(Error::OffsetOutOfBounds);
        }
        if start < previous {
            return Err(Error::OffsetsDecreasing);
        }
        if index > 0 {
            parts[index - 1].len = start - previous;
        }
        parts[index].offset = start;
        previous = start;
        index += 1;
    }
    parts[N - 1].len = input_len - previous;
    Ok(parts)
}

pub fn fixed_item_count(byte_len: usize, item_len: usize, max_items: usize) -> Result<usize, Error> {
    if item_len == 0 || byte_len % item_len != 0 {
        return Err(Error::LengthNotMultipleOfItem);
    }
    let count = byte_len / item_len;
    if count > max_items {
        return Err(Error::TooManyItems);
    }
    Ok(count)
}

#[derive(Clone, Copy)]
pub struct VariableList<'a> {
    input: &'a [u8],
    count: usize,
}

fn offset_unchecked(input: &[u8], at: usize) -> usize {
    u32::from_le_bytes([input[at], input[at + 1], input[at + 2], input[at + 3]]) as usize
}

impl<'a> VariableList<'a> {
    pub fn decode(input: &'a [u8], max_items: usize) -> Result<VariableList<'a>, Error> {
        if input.is_empty() {
            return Ok(VariableList { input, count: 0 });
        }
        let first = offset(input, 0)?;
        if first > input.len() {
            return Err(Error::OffsetOutOfBounds);
        }
        if first % OFFSET_BYTES != 0 || first < OFFSET_BYTES {
            return Err(Error::ListOffsetsMisaligned);
        }
        let count = first / OFFSET_BYTES;
        if count > max_items {
            return Err(Error::TooManyItems);
        }
        let mut previous = first;
        let mut index: usize = 1;
        while index < count {
            let next = offset_unchecked(input, index * OFFSET_BYTES);
            if next < first {
                return Err(Error::OffsetIntoFixedPart);
            }
            if next > input.len() {
                return Err(Error::OffsetOutOfBounds);
            }
            if next < previous {
                return Err(Error::OffsetsDecreasing);
            }
            previous = next;
            index += 1;
        }
        Ok(VariableList { input, count })
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.input
    }

    pub fn span(&self, index: usize) -> Option<Span> {
        if index >= self.count {
            return None;
        }
        let start = offset_unchecked(self.input, index * OFFSET_BYTES);
        let end = if index + 1 == self.count {
            self.input.len()
        } else {
            offset_unchecked(self.input, (index + 1) * OFFSET_BYTES)
        };
        Some(Span { offset: start, len: end - start })
    }

    pub fn get(&self, index: usize) -> Option<&'a [u8]> {
        match self.span(index) {
            Some(span) => Some(&self.input[span.offset..span.offset + span.len]),
            None => None,
        }
    }

    pub fn collect(&self, out: &mut Vec<&'a [u8]>) {
        let mut index: usize = 0;
        while index < self.count {
            match self.get(index) {
                Some(item) => out.push(item),
                None => {}
            }
            index += 1;
        }
    }
}
