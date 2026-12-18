pub struct Exponent<'a> {
    pub input: &'a [u8],
    pub start: usize,
    pub end: usize,
    pub doublings: u64,
}

pub fn locate<'a>(input: &'a [u8], offset: u64, length: u64) -> Exponent<'a> {
    let total = input.len() as u64;
    if offset >= total {
        return Exponent { input, start: 0, end: 0, doublings: 0 };
    }
    let mut present = total - offset;
    if present > length {
        present = length;
    }
    let end = (offset + present) as usize;
    let mut start = offset as usize;
    while start < end && input[start] == 0 {
        start += 1;
    }
    let doublings = (length - present).saturating_mul(8);
    Exponent { input, start, end, doublings }
}

pub fn is_zero(exponent: &Exponent) -> bool {
    exponent.start == exponent.end
}

pub fn bit_length(exponent: &Exponent) -> usize {
    if exponent.start == exponent.end {
        return 0;
    }
    let top = exponent.input[exponent.start];
    (exponent.end - exponent.start - 1) * 8 + (8 - top.leading_zeros() as usize)
}

pub fn bit(exponent: &Exponent, index: usize) -> bool {
    let byte = exponent.input[exponent.end - 1 - index / 8];
    (byte >> ((index % 8) as u32)) & 1 == 1
}
