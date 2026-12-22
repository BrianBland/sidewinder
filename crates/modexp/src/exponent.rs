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

pub fn value_up_to(exponent: &Exponent, limit: u64) -> u64 {
    if exponent.doublings > 63 {
        return if is_zero(exponent) { 0 } else { limit };
    }
    let mut value = 0u64;
    let mut index = exponent.start;
    while index < exponent.end {
        if value >= limit {
            return limit;
        }
        value = value.saturating_mul(256).saturating_add(exponent.input[index] as u64);
        index += 1;
    }
    value = value.saturating_mul(1u64 << (exponent.doublings as u32));
    if value > limit { limit } else { value }
}

pub fn low_word(exponent: &Exponent) -> u64 {
    let mut word = 0u64;
    let mut index = exponent.start;
    if exponent.end - exponent.start > 8 {
        index = exponent.end - 8;
    }
    while index < exponent.end {
        word = (word << 8) | exponent.input[index] as u64;
        index += 1;
    }
    word
}

fn digits(exponent: &Exponent, low: usize, width: usize) -> usize {
    let mut place = (low + width - 1) / 8 + 1;
    let first = low / 8;
    let mut gathered = 0usize;
    while place > first {
        place -= 1;
        gathered = (gathered << 8) | exponent.input[exponent.end - 1 - place] as usize;
    }
    (gathered >> ((low % 8) as u32)) & ((1usize << (width as u32)) - 1)
}

pub struct Turn {
    pub squarings: usize,
    pub digit: usize,
    pub left: usize,
}

pub fn turn(exponent: &Exponent, remaining: usize, width: usize) -> Turn {
    let take = if remaining < width { remaining } else { width };
    let digit = digits(exponent, remaining - take, take);
    if digit >> ((take - 1) as u32) == 0 {
        return Turn { squarings: 1, digit: 0, left: remaining - 1 };
    }
    let spare = digit.trailing_zeros() as usize;
    let squarings = take - spare;
    Turn { squarings, digit: digit >> (spare as u32), left: remaining - squarings }
}

pub fn window_width(exponent: &Exponent, bits: usize) -> usize {
    if bits <= 64 {
        let mut ones = 0;
        let mut index = exponent.start;
        while index < exponent.end {
            ones += exponent.input[index].count_ones();
            index += 1;
        }
        if ones <= 4 {
            return 1;
        }
    }
    if bits <= 8 {
        1
    } else if bits <= 24 {
        2
    } else if bits <= 80 {
        3
    } else if bits <= 240 {
        4
    } else if bits <= 672 {
        5
    } else {
        6
    }
}
