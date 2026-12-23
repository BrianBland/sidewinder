#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

const HASH_TABLE_ENTRIES: usize = 8192;
const MAX_MATCH_DISTANCE: usize = 8192;
const HASH_MULTIPLIER: u64 = 2654435769;
const TAIL_MARGIN: usize = 13;
const LITERAL_RUN_MAX: usize = 32;
const MATCH_SEGMENT_MAX: usize = 262;

trait Place: Copy {
    const START: Self;
    fn of(position: usize) -> Self;
    fn position(self) -> usize;
}

impl Place for u8 {
    const START: u8 = 0;

    fn of(position: usize) -> u8 {
        position as u8
    }

    fn position(self) -> usize {
        self as usize
    }
}

impl Place for u16 {
    const START: u16 = 0;

    fn of(position: usize) -> u16 {
        position as u16
    }

    fn position(self) -> usize {
        self as usize
    }
}

impl Place for u32 {
    const START: u32 = 0;

    fn of(position: usize) -> u32 {
        position as u32
    }

    fn position(self) -> usize {
        self as usize
    }
}

pub fn flz_compress_len(data: &[u8]) -> u32 {
    if data.len() <= 1 << 8 {
        return short_len::<u8, { 1 << 8 }>(data);
    }
    if data.len() <= 1 << 11 {
        return short_len::<u16, { 1 << 11 }>(data);
    }
    if data.len() <= 1 << 16 {
        return length_with::<u16>(data);
    }
    length_with::<u32>(data)
}

fn short_len<P: Place, const N: usize>(data: &[u8]) -> u32 {
    let mut words = [0u32; N];
    let mut slots = [0u16; N];
    for ((word, slot), bytes) in words.iter_mut().zip(slots.iter_mut()).zip(data.windows(3)) {
        *word = (bytes[0] as u32) | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16);
        *slot = (word.wrapping_mul(HASH_MULTIPLIER as u32) >> 19) as u16;
    }
    walk::<P>(data, |position| words[position & (N - 1)], |position| slots[position & (N - 1)] as usize)
}

fn length_with<P: Place>(data: &[u8]) -> u32 {
    walk::<P>(data, |position| load24(data, position), |position| hash24(load24(data, position)))
}

fn walk<P: Place>(data: &[u8], word: impl Fn(usize) -> u32, slot_of: impl Fn(usize) -> usize) -> u32 {
    let total = data.len();
    let position_limit: usize = if total < TAIL_MARGIN { 0 } else { total - TAIL_MARGIN };
    let mut table = [P::START; HASH_TABLE_ENTRIES];
    let mut position: usize = 2;
    let mut anchor: usize = 0;
    let mut size: usize = 0;

    while position < position_limit {
        let mut candidate: usize;
        loop {
            let slot = slot_of(position);
            candidate = table[slot].position();
            table[slot] = P::of(position);
            let distance = position.wrapping_sub(candidate);
            if position >= position_limit {
                break;
            }
            position += 1;
            if distance < MAX_MATCH_DISTANCE && word(position - 1) == word(candidate) {
                break;
            }
        }

        if position >= position_limit {
            break;
        }

        position -= 1;

        if position > anchor {
            size = literal_cost(position - anchor, size);
        }

        let matched = match_run(data, candidate + 3, position + 3, position_limit + 9);
        size = match_cost(matched, size);

        position += matched;
        for _ in 0..2 {
            table[slot_of(position)] = P::of(position);
            position += 1;
        }
        anchor = position;
    }

    literal_cost(total - anchor, size) as u32
}

fn literal_cost(run: usize, size: usize) -> usize {
    let full = size + (LITERAL_RUN_MAX + 1) * (run / LITERAL_RUN_MAX);
    let rest = run % LITERAL_RUN_MAX;
    if rest != 0 {
        full + rest + 1
    } else {
        full
    }
}

fn match_run(data: &[u8], earlier: usize, later: usize, end: usize) -> usize {
    let mut matched: usize = 0;
    let mut bound = end - later;
    while matched < bound {
        if data[earlier + matched] != data[later + matched] {
            bound = 0;
        }
        matched += 1;
    }
    matched
}

fn match_cost(matched: usize, size: usize) -> usize {
    let length = matched - 1;
    let full = size + 3 * (length / MATCH_SEGMENT_MAX);
    if length % MATCH_SEGMENT_MAX >= 6 {
        full + 3
    } else {
        full + 2
    }
}

fn hash24(sequence: u32) -> usize {
    let product = (sequence as u64) * HASH_MULTIPLIER;
    ((product >> 19) & 0x1fff) as usize
}

fn load24(data: &[u8], position: usize) -> u32 {
    (data[position] as u32) | ((data[position + 1] as u32) << 8) | ((data[position + 2] as u32) << 16)
}
