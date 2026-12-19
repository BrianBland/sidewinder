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

pub fn flz_compress_len(data: &[u8]) -> u32 {
    let total = data.len();
    let position_limit: usize = if total < TAIL_MARGIN { 0 } else { total - TAIL_MARGIN };
    let mut table = [0u32; HASH_TABLE_ENTRIES];
    let mut position: usize = 2;
    let mut anchor: usize = 0;
    let mut size: usize = 0;

    while position < position_limit {
        let mut candidate: usize;
        loop {
            let sequence = load24(data, position);
            let slot = hash24(sequence);
            candidate = table[slot] as usize;
            table[slot] = position as u32;
            let distance = position.wrapping_sub(candidate);
            if position >= position_limit {
                break;
            }
            position += 1;
            if distance < MAX_MATCH_DISTANCE && sequence == load24(data, candidate) {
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

        position = record_position(&mut table, data, position + matched);
        position = record_position(&mut table, data, position);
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

fn record_position(table: &mut [u32; HASH_TABLE_ENTRIES], data: &[u8], position: usize) -> usize {
    let slot = hash24(load24(data, position));
    table[slot] = position as u32;
    position + 1
}

fn hash24(sequence: u32) -> usize {
    let product = (sequence as u64) * HASH_MULTIPLIER;
    ((product >> 19) & 0x1fff) as usize
}

fn load24(data: &[u8], position: usize) -> u32 {
    (data[position] as u32) | ((data[position + 1] as u32) << 8) | ((data[position + 2] as u32) << 16)
}
