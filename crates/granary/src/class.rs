pub const LARGEST: usize = 1 << 15;
pub const CLASSES: usize = 40;
pub const LARGEST_LOT: usize = 1 << 26;
pub const LOTS: usize = 44;
pub const UNIT: usize = 16;

const LEAST_PIECE: usize = 1 << 14;
const LARGEST_PIECE: usize = 1 << 18;
const BATCH_BYTES: usize = 1 << 15;

#[inline(always)]
pub fn need(size: usize, align: usize) -> usize {
    if align <= UNIT { size } else { size.max(align).next_power_of_two() }
}

#[inline(always)]
pub const fn class_of(need: usize) -> usize {
    if need <= 4 * UNIT {
        return (need - 1) / UNIT;
    }
    let top = (need - 1).ilog2() as usize;
    4 * (top - 6) + ((need - 1) >> (top - 2))
}

pub const fn bytes_of(class: usize) -> usize {
    if class < 4 {
        return UNIT * (class + 1);
    }
    let doubling = class / 4 - 1;
    (64 << doubling) + ((class % 4 + 1) << (doubling + 4))
}

pub const fn piece_of(class: usize) -> usize {
    let piece = UNIT * bytes_of(class).next_power_of_two();
    if piece < LEAST_PIECE {
        LEAST_PIECE
    } else if piece > LARGEST_PIECE {
        LARGEST_PIECE
    } else {
        piece
    }
}

pub const fn batch_of(class: usize) -> u32 {
    let batch = BATCH_BYTES / bytes_of(class);
    if batch < 2 {
        2
    } else if batch > 256 {
        256
    } else {
        batch as u32
    }
}
