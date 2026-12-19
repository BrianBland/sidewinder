pub fn bytes_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

pub fn bytes_less(left: &[u8], right: &[u8]) -> bool {
    let mut index: usize = 0;
    while index < left.len() && index < right.len() {
        if left[index] != right[index] {
            return left[index] < right[index];
        }
        index += 1;
    }
    left.len() < right.len()
}

pub fn copy_into(target: &mut [u8], source: &[u8]) {
    let mut index: usize = 0;
    while index < target.len() && index < source.len() {
        target[index] = source[index];
        index += 1;
    }
}

pub fn array16(source: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    copy_into(out.as_mut_slice(), source);
    out
}

pub fn array32(source: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    copy_into(out.as_mut_slice(), source);
    out
}

pub fn log_distance(left: &[u8; 32], right: &[u8; 32]) -> u16 {
    let mut index: usize = 0;
    while index < 32 {
        let difference = left[index] ^ right[index];
        if difference != 0 {
            let remaining_bytes = (31 - index) as u16;
            return remaining_bytes * 8 + 8 - (difference.leading_zeros() as u16);
        }
        index += 1;
    }
    0
}

pub fn xor_distance(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[index] = left[index] ^ right[index];
        index += 1;
    }
    out
}

pub fn closer(target: &[u8; 32], candidate: &[u8; 32], incumbent: &[u8; 32]) -> bool {
    let mut index: usize = 0;
    while index < 32 {
        let left = target[index] ^ candidate[index];
        let right = target[index] ^ incumbent[index];
        if left != right {
            return left < right;
        }
        index += 1;
    }
    false
}
