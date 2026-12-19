use core::cmp::Ordering;

pub const MAX_NIBBLES: usize = 64;

#[derive(Clone, Copy)]
pub struct Nibbles {
    len: u8,
    nibbles: [u8; MAX_NIBBLES],
}

impl Nibbles {
    pub fn new() -> Nibbles {
        Nibbles { len: 0, nibbles: [0u8; MAX_NIBBLES] }
    }

    pub fn from_key(key: &[u8]) -> Option<Nibbles> {
        if key.len() * 2 > MAX_NIBBLES {
            return None;
        }
        let mut out = Nibbles::new();
        let mut i: usize = 0;
        while i < key.len() {
            out.nibbles[2 * i] = key[i] >> 4;
            out.nibbles[2 * i + 1] = key[i] & 15;
            i += 1;
        }
        out.len = (key.len() * 2) as u8;
        Some(out)
    }

    pub fn from_nibbles(path: &[u8]) -> Option<Nibbles> {
        if path.len() > MAX_NIBBLES {
            return None;
        }
        let mut out = Nibbles::new();
        let mut i: usize = 0;
        while i < path.len() {
            if path[i] > 15 {
                return None;
            }
            out.nibbles[i] = path[i];
            i += 1;
        }
        out.len = path.len() as u8;
        Some(out)
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.nibbles[..self.len as usize]
    }

    pub fn at(&self, index: usize) -> u8 {
        self.as_slice()[index]
    }

    pub fn push(&mut self, nibble: u8) -> bool {
        let len = self.len as usize;
        if len == MAX_NIBBLES || nibble > 15 {
            return false;
        }
        self.nibbles[len] = nibble;
        self.len += 1;
        true
    }

    pub fn extend(&mut self, path: &[u8]) -> bool {
        let len = self.len as usize;
        if path.len() > MAX_NIBBLES - len {
            return false;
        }
        let mut i: usize = 0;
        while i < path.len() {
            self.nibbles[len + i] = path[i] & 15;
            i += 1;
        }
        self.len = (len + path.len()) as u8;
        true
    }
}

pub fn joined(head: &[u8], tail: &[u8]) -> Nibbles {
    let mut out = Nibbles::new();
    out.extend(head);
    out.extend(tail);
    out
}

pub fn common_prefix_len(left: &[u8], right: &[u8]) -> usize {
    let limit = if left.len() < right.len() { left.len() } else { right.len() };
    let mut i: usize = 0;
    while i < limit && left[i] == right[i] {
        i += 1;
    }
    i
}

pub fn starts_with(path: &[u8], prefix: &[u8]) -> bool {
    prefix.len() <= path.len() && common_prefix_len(path, prefix) == prefix.len()
}

pub fn same_path(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && common_prefix_len(left, right) == left.len()
}

pub fn compare_paths(left: &[u8], right: &[u8]) -> Ordering {
    let shared = common_prefix_len(left, right);
    if shared < left.len() && shared < right.len() {
        if left[shared] < right[shared] {
            return Ordering::Less;
        }
        return Ordering::Greater;
    }
    if left.len() < right.len() {
        return Ordering::Less;
    }
    if left.len() > right.len() {
        return Ordering::Greater;
    }
    Ordering::Equal
}

pub fn hex_prefix_len(nibble_count: usize) -> usize {
    nibble_count / 2 + 1
}

pub fn hex_prefix_encode(out: &mut Vec<u8>, path: &[u8], leaf: bool) {
    let flag: u8 = if leaf { 0x20 } else { 0x00 };
    let mut i: usize = 0;
    if path.len() % 2 == 1 {
        out.push(flag | 0x10 | (path[0] & 15));
        i = 1;
    } else {
        out.push(flag);
    }
    while i < path.len() {
        out.push(((path[i] & 15) << 4) | (path[i + 1] & 15));
        i += 2;
    }
}

pub fn hex_prefix_decode(encoded: &[u8]) -> Option<(Nibbles, bool)> {
    if encoded.len() == 0 {
        return None;
    }
    let flag = encoded[0] >> 4;
    if flag > 3 {
        return None;
    }
    let odd = flag & 1 == 1;
    let leaf = flag & 2 == 2;
    let count = (encoded.len() - 1) * 2 + (if odd { 1 } else { 0 });
    if count > MAX_NIBBLES {
        return None;
    }
    let mut out = Nibbles::new();
    if odd {
        out.push(encoded[0] & 15);
    } else if encoded[0] & 15 != 0 {
        return None;
    }
    let mut i: usize = 1;
    while i < encoded.len() {
        out.push(encoded[i] >> 4);
        out.push(encoded[i] & 15);
        i += 1;
    }
    Some((out, leaf))
}
