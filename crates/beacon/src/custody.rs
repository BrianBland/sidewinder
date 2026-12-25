use crate::hash::hash_bytes;
use crate::light::number;
use crate::types::COLUMNS;

pub const GROUPS: u64 = COLUMNS as u64;

fn contains(groups: &[u64], group: u64) -> bool {
    let mut index: usize = 0;
    while index < groups.len() {
        if groups[index] == group {
            return true;
        }
        index += 1;
    }
    false
}

fn sort(groups: &mut Vec<u64>) {
    let mut index: usize = 1;
    while index < groups.len() {
        let value = groups[index];
        let mut at = index;
        while at > 0 && groups[at - 1] > value {
            groups[at] = groups[at - 1];
            at -= 1;
        }
        groups[at] = value;
        index += 1;
    }
}

pub fn groups(node: &[u8; 32], count: u64) -> Vec<u64> {
    let mut found: Vec<u64> = Vec::new();
    let wanted = if count > GROUPS { GROUPS } else { count };
    if wanted == GROUPS {
        while (found.len() as u64) < GROUPS {
            found.push(found.len() as u64);
        }
        return found;
    }
    let mut counter = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        counter[index] = node[31 - index];
        index += 1;
    }
    while (found.len() as u64) < wanted {
        let group = number(&hash_bytes(counter.as_slice())[0..8]) % GROUPS;
        if !contains(found.as_slice(), group) {
            found.push(group);
        }
        index = 0;
        while index < 32 {
            counter[index] = counter[index].wrapping_add(1);
            if counter[index] != 0 {
                break;
            }
            index += 1;
        }
    }
    sort(&mut found);
    found
}

pub fn columns_of_group(group: u64) -> Vec<u64> {
    let mut out: Vec<u64> = Vec::new();
    let each = COLUMNS as u64 / GROUPS;
    let mut index: u64 = 0;
    while index < each {
        out.push(GROUPS * index + group);
        index += 1;
    }
    out
}
