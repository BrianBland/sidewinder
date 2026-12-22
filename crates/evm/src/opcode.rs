use crate::types::Fork;
use crate::types::Spec;

#[derive(Clone, Copy)]
pub struct OpInfo {
    pub gas: u16,
    pub pops: u8,
    pub pushes: u8,
    pub valid: bool,
}

fn set(table: &mut [OpInfo; 256], op: usize, gas: u16, pops: u8, pushes: u8) {
    table[op] = OpInfo { gas, pops, pushes, valid: true };
}

pub fn build_table(spec: &Spec) -> [OpInfo; 256] {
    let mut table = [OpInfo { gas: 0, pops: 0, pushes: 0, valid: false }; 256];
    let cancun = spec.fork != Fork::Merge && spec.fork != Fork::Shanghai;
    set(&mut table, 0x00, 0, 0, 0);
    set(&mut table, 0x01, 3, 2, 1);
    set(&mut table, 0x02, 5, 2, 1);
    set(&mut table, 0x03, 3, 2, 1);
    set(&mut table, 0x04, 5, 2, 1);
    set(&mut table, 0x05, 5, 2, 1);
    set(&mut table, 0x06, 5, 2, 1);
    set(&mut table, 0x07, 5, 2, 1);
    set(&mut table, 0x08, 8, 3, 1);
    set(&mut table, 0x09, 8, 3, 1);
    set(&mut table, 0x0a, 10, 2, 1);
    set(&mut table, 0x0b, 5, 2, 1);
    set(&mut table, 0x10, 3, 2, 1);
    set(&mut table, 0x11, 3, 2, 1);
    set(&mut table, 0x12, 3, 2, 1);
    set(&mut table, 0x13, 3, 2, 1);
    set(&mut table, 0x14, 3, 2, 1);
    set(&mut table, 0x15, 3, 1, 1);
    set(&mut table, 0x16, 3, 2, 1);
    set(&mut table, 0x17, 3, 2, 1);
    set(&mut table, 0x18, 3, 2, 1);
    set(&mut table, 0x19, 3, 1, 1);
    set(&mut table, 0x1a, 3, 2, 1);
    set(&mut table, 0x1b, 3, 2, 1);
    set(&mut table, 0x1c, 3, 2, 1);
    set(&mut table, 0x1d, 3, 2, 1);
    if spec.eip7939_clz {
        set(&mut table, 0x1e, 5, 1, 1);
    }
    set(&mut table, 0x20, 30, 2, 1);
    set(&mut table, 0x30, 2, 0, 1);
    set(&mut table, 0x31, 0, 1, 1);
    set(&mut table, 0x32, 2, 0, 1);
    set(&mut table, 0x33, 2, 0, 1);
    set(&mut table, 0x34, 2, 0, 1);
    set(&mut table, 0x35, 3, 1, 1);
    set(&mut table, 0x36, 2, 0, 1);
    set(&mut table, 0x37, 3, 3, 0);
    set(&mut table, 0x38, 2, 0, 1);
    set(&mut table, 0x39, 3, 3, 0);
    set(&mut table, 0x3a, 2, 0, 1);
    set(&mut table, 0x3b, 0, 1, 1);
    set(&mut table, 0x3c, 0, 4, 0);
    set(&mut table, 0x3d, 2, 0, 1);
    set(&mut table, 0x3e, 3, 3, 0);
    set(&mut table, 0x3f, 0, 1, 1);
    set(&mut table, 0x40, 20, 1, 1);
    set(&mut table, 0x41, 2, 0, 1);
    set(&mut table, 0x42, 2, 0, 1);
    set(&mut table, 0x43, 2, 0, 1);
    set(&mut table, 0x44, 2, 0, 1);
    set(&mut table, 0x45, 2, 0, 1);
    set(&mut table, 0x46, 2, 0, 1);
    set(&mut table, 0x47, 5, 0, 1);
    set(&mut table, 0x48, 2, 0, 1);
    if cancun {
        set(&mut table, 0x49, 3, 1, 1);
        set(&mut table, 0x4a, 2, 0, 1);
    }
    set(&mut table, 0x50, 2, 1, 0);
    set(&mut table, 0x51, 3, 1, 1);
    set(&mut table, 0x52, 3, 2, 0);
    set(&mut table, 0x53, 3, 2, 0);
    set(&mut table, 0x54, 0, 1, 1);
    set(&mut table, 0x55, 0, 2, 0);
    set(&mut table, 0x56, 8, 1, 0);
    set(&mut table, 0x57, 10, 2, 0);
    set(&mut table, 0x58, 2, 0, 1);
    set(&mut table, 0x59, 2, 0, 1);
    set(&mut table, 0x5a, 2, 0, 1);
    set(&mut table, 0x5b, 1, 0, 0);
    if cancun {
        set(&mut table, 0x5c, 100, 1, 1);
        set(&mut table, 0x5d, 100, 2, 0);
        set(&mut table, 0x5e, 3, 3, 0);
    }
    if spec.fork != Fork::Merge {
        set(&mut table, 0x5f, 2, 0, 1);
    }
    let mut index: usize = 0;
    while index < 32 {
        set(&mut table, 0x60 + index, 3, 0, 1);
        index += 1;
    }
    index = 0;
    while index < 16 {
        set(&mut table, 0x80 + index, 3, (index as u8) + 1, (index as u8) + 2);
        set(&mut table, 0x90 + index, 3, (index as u8) + 2, (index as u8) + 2);
        index += 1;
    }
    index = 0;
    while index < 5 {
        set(&mut table, 0xa0 + index, 375 + 375 * (index as u16), (index as u8) + 2, 0);
        index += 1;
    }
    set(&mut table, 0xf0, 32000, 3, 1);
    set(&mut table, 0xf1, 0, 7, 1);
    set(&mut table, 0xf2, 0, 7, 1);
    set(&mut table, 0xf3, 0, 2, 0);
    set(&mut table, 0xf4, 0, 6, 1);
    set(&mut table, 0xf5, 32000, 4, 1);
    set(&mut table, 0xfa, 0, 6, 1);
    set(&mut table, 0xfd, 0, 2, 0);
    set(&mut table, 0xff, 5000, 1, 0);
    table
}
