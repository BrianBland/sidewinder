use std::sync::atomic::AtomicU64;
use u256::U256;

use crate::analysis::Analysis;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Touch {
    Op,
    Block,
    Miss,
    BadJump,
    Broke,
}

pub struct Script<'a> {
    pub handle: &'a AtomicU64,
    pub code: &'a [u8],
    pub source: &'a [u8],
    pub len: usize,
    pub blocks: &'a Analysis,
    pub clz: bool,
    pub amsterdam: bool,
}

pub struct Flight<'a> {
    pub handle: u32,
    pub cell: u32,
    pub sp: usize,
    pub stack: &'a mut [U256; 1024],
}

pub struct Landing {
    pub touch: Touch,
    pub pc: usize,
    pub sp: usize,
    pub gas: u64,
    pub next: u32,
}
