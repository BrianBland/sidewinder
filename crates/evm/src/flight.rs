use std::sync::atomic::{AtomicU16, AtomicU64};
use u256::U256;

use crate::analysis::Analysis;
use crate::host::Frame;
use crate::types::Env;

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

pub const ARGUMENT_COUNT: usize = 6;
pub const SPILL_COUNT: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Gate {
    pub cells: *const AtomicU64,
    pub heat: *const AtomicU16,
    pub miss: u64,
    pub hop: u64,
    pub limit: u64,
    pub run: u64,
    pub helpers: *const (),
}

impl Default for Gate {
    fn default() -> Gate {
        Gate { cells: core::ptr::null(), heat: core::ptr::null(), miss: 0, hop: 0, limit: 0, run: 0, helpers: core::ptr::null() }
    }
}

#[repr(C)]
pub struct Context<S = ()> {
    pub stack_top: u64,
    pub stack_start: u64,
    pub gas: u64,
    pub memory: u64,
    pub memory_limit: u64,
    pub memory_len: u64,
    pub input: u64,
    pub input_limit: u64,
    pub input_len: u64,
    pub return_len: u64,
    pub frame: *const Frame,
    pub env: *const Env,
    pub desk: *mut core::ffi::c_void,
    pub helpers: *const (),
    pub env_reads: u64,
    pub exit_pc: u64,
    pub exit_next: u64,
    pub exit_kind: u64,
    pub arguments: [U256; ARGUMENT_COUNT],
    pub result: U256,
    pub spills: [u64; SPILL_COUNT],
    pub landings: [u64; 5],
    pub first: u64,
    pub gate: Gate,
    pub serve: S,
}

impl<S> Context<S> {
    #[inline(always)]
    pub fn look(&mut self, memory: &mut Vec<u8>, frame: &Frame) {
        let whole = memory.as_mut_ptr() as u64;
        let len = memory.len().wrapping_sub(frame.memory_base) as u64;
        self.memory = whole.wrapping_add(frame.memory_base as u64);
        self.memory_limit = len.saturating_sub(31);
        self.memory_len = len;
        self.input = whole.wrapping_add(frame.input_offset as u64);
    }
}
