use u256::U256;

use crate::gas::Reserve;
use crate::journal::Journal;
use crate::types::{Address, Database, ExitStatus, HaltReason};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameKind {
    Call,
    CallCode,
    DelegateCall,
    StaticCall,
    Create,
    Create2,
    SelfDestruct,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Metering {
    OutOfGas,
    Overflow,
    WriteProtection,
    Sentry,
    InitcodeSize { size: u64, limit: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Halt(HaltReason),
    StackUnderflow { held: usize, needed: usize },
    StackOverflow { held: usize, limit: usize },
    OutOfGas,
    Metering(Metering),
    GasOverflow,
    InvalidJump,
    WriteProtection,
    ReturnDataOutOfBounds,
    Undefined { op: u8, operand: Option<u8> },
    CallDepth,
    InsufficientBalance,
    NonceOverflow,
    Collision,
    CodeSize { size: u64, limit: u64 },
    CodePrefix,
    CodeDeposit,
    Precompile,
}

pub struct Entered<'a> {
    pub kind: FrameKind,
    pub depth: usize,
    pub from: Address,
    pub to: Address,
    pub input: &'a [u8],
    pub value: U256,
    pub gas: u64,
    pub state_gas: u64,
    pub native: bool,
    pub logs: usize,
}

pub struct Left<'a> {
    pub depth: usize,
    pub output: &'a [u8],
    pub gas: u64,
    pub reserve: Reserve,
    pub status: ExitStatus,
    pub fault: Option<Fault>,
    pub may_end_itself: bool,
}

pub struct Sight<'a> {
    pub pops: usize,
    pub pc: usize,
    pub op: u8,
    pub gas: u64,
    pub state_gas: u64,
    pub depth: usize,
    pub refund: i64,
    pub address: &'a Address,
    pub account: usize,
    pub stack: &'a [U256],
    pub memory: &'a [u8],
    pub return_data: &'a [u8],
    pub code: &'a [u8],
}

pub struct Stepped {
    pub cost: u64,
    pub state_cost: i64,
    pub fault: Option<Fault>,
}

pub trait Watch {
    const FRAMES: bool;
    const STEPS: bool;

    fn enter<D: Database>(&mut self, _journal: &mut Journal<D>, _entered: &Entered) {}

    fn leave<D: Database>(&mut self, _journal: &mut Journal<D>, _left: &Left) {}

    fn step<D: Database>(&mut self, _journal: &mut Journal<D>, _sight: &Sight) -> bool {
        true
    }

    fn stepped<D: Database>(&mut self, _journal: &mut Journal<D>, _stepped: &Stepped) {}

    fn unfounded(&mut self, _address: &Address) {}

    fn granted(&mut self, _refund: i64) {}

    fn settled(&mut self, _left: u64, _refund: i64) {}
}

pub struct Unwatched;

impl Watch for Unwatched {
    const FRAMES: bool = false;
    const STEPS: bool = false;
}
