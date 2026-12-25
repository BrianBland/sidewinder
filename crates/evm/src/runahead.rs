use keyed::{HashMap, HashSet, Keyed};
use std::rc::Rc;
use u256::U256;

use crate::amsterdam::{is_outer, moves_of, plain_of, OPERAND};
use crate::analysis::{GAS_MASK, GROWTH_SHIFT, HEIGHT_MASK, JUMPDEST_FLAG, REQUIRED_SHIFT};
use crate::branch::{guess, observe, Guess};
use crate::errand::{Aside, Errand};
use crate::gas::{
    ACCOUNT_WRITE, CALL_VALUE, CODE_COPY, CODE_DEPOSIT_BYTE, COLD_ACCOUNT, COLD_ACCOUNT_ACCESS, COLD_SLOAD, CREATE_ACCESS, KECCAK_WORD,
    NEW_ACCOUNT, SLOT_WRITE, SSTORE_RESET, SSTORE_SENTRY, SSTORE_SET, VALUE_CALL, WARM_ACCESS, amsterdam_sstore, call_cap, call_gas,
    copy_cost, create_cost, exp_cost, keccak_cost, log_cost, sstore_cost, word_count,
};
use crate::host::{copy_padded, copy_padded_within, CallKind, Frame, Surveyed, CALL_DEPTH_LIMIT, STACK_LIMIT};
use step::code::{push_small, push_wide};
use step::memory::{calldata_word, memory_region, memory_word};
use crate::journal::{Checkpoint, Journal, Past, SstoreState, Undone};
use crate::machine::{create2_address, create_address};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileResult, PrecompileSet, PrecompileStatus};
use crate::shade::Shade;
use crate::types::{
    address_to_word, word_to_address, AccountInfo, Address, Bytecode, Database, Env, Glimpse, Spec, Vision, VisionEnd,
    B256, KECCAK_EMPTY,
};

const MEMORY_WORD: u64 = 3;
const WORK_LIMIT: u32 = 20_000;
const POLL_WORK: u32 = 32;
const OP_CEILING: usize = 2048;
const GLIMPSE_WORK: u32 = 8;
const UNDO_WORK: usize = 8;
const PRECOMPILE_CEILING: u64 = 6000;
const START_CEILING: usize = 256 << 10;
const MEMORY_CEILING: usize = 4 << 20;
const REPEAT_LIMIT: u32 = 64;
const UNKNOWN_RETURN: usize = 32;
const UNKNOWN_CODE: U256 = U256([64, 0, 0, 0]);
const STACK_MASK: usize = 1023;
const SURVEY_WORK: u32 = 20_000;
const SURVEY_ERRANDS: usize = 32;
const ERRAND_INPUT: usize = 64 << 10;
const TRIES: u32 = 8;
const SURVEY_REST: u8 = 5;

type Place = (Address, [u64; 4]);

#[derive(Clone, Copy)]
struct Cell {
    present: U256,
    original: U256,
    unknown: bool,
    pending: bool,
    warm: bool,
    dirty: bool,
}

#[derive(Clone)]
struct Figure {
    pending: bool,
    balance: U256,
    balance_unknown: bool,
    moved: bool,
    nonce: u64,
    code_hash: B256,
    code: Option<Rc<Bytecode>>,
    warm: bool,
    fresh: bool,
}

enum Trace {
    Cell { place: Place, previous: Cell },
    Figure { address: Address, previous: Figure },
    Transient { place: Place, previous: (U256, bool) },
}

#[derive(Clone, Copy)]
enum Rewind {
    Trace(usize),
    Real(Checkpoint),
}

struct Level {
    code: Rc<Bytecode>,
    pc: usize,
    gas: u64,
    sp: usize,
    stack_base: usize,
    memory_base: usize,
    address: Address,
    caller: Address,
    value: U256,
    value_unknown: bool,
    input_offset: usize,
    input_len: usize,
    is_static: bool,
    is_create: bool,
    depth: usize,
    rewind: Rewind,
    return_offset: usize,
    return_len: usize,
    entered: bool,
    predicted: bool,
    loose: bool,
    repeats: HashMap<usize, u32>,
    serial: u32,
}

struct Returned {
    bytes: Vec<u8>,
    shade: Shade,
    loose: bool,
}

struct World {
    cells: HashMap<Place, Cell>,
    figures: HashMap<Address, Figure>,
    transient: HashMap<Place, (U256, bool)>,
    trace: Vec<Trace>,
}

pub struct Ghost {
    stack: Vec<U256>,
    marks: Vec<bool>,
    memory: Vec<u8>,
    shade: Shade,
    returned: Returned,
    levels: Vec<Level>,
    world: World,
    sent: HashSet<u64>,
    marks_of: Keyed,
}

pub struct Backdrop<'a> {
    pub parents: &'a [Frame],
    pub below: &'a [U256],
    pub ghost: &'a mut Ghost,
    pub stalled: bool,
}

pub struct Stall<'a> {
    pub frame: &'a Frame,
    pub pc: usize,
    pub sp: usize,
    pub gas: u64,
    pub stack: &'a [U256; 1024],
    pub memory: &'a [u8],
    pub return_data: &'a [u8],
}

pub struct Rules<'a, P, N> {
    pub env: &'a Env,
    pub spec: &'a Spec,
    pub table: &'a [OpInfo; 256],
    pub precompiles: &'a P,
    pub natives: &'a N,
}

struct Scene<'a, D> {
    db: &'a mut D,
    past: Past<'a>,
    world: &'a mut World,
    work: u32,
    due: u32,
    most: u32,
    surveying: bool,
    hunches: &'a mut Hunches,
}

#[derive(Default)]
struct Hunches {
    trail: Vec<Hunch>,
    flipped: Vec<Hunch>,
    opened: u32,
    wary: bool,
}

#[derive(Clone, Copy)]
struct Hunch {
    code: u64,
    pc: usize,
    usual: bool,
    level: u32,
}

impl Hunches {
    fn begin(&mut self, wary: bool) {
        self.trail.clear();
        self.opened = 0;
        self.wary = wary;
        if !wary {
            self.flipped.clear();
        }
    }

    fn open(&mut self) -> u32 {
        self.opened += 1;
        self.opened
    }

    fn settle(&mut self, level: u32, code: u64, pc: usize, usual: bool) -> bool {
        if self.flipped.iter().any(|hunch| hunch.code == code && hunch.pc == pc) {
            return !usual;
        }
        self.trail.push(Hunch { code, pc, usual, level });
        usual
    }

    fn regret(&mut self, level: u32) -> bool {
        let last = self.trail.iter().rev().find(|hunch| hunch.level == level);
        if let (true, Some(last)) = (self.wary, last) {
            self.flipped.push(*last);
            return true;
        }
        false
    }

    fn learn(&mut self) {
        for hunch in self.flipped.drain(..) {
            observe(hunch.code, hunch.pc, !hunch.usual);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Survey {
    Cut,
    Ended,
    Failed,
    Regretted,
}

struct Dial {
    kind: CallKind,
    gas_limit: u64,
    target: Address,
    code: Option<Rc<Bytecode>>,
    value: U256,
    value_unknown: bool,
    input_offset: usize,
    input_len: usize,
    return_offset: usize,
    return_len: usize,
}

struct Sprout {
    gas_limit: u64,
    value: U256,
    value_unknown: bool,
    offset: usize,
    len: usize,
    salt: Option<U256>,
}

enum Turn {
    Stopped,
    Stop,
    Return { offset: usize, len: usize },
    Revert { offset: usize, len: usize },
    Fail,
    Lost,
    Call(Dial),
    Create(Sprout),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Close {
    Good,
    Reverted,
    Failed,
}

struct Landing {
    close: Close,
    doubtful: bool,
    gas: u64,
    created: Option<Address>,
    created_unknown: bool,
    code: Option<Rc<Bytecode>>,
}

impl World {
    fn clear(&mut self) {
        self.cells.clear();
        self.figures.clear();
        self.transient.clear();
        self.trace.clear();
    }
}

impl Returned {
    fn clear(&mut self) {
        self.bytes.clear();
        self.shade.clear();
        self.loose = false;
    }

    fn blur(&mut self, len: usize) {
        self.clear();
        let size = if len == 0 { UNKNOWN_RETURN } else { len };
        self.bytes.resize(size, 0u8);
        self.shade.set(0, size, true);
        self.loose = true;
    }

    fn expect(&mut self, len: usize) {
        self.blur(len);
        self.loose = false;
        if self.bytes.len() >= UNKNOWN_RETURN {
            self.bytes[UNKNOWN_RETURN - 1] = 1;
        }
    }
}

impl Ghost {
    pub fn new() -> Ghost {
        Ghost {
            stack: Vec::new(),
            marks: Vec::new(),
            memory: Vec::new(),
            shade: Shade::new(),
            returned: Returned { bytes: Vec::new(), shade: Shade::new(), loose: false },
            levels: Vec::new(),
            world: World {
                cells: HashMap::default(),
                figures: HashMap::default(),
                transient: HashMap::default(),
                trace: Vec::new(),
            },
            sent: HashSet::default(),
            marks_of: Keyed::default(),
        }
    }

    pub(crate) fn renew(&mut self) {
        if !self.sent.is_empty() {
            self.sent.clear();
        }
    }

    fn fit(&mut self, base: usize) {
        if self.stack.len() < base + STACK_LIMIT {
            self.stack.resize(base + STACK_LIMIT, U256::ZERO);
            self.marks.resize(base + STACK_LIMIT, false);
        }
    }

    fn adopt_stack(&mut self, base: usize, words: &[U256]) {
        self.fit(base);
        self.stack[base..base + words.len()].copy_from_slice(words);
        self.marks[base..base + words.len()].fill(false);
    }

    fn push(&mut self, level: &mut Level, value: U256, unknown: bool) {
        let at = level.stack_base + (level.sp & STACK_MASK);
        self.stack[at] = value;
        self.marks[at] = unknown;
        level.sp += 1;
    }

    fn reflect(&mut self, real: &[u8], level: &Level, end: usize) -> u32 {
        let start = level.memory_base;
        let input = level.input_offset..level.input_offset + level.input_len;
        self.memory[start..end].copy_from_slice(&real[start..end]);
        self.memory[input.clone()].copy_from_slice(&real[input]);
        ((end - start + level.input_len) / 64) as u32
    }

    fn capture(&mut self, offset: usize, len: usize) {
        self.returned.clear();
        self.returned.bytes.extend_from_slice(&self.memory[offset..offset + len]);
        self.returned.shade.copy_from(&self.shade, offset, 0, len);
    }

    fn hand_over(&mut self, offset: usize, len: usize) {
        let available = self.returned.bytes.len();
        let count = if available < len { available } else { len };
        if count > 0 {
            self.memory[offset..offset + count].copy_from_slice(&self.returned.bytes[0..count]);
            self.shade.copy_from(&self.returned.shade, 0, offset, count);
        }
    }
}

fn level_of(frame: &Frame) -> Level {
    Level {
        code: Rc::clone(&frame.code),
        pc: frame.pc,
        gas: frame.gas,
        sp: frame.sp,
        stack_base: frame.stack_base,
        memory_base: frame.memory_base,
        address: frame.address,
        caller: frame.caller,
        value: frame.value,
        value_unknown: false,
        input_offset: frame.input_offset,
        input_len: frame.input_len,
        is_static: frame.is_static,
        is_create: frame.is_create,
        depth: frame.depth,
        rewind: Rewind::Real(frame.checkpoint),
        return_offset: frame.return_offset,
        return_len: frame.return_len,
        entered: false,
        predicted: false,
        loose: false,
        repeats: HashMap::default(),
        serial: u32::MAX - frame.depth as u32,
    }
}

impl Figure {
    fn known(info: Option<AccountInfo>, balance_unknown: bool) -> Figure {
        let info = match info {
            Some(info) => info,
            None => AccountInfo::empty(),
        };
        Figure {
            pending: false,
            balance: info.balance,
            balance_unknown,
            moved: false,
            nonce: info.nonce,
            code_hash: info.code_hash,
            code: None,
            warm: false,
            fresh: false,
        }
    }

    fn absent() -> Figure {
        let mut figure = Figure::known(None, true);
        figure.pending = true;
        figure
    }

    fn is_empty(&self) -> bool {
        self.nonce == 0 && self.code_hash == KECCAK_EMPTY && !self.balance_unknown && self.balance.is_zero()
    }

    fn emptiness_unknown(&self) -> bool {
        self.pending || (self.balance_unknown && self.nonce == 0 && self.code_hash == KECCAK_EMPTY)
    }
}

impl<'a, D: Database> Scene<'a, D> {
    fn labour(&mut self, units: usize) -> bool {
        if units > OP_CEILING {
            return false;
        }
        self.work += units as u32;
        true
    }

    fn halt(&mut self) {
        self.work = self.most;
        self.due = 0;
    }

    fn done(&mut self) -> bool {
        self.due = self.work + POLL_WORK;
        self.work >= self.most || (!self.surveying && self.db.landed())
    }

    fn sight(&mut self, address: &Address) -> Figure {
        match self.past.account(address) {
            Some(account) => {
                let mut figure = Figure::known(Some(account.info), false);
                figure.code = match &account.code {
                    Some(code) => Some(Rc::clone(code)),
                    None => None,
                };
                figure.warm = self.past.account_warm(account);
                figure
            }
            None => {
                self.work += GLIMPSE_WORK;
                match self.db.glimpse_account(address) {
                    Glimpse::Pending => Figure::absent(),
                    Glimpse::Known { info, balance_unknown } => Figure::known(info, balance_unknown),
                }
            }
        }
    }

    fn figure(&mut self, address: &Address) -> Figure {
        let held: Option<Figure> = match self.world.figures.get(address) {
            Some(figure) => Some(figure.clone()),
            None => None,
        };
        let figure = match held {
            None => self.sight(address),
            Some(figure) => {
                if !figure.pending {
                    return figure;
                }
                let mut seen = self.sight(address);
                if seen.pending {
                    return figure;
                }
                seen.warm = figure.warm;
                if figure.moved {
                    seen.moved = true;
                    seen.balance_unknown = true;
                }
                seen
            }
        };
        self.world.figures.insert(*address, figure.clone());
        figure
    }

    fn alter(&mut self, address: &Address, figure: Figure) {
        match self.world.figures.insert(*address, figure) {
            Some(previous) => self.world.trace.push(Trace::Figure { address: *address, previous }),
            None => {}
        }
    }

    fn warm(&mut self, address: &Address) -> bool {
        let mut figure = self.figure(address);
        if figure.warm {
            return false;
        }
        figure.warm = true;
        self.alter(address, figure);
        true
    }

    fn code(&mut self, address: &Address) -> Option<Rc<Bytecode>> {
        let mut figure = self.figure(address);
        if figure.pending {
            return None;
        }
        match &figure.code {
            Some(code) => return Some(Rc::clone(code)),
            None => {}
        }
        let code = if figure.code_hash == KECCAK_EMPTY {
            Rc::new(Bytecode::empty())
        } else {
            self.work += GLIMPSE_WORK;
            match self.db.glimpse_code(&figure.code_hash) {
                Some(code) => code,
                None => return None,
            }
        };
        figure.code = Some(Rc::clone(&code));
        self.world.figures.insert(*address, figure);
        Some(code)
    }

    fn cell(&mut self, address: &Address, key: U256) -> Cell {
        let place = (*address, key.0);
        let held: Option<Cell> = match self.world.cells.get(&place) {
            Some(cell) => Some(*cell),
            None => None,
        };
        let mut cell = match held {
            Some(cell) => {
                if !cell.pending {
                    return cell;
                }
                cell
            }
            None => {
                match self.past.slot(address, key) {
                    Some(slot) => {
                        let cell = Cell {
                            present: slot.present,
                            original: slot.original,
                            unknown: false,
                            pending: false,
                            warm: slot.warm,
                            dirty: false,
                        };
                        self.world.cells.insert(place, cell);
                        return cell;
                    }
                    None => {}
                }
                Cell { present: U256::ZERO, original: U256::ZERO, unknown: true, pending: true, warm: false, dirty: false }
            }
        };
        let fresh = match self.world.figures.get(address) {
            Some(figure) => figure.fresh,
            None => false,
        };
        let value = if fresh {
            Some(U256::ZERO)
        } else {
            self.work += GLIMPSE_WORK;
            self.db.glimpse_slot(address, &key)
        };
        match value {
            Some(value) => {
                cell.present = value;
                cell.original = value;
                cell.unknown = false;
                cell.pending = false;
            }
            None => {}
        }
        self.world.cells.insert(place, cell);
        cell
    }

    fn put(&mut self, address: &Address, key: U256, cell: Cell) {
        let place = (*address, key.0);
        match self.world.cells.insert(place, cell) {
            Some(previous) => self.world.trace.push(Trace::Cell { place, previous }),
            None => {}
        }
    }

    fn load(&mut self, address: &Address, key: U256) -> (Cell, bool) {
        let mut cell = self.cell(address, key);
        if cell.warm {
            return (cell, false);
        }
        cell.warm = true;
        cell.original = cell.present;
        self.put(address, key, cell);
        (cell, true)
    }

    fn store(&mut self, address: &Address, key: U256, value: U256, unknown: bool, amsterdam: bool) -> (u64, bool) {
        let (mut cell, cold) = self.load(address, key);
        let exact = !cell.unknown && !unknown && !cell.dirty;
        let cost = if amsterdam {
            let toll = amsterdam_sstore(&SstoreState { original: cell.original, present: cell.present, cold }, value);
            toll.access + toll.write
        } else if exact {
            sstore_cost(&SstoreState { original: cell.original, present: cell.present, cold }, value)
        } else {
            let base = if cell.dirty {
                WARM_ACCESS
            } else if !cell.unknown && cell.original.is_zero() {
                SSTORE_SET
            } else {
                SSTORE_RESET
            };
            if cold { base + COLD_SLOAD } else { base }
        };
        if unknown || cell.unknown {
            cell.dirty = true;
        }
        cell.present = value;
        cell.unknown = unknown;
        cell.pending = false;
        self.put(address, key, cell);
        (cost, exact)
    }

    fn transient(&self, address: &Address, key: U256) -> (U256, bool) {
        match self.world.transient.get(&(*address, key.0)) {
            Some(value) => *value,
            None => (self.past.transient(address, key), false),
        }
    }

    fn set_transient(&mut self, address: &Address, key: U256, value: U256, unknown: bool) {
        let previous = self.transient(address, key);
        let place = (*address, key.0);
        self.world.trace.push(Trace::Transient { place, previous });
        self.world.transient.insert(place, (value, unknown));
    }

    fn shift_balance(&mut self, address: &Address, amount: U256, unknown: bool, add: bool) {
        let mut figure = self.figure(address);
        figure.balance = if add { figure.balance.add(amount) } else { figure.balance.sub(amount) };
        figure.balance_unknown = figure.balance_unknown || unknown;
        figure.moved = true;
        self.alter(address, figure);
    }

    fn transfer(&mut self, from: &Address, to: &Address, amount: U256, unknown: bool) {
        if (amount.is_zero() && !unknown) || from == to {
            return;
        }
        self.shift_balance(from, amount, unknown, false);
        self.shift_balance(to, amount, unknown, true);
    }

    fn cannot_pay(&mut self, address: &Address, amount: U256, unknown: bool) -> bool {
        if unknown || amount.is_zero() {
            return false;
        }
        let figure = self.figure(address);
        !figure.balance_unknown && figure.balance.lt(amount)
    }

    fn rollback(&mut self, rewind: Rewind) {
        let floor = match rewind {
            Rewind::Trace(floor) => floor,
            Rewind::Real(_) => 0,
        };
        while self.world.trace.len() > floor {
            match self.world.trace.pop() {
                Some(Trace::Cell { place, previous }) => {
                    self.world.cells.insert(place, previous);
                }
                Some(Trace::Figure { address, previous }) => {
                    self.world.figures.insert(address, previous);
                }
                Some(Trace::Transient { place, previous }) => {
                    self.world.transient.insert(place, previous);
                }
                None => {}
            }
        }
        let checkpoint = match rewind {
            Rewind::Trace(_) => return,
            Rewind::Real(checkpoint) => checkpoint,
        };
        if !self.labour(self.past.written_since(checkpoint).saturating_mul(UNDO_WORK)) {
            self.halt();
            return;
        }
        for undone in self.past.undone(checkpoint) {
            match undone {
                Undone::Slot { address, key, value } => {
                    let mut cell = self.cell(&address, key);
                    cell.present = value;
                    cell.unknown = false;
                    self.world.cells.insert((address, key.0), cell);
                }
                Undone::SlotWarmth { address, key } => {
                    let mut cell = self.cell(&address, key);
                    cell.warm = false;
                    self.world.cells.insert((address, key.0), cell);
                }
                Undone::Transient { address, key, value } => {
                    self.world.transient.insert((address, key), (value, false));
                }
                Undone::Balance { address, value } => {
                    let mut figure = self.figure(&address);
                    figure.balance = value;
                    self.world.figures.insert(address, figure);
                }
                Undone::Nonce { address, value } => {
                    let mut figure = self.figure(&address);
                    figure.nonce = value;
                    self.world.figures.insert(address, figure);
                }
                Undone::Code { address, hash, code } => {
                    let mut figure = self.figure(&address);
                    figure.code_hash = hash;
                    figure.code = code;
                    self.world.figures.insert(address, figure);
                }
                Undone::AccountWarmth { address } => {
                    let mut figure = self.figure(&address);
                    figure.warm = false;
                    self.world.figures.insert(address, figure);
                }
            }
        }
    }
}

fn overlap(offset: U256, available: usize, len: usize) -> (usize, usize) {
    if !offset.fits_u64() || offset.low_u64() >= (available as u64) {
        return (0, 0);
    }
    let start = offset.low_u64() as usize;
    let left = available - start;
    (start, if left < len { left } else { len })
}

#[inline]
fn growth(held: usize, gas: u64, offset: U256, len: U256) -> usize {
    if len.is_zero() || !offset.fits_u64() || !len.fits_u64() {
        return 0;
    }
    let end = offset.low_u64().saturating_add(len.low_u64());
    if end <= held as u64 {
        return 0;
    }
    let grown = end - held as u64;
    if grown / 32 * MEMORY_WORD > gas {
        return 0;
    }
    grown as usize
}

#[inline]
fn at(sp: usize, depth: usize) -> usize {
    sp.wrapping_sub(depth) & STACK_MASK
}

macro_rules! fail {
    ($level:ident, $gas:ident) => {{
        $level.gas = $gas;
        return Turn::Fail;
    }};
}

macro_rules! charge {
    ($level:ident, $gas:ident, $amount:expr) => {{
        let amount: u64 = $amount;
        if $gas < amount {
            fail!($level, $gas);
        }
        $gas -= amount;
    }};
}

macro_rules! labour {
    ($scene:ident, $units:expr) => {{
        if !$scene.labour($units) {
            return Turn::Stopped;
        }
    }};
}

macro_rules! region {
    ($level:ident, $gas:ident, $memory:ident, $scene:ident, $offset:expr, $len:expr, $unsure:expr) => {{
        let (offset, wanted): (U256, U256) = ($offset, $len);
        labour!($scene, growth($memory.len() - $level.memory_base, $gas, offset, wanted) / 64);
        match memory_region($memory, $level.memory_base, $gas, offset, wanted) {
            Some((start, len, left)) => {
                $gas = left;
                (start, len)
            }
            None => {
                if $unsure {
                    $level.gas = $gas;
                    return Turn::Lost;
                }
                fail!($level, $gas);
            }
        }
    }};
}

macro_rules! word_region {
    ($level:ident, $gas:ident, $memory:ident, $scene:ident, $offset:expr, $unsure:expr) => {{
        let offset: U256 = $offset;
        labour!($scene, growth($memory.len() - $level.memory_base, $gas, offset, U256::from_u64(32)) / 64);
        match memory_word($memory, $level.memory_base, $gas, offset) {
            Some((start, left)) => {
                $gas = left;
                start
            }
            None => {
                if $unsure {
                    $level.gas = $gas;
                    return Turn::Lost;
                }
                fail!($level, $gas);
            }
        }
    }};
}

macro_rules! enter {
    ($level:ident, $gas:ident, $sp:ident, $info:expr) => {{
        let packed: u64 = $info;
        charge!($level, $gas, packed & GAS_MASK);
        if $sp < (((packed >> REQUIRED_SHIFT) & HEIGHT_MASK) as usize) {
            fail!($level, $gas);
        }
        if $sp + (((packed >> GROWTH_SHIFT) & HEIGHT_MASK) as usize) > STACK_LIMIT {
            fail!($level, $gas);
        }
    }};
}

macro_rules! enter_at {
    ($level:ident, $gas:ident, $sp:ident, $pc:ident, $blocks:ident) => {{
        let entered: u64 = $blocks.lookup($pc);
        enter!($level, $gas, $sp, entered);
        $pc = $pc.wrapping_add((entered >> 63) as usize);
    }};
}

macro_rules! binary {
    ($stack:ident, $marks:ident, $sp:ident, $a:ident, $b:ident, $value:expr) => {{
        let $a = $stack[at($sp, 1)];
        let $b = $stack[at($sp, 2)];
        $stack[at($sp, 2)] = $value;
        $marks[at($sp, 2)] = $marks[at($sp, 1)] | $marks[at($sp, 2)];
        $sp = $sp.wrapping_sub(1);
    }};
}

macro_rules! absorbing {
    ($stack:ident, $marks:ident, $sp:ident, $a:ident, $b:ident, $value:expr) => {{
        let $a = $stack[at($sp, 1)];
        let $b = $stack[at($sp, 2)];
        let left = $marks[at($sp, 1)];
        let right = $marks[at($sp, 2)];
        $stack[at($sp, 2)] = $value;
        $marks[at($sp, 2)] = (left | right) && !(!left && $a.is_zero()) && !(!right && $b.is_zero());
        $sp = $sp.wrapping_sub(1);
    }};
}

macro_rules! unary {
    ($stack:ident, $sp:ident, $a:ident, $value:expr) => {{
        let $a = $stack[at($sp, 1)];
        $stack[at($sp, 1)] = $value;
    }};
}

macro_rules! put {
    ($stack:ident, $marks:ident, $sp:ident, $depth:expr, $value:expr, $unknown:expr) => {{
        let value: U256 = $value;
        let unknown: bool = $unknown;
        let slot = at($sp, $depth);
        $stack[slot] = value;
        $marks[slot] = unknown;
    }};
}

macro_rules! push {
    ($stack:ident, $marks:ident, $sp:ident, $value:expr, $unknown:expr) => {{
        put!($stack, $marks, $sp, 0, $value, $unknown);
        $sp = $sp.wrapping_add(1);
    }};
}

macro_rules! leave {
    ($level:ident, $pc:ident, $sp:ident, $gas:ident, $turn:expr) => {{
        $level.pc = $pc;
        $level.sp = $sp;
        $level.gas = $gas;
        return $turn;
    }};
}

fn access_cost<P: PrecompileSet, N: NativeSet>(rules: &Rules<P, N>, address: &Address, cold: bool) -> u64 {
    if cold && !rules.precompiles.contains(address) && !rules.natives.prewarmed(address) {
        unseen_cost(rules.spec)
    } else {
        WARM_ACCESS
    }
}

fn unseen_cost(spec: &Spec) -> u64 {
    if spec.amsterdam { COLD_ACCOUNT } else { COLD_ACCOUNT_ACCESS }
}

fn walk<D: Database, P: PrecompileSet, N: NativeSet>(
    level: &mut Level,
    stack: &mut [U256],
    marks: &mut [bool],
    memory: &mut Vec<u8>,
    shade: &mut Shade,
    returned: &mut Returned,
    scene: &mut Scene<D>,
    rules: &Rules<P, N>,
    vision: &mut Vision,
) -> Turn {
    let code_handle = Rc::clone(&level.code);
    let (code, blocks) = code_handle.script(rules.table, rules.spec.fork);
    let env = rules.env;
    let amsterdam = rules.spec.amsterdam;
    let mut closing = false;
    let mut pc = level.pc;
    let mut sp = level.sp;
    let mut gas = level.gas;
    if level.entered {
        level.entered = false;
    } else {
        enter_at!(level, gas, sp, pc, blocks);
    }
    loop {
        scene.work += 1;
        if scene.work >= scene.due && scene.done() {
            return Turn::Stopped;
        }
        if closing {
            closing = false;
            enter_at!(level, gas, sp, pc, blocks);
        }
        let mut op = code[pc];
        if amsterdam && is_outer(op) {
            op = plain_of(op);
            if sp < rules.table[op as usize].pops as usize {
                fail!(level, gas);
            }
            closing = matches!(op, 0x31 | 0x3b | 0x3c | 0x3f | 0x54);
        }
        pc = pc.wrapping_add(1);
        match op {
            0x00 => leave!(level, pc, sp, gas, Turn::Stop),
            0x01 => binary!(stack, marks, sp, a, b, a.add(b)),
            0x02 => absorbing!(stack, marks, sp, a, b, a.mul(b)),
            0x03 => binary!(stack, marks, sp, a, b, a.sub(b)),
            0x04 => binary!(stack, marks, sp, a, b, a.div(b)),
            0x05 => binary!(stack, marks, sp, a, b, a.sdiv(b)),
            0x06 => binary!(stack, marks, sp, a, b, a.rem(b)),
            0x07 => binary!(stack, marks, sp, a, b, a.smod(b)),
            0x08 | 0x09 => {
                let a = stack[at(sp, 1)];
                let b = stack[at(sp, 2)];
                let modulus = stack[at(sp, 3)];
                let unknown = marks[at(sp, 1)] | marks[at(sp, 2)] | marks[at(sp, 3)];
                let value = if op == 0x08 { a.addmod(b, modulus) } else { a.mulmod(b, modulus) };
                put!(stack, marks, sp, 3, value, unknown);
                sp = sp.wrapping_sub(2);
            }
            0x0a => {
                let base = stack[at(sp, 1)];
                let exponent = stack[at(sp, 2)];
                let unknown = marks[at(sp, 1)] | marks[at(sp, 2)];
                if marks[at(sp, 2)] {
                    level.loose = true;
                }
                let bytes = ((exponent.bit_len() as u64) + 7) / 8;
                charge!(level, gas, exp_cost(exponent.bit_len()));
                labour!(scene, 16 * bytes as usize);
                put!(stack, marks, sp, 2, base.exp(exponent), unknown);
                sp = sp.wrapping_sub(1);
            }
            0x0b => binary!(stack, marks, sp, byte_index, value, value.signextend(byte_index)),
            0x10 => binary!(stack, marks, sp, a, b, U256::from_bool(a.lt(b))),
            0x11 => binary!(stack, marks, sp, a, b, U256::from_bool(b.lt(a))),
            0x12 => binary!(stack, marks, sp, a, b, U256::from_bool(a.slt(b))),
            0x13 => binary!(stack, marks, sp, a, b, U256::from_bool(a.sgt(b))),
            0x14 => binary!(stack, marks, sp, a, b, U256::from_bool(a == b)),
            0x15 => unary!(stack, sp, a, U256::from_bool(a.is_zero())),
            0x16 => absorbing!(stack, marks, sp, a, b, a.and(b)),
            0x17 => binary!(stack, marks, sp, a, b, a.or(b)),
            0x18 => binary!(stack, marks, sp, a, b, a.xor(b)),
            0x19 => unary!(stack, sp, a, a.not()),
            0x1a => binary!(stack, marks, sp, index, value, value.byte(index)),
            0x1b => binary!(stack, marks, sp, amount, value, value.shl(amount)),
            0x1c => binary!(stack, marks, sp, amount, value, value.shr(amount)),
            0x1d => binary!(stack, marks, sp, amount, value, value.sar(amount)),
            0x1e => {
                if !rules.spec.eip7939_clz {
                    fail!(level, gas);
                }
                unary!(stack, sp, a, a.clz());
            }
            0x20 => {
                let unsure = marks[at(sp, 1)] | marks[at(sp, 2)];
                let (start, len) = region!(level, gas, memory, scene, stack[at(sp, 1)], stack[at(sp, 2)], unsure);
                charge!(level, gas, keccak_cost(len as u64));
                if !scene.labour(len / 4) || shade.covers(start, len) {
                    put!(stack, marks, sp, 2, U256::ZERO, true);
                } else {
                    let digest = crate::kcache::keccak_cached(&memory[start..start + len]);
                    put!(stack, marks, sp, 2, digest, false);
                }
                sp = sp.wrapping_sub(1);
            }
            0x30 => push!(stack, marks, sp, address_to_word(&level.address), false),
            0x31 | 0x3b | 0x3f => {
                if amsterdam && op == 0x3b {
                    charge!(level, gas, CODE_COPY);
                }
                if marks[at(sp, 1)] {
                    level.loose = true;
                    charge!(level, gas, unseen_cost(rules.spec));
                    put!(stack, marks, sp, 1, U256::ZERO, true);
                } else {
                    let address = word_to_address(stack[at(sp, 1)]);
                    let cold = scene.warm(&address);
                    charge!(level, gas, access_cost(rules, &address, cold));
                    let figure = scene.figure(&address);
                    if op == 0x31 {
                        put!(stack, marks, sp, 1, figure.balance, figure.balance_unknown);
                    } else if op == 0x3f {
                        let hash = if figure.is_empty() { U256::ZERO } else { U256::from_be_bytes(&figure.code_hash) };
                        put!(stack, marks, sp, 1, hash, figure.emptiness_unknown());
                    } else {
                        match scene.code(&address) {
                            Some(found) => put!(stack, marks, sp, 1, U256::from_u64(found.len() as u64), false),
                            None => put!(stack, marks, sp, 1, U256::ONE, true),
                        }
                    }
                }
            }
            0x32 => push!(stack, marks, sp, address_to_word(&env.tx.origin), false),
            0x33 => push!(stack, marks, sp, address_to_word(&level.caller), false),
            0x34 => push!(stack, marks, sp, level.value, level.value_unknown),
            0x35 => {
                let index = stack[at(sp, 1)];
                let (from, count) = overlap(index, level.input_len, 32);
                let unknown = shade.covers(level.input_offset + from, count);
                let word = calldata_word(memory.as_slice(), level.input_offset, level.input_len, index);
                put!(stack, marks, sp, 1, word, unknown);
            }
            0x36 => push!(stack, marks, sp, U256::from_u64(level.input_len as u64), false),
            0x37 => {
                let source = stack[at(sp, 2)];
                let unsure = marks[at(sp, 1)] | marks[at(sp, 3)];
                let (start, len) = region!(level, gas, memory, scene, stack[at(sp, 1)], stack[at(sp, 3)], unsure);
                charge!(level, gas, copy_cost(len as u64));
                labour!(scene, len / 64);
                copy_padded_within(memory, start, len, level.input_offset, level.input_len, source);
                let (from, count) = overlap(source, level.input_len, len);
                shade.copy_within(level.input_offset + from, start, count);
                shade.set(start + count, len - count, false);
                sp = sp.wrapping_sub(3);
            }
            0x38 => push!(stack, marks, sp, U256::from_u64(code_handle.len() as u64), false),
            0x39 => {
                let source = stack[at(sp, 2)];
                let unsure = marks[at(sp, 1)] | marks[at(sp, 3)];
                let (start, len) = region!(level, gas, memory, scene, stack[at(sp, 1)], stack[at(sp, 3)], unsure);
                charge!(level, gas, copy_cost(len as u64));
                labour!(scene, len / 64);
                copy_padded(memory, start, len, code_handle.bytes(), source);
                shade.set(start, len, false);
                sp = sp.wrapping_sub(3);
            }
            0x3a => push!(stack, marks, sp, env.tx.gas_price, false),
            0x3c => {
                let source = stack[at(sp, 3)];
                let mut found: Option<Rc<Bytecode>> = None;
                if amsterdam {
                    charge!(level, gas, CODE_COPY);
                }
                if marks[at(sp, 1)] {
                    level.loose = true;
                    charge!(level, gas, unseen_cost(rules.spec));
                } else {
                    let address = word_to_address(stack[at(sp, 1)]);
                    let cold = scene.warm(&address);
                    charge!(level, gas, access_cost(rules, &address, cold));
                    found = scene.code(&address);
                }
                let unsure = marks[at(sp, 2)] | marks[at(sp, 4)];
                let wanted = if marks[at(sp, 4)] && stack[at(sp, 4)].lt(UNKNOWN_CODE) { UNKNOWN_CODE } else { stack[at(sp, 4)] };
                let (start, len) = region!(level, gas, memory, scene, stack[at(sp, 2)], wanted, unsure);
                charge!(level, gas, copy_cost(len as u64));
                labour!(scene, len / 64);
                match found {
                    Some(found) => {
                        copy_padded(memory, start, len, found.bytes(), source);
                        shade.set(start, len, false);
                    }
                    None => {
                        memory[start..start + len].fill(0u8);
                        shade.set(start, len, true);
                    }
                }
                sp = sp.wrapping_sub(4);
            }
            0x3d => push!(stack, marks, sp, U256::from_u64(returned.bytes.len() as u64), returned.loose),
            0x3e => {
                let source = stack[at(sp, 2)];
                let mut requested = stack[at(sp, 3)];
                let unsure = marks[at(sp, 1)] | marks[at(sp, 2)] | marks[at(sp, 3)] | returned.loose;
                let available = returned.bytes.len() as u64;
                let inside = source.fits_u64()
                    && requested.fits_u64()
                    && source.low_u64() <= available
                    && requested.low_u64() <= available - source.low_u64();
                if !inside {
                    if !unsure {
                        fail!(level, gas);
                    }
                    if !requested.fits_u64() || requested.low_u64() > (START_CEILING as u64) {
                        requested = U256::ZERO;
                    }
                }
                let (start, len) = region!(level, gas, memory, scene, stack[at(sp, 1)], requested, unsure);
                charge!(level, gas, copy_cost(len as u64));
                labour!(scene, len / 64);
                copy_padded(memory, start, len, returned.bytes.as_slice(), source);
                let (from, count) = overlap(source, returned.bytes.len(), len);
                shade.copy_from(&returned.shade, from, start, count);
                shade.set(start + count, len - count, returned.loose);
                sp = sp.wrapping_sub(3);
            }
            0x40 => put!(stack, marks, sp, 1, U256::ZERO, true),
            0x41 => push!(stack, marks, sp, address_to_word(&env.block.coinbase), false),
            0x42 => push!(stack, marks, sp, U256::from_u64(env.block.timestamp), false),
            0x43 => push!(stack, marks, sp, U256::from_u64(env.block.number), false),
            0x44 => push!(stack, marks, sp, U256::from_be_bytes(&env.block.prevrandao), false),
            0x45 => push!(stack, marks, sp, U256::from_u64(env.block.gas_limit), false),
            0x46 => push!(stack, marks, sp, U256::from_u64(env.chain_id), false),
            0x47 => {
                let figure = scene.figure(&level.address);
                push!(stack, marks, sp, figure.balance, figure.balance_unknown);
            }
            0x48 => push!(stack, marks, sp, env.block.basefee, false),
            0x49 => {
                let index = stack[at(sp, 1)];
                let mut result = U256::ZERO;
                if index.fits_u64() && index.low_u64() < (env.tx.blob_hashes.len() as u64) {
                    result = U256::from_be_bytes(&env.tx.blob_hashes[index.low_u64() as usize]);
                }
                stack[at(sp, 1)] = result;
            }
            0x4a => push!(stack, marks, sp, env.block.blob_basefee, false),
            0x50 => {
                sp = sp.wrapping_sub(1);
            }
            0x51 => {
                let start = word_region!(level, gas, memory, scene, stack[at(sp, 1)], marks[at(sp, 1)]);
                let word = U256::from_be_slice(&memory[start..start + 32]);
                put!(stack, marks, sp, 1, word, shade.covers(start, 32));
            }
            0x52 => {
                let value = stack[at(sp, 2)];
                let start = word_region!(level, gas, memory, scene, stack[at(sp, 1)], marks[at(sp, 1)]);
                memory[start..start + 32].copy_from_slice(value.to_be_bytes().as_slice());
                shade.set(start, 32, marks[at(sp, 2)]);
                sp = sp.wrapping_sub(2);
            }
            0x53 => {
                let value = stack[at(sp, 2)];
                let (start, _) = region!(level, gas, memory, scene, stack[at(sp, 1)], U256::ONE, marks[at(sp, 1)]);
                memory[start] = (value.low_u64() & 0xff) as u8;
                shade.set(start, 1, marks[at(sp, 2)]);
                sp = sp.wrapping_sub(2);
            }
            0x54 => {
                if marks[at(sp, 1)] {
                    level.loose = true;
                    charge!(level, gas, COLD_SLOAD);
                    put!(stack, marks, sp, 1, U256::ZERO, true);
                } else {
                    let (cell, cold) = scene.load(&level.address, stack[at(sp, 1)]);
                    charge!(level, gas, if cold { COLD_SLOAD } else { WARM_ACCESS });
                    put!(stack, marks, sp, 1, cell.present, cell.unknown);
                }
            }
            0x55 => {
                if level.is_static || gas <= SSTORE_SENTRY {
                    fail!(level, gas);
                }
                if marks[at(sp, 1)] {
                    level.loose = true;
                    charge!(level, gas, if amsterdam { COLD_SLOAD + SLOT_WRITE } else { SSTORE_RESET });
                } else {
                    let (cost, exact) =
                        scene.store(&level.address, stack[at(sp, 1)], stack[at(sp, 2)], marks[at(sp, 2)], amsterdam);
                    if !exact || amsterdam {
                        level.loose = true;
                    }
                    charge!(level, gas, cost);
                }
                sp = sp.wrapping_sub(2);
                enter_at!(level, gas, sp, pc, blocks);
            }
            0x56 | 0x57 => {
                let target = stack[at(sp, 1)];
                let lost = marks[at(sp, 1)];
                let mut taken = true;
                let mut landed: u64 = 0;
                let mut destination: usize = 0;
                if target.fits_u64() {
                    destination = target.low_u64() as usize;
                    landed = blocks.lookup(destination);
                }
                let valid = (landed & JUMPDEST_FLAG) != 0;
                if op == 0x57 {
                    taken = !stack[at(sp, 2)].is_zero();
                    if !lost && valid {
                        let here = pc.wrapping_sub(1);
                        let identity = code_handle.identity();
                        if marks[at(sp, 2)] {
                            taken = foretell(level, vision, scene.hunches, identity, here, code, code_handle.len(), destination);
                        } else if !level.predicted {
                            observe(identity, here, taken);
                        }
                    } else if marks[at(sp, 2)] {
                        level.predicted = true;
                        vision.guesses += 1;
                        taken = false;
                    }
                    sp = sp.wrapping_sub(2);
                } else {
                    sp = sp.wrapping_sub(1);
                }
                if taken {
                    if lost {
                        leave!(level, pc, sp, gas, Turn::Lost);
                    }
                    if !valid {
                        fail!(level, gas);
                    }
                    enter!(level, gas, sp, landed);
                    pc = destination.wrapping_add(1);
                } else {
                    enter_at!(level, gas, sp, pc, blocks);
                }
            }
            0x58 => push!(stack, marks, sp, U256::from_u64(pc.wrapping_sub(1) as u64), false),
            0x59 => push!(stack, marks, sp, U256::from_u64((memory.len() - level.memory_base) as u64), false),
            0x5a => {
                push!(stack, marks, sp, U256::from_u64(gas), false);
                enter_at!(level, gas, sp, pc, blocks);
            }
            0x5b => {
                pc = pc.wrapping_sub(1);
                enter_at!(level, gas, sp, pc, blocks);
            }
            0x5c => {
                if marks[at(sp, 1)] {
                    stack[at(sp, 1)] = U256::ZERO;
                } else {
                    let (value, unknown) = scene.transient(&level.address, stack[at(sp, 1)]);
                    put!(stack, marks, sp, 1, value, unknown);
                }
            }
            0x5d => {
                if level.is_static {
                    fail!(level, gas);
                }
                if !marks[at(sp, 1)] {
                    scene.set_transient(&level.address, stack[at(sp, 1)], stack[at(sp, 2)], marks[at(sp, 2)]);
                }
                sp = sp.wrapping_sub(2);
            }
            0x5e => {
                let dest = stack[at(sp, 1)];
                let source = stack[at(sp, 2)];
                let len = stack[at(sp, 3)];
                let unsure = marks[at(sp, 1)] | marks[at(sp, 2)] | marks[at(sp, 3)];
                let farthest = if dest.gt(source) { dest } else { source };
                let _ = region!(level, gas, memory, scene, farthest, len, unsure);
                if !len.is_zero() {
                    let count = len.low_u64() as usize;
                    charge!(level, gas, copy_cost(count as u64));
                    labour!(scene, count / 64);
                    let from = level.memory_base + (source.low_u64() as usize);
                    let to = level.memory_base + (dest.low_u64() as usize);
                    memory.as_mut_slice().copy_within(from..from + count, to);
                    shade.copy_within(from, to, count);
                }
                sp = sp.wrapping_sub(3);
            }
            0x5f => push!(stack, marks, sp, U256::ZERO, false),
            0x60..=0x67 => {
                let count = (op - 0x5f) as usize;
                push!(stack, marks, sp, push_small(code, pc, count), false);
                pc = pc.wrapping_add(count);
            }
            0x68..=0x7f => {
                let count = (op - 0x5f) as usize;
                push!(stack, marks, sp, push_wide(code, pc, count), false);
                pc = pc.wrapping_add(count);
            }
            0x80..=0x8f => {
                let from = at(sp, (op - 0x7f) as usize);
                push!(stack, marks, sp, stack[from], marks[from]);
            }
            0x90..=0x9f => {
                let upper = at(sp, 1);
                let lower = at(sp, (op - 0x8e) as usize);
                stack.swap(upper, lower);
                marks.swap(upper, lower);
            }
            0xa0..=0xa4 => {
                if level.is_static {
                    fail!(level, gas);
                }
                let unsure = marks[at(sp, 1)] | marks[at(sp, 2)];
                let (_, len) = region!(level, gas, memory, scene, stack[at(sp, 1)], stack[at(sp, 2)], unsure);
                charge!(level, gas, log_cost(len as u64));
                sp = sp.wrapping_sub(2 + ((op - 0xa0) as usize));
            }
            0xf0 | 0xf5 => {
                if level.is_static {
                    fail!(level, gas);
                }
                let value = stack[at(sp, 1)];
                let value_unknown = marks[at(sp, 1)];
                let offset = stack[at(sp, 2)];
                let size = stack[at(sp, 3)];
                let unsure = marks[at(sp, 2)] | marks[at(sp, 3)];
                let mut salt: Option<U256> = None;
                let mut vague = false;
                if op == 0xf5 {
                    salt = Some(stack[at(sp, 4)]);
                    vague = marks[at(sp, 4)];
                    sp = sp.wrapping_sub(4);
                } else {
                    sp = sp.wrapping_sub(3);
                }
                if !size.fits_u64() || size.low_u64() > (rules.spec.max_initcode_size as u64) {
                    if unsure {
                        leave!(level, pc, sp, gas, Turn::Lost);
                    }
                    fail!(level, gas);
                }
                let (start, len) = region!(level, gas, memory, scene, offset, size, unsure);
                charge!(level, gas, create_cost(len as u64, rules.spec.eip3860_initcode, op == 0xf5));
                if amsterdam {
                    level.loose = true;
                    charge!(level, gas, CREATE_ACCESS);
                }
                if vague || !scene.labour(len / 2) || shade.covers(start, len) {
                    vision.skips += 1;
                    level.loose = true;
                    returned.clear();
                    push!(stack, marks, sp, U256::ZERO, true);
                    enter_at!(level, gas, sp, pc, blocks);
                } else {
                    let gas_limit = call_cap(gas);
                    gas -= gas_limit;
                    leave!(
                        level,
                        pc,
                        sp,
                        gas,
                        Turn::Create(Sprout { gas_limit, value, value_unknown, offset: start, len, salt })
                    );
                }
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let requested = stack[at(sp, 1)];
                let requested_unknown = marks[at(sp, 1)];
                let target = word_to_address(stack[at(sp, 2)]);
                let target_unknown = marks[at(sp, 2)];
                let has_value = op == 0xf1 || op == 0xf2;
                let value = if has_value { stack[at(sp, 3)] } else { U256::ZERO };
                let value_unknown = has_value && marks[at(sp, 3)];
                let top = if has_value { sp.wrapping_sub(3) } else { sp.wrapping_sub(2) };
                let input_unsure = marks[at(top, 1)] | marks[at(top, 2)];
                let output_unsure = marks[at(top, 3)] | marks[at(top, 4)];
                sp = top.wrapping_sub(4);
                if op == 0xf1 && level.is_static && !value.is_zero() && !value_unknown {
                    fail!(level, gas);
                }
                let (input_offset, input_len) =
                    region!(level, gas, memory, scene, stack[at(top, 1)], stack[at(top, 2)], input_unsure);
                let (return_offset, return_len) =
                    region!(level, gas, memory, scene, stack[at(top, 3)], stack[at(top, 4)], output_unsure);
                labour!(scene, (input_len + return_len) / 32);
                let precompiled = !target_unknown && rules.precompiles.contains(&target);
                let mut code_found: Option<Rc<Bytecode>> = None;
                let mut cost = unseen_cost(rules.spec);
                if !target_unknown {
                    let cold = scene.warm(&target);
                    cost = access_cost(rules, &target, cold);
                    if precompiled {
                        code_found = Some(Rc::new(Bytecode::empty()));
                    } else if amsterdam || !rules.natives.contains(&target) {
                        code_found = scene.code(&target);
                        let delegate = match &code_found {
                            Some(found) if rules.spec.eip7702_delegation => found.delegation_target(),
                            _ => None,
                        };
                        match delegate {
                            Some(delegate) => {
                                let cold = scene.warm(&delegate);
                                cost += access_cost(rules, &delegate, cold);
                                code_found = scene.code(&delegate);
                            }
                            None => {}
                        }
                    }
                }
                if value_unknown {
                    level.loose = true;
                } else if amsterdam && !value.is_zero() {
                    level.loose = true;
                    cost += VALUE_CALL;
                } else if !value.is_zero() {
                    cost += CALL_VALUE;
                    if op == 0xf1 && !target_unknown && scene.figure(&target).is_empty() {
                        cost += NEW_ACCOUNT;
                    }
                }
                charge!(level, gas, cost);
                match code_found {
                    None if !scene.surveying || target_unknown || (!amsterdam && rules.natives.contains(&target)) => {
                        vision.skips += 1;
                        level.loose = true;
                        returned.blur(return_len);
                        memory[return_offset..return_offset + return_len].fill(0u8);
                        shade.set(return_offset, return_len, true);
                        push!(stack, marks, sp, U256::ONE, true);
                        enter_at!(level, gas, sp, pc, blocks);
                    }
                    found => {
                        let requested_gas = if requested_unknown { u64::MAX } else { requested.as_u64_saturating() };
                        let (debit, gas_limit) = call_gas(gas, requested_gas, !value.is_zero() && !value_unknown);
                        gas -= debit;
                        let kind = if op == 0xf1 {
                            CallKind::Call
                        } else if op == 0xf2 {
                            CallKind::CallCode
                        } else if op == 0xf4 {
                            CallKind::DelegateCall
                        } else {
                            CallKind::StaticCall
                        };
                        leave!(
                            level,
                            pc,
                            sp,
                            gas,
                            Turn::Call(Dial {
                                kind,
                                gas_limit,
                                target,
                                code: found,
                                value,
                                value_unknown,
                                input_offset,
                                input_len,
                                return_offset,
                                return_len,
                            })
                        );
                    }
                }
            }
            0xf3 | 0xfd => {
                let unsure = marks[at(sp, 1)] | marks[at(sp, 2)];
                let (offset, len) = region!(level, gas, memory, scene, stack[at(sp, 1)], stack[at(sp, 2)], unsure);
                sp = sp.wrapping_sub(2);
                if op == 0xf3 {
                    leave!(level, pc, sp, gas, Turn::Return { offset, len });
                }
                leave!(level, pc, sp, gas, Turn::Revert { offset, len });
            }
            0xff => {
                if level.is_static {
                    fail!(level, gas);
                }
                let unknown = marks[at(sp, 1)];
                let beneficiary = word_to_address(stack[at(sp, 1)]);
                sp = sp.wrapping_sub(1);
                if !unknown {
                    let cold = scene.warm(&beneficiary);
                    let mut cost: u64 = 0;
                    if access_cost(rules, &beneficiary, cold) != WARM_ACCESS {
                        cost += unseen_cost(rules.spec);
                    }
                    let own = scene.figure(&level.address);
                    if !own.balance.is_zero() && scene.figure(&beneficiary).is_empty() {
                        cost += if amsterdam { ACCOUNT_WRITE } else { NEW_ACCOUNT };
                    }
                    charge!(level, gas, cost);
                    scene.transfer(&level.address, &beneficiary, own.balance, own.balance_unknown);
                }
                leave!(level, pc, sp, gas, Turn::Stop);
            }
            0x4b if amsterdam => push!(stack, marks, sp, U256::from_u64(env.block.slot_number), false),
            OPERAND if amsterdam => {}
            0xe6..=0xe8 if amsterdam => match moves_of(op, code_handle.padded()[pc], sp) {
                Ok((_, lower)) if op == 0xe6 => {
                    push!(stack, marks, sp, stack[at(sp, lower)], marks[at(sp, lower)]);
                }
                Ok((upper, lower)) => {
                    stack.swap(at(sp, upper + 1), at(sp, lower + 1));
                    marks.swap(at(sp, upper + 1), at(sp, lower + 1));
                }
                Err(_) => fail!(level, gas),
            },
            _ => fail!(level, gas),
        }
    }
}

fn foretell(
    level: &mut Level,
    vision: &mut Vision,
    hunches: &mut Hunches,
    identity: u64,
    here: usize,
    code: &[u8],
    len: usize,
    destination: usize,
) -> bool {
    level.predicted = true;
    vision.guesses += 1;
    let seen = match level.repeats.get(&here) {
        Some(count) => *count + 1,
        None => 1,
    };
    level.repeats.insert(here, seen);
    let usual = match guess(identity, here, code, len, destination, here + 1) {
        Guess::Forced(taken) => return taken,
        Guess::Learned(taken) => taken,
        Guess::Unseen => false,
    };
    hunches.settle(level.serial, identity, here, if seen > REPEAT_LIMIT { !usual } else { usual })
}

fn expected_precompile(target: &Address, input: &[u8]) -> (u64, usize) {
    let words = word_count(input.len() as u64);
    match (target[18], target[19]) {
        (0, 1) => (3000, 32),
        (0, 2) => (60 + 12 * words, 32),
        (0, 3) => (600 + 120 * words, 32),
        (0, 5) => {
            let mut size = 32usize;
            if input.len() >= 96 {
                let claimed = U256::from_be_slice(&input[64..96]);
                if claimed.fits_u64() && claimed.low_u64() <= 4096 {
                    size = claimed.low_u64() as usize;
                }
            }
            (200, size)
        }
        (0, 6) => (150, 64),
        (0, 7) => (6000, 64),
        _ => (3450, 32),
    }
}

struct Flight<'a, D, P, N> {
    ghost: &'a mut Ghost,
    scene: Scene<'a, D>,
    rules: Rules<'a, P, N>,
    parents: &'a [Frame],
    below: &'a [U256],
    real: &'a [u8],
}

impl<'a, D: Database, P: PrecompileSet, N: NativeSet> Flight<'a, D, P, N> {
    fn soft(&mut self, level: &mut Level, gas_limit: u64) -> Option<Level> {
        level.gas += gas_limit;
        self.ghost.push(level, U256::ZERO, false);
        None
    }

    fn begin_call(&mut self, level: &mut Level, dial: Dial) -> Option<Level> {
        self.ghost.returned.clear();
        if level.depth + 1 > CALL_DEPTH_LIMIT {
            return self.soft(level, dial.gas_limit);
        }
        let moves_value = dial.kind == CallKind::Call || dial.kind == CallKind::CallCode;
        if moves_value && self.scene.cannot_pay(&level.address, dial.value, dial.value_unknown) {
            return self.soft(level, dial.gas_limit);
        }
        let floor = self.scene.world.trace.len();
        if dial.kind == CallKind::Call {
            self.scene.transfer(&level.address, &dial.target, dial.value, dial.value_unknown);
        }
        if self.rules.precompiles.contains(&dial.target) {
            self.precompile(level, &dial, floor);
            return None;
        }
        let code = match dial.code {
            Some(code) if !code.is_empty() => code,
            _ => {
                level.gas += dial.gas_limit;
                self.ghost.push(level, U256::ONE, false);
                return None;
            }
        };
        let (address, caller, value, value_unknown) = match dial.kind {
            CallKind::Call => (dial.target, level.address, dial.value, dial.value_unknown),
            CallKind::StaticCall => (dial.target, level.address, U256::ZERO, false),
            CallKind::CallCode => (level.address, level.address, dial.value, dial.value_unknown),
            CallKind::DelegateCall => (level.address, level.caller, level.value, level.value_unknown),
        };
        Some(Level {
            code,
            pc: 0,
            gas: dial.gas_limit,
            sp: 0,
            stack_base: level.stack_base + level.sp,
            memory_base: self.ghost.memory.len(),
            address,
            caller,
            value,
            value_unknown,
            input_offset: dial.input_offset,
            input_len: dial.input_len,
            is_static: level.is_static || dial.kind == CallKind::StaticCall,
            is_create: false,
            depth: level.depth + 1,
            rewind: Rewind::Trace(floor),
            return_offset: dial.return_offset,
            return_len: dial.return_len,
            entered: false,
            predicted: false,
            loose: false,
            repeats: HashMap::default(),
            serial: self.scene.hunches.open(),
        })
    }

    fn precompile(&mut self, level: &mut Level, dial: &Dial, floor: usize) {
        let ghost = &mut *self.ghost;
        let input = dial.input_offset..dial.input_offset + dial.input_len;
        let vague = ghost.shade.covers(dial.input_offset, dial.input_len);
        let identity = dial.target[18] == 0 && dial.target[19] == 4;
        let granted = if dial.gas_limit < PRECOMPILE_CEILING { dial.gas_limit } else { PRECOMPILE_CEILING };
        let mut known: Option<PrecompileResult> = None;
        if !vague || identity {
            let result = self.rules.precompiles.run(&dial.target, &ghost.memory[input.clone()], granted, self.rules.spec);
            let answered = result.gas_used <= granted
                && (result.status == PrecompileStatus::Success || result.status == PrecompileStatus::Revert);
            let _ = self.scene.labour((if answered { result.gas_used } else { granted }) as usize / 4);
            if answered || granted == dial.gas_limit {
                known = Some(result);
            }
        }
        let result = match known {
            Some(result) => result,
            None => {
                let (cost, size) = expected_precompile(&dial.target, &ghost.memory[input]);
                level.loose = true;
                level.gas += if cost < dial.gas_limit { dial.gas_limit - cost } else { 0 };
                ghost.returned.blur(size);
                ghost.returned.bytes.truncate(size);
                if size > 0 {
                    ghost.returned.bytes[size - 1] = 1;
                }
                ghost.returned.loose = false;
                ghost.hand_over(dial.return_offset, dial.return_len);
                ghost.push(level, U256::ONE, true);
                return;
            }
        };
        let affordable = result.gas_used <= dial.gas_limit;
        let good = affordable && result.status == PrecompileStatus::Success;
        let reverted = affordable && result.status == PrecompileStatus::Revert;
        if good || reverted {
            level.gas += dial.gas_limit - result.gas_used;
            ghost.returned.bytes.extend_from_slice(result.output.as_slice());
            if good && vague && result.output.len() == dial.input_len {
                ghost.returned.shade.copy_from(&ghost.shade, dial.input_offset, 0, dial.input_len);
            }
            ghost.hand_over(dial.return_offset, dial.return_len);
        }
        ghost.push(level, U256::from_bool(good), false);
        if !good {
            self.scene.rollback(Rewind::Trace(floor));
        }
    }

    fn begin_create(&mut self, level: &mut Level, sprout: Sprout) -> Option<Level> {
        self.ghost.returned.clear();
        if level.depth + 1 > CALL_DEPTH_LIMIT {
            return self.soft(level, sprout.gas_limit);
        }
        if self.scene.cannot_pay(&level.address, sprout.value, sprout.value_unknown) {
            return self.soft(level, sprout.gas_limit);
        }
        let mut creator = self.scene.figure(&level.address);
        let nonce = creator.nonce;
        if nonce == u64::MAX {
            return self.soft(level, sprout.gas_limit);
        }
        let initcode = Bytecode::new(&self.ghost.memory[sprout.offset..sprout.offset + sprout.len]);
        creator.nonce = nonce + 1;
        self.scene.alter(&level.address, creator);
        let address = match sprout.salt {
            Some(salt) => create2_address(&level.address, salt, &keccak::keccak256(initcode.bytes())),
            None => create_address(&level.address, nonce),
        };
        let _ = self.scene.warm(&address);
        let mut figure = self.scene.figure(&address);
        if !figure.pending && (figure.nonce != 0 || figure.code_hash != KECCAK_EMPTY) {
            self.ghost.push(level, U256::ZERO, false);
            return None;
        }
        let floor = self.scene.world.trace.len();
        figure.pending = false;
        figure.fresh = true;
        figure.nonce = 1;
        figure.code = None;
        figure.code_hash = KECCAK_EMPTY;
        self.scene.alter(&address, figure);
        self.scene.transfer(&level.address, &address, sprout.value, sprout.value_unknown);
        Some(Level {
            code: Rc::new(initcode),
            pc: 0,
            gas: sprout.gas_limit,
            sp: 0,
            stack_base: level.stack_base + level.sp,
            memory_base: self.ghost.memory.len(),
            address,
            caller: level.address,
            value: sprout.value,
            value_unknown: sprout.value_unknown,
            input_offset: 0,
            input_len: 0,
            is_static: false,
            is_create: true,
            depth: level.depth + 1,
            rewind: Rewind::Trace(floor),
            return_offset: 0,
            return_len: 0,
            entered: false,
            predicted: false,
            loose: false,
            repeats: HashMap::default(),
            serial: self.scene.hunches.open(),
        })
    }

    fn deposit(&mut self, level: &mut Level, offset: usize, len: usize) -> Option<Rc<Bytecode>> {
        let bytes = &self.ghost.memory[offset..offset + len];
        if len > self.rules.spec.max_code_size || (len > 0 && bytes[0] == 0xef) {
            return None;
        }
        let cost = if self.rules.spec.amsterdam { KECCAK_WORD * word_count(len as u64) } else { CODE_DEPOSIT_BYTE * (len as u64) };
        if level.gas < cost {
            return None;
        }
        level.gas -= cost;
        if !self.scene.labour(len / 4) {
            self.scene.halt();
            return None;
        }
        let code = Rc::new(Bytecode::new(bytes));
        if len > 0 {
            let mut figure = self.scene.figure(&level.address);
            figure.code_hash = keccak::keccak256(bytes);
            figure.code = Some(Rc::clone(&code));
            self.scene.alter(&level.address, figure);
        }
        Some(code)
    }

    fn finish(&mut self, level: &mut Level, turn: Turn, last: bool) -> Landing {
        let mut close = Close::Good;
        let mut lost = false;
        let mut offset = level.memory_base;
        let mut len: usize = 0;
        match turn {
            Turn::Stop => {}
            Turn::Return { offset: start, len: size } => {
                offset = start;
                len = size;
            }
            Turn::Revert { offset: start, len: size } => {
                offset = start;
                len = size;
                close = Close::Reverted;
            }
            Turn::Lost => {
                close = Close::Failed;
                lost = true;
            }
            _ => close = Close::Failed,
        }
        let mut created: Option<Address> = None;
        let mut created_unknown = false;
        let mut code: Option<Rc<Bytecode>> = None;
        if level.is_create {
            created = Some(level.address);
            if close == Close::Good {
                created_unknown = self.ghost.shade.covers(offset, len);
                code = self.deposit(level, offset, len);
                if code.is_none() {
                    close = Close::Failed;
                }
            }
        }
        let doubtful = level.predicted || lost || (close == Close::Failed && level.loose);
        let mut gas = level.gas;
        if close != Close::Good && doubtful {
            self.ghost.returned.blur(level.return_len);
        } else {
            if close == Close::Failed || (level.is_create && close == Close::Good) {
                self.ghost.returned.clear();
            } else {
                self.ghost.capture(offset, len);
            }
            if close == Close::Failed {
                gas = 0;
            }
            if close != Close::Good && !last {
                self.scene.rollback(level.rewind);
            }
        }
        self.ghost.memory.truncate(level.memory_base);
        self.ghost.shade.truncate(level.memory_base);
        Landing { close, doubtful, gas, created, created_unknown, code }
    }

    fn deliver(&mut self, parent: &mut Level, child: &Level, landing: &Landing) {
        parent.gas += landing.gas;
        let accepted = landing.close == Close::Good || landing.doubtful;
        let mut pushed = U256::ZERO;
        let mut unknown = landing.doubtful;
        match landing.created {
            Some(address) => {
                if accepted {
                    pushed = address_to_word(&address);
                    unknown = unknown || landing.created_unknown;
                }
            }
            None => {
                if accepted {
                    pushed = U256::ONE;
                }
                if accepted || landing.close == Close::Reverted {
                    self.ghost.hand_over(child.return_offset, child.return_len);
                }
            }
        }
        if landing.doubtful {
            parent.predicted = true;
        }
        self.ghost.push(parent, pushed, unknown);
    }

    fn advance(&mut self, level: &mut Level, vision: &mut Vision) -> Turn {
        let base = level.stack_base;
        self.ghost.fit(base);
        let ghost = &mut *self.ghost;
        walk(
            level,
            &mut ghost.stack[base..base + STACK_LIMIT],
            &mut ghost.marks[base..base + STACK_LIMIT],
            &mut ghost.memory,
            &mut ghost.shade,
            &mut ghost.returned,
            &mut self.scene,
            &self.rules,
            vision,
        )
    }

    fn above(&mut self, remaining: &mut usize, end: usize) -> Option<Level> {
        match self.ghost.levels.pop() {
            Some(level) => return Some(level),
            None => {}
        }
        if *remaining == 0 {
            return None;
        }
        *remaining -= 1;
        let frame = &self.parents[*remaining];
        let from = frame.stack_base;
        let level = level_of(frame);
        self.ghost.adopt_stack(from, &self.below[from..from + frame.sp]);
        self.scene.work += (frame.sp / 2) as u32 + self.ghost.reflect(self.real, &level, end);
        Some(level)
    }

    fn regrets(&mut self, level: &Level, ended: &Turn) -> bool {
        let failed = !matches!(ended, Turn::Stop | Turn::Return { .. });
        failed && self.scene.work < self.scene.most / 2 && self.scene.hunches.regret(level.serial)
    }

    fn fly(&mut self, start: Level, vision: &mut Vision) -> bool {
        let mut remaining = self.parents.len();
        let mut level = start;
        loop {
            match self.advance(&mut level, vision) {
                Turn::Stopped => return false,
                Turn::Call(dial) => match self.begin_call(&mut level, dial) {
                    Some(child) => {
                        let parent = std::mem::replace(&mut level, child);
                        self.ghost.levels.push(parent);
                    }
                    None => {}
                },
                Turn::Create(sprout) => match self.begin_create(&mut level, sprout) {
                    Some(child) => {
                        let parent = std::mem::replace(&mut level, child);
                        self.ghost.levels.push(parent);
                    }
                    None => {}
                },
                ended => {
                    if self.regrets(&level, &ended) {
                        return true;
                    }
                    let above = self.above(&mut remaining, level.memory_base);
                    let landing = self.finish(&mut level, ended, above.is_none());
                    if self.scene.work >= self.scene.most {
                        return false;
                    }
                    match above {
                        Some(mut parent) => {
                            self.deliver(&mut parent, &level, &landing);
                            level = parent;
                        }
                        None => {
                            let mut output: Vec<u8> = Vec::new();
                            match &landing.code {
                                Some(code) => output.extend_from_slice(code.bytes()),
                                None => output.extend_from_slice(self.ghost.returned.bytes.as_slice()),
                            }
                            vision.ending = Some(VisionEnd {
                                success: landing.close == Close::Good,
                                gas_left: landing.gas,
                                output,
                            });
                            return false;
                        }
                    }
                }
            }
        }
    }

    fn note(&mut self, level: &mut Level, dial: Dial, vision: &mut Vision, errands: &mut Vec<Errand>, own: bool) {
        let ghost = &mut *self.ghost;
        let selector = dial.input_len % 32;
        if dial.input_len > ERRAND_INPUT || ghost.shade.covers(dial.input_offset, selector) {
            vision.skips += 1;
        } else {
            let mut errand = Errand {
                kind: dial.kind,
                address: level.address,
                caller: level.caller,
                value: level.value,
                is_static: level.is_static,
                target: dial.target,
                amount: if dial.value_unknown { U256::ZERO } else { dial.value },
                gas_limit: dial.gas_limit,
                input: ghost.memory[dial.input_offset..dial.input_offset + dial.input_len].to_vec(),
            };
            let mut vague = dial.value_unknown || level.value_unknown;
            let mut known = errand.input.clone();
            if ghost.shade.covers(dial.input_offset, dial.input_len) {
                vague = true;
                for at in (selector..dial.input_len).step_by(32) {
                    if ghost.shade.covers(dial.input_offset + at, 32) {
                        let word = &mut errand.input[at..at + 32];
                        if word.iter().all(|byte| *byte == 0) {
                            word[31] = 1;
                        }
                        known[at..at + 32].fill(0);
                    }
                }
            }
            vision.skips += vague as u32;
            if ghost.sent.insert(errand.mark(&known, &ghost.marks_of)) && !own {
                errands.push(errand);
            }
        }
        level.gas += dial.gas_limit;
        ghost.returned.expect(dial.return_len);
        ghost.hand_over(dial.return_offset, dial.return_len);
        ghost.push(level, U256::ONE, false);
    }

    fn survey(&mut self, start: Level, vision: &mut Vision, errands: &mut Vec<Errand>, calling: bool) -> Survey {
        let mut level = start;
        let mut own = calling;
        loop {
            match self.advance(&mut level, vision) {
                Turn::Stopped => return Survey::Cut,
                Turn::Call(dial) => {
                    let codeless = matches!(&dial.code, Some(code) if code.is_empty());
                    if codeless || self.rules.precompiles.contains(&dial.target) {
                        let _ = self.begin_call(&mut level, dial);
                    } else if errands.len() == SURVEY_ERRANDS {
                        return Survey::Cut;
                    } else {
                        self.note(&mut level, dial, vision, errands, std::mem::take(&mut own));
                    }
                }
                Turn::Create(sprout) => {
                    level.gas += sprout.gas_limit;
                    self.ghost.returned.clear();
                    self.ghost.push(&mut level, U256::ONE, true);
                }
                ended if self.regrets(&level, &ended) => return Survey::Regretted,
                Turn::Stop | Turn::Return { .. } => return Survey::Ended,
                _ => return Survey::Failed,
            }
        }
    }
}

fn unmapped() -> World {
    World { cells: HashMap::default(), figures: HashMap::default(), transient: HashMap::default(), trace: Vec::new() }
}

fn send_scouts<D: Database, P: PrecompileSet, N: NativeSet>(
    stall: &Stall,
    journal: &mut Journal<D>,
    rules: &Rules<P, N>,
    backdrop: &mut Backdrop,
) {
    let mut work: u32 = 0;
    let mut depth: usize = 0;
    while depth <= backdrop.parents.len() && work < SURVEY_WORK {
        let own = depth == backdrop.parents.len();
        let frame = if own { stall.frame } else { &backdrop.parents[depth] };
        let child = match backdrop.parents.get(depth + 1) {
            Some(child) => child,
            None => stall.frame,
        };
        depth += 1;
        let gas = if own { stall.gas } else { frame.gas };
        let last = frame.surveyed.get();
        if last.closed || last.gas == gas || (!own && child.is_create) {
            continue;
        }
        if last.rest > 0 {
            frame.surveyed.set(Surveyed { gas, rest: last.rest - 1, ..last });
            continue;
        }
        let mut errands: Vec<Errand> = Vec::new();
        let mut hunches = Hunches::default();
        let closed;
        let mut tries: u32 = 0;
        loop {
            hunches.begin(tries < TRIES);
            let (level, copied) = set_level(stall, backdrop, depth - 1);
            work += copied;
            let ghost = &mut *backdrop.ghost;
            let mut world = std::mem::replace(&mut ghost.world, unmapped());
            let mut vision = Vision { work: 0, guesses: 0, skips: 0, ending: None };
            let (db, past) = journal.past();
            let mut flight = Flight {
                ghost,
                scene: Scene { db, past, world: &mut world, work, due: 0, most: SURVEY_WORK, surveying: true, hunches: &mut hunches },
                rules: Rules { env: rules.env, spec: rules.spec, table: rules.table, precompiles: rules.precompiles, natives: rules.natives },
                parents: &[],
                below: &[],
                real: &[],
            };
            let calling = own && matches!(frame.code.bytes().get(stall.pc), Some(0xf1 | 0xf2 | 0xf4 | 0xfa));
            let survey = flight.survey(level, &mut vision, &mut errands, calling);
            work = flight.scene.work;
            backdrop.ghost.world = world;
            if survey == Survey::Regretted {
                tries += 1;
                continue;
            }
            hunches.learn();
            closed = vision.skips == 0 && (survey == Survey::Ended || (survey == Survey::Failed && vision.guesses == 0));
            break;
        }
        let vain = if errands.is_empty() { SURVEY_REST.min(last.vain + 1) } else { 0 };
        frame.surveyed.set(Surveyed { gas, vain, rest: (1 << vain) - 1, closed });
        if !errands.is_empty() {
            let since = if own { None } else { Some(child.checkpoint) };
            let (db, past) = journal.past();
            let aside = Aside::of(&past, since, rules.env);
            db.dispatch(errands, aside);
        }
    }
}

fn set_level(stall: &Stall, backdrop: &mut Backdrop, depth: usize) -> (Level, u32) {
    let ghost = &mut *backdrop.ghost;
    ghost.shade.clear();
    ghost.returned.clear();
    ghost.levels.clear();
    ghost.world.clear();
    if depth == backdrop.parents.len() {
        let mut level = level_of(stall.frame);
        ghost.memory.resize(stall.memory.len(), 0u8);
        let copied = ghost.reflect(stall.memory, &level, stall.memory.len());
        ghost.returned.bytes.extend_from_slice(stall.return_data);
        level.pc = stall.pc;
        level.sp = stall.sp;
        level.gas = stall.gas;
        level.entered = true;
        ghost.adopt_stack(level.stack_base, &stall.stack[0..stall.sp]);
        return (level, copied);
    }
    let frame = &backdrop.parents[depth];
    let child = match backdrop.parents.get(depth + 1) {
        Some(child) => child,
        None => stall.frame,
    };
    let mut level = level_of(frame);
    ghost.memory.resize(child.memory_base, 0u8);
    let copied = ghost.reflect(stall.memory, &level, child.memory_base);
    ghost.adopt_stack(level.stack_base, &backdrop.below[frame.stack_base..frame.stack_base + frame.sp]);
    ghost.returned.expect(child.return_len);
    ghost.hand_over(child.return_offset, child.return_len);
    ghost.push(&mut level, U256::ONE, false);
    let deeper: u64 = backdrop.parents[depth + 1..].iter().map(|frame| frame.gas).sum();
    level.gas = level.gas.saturating_add(deeper).saturating_add(stall.gas);
    (level, copied)
}

#[cold]
#[inline(never)]
pub fn run_ahead<D: Database, P: PrecompileSet, N: NativeSet>(
    stall: Stall,
    journal: &mut Journal<D>,
    rules: Rules<P, N>,
    backdrop: &mut Backdrop,
) {
    backdrop.stalled = true;
    let own = stall.memory.len() - stall.frame.memory_base + stall.frame.input_len;
    if own > START_CEILING || stall.memory.len() > MEMORY_CEILING {
        return;
    }
    if journal.db.scouts() {
        send_scouts(&stall, journal, &rules, backdrop);
        if journal.db.landed() {
            return;
        }
    }
    let mut hunches = Hunches::default();
    let mut work: u32 = 0;
    let mut tries: u32 = 0;
    loop {
        hunches.begin(tries < TRIES);
        let (level, _) = set_level(&stall, backdrop, backdrop.parents.len());
        let mut vision = Vision { work: 0, guesses: 0, skips: 0, ending: None };
        let (db, past) = journal.past();
        let ghost = &mut *backdrop.ghost;
        let mut world = std::mem::replace(&mut ghost.world, unmapped());
        let mut flight = Flight {
            ghost,
            scene: Scene { db, past, world: &mut world, work, due: work + POLL_WORK, most: WORK_LIMIT, surveying: false, hunches: &mut hunches },
            rules: Rules { env: rules.env, spec: rules.spec, table: rules.table, precompiles: rules.precompiles, natives: rules.natives },
            parents: backdrop.parents,
            below: backdrop.below,
            real: stall.memory,
        };
        let regretted = flight.fly(level, &mut vision);
        work = flight.scene.work;
        vision.work = work;
        if !regretted {
            flight.scene.db.foreseen(&vision);
        }
        backdrop.ghost.world = world;
        if !regretted {
            hunches.learn();
            return;
        }
        tries += 1;
    }
}
