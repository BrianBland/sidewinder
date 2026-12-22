use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use std::mem::{offset_of, MaybeUninit};

use evm::{Analysis, Database, Desk, Env, Flight, Frame, Landing, Script, Touch};
use jit::frame::{Facts, ARGUMENT_COUNT, KIND_BAD_JUMP, KIND_BLOCK, KIND_MISS, KIND_OP, PARK_COUNT, SPILL_COUNT};
use jit::{compile, stubs, Joints, Plan, Stubs};
use u256::U256;

use crate::arena::Arena;
#[cfg(not(feature = "rattle"))]
use crate::helpers::{Helper, Table};
#[cfg(feature = "rattle")]
type Helper = u64;

const CONTRACTS: usize = 1 << 16;
const MOST_BLOCKS: usize = 60_000;
const MOST_JOINTS: usize = 512;
const REFUSED: u32 = u32::MAX;
const MOST_FOLLOWED: usize = 48;

#[repr(C)]
pub struct Context {
    stack_top: u64,
    stack_start: u64,
    pub gas: u64,
    memory: u64,
    memory_limit: u64,
    memory_len: u64,
    input: u64,
    input_limit: u64,
    input_len: u64,
    return_len: u64,
    frame: *const Frame,
    env: *const Env,
    pub desk: *mut core::ffi::c_void,
    helpers: *const Helper,
    env_reads: u64,
    exit_pc: u64,
    exit_next: u64,
    exit_kind: u64,
    pub arguments: [U256; ARGUMENT_COUNT],
    pub result: U256,
    spills: [u64; SPILL_COUNT + PARK_COUNT],
}

const FACTS: Facts = Facts {
    address: offset_of!(Frame, address) as i32,
    caller: offset_of!(Frame, caller) as i32,
    value: offset_of!(Frame, value) as i32,
    origin: offset_of!(Env, tx.origin) as i32,
    gas_price: offset_of!(Env, tx.gas_price) as i32,
    chain: offset_of!(Env, chain_id) as i32,
    number: offset_of!(Env, block.number) as i32,
    coinbase: offset_of!(Env, block.coinbase) as i32,
    timestamp: offset_of!(Env, block.timestamp) as i32,
    gas_limit: offset_of!(Env, block.gas_limit) as i32,
    base_fee: offset_of!(Env, block.basefee) as i32,
    randomness: offset_of!(Env, block.prevrandao) as i32,
    blob_base_fee: offset_of!(Env, block.blob_basefee) as i32,
};

impl Context {
    #[inline(always)]
    pub fn look<D>(&mut self, desk: &mut Desk<D>) {
        let whole = desk.memory.as_mut_ptr() as u64;
        let len = (desk.memory.len() - desk.frame.memory_base) as u64;
        self.memory = whole + desk.frame.memory_base as u64;
        self.memory_limit = len.saturating_sub(31);
        self.memory_len = len;
        self.input = whole + desk.frame.input_offset as u64;
    }
}

struct Contract {
    code: Vec<u8>,
    len: usize,
    blocks: Analysis,
    clz: bool,
    cells: AtomicUsize,
    heat: Vec<AtomicU16>,
    room: u32,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Tally {
    pub contracts: usize,
    pub furnished: usize,
    pub traces: usize,
    pub bytes: usize,
    pub refused: usize,
    pub crowded: usize,
    pub used: usize,
    pub nanos: usize,
}

struct Shop {
    known: BTreeMap<(u64, bool), Vec<u32>>,
    made: Vec<Vec<u32>>,
    used: usize,
    full: bool,
    tally: Tally,
}

pub struct Engine {
    arena: Arena,
    stubs: Stubs,
    threshold: u16,
    contracts: Vec<OnceLock<Contract>>,
    count: AtomicU32,
    shop: Mutex<Shop>,
}

fn round(value: usize, to: usize) -> usize {
    (value + to - 1) & !(to - 1)
}

fn fingerprint(code: &[u8]) -> u64 {
    let mut mixed = (code.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for chunk in code.chunks(8) {
        let mut word = [0u8; 8];
        word[0..chunk.len()].copy_from_slice(chunk);
        mixed = (mixed ^ u64::from_le_bytes(word)).wrapping_mul(0xd6e8_feb8_6659_fd93);
        mixed ^= mixed >> 32;
    }
    mixed
}

impl Engine {
    pub fn new(bytes: usize, threshold: u16) -> Option<Engine> {
        if cfg!(feature = "rattle") {
            return None;
        }
        let arena = Arena::new(bytes)?;
        let origin = arena.address(0);
        let (text, stubs) = stubs(origin);
        arena.write(0, text.as_slice());
        let mut contracts: Vec<OnceLock<Contract>> = Vec::new();
        contracts.resize_with(CONTRACTS, OnceLock::new);
        let used = round(text.len(), 64);
        Some(Engine {
            arena,
            stubs,
            threshold: threshold.max(1),
            contracts,
            count: AtomicU32::new(0),
            shop: Mutex::new(Shop { known: BTreeMap::new(), made: Vec::new(), used, full: false, tally: Tally::default() }),
        })
    }

    pub fn tally(&self) -> Tally {
        match self.shop.lock() {
            Ok(shop) => Tally { used: shop.used, ..shop.tally },
            Err(_) => Tally::default(),
        }
    }

    fn contract(&self, handle: u32) -> Option<&Contract> {
        if handle == 0 || handle == REFUSED {
            return None;
        }
        self.contracts.get(handle as usize - 1)?.get()
    }

    #[cold]
    fn register(&self, script: &Script) -> u32 {
        if script.blocks.count() > MOST_BLOCKS {
            return REFUSED;
        }
        let bytes = &script.code[0..script.len];
        let key = (fingerprint(bytes), script.clz);
        let mut shop = match self.shop.try_lock() {
            Ok(shop) => shop,
            Err(_) => return 0,
        };
        if let Some(handles) = shop.known.get(&key) {
            for handle in handles {
                if let Some(contract) = self.contract(*handle) {
                    if contract.code[0..contract.len] == *bytes {
                        return *handle;
                    }
                }
            }
        }
        let blocks = script.blocks.count();
        if shop.full || self.count.load(Ordering::Relaxed) as usize >= CONTRACTS {
            return REFUSED;
        }
        let room = (script.len / 32 + 8).min(MOST_JOINTS);
        let mut heat: Vec<AtomicU16> = Vec::new();
        heat.resize_with(blocks + 1 + room, || AtomicU16::new(0));
        let slot = self.count.fetch_add(1, Ordering::Relaxed);
        let _ = self.contracts[slot as usize].set(Contract {
            code: script.code.to_vec(),
            len: script.len,
            blocks: script.blocks.clone(),
            clz: script.clz,
            cells: AtomicUsize::new(0),
            heat,
            room: room as u32,
        });
        shop.known.entry(key).or_default().push(slot + 1);
        shop.made.push(Vec::new());
        shop.tally.contracts += 1;
        slot + 1
    }

    fn furnish(&self, shop: &mut Shop, contract: &Contract) -> Option<usize> {
        let held = contract.cells.load(Ordering::Relaxed);
        if held != 0 {
            return Some(held);
        }
        let cells = contract.heat.len();
        let at = round(shop.used, 64);
        let need = cells * 8 + (contract.len + 1) * 2;
        if at + need > self.arena.len() {
            shop.full = true;
            return None;
        }
        shop.used = at + need;
        let mut index: usize = 0;
        while index < cells {
            let stub = if index == 0 { self.stubs.bad_jump } else { self.stubs.miss };
            self.arena.cell(at + index * 8).store(stub, Ordering::Relaxed);
            index += 1;
        }
        let mut table: Vec<u8> = Vec::with_capacity((contract.len + 1) * 2);
        let mut pc: usize = 0;
        while pc <= contract.len {
            let rank = if contract.blocks.is_jump_target(pc) { contract.blocks.rank(pc).map(|rank| rank + 1).unwrap_or(0) } else { 0 };
            table.extend_from_slice(&(rank as u16).to_le_bytes());
            pc += 1;
        }
        self.arena.write(at + cells * 8, table.as_slice());
        contract.cells.store(at, Ordering::Release);
        shop.tally.furnished += 1;
        Some(at)
    }

    #[inline]
    pub fn ready(&self, script: &Script, cell: u32) -> u32 {
        let mut handle = script.handle.load(Ordering::Relaxed);
        if handle == 0 {
            handle = self.register(script);
            if handle == 0 {
                return 0;
            }
            script.handle.store(handle, Ordering::Relaxed);
        }
        let contract = match self.contract(handle) {
            Some(contract) => contract,
            None => return 0,
        };
        let cells = contract.cells.load(Ordering::Acquire);
        if cells != 0 && self.arena.cell(cells + cell as usize * 8).load(Ordering::Relaxed) != self.stubs.miss {
            return handle;
        }
        let heat = &contract.heat[cell as usize];
        let seen = heat.load(Ordering::Relaxed);
        if seen == u16::MAX {
            return 0;
        }
        heat.store(seen + 1, Ordering::Relaxed);
        if seen + 1 >= self.threshold && self.build(handle, contract, cell) {
            handle
        } else {
            0
        }
    }

    fn start_of(contract: &Contract, made: &[u32], cell: u32) -> Option<usize> {
        let blocks = contract.blocks.count() as u32;
        if cell > blocks {
            return made.get((cell - blocks - 1) as usize).map(|pc| *pc as usize);
        }
        contract.blocks.start_of(cell - 1)
    }

    #[cold]
    fn build(&self, handle: u32, contract: &Contract, cell: u32) -> bool {
        let mut shop = match self.shop.try_lock() {
            Ok(shop) => shop,
            Err(_) => return false,
        };
        if shop.full {
            contract.heat[cell as usize].store(u16::MAX, Ordering::Relaxed);
            shop.tally.crowded += 1;
            return false;
        }
        let began = std::time::Instant::now();
        let cells = match self.furnish(&mut shop, contract) {
            Some(cells) => cells,
            None => return false,
        };
        let heat: Vec<u16> = contract.heat.iter().map(|heat| heat.load(Ordering::Relaxed)).collect();
        let mut joints = Joints {
            first: contract.blocks.count() as u32 + 1,
            room: contract.room,
            made: std::mem::take(&mut shop.made[handle as usize - 1]),
        };
        let mut queue: Vec<u32> = Vec::new();
        queue.push(cell);
        let mut at: usize = 0;
        while at < queue.len() {
            let cell = queue[at];
            at += 1;
            let slot = self.arena.cell(cells + cell as usize * 8);
            if slot.load(Ordering::Relaxed) != self.stubs.miss || shop.full {
                continue;
            }
            let start = match Engine::start_of(contract, joints.made.as_slice(), cell) {
                Some(start) => start,
                None => continue,
            };
            let origin = round(shop.used, 64);
            let plan = Plan {
                code: contract.code.as_slice(),
                len: contract.len,
                blocks: &contract.blocks,
                clz: contract.clz,
                heat: heat.as_slice(),
                stubs: self.stubs,
                cells: self.arena.address(cells),
                ranks: self.arena.address(cells + contract.heat.len() * 8),
                origin: self.arena.address(origin),
                facts: FACTS,
            };
            match compile(&plan, &mut joints, start) {
                Some(trace) => {
                    if origin + trace.bytes.len() > self.arena.len() {
                        shop.full = true;
                        continue;
                    }
                    self.arena.write(origin, trace.bytes.as_slice());
                    shop.used = origin + trace.bytes.len();
                    shop.tally.traces += 1;
                    shop.tally.bytes += trace.bytes.len();
                    slot.store(self.arena.address(origin), Ordering::Release);
                    for next in trace.follow {
                        if queue.len() < MOST_FOLLOWED && !queue.contains(&next) {
                            queue.push(next);
                        }
                    }
                }
                None => {
                    contract.heat[cell as usize].store(u16::MAX, Ordering::Relaxed);
                    shop.tally.refused += 1;
                }
            }
        }
        shop.made[handle as usize - 1] = joints.made;
        shop.tally.nanos += began.elapsed().as_nanos() as usize;
        self.arena.cell(cells + cell as usize * 8).load(Ordering::Relaxed) != self.stubs.miss
    }

    #[cfg(feature = "rattle")]
    pub fn fly<D: Database>(&self, _flight: Flight, _desk: &mut Desk<D>) -> Option<Landing> {
        None
    }

    #[cfg(not(feature = "rattle"))]
    pub fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        let contract = self.contract(flight.handle)?;
        let cells = contract.cells.load(Ordering::Acquire);
        if cells == 0 {
            return None;
        }
        let entry = self.arena.cell(cells + flight.cell as usize * 8).load(Ordering::Acquire);
        if entry == self.stubs.miss {
            return None;
        }
        let stack_start = flight.stack.as_mut_ptr() as u64;
        let input_len = desk.frame.input_len as u64;
        let mut context = MaybeUninit::<Context>::uninit();
        let place = context.as_mut_ptr();
        unsafe {
            (*place).look(desk);
            (*place).stack_top = stack_start + flight.sp as u64 * 32;
            (*place).stack_start = stack_start;
            (*place).gas = desk.gas;
            (*place).input_limit = input_len.saturating_sub(31);
            (*place).input_len = input_len;
            (*place).return_len = desk.return_data.len() as u64;
            (*place).frame = &raw const *desk.frame;
            (*place).env = desk.env;
            (*place).desk = (&raw mut *desk).cast();
            (*place).helpers = const { &Table::<D>::HELPERS }.as_ptr();
            (*place).env_reads = 0;
            let enter: extern "C" fn(*mut Context, u64) = core::mem::transmute(self.stubs.enter as usize);
            enter(place, entry);
            let touch = match (*place).exit_kind {
                KIND_OP => Touch::Op,
                KIND_BLOCK => Touch::Block,
                KIND_MISS => Touch::Miss,
                KIND_BAD_JUMP => Touch::BadJump,
                _ => Touch::Broke,
            };
            desk.journal.note_env((*place).env_reads as u8);
            Some(Landing {
                touch,
                pc: (*place).exit_pc as usize,
                sp: (((*place).stack_top - stack_start) / 32) as usize,
                gas: (*place).gas,
                next: if touch == Touch::Op { (*place).exit_next as u32 } else { 0 },
            })
        }
    }
}
