use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use std::mem::{offset_of, MaybeUninit};

use evm::{Analysis, Database, Desk, Env, Flight, Frame, Gate, Landing, Script, Touch};
use jit::frame::{Facts, ARGUMENT_COUNT, DOOR_SIZE, KIND_BAD_JUMP, KIND_BLOCK, KIND_MISS, KIND_OP, SPILL_COUNT};
use jit::{compile, stubs, Joints, Plan, Scratch, Stubs};
use u256::U256;

use crate::arena::Arena;
use crate::helpers::table;

#[cfg(not(feature = "rattle"))]
pub type Context = evm::Context;
#[cfg(feature = "rattle")]
pub type Context = evm::Context<crate::helpers::Serve>;

const CONTRACTS: usize = 1 << 16;
const MOST_BLOCKS: usize = 60_000;
const MOST_JOINTS: usize = 512;
const REFUSED: u32 = u32::MAX;
const MEETING: u32 = 1 << 31;
const ASKED: u16 = 1 << 15;
const COUNTED: u16 = ASKED - 1;
const NEVER: u16 = u16::MAX;
const PATIENCE: u16 = 256;
const MOST_FOLLOWED: usize = 48;
const MOST_MEETINGS: u32 = 32;
const LINE: usize = 64;
const DOOR: usize = 5;
const GROUPS: usize = 4;
const ROUNDS: usize = 32;
const MOST_WORTH: usize = 40;
const RECLAIM_EVERY: Duration = Duration::from_millis(100);

static GENERATIONS: AtomicU32 = AtomicU32::new(1);

pub(crate) const FACTS: Facts = Facts {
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
    slot_number: offset_of!(Env, block.slot_number) as i32,
};

type Kind = (u64, bool, bool);

struct Contract {
    code: Vec<u8>,
    source: Vec<u8>,
    len: usize,
    blocks: Analysis,
    clz: bool,
    amsterdam: bool,
    cells: AtomicUsize,
    heat: Vec<AtomicU16>,
    fates: Vec<AtomicU8>,
    room: u32,
}

impl Contract {
    fn source(&self) -> &[u8] {
        if self.amsterdam { self.source.as_slice() } else { self.code.as_slice() }
    }

    fn key(&self) -> Kind {
        (fingerprint(&self.source()[0..self.len]), self.clz, self.amsterdam)
    }

    fn again(&self) -> Contract {
        Contract {
            code: self.code.clone(),
            source: self.source.clone(),
            len: self.len,
            blocks: self.blocks.clone(),
            clz: self.clz,
            amsterdam: self.amsterdam,
            cells: AtomicUsize::new(0),
            heat: self.heat.iter().map(|heat| AtomicU16::new(heat.load(Ordering::Relaxed) & COUNTED)).collect(),
            fates: self.fates.iter().map(|fate| AtomicU8::new(fate.load(Ordering::Relaxed))).collect(),
            room: self.room,
        }
    }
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
    pub swaps: usize,
    pub kept: usize,
    pub wakes: usize,
}

#[derive(Default)]
struct Registry {
    known: BTreeMap<Kind, Vec<u32>>,
    bytes: usize,
}

#[derive(Default)]
struct Orders {
    list: Vec<(u32, u32)>,
    dozing: bool,
    spent: bool,
}

#[derive(Clone, Copy)]
struct Piece {
    handle: u32,
    cell: u32,
    origin: usize,
    bytes: usize,
    ops: usize,
    gap: f64,
    rested: u64,
}

struct Shop {
    scratch: Scratch,
    made: Vec<Vec<u32>>,
    pieces: Vec<Piece>,
    turn: usize,
    tended: usize,
    used: usize,
    full: bool,
    tally: Tally,
}

pub struct Engine {
    arena: Arena,
    stubs: Stubs,
    threshold: u16,
    generation: u32,
    inherited: bool,
    born: Instant,
    round: AtomicU64,
    contracts: Vec<OnceLock<Contract>>,
    count: AtomicU32,
    registry: Mutex<Registry>,
    shop: Mutex<Shop>,
    helped: AtomicBool,
    orders: Mutex<Orders>,
    bell: Condvar,
}

fn jump(after: u64, target: u64) -> [u8; DOOR] {
    let [a, b, c, d] = (target.wrapping_sub(after) as u32).to_le_bytes();
    [0xe9, a, b, c, d]
}

fn squeeze(nanos: u64) -> u16 {
    let nanos = nanos.max(1);
    let scale = 63 - nanos.leading_zeros();
    let part = if scale >= 8 { nanos >> (scale - 8) } else { nanos << (8 - scale) } & 0xff;
    COUNTED - (((scale as u16) << 8) | part as u16)
}

fn stretch(squeezed: u16) -> f64 {
    let packed = COUNTED - (squeezed & COUNTED);
    let whole = 1u64 << (packed >> 8).min(63);
    whole as f64 * (1.0 + (packed & 0xff) as f64 / 256.0)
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
        if !crate::cpu::runs_compiled_code() {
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
            threshold: threshold.clamp(1, COUNTED / 2),
            generation: GENERATIONS.fetch_add(1, Ordering::Relaxed),
            inherited: false,
            born: Instant::now(),
            round: AtomicU64::new(0),
            contracts,
            count: AtomicU32::new(0),
            registry: Mutex::new(Registry::default()),
            shop: Mutex::new(Shop { scratch: Scratch::default(), made: Vec::new(), pieces: Vec::new(), turn: 0, tended: 0, used, full: false, tally: Tally::default() }),
            helped: AtomicBool::new(false),
            orders: Mutex::new(Orders::default()),
            bell: Condvar::new(),
        })
    }

    pub fn tally(&self) -> Tally {
        match self.shop.lock() {
            Ok(shop) => Tally { contracts: self.count.load(Ordering::Relaxed) as usize, used: shop.used, ..shop.tally },
            Err(_) => Tally::default(),
        }
    }

    pub fn tally_if_free(&self) -> Option<Tally> {
        let shop = self.shop.try_lock().ok()?;
        Some(Tally { contracts: self.count.load(Ordering::Relaxed) as usize, used: shop.used, ..shop.tally })
    }

    fn contract(&self, handle: u32) -> Option<&Contract> {
        self.contracts.get((handle as usize).wrapping_sub(1))?.get()
    }

    #[cold]
    fn meet(&self, script: &Script, mark: u64, handle: u32) -> u32 {
        let newest = (mark >> 32) as u32;
        if newest > self.generation || handle == REFUSED {
            return 0;
        }
        let met = (handle & !MEETING) + 1;
        let admit = met >= (self.threshold as u32 / 2).min(MOST_MEETINGS);
        let mut handle = 0;
        if admit || (met == 1 && self.inherited) {
            handle = self.register(script, admit);
        }
        if handle == 0 && !admit {
            handle = MEETING | met;
        }
        if handle != 0 {
            script.handle.store((self.generation as u64) << 32 | handle as u64, Ordering::Relaxed);
        }
        handle
    }

    fn register(&self, script: &Script, admit: bool) -> u32 {
        if script.blocks.count() > MOST_BLOCKS {
            return REFUSED;
        }
        let mut registry = match self.registry.try_lock() {
            Ok(registry) => registry,
            Err(_) => return 0,
        };
        let bytes = &if script.amsterdam { script.source } else { script.code }[0..script.len];
        let key = (fingerprint(bytes), script.clz, script.amsterdam);
        if let Some(handles) = registry.known.get(&key) {
            for handle in handles {
                if let Some(contract) = self.contract(*handle) {
                    if contract.source()[0..contract.len] == *bytes {
                        return *handle;
                    }
                }
            }
        }
        if !admit {
            return 0;
        }
        let blocks = script.blocks.count();
        if self.count.load(Ordering::Relaxed) as usize >= CONTRACTS || registry.bytes > self.arena.len() / 2 {
            self.spend();
            return REFUSED;
        }
        let room = (script.len / 32 + 8).min(MOST_JOINTS);
        let mut heat: Vec<AtomicU16> = Vec::new();
        heat.resize_with(blocks + 1 + room, || AtomicU16::new(0));
        self.enlist(&mut registry, key, Contract {
            code: script.code.to_vec(),
            source: if script.amsterdam { script.source.to_vec() } else { Vec::new() },
            len: script.len,
            blocks: script.blocks.clone(),
            clz: script.clz,
            amsterdam: script.amsterdam,
            cells: AtomicUsize::new(0),
            heat,
            fates: (0..=blocks).map(|_| AtomicU8::new(0)).collect(),
            room: room as u32,
        })
    }

    fn enlist(&self, registry: &mut Registry, key: Kind, contract: Contract) -> u32 {
        registry.bytes += contract.code.len() * 2 + contract.source.len() + contract.heat.len() * 2;
        let slot = self.count.fetch_add(1, Ordering::Relaxed);
        let _ = self.contracts[slot as usize].set(contract);
        registry.known.entry(key).or_default().push(slot + 1);
        slot + 1
    }

    fn furnish(&self, shop: &mut Shop, contract: &Contract) -> Option<usize> {
        let held = contract.cells.load(Ordering::Relaxed);
        if held != 0 {
            return Some(held);
        }
        let cells = contract.heat.len();
        let at = round(shop.used, 64);
        let need = cells * 8 + (contract.len / 64 + 1) * DOOR_SIZE;
        if at + need > self.arena.len() {
            shop.full = true;
            return None;
        }
        self.arena.widen(shop.used, at + need);
        shop.used = at + need;
        let mut index: usize = 0;
        while index < cells {
            let stub = if index == 0 { self.stubs.bad_jump } else { self.stubs.miss };
            self.arena.cell(at + index * 8).store(stub, Ordering::Relaxed);
            index += 1;
        }
        let mut doors: Vec<u8> = Vec::with_capacity(need - cells * 8);
        for (index, (starts, before)) in contract.blocks.windows().enumerate() {
            let mut targets: u64 = 0;
            let mut rest = starts;
            while rest != 0 {
                let bit = rest.trailing_zeros();
                if contract.blocks.is_jump_target(index * 64 + bit as usize) {
                    targets |= 1u64 << bit;
                }
                rest &= rest - 1;
            }
            for word in [starts, targets, self.arena.address(at) + before as u64 * 8] {
                doors.extend_from_slice(&word.to_le_bytes());
            }
        }
        self.arena.write(at + cells * 8, doors.as_slice());
        contract.cells.store(at, Ordering::Release);
        shop.tally.furnished += 1;
        Some(at)
    }

    #[inline]
    pub fn ready(&self, script: &Script, cell: u32) -> u32 {
        let mark = script.handle.load(Ordering::Relaxed);
        let mut handle = if (mark >> 32) as u32 == self.generation { mark as u32 } else { 0 };
        let contract = match self.contract(handle) {
            Some(contract) => contract,
            None => {
                handle = self.meet(script, mark, handle);
                match self.contract(handle) {
                    Some(contract) => contract,
                    None => return 0,
                }
            }
        };
        let cells = contract.cells.load(Ordering::Acquire);
        if cells != 0 {
            let slot = self.arena.cell(cells + cell as usize * 8);
            let entry = slot.load(Ordering::Relaxed);
            if entry != self.stubs.miss {
                if entry % LINE as u64 != 0 {
                    self.wake(contract, slot, cell, entry);
                }
                return handle;
            }
        }
        let heat = &contract.heat[cell as usize];
        let seen = heat.load(Ordering::Relaxed);
        if seen == NEVER {
            return 0;
        }
        let count = ((seen & COUNTED) + 1).min(COUNTED - 1);
        heat.store(seen & ASKED | count, Ordering::Relaxed);
        if count < self.threshold {
            return 0;
        }
        let helped = self.helped.load(Ordering::Relaxed);
        if helped {
            if seen & ASKED == 0 {
                if count % self.threshold == 0 || count == COUNTED - 1 {
                    self.order(heat, handle, cell);
                }
                return 0;
            }
            if (count - self.threshold) % PATIENCE != PATIENCE - 1 {
                return 0;
            }
        }
        match self.shop.try_lock() {
            Ok(shop) if helped && shop.full => 0,
            Ok(mut shop) => {
                let built = self.build(&mut shop, handle, contract, cell, true);
                let filled = shop.full;
                drop(shop);
                if helped && filled {
                    self.spend();
                }
                if built {
                    handle
                } else {
                    0
                }
            }
            Err(_) => 0,
        }
    }

    #[cold]
    fn wake(&self, contract: &Contract, slot: &AtomicU64, cell: u32, door: u64) {
        if slot.compare_exchange(door, door + DOOR as u64, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            let waited = self.nanos().saturating_sub(self.round.load(Ordering::Relaxed));
            contract.heat[cell as usize].store(ASKED | squeeze(waited), Ordering::Relaxed);
        }
    }

    fn nanos(&self) -> u64 {
        self.born.elapsed().as_nanos() as u64 + 1
    }

    #[cold]
    fn order(&self, heat: &AtomicU16, handle: u32, cell: u32) {
        let mut orders = match self.orders.try_lock() {
            Ok(orders) => orders,
            Err(_) => return,
        };
        heat.fetch_or(ASKED, Ordering::Relaxed);
        orders.list.push((handle, cell));
        self.ring(orders);
    }

    fn spend(&self) {
        if let Ok(mut orders) = self.orders.lock() {
            orders.spent = true;
            self.ring(orders);
        }
    }

    fn ring(&self, mut orders: MutexGuard<Orders>) {
        let dozing = std::mem::replace(&mut orders.dozing, false);
        drop(orders);
        if dozing {
            self.bell.notify_one();
        }
    }

    pub fn dismiss(&self) {
        self.helped.store(false, Ordering::Relaxed);
    }

    pub fn help(&self, retired: &mut Vec<Arc<Engine>>) -> bool {
        self.helped.store(true, Ordering::Relaxed);
        while let Ok(mut orders) = self.orders.lock() {
            while orders.list.is_empty() && !orders.spent {
                orders.dozing = true;
                orders = if retired.is_empty() {
                    match self.bell.wait(orders) {
                        Ok(orders) => orders,
                        Err(_) => return false,
                    }
                } else {
                    match self.bell.wait_timeout(orders, RECLAIM_EVERY) {
                        Ok((orders, _)) => orders,
                        Err(_) => return false,
                    }
                };
                retired.retain(|engine| Arc::strong_count(engine) > 1);
            }
            if orders.spent {
                return true;
            }
            orders.dozing = false;
            let list = std::mem::take(&mut orders.list);
            drop(orders);
            for (handle, cell) in list {
                if let (Some(contract), Ok(mut shop)) = (self.contract(handle), self.shop.lock()) {
                    if contract.heat[cell as usize].load(Ordering::Relaxed) & ASKED == 0 {
                        continue;
                    }
                    self.build(&mut shop, handle, contract, cell, true);
                    if shop.full {
                        return true;
                    }
                }
            }
            self.tend();
        }
        false
    }

    fn slot_of(&self, piece: &Piece) -> Option<(&AtomicU64, &AtomicU16)> {
        let contract = self.contract(piece.handle)?;
        let cells = contract.cells.load(Ordering::Relaxed);
        Some((self.arena.cell(cells + piece.cell as usize * 8), &contract.heat[piece.cell as usize]))
    }

    fn tend(&self) {
        let mut shop = match self.shop.lock() {
            Ok(shop) => shop,
            Err(_) => return,
        };
        if shop.used < self.arena.len() / 2 || shop.used - shop.tended < self.arena.len() / ROUNDS {
            return;
        }
        shop.tended = shop.used;
        self.rest(&mut shop);
    }

    fn gather(&self, shop: &mut Shop) {
        let last = self.round.load(Ordering::Relaxed);
        for piece in shop.pieces.iter_mut() {
            if let Some((slot, heat)) = self.slot_of(piece) {
                if piece.rested != 0 && slot.load(Ordering::Relaxed) == self.arena.address(piece.origin) {
                    let waited = last.saturating_sub(piece.rested) as f64 + stretch(heat.load(Ordering::Relaxed));
                    piece.gap = if piece.gap == 0.0 { waited } else { piece.gap * 0.75 + waited * 0.25 };
                    piece.rested = 0;
                    shop.tally.wakes += 1;
                }
            }
        }
    }

    fn rest(&self, shop: &mut Shop) {
        self.gather(shop);
        shop.turn = (shop.turn + 1) % GROUPS;
        let turn = shop.turn;
        let now = self.nanos();
        self.round.store(now, Ordering::Relaxed);
        for (index, piece) in shop.pieces.iter_mut().enumerate() {
            if index % GROUPS == turn && piece.rested == 0 {
                if let Some((slot, _)) = self.slot_of(piece) {
                    piece.rested = now;
                    slot.store(self.arena.address(piece.origin - DOOR), Ordering::Release);
                }
            }
        }
    }

    pub fn heir(&self) -> Option<Engine> {
        let mut next = Engine::new(self.arena.len(), self.threshold)?;
        next.inherited = true;
        next.helped.store(true, Ordering::Relaxed);
        let (pieces, made, mut tally) = match self.shop.lock() {
            Ok(mut shop) => {
                self.gather(&mut shop);
                (shop.pieces.clone(), shop.made.clone(), shop.tally)
            }
            Err(_) => return None,
        };
        let now = self.nanos();
        let mut ranked: Vec<(f64, usize)> = Vec::with_capacity(pieces.len());
        for (index, piece) in pieces.iter().enumerate() {
            let idle = if piece.rested != 0 { now.saturating_sub(piece.rested) as f64 } else { 0.0 };
            ranked.push((piece.ops.min(MOST_WORTH) as f64 / piece.bytes as f64 / piece.gap.max(idle), index));
        }
        ranked.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut places: Vec<u32> = vec![0; made.len()];
        if let (Ok(mut shop), Ok(mut registry)) = (next.shop.lock(), next.registry.lock()) {
            shop.made.resize_with(made.len(), Vec::new);
            for (_, index) in ranked {
                let piece = &pieces[index];
                let Some(contract) = self.contract(piece.handle) else { continue };
                let place = piece.handle as usize - 1;
                let handle = if shop.used >= next.arena.len() / 2 || shop.full {
                    0
                } else if places[place] != 0 {
                    places[place]
                } else {
                    let handle = next.enlist(&mut registry, contract.key(), contract.again());
                    shop.made[handle as usize - 1] = made[place].clone();
                    places[place] = handle;
                    handle
                };
                match next.contract(handle) {
                    Some(contract) => {
                        let before = shop.pieces.len();
                        next.build(&mut shop, handle, contract, piece.cell, false);
                        for built in shop.pieces[before..].iter_mut() {
                            built.gap = piece.gap;
                        }
                    }
                    None => {
                        if let Some(contract) = next.contract(places[place]) {
                            contract.heat[piece.cell as usize].store(0, Ordering::Relaxed);
                        }
                    }
                }
            }
            tally.furnished += shop.tally.furnished;
            tally.traces += shop.tally.traces;
            tally.bytes += shop.tally.bytes;
            tally.nanos += shop.tally.nanos;
            tally.swaps += 1;
            tally.kept = shop.pieces.len();
            shop.tended = shop.used;
            shop.tally = tally;
        }
        Some(next)
    }

    fn start_of(contract: &Contract, made: &[u32], cell: u32) -> Option<usize> {
        let blocks = contract.blocks.count() as u32;
        if cell > blocks {
            return made.get((cell - blocks - 1) as usize).map(|pc| *pc as usize);
        }
        contract.blocks.start_of(cell - 1)
    }

    #[cold]
    fn build(&self, shop: &mut Shop, handle: u32, contract: &Contract, cell: u32, onward: bool) -> bool {
        if shop.full {
            contract.heat[cell as usize].store(NEVER, Ordering::Relaxed);
            shop.tally.crowded += 1;
            return false;
        }
        let began = Instant::now();
        let cells = match self.furnish(shop, contract) {
            Some(cells) => cells,
            None => return false,
        };
        let made = |cell: u32| self.arena.cell(cells + cell as usize * 8).load(Ordering::Relaxed) != self.stubs.miss;
        if shop.made.len() < handle as usize {
            shop.made.resize_with(handle as usize, Vec::new);
        }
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
            let origin = round(shop.used + DOOR, LINE);
            let plan = Plan {
                code: contract.code.as_slice(),
                source: contract.source(),
                len: contract.len,
                blocks: &contract.blocks,
                clz: contract.clz,
                amsterdam: contract.amsterdam,
                heat: contract.heat.as_slice(),
                counted: COUNTED,
                fates: contract.fates.as_slice(),
                stubs: self.stubs,
                cells: self.arena.address(cells),
                doors: self.arena.address(cells + contract.heat.len() * 8),
                origin: self.arena.address(origin),
                facts: FACTS,
                made: &made,
            };
            match compile(&plan, &mut joints, start, &mut shop.scratch) {
                Some(ops) => {
                    let bytes = shop.scratch.bytes.len();
                    if origin + bytes > self.arena.len() {
                        shop.full = true;
                        continue;
                    }
                    self.arena.write(origin - DOOR, jump(self.arena.address(origin), self.stubs.miss).as_slice());
                    self.arena.write(origin, shop.scratch.bytes.as_slice());
                    shop.pieces.push(Piece { handle, cell, origin, bytes, ops, gap: 0.0, rested: 0 });
                    self.arena.widen(shop.used, origin + bytes);
                    shop.used = origin + bytes;
                    shop.tally.traces += 1;
                    shop.tally.bytes += bytes;
                    slot.store(self.arena.address(origin), Ordering::Release);
                    for passed in shop.scratch.passed.iter() {
                        let heat = &contract.heat[*passed as usize];
                        if !made(*passed) && heat.load(Ordering::Relaxed) != NEVER {
                            heat.fetch_and(!ASKED, Ordering::Relaxed);
                        }
                    }
                    for next in shop.scratch.follow.iter().filter(|_| onward) {
                        let block = Engine::start_of(contract, joints.made.as_slice(), *next).map(|pc| contract.blocks.holding(pc) as usize + 1);
                        let warm = block.is_some_and(|block| (contract.heat[block].load(Ordering::Relaxed) & COUNTED) as u32 * 4 >= self.threshold as u32);
                        if warm && queue.len() < MOST_FOLLOWED && !queue.contains(next) {
                            queue.push(*next);
                        }
                    }
                }
                None => {
                    contract.heat[cell as usize].store(NEVER, Ordering::Relaxed);
                    shop.tally.refused += 1;
                }
            }
        }
        shop.made[handle as usize - 1] = joints.made;
        shop.tally.nanos += began.elapsed().as_nanos() as usize;
        self.arena.cell(cells + cell as usize * 8).load(Ordering::Relaxed) != self.stubs.miss
    }

    #[cfg(test)]
    pub fn rest_all(&self) {
        let mut shop = self.shop.lock().unwrap();
        for _ in 0..GROUPS {
            self.rest(&mut shop);
        }
    }

    pub fn board<D: Database>(&self, script: &Script, gate: &mut Gate) {
        gate.miss = self.stubs.miss;
        gate.hop = self.stubs.hop;
        gate.run = self.stubs.run;
        gate.limit = self.threshold as u64;
        gate.helpers = table::<D>().cast();
        self.point(script, gate);
    }

    #[inline]
    fn point(&self, script: &Script, gate: &mut Gate) -> Option<&Contract> {
        let mark = script.handle.load(Ordering::Relaxed);
        if (mark >> 32) as u32 != self.generation {
            return None;
        }
        let contract = self.contract(mark as u32)?;
        gate.heat = contract.heat.as_ptr();
        let cells = contract.cells.load(Ordering::Acquire);
        if cells != 0 {
            gate.cells = self.arena.cell(cells);
        }
        Some(contract)
    }

    pub fn settle(&self, script: &Script, cell: u32, gate: &mut Gate) -> u64 {
        let ready = self.ready(script, cell);
        if self.point(script, gate).is_none() || ready == 0 || gate.cells.is_null() {
            return 0;
        }
        let entry = unsafe { (*gate.cells.add(cell as usize)).load(Ordering::Acquire) };
        if entry == self.stubs.miss || entry % LINE as u64 != 0 { 0 } else { entry }
    }

    pub fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        let contract = self.contract(flight.handle)?;
        let cells = contract.cells.load(Ordering::Acquire);
        if cells == 0 {
            return None;
        }
        let entry = self.arena.cell(cells + flight.cell as usize * 8).load(Ordering::Acquire);
        if entry == self.stubs.miss || entry % LINE as u64 != 0 {
            return None;
        }
        let stack_start = flight.stack.as_mut_ptr() as u64;
        let input_len = desk.frame.input_len as u64;
        let mut context = MaybeUninit::<Context>::uninit();
        let place = context.as_mut_ptr();
        unsafe {
            (*place).look(desk.memory, desk.frame);
            (*place).landings = self.stubs.backs;
            (*place).stack_start = stack_start;
            (*place).input_limit = input_len.saturating_sub(31);
            (*place).input_len = input_len;
            (*place).return_len = desk.return_data.len() as u64;
            (*place).frame = &raw const *desk.frame;
            (*place).env = desk.env;
            (*place).desk = (&raw mut *desk).cast();
            (*place).helpers = table::<D>().cast();
            #[cfg(feature = "rattle")]
            {
                (*place).serve = crate::helpers::serve::<D>;
            }
            (*place).env_reads = 0;
            let enter: extern "C" fn(*mut Context, u64, u64, u64) = core::mem::transmute(self.stubs.enter as usize);
            enter(place, entry, stack_start + flight.sp as u64 * 32, desk.gas);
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
