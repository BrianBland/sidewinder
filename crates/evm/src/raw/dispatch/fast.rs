use core::arch::x86_64::{
    __m256i, _mm256_castsi128_si256, _mm256_castsi256_si128, _mm256_inserti128_si256, _mm256_load_si256,
    _mm256_or_si256, _mm256_setzero_si256, _mm256_store_si256, _mm256_test_epi64_mask, _mm_cvtsi128_si64,
    _mm_set_epi64x,
};
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicU64, Ordering};
use u256::U256;

use crate::amsterdam::{is_outer, FIRST_OUTER};
use crate::analysis::{Analysis, GAS_MASK, GROWTH_SHIFT, HEIGHT_MASK, REQUIRED_SHIFT};
use crate::bare::{At, Board, Scene, Top};
use crate::desk::Desk;
use crate::flight::{Context, Gate, Script};
use crate::gas::keccak_cost;
use crate::host::{Frame, Step, STACK_LIMIT, STACK_ROOM};
use crate::interpreter::Around;
use crate::journal::Journal;
use crate::kcache::keccak_cached;
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::raw::{
    body_calldataload, body_gas, body_jump, body_jumpdest, body_jumpi, body_tell, straight, Action, Hops, State, Visit,
};
use crate::runahead::Backdrop;
use crate::types::{Bytecode, Database, Env, HaltReason, Spec};
use crate::walk::{Outside, Reached};

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Handler(
    unsafe extern "C" fn(*mut Loop, *const u8, *mut U256, u64, *mut U256, *const Handler, __m256i),
);

type Hop = unsafe extern "C" fn(*mut Loop, u64, *mut U256, u64, *mut U256, *const Handler, __m256i);
type Landing = unsafe extern "C" fn(*mut Loop, *const u8, *mut U256, u64, u64);

#[repr(C)]
pub struct Loop {
    pub shared: Context,
    pub(crate) table: *const Handler,
    pub(crate) code: *const u8,
    pub(crate) starts: *const u64,
    pub(crate) ranks: *const u32,
    pub(crate) blocks: *const u64,
    pub(crate) words: usize,
    resuming: u64,
    sp: *mut U256,
    gas: u64,
    settle: unsafe fn(*mut Loop, u64) -> u64,
    memory: *mut Vec<u8>,
    party: *mut (),
    exit: *mut Step,
}

struct Party<'a, 'b, D, P, N> {
    desk: Desk<'a, D>,
    script: Script<'a>,
    code: &'a Bytecode,
    spec: &'a Spec,
    table: &'a [OpInfo; 256],
    precompiles: &'a P,
    natives: &'a N,
    backdrop: &'a mut Backdrop<'b>,
}

macro_rules! go {
    ($ctx:expr, $ip:expr, $sp:expr, $gas:expr, $base:expr, $table:expr, $tos:expr) => {{
        let ip: *const u8 = $ip;
        let table: *const Handler = $table;
        return ((*table.add(*ip as usize)).0)($ctx, ip, $sp, $gas, $base, table, $tos);
    }};
}

macro_rules! halt {
    ($ctx:expr, $reason:ident) => {{
        *(*$ctx).exit = Step::Halt(HaltReason::$reason);
        return;
    }};
}

pub struct FastHops<const JIT: bool>(*mut Loop);

impl<const JIT: bool> Hops for FastHops<JIT> {
    #[inline(always)]
    fn visit(&mut self, cell: u64, _state: State) -> Visit {
        if !JIT {
            return Visit::Stay;
        }
        unsafe {
            let gate = &(*self.0).shared.gate;
            if gate.cells.is_null() {
                if gate.heat.is_null() {
                    return Visit::Settle;
                }
            } else {
                let entry = entry_of(gate, cell);
                if entry != gate.miss {
                    if entry & 63 != 0 {
                        return Visit::Settle;
                    }
                    return Visit::Hop(entry);
                }
            }
            let heat = &*gate.heat.add(cell as usize);
            let seen = heat.load(Ordering::Relaxed) as u64 + 1;
            if seen >= gate.limit {
                return Visit::Settle;
            }
            heat.store(seen as u16, Ordering::Relaxed);
            Visit::Stay
        }
    }
}

macro_rules! halts {
    ($($name:ident: $reason:ident,)*) => {
        $(
            #[cold]
            #[inline(never)]
            unsafe extern "C" fn $name(ctx: *mut Loop) {
                unsafe { halt!(ctx, $reason) }
            }
        )*
    };
}

halts! {
    halt_gas: OutOfGas,
    halt_underflow: StackUnderflow,
    halt_overflow: StackOverflow,
    halt_jump: InvalidJump,
}

unsafe extern "C" fn op_raw<const OP: u8, const JIT: bool>(
    ctx: *mut Loop,
    ip: *const u8,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    table: *const Handler,
    tos: __m256i,
) {
    unsafe {
        let state = State { at: At::from_ptr(ip), top: Top::from_ptr(sp), gas, tos };
        let mut board = Board { ctx, _life: PhantomData };
        let mut hops = FastHops::<JIT>(ctx);
        let behind = ip.wrapping_add(1);
        let early = if matches!(OP, 0x35 | 0x52 | 0x53) { None } else { Some(*behind) };
        let action = match OP {
            0x56 => body_jump(&mut board, &mut hops, state),
            0x57 => body_jumpi(&mut board, &mut hops, state),
            0x30 | 0x32 | 0x33 | 0x34 | 0x36 | 0x3a | 0x3d | 0x46 => body_tell(OP, &mut board, &Scene(ctx), state),
            0x35 => body_calldataload(&board, &Scene(ctx), state),
            0x5a => body_gas(&mut board, &mut hops, state),
            0x5b => body_jumpdest(&mut board, &mut hops, state),
            _ => straight(OP, &mut board, state),
        };
        match action {
            Action::Go(next) => {
                let ip = next.at.as_ptr();
                let op = match early {
                    Some(op) if ip == behind => op,
                    _ => *ip,
                };
                return ((*table.add(op as usize)).0)(ctx, ip, next.top.as_ptr(), next.gas, base, table, next.tos);
            }
            Action::Entered(next) => {
                let base = (*ctx).shared.stack_start as *mut U256;
                go!(ctx, next.at.as_ptr(), next.top.as_ptr(), next.gas, base, (*ctx).table, next.tos);
            }
            Action::Landed(next) => {
                let base = (*ctx).shared.stack_start as *mut U256;
                go!(ctx, next.at.as_ptr(), next.top.as_ptr(), next.gas, base, (*ctx).table, next.tos);
            }
            Action::Past(next) => {
                let sp = next.top.as_ptr();
                return op_past(ctx, next.at.as_ptr(), sp, next.gas, sp, (*ctx).table, next.tos);
            }
            Action::Step => return op_step::<OP>(ctx, ip, sp, gas, base, table, tos),
            Action::Hop(entry, next) => {
                let sp = next.top.as_ptr();
                if OP != 0x56 && OP != 0x57 {
                    store(sp.sub(1), next.tos);
                }
                let hop: Hop = core::mem::transmute((*ctx).shared.gate.hop as usize);
                return hop(ctx, entry, sp, next.gas, sp, (*ctx).table, next.tos);
            }
            Action::Settle(next) => {
                let sp = next.top.as_ptr();
                return settle_block(ctx, next.at.as_ptr(), sp, next.gas, sp, (*ctx).table, next.tos);
            }
            Action::Halt(HaltReason::OutOfGas) => return halt_gas(ctx),
            Action::Halt(HaltReason::StackUnderflow) => return halt_underflow(ctx),
            Action::Halt(HaltReason::StackOverflow) => return halt_overflow(ctx),
            Action::Halt(HaltReason::InvalidJump) => return halt_jump(ctx),
            Action::Halt(reason) => *(*ctx).exit = Step::Halt(reason),
            Action::Open(_) => *(*ctx).exit = Step::Astray,
        }
    }
}

#[inline(always)]
unsafe fn load(ptr: *const U256) -> __m256i {
    unsafe { _mm256_load_si256(ptr.cast()) }
}

#[inline(always)]
unsafe fn store(ptr: *mut U256, val: __m256i) {
    unsafe { _mm256_store_si256(ptr.cast(), val) }
}

#[inline(always)]
unsafe fn low_u64(v: __m256i) -> u64 {
    unsafe { _mm_cvtsi128_si64(_mm256_castsi256_si128(v)) as u64 }
}

#[inline(always)]
unsafe fn fits_u64(v: __m256i) -> bool {
    unsafe { (_mm256_test_epi64_mask(v, v) & 0b1110) == 0 }
}

#[inline(always)]
unsafe fn from_u256(v: U256) -> __m256i {
    unsafe {
        let [a, b, c, d] = v.0;
        let lo = _mm_set_epi64x(b as i64, a as i64);
        let hi = _mm_set_epi64x(d as i64, c as i64);
        _mm256_inserti128_si256::<1>(_mm256_castsi128_si256(lo), hi)
    }
}

#[inline(always)]
unsafe fn gather(ptr: *const U256) -> __m256i {
    unsafe {
        let limbs = ptr.cast::<u64>();
        from_u256(U256([
            limbs.read_volatile(),
            limbs.add(1).read_volatile(),
            limbs.add(2).read_volatile(),
            limbs.add(3).read_volatile(),
        ]))
    }
}

macro_rules! handler {
    ($(#[$note:meta])* $name:ident $(<$(const $g:ident: $t:ty),*>)? ($ctx:ident, $ip:ident, $sp:ident, $gas:ident, $base:ident, $table:ident, $tos:ident) $body:block) => {
        #[allow(unused_variables, unused_mut)]
        $(#[$note])*
        unsafe extern "C" fn $name $(<$(const $g: $t),*>)? (
            $ctx: *mut Loop,
            $ip: *const u8,
            $sp: *mut U256,
            mut $gas: u64,
            $base: *mut U256,
            $table: *const Handler,
            $tos: __m256i,
        ) {
            unsafe { $body }
        }
    };
}

#[inline(never)]
unsafe extern "C" fn hash(from: *const u8, len: usize) -> __m256i {
    unsafe { from_u256(keccak_cached(core::slice::from_raw_parts(from, len))) }
}

#[inline(never)]
unsafe extern "C" fn op_reach_cold<const OP: u8, D: Database, P: PrecompileSet, N: NativeSet>(
    ctx: *mut Loop,
    ip: *const u8,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    table: *const Handler,
    tos: __m256i,
) {
    unsafe { op_reach::<OP, false, false, D, P, N>(ctx, ip, sp, gas, base, table, tos) }
}

unsafe extern "C" fn op_keccak<D: Database, P: PrecompileSet, N: NativeSet>(
    ctx: *mut Loop,
    ip: *const u8,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    table: *const Handler,
    tos: __m256i,
) {
    unsafe {
        let size = load(sp.sub(2));
        let (offset, len) = (low_u64(tos), low_u64(size));
        let held = (*ctx).shared.memory_len;
        if fits_u64(_mm256_or_si256(tos, size)) && len <= held && offset <= held - len && gas >= keccak_cost(len) {
            let word = hash(((*ctx).shared.memory as *const u8).add(offset as usize), len as usize);
            go!(ctx, ip.add(1), sp.sub(1), gas - keccak_cost(len), (*ctx).shared.stack_start as *mut U256, table, word);
        }
        return op_reach_cold::<0x20, D, P, N>(ctx, ip, sp, gas, base, table, tos);
    }
}

handler!(op_invalid(ctx, ip, sp, gas, base, table, tos) {
    halt!(ctx, InvalidOpcode);
});

handler!(#[inline(never)] op_step<const OP: u8>(ctx, ip, sp, gas, base, table, tos) {
    store(sp.sub(1), tos);
    if !stepped::<OP>(ctx, ip, sp, gas) {
        return;
    }
    let sp = (*ctx).sp;
    go!(ctx, ip.add(1), sp, (*ctx).gas, (*ctx).shared.stack_start as *mut U256, table, load(sp.sub(1)));
});

#[inline(never)]
unsafe extern "C" fn stepped<const OP: u8>(ctx: *mut Loop, ip: *const u8, sp: *mut U256, gas: u64) -> bool {
    unsafe {
        let base = (*ctx).shared.stack_start as *mut U256;
        let stack = &mut *base.cast::<[U256; STACK_LIMIT]>();
        let height = (sp as usize - base as usize) >> 5;
        let (memory, frame) = (&mut *(*ctx).memory, &*(*ctx).shared.frame);
        match step::step(OP, &[0u8; 32], stack, height, 0, memory, frame.memory_base, gas) {
            Some((height, _, left)) => {
                if matches!(OP, 0x51..=0x53 | 0x5e) {
                    (*ctx).shared.look(memory, frame);
                }
                (*ctx).sp = base.add(height);
                (*ctx).gas = left;
                true
            }
            None => {
                *(*ctx).exit = Step::Halt(HaltReason::OutOfGas);
                false
            }
        }
    }
}

macro_rules! charge {
    ($ctx:expr, $gas:ident, $sp:expr, $base:expr, $word:expr) => {{
        let word: u64 = $word;
        let cost = word & GAS_MASK;
        if $gas < cost {
            halt!($ctx, OutOfGas);
        }
        $gas -= cost;
        let height = ($sp as usize - $base as usize) >> 5;
        if height < (((word >> REQUIRED_SHIFT) & HEIGHT_MASK) as usize) {
            halt!($ctx, StackUnderflow);
        }
        if height + (((word >> GROWTH_SHIFT) & HEIGHT_MASK) as usize) > STACK_LIMIT {
            halt!($ctx, StackOverflow);
        }
    }};
}

#[inline(always)]
unsafe fn entry_of(gate: &Gate, cell: u64) -> u64 {
    unsafe { (*gate.cells.add(cell as usize)).load(Ordering::Acquire) }
}

macro_rules! visit {
    ($ctx:expr, $ip:expr, $sp:expr, $gas:expr, $tos:expr, $cell:expr, $slow:ident) => {{
        let cell: u64 = $cell;
        let gate = &(*$ctx).shared.gate;
        if gate.cells.is_null() {
            if gate.heat.is_null() {
                return $slow($ctx, $ip, $sp, $gas, $sp, (*$ctx).table, $tos);
            }
        } else {
            let entry = entry_of(gate, cell);
            if entry != gate.miss {
                if entry & 63 != 0 {
                    return $slow($ctx, $ip, $sp, $gas, $sp, (*$ctx).table, $tos);
                }
                store($sp.sub(1), $tos);
                let hop: Hop = core::mem::transmute(gate.hop as usize);
                return hop($ctx, entry, $sp, $gas, $sp, (*$ctx).table, $tos);
            }
        }
        let heat = &*gate.heat.add(cell as usize);
        let seen = heat.load(Ordering::Relaxed) as u64 + 1;
        if seen >= gate.limit {
            return $slow($ctx, $ip, $sp, $gas, $sp, (*$ctx).table, $tos);
        }
        heat.store(seen as u16, Ordering::Relaxed);
    }};
}

macro_rules! arrive {
    ($jit:ident, $ctx:expr, $ip:expr, $sp:expr, $gas:ident, $tos:expr) => {{
        let ip: *const u8 = $ip;
        let pc = ip as usize - (*$ctx).code as usize;
        let window = *(*$ctx).starts.add(pc >> 6);
        if window >> (pc & 63) & 1 == 0 {
            return op_past($ctx, ip, $sp, $gas, $sp, (*$ctx).table, $tos);
        }
        let rank = *(*$ctx).ranks.add(pc >> 6) + (window & !(u64::MAX << (pc & 63))).count_ones();
        if $jit {
            visit!($ctx, ip, $sp, $gas, $tos, rank as u64 + 1, settle_block);
        }
        let word = *(*$ctx).blocks.add(rank as usize);
        let base = (*$ctx).shared.stack_start as *mut U256;
        charge!($ctx, $gas, $sp, base, word);
        go!($ctx, ip.add((word >> 63) as usize), $sp, $gas, base, (*$ctx).table, $tos);
    }};
}

handler!(#[cold] op_past(ctx, ip, sp, gas, base, table, tos) {
    go!(ctx, ip, sp, gas, (*ctx).shared.stack_start as *mut U256, (*ctx).table, tos);
});

macro_rules! settle {
    ($name:ident, |$ctx:ident, $ip:ident| $cell:expr, $charges:literal) => {
        handler!(#[cold] $name(ctx, ip, sp, gas, base, table, tos) {
            store(sp.sub(1), tos);
            let ($ctx, $ip) = (ctx, ip);
            let (cell, word) = $cell;
            let entry = ((*ctx).settle)(ctx, cell);
            if entry != 0 {
                let hop: Hop = core::mem::transmute((*ctx).shared.gate.hop as usize);
                return hop(ctx, entry, sp, gas, sp, (*ctx).table, load(sp.sub(1)));
            }
            let base = (*ctx).shared.stack_start as *mut U256;
            if $charges {
                charge!(ctx, gas, sp, base, word);
            }
            go!(ctx, ip.add((word >> 63) as usize), sp, gas, base, (*ctx).table, load(sp.sub(1)));
        });
    };
}

#[inline(always)]
unsafe fn block_at(ctx: *mut Loop, ip: *const u8) -> (u64, u64) {
    unsafe {
        let pc = ip as usize - (*ctx).code as usize;
        let window = *(*ctx).starts.add(pc >> 6);
        let rank = *(*ctx).ranks.add(pc >> 6) + (window & !(u64::MAX << (pc & 63))).count_ones();
        (rank as u64 + 1, *(*ctx).blocks.add(rank as usize))
    }
}

settle!(settle_block, |ctx, ip| block_at(ctx, ip), true);
settle!(settle_joint, |ctx, ip| ((*ctx).resuming, 0u64), false);

handler!(op_resume(ctx, ip, sp, gas, base, table, tos) {
    visit!(ctx, ip, sp, gas, tos, (*ctx).resuming, settle_joint);
    go!(ctx, ip, sp, gas, (*ctx).shared.stack_start as *mut U256, (*ctx).table, tos);
});

static RESUME: [Handler; 256] = [Handler(op_resume); 256];

unsafe extern "C" fn op_reach<const OP: u8, const JIT: bool, const LANDED: bool, D: Database, P: PrecompileSet, N: NativeSet>(
    ctx: *mut Loop,
    ip: *const u8,
    sp: *mut U256,
    _gas: u64,
    _base: *mut U256,
    table: *const Handler,
    tos: __m256i,
) {
    unsafe {
        if !LANDED {
            store(sp.sub(1), tos);
        }
        if !reached::<OP, D, P, N>(ctx, ip, sp, _gas) {
            return;
        }
        let sp = (*ctx).sp;
        let mut gas = (*ctx).gas;
        if OP == 0x55 || is_outer(OP) {
            arrive!(JIT, ctx, ip.add(1), sp, gas, load(sp.sub(1)));
        }
        go!(ctx, ip.add(1), sp, gas, (*ctx).shared.stack_start as *mut U256, table, load(sp.sub(1)));
    }
}

#[inline(never)]
unsafe extern "C" fn reached<const OP: u8, D: Database, P: PrecompileSet, N: NativeSet>(ctx: *mut Loop, ip: *const u8, sp: *mut U256, gas: u64) -> bool {
    unsafe {
        let base = (*ctx).shared.stack_start as *mut U256;
        let stack = &mut *base.cast::<[U256; STACK_LIMIT]>();
        let height = (sp as usize - base as usize) >> 5;
        let next = ip as usize - (*ctx).code as usize + 1;
        let party = &mut *(*ctx).party.cast::<Party<D, P, N>>();
        let mut around = Around::<D, P, N, false> {
            frame: &mut *party.desk.frame,
            code: party.code,
            return_data: party.desk.return_data,
            journal: &mut *party.desk.journal,
            env: party.desk.env,
            spec: party.spec,
            table: party.table,
            precompiles: party.precompiles,
            natives: party.natives,
            backdrop: &mut *party.backdrop,
            way: Step::Stop,
        };
        let (reached, height, left) = if matches!(OP, 0x0c | 0x4b | 0xc0..=0xcc | 0xe6..=0xe8) {
            around.reach_later(OP, stack, height, next, &mut *party.desk.memory, gas)
        } else {
            around.reach(OP, stack, height, next, &mut *party.desk.memory, gas)
        };
        match reached {
            Reached::On => {
                if matches!(OP, 0x20 | 0x37 | 0x39 | 0x3c | 0x3e | 0xa0..=0xa4 | FIRST_OUTER..=0xcc) {
                    (*ctx).shared.look(party.desk.memory, party.desk.frame);
                }
                (*ctx).sp = base.add(height);
                (*ctx).gas = left;
                return true;
            }
            Reached::Halt(reason) => {
                *(*ctx).exit = Step::Halt(reason);
                return false;
            }
            Reached::Leave => {
                *(*ctx).exit = around.way;
            }
            Reached::Pause => *(*ctx).exit = Step::Resume,
        }
        let frame = &mut *party.desk.frame;
        (frame.pc, frame.sp, frame.gas) = (next, height, left);
        false
    }
}

unsafe extern "C" fn op_stop(
    ctx: *mut Loop,
    ip: *const u8,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    _table: *const Handler,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        let frame = &mut *(*ctx).shared.frame.cast_mut();
        (frame.pc, frame.sp, frame.gas) = (ip as usize - (*ctx).code as usize + 1, (sp as usize - base as usize) >> 5, gas);
        *(*ctx).exit = Step::Stop;
    }
}

unsafe extern "C" fn land_op(ctx: *mut Loop, pc: *const u8, sp: *mut U256, gas: u64, next: u64) {
    unsafe {
        let ip = (*ctx).code.add(pc as usize);
        let base = (*ctx).shared.stack_start as *mut U256;
        let joint = next as u32 as u64;
        (*ctx).resuming = joint;
        let table = if joint != 0 { RESUME.as_ptr() } else { (*ctx).table };
        let landed = (*(*ctx).table.add(0x100 + (next >> 32) as usize)).0;
        return landed(ctx, ip, sp, gas, base, table, _mm256_setzero_si256());
    }
}

handler!(op_landed(ctx, ip, sp, gas, base, table, tos) {
    let handler = (*(*ctx).table.add(*ip as usize)).0;
    return handler(ctx, ip, sp, gas, base, table, gather(sp.sub(1)));
});

unsafe extern "C" fn land_miss(ctx: *mut Loop, pc: *const u8, sp: *mut U256, gas: u64, _next: u64) {
    unsafe {
        let mut gas = gas;
        let tos = gather(sp.sub(1));
        const JIT: bool = true;
        arrive!(JIT, ctx, (*ctx).code.add(pc as usize), sp, gas, tos);
    }
}

unsafe extern "C" fn land_block(ctx: *mut Loop, pc: *const u8, sp: *mut U256, gas: u64, _next: u64) {
    unsafe {
        let mut gas = gas;
        let tos = gather(sp.sub(1));
        const JIT: bool = false;
        arrive!(JIT, ctx, (*ctx).code.add(pc as usize), sp, gas, tos);
    }
}

unsafe extern "C" fn land_nowhere(ctx: *mut Loop, _pc: *const u8, _sp: *mut U256, _gas: u64, _next: u64) {
    unsafe { halt!(ctx, InvalidJump) }
}

unsafe extern "C" fn land_broke(ctx: *mut Loop, _pc: *const u8, _sp: *mut U256, _gas: u64, _next: u64) {
    unsafe { halt!(ctx, OutOfGas) }
}

const LANDINGS: [Landing; 5] = [land_op, land_block, land_miss, land_nowhere, land_broke];

unsafe fn settled<D: Database, P: PrecompileSet, N: NativeSet>(ctx: *mut Loop, cell: u64) -> u64 {
    unsafe {
        let party = &mut *(*ctx).party.cast::<Party<D, P, N>>();
        party.natives.settle(&party.script, cell as u32, &mut (*ctx).shared.gate)
    }
}

const EARLIER: u8 = 0;
const COUNTS_ZEROS: u8 = 1;
const AMSTERDAM: u8 = 2;

struct Row<D, P, N, const JIT: bool, const RULES: u8>(PhantomData<(D, P, N)>);

macro_rules! reach {
    ($row:ident, [$($op:literal)*]) => {
        $(
            $row[$op] = Handler(op_reach::<$op, JIT, false, D, P, N>);
            if JIT {
                $row[0x100 + $op] = Handler(op_reach::<$op, JIT, true, D, P, N>);
            }
        )*
    };
}

macro_rules! raw {
    ($row:ident, [$($op:literal)*]) => {
        $( $row[$op] = Handler(op_raw::<$op, JIT>); )*
    };
}

macro_rules! plain {
    ($row:ident, [$($op:literal)*]) => {
        $( $row[$op] = Handler(op_step::<$op>); )*
    };
}

impl<D: Database, P: PrecompileSet, N: NativeSet, const JIT: bool, const RULES: u8> Row<D, P, N, JIT, RULES> {
    const HANDLERS: [Handler; 512] = {
        let mut row = [Handler(op_invalid); 512];
        let mut op = 0x100;
        while op < 0x200 {
            row[op] = Handler(op_landed);
            op += 1;
        }
        row[0x00] = Handler(op_stop);
        plain!(row, [0x04 0x05 0x06 0x07 0x08 0x09 0x0a 0x0b 0x5e]);
        if RULES >= COUNTS_ZEROS {
            raw!(row, [0x1e]);
        }
        if RULES == AMSTERDAM {
            reach!(row, [0x0c 0x4b 0xe6 0xe7 0xe8 0xc0 0xc1 0xc2 0xc3 0xc4 0xc5 0xc6 0xc7 0xc8 0xc9 0xca 0xcb 0xcc]);
        }
        reach!(row, [0x31 0x37 0x38 0x39 0x3b 0x3c 0x3e 0x3f 0x40 0x41 0x42 0x43 0x44 0x45 0x47 0x48 0x49 0x4a 0x54 0x55 0x5c 0x5d]);
        reach!(row, [0xa0 0xa1 0xa2 0xa3 0xa4 0xf0 0xf1 0xf2 0xf3 0xf4 0xf5 0xfa 0xfd 0xff]);
        row[0x20] = Handler(op_keccak::<D, P, N>);
        raw!(row, [0x30 0x32 0x33 0x34 0x35 0x36 0x3a 0x3d 0x46 0x5a]);
        raw!(row, [0x01 0x02 0x03 0x10 0x11 0x12 0x13 0x14 0x15 0x16 0x17 0x18 0x19 0x1a 0x1b 0x1c 0x1d 0x50 0x51 0x52 0x53 0x56 0x57 0x58 0x59 0x5b 0x5f 0x60]);
        raw!(row, [0x61 0x62 0x63 0x64 0x65 0x66 0x67 0x68 0x69 0x6a 0x6b 0x6c 0x6d 0x6e 0x6f 0x70]);
        raw!(row, [0x71 0x72 0x73 0x74 0x75 0x76 0x77 0x78 0x79 0x7a 0x7b 0x7c 0x7d 0x7e 0x7f 0x80]);
        raw!(row, [0x81 0x82 0x83 0x84 0x85 0x86 0x87 0x88 0x89 0x8a 0x8b 0x8c 0x8d 0x8e 0x8f 0x90]);
        raw!(row, [0x91 0x92 0x93 0x94 0x95 0x96 0x97 0x98 0x99 0x9a 0x9b 0x9c 0x9d 0x9e 0x9f]);
        row
    };
}

handler!(op_start_jit(ctx, ip, sp, gas, base, table, tos) {
    visit!(ctx, ip, sp, gas, tos, 1, settle_block);
    let word = *(*ctx).blocks;
    let base = (*ctx).shared.stack_start as *mut U256;
    charge!(ctx, gas, sp, base, word);
    go!(ctx, ip.add((word >> 63) as usize), sp, gas, base, (*ctx).table, tos);
});

handler!(op_enter_jit(ctx, ip, sp, gas, base, table, tos) {
    const JIT: bool = true;
    arrive!(JIT, ctx, ip, sp, gas, tos);
});

handler!(op_enter(ctx, ip, sp, gas, base, table, tos) {
    const JIT: bool = false;
    arrive!(JIT, ctx, ip, sp, gas, tos);
});

fn table_for<D: Database, P: PrecompileSet, N: NativeSet, const JIT: bool>(spec: &Spec) -> *const Handler {
    if spec.amsterdam {
        const { &Row::<D, P, N, JIT, AMSTERDAM>::HANDLERS }.as_ptr()
    } else if spec.eip7939_clz {
        const { &Row::<D, P, N, JIT, COUNTS_ZEROS>::HANDLERS }.as_ptr()
    } else {
        const { &Row::<D, P, N, JIT, EARLIER>::HANDLERS }.as_ptr()
    }
}

pub fn run_raw<D: Database, P: PrecompileSet, N: NativeSet>(
    frame: &mut Frame,
    room: &mut [U256; STACK_ROOM],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut Journal<D>,
    env: &Env,
    spec: &Spec,
    table: &[OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut Backdrop,
    code: &Bytecode,
    text: &[u8],
    analysis: &Analysis,
) -> Step {
    let (pc, height, gas) = (frame.pc, frame.sp, frame.gas);
    let input_len = frame.input_len as u64;
    let spare = AtomicU64::new(0);
    let script = Script {
        handle: code.native(spec.fork).unwrap_or(&spare),
        code: text,
        source: code.padded(),
        len: code.len(),
        blocks: analysis,
        clz: spec.eip7939_clz,
        amsterdam: spec.amsterdam,
    };
    let mut exit = Step::Astray;
    let base = unsafe { room.as_mut_ptr().add(1) };
    let mut party = Party {
        desk: Desk { journal, frame, memory, return_data, env, gas, out: U256::ZERO },
        script,
        code,
        spec,
        table,
        precompiles,
        natives,
        backdrop,
    };
    let (starts, ranks, blocks) = analysis.parts();
    let mut place = MaybeUninit::<Loop>::uninit();
    let ctx = place.as_mut_ptr();
    unsafe {
        let shared = &raw mut (*ctx).shared;
        (*shared).look(party.desk.memory, party.desk.frame);
        (*shared).stack_start = base as u64;
        (*shared).input_len = input_len;
        (*shared).input_limit = input_len.saturating_sub(31);
        (*shared).return_len = return_data.len() as u64;
        (*shared).frame = &raw const *party.desk.frame;
        (*shared).env = env;
        (*shared).env_reads = 0;
        (*shared).desk = (&raw mut party.desk).cast();
        (&raw mut (*shared).gate).write(Gate::default());
        let jit = natives.board::<D>(&party.script, &mut (*shared).gate);
        (*shared).helpers = (*shared).gate.helpers;
        let row = if jit { table_for::<D, P, N, true>(spec) } else { table_for::<D, P, N, false>(spec) };
        (&raw mut (*ctx).table).write(row);
        (&raw mut (*ctx).code).write(text.as_ptr());
        (&raw mut (*ctx).starts).write(starts.as_ptr());
        (&raw mut (*ctx).ranks).write(ranks.as_ptr());
        (&raw mut (*ctx).blocks).write(blocks.as_ptr());
        (&raw mut (*ctx).words).write(starts.len());
        (&raw mut (*ctx).party).write((&raw mut party).cast());
        (&raw mut (*ctx).memory).write(&raw mut *party.desk.memory);
        (&raw mut (*ctx).exit).write(&raw mut exit);
        let sp = base.add(height);
        let tos = load(sp.sub(1));
        let ip = text.as_ptr().add(pc);
        if jit {
            (&raw mut (*shared).landings).write(LANDINGS.map(|landing| landing as usize as u64));
            (*shared).first = if pc == 0 && !blocks.is_empty() { op_start_jit as usize as u64 } else { op_enter_jit as usize as u64 };
            (&raw mut (*ctx).settle).write(settled::<D, P, N>);
            let start: unsafe extern "C" fn(*mut Loop, *const u8, *mut U256, u64, *mut U256, *const Handler, __m256i) =
                core::mem::transmute((*shared).gate.run as usize);
            start(ctx, ip, sp, gas, base, row, tos);
            let reads = (*shared).env_reads as u8;
            if reads != 0 {
                party.desk.journal.note_env(reads);
            }
        } else {
            op_enter(ctx, ip, sp, gas, base, row, tos);
        }
    }
    match exit {
        Step::Return { offset, len } => Step::Return { offset, len },
        Step::Revert { offset, len } => Step::Revert { offset, len },
        Step::Stop => Step::Stop,
        Step::Halt(reason) => Step::Halt(reason),
        Step::Call(request) => Step::Call(request),
        other => other,
    }
}

#[cfg(test)]
#[path = "../../raw_tests.rs"]
mod tests;
