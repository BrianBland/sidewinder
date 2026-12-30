use core::arch::x86_64::{
    __m256i, _mm256_add_epi64, _mm256_and_si256, _mm256_castsi128_si256, _mm256_castsi256_si128,
    _mm256_cmpeq_epu64_mask, _mm256_cmpgt_epu64_mask, _mm256_cmplt_epu64_mask, _mm256_extracti128_si256,
    _mm256_inserti128_si256, _mm256_load_si256, _mm256_loadu_si256, _mm256_mask_add_epi64, _mm256_mask_sub_epi64,
    _mm256_maskz_loadu_epi8,
    _mm256_or_si256, _mm256_permute4x64_epi64, _mm256_permutex2var_epi64, _mm256_permutexvar_epi8, _mm256_set1_epi64x,
    _mm256_setr_epi64x, _mm256_setr_epi8, _mm256_setzero_si256, _mm256_shldv_epi64, _mm256_shrdv_epi64,
    _mm256_srai_epi64, _mm256_store_si256, _mm256_storeu_si256, _mm256_sub_epi64, _mm256_test_epi64_mask,
    _mm256_testz_si256, _mm256_xor_si256, _mm256_zextsi128_si256, _mm_cvtsi128_si64, _mm_cvtsi64_si128,
    _mm_extract_epi64, _mm_set_epi64x,
};
use u256::{slot, Divisor, U256};

use crate::amsterdam::{act, shuffle, Scene};
use crate::analysis::{Analysis, GAS_MASK, GROWTH_SHIFT, HEIGHT_MASK, JUMPDEST_FLAG, REQUIRED_SHIFT};
use crate::gas::{
    CALL_VALUE, COLD_ACCOUNT_ACCESS, COLD_SLOAD, NEW_ACCOUNT, SSTORE_SENTRY, WARM_ACCESS, call_cap, call_gas,
    copy_cost, create_cost, exp_cost, keccak_cost, log_cost, sstore_cost, sstore_refund,
};
use crate::host::{
    access_account, access_held, copy_padded, copy_padded_within, CallKind, CallRequest, CreateRequest, Frame, Step,
    STACK_LIMIT, STACK_ROOM,
};
use step::memory::{memory_region, memory_word};
use crate::journal::{Journal, ENV_BLOB_BASEFEE, ENV_COINBASE, ENV_GAS_LIMIT, ENV_NUMBER, ENV_PREVRANDAO, ENV_TIMESTAMP};
use crate::opcode::OpInfo;
use crate::precompile::{NativeSet, PrecompileSet};
use crate::program::{
    Program, RawInst, JUMP_DELTA_SHIFT, JUMP_GAS_MASK, JUMP_GROW_SHIFT, JUMP_REQ_SHIFT, OP_ADD_IMM, OP_AND_IMM,
    OP_BLOCK_ENTER, OP_DIV_CONST, OP_DUP_ADD, OP_DUP_AND, OP_DUP_JUMPI_STATIC, OP_DUP_JUMPI_ZERO_STATIC, OP_DUP_MLOAD,
    OP_DUP_MSTORE, OP_DUP_MUL, OP_DUP_OR, OP_DUP_SUB, OP_DUP_XOR, OP_EQ_IMM, OP_EQ_JUMPI_STATIC, OP_GE_JUMPI_STATIC,
    OP_GT_IMM, OP_GT_JUMPI_STATIC, OP_HALT_INVALID_JUMP, OP_JUMPI_INVALID, OP_JUMPI_STATIC, OP_JUMPI_ZERO_STATIC,
    OP_JUMP_STATIC, OP_LE_JUMPI_STATIC, OP_LT_IMM, OP_LT_JUMPI_STATIC, OP_MLOAD_IMM, OP_MOD_CONST, OP_MSTORE_IMM,
    OP_MUL_IMM, OP_NE_JUMPI_STATIC, OP_OR_IMM, OP_POP_N, OP_PUSH0, OP_PUSH_DUP_ADD, OP_PUSH_DUP_MLOAD, OP_PUSH_PAIR32,
    OP_PUSH_SMALL, OP_PUSH_WIDE, OP_RSUB_IMM, OP_SAR_IMM, OP_SET_ZERO, OP_SGE_JUMPI_STATIC, OP_SGT_JUMPI_STATIC,
    OP_SHL_IMM, OP_SHR_IMM, OP_SLE_JUMPI_STATIC, OP_SLT_JUMPI_STATIC, OP_SUB_IMM, OP_SWAP_POP, OP_XOR_IMM,
};
use crate::runahead::{run_ahead, Backdrop, Rules, Stall};
use crate::types::{address_to_word, word_to_address, Address, Database, Env, HaltReason, Log, Spec};

pub type Handler = unsafe extern "C" fn(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    stack_base: *mut U256,
    tos: __m256i,
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThreadInst {
    pub handler: Handler,
    pub imm: u64,
}

#[repr(C)]
pub struct Ctx {
    pub mem_ptr: *mut u8,
    pub mem_len: usize,
    pub mem_word_limit: u64,
    pub memory_base: usize,
    pub memory: *mut Vec<u8>,
    pub input_ptr: *const u8,
    pub input_len: usize,
    pub input_offset: usize,
    pub return_data_ptr: *const u8,
    pub return_data_len: usize,
    pub pool_ptr: *const U256,
    pub divisors_ptr: *const Divisor,
    pub insts_ptr: *const ThreadInst,
    pub block_ips_ptr: *const u32,
    pub blocks: *const Analysis,
    pub frame: *mut Frame,
    pub env: *const Env,
    pub code_bytes_ptr: *const u8,
    pub code_bytes_len: usize,
    pub clz: bool,
    pub host_sp: *mut U256,
    pub host_gas: u64,
    pub tmp_start: usize,
    pub tmp_len: usize,
    pub host_fn: unsafe fn(*mut (), *mut Ctx, *mut U256, u64, u8, u32) -> bool,
    pub host_data: *mut (),
    pub exit_step: Step,
}

struct HostState<'a, 'b, D: Database, P: PrecompileSet, N: NativeSet> {
    frame: *mut Frame,
    stack: *mut [U256; 1024],
    memory: *mut Vec<u8>,
    return_data: &'a [u8],
    journal: &'a mut Journal<D>,
    env: &'a Env,
    spec: &'a Spec,
    table: &'a [OpInfo; 256],
    precompiles: &'a P,
    natives: &'a N,
    backdrop: &'a mut Backdrop<'b>,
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
unsafe fn from_u64(val: u64) -> __m256i {
    unsafe { _mm256_zextsi128_si256(_mm_cvtsi64_si128(val as i64)) }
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
unsafe fn is_zero(v: __m256i) -> bool {
    unsafe { _mm256_testz_si256(v, v) == 1 }
}

#[inline(always)]
unsafe fn to_u256(v: __m256i) -> U256 {
    unsafe {
        let lo = _mm256_castsi256_si128(v);
        let hi = _mm256_extracti128_si256::<1>(v);
        U256([
            _mm_cvtsi128_si64(lo) as u64,
            _mm_extract_epi64::<1>(lo) as u64,
            _mm_cvtsi128_si64(hi) as u64,
            _mm_extract_epi64::<1>(hi) as u64,
        ])
    }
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
unsafe fn reverse_bytes(v: __m256i) -> __m256i {
    unsafe {
        let order = _mm256_setr_epi8(
            31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4,
            3, 2, 1, 0,
        );
        _mm256_permutexvar_epi8(order, v)
    }
}

#[inline(always)]
unsafe fn from_be_bytes(bytes: &[u8; 32]) -> __m256i {
    unsafe { reverse_bytes(_mm256_loadu_si256(bytes.as_ptr().cast())) }
}

#[inline(always)]
unsafe fn add256(a: __m256i, b: __m256i) -> __m256i {
    unsafe {
        let sum = _mm256_add_epi64(a, b);
        let c = _mm256_cmplt_epu64_mask(sum, a);
        let neg1 = _mm256_set1_epi64x(-1);
        let p = _mm256_cmpeq_epu64_mask(sum, neg1);
        let cin = (((p as u32).wrapping_add(((c as u32) & 7) << 1) ^ (p as u32)) & 0xe) as u8;
        _mm256_mask_sub_epi64(sum, cin, sum, neg1)
    }
}

#[inline(always)]
unsafe fn add_word(a: __m256i, b: u64) -> __m256i {
    unsafe {
        let sum = _mm256_add_epi64(a, from_u64(b));
        if (_mm_cvtsi128_si64(_mm256_castsi256_si128(sum)) as u64) < b { ripple_up(sum) } else { sum }
    }
}

#[inline(always)]
unsafe fn sub_word(a: __m256i, b: u64) -> __m256i {
    unsafe {
        let difference = _mm256_sub_epi64(a, from_u64(b));
        if (_mm_cvtsi128_si64(_mm256_castsi256_si128(a)) as u64) < b { ripple_down(difference) } else { difference }
    }
}

#[cold]
unsafe extern "C" fn ripple_up(sum: __m256i) -> __m256i {
    unsafe { add256(sum, _mm256_setr_epi64x(0, 1, 0, 0)) }
}

#[cold]
unsafe extern "C" fn ripple_down(difference: __m256i) -> __m256i {
    unsafe { sub256(difference, _mm256_setr_epi64x(0, 1, 0, 0)) }
}

#[inline(always)]
unsafe fn sub256(a: __m256i, b: __m256i) -> __m256i {
    unsafe {
        let diff = _mm256_sub_epi64(a, b);
        let borrow = _mm256_cmplt_epu64_mask(a, b);
        let prop = _mm256_cmpeq_epu64_mask(a, b);
        let bin = (((prop as u32).wrapping_add(((borrow as u32) & 7) << 1) ^ (prop as u32)) & 0xe) as u8;
        _mm256_mask_add_epi64(diff, bin, diff, _mm256_set1_epi64x(-1))
    }
}

#[inline(always)]
unsafe fn lt256(a: __m256i, b: __m256i) -> bool {
    unsafe { _mm256_cmpgt_epu64_mask(b, a) > _mm256_cmpgt_epu64_mask(a, b) }
}

#[inline(always)]
unsafe fn slt256(a: __m256i, b: __m256i) -> bool {
    unsafe {
        let sign = _mm256_setr_epi64x(0, 0, 0, i64::MIN);
        let sa = _mm256_xor_si256(a, sign);
        let sb = _mm256_xor_si256(b, sign);
        _mm256_cmpgt_epu64_mask(sb, sa) > _mm256_cmpgt_epu64_mask(sa, sb)
    }
}

#[inline(always)]
unsafe fn eq256(a: __m256i, b: __m256i) -> bool {
    unsafe {
        let diff = _mm256_xor_si256(a, b);
        _mm256_testz_si256(diff, diff) == 1
    }
}

#[inline(always)]
unsafe fn shl256(v: __m256i, bits: u8) -> __m256i {
    unsafe {
        let limbs = _mm256_set1_epi64x((bits >> 6) as i64);
        let near = _mm256_sub_epi64(_mm256_setr_epi64x(0, 1, 2, 3), limbs);
        let far = _mm256_sub_epi64(_mm256_setr_epi64x(-1, 0, 1, 2), limbs);
        let zero = _mm256_setzero_si256();
        let high = _mm256_permutex2var_epi64(v, near, zero);
        let low = _mm256_permutex2var_epi64(v, far, zero);
        _mm256_shldv_epi64(high, low, _mm256_set1_epi64x(bits as i64))
    }
}

#[inline(always)]
unsafe fn shr256(v: __m256i, fill: __m256i, bits: u8) -> __m256i {
    unsafe {
        let limbs = _mm256_set1_epi64x((bits >> 6) as i64);
        let near = _mm256_add_epi64(_mm256_setr_epi64x(0, 1, 2, 3), limbs);
        let far = _mm256_add_epi64(_mm256_setr_epi64x(1, 2, 3, 4), limbs);
        let low = _mm256_permutex2var_epi64(v, near, fill);
        let high = _mm256_permutex2var_epi64(v, far, fill);
        _mm256_shrdv_epi64(low, high, _mm256_set1_epi64x(bits as i64))
    }
}

#[inline(always)]
unsafe fn depth(sp: *mut U256, stack_base: *mut U256) -> usize {
    (sp as usize - stack_base as usize) >> 5
}

#[inline(always)]
unsafe fn sync_mem(ctx: *mut Ctx, memory: &mut Vec<u8>) {
    unsafe {
        let base = (*ctx).memory_base;
        let len = memory.len() - base;
        (*ctx).mem_ptr = memory.as_mut_ptr().add(base);
        (*ctx).mem_len = len;
        (*ctx).mem_word_limit = (len as u64).saturating_sub(31);
        (*ctx).input_ptr = memory.as_ptr().add((*ctx).input_offset);
    }
}

#[cold]
unsafe fn halt(ctx: *mut Ctx, reason: HaltReason) {
    unsafe {
        (*ctx).exit_step = Step::Halt(reason);
    }
}

#[cold]
unsafe fn leave_step(ctx: *mut Ctx, pc: usize, sp: *mut U256, stack_base: *mut U256, gas: u64, tos: __m256i, step: Step) {
    unsafe {
        let d = depth(sp, stack_base);
        if d > 0 {
            store(sp.sub(1), tos);
        }
        (*(*ctx).frame).pc = pc;
        (*(*ctx).frame).sp = d;
        (*(*ctx).frame).gas = gas;
        (*ctx).exit_step = step;
    }
}

#[inline(never)]
unsafe extern "C" fn helper_div(a: __m256i, b: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).div(to_u256(b))) }
}

#[inline(never)]
unsafe extern "C" fn helper_sdiv(a: __m256i, b: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).sdiv(to_u256(b))) }
}

#[inline(never)]
unsafe extern "C" fn helper_rem(a: __m256i, b: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).rem(to_u256(b))) }
}

#[inline(never)]
unsafe extern "C" fn helper_smod(a: __m256i, b: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).smod(to_u256(b))) }
}

#[inline(never)]
unsafe extern "C" fn helper_addmod(a: __m256i, b: __m256i, m: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).addmod(to_u256(b), to_u256(m))) }
}

#[inline(never)]
unsafe extern "C" fn helper_mulmod(a: __m256i, b: __m256i, m: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).mulmod(to_u256(b), to_u256(m))) }
}

#[inline(never)]
unsafe extern "C" fn helper_signextend(a: __m256i, b: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(b).signextend(to_u256(a))) }
}

#[inline(never)]
unsafe extern "C" fn helper_exp(ctx: *mut Ctx, gas: u64, base_val: __m256i, exp_val: __m256i) -> __m256i {
    unsafe {
        let b = to_u256(base_val);
        let e = to_u256(exp_val);
        let cost = exp_cost(e.bit_len());
        if gas < cost {
            (*ctx).host_gas = u64::MAX;
            return _mm256_setzero_si256();
        }
        (*ctx).host_gas = gas - cost;
        from_u256(b.exp(e))
    }
}

#[inline(never)]
unsafe extern "C" fn helper_div_const(div: *const Divisor, a: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).div_by(&*div)) }
}

#[inline(never)]
unsafe extern "C" fn helper_mod_const(div: *const Divisor, a: __m256i) -> __m256i {
    unsafe { from_u256(to_u256(a).rem_by(&*div)) }
}

#[inline(never)]
unsafe extern "C" fn helper_keccak(ptr: *const u8, len: usize) -> __m256i {
    unsafe {
        let slice = if len == 0 { &[][..] } else { core::slice::from_raw_parts(ptr, len) };
        from_u256(crate::kcache::keccak_cached(slice))
    }
}

#[inline(never)]
unsafe extern "C" fn helper_keccak_slow(ctx: *mut Ctx, gas: u64, off_v: __m256i, len_v: __m256i) -> __m256i {
    unsafe {
        let memory = &mut *(*ctx).memory;
        let (start, len, left) = match memory_region(memory, (*ctx).memory_base, gas, to_u256(off_v), to_u256(len_v)) {
            Some(r) => r,
            None => {
                (*ctx).host_gas = u64::MAX;
                return _mm256_setzero_si256();
            }
        };
        sync_mem(ctx, memory);
        let cost = keccak_cost(len as u64);
        if left < cost {
            (*ctx).host_gas = u64::MAX;
            return _mm256_setzero_si256();
        }
        (*ctx).host_gas = left - cost;
        from_u256(crate::kcache::keccak_cached(&memory[start..start + len]))
    }
}

#[inline(always)]
unsafe fn load_address(address: *const Address) -> __m256i {
    unsafe {
        let bytes = _mm256_maskz_loadu_epi8(0x000f_ffff, address.cast());
        let order = _mm256_setr_epi8(
            19, 18, 17, 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4,
            3, 2, 1, 0, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
        );
        _mm256_permutexvar_epi8(order, bytes)
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_calldataload_tail(ptr: *const u8, rem: usize) -> __m256i {
    unsafe {
        let mut word = [0u8; 32];
        core::ptr::copy_nonoverlapping(ptr, word.as_mut_ptr(), rem);
        from_be_bytes(&word)
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_grow_word(ctx: *mut Ctx, gas: u64, off_v: __m256i) -> *mut u8 {
    unsafe {
        let memory = &mut *(*ctx).memory;
        match memory_word(memory, (*ctx).memory_base, gas, to_u256(off_v)) {
            Some((start, left)) => {
                (*ctx).host_gas = left;
                sync_mem(ctx, memory);
                (*ctx).mem_ptr.add(start - (*ctx).memory_base)
            }
            None => core::ptr::null_mut(),
        }
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_grow_word_u64(ctx: *mut Ctx, gas: u64, offset: u64) -> *mut u8 {
    unsafe {
        let memory = &mut *(*ctx).memory;
        match memory_word(memory, (*ctx).memory_base, gas, U256::from_u64(offset)) {
            Some((start, left)) => {
                (*ctx).host_gas = left;
                sync_mem(ctx, memory);
                (*ctx).mem_ptr.add(start - (*ctx).memory_base)
            }
            None => core::ptr::null_mut(),
        }
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_grow_region(ctx: *mut Ctx, gas: u64, off_v: __m256i, len_v: __m256i) -> bool {
    unsafe {
        let memory = &mut *(*ctx).memory;
        match memory_region(memory, (*ctx).memory_base, gas, to_u256(off_v), to_u256(len_v)) {
            Some((start, size, left)) => {
                (*ctx).tmp_start = start;
                (*ctx).tmp_len = size;
                (*ctx).host_gas = left;
                sync_mem(ctx, memory);
                true
            }
            None => false,
        }
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_mstore8_slow(ctx: *mut Ctx, gas: u64, off_v: __m256i, val: u8) -> bool {
    unsafe {
        let memory = &mut *(*ctx).memory;
        match memory_region(memory, (*ctx).memory_base, gas, to_u256(off_v), U256::ONE) {
            Some((start, _, left)) => {
                (*ctx).host_gas = left;
                memory[start] = val;
                sync_mem(ctx, memory);
                true
            }
            None => false,
        }
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_mcopy(ctx: *mut Ctx, gas: u64, dest_v: __m256i, src_v: __m256i, len_v: __m256i) -> bool {
    unsafe {
        let dest = to_u256(dest_v);
        let source = to_u256(src_v);
        let len = to_u256(len_v);
        let farthest = if dest.gt(source) { dest } else { source };
        let memory = &mut *(*ctx).memory;
        let (_, _, mut left) = match memory_region(memory, (*ctx).memory_base, gas, farthest, len) {
            Some(r) => r,
            None => return false,
        };
        sync_mem(ctx, memory);
        if !len.is_zero() {
            let count = len.low_u64() as usize;
            let cost = copy_cost(count as u64);
            if left < cost {
                return false;
            }
            left -= cost;
            let from = (*ctx).memory_base + (source.low_u64() as usize);
            let to = (*ctx).memory_base + (dest.low_u64() as usize);
            memory.copy_within(from..from + count, to);
        }
        (*ctx).host_gas = left;
        true
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_calldatacopy(ctx: *mut Ctx, gas: u64, dest_v: __m256i, src_v: __m256i, len_v: __m256i) -> bool {
    unsafe {
        let memory = &mut *(*ctx).memory;
        let (start, size, mut left) = match memory_region(memory, (*ctx).memory_base, gas, to_u256(dest_v), to_u256(len_v)) {
            Some(r) => r,
            None => return false,
        };
        sync_mem(ctx, memory);
        let cost = copy_cost(size as u64);
        if left < cost {
            return false;
        }
        left -= cost;
        copy_padded_within(memory, start, size, (*ctx).input_offset, (*ctx).input_len, to_u256(src_v));
        (*ctx).host_gas = left;
        true
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_codecopy(ctx: *mut Ctx, gas: u64, dest_v: __m256i, src_v: __m256i, len_v: __m256i) -> bool {
    unsafe {
        let memory = &mut *(*ctx).memory;
        let (start, size, mut left) = match memory_region(memory, (*ctx).memory_base, gas, to_u256(dest_v), to_u256(len_v)) {
            Some(r) => r,
            None => return false,
        };
        sync_mem(ctx, memory);
        let cost = copy_cost(size as u64);
        if left < cost {
            return false;
        }
        left -= cost;
        let code = core::slice::from_raw_parts((*ctx).code_bytes_ptr, (*ctx).code_bytes_len);
        copy_padded(memory, start, size, code, to_u256(src_v));
        (*ctx).host_gas = left;
        true
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn helper_returndatacopy(ctx: *mut Ctx, gas: u64, dest_v: __m256i, src_v: __m256i, len_v: __m256i) -> u8 {
    unsafe {
        let src = to_u256(src_v);
        let req = to_u256(len_v);
        let avail = (*ctx).return_data_len as u64;
        if !src.fits_u64() || !req.fits_u64() || src.low_u64() > avail || req.low_u64() > avail - src.low_u64() {
            return 2;
        }
        let memory = &mut *(*ctx).memory;
        let (start, size, mut left) = match memory_region(memory, (*ctx).memory_base, gas, to_u256(dest_v), req) {
            Some(r) => r,
            None => return 1,
        };
        sync_mem(ctx, memory);
        let cost = copy_cost(size as u64);
        if left < cost {
            return 1;
        }
        left -= cost;
        let rdata = core::slice::from_raw_parts((*ctx).return_data_ptr, (*ctx).return_data_len);
        copy_padded(memory, start, size, rdata, src);
        (*ctx).host_gas = left;
        0
    }
}

macro_rules! dispatch {
    ($ctx:expr, $next:expr, $sp:expr, $gas:expr, $base:expr, $tos:expr) => {
        return ((*($next)).handler)($ctx, $next, $sp, $gas, $base, $tos)
    };
}

macro_rules! next {
    ($ctx:expr, $ip:expr, $sp:expr, $gas:expr, $base:expr, $tos:expr) => {{
        let next = $ip.add(1);
        dispatch!($ctx, next, $sp, $gas, $base, $tos);
    }};
}

macro_rules! enter_packed {
    ($ctx:expr, $gas:ident, $sp:expr, $base:expr, $packed:expr) => {{
        let packed: u64 = $packed;
        let cost = packed & GAS_MASK;
        if $gas < cost {
            return halt($ctx, HaltReason::OutOfGas);
        }
        $gas -= cost;
        let d = depth($sp, $base);
        if d < (((packed >> REQUIRED_SHIFT) & HEIGHT_MASK) as usize) {
            return halt($ctx, HaltReason::StackUnderflow);
        }
        if d + (((packed >> GROWTH_SHIFT) & HEIGHT_MASK) as usize) > STACK_LIMIT {
            return halt($ctx, HaltReason::StackOverflow);
        }
    }};
}

macro_rules! take_static {
    ($ctx:expr, $ip:expr, $sp:expr, $gas:ident, $base:expr, $tos:expr, $packed:expr) => {{
        let packed: u64 = $packed;
        let cost = packed & JUMP_GAS_MASK;
        if $gas < cost {
            return halt($ctx, HaltReason::OutOfGas);
        }
        $gas -= cost;
        let d = depth($sp, $base);
        if d < (((packed >> JUMP_REQ_SHIFT) & HEIGHT_MASK) as usize) {
            return halt($ctx, HaltReason::StackUnderflow);
        }
        if d + (((packed >> JUMP_GROW_SHIFT) & HEIGHT_MASK) as usize) > STACK_LIMIT {
            return halt($ctx, HaltReason::StackOverflow);
        }
        let target = $ip.offset(((packed as i64) >> JUMP_DELTA_SHIFT) as isize);
        dispatch!($ctx, target, $sp, $gas, $base, $tos);
    }};
}

macro_rules! branch_static {
    ($ctx:expr, $ip:expr, $sp:expr, $gas:ident, $base:expr, $tos:expr, $cond:expr) => {{
        if $cond {
            take_static!($ctx, $ip, $sp, $gas, $base, $tos, (*$ip).imm);
        } else {
            let fall = $ip.add(1);
            enter_packed!($ctx, $gas, $sp, $base, (*fall).imm);
            let target = $ip.add(2);
            dispatch!($ctx, target, $sp, $gas, $base, $tos);
        }
    }};
}

unsafe extern "C" fn op_block_enter(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        enter_packed!(ctx, gas, sp, base, (*ip).imm);
        next!(ctx, ip, sp, gas, base, tos);
    }
}

unsafe extern "C" fn op_jump_static(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        take_static!(ctx, ip, sp, gas, base, tos, (*ip).imm);
    }
}

unsafe extern "C" fn op_jumpi_static(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let cond = !is_zero(tos);
        let sp = sp.sub(1);
        let tos = load(sp.sub(1));
        branch_static!(ctx, ip, sp, gas, base, tos, cond);
    }
}

unsafe extern "C" fn op_jumpi_zero_static(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let cond = is_zero(tos);
        let sp = sp.sub(1);
        let tos = load(sp.sub(1));
        branch_static!(ctx, ip, sp, gas, base, tos, cond);
    }
}

unsafe extern "C" fn op_jumpi_invalid(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let cond = !is_zero(tos);
        let sp = sp.sub(1);
        if cond {
            return halt(ctx, HaltReason::InvalidJump);
        }
        let tos = load(sp.sub(1));
        let fall = ip.add(1);
        enter_packed!(ctx, gas, sp, base, (*fall).imm);
        let target = ip.add(2);
        dispatch!(ctx, target, sp, gas, base, tos);
    }
}

unsafe extern "C" fn op_halt_invalid_jump(
    ctx: *mut Ctx,
    _ip: *const ThreadInst,
    _sp: *mut U256,
    _gas: u64,
    _base: *mut U256,
    _tos: __m256i,
) {
    unsafe { halt(ctx, HaltReason::InvalidJump) }
}

unsafe extern "C" fn op_invalid(
    ctx: *mut Ctx,
    _ip: *const ThreadInst,
    _sp: *mut U256,
    _gas: u64,
    _base: *mut U256,
    _tos: __m256i,
) {
    unsafe { halt(ctx, HaltReason::InvalidOpcode) }
}

unsafe extern "C" fn op_dup_jumpi_static<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let v = if N == 1 { tos } else { load(sp.sub(N)) };
        branch_static!(ctx, ip, sp, gas, base, tos, !is_zero(v));
    }
}

unsafe extern "C" fn op_dup_jumpi_zero_static<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let v = if N == 1 { tos } else { load(sp.sub(N)) };
        branch_static!(ctx, ip, sp, gas, base, tos, is_zero(v));
    }
}

macro_rules! cmp_jumpi_handler {
    ($name:ident, $pred:expr) => {
        unsafe extern "C" fn $name(
            ctx: *mut Ctx,
            ip: *const ThreadInst,
            sp: *mut U256,
            mut gas: u64,
            base: *mut U256,
            tos: __m256i,
        ) {
            unsafe {
                let b = load(sp.sub(2));
                let cond = $pred(tos, b);
                let sp = sp.sub(2);
                let tos = load(sp.sub(1));
                branch_static!(ctx, ip, sp, gas, base, tos, cond);
            }
        }
    };
}

cmp_jumpi_handler!(op_lt_jumpi_static, |a, b| lt256(a, b));
cmp_jumpi_handler!(op_gt_jumpi_static, |a, b| lt256(b, a));
cmp_jumpi_handler!(op_slt_jumpi_static, |a, b| slt256(a, b));
cmp_jumpi_handler!(op_sgt_jumpi_static, |a, b| slt256(b, a));
cmp_jumpi_handler!(op_eq_jumpi_static, |a, b| eq256(a, b));
cmp_jumpi_handler!(op_ge_jumpi_static, |a, b| !lt256(a, b));
cmp_jumpi_handler!(op_le_jumpi_static, |a, b| !lt256(b, a));
cmp_jumpi_handler!(op_sge_jumpi_static, |a, b| !slt256(a, b));
cmp_jumpi_handler!(op_sle_jumpi_static, |a, b| !slt256(b, a));
cmp_jumpi_handler!(op_ne_jumpi_static, |a, b| !eq256(a, b));

unsafe extern "C" fn op_push0(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, _mm256_setzero_si256());
    }
}

unsafe extern "C" fn op_push_small(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, from_u64((*ip).imm));
    }
}

unsafe extern "C" fn op_push_wide(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        let val = _mm256_loadu_si256((*ctx).pool_ptr.add((*ip).imm as usize).cast());
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_push_pair32(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let packed = (*ip).imm;
        store(sp.sub(1), tos);
        store(sp, from_u64(packed & 0xffff_ffff));
        next!(ctx, ip, sp.add(2), gas, base, from_u64(packed >> 32));
    }
}

unsafe extern "C" fn op_dup<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        let val = if N == 1 { tos } else { load(sp.sub(N)) };
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_swap<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let slot = sp.sub(N + 1);
        let old = load(slot);
        store(slot, tos);
        next!(ctx, ip, sp, gas, base, old);
    }
}

unsafe extern "C" fn op_shuffle<const OP: u8>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        match shuffle(OP, ((*ip).imm >> 32) as u8, &mut *base.cast::<[U256; STACK_LIMIT]>(), depth(sp, base)) {
            Ok(height) => {
                let sp = base.add(height);
                next!(ctx, ip, sp, gas, base, load(sp.sub(1)));
            }
            Err(reason) => halt(ctx, reason),
        }
    }
}

unsafe extern "C" fn op_swap_pop<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if N == 1 {
            next!(ctx, ip, sp.sub(1), gas, base, tos);
        } else {
            store(sp.sub(N + 1), tos);
            let new_tos = load(sp.sub(2));
            next!(ctx, ip, sp.sub(1), gas, base, new_tos);
        }
    }
}

unsafe extern "C" fn op_pop(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    _tos: __m256i,
) {
    unsafe {
        let sp = sp.sub(1);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, gas, base, tos);
    }
}

unsafe extern "C" fn op_pop_n(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    _tos: __m256i,
) {
    unsafe {
        let sp = sp.sub((*ip).imm as usize);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, gas, base, tos);
    }
}

unsafe extern "C" fn op_add(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = add256(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_sub(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = sub256(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_mul(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let b = *sp.sub(2);
        let a = to_u256(tos);
        let tos = from_u256(a.mul(b));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_div(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_div(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_sdiv(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_sdiv(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_rem(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_rem(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_smod(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_smod(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_addmod(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_addmod(tos, load(sp.sub(2)), load(sp.sub(3)));
        next!(ctx, ip, sp.sub(2), gas, base, tos);
    }
}

unsafe extern "C" fn op_mulmod(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_mulmod(tos, load(sp.sub(2)), load(sp.sub(3)));
        next!(ctx, ip, sp.sub(2), gas, base, tos);
    }
}

unsafe extern "C" fn op_exp(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let res = helper_exp(ctx, gas, tos, load(sp.sub(2)));
        let left = (*ctx).host_gas;
        if left == u64::MAX {
            return halt(ctx, HaltReason::OutOfGas);
        }
        next!(ctx, ip, sp.sub(1), left, base, res);
    }
}

unsafe extern "C" fn op_signextend(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = helper_signextend(tos, load(sp.sub(2)));
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_lt(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = from_u64(lt256(tos, load(sp.sub(2))) as u64);
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_gt(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = from_u64(lt256(load(sp.sub(2)), tos) as u64);
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_slt(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = from_u64(slt256(tos, load(sp.sub(2))) as u64);
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_sgt(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = from_u64(slt256(load(sp.sub(2)), tos) as u64);
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_eq(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let tos = from_u64(eq256(tos, load(sp.sub(2))) as u64);
        next!(ctx, ip, sp.sub(1), gas, base, tos);
    }
}

unsafe extern "C" fn op_iszero(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, from_u64(is_zero(tos) as u64));
    }
}

unsafe extern "C" fn op_and(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp.sub(1), gas, base, _mm256_and_si256(tos, load(sp.sub(2))));
    }
}

unsafe extern "C" fn op_or(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp.sub(1), gas, base, _mm256_or_si256(tos, load(sp.sub(2))));
    }
}

unsafe extern "C" fn op_xor(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp.sub(1), gas, base, _mm256_xor_si256(tos, load(sp.sub(2))));
    }
}

unsafe extern "C" fn op_not(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, _mm256_xor_si256(tos, _mm256_set1_epi64x(-1)));
    }
}

unsafe extern "C" fn op_byte(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let idx = low_u64(tos);
        let value = to_u256(load(sp.sub(2)));
        let res = if fits_u64(tos) && idx < 32 {
            let from_low = 31 - (idx as usize);
            let shift = ((from_low % 8) * 8) as u32;
            (value.0[from_low / 8] >> shift) & 0xff
        } else {
            0
        };
        next!(ctx, ip, sp.sub(1), gas, base, from_u64(res));
    }
}

unsafe extern "C" fn op_shl(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let amt = low_u64(tos);
        let target = load(sp.sub(2));
        let res = if fits_u64(tos) && amt < 256 {
            shl256(target, amt as u8)
        } else {
            _mm256_setzero_si256()
        };
        next!(ctx, ip, sp.sub(1), gas, base, res);
    }
}

unsafe extern "C" fn op_shr(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let amt = low_u64(tos);
        let target = load(sp.sub(2));
        let res = if fits_u64(tos) && amt < 256 {
            shr256(target, _mm256_setzero_si256(), amt as u8)
        } else {
            _mm256_setzero_si256()
        };
        next!(ctx, ip, sp.sub(1), gas, base, res);
    }
}

unsafe extern "C" fn op_sar(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let amt = low_u64(tos);
        let target = load(sp.sub(2));
        let sign = _mm256_permute4x64_epi64::<0xff>(_mm256_srai_epi64::<63>(target));
        let res = if fits_u64(tos) && amt < 256 { shr256(target, sign, amt as u8) } else { sign };
        next!(ctx, ip, sp.sub(1), gas, base, res);
    }
}

unsafe extern "C" fn op_clz(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if !(*ctx).clz {
            return halt(ctx, HaltReason::InvalidOpcode);
        }
        let res = to_u256(tos).leading_zeros() as u64;
        next!(ctx, ip, sp, gas, base, from_u64(res));
    }
}

unsafe extern "C" fn op_add_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, add_word(tos, (*ip).imm));
    }
}

unsafe extern "C" fn op_sub_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, sub_word(tos, (*ip).imm));
    }
}

unsafe extern "C" fn op_rsub_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, sub256(from_u64((*ip).imm), tos));
    }
}

unsafe extern "C" fn op_mul_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let res = from_u256(to_u256(tos).mul_u64((*ip).imm).0);
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_and_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, from_u64(low_u64(tos) & (*ip).imm));
    }
}

unsafe extern "C" fn op_or_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, _mm256_or_si256(tos, from_u64((*ip).imm)));
    }
}

unsafe extern "C" fn op_xor_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, _mm256_xor_si256(tos, from_u64((*ip).imm)));
    }
}

unsafe extern "C" fn op_shl_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let amt = (*ip).imm;
        let res = if amt < 256 { shl256(tos, amt as u8) } else { _mm256_setzero_si256() };
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_shr_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let amt = (*ip).imm;
        let res = if amt < 256 { shr256(tos, _mm256_setzero_si256(), amt as u8) } else { _mm256_setzero_si256() };
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_sar_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let amt = (*ip).imm;
        let sign = _mm256_permute4x64_epi64::<0xff>(_mm256_srai_epi64::<63>(tos));
        let res = if amt < 256 { shr256(tos, sign, amt as u8) } else { sign };
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_eq_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let eq = fits_u64(tos) && low_u64(tos) == (*ip).imm;
        next!(ctx, ip, sp, gas, base, from_u64(eq as u64));
    }
}

unsafe extern "C" fn op_lt_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let lt = fits_u64(tos) && low_u64(tos) < (*ip).imm;
        next!(ctx, ip, sp, gas, base, from_u64(lt as u64));
    }
}

unsafe extern "C" fn op_gt_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let gt = !fits_u64(tos) || low_u64(tos) > (*ip).imm;
        next!(ctx, ip, sp, gas, base, from_u64(gt as u64));
    }
}

unsafe extern "C" fn op_div_const(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let res = helper_div_const((*ctx).divisors_ptr.add((*ip).imm as usize), tos);
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_mod_const(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let res = helper_mod_const((*ctx).divisors_ptr.add((*ip).imm as usize), tos);
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_set_zero(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    _tos: __m256i,
) {
    unsafe {
        next!(ctx, ip, sp, gas, base, _mm256_setzero_si256());
    }
}

unsafe extern "C" fn op_dup_add<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let a = if N == 1 { tos } else { load(sp.sub(N)) };
        next!(ctx, ip, sp, gas, base, add256(a, tos));
    }
}

unsafe extern "C" fn op_dup_sub<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let a = if N == 1 { tos } else { load(sp.sub(N)) };
        next!(ctx, ip, sp, gas, base, sub256(a, tos));
    }
}

unsafe extern "C" fn op_dup_mul<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let b = to_u256(tos);
        let a = if N == 1 { b } else { *sp.sub(N) };
        next!(ctx, ip, sp, gas, base, from_u256(a.mul(b)));
    }
}

unsafe extern "C" fn op_dup_and<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let a = if N == 1 { tos } else { load(sp.sub(N)) };
        next!(ctx, ip, sp, gas, base, _mm256_and_si256(a, tos));
    }
}

unsafe extern "C" fn op_dup_or<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let a = if N == 1 { tos } else { load(sp.sub(N)) };
        next!(ctx, ip, sp, gas, base, _mm256_or_si256(a, tos));
    }
}

unsafe extern "C" fn op_dup_xor<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let a = if N == 1 { tos } else { load(sp.sub(N)) };
        next!(ctx, ip, sp, gas, base, _mm256_xor_si256(a, tos));
    }
}

unsafe extern "C" fn op_push_dup_add<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let a = if N == 1 { tos } else { load(sp.sub(N)) };
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, add_word(a, (*ip).imm));
    }
}

#[cold]
unsafe extern "C" fn op_mload_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let ptr = helper_grow_word(ctx, gas, tos);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let val = reverse_bytes(_mm256_loadu_si256(ptr.cast()));
        next!(ctx, ip, sp, (*ctx).host_gas, base, val);
    }
}

unsafe extern "C" fn op_mload(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = low_u64(tos);
        if fits_u64(tos) && offset < (*ctx).mem_word_limit {
            let val = reverse_bytes(_mm256_loadu_si256((*ctx).mem_ptr.add(offset as usize).cast()));
            next!(ctx, ip, sp, gas, base, val);
        }
        return op_mload_slow(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_mstore_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let ptr = helper_grow_word(ctx, gas, tos);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        _mm256_storeu_si256(ptr.cast(), reverse_bytes(load(sp.sub(2))));
        let sp = sp.sub(2);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_mstore(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = low_u64(tos);
        if fits_u64(tos) && offset < (*ctx).mem_word_limit {
            _mm256_storeu_si256((*ctx).mem_ptr.add(offset as usize).cast(), reverse_bytes(load(sp.sub(2))));
            let sp = sp.sub(2);
            let tos = load(sp.sub(1));
            next!(ctx, ip, sp, gas, base, tos);
        }
        return op_mstore_slow(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_mload_imm_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let ptr = helper_grow_word_u64(ctx, gas, (*ip).imm);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        store(sp.sub(1), tos);
        let val = reverse_bytes(_mm256_loadu_si256(ptr.cast()));
        next!(ctx, ip, sp.add(1), (*ctx).host_gas, base, val);
    }
}

unsafe extern "C" fn op_mload_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = (*ip).imm;
        if offset < (*ctx).mem_word_limit {
            store(sp.sub(1), tos);
            let val = reverse_bytes(_mm256_loadu_si256((*ctx).mem_ptr.add(offset as usize).cast()));
            next!(ctx, ip, sp.add(1), gas, base, val);
        }
        return op_mload_imm_slow(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_mstore_imm_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let ptr = helper_grow_word_u64(ctx, gas, (*ip).imm);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        _mm256_storeu_si256(ptr.cast(), reverse_bytes(tos));
        let sp = sp.sub(1);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_mstore_imm(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = (*ip).imm;
        if offset < (*ctx).mem_word_limit {
            _mm256_storeu_si256((*ctx).mem_ptr.add(offset as usize).cast(), reverse_bytes(tos));
            let sp = sp.sub(1);
            let tos = load(sp.sub(1));
            next!(ctx, ip, sp, gas, base, tos);
        }
        return op_mstore_imm_slow(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_push_dup_mload_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = (*ip).imm;
        let ptr = helper_grow_word_u64(ctx, gas, offset);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        store(sp.sub(1), tos);
        store(sp, from_u64(offset));
        let val = reverse_bytes(_mm256_loadu_si256(ptr.cast()));
        next!(ctx, ip, sp.add(2), (*ctx).host_gas, base, val);
    }
}

unsafe extern "C" fn op_push_dup_mload(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = (*ip).imm;
        if offset < (*ctx).mem_word_limit {
            store(sp.sub(1), tos);
            store(sp, from_u64(offset));
            let val = reverse_bytes(_mm256_loadu_si256((*ctx).mem_ptr.add(offset as usize).cast()));
            next!(ctx, ip, sp.add(2), gas, base, val);
        }
        return op_push_dup_mload_slow(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_dup_mload_slow<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let off_v = if N == 1 { tos } else { load(sp.sub(N)) };
        let ptr = helper_grow_word(ctx, gas, off_v);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        store(sp.sub(1), tos);
        let val = reverse_bytes(_mm256_loadu_si256(ptr.cast()));
        next!(ctx, ip, sp.add(1), (*ctx).host_gas, base, val);
    }
}

unsafe extern "C" fn op_dup_mload<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let off_v = if N == 1 { tos } else { load(sp.sub(N)) };
        let offset = low_u64(off_v);
        if fits_u64(off_v) && offset < (*ctx).mem_word_limit {
            store(sp.sub(1), tos);
            let val = reverse_bytes(_mm256_loadu_si256((*ctx).mem_ptr.add(offset as usize).cast()));
            next!(ctx, ip, sp.add(1), gas, base, val);
        }
        return op_dup_mload_slow::<N>(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_dup_mstore_slow<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let off_v = if N == 1 { tos } else { load(sp.sub(N)) };
        let ptr = helper_grow_word(ctx, gas, off_v);
        if ptr.is_null() {
            return halt(ctx, HaltReason::OutOfGas);
        }
        _mm256_storeu_si256(ptr.cast(), reverse_bytes(tos));
        let sp = sp.sub(1);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_dup_mstore<const N: usize>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let off_v = if N == 1 { tos } else { load(sp.sub(N)) };
        let offset = low_u64(off_v);
        if fits_u64(off_v) && offset < (*ctx).mem_word_limit {
            _mm256_storeu_si256((*ctx).mem_ptr.add(offset as usize).cast(), reverse_bytes(tos));
            let sp = sp.sub(1);
            let tos = load(sp.sub(1));
            next!(ctx, ip, sp, gas, base, tos);
        }
        return op_dup_mstore_slow::<N>(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_mstore8_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let value = low_u64(load(sp.sub(2))) as u8;
        if !helper_mstore8_slow(ctx, gas, tos, value) {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let sp = sp.sub(2);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_mstore8(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = low_u64(tos);
        if fits_u64(tos) && offset < ((*ctx).mem_len as u64) {
            *(*ctx).mem_ptr.add(offset as usize) = low_u64(load(sp.sub(2))) as u8;
            let sp = sp.sub(2);
            let tos = load(sp.sub(1));
            next!(ctx, ip, sp, gas, base, tos);
        }
        return op_mstore8_slow(ctx, ip, sp, gas, base, tos);
    }
}

unsafe extern "C" fn op_mcopy(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if !helper_mcopy(ctx, gas, tos, load(sp.sub(2)), load(sp.sub(3))) {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let sp = sp.sub(3);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

#[cold]
unsafe extern "C" fn op_keccak256_slow(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let res = helper_keccak_slow(ctx, gas, tos, load(sp.sub(2)));
        let left = (*ctx).host_gas;
        if left == u64::MAX {
            return halt(ctx, HaltReason::OutOfGas);
        }
        next!(ctx, ip, sp.sub(1), left, base, res);
    }
}

unsafe extern "C" fn op_keccak256(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let len_v = load(sp.sub(2));
        let len_u = low_u64(len_v);
        if len_u == 0 && fits_u64(len_v) {
            let res = helper_keccak(core::ptr::null(), 0);
            next!(ctx, ip, sp.sub(1), gas, base, res);
        }
        let off_u = low_u64(tos);
        if fits_u64(tos) && fits_u64(len_v) && off_u.checked_add(len_u).is_some_and(|e| e <= (*ctx).mem_len as u64) {
            let cost = keccak_cost(len_u);
            if gas < cost {
                return halt(ctx, HaltReason::OutOfGas);
            }
            let res = helper_keccak((*ctx).mem_ptr.add(off_u as usize), len_u as usize);
            next!(ctx, ip, sp.sub(1), gas - cost, base, res);
        }
        return op_keccak256_slow(ctx, ip, sp, gas, base, tos);
    }
}

#[cold]
#[inline(never)]
unsafe extern "C" fn op_calldataload_tail(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = low_u64(tos) as usize;
        let word = helper_calldataload_tail((*ctx).input_ptr.add(offset), (*ctx).input_len - offset);
        next!(ctx, ip, sp, gas, base, word);
    }
}

unsafe extern "C" fn op_calldataload(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let offset = low_u64(tos) as usize;
        if !fits_u64(tos) || offset >= (*ctx).input_len {
            next!(ctx, ip, sp, gas, base, _mm256_setzero_si256());
        }
        if (*ctx).input_len - offset < 32 {
            return op_calldataload_tail(ctx, ip, sp, gas, base, tos);
        }
        let word = _mm256_loadu_si256((*ctx).input_ptr.add(offset).cast());
        next!(ctx, ip, sp, gas, base, reverse_bytes(word));
    }
}

unsafe extern "C" fn op_calldatasize(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, from_u64((*ctx).input_len as u64));
    }
}

unsafe extern "C" fn op_calldatacopy(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if !helper_calldatacopy(ctx, gas, tos, load(sp.sub(2)), load(sp.sub(3))) {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let sp = sp.sub(3);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_codecopy(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if !helper_codecopy(ctx, gas, tos, load(sp.sub(2)), load(sp.sub(3))) {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let sp = sp.sub(3);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_returndatasize(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, from_u64((*ctx).return_data_len as u64));
    }
}

unsafe extern "C" fn op_returndatacopy(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let rc = helper_returndatacopy(ctx, gas, tos, load(sp.sub(2)), load(sp.sub(3)));
        if rc != 0 {
            return halt(ctx, if rc == 2 { HaltReason::ReturnDataOutOfBounds } else { HaltReason::OutOfGas });
        }
        let sp = sp.sub(3);
        let tos = load(sp.sub(1));
        next!(ctx, ip, sp, (*ctx).host_gas, base, tos);
    }
}

unsafe extern "C" fn op_address(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let val = load_address(&(*(*ctx).frame).address);
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_origin(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let val = load_address(&(*(*ctx).env).tx.origin);
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_caller(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let val = load_address(&(*(*ctx).frame).caller);
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_callvalue(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let val = _mm256_loadu_si256((&(*(*ctx).frame).value as *const U256).cast());
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_gasprice(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let val = _mm256_loadu_si256((&(*(*ctx).env).tx.gas_price as *const U256).cast());
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_chainid(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, from_u64((*(*ctx).env).chain_id));
    }
}

unsafe extern "C" fn op_basefee(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let val = _mm256_loadu_si256((&(*(*ctx).env).block.basefee as *const U256).cast());
        next!(ctx, ip, sp.add(1), gas, base, val);
    }
}

unsafe extern "C" fn op_blobhash(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        let hashes = &(&*(*ctx).env).tx.blob_hashes;
        let idx = low_u64(tos);
        let res = if fits_u64(tos) && idx < (hashes.len() as u64) {
            from_be_bytes(&hashes[idx as usize])
        } else {
            _mm256_setzero_si256()
        };
        next!(ctx, ip, sp, gas, base, res);
    }
}

unsafe extern "C" fn op_msize(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        next!(ctx, ip, sp.add(1), gas, base, from_u64((*ctx).mem_len as u64));
    }
}

unsafe extern "C" fn op_gas(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, mut gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        store(sp.sub(1), tos);
        let sp = sp.add(1);
        let tos = from_u64(gas);
        let fall = ip.add(1);
        enter_packed!(ctx, gas, sp, base, (*fall).imm);
        let target = ip.add(2);
        dispatch!(ctx, target, sp, gas, base, tos);
    }
}

unsafe extern "C" fn op_jump_dyn(
    ctx: *mut Ctx,
    _ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if !fits_u64(tos) {
            return halt(ctx, HaltReason::InvalidJump);
        }
        let dest = low_u64(tos) as usize;
        let sp = sp.sub(1);
        let tos = load(sp.sub(1));
        match (&*(*ctx).blocks).rank_and_block(dest) {
            Some((rank, landed)) => {
                if (landed & JUMPDEST_FLAG) == 0 {
                    return halt(ctx, HaltReason::InvalidJump);
                }
                enter_packed!(ctx, gas, sp, base, landed);
                let target = (*ctx).insts_ptr.add(*(*ctx).block_ips_ptr.add(rank as usize) as usize);
                dispatch!(ctx, target, sp, gas, base, tos);
            }
            None => halt(ctx, HaltReason::InvalidJump),
        }
    }
}

unsafe extern "C" fn op_jumpi_dyn(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    mut gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        let cond = !is_zero(load(sp.sub(2)));
        let sp = sp.sub(2);
        if !cond {
            let tos = load(sp.sub(1));
            let fall = ip.add(1);
            enter_packed!(ctx, gas, sp, base, (*fall).imm);
            let target = ip.add(2);
            dispatch!(ctx, target, sp, gas, base, tos);
        }
        if !fits_u64(tos) {
            return halt(ctx, HaltReason::InvalidJump);
        }
        let dest = low_u64(tos) as usize;
        let tos = load(sp.sub(1));
        match (&*(*ctx).blocks).rank_and_block(dest) {
            Some((rank, landed)) => {
                if (landed & JUMPDEST_FLAG) == 0 {
                    return halt(ctx, HaltReason::InvalidJump);
                }
                enter_packed!(ctx, gas, sp, base, landed);
                let target = (*ctx).insts_ptr.add(*(*ctx).block_ips_ptr.add(rank as usize) as usize);
                dispatch!(ctx, target, sp, gas, base, tos);
            }
            None => halt(ctx, HaltReason::InvalidJump),
        }
    }
}

unsafe extern "C" fn op_stop(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe { leave_step(ctx, (*ip).imm as usize, sp, base, gas, tos, Step::Stop) }
}

unsafe extern "C" fn op_return(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        if !helper_grow_region(ctx, gas, tos, load(sp.sub(2))) {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let sp = sp.sub(2);
        let tos = load(sp.sub(1));
        leave_step(ctx, (*ip).imm as usize, sp, base, (*ctx).host_gas, tos, Step::Return { offset: (*ctx).tmp_start, len: (*ctx).tmp_len });
    }
}

unsafe extern "C" fn op_revert(ctx: *mut Ctx, ip: *const ThreadInst, sp: *mut U256, gas: u64, base: *mut U256, tos: __m256i) {
    unsafe {
        if !helper_grow_region(ctx, gas, tos, load(sp.sub(2))) {
            return halt(ctx, HaltReason::OutOfGas);
        }
        let sp = sp.sub(2);
        let tos = load(sp.sub(1));
        leave_step(ctx, (*ip).imm as usize, sp, base, (*ctx).host_gas, tos, Step::Revert { offset: (*ctx).tmp_start, len: (*ctx).tmp_len });
    }
}

unsafe extern "C" fn op_host<const OP: u8>(
    ctx: *mut Ctx,
    ip: *const ThreadInst,
    sp: *mut U256,
    gas: u64,
    base: *mut U256,
    tos: __m256i,
) {
    unsafe {
        if sp > base {
            store(sp.sub(1), tos);
        }
        if !((*ctx).host_fn)((*ctx).host_data, ctx, sp, gas, OP, (*ip).imm as u32) {
            return;
        }
        let new_sp = (*ctx).host_sp;
        let new_gas = (*ctx).host_gas;
        let new_tos = load(new_sp.sub(1));
        next!(ctx, ip, new_sp, new_gas, base, new_tos);
    }
}

unsafe fn host_dispatch<D: Database, P: PrecompileSet, N: NativeSet>(
    data: *mut (),
    ctx: *mut Ctx,
    sp_ptr: *mut U256,
    mut gas: u64,
    op: u8,
    pc_after: u32,
) -> bool {
    unsafe {
        let h = &mut *(data as *mut HostState<'_, '_, D, P, N>);
        let stack = &mut *h.stack;
        let entry_sp = (sp_ptr as usize - h.stack as usize) >> 5;
        let mut sp = entry_sp;
        let frame = &mut *h.frame;
        let memory_base = frame.memory_base;
        let memory = &mut *h.memory;
        let return_data = h.return_data;
        let journal = &mut *h.journal;
        let env = h.env;
        let spec = h.spec;
        let table = h.table;
        let precompiles = h.precompiles;
        let natives = h.natives;
        let backdrop = &mut *h.backdrop;

        macro_rules! bail {
            ($step:expr) => {{
                (*ctx).exit_step = $step;
                return false;
            }};
        }

        macro_rules! leave_host {
            ($step:expr) => {{
                frame.pc = pc_after as usize;
                frame.sp = sp;
                frame.gas = gas;
                (*ctx).exit_step = $step;
                return false;
            }};
        }

        macro_rules! charge_h {
            ($amount:expr) => {{
                let amount: u64 = $amount;
                if gas < amount {
                    bail!(Step::Halt(HaltReason::OutOfGas));
                }
                gas -= amount;
            }};
        }

        macro_rules! region_h {
            ($offset:expr, $len:expr) => {{
                match memory_region(memory, memory_base, gas, $offset, $len) {
                    Some((start, len, left)) => {
                        gas = left;
                        sync_mem(ctx, memory);
                        (start, len)
                    }
                    None => bail!(Step::Halt(HaltReason::OutOfGas)),
                }
            }};
        }

        macro_rules! ahead_h {
            ($sp_cur:expr, $gas_cur:expr) => {
                run_ahead(
                    Stall {
                        frame,
                        pc: (pc_after as usize).wrapping_sub(1),
                        sp: $sp_cur,
                        gas: $gas_cur,
                        stack,
                        memory: memory.as_slice(),
                        return_data,
                    },
                    journal,
                    Rules { env, spec, table, precompiles, natives },
                    backdrop,
                )
            };
        }

        macro_rules! reach_h {
            ($sp_cur:expr, $address:expr, $owed:expr) => {{
                let address: &Address = $address;
                let mut stalled = false;
                let account = match journal.held_account(address) {
                    Some(account) => account,
                    None => {
                        if journal.db.stalls(address, None) {
                            let owed: u64 = $owed;
                            if gas >= owed {
                                ahead_h!($sp_cur, gas - owed);
                            }
                            stalled = true;
                        }
                        if journal.account_count() >= u32::MAX as usize {
                            bail!(Step::Astray);
                        }
                        journal.fetch_account(address)
                    }
                };
                (account, access_held(journal, precompiles, natives, account, address), stalled)
            }};
        }

        match op {
            0xc0..=0xcc => {
                (frame.pc, frame.sp, frame.gas) = (pc_after as usize, sp, gas);
                let mut scene = Scene {
                    frame: &mut *frame,
                    stack,
                    memory: &mut *memory,
                    return_data,
                    journal,
                    env,
                    spec,
                    table,
                    precompiles,
                    natives,
                    backdrop,
                };
                if let Some(step) = act::<D, P, N, false>(op, &mut scene) {
                    bail!(step);
                }
                (sp, gas) = (frame.sp, frame.gas);
                sync_mem(ctx, memory);
            }
            0x4b => {
                journal.note_env(ENV_TIMESTAMP);
                slot::put_low(&mut stack[sp], env.block.slot_number);
                sp += 1;
            }
            0x31 => {
                let address = word_to_address(stack[sp - 1]);
                let (account, cost, stalled) = reach_h!(sp, &address, 0);
                charge_h!(cost);
                slot::put(&mut stack[sp - 1], journal.balance(account));
                if stalled {
                    leave_host!(Step::Resume);
                }
            }
            0x3b => {
                let address = word_to_address(stack[sp - 1]);
                let (account, cost, stalled) = reach_h!(sp, &address, 0);
                charge_h!(cost);
                let target_code = journal.code(account);
                slot::put_low(&mut stack[sp - 1], target_code.len() as u64);
                if stalled {
                    leave_host!(Step::Resume);
                }
            }
            0x3c => {
                let address = word_to_address(stack[sp - 1]);
                let source_offset = stack[sp - 3];
                let (account, cost, stalled) = reach_h!(sp, &address, 0);
                charge_h!(cost);
                let (start, len) = region_h!(stack[sp - 2], stack[sp - 4]);
                charge_h!(copy_cost(len as u64));
                let target_code = journal.code(account);
                copy_padded(memory, start, len, target_code.bytes(), source_offset);
                sp -= 4;
                if stalled {
                    leave_host!(Step::Resume);
                }
            }
            0x3f => {
                let address = word_to_address(stack[sp - 1]);
                let (account, cost, stalled) = reach_h!(sp, &address, 0);
                charge_h!(cost);
                if journal.is_empty(account) {
                    slot::put_low(&mut stack[sp - 1], 0);
                } else {
                    let code_hash = journal.code_hash(account);
                    slot::put(&mut stack[sp - 1], U256::from_be_bytes(&code_hash));
                }
                if stalled {
                    leave_host!(Step::Resume);
                }
            }
            0x40 => {
                journal.note_env(ENV_NUMBER);
                let requested = stack[sp - 1];
                let current = env.block.number;
                let mut result = U256::ZERO;
                if requested.fits_u64() {
                    let number = requested.low_u64();
                    if number < current && current - number <= 256 {
                        let block_hash = journal.db.block_hash(number);
                        result = U256::from_be_bytes(&block_hash);
                    }
                }
                slot::put(&mut stack[sp - 1], result);
            }
            0x41 => {
                journal.note_env(ENV_COINBASE);
                slot::put(&mut stack[sp], address_to_word(&env.block.coinbase));
                sp += 1;
            }
            0x42 => {
                journal.note_env(ENV_TIMESTAMP);
                slot::put_low(&mut stack[sp], env.block.timestamp);
                sp += 1;
            }
            0x43 => {
                journal.note_env(ENV_NUMBER);
                slot::put_low(&mut stack[sp], env.block.number);
                sp += 1;
            }
            0x44 => {
                journal.note_env(ENV_PREVRANDAO);
                slot::put(&mut stack[sp], U256::from_be_bytes(&env.block.prevrandao));
                sp += 1;
            }
            0x45 => {
                journal.note_env(ENV_GAS_LIMIT);
                slot::put_low(&mut stack[sp], env.block.gas_limit);
                sp += 1;
            }
            0x47 => {
                slot::put(&mut stack[sp], journal.balance(frame.account));
                sp += 1;
            }
            0x4a => {
                journal.note_env(ENV_BLOB_BASEFEE);
                slot::put(&mut stack[sp], env.block.blob_basefee);
                sp += 1;
            }
            0x54 => {
                let key = stack[sp - 1];
                let mut stalled = false;
                let slot_idx = match journal.held_slot(frame.account, key) {
                    Some(slot_idx) => slot_idx,
                    None => {
                        if journal.slot_stalls(frame.account, key) {
                            ahead_h!(sp, gas);
                            stalled = true;
                        }
                        if journal.slot_count(frame.account) >= u32::MAX as usize {
                            bail!(Step::Astray);
                        }
                        journal.fetch_slot(frame.account, key)
                    }
                };
                let (value, cold) = journal.sload_at(frame.account, slot_idx);
                charge_h!(if cold { COLD_SLOAD } else { WARM_ACCESS });
                slot::put(&mut stack[sp - 1], value);
                if stalled {
                    leave_host!(Step::Resume);
                }
            }
            0x55 => {
                if frame.is_static {
                    bail!(Step::Halt(HaltReason::WriteProtection));
                }
                if gas <= SSTORE_SENTRY {
                    bail!(Step::Halt(HaltReason::OutOfGas));
                }
                let key = stack[sp - 1];
                let value = stack[sp - 2];
                let mut stalled = false;
                let slot_idx = match journal.held_slot(frame.account, key) {
                    Some(slot_idx) => slot_idx,
                    None => {
                        if journal.slot_stalls(frame.account, key) {
                            ahead_h!(sp, gas);
                            stalled = true;
                        }
                        if journal.slot_count(frame.account) >= u32::MAX as usize {
                            bail!(Step::Astray);
                        }
                        journal.fetch_slot(frame.account, key)
                    }
                };
                let state = journal.sstore_at(frame.account, slot_idx, value);
                charge_h!(sstore_cost(&state, value));
                frame.refund = frame.refund.saturating_add(sstore_refund(&state, value));
                sp -= 2;
                if stalled {
                    leave_host!(Step::Resume);
                }
            }
            0x5c => {
                let key = stack[sp - 1];
                slot::put(&mut stack[sp - 1], journal.tload(&frame.address, key));
            }
            0x5d => {
                if frame.is_static {
                    bail!(Step::Halt(HaltReason::WriteProtection));
                }
                let key = stack[sp - 1];
                let value = stack[sp - 2];
                if journal.fleeting_count() >= u32::MAX as usize {
                    bail!(Step::Astray);
                }
                journal.tstore(&frame.address, key, value);
                sp -= 2;
            }
            0xa0..=0xa4 => {
                if frame.is_static {
                    bail!(Step::Halt(HaltReason::WriteProtection));
                }
                let topic_count = (op - 0xa0) as usize;
                let (start, len) = region_h!(stack[sp - 1], stack[sp - 2]);
                charge_h!(log_cost(len as u64));
                let mut topics = [[0u8; 32]; 4];
                let mut at: usize = 0;
                while at < topic_count {
                    topics[at] = stack[sp - 3 - at].to_be_bytes();
                    at += 1;
                }
                let mut data: Vec<u8> = Vec::with_capacity(len);
                data.extend_from_slice(&memory[start..start + len]);
                journal.log(Log { address: frame.address, topics, topic_count, data });
                sp -= 2 + topic_count;
            }
            0xf0 | 0xf5 => {
                if frame.is_static {
                    bail!(Step::Halt(HaltReason::WriteProtection));
                }
                let value = stack[sp - 1];
                let offset = stack[sp - 2];
                let size = stack[sp - 3];
                let salt = if op == 0xf5 { Some(stack[sp - 4]) } else { None };
                sp -= if op == 0xf5 { 4 } else { 3 };
                if !size.fits_u64() || size.low_u64() > (spec.max_initcode_size as u64) {
                    bail!(Step::Halt(HaltReason::InitcodeSizeLimit));
                }
                let (start, len) = region_h!(offset, size);
                charge_h!(create_cost(len as u64, spec.eip3860_initcode, op == 0xf5));
                let gas_limit = call_cap(gas);
                gas -= gas_limit;
                leave_host!(Step::Create(CreateRequest {
                    gas_limit,
                    value,
                    initcode_offset: start,
                    initcode_len: len,
                    salt,
                }));
            }
            0xf1 | 0xf2 | 0xf4 | 0xfa => {
                let requested = stack[sp - 1];
                let target = word_to_address(stack[sp - 2]);
                let has_value = op == 0xf1 || op == 0xf2;
                let value = if has_value { stack[sp - 3] } else { U256::ZERO };
                let top = if has_value { sp - 3 } else { sp - 2 };
                let input_offset = stack[top - 1];
                let input_size = stack[top - 2];
                let output_offset = stack[top - 3];
                let output_size = stack[top - 4];
                sp = top - 4;
                if op == 0xf1 && frame.is_static && !value.is_zero() {
                    bail!(Step::Halt(HaltReason::WriteProtection));
                }
                let (input_start, input_len) = region_h!(input_offset, input_size);
                let (output_start, output_len) = region_h!(output_offset, output_size);
                let entry = top + if has_value { 3 } else { 2 };
                let (account, mut cost, _) = reach_h!(entry, &target, 0);
                let mut code_address = target;
                if spec.eip7702_delegation {
                    let target_code = journal.code(account);
                    match target_code.delegation_target() {
                        Some(delegate) => {
                            let (_, delegate_cost, _) = reach_h!(entry, &delegate, cost - WARM_ACCESS);
                            cost += delegate_cost;
                            code_address = delegate;
                        }
                        None => {}
                    }
                }
                if !value.is_zero() {
                    cost += CALL_VALUE;
                    if op == 0xf1 && journal.is_empty(account) {
                        cost += NEW_ACCOUNT;
                    }
                }
                charge_h!(cost);
                let (debit, gas_limit) = call_gas(gas, requested.as_u64_saturating(), !value.is_zero());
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
                leave_host!(Step::Call(CallRequest {
                    kind,
                    gas_limit,
                    target,
                    code_address,
                    value,
                    input_offset: input_start,
                    input_len,
                    return_offset: output_start,
                    return_len: output_len,
                    founds: false,
                }));
            }
            0xff => {
                if frame.is_static {
                    bail!(Step::Halt(HaltReason::WriteProtection));
                }
                let beneficiary = word_to_address(stack[sp - 1]);
                sp -= 1;
                let Some((target, access_cost)) = access_account(journal, precompiles, natives, &beneficiary) else {
                    bail!(Step::Astray);
                };
                let mut cost: u64 = 0;
                if access_cost == COLD_ACCOUNT_ACCESS {
                    cost += COLD_ACCOUNT_ACCESS;
                }
                if !journal.balance(frame.account).is_zero() && journal.is_empty(target) {
                    cost += NEW_ACCOUNT;
                }
                charge_h!(cost);
                journal.selfdestruct(frame.account, target, !spec.eip6780_selfdestruct);
                leave_host!(Step::Stop);
            }
            _ => bail!(Step::Halt(HaltReason::InvalidOpcode)),
        }

        (*ctx).host_sp = sp_ptr.add(sp).sub(entry_sp);
        (*ctx).host_gas = gas;
        true
    }
}

macro_rules! table16 {
    ($fn:ident) => {
        [
            $fn::<1>, $fn::<2>, $fn::<3>, $fn::<4>, $fn::<5>, $fn::<6>, $fn::<7>, $fn::<8>,
            $fn::<9>, $fn::<10>, $fn::<11>, $fn::<12>, $fn::<13>, $fn::<14>, $fn::<15>, $fn::<16>,
        ]
    };
}

const DUP_TABLE: [Handler; 16] = table16!(op_dup);
const SWAP_TABLE: [Handler; 16] = table16!(op_swap);
const SWAP_POP_TABLE: [Handler; 16] = table16!(op_swap_pop);
const DUP_JUMPI_TABLE: [Handler; 16] = table16!(op_dup_jumpi_static);
const DUP_JUMPI_ZERO_TABLE: [Handler; 16] = table16!(op_dup_jumpi_zero_static);
const DUP_ADD_TABLE: [Handler; 16] = table16!(op_dup_add);
const DUP_SUB_TABLE: [Handler; 16] = table16!(op_dup_sub);
const DUP_MUL_TABLE: [Handler; 16] = table16!(op_dup_mul);
const DUP_AND_TABLE: [Handler; 16] = table16!(op_dup_and);
const DUP_OR_TABLE: [Handler; 16] = table16!(op_dup_or);
const DUP_XOR_TABLE: [Handler; 16] = table16!(op_dup_xor);
const DUP_MLOAD_TABLE: [Handler; 16] = table16!(op_dup_mload);
const DUP_MSTORE_TABLE: [Handler; 16] = table16!(op_dup_mstore);
const PUSH_DUP_ADD_TABLE: [Handler; 16] = table16!(op_push_dup_add);

fn handler_for(inst: RawInst) -> Handler {
    let idx = (inst.aux as usize).saturating_sub(1) & 15;
    match inst.op {
        OP_BLOCK_ENTER => op_block_enter,
        OP_JUMP_STATIC => op_jump_static,
        OP_JUMPI_STATIC => op_jumpi_static,
        OP_JUMPI_ZERO_STATIC => op_jumpi_zero_static,
        OP_JUMPI_INVALID => op_jumpi_invalid,
        OP_HALT_INVALID_JUMP => op_halt_invalid_jump,
        OP_DUP_JUMPI_STATIC => DUP_JUMPI_TABLE[idx],
        OP_DUP_JUMPI_ZERO_STATIC => DUP_JUMPI_ZERO_TABLE[idx],
        OP_LT_JUMPI_STATIC => op_lt_jumpi_static,
        OP_GT_JUMPI_STATIC => op_gt_jumpi_static,
        OP_SLT_JUMPI_STATIC => op_slt_jumpi_static,
        OP_SGT_JUMPI_STATIC => op_sgt_jumpi_static,
        OP_EQ_JUMPI_STATIC => op_eq_jumpi_static,
        OP_GE_JUMPI_STATIC => op_ge_jumpi_static,
        OP_LE_JUMPI_STATIC => op_le_jumpi_static,
        OP_SGE_JUMPI_STATIC => op_sge_jumpi_static,
        OP_SLE_JUMPI_STATIC => op_sle_jumpi_static,
        OP_NE_JUMPI_STATIC => op_ne_jumpi_static,
        OP_PUSH0 => op_push0,
        OP_PUSH_SMALL => op_push_small,
        OP_PUSH_WIDE => op_push_wide,
        OP_PUSH_PAIR32 => op_push_pair32,
        OP_SWAP_POP => SWAP_POP_TABLE[idx],
        OP_POP_N => op_pop_n,
        OP_ADD_IMM => op_add_imm,
        OP_SUB_IMM => op_sub_imm,
        OP_RSUB_IMM => op_rsub_imm,
        OP_MUL_IMM => op_mul_imm,
        OP_AND_IMM => op_and_imm,
        OP_OR_IMM => op_or_imm,
        OP_XOR_IMM => op_xor_imm,
        OP_SHL_IMM => op_shl_imm,
        OP_SHR_IMM => op_shr_imm,
        OP_SAR_IMM => op_sar_imm,
        OP_EQ_IMM => op_eq_imm,
        OP_LT_IMM => op_lt_imm,
        OP_GT_IMM => op_gt_imm,
        OP_DIV_CONST => op_div_const,
        OP_MOD_CONST => op_mod_const,
        OP_SET_ZERO => op_set_zero,
        OP_MLOAD_IMM => op_mload_imm,
        OP_MSTORE_IMM => op_mstore_imm,
        OP_PUSH_DUP_MLOAD => op_push_dup_mload,
        OP_DUP_ADD => DUP_ADD_TABLE[idx],
        OP_DUP_SUB => DUP_SUB_TABLE[idx],
        OP_DUP_MUL => DUP_MUL_TABLE[idx],
        OP_DUP_AND => DUP_AND_TABLE[idx],
        OP_DUP_OR => DUP_OR_TABLE[idx],
        OP_DUP_XOR => DUP_XOR_TABLE[idx],
        OP_DUP_MLOAD => DUP_MLOAD_TABLE[idx],
        OP_DUP_MSTORE => DUP_MSTORE_TABLE[idx],
        OP_PUSH_DUP_ADD => PUSH_DUP_ADD_TABLE[idx],
        0x00 => op_stop,
        0x01 => op_add,
        0x02 => op_mul,
        0x03 => op_sub,
        0x04 => op_div,
        0x05 => op_sdiv,
        0x06 => op_rem,
        0x07 => op_smod,
        0x08 => op_addmod,
        0x09 => op_mulmod,
        0x0a => op_exp,
        0x0b => op_signextend,
        0x10 => op_lt,
        0x11 => op_gt,
        0x12 => op_slt,
        0x13 => op_sgt,
        0x14 => op_eq,
        0x15 => op_iszero,
        0x16 => op_and,
        0x17 => op_or,
        0x18 => op_xor,
        0x19 => op_not,
        0x1a => op_byte,
        0x1b => op_shl,
        0x1c => op_shr,
        0x1d => op_sar,
        0x1e => op_clz,
        0x20 => op_keccak256,
        0x30 => op_address,
        0x31 => op_host::<0x31>,
        0x32 => op_origin,
        0x33 => op_caller,
        0x34 => op_callvalue,
        0x35 => op_calldataload,
        0x36 => op_calldatasize,
        0x37 => op_calldatacopy,
        0x39 => op_codecopy,
        0x3a => op_gasprice,
        0x3b => op_host::<0x3b>,
        0x3c => op_host::<0x3c>,
        0x3d => op_returndatasize,
        0x3e => op_returndatacopy,
        0x3f => op_host::<0x3f>,
        0x40 => op_host::<0x40>,
        0x41 => op_host::<0x41>,
        0x42 => op_host::<0x42>,
        0x43 => op_host::<0x43>,
        0x44 => op_host::<0x44>,
        0x45 => op_host::<0x45>,
        0x46 => op_chainid,
        0x47 => op_host::<0x47>,
        0x48 => op_basefee,
        0x49 => op_blobhash,
        0x4a => op_host::<0x4a>,
        0x4b => op_host::<0x4b>,
        0xc0 => op_host::<0xc0>,
        0xc1 => op_host::<0xc1>,
        0xc2 => op_host::<0xc2>,
        0xc3 => op_host::<0xc3>,
        0xc4 => op_host::<0xc4>,
        0xc5 => op_host::<0xc5>,
        0xc6 => op_host::<0xc6>,
        0xc7 => op_host::<0xc7>,
        0xc8 => op_host::<0xc8>,
        0xc9 => op_host::<0xc9>,
        0xca => op_host::<0xca>,
        0xcb => op_host::<0xcb>,
        0xcc => op_host::<0xcc>,
        0xe6 => op_shuffle::<0xe6>,
        0xe7 => op_shuffle::<0xe7>,
        0xe8 => op_shuffle::<0xe8>,
        0x50 => op_pop,
        0x51 => op_mload,
        0x52 => op_mstore,
        0x53 => op_mstore8,
        0x54 => op_host::<0x54>,
        0x55 => op_host::<0x55>,
        0x56 => op_jump_dyn,
        0x57 => op_jumpi_dyn,
        0x59 => op_msize,
        0x5a => op_gas,
        0x5c => op_host::<0x5c>,
        0x5d => op_host::<0x5d>,
        0x5e => op_mcopy,
        0x80..=0x8f => DUP_TABLE[(inst.op - 0x80) as usize],
        0x90..=0x9f => SWAP_TABLE[(inst.op - 0x90) as usize],
        0xa0 => op_host::<0xa0>,
        0xa1 => op_host::<0xa1>,
        0xa2 => op_host::<0xa2>,
        0xa3 => op_host::<0xa3>,
        0xa4 => op_host::<0xa4>,
        0xf0 => op_host::<0xf0>,
        0xf1 => op_host::<0xf1>,
        0xf2 => op_host::<0xf2>,
        0xf3 => op_return,
        0xf4 => op_host::<0xf4>,
        0xf5 => op_host::<0xf5>,
        0xfa => op_host::<0xfa>,
        0xfd => op_revert,
        0xff => op_host::<0xff>,
        _ => op_invalid,
    }
}

pub type Entry = ThreadInst;

pub fn assemble(insts: Vec<RawInst>) -> (Vec<Entry>, crate::chosen::Plain) {
    let mut out: Vec<ThreadInst> = Vec::with_capacity(insts.len());
    let mut i: usize = 0;
    while i < insts.len() {
        let inst = insts[i];
        out.push(ThreadInst { handler: handler_for(inst), imm: inst.imm });
        i += 1;
    }
    #[cfg(test)]
    let plain = insts;
    #[cfg(not(test))]
    let plain = ();
    (out, plain)
}

pub fn run_program<D: Database, P: PrecompileSet, N: NativeSet>(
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
    program: &Program,
    blocks: &Analysis,
    code_bytes: &[u8],
    start_ip: usize,
) -> Step {
    let memory_base = frame.memory_base;
    let mem_len = memory.len() - memory_base;
    let initial_sp = frame.sp;
    let initial_gas = frame.gas;
    let input_offset = frame.input_offset;
    let input_len = frame.input_len;
    let frame_ptr = frame as *mut Frame;
    let stack_base = unsafe { room.as_mut_ptr().add(1) };
    let stack_ptr = stack_base.cast::<[U256; STACK_LIMIT]>();
    let memory_ptr = memory as *mut Vec<u8>;
    let mut host_state = HostState {
        frame: frame_ptr,
        stack: stack_ptr,
        memory: memory_ptr,
        return_data,
        journal,
        env,
        spec,
        table,
        precompiles,
        natives,
        backdrop,
    };
    unsafe {
        let mem_ptr = (*memory_ptr).as_mut_ptr().add(memory_base);
        let input_ptr = (*memory_ptr).as_ptr().add(input_offset);
        let mut ctx = Ctx {
            mem_ptr,
            mem_len,
            mem_word_limit: (mem_len as u64).saturating_sub(31),
            memory_base,
            memory: memory_ptr,
            input_ptr,
            input_len,
            input_offset,
            return_data_ptr: return_data.as_ptr(),
            return_data_len: return_data.len(),
            pool_ptr: program.pool.as_ptr(),
            divisors_ptr: program.divisors.as_ptr(),
            insts_ptr: program.steps.as_ptr(),
            block_ips_ptr: program.block_ips.as_ptr(),
            blocks: blocks as *const Analysis,
            frame: frame_ptr,
            env: env as *const Env,
            code_bytes_ptr: code_bytes.as_ptr(),
            code_bytes_len: code_bytes.len(),
            clz: spec.eip7939_clz,
            host_sp: stack_base,
            host_gas: initial_gas,
            tmp_start: 0,
            tmp_len: 0,
            host_fn: host_dispatch::<D, P, N>,
            host_data: (&mut host_state as *mut HostState<'_, '_, D, P, N>).cast(),
            exit_step: Step::Stop,
        };
        let sp = stack_base.add(initial_sp);
        let tos = if initial_sp > 0 { load(sp.sub(1)) } else { _mm256_setzero_si256() };
        let ip = program.steps.as_ptr().add(start_ip);
        ((*ip).handler)(&mut ctx, ip, sp, initial_gas, stack_base, tos);
        ctx.exit_step
    }
}

#[cfg(test)]
#[path = "threaded_tests.rs"]
mod tests;
