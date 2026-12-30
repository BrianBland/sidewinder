use core::arch::x86_64::{_mm256_load_si256, _mm256_loadu_si256, _mm256_maskz_loadu_epi8, _mm256_store_si256, _mm256_storeu_si256, _mm_prefetch, _MM_HINT_T0};
use core::marker::PhantomData;

use u256::U256;

use crate::raw::dispatch::fast::Loop;
use crate::types::Address;
use lanes::W;

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct Top(*mut U256);

impl Top {
    #[inline(always)]
    pub fn from_ptr(ptr: *mut U256) -> Self {
        Self(ptr)
    }

    #[inline(always)]
    pub fn as_ptr(self) -> *mut U256 {
        self.0
    }

    #[inline(always)]
    pub fn down(self, n: usize) -> Self {
        Self(self.0.wrapping_sub(n))
    }

    #[inline(always)]
    pub fn up(self, n: usize) -> Self {
        Self(self.0.wrapping_add(n))
    }
}

#[derive(Clone, Copy)]
#[repr(transparent)]
pub struct At(*const u8);

impl At {
    #[inline(always)]
    pub fn from_ptr(ptr: *const u8) -> Self {
        Self(ptr)
    }

    #[inline(always)]
    pub fn as_ptr(self) -> *const u8 {
        self.0
    }

    #[inline(always)]
    pub fn ahead(self, n: usize) -> Self {
        Self(self.0.wrapping_add(n))
    }
}

pub struct Board<'a> {
    pub ctx: *mut Loop,
    pub _life: PhantomData<&'a mut ()>,
}

pub struct Scene(pub *mut Loop);

#[inline(always)]
pub fn height_of(board: &Board, top: Top) -> usize {
    unsafe { top.0.offset_from_unsigned((*board.ctx).shared.stack_start as *const U256) }
}

#[inline(always)]
pub fn index_of(board: &Board, at: At) -> usize {
    unsafe { at.0.offset_from_unsigned((*board.ctx).code) }
}

#[inline(always)]
pub fn at_of(board: &Board, index: usize) -> At {
    unsafe { At((*board.ctx).code.wrapping_add(index)) }
}

#[inline(always)]
pub fn cell(_board: &Board, top: Top, n: usize) -> W {
    unsafe { _mm256_load_si256(top.0.sub(n + 1).cast()) }
}

#[inline(always)]
pub fn cell_byte(_board: &Board, top: Top, n: usize, i: usize) -> u8 {
    unsafe { *top.0.sub(n + 1).cast::<u8>().add(i) }
}

#[inline(always)]
pub fn put(_board: &mut Board, top: Top, n: usize, word: W) {
    unsafe { _mm256_store_si256(top.0.sub(n + 1).cast(), word) }
}

#[inline(always)]
pub fn byte(_board: &Board, at: At, n: usize) -> u8 {
    unsafe { *at.0.add(n) }
}

#[inline(always)]
pub fn code_word(_board: &Board, at: At, n: usize) -> u64 {
    unsafe { u64::from_be(at.0.add(n).cast::<u64>().read_unaligned()) }
}

#[inline(always)]
pub fn code_load32(_board: &Board, at: At, n: usize) -> W {
    unsafe { _mm256_loadu_si256(at.0.add(n).cast()) }
}

#[inline(always)]
pub fn soon(board: &Board, index: usize) {
    unsafe { _mm_prefetch::<_MM_HINT_T0>((*board.ctx).code.wrapping_add(index).cast()) }
}

#[inline(always)]
pub fn mem_len(board: &Board) -> u64 {
    unsafe { (*board.ctx).shared.memory_len }
}

#[inline(always)]
pub fn mem_limit(board: &Board) -> u64 {
    unsafe { (*board.ctx).shared.memory_limit }
}

#[inline(always)]
pub fn mem_load32(board: &Board, offset: usize) -> W {
    unsafe { _mm256_loadu_si256(((*board.ctx).shared.memory as *const u8).add(offset).cast()) }
}

#[inline(always)]
pub fn mem_store32(board: &mut Board, offset: usize, word: W) {
    unsafe { _mm256_storeu_si256(((*board.ctx).shared.memory as *mut u8).wrapping_add(offset).cast(), word) }
}

#[inline(always)]
pub fn mem_store8(board: &mut Board, offset: usize, byte: u8) {
    unsafe { *((*board.ctx).shared.memory as *mut u8).wrapping_add(offset) = byte }
}

#[inline(always)]
pub fn starts_len(board: &Board) -> usize {
    unsafe { (*board.ctx).words }
}

#[inline(always)]
pub fn starts_word(board: &Board, word: usize) -> u64 {
    unsafe { *(*board.ctx).starts.add(word) }
}

#[inline(always)]
pub fn ranks_entry(board: &Board, word: usize) -> u32 {
    unsafe { *(*board.ctx).ranks.add(word) }
}

#[inline(always)]
pub fn block_entry(board: &Board, rank: usize) -> u64 {
    unsafe { *(*board.ctx).blocks.add(rank) }
}

#[inline(always)]
unsafe fn address_at(address: *const Address) -> W {
    unsafe { _mm256_maskz_loadu_epi8(0x000f_ffff, address.cast()) }
}

#[inline(always)]
pub fn address(scene: &Scene) -> W {
    unsafe { address_at(&raw const (*(*scene.0).shared.frame).address) }
}

#[inline(always)]
pub fn origin(scene: &Scene) -> W {
    unsafe { address_at(&raw const (*(*scene.0).shared.env).tx.origin) }
}

#[inline(always)]
pub fn caller(scene: &Scene) -> W {
    unsafe { address_at(&raw const (*(*scene.0).shared.frame).caller) }
}

#[inline(always)]
pub fn value(scene: &Scene) -> W {
    unsafe { _mm256_loadu_si256((&raw const (*(*scene.0).shared.frame).value).cast()) }
}

#[inline(always)]
pub fn price(scene: &Scene) -> W {
    unsafe { _mm256_loadu_si256((&raw const (*(*scene.0).shared.env).tx.gas_price).cast()) }
}

#[inline(always)]
pub fn chain_id(scene: &Scene) -> u64 {
    unsafe { (*(*scene.0).shared.env).chain_id }
}

#[inline(always)]
pub fn input_len(scene: &Scene) -> u64 {
    unsafe { (*scene.0).shared.input_len }
}

#[inline(always)]
pub fn returned_len(scene: &Scene) -> u64 {
    unsafe { (*scene.0).shared.return_len }
}

#[inline(always)]
pub fn input_limit(scene: &Scene) -> u64 {
    unsafe { (*scene.0).shared.input_limit }
}

#[inline(always)]
pub fn input_load32(scene: &Scene, offset: usize) -> W {
    unsafe { _mm256_loadu_si256(((*scene.0).shared.input as *const u8).add(offset).cast()) }
}

#[inline(always)]
pub fn input_tail(scene: &Scene, offset: usize) -> W {
    unsafe {
        let left = (*scene.0).shared.input_len as usize - offset;
        _mm256_maskz_loadu_epi8(u32::MAX >> (32 - left), ((*scene.0).shared.input as *const u8).add(offset).cast())
    }
}
