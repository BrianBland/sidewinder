use u256::{Divisor, U256};

use crate::analysis::{ends_block, Analysis, GAS_MASK, GROWTH_SHIFT, HEIGHT_MASK, JUMPDEST_FLAG, REQUIRED_SHIFT};
use crate::interpreter::push_wide;
use crate::opcode::OpInfo;

pub const OP_PUSH0: u8 = 0x5f;
pub const OP_PUSH_SMALL: u8 = 0x60;
pub const OP_PUSH_WIDE: u8 = 0x61;
pub const OP_PUSH_PAIR32: u8 = 0x62;
pub const OP_BLOCK_ENTER: u8 = 0x63;
pub const OP_JUMP_STATIC: u8 = 0x64;
pub const OP_JUMPI_STATIC: u8 = 0x65;
pub const OP_JUMPI_ZERO_STATIC: u8 = 0x66;
pub const OP_JUMPI_INVALID: u8 = 0x67;
pub const OP_HALT_INVALID_JUMP: u8 = 0x68;
pub const OP_DUP_JUMPI_STATIC: u8 = 0x69;
pub const OP_DUP_JUMPI_ZERO_STATIC: u8 = 0x6a;
pub const OP_LT_JUMPI_STATIC: u8 = 0x6b;
pub const OP_GT_JUMPI_STATIC: u8 = 0x6c;
pub const OP_SLT_JUMPI_STATIC: u8 = 0x6d;
pub const OP_SGT_JUMPI_STATIC: u8 = 0x6e;
pub const OP_EQ_JUMPI_STATIC: u8 = 0x6f;
pub const OP_GE_JUMPI_STATIC: u8 = 0x70;
pub const OP_LE_JUMPI_STATIC: u8 = 0x71;
pub const OP_SGE_JUMPI_STATIC: u8 = 0x72;
pub const OP_SLE_JUMPI_STATIC: u8 = 0x73;
pub const OP_NE_JUMPI_STATIC: u8 = 0x74;
pub const OP_SWAP_POP: u8 = 0x75;
pub const OP_POP_N: u8 = 0x76;
pub const OP_ADD_IMM: u8 = 0x77;
pub const OP_SUB_IMM: u8 = 0x78;
pub const OP_RSUB_IMM: u8 = 0x79;
pub const OP_MUL_IMM: u8 = 0x7a;
pub const OP_AND_IMM: u8 = 0x7b;
pub const OP_OR_IMM: u8 = 0x7c;
pub const OP_XOR_IMM: u8 = 0x7d;
pub const OP_SHL_IMM: u8 = 0x7e;
pub const OP_SHR_IMM: u8 = 0x7f;
pub const OP_SAR_IMM: u8 = 0xa5;
pub const OP_EQ_IMM: u8 = 0xa6;
pub const OP_LT_IMM: u8 = 0xa7;
pub const OP_GT_IMM: u8 = 0xa8;
pub const OP_DIV_CONST: u8 = 0xa9;
pub const OP_MOD_CONST: u8 = 0xaa;
pub const OP_SET_ZERO: u8 = 0xab;
pub const OP_MLOAD_IMM: u8 = 0xac;
pub const OP_MSTORE_IMM: u8 = 0xad;
pub const OP_PUSH_DUP_MLOAD: u8 = 0xae;
pub const OP_DUP_ADD: u8 = 0xaf;
pub const OP_DUP_SUB: u8 = 0xb0;
pub const OP_DUP_MUL: u8 = 0xb1;
pub const OP_DUP_AND: u8 = 0xb2;
pub const OP_DUP_OR: u8 = 0xb3;
pub const OP_DUP_XOR: u8 = 0xb4;
pub const OP_DUP_MLOAD: u8 = 0xb5;
pub const OP_DUP_MSTORE: u8 = 0xb6;
pub const OP_PUSH_DUP_ADD: u8 = 0xb7;
pub const OP_INVALID: u8 = 0xfe;

pub const JUMP_GAS_MASK: u64 = 0x00ff_ffff;
pub const JUMP_REQ_SHIFT: u32 = 24;
pub const JUMP_GROW_SHIFT: u32 = 35;
pub const JUMP_DELTA_SHIFT: u32 = 46;
const MAX_STATIC_JUMP_LEN: usize = 60_000;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawInst {
    pub op: u8,
    pub aux: u8,
    pub pc_after: u32,
    pub imm: u64,
}

pub struct Program {
    #[cfg(any(
        feature = "rattle",
        not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")),
        test
    ))]
    pub insts: Vec<RawInst>,
    #[cfg(all(
        not(feature = "rattle"),
        target_arch = "x86_64",
        target_feature = "avx512vl",
        target_feature = "avx512vbmi",
        target_feature = "avx512vbmi2"
    ))]
    pub threaded: Vec<crate::threaded::ThreadInst>,
    pub pool: Vec<U256>,
    pub divisors: Vec<Divisor>,
    pub block_ips: Vec<u32>,
}

impl Program {
    pub fn heap_bytes(&self) -> usize {
        #[cfg(all(
            not(feature = "rattle"),
            target_arch = "x86_64",
            target_feature = "avx512vl",
            target_feature = "avx512vbmi",
            target_feature = "avx512vbmi2"
        ))]
        let inst_bytes = self.threaded.len() * 16;
        #[cfg(any(
            feature = "rattle",
            not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))
        ))]
        let inst_bytes = self.insts.len() * 16;
        inst_bytes + self.pool.len() * 32 + self.divisors.len() * 80 + self.block_ips.len() * 4
    }
}

struct Token {
    op: u8,
    pc_after: u32,
    small: bool,
    wide: bool,
    imm_u64: u64,
    imm_wide: U256,
}

struct Fixup {
    inst_idx: usize,
    target_rank: u32,
}

#[inline]
fn load_be(code: &[u8], at: usize) -> u64 {
    let window = &code[at..at + 8];
    u64::from_be_bytes([window[0], window[1], window[2], window[3], window[4], window[5], window[6], window[7]])
}

#[inline]
fn decode_push_small(code: &[u8], at: usize, count: usize) -> u64 {
    load_be(code, at) >> (((8 - count) * 8) as u32)
}

#[inline]
fn raw(op: u8, aux: u8, pc_after: u32, imm: u64) -> RawInst {
    RawInst { op, aux, pc_after, imm }
}

#[inline]
fn static_target(blocks: &Analysis, allow_static: bool, dest: u64) -> Option<u32> {
    if !allow_static {
        return None;
    }
    let pc = dest as usize;
    if (pc as u64) != dest {
        return None;
    }
    match blocks.rank_and_block(pc) {
        Some((rank, packed)) => {
            if (packed & JUMPDEST_FLAG) != 0 && (packed & GAS_MASK) <= JUMP_GAS_MASK {
                Some(rank)
            } else {
                None
            }
        }
        None => None,
    }
}

#[inline]
fn is_invalid_dest(blocks: &Analysis, dest: u64) -> bool {
    let pc = dest as usize;
    if (pc as u64) != dest {
        return true;
    }
    (blocks.lookup(pc) & JUMPDEST_FLAG) == 0
}

#[inline]
fn cmp_jumpi_op(op: u8, inverted: bool) -> Option<u8> {
    match (op, inverted) {
        (0x10, false) => Some(OP_LT_JUMPI_STATIC),
        (0x11, false) => Some(OP_GT_JUMPI_STATIC),
        (0x12, false) => Some(OP_SLT_JUMPI_STATIC),
        (0x13, false) => Some(OP_SGT_JUMPI_STATIC),
        (0x14, false) => Some(OP_EQ_JUMPI_STATIC),
        (0x10, true) => Some(OP_GE_JUMPI_STATIC),
        (0x11, true) => Some(OP_LE_JUMPI_STATIC),
        (0x12, true) => Some(OP_SGE_JUMPI_STATIC),
        (0x13, true) => Some(OP_SLE_JUMPI_STATIC),
        (0x14, true) => Some(OP_NE_JUMPI_STATIC),
        _ => None,
    }
}

#[inline]
fn dup_binop(op: u8) -> Option<u8> {
    match op {
        0x01 => Some(OP_DUP_ADD),
        0x03 => Some(OP_DUP_SUB),
        0x02 => Some(OP_DUP_MUL),
        0x16 => Some(OP_DUP_AND),
        0x17 => Some(OP_DUP_OR),
        0x18 => Some(OP_DUP_XOR),
        0x51 => Some(OP_DUP_MLOAD),
        0x52 => Some(OP_DUP_MSTORE),
        _ => None,
    }
}

#[inline]
fn push_binop(op: u8) -> Option<u8> {
    match op {
        0x01 => Some(OP_ADD_IMM),
        0x03 => Some(OP_RSUB_IMM),
        0x02 => Some(OP_MUL_IMM),
        0x16 => Some(OP_AND_IMM),
        0x17 => Some(OP_OR_IMM),
        0x18 => Some(OP_XOR_IMM),
        0x14 => Some(OP_EQ_IMM),
        0x10 => Some(OP_GT_IMM),
        0x11 => Some(OP_LT_IMM),
        _ => None,
    }
}

#[inline]
fn swap1_commutes(op: u8) -> bool {
    op == 0x01 || op == 0x02 || op == 0x16 || op == 0x17 || op == 0x18 || op == 0x14
}

#[inline]
fn swap1_flip_cmp(op: u8) -> Option<u8> {
    match op {
        0x10 => Some(0x11),
        0x11 => Some(0x10),
        0x12 => Some(0x13),
        0x13 => Some(0x12),
        _ => None,
    }
}

#[inline]
fn is_push_any(token: &Token) -> bool {
    token.small || token.wide
}

fn emit_block(
    tokens: &mut Vec<Token>,
    blocks: &Analysis,
    allow_static: bool,
    insts: &mut Vec<RawInst>,
    pool: &mut Vec<U256>,
    divisors: &mut Vec<Divisor>,
    fixups: &mut Vec<Fixup>,
) {
    let count = tokens.len();
    let mut i: usize = 0;
    while i < count {
        let t0_op = tokens[i].op;
        if t0_op == 0x90 && i + 1 < count {
            let next_op = tokens[i + 1].op;
            if next_op == 0x90 {
                i += 2;
                continue;
            }
            if swap1_commutes(next_op) {
                i += 1;
                continue;
            }
            if let Some(flipped) = swap1_flip_cmp(next_op) {
                tokens[i + 1].op = flipped;
                i += 1;
                continue;
            }
        }
        if t0_op == 0x80 && i + 1 < count && tokens[i + 1].op == 0x50 {
            i += 2;
            continue;
        }
        if is_push_any(&tokens[i]) && i + 1 < count && tokens[i + 1].op == 0x50 {
            i += 2;
            continue;
        }
        if t0_op >= 0x80 && t0_op <= 0x8f && i + 3 < count && tokens[i + 1].op == 0x15 && tokens[i + 2].small && tokens[i + 3].op == 0x57 {
            if let Some(target_rank) = static_target(blocks, allow_static, tokens[i + 2].imm_u64) {
                let depth = t0_op - 0x7f;
                fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                insts.push(raw(OP_DUP_JUMPI_ZERO_STATIC, depth, tokens[i + 3].pc_after, 0));
                i += 4;
                continue;
            }
        }
        if i + 3 < count && tokens[i + 1].op == 0x15 && tokens[i + 2].small && tokens[i + 3].op == 0x57 {
            if let Some(fused) = cmp_jumpi_op(t0_op, true) {
                if let Some(target_rank) = static_target(blocks, allow_static, tokens[i + 2].imm_u64) {
                    fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                    insts.push(raw(fused, 0, tokens[i + 3].pc_after, 0));
                    i += 4;
                    continue;
                }
            }
        }
        if t0_op >= 0x80 && t0_op <= 0x8f && i + 2 < count && tokens[i + 1].small && tokens[i + 2].op == 0x57 {
            if let Some(target_rank) = static_target(blocks, allow_static, tokens[i + 1].imm_u64) {
                let depth = t0_op - 0x7f;
                fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                insts.push(raw(OP_DUP_JUMPI_STATIC, depth, tokens[i + 2].pc_after, 0));
                i += 3;
                continue;
            }
        }
        if i + 2 < count && tokens[i + 1].small && tokens[i + 2].op == 0x57 {
            if let Some(fused) = cmp_jumpi_op(t0_op, false) {
                if let Some(target_rank) = static_target(blocks, allow_static, tokens[i + 1].imm_u64) {
                    fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                    insts.push(raw(fused, 0, tokens[i + 2].pc_after, 0));
                    i += 3;
                    continue;
                }
            }
        }
        if t0_op == 0x15 && i + 2 < count && tokens[i + 1].small && tokens[i + 2].op == 0x57 {
            if let Some(target_rank) = static_target(blocks, allow_static, tokens[i + 1].imm_u64) {
                fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                insts.push(raw(OP_JUMPI_ZERO_STATIC, 0, tokens[i + 2].pc_after, 0));
                i += 3;
                continue;
            }
        }
        if tokens[i].small && i + 2 < count && tokens[i + 1].op == 0x90 {
            let op2 = tokens[i + 2].op;
            let imm = tokens[i].imm_u64;
            if op2 == 0x03 {
                insts.push(raw(OP_SUB_IMM, 0, tokens[i + 2].pc_after, imm));
                i += 3;
                continue;
            }
            if swap1_commutes(op2) {
                if let Some(fused) = push_binop(op2) {
                    insts.push(raw(fused, 0, tokens[i + 2].pc_after, imm));
                    i += 3;
                    continue;
                }
            }
            if op2 == 0x10 {
                insts.push(raw(OP_LT_IMM, 0, tokens[i + 2].pc_after, imm));
                i += 3;
                continue;
            }
            if op2 == 0x11 {
                insts.push(raw(OP_GT_IMM, 0, tokens[i + 2].pc_after, imm));
                i += 3;
                continue;
            }
            if op2 == 0x04 {
                if imm == 0 {
                    insts.push(raw(OP_SET_ZERO, 0, tokens[i + 2].pc_after, 0));
                } else if imm == 1 {
                } else if (imm & (imm - 1)) == 0 {
                    insts.push(raw(OP_SHR_IMM, 0, tokens[i + 2].pc_after, imm.trailing_zeros() as u64));
                } else {
                    let idx = divisors.len() as u64;
                    divisors.push(Divisor::new(U256::from_u64(imm)));
                    insts.push(raw(OP_DIV_CONST, 0, tokens[i + 2].pc_after, idx));
                }
                i += 3;
                continue;
            }
            if op2 == 0x06 {
                if imm <= 1 {
                    insts.push(raw(OP_SET_ZERO, 0, tokens[i + 2].pc_after, 0));
                } else if (imm & (imm - 1)) == 0 {
                    insts.push(raw(OP_AND_IMM, 0, tokens[i + 2].pc_after, imm - 1));
                } else {
                    let idx = divisors.len() as u64;
                    divisors.push(Divisor::new(U256::from_u64(imm)));
                    insts.push(raw(OP_MOD_CONST, 0, tokens[i + 2].pc_after, idx));
                }
                i += 3;
                continue;
            }
        }
        if tokens[i].wide && i + 2 < count && tokens[i + 1].op == 0x90 {
            let op2 = tokens[i + 2].op;
            if op2 == 0x04 || op2 == 0x06 {
                let value = tokens[i].imm_wide;
                if value.is_zero() {
                    insts.push(raw(OP_SET_ZERO, 0, tokens[i + 2].pc_after, 0));
                } else {
                    let idx = divisors.len() as u64;
                    divisors.push(Divisor::new(value));
                    insts.push(raw(if op2 == 0x04 { OP_DIV_CONST } else { OP_MOD_CONST }, 0, tokens[i + 2].pc_after, idx));
                }
                i += 3;
                continue;
            }
        }
        if tokens[i].small && i + 2 < count && tokens[i + 1].op == 0x80 && tokens[i + 2].op == 0x51 {
            insts.push(raw(OP_PUSH_DUP_MLOAD, 0, tokens[i + 2].pc_after, tokens[i].imm_u64));
            i += 3;
            continue;
        }
        if tokens[i].small && i + 2 < count && tokens[i + 1].op >= 0x81 && tokens[i + 1].op <= 0x8f && tokens[i + 2].op == 0x01 {
            let old_depth = tokens[i + 1].op - 0x80;
            insts.push(raw(OP_PUSH_DUP_ADD, old_depth, tokens[i + 2].pc_after, tokens[i].imm_u64));
            i += 3;
            continue;
        }
        if tokens[i].small && i + 1 < count {
            let op1 = tokens[i + 1].op;
            let imm = tokens[i].imm_u64;
            if op1 == 0x56 {
                if let Some(target_rank) = static_target(blocks, allow_static, imm) {
                    fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                    insts.push(raw(OP_JUMP_STATIC, 0, tokens[i + 1].pc_after, 0));
                    i += 2;
                    continue;
                }
                if is_invalid_dest(blocks, imm) {
                    insts.push(raw(OP_HALT_INVALID_JUMP, 0, tokens[i + 1].pc_after, 0));
                    i += 2;
                    continue;
                }
            }
            if op1 == 0x57 {
                if let Some(target_rank) = static_target(blocks, allow_static, imm) {
                    fixups.push(Fixup { inst_idx: insts.len(), target_rank });
                    insts.push(raw(OP_JUMPI_STATIC, 0, tokens[i + 1].pc_after, 0));
                    i += 2;
                    continue;
                }
                if is_invalid_dest(blocks, imm) {
                    insts.push(raw(OP_JUMPI_INVALID, 0, tokens[i + 1].pc_after, 0));
                    i += 2;
                    continue;
                }
            }
            if let Some(fused) = push_binop(op1) {
                insts.push(raw(fused, 0, tokens[i + 1].pc_after, imm));
                i += 2;
                continue;
            }
            if op1 == 0x1b || op1 == 0x1c || op1 == 0x1d {
                let shift = if imm > 256 { 256 } else { imm };
                let fused = if op1 == 0x1b { OP_SHL_IMM } else if op1 == 0x1c { OP_SHR_IMM } else { OP_SAR_IMM };
                insts.push(raw(fused, 0, tokens[i + 1].pc_after, shift));
                i += 2;
                continue;
            }
            if op1 == 0x51 {
                insts.push(raw(OP_MLOAD_IMM, 0, tokens[i + 1].pc_after, imm));
                i += 2;
                continue;
            }
            if op1 == 0x52 {
                insts.push(raw(OP_MSTORE_IMM, 0, tokens[i + 1].pc_after, imm));
                i += 2;
                continue;
            }
            if tokens[i + 1].small && imm <= 0xffff_ffff && tokens[i + 1].imm_u64 <= 0xffff_ffff {
                let can_fuse_next = i + 2 < count && {
                    let op2 = tokens[i + 2].op;
                    op2 == 0x56 || op2 == 0x57 || op2 == 0x51 || op2 == 0x52 || op2 == 0x90 || op2 == 0x50
                        || push_binop(op2).is_some() || op2 == 0x1b || op2 == 0x1c || op2 == 0x1d
                        || (op2 >= 0x80 && op2 <= 0x8f && i + 3 < count && (tokens[i + 3].op == 0x01 || tokens[i + 3].op == 0x51))
                };
                if !can_fuse_next {
                    let packed = imm | (tokens[i + 1].imm_u64 << 32);
                    insts.push(raw(OP_PUSH_PAIR32, 0, tokens[i + 1].pc_after, packed));
                    i += 2;
                    continue;
                }
            }
        }
        if tokens[i].wide && i + 1 < count {
            let op1 = tokens[i + 1].op;
            if op1 == 0x56 {
                insts.push(raw(OP_HALT_INVALID_JUMP, 0, tokens[i + 1].pc_after, 0));
                i += 2;
                continue;
            }
            if op1 == 0x57 {
                insts.push(raw(OP_JUMPI_INVALID, 0, tokens[i + 1].pc_after, 0));
                i += 2;
                continue;
            }
        }
        if t0_op >= 0x90 && t0_op <= 0x9f && i + 1 < count && tokens[i + 1].op == 0x50 {
            let depth = t0_op - 0x8f;
            insts.push(raw(OP_SWAP_POP, depth, tokens[i + 1].pc_after, 0));
            i += 2;
            continue;
        }
        if t0_op == 0x50 && i + 1 < count && tokens[i + 1].op == 0x50 {
            let mut end = i + 2;
            while end < count && tokens[end].op == 0x50 {
                end += 1;
            }
            insts.push(raw(OP_POP_N, 0, tokens[end - 1].pc_after, (end - i) as u64));
            i = end;
            continue;
        }
        if t0_op >= 0x80 && t0_op <= 0x8f && i + 1 < count {
            if let Some(fused) = dup_binop(tokens[i + 1].op) {
                let depth = t0_op - 0x7f;
                insts.push(raw(fused, depth, tokens[i + 1].pc_after, 0));
                i += 2;
                continue;
            }
        }
        let pc_after = tokens[i].pc_after;
        if tokens[i].small {
            if tokens[i].imm_u64 == 0 {
                insts.push(raw(OP_PUSH0, 0, pc_after, 0));
            } else {
                insts.push(raw(OP_PUSH_SMALL, 0, pc_after, tokens[i].imm_u64));
            }
        } else if tokens[i].wide {
            let idx = pool.len() as u64;
            pool.push(tokens[i].imm_wide);
            insts.push(raw(OP_PUSH_WIDE, 0, pc_after, idx));
        } else {
            insts.push(raw(t0_op, 0, pc_after, pc_after as u64));
        }
        i += 1;
    }
}

pub fn compile(padded: &[u8], len: usize, table: &[OpInfo; 256], blocks: &Analysis) -> Program {
    let allow_static = len <= MAX_STATIC_JUMP_LEN;
    let block_count = blocks.count();
    let mut insts: Vec<RawInst> = Vec::with_capacity(len / 2 + block_count + 4);
    let mut pool: Vec<U256> = Vec::new();
    let mut divisors: Vec<Divisor> = Vec::new();
    let mut block_ips: Vec<u32> = Vec::with_capacity(block_count);
    let mut fixups: Vec<Fixup> = Vec::new();
    let mut tokens: Vec<Token> = Vec::with_capacity(32);

    let mut pc: usize = 0;
    let mut rank: u32 = 0;
    while pc < len {
        let packed = blocks.block_at(rank);
        insts.push(raw(OP_BLOCK_ENTER, 0, pc as u32, packed));
        block_ips.push(insts.len() as u32);
        tokens.clear();
        if padded[pc] == 0x5b {
            pc += 1;
            if pc < len && padded[pc] != 0x5b {
                tokenize_block(padded, len, table, &mut pc, &mut tokens);
            }
        } else {
            tokenize_block(padded, len, table, &mut pc, &mut tokens);
        }
        emit_block(&mut tokens, blocks, allow_static, &mut insts, &mut pool, &mut divisors, &mut fixups);
        rank += 1;
    }
    insts.push(raw(OP_BLOCK_ENTER, 0, len as u32, 0));
    insts.push(raw(0x00, 0, len as u32, len as u64));

    let mut f: usize = 0;
    while f < fixups.len() {
        let fixup = &fixups[f];
        let target_ip = block_ips[fixup.target_rank as usize] as isize;
        let delta = target_ip - (fixup.inst_idx as isize);
        let packed = blocks.block_at(fixup.target_rank);
        let gas = packed & GAS_MASK;
        let req = (packed >> REQUIRED_SHIFT) & HEIGHT_MASK;
        let grow = (packed >> GROWTH_SHIFT) & HEIGHT_MASK;
        insts[fixup.inst_idx].imm =
            gas | (req << JUMP_REQ_SHIFT) | (grow << JUMP_GROW_SHIFT) | ((delta as u64) << JUMP_DELTA_SHIFT);
        f += 1;
    }

    #[cfg(all(
        not(feature = "rattle"),
        target_arch = "x86_64",
        target_feature = "avx512vl",
        target_feature = "avx512vbmi",
        target_feature = "avx512vbmi2"
    ))]
    let threaded = crate::threaded::build_threaded(insts.as_slice());

    Program {
        #[cfg(any(
            feature = "rattle",
            not(all(target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")),
            test
        ))]
        insts,
        #[cfg(all(
            not(feature = "rattle"),
            target_arch = "x86_64",
            target_feature = "avx512vl",
            target_feature = "avx512vbmi",
            target_feature = "avx512vbmi2"
        ))]
        threaded,
        pool,
        divisors,
        block_ips,
    }
}

fn tokenize_block(padded: &[u8], len: usize, table: &[OpInfo; 256], pc: &mut usize, tokens: &mut Vec<Token>) {
    loop {
        let start = *pc;
        let op = padded[start];
        let info = table[op as usize];
        if !info.valid {
            *pc = start + 1;
            tokens.push(Token { op: OP_INVALID, pc_after: *pc as u32, small: false, wide: false, imm_u64: 0, imm_wide: U256::ZERO });
            break;
        }
        *pc = start + 1;
        if op == 0x5f {
            tokens.push(Token { op, pc_after: *pc as u32, small: true, wide: false, imm_u64: 0, imm_wide: U256::ZERO });
        } else if op == 0x58 {
            tokens.push(Token { op: OP_PUSH_SMALL, pc_after: *pc as u32, small: true, wide: false, imm_u64: start as u64, imm_wide: U256::ZERO });
        } else if op == 0x38 {
            tokens.push(Token { op: OP_PUSH_SMALL, pc_after: *pc as u32, small: true, wide: false, imm_u64: len as u64, imm_wide: U256::ZERO });
        } else if op >= 0x60 && op <= 0x67 {
            let count = (op - 0x5f) as usize;
            let value = decode_push_small(padded, start + 1, count);
            *pc = start + 1 + count;
            tokens.push(Token { op, pc_after: *pc as u32, small: true, wide: false, imm_u64: value, imm_wide: U256::ZERO });
        } else if op >= 0x68 && op <= 0x7f {
            let count = (op - 0x5f) as usize;
            let value = push_wide(padded, start + 1, count);
            *pc = start + 1 + count;
            if value.fits_u64() {
                tokens.push(Token { op, pc_after: *pc as u32, small: true, wide: false, imm_u64: value.low_u64(), imm_wide: U256::ZERO });
            } else {
                tokens.push(Token { op, pc_after: *pc as u32, small: false, wide: true, imm_u64: 0, imm_wide: value });
            }
        } else {
            tokens.push(Token { op, pc_after: *pc as u32, small: false, wide: false, imm_u64: 0, imm_wide: U256::ZERO });
        }
        if ends_block(op) || *pc >= len || padded[*pc] == 0x5b {
            break;
        }
    }
}
