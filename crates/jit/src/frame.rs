pub const STACK_TOP: i32 = 0;
pub const STACK_START: i32 = 8;
pub const GAS: i32 = 16;
pub const MEMORY: i32 = 24;
pub const MEMORY_LIMIT: i32 = 32;
pub const MEMORY_LEN: i32 = 40;
pub const INPUT: i32 = 48;
pub const INPUT_LIMIT: i32 = 56;
pub const INPUT_LEN: i32 = 64;
pub const RETURN_LEN: i32 = 72;
pub const FRAME: i32 = 80;
pub const ENV: i32 = 88;
pub const DESK: i32 = 96;
pub const HELPERS: i32 = 104;
pub const ENV_READS: i32 = 112;
pub const EXIT_PC: i32 = 120;
pub const EXIT_NEXT: i32 = 128;
pub const EXIT_KIND: i32 = 136;
pub const ARGUMENTS: i32 = 144;
pub const RESULT: i32 = 336;
pub const SPILLS: i32 = 368;
pub const LANDINGS: i32 = 2416;
pub const FIRST: i32 = 2456;
pub use evm::{ARGUMENT_COUNT, SPILL_COUNT};

pub const DOOR_STARTS: i32 = 0;
pub const DOOR_TARGETS: i32 = 8;
pub const DOOR_CELLS: i32 = 16;
pub const DOOR_SIZE: usize = 24;

pub const KIND_OP: u64 = 0;
pub const KIND_BLOCK: u64 = 1;
pub const KIND_MISS: u64 = 2;
pub const KIND_BAD_JUMP: u64 = 3;
pub const KIND_BROKE: u64 = 4;

pub const DONE: u64 = 0;
pub const REFUSED: u64 = 1;
pub const BROKE: u64 = 2;

pub const HELP_DIV: usize = 0;
pub const HELP_SDIV: usize = 1;
pub const HELP_MOD: usize = 2;
pub const HELP_SMOD: usize = 3;
pub const HELP_ADDMOD: usize = 4;
pub const HELP_MULMOD: usize = 5;
pub const HELP_SHL: usize = 6;
pub const HELP_SHR: usize = 7;
pub const HELP_SAR: usize = 8;
pub const HELP_BYTE: usize = 9;
pub const HELP_SIGNEXTEND: usize = 10;
pub const HELP_CLZ: usize = 11;
pub const HELP_POWER: usize = 12;
pub const HELP_KECCAK: usize = 13;
pub const HELP_COPY_INPUT: usize = 14;
pub const HELP_COPY_CODE: usize = 15;
pub const HELP_COPY_OUTPUT: usize = 16;
pub const HELP_COPY_MEMORY: usize = 17;
pub const HELP_LOAD: usize = 18;
pub const HELP_STORE: usize = 19;
pub const HELP_LOAD_TRANSIENT: usize = 20;
pub const HELP_STORE_TRANSIENT: usize = 21;
pub const HELP_OWN_BALANCE: usize = 22;
pub const HELP_BALANCE: usize = 23;
pub const HELP_CODE_SIZE: usize = 24;
pub const HELP_CODE_HASH: usize = 25;
pub const HELP_LOG: usize = 26;
pub const HELP_LOG_LAST: usize = 30;
pub const HELP_INPUT_WORD: usize = 31;
pub const HELP_GROW: usize = 32;
pub const HELP_DIV_BY: usize = 33;
pub const HELP_MOD_BY: usize = 34;
pub const HELP_SDIV_BY: usize = 35;
pub const HELP_SMOD_BY: usize = 36;
pub const HELP_MULMOD_BY: usize = 37;
pub const HELP_FITS: usize = 38;
pub const HELP_READ_SLOT: usize = 39;
pub const HELP_WRITE_SLOT: usize = 40;
pub const HELP_LOOK_BALANCE: usize = 41;
pub const HELP_LOOK_CODE_SIZE: usize = 42;
pub const HELP_LOOK_CODE_HASH: usize = 43;
pub const HELPER_COUNT: usize = 44;

#[derive(Clone, Copy)]
pub struct Facts {
    pub address: i32,
    pub caller: i32,
    pub value: i32,
    pub origin: i32,
    pub gas_price: i32,
    pub chain: i32,
    pub number: i32,
    pub coinbase: i32,
    pub timestamp: i32,
    pub gas_limit: i32,
    pub base_fee: i32,
    pub randomness: i32,
    pub blob_base_fee: i32,
    pub slot_number: i32,
}
