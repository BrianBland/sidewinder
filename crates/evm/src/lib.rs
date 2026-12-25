mod amsterdam;
mod analysis;
mod auth;
mod branch;
mod control;
mod database;
mod db;
mod desk;
mod errand;
#[cfg(any(test, not(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
))))]
mod exec;
mod flight;
use gas;
mod host;
mod interpreter;
mod journal;
mod kcache;
mod machine;
use step::opcode;
mod precompile;
mod program;
mod runahead;
mod shade;
mod touches;
mod traced;
#[cfg(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
))]
mod threaded;
mod types;
mod looking;
mod storing;
mod answering;
mod walk;
mod watch;

#[cfg(not(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
)))]
use exec as engine;
#[cfg(all(
    not(any(feature = "rattle", debug_assertions)),
    target_arch = "x86_64",
    target_feature = "avx512vl",
    target_feature = "avx512vbmi",
    target_feature = "avx512vbmi2"
))]
use threaded as engine;

#[cfg(test)]
mod amsterdam_tests;
#[cfg(test)]
mod amsterdam_vectors;
#[cfg(all(test, not(feature = "rattle")))]
mod contest;
#[cfg(test)]
mod runahead_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
#[cfg(all(test, not(feature = "rattle")))]
mod watch_tests;

pub use amsterdam::{moves_of, FIRST_OUTER, OPERAND};
pub use analysis::{Analysis, GAS_MASK as BLOCK_GAS_MASK, GROWTH_SHIFT as BLOCK_GROWTH_SHIFT, HEIGHT_MASK as BLOCK_HEIGHT_MASK, REQUIRED_SHIFT as BLOCK_REQUIRED_SHIFT};
pub use branch::dead_end_reach;
pub use auth::{apply_authorization, authorization_digest, AuthOutcome, Authorization, RecoverAuthority};
pub use db::{DbAccount, InMemoryDb};
pub use desk::{Desk, Served};
pub use errand::{Aside, Errand};
pub use flight::{Flight, Landing, Script, Touch};
pub use gas::{intrinsic_gas, IntrinsicGas};
pub use host::{CallKind, Frame};
pub use journal::{
    Account, AccountDiff, AccountRead, Checkpoint, Journal, ReadSet, Slot, SstoreState, StateDiff, StorageRead, Trailed,
    ENV_BLOB_BASEFEE, ENV_COINBASE, ENV_GAS_LIMIT, ENV_NUMBER, ENV_PREVRANDAO, ENV_TIMESTAMP, FIELD_ALL, FIELD_BALANCE, FIELD_CODE, FIELD_LIVE, FIELD_NONCE, Predicate, Side, Symbol, Test, TAG_CONCRETE, TAG_NONE,
};
pub use machine::{create2_address, create_address, transact_call, FrameResult, Machine, Message, Opening};
pub use precompile::{
    IdentityOnly, NativeCall, NativeResult, NativeSet, NoNatives, NoPrecompiles, PrecompileResult, PrecompileSet, PrecompileStatus,
};
pub use types::{
    address_to_word, delegation_of, word_to_address, AccountInfo, Address, BlockEnv, Bytecode, Database, Env, ExitStatus, Fork, FrozenCode, Glimpse,
    HaltReason, Log, Spec, TxEnv, Vision, VisionEnd, B256, KECCAK_EMPTY,
};
pub use watch::{Entered, Fault, FrameKind, Left, Metering, Sight, Stepped, Unwatched, Watch};
