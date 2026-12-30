#[cfg(all(test, not(feature = "rattle")))]
#[path = "contest.rs"]
pub mod contest;
#[cfg(all(test, not(feature = "rattle")))]
#[path = "watch_tests.rs"]
pub mod watch_tests;

#[cfg(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
pub const HAS_RAW: bool = true;

#[cfg(not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub const HAS_RAW: bool = false;

#[cfg(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
#[inline(always)]
pub fn run_raw<D: crate::types::Database, P: crate::precompile::PrecompileSet, N: crate::precompile::NativeSet>(
    frame: &mut crate::host::Frame,
    room: &mut [u256::U256; crate::host::STACK_ROOM],
    memory: &mut Vec<u8>,
    return_data: &[u8],
    journal: &mut crate::journal::Journal<D>,
    env: &crate::types::Env,
    spec: &crate::types::Spec,
    table: &[crate::opcode::OpInfo; 256],
    precompiles: &P,
    natives: &N,
    backdrop: &mut crate::runahead::Backdrop,
    code: &crate::types::Bytecode,
    text: &[u8],
    analysis: &crate::analysis::Analysis,
) -> crate::host::Step {
    crate::raw::dispatch::fast::run_raw(frame, room, memory, return_data, journal, env, spec, table, precompiles, natives, backdrop, code, text, analysis)
}

#[cfg(not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
#[inline(always)]
pub fn run_raw<D: crate::types::Database, P: crate::precompile::PrecompileSet, N: crate::precompile::NativeSet>(
    _frame: &mut crate::host::Frame,
    _room: &mut [u256::U256; crate::host::STACK_ROOM],
    _memory: &mut Vec<u8>,
    _return_data: &[u8],
    _journal: &mut crate::journal::Journal<D>,
    _env: &crate::types::Env,
    _spec: &crate::types::Spec,
    _table: &[crate::opcode::OpInfo; 256],
    _precompiles: &P,
    _natives: &N,
    _backdrop: &mut crate::runahead::Backdrop,
    _code: &crate::types::Bytecode,
    _text: &[u8],
    _analysis: &crate::analysis::Analysis,
) -> crate::host::Step {
    crate::host::Step::Astray
}

#[cfg(feature = "rattle")]
pub mod slots {
    use u256::U256;

    use crate::host::STACK_ROOM;

    pub type Slot = U256;

    #[inline(always)]
    pub fn slot(word: U256) -> Slot {
        word
    }

    #[inline(always)]
    pub fn words(slots: &[Slot]) -> &[U256] {
        slots
    }

    #[inline(always)]
    pub fn room(slots: &mut [Slot]) -> Option<&mut [U256; STACK_ROOM]> {
        slots.first_chunk_mut::<STACK_ROOM>()
    }
}

#[cfg(not(feature = "rattle"))]
pub mod slots {
    use u256::U256;

    use crate::host::STACK_ROOM;

    #[repr(C, align(32))]
    #[derive(Clone, Copy)]
    pub struct Slot(U256);

    #[inline(always)]
    pub fn slot(word: U256) -> Slot {
        Slot(word)
    }

    #[inline(always)]
    pub fn words(slots: &[Slot]) -> &[U256] {
        unsafe { core::slice::from_raw_parts(slots.as_ptr().cast(), slots.len()) }
    }

    #[inline(always)]
    pub fn room(slots: &mut [Slot]) -> Option<&mut [U256; STACK_ROOM]> {
        let room = slots.first_chunk_mut::<STACK_ROOM>()?;
        Some(unsafe { &mut *(room as *mut [Slot; STACK_ROOM]).cast() })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Natural,
    Plain,
}

#[cfg(all(test, not(feature = "rattle")))]
pub(crate) mod choice {
    use super::Choice;

    thread_local! {
        pub(crate) static CHOICE: std::cell::Cell<Choice> = const { std::cell::Cell::new(Choice::Natural) };
    }

    pub(crate) fn get() -> Choice {
        CHOICE.get()
    }

    pub(crate) fn set(mode: Choice) {
        CHOICE.set(mode);
    }
}

#[cfg(not(all(test, not(feature = "rattle"))))]
pub(crate) mod choice {
    use super::Choice;

    #[inline(always)]
    pub(crate) fn get() -> Choice {
        Choice::Natural
    }

    #[inline(always)]
    pub(crate) fn set(_mode: Choice) {}
}
