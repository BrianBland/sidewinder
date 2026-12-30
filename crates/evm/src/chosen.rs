#[cfg(any(test, not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))))]
pub mod exec;
#[cfg(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
#[path = "threaded.rs"]
pub mod threaded;
#[cfg(not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub use exec as engine;
#[cfg(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
pub use threaded as engine;
#[cfg(all(test, not(feature = "rattle")))]
#[path = "contest.rs"]
pub mod contest;
#[cfg(all(test, not(feature = "rattle")))]
#[path = "watch_tests.rs"]
pub mod watch_tests;

#[cfg(all(test, not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
pub type Plain = Vec<crate::program::RawInst>;

#[cfg(not(all(test, not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
pub type Plain = ();

#[cfg(all(test, not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2"))]
#[inline(always)]
pub fn steps(program: &crate::program::Program) -> &[crate::program::RawInst] {
    program.plain.as_slice()
}

#[cfg(not(all(not(any(feature = "rattle", debug_assertions)), target_arch = "x86_64", target_feature = "avx512vl", target_feature = "avx512vbmi", target_feature = "avx512vbmi2")))]
#[inline(always)]
pub fn steps(program: &crate::program::Program) -> &[crate::program::RawInst] {
    program.steps.as_slice()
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

#[cfg(not(eager))]
pub(crate) const WARM_CALLS: u32 = 32;
#[cfg(eager)]
pub(crate) const WARM_CALLS: u32 = 1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Choice {
    Natural,
    Plain,
    Engine,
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
