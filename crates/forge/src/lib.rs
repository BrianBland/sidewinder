mod arena;
pub mod cpu;
mod engine;
#[cfg(not(feature = "rattle"))]
mod helpers;
mod probe;
mod swap;

#[cfg(all(test, not(feature = "rattle")))]
mod tests;
#[cfg(all(test, not(feature = "rattle")))]
mod weave;

#[cfg(all(test, feature = "rattle"))]
mod absent {
    #[test]
    fn the_engine_is_unavailable() {
        assert!(crate::Engine::new(1 << 20, 1).is_none());
    }
}

pub use engine::{Engine, Tally};
pub use swap::Forge;

use std::ops::Deref;

use evm::{
    Address, Database, Desk, Env, Flight, Journal, Landing, NativeCall, NativeResult, NativeSet, PrecompileResult, Script, Spec,
};

#[derive(Clone, Copy)]
pub struct Compiled<N, E = &'static Engine> {
    pub inner: N,
    pub engine: Option<E>,
}

impl<N: NativeSet, E: Deref<Target = Engine>> NativeSet for Compiled<N, E> {
    const COMPILES: bool = true;

    #[inline]
    fn ready(&self, script: &Script, cell: u32) -> u32 {
        match &self.engine {
            Some(engine) => engine.ready(script, cell),
            None => 0,
        }
    }

    #[inline]
    fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        self.engine.as_ref()?.fly(flight, desk)
    }

    fn contains(&self, address: &Address) -> bool {
        self.inner.contains(address)
    }

    fn run<D: Database>(&self, journal: &mut Journal<D>, env: &Env, spec: &Spec, call: &NativeCall, input: &[u8]) -> PrecompileResult {
        self.inner.run(journal, env, spec, call, input)
    }

    fn prewarmed(&self, address: &Address) -> bool {
        self.inner.prewarmed(address)
    }

    fn run_native<D: Database>(&self, journal: &mut Journal<D>, env: &Env, spec: &Spec, call: &NativeCall, input: &[u8]) -> NativeResult {
        self.inner.run_native(journal, env, spec, call, input)
    }
}
