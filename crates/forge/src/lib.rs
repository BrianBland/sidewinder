mod arena;
mod engine;
#[cfg(not(feature = "rattle"))]
mod helpers;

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

use evm::{
    Address, Database, Desk, Env, Flight, Journal, Landing, NativeCall, NativeResult, NativeSet, PrecompileResult, Script, Spec,
};

#[derive(Clone, Copy)]
pub struct Compiled<N> {
    pub inner: N,
    pub engine: Option<&'static Engine>,
}

impl<N: NativeSet> NativeSet for Compiled<N> {
    const COMPILES: bool = true;

    #[inline]
    fn ready(&self, script: &Script, cell: u32) -> bool {
        match self.engine {
            Some(engine) => engine.ready(script, cell),
            None => false,
        }
    }

    #[inline]
    fn fly<D: Database>(&self, flight: Flight, desk: &mut Desk<D>) -> Option<Landing> {
        self.engine?.fly(flight, desk)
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
