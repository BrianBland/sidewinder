mod arena;
pub mod cpu;
mod engine;
mod helpers;
mod probe;
mod swap;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod weave;

pub use engine::{Engine, Tally};
pub use swap::Forge;

use std::ops::Deref;

use evm::{
    Address, Database, Desk, Env, Flight, Gate, Journal, Landing, NativeCall, NativeResult, NativeSet, PrecompileResult, Script, Spec,
};

#[derive(Clone, Copy)]
pub struct Lent<'a>(pub &'a Engine);

impl Deref for Lent<'_> {
    type Target = Engine;

    #[inline]
    fn deref(&self) -> &Engine {
        self.0
    }
}

#[derive(Clone, Copy)]
pub struct Compiled<N, E = Lent<'static>> {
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

    #[inline]
    fn board<D: Database>(&self, script: &Script, gate: &mut Gate) -> bool {
        match &self.engine {
            Some(engine) => {
                engine.board::<D>(script, gate);
                true
            }
            None => false,
        }
    }

    fn settle(&self, script: &Script, cell: u32, gate: &mut Gate) -> u64 {
        match &self.engine {
            Some(engine) => engine.settle(script, cell, gate),
            None => 0,
        }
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
