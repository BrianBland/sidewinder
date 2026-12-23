use evm::Address;
use evm::B256;
use executor::BlockExecutor;
use executor::Speculation;
use sched::Lanes;
use sched::StateReader;

use crate::build::SpeculationStats;
use crate::build::Speculator;

pub struct Parallel<'a, S, L> {
    pub base: &'a S,
    pub lanes: &'a L,
    pub workers: usize,
    pub budget_percent: u64,
}

impl<'a, D: evm::Database, N: evm::NativeSet, S: StateReader + Sync, L: Lanes + Sync> Speculator<D, N>
    for Parallel<'a, S, L>
{
    fn budget(&self, gas_remaining: u64) -> u64 {
        gas_remaining.saturating_mul(self.budget_percent) / 100
    }

    fn speculate(
        &self,
        executor: &mut BlockExecutor<'_, D, N>,
        transactions: &[&[u8]],
        senders: &[Address],
        stats: &mut SpeculationStats,
    ) -> Vec<Option<Speculation>> {
        let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
        let overlay = executor.overlay(&mut codes);
        let (speculations, report) = sched::speculate_all(
            executor.context(),
            self.base,
            self.lanes,
            overlay.as_slice(),
            codes.as_slice(),
            transactions,
            Some(senders),
            self.workers,
        );
        stats.workers = report.workers;
        stats.executions = report.executions;
        stats.aborts = report.aborts;
        stats.suspensions = report.suspensions;
        stats.tainted = report.tainted;
        speculations
    }
}
