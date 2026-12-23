use std::cell::RefCell;
use std::sync::Arc;

use builder::SpeculationStats;
use builder::Speculator;
use evm::Address;
use evm::NativeSet;
use executor::BlockExecutor;
use executor::Speculation;
use sched::Crew;
use sched::OwnedNatives;
use sched::Parked;
use sched::Server;
use sched::Source;

pub struct CrewSpeculator<'a, S, N> {
    pub crew: &'a Crew<Parked, OwnedNatives<N>>,
    pub source: &'a RefCell<S>,
    pub natives: N,
    pub workers: usize,
    pub budget_percent: u64,
    pub budget_ns: u64,
}

impl<'a, D: evm::Database, M: NativeSet, S: Source, N: NativeSet + Clone + Send + Sync + 'static> Speculator<D, M>
    for CrewSpeculator<'a, S, N>
{
    fn budget(&self, gas_remaining: u64) -> u64 {
        gas_remaining.saturating_mul(self.budget_percent) / 100
    }

    fn speculate(
        &self,
        executor: &mut BlockExecutor<'_, D, M>,
        transactions: &[&[u8]],
        senders: &[Address],
        stats: &mut SpeculationStats,
    ) -> Vec<Option<Speculation>> {
        self.speculate_known(executor, transactions, senders, Vec::new(), stats)
    }

    fn speculate_known(
        &self,
        executor: &mut BlockExecutor<'_, D, M>,
        transactions: &[&[u8]],
        senders: &[Address],
        known: Vec<Option<Speculation>>,
        stats: &mut SpeculationStats,
    ) -> Vec<Option<Speculation>> {
        if known.len() == transactions.len() && known.iter().all(|speculation| speculation.is_some()) {
            return known;
        }
        let mut codes: Vec<(evm::B256, Vec<u8>)> = Vec::new();
        let overlay = executor.overlay(&mut codes);
        let bodies: Arc<Vec<Vec<u8>>> = Arc::new(transactions.iter().map(|body| body.to_vec()).collect());
        let mut server = Server { parked: self.crew.base(), source: self.source };
        let deadline = if self.budget_ns == 0 { 0 } else { sys::time::monotonic_nanos() + self.budget_ns };
        self.crew.base().set_cutoff(deadline);
        let (speculations, report) = self.crew.speculate(
            executor.context(),
            OwnedNatives { natives: self.natives.clone() },
            overlay.as_slice(),
            codes.as_slice(),
            &bodies,
            Some(senders),
            known,
            deadline,
            self.workers,
            &mut server,
            None,
        );
        self.crew.base().set_cutoff(0);
        stats.workers = report.workers;
        stats.executions = report.executions;
        stats.aborts = report.aborts;
        stats.suspensions = report.suspensions;
        stats.tainted = report.tainted;
        speculations
    }
}
