use std::cell::RefCell;

use builder::Proposal;
use evm::NativeSet;
use evm::B256;
use executor::AccountWrite;
use executor::Speculation;
use sched::Crew;
use sched::Source;

pub struct Staff<'a, S, N> {
    pub crew: &'a Crew<N>,
    pub source: &'a RefCell<S>,
    pub natives: N,
    pub workers: usize,
    pub budget_ns: Option<u64>,
}

impl<S: Source, N: NativeSet + Clone + Send + Sync + 'static> Staff<'_, S, N> {
    pub fn guess(&self, proposal: &Proposal, beneath: (&[AccountWrite], &[(B256, Vec<u8>)])) -> Vec<Option<Speculation>> {
        self.crew.base().limit(self.budget_ns);
        let (speculations, _) = self.crew.speculate(proposal.context.clone(), self.natives.clone(), beneath, proposal.transactions, proposal.senders, self.source, self.workers);
        self.crew.base().limit(None);
        speculations
    }
}
