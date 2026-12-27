use bal::Builder;
use evm::NativeSet;
use executor::AccountWrite;
use executor::Senders;
use executor::Touched;
use evm::B256;
use sched::StateReader;

use crate::fault::BlockError;
use crate::output::EthOutput;
use crate::output::Ran;
use crate::output::Tally;
use crate::unit::Seat;
use crate::unit::Task;
use crate::view::Overlay;

struct Scribe<'b, S> {
    overlay: Overlay<'b, S>,
    builder: Builder,
}

impl<S: StateReader> Scribe<'_, S> {
    fn take(&mut self, index: u32, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)], touched: &Touched) -> Result<(), BlockError> {
        for address in touched.accounts.iter() {
            self.builder.touched_account(address);
        }
        for (address, key) in touched.slots.iter() {
            self.builder.touched_slot(address, key);
        }
        self.builder.writes(index, writes, codes);
        if self.overlay.apply(writes, codes) { Ok(()) } else { Err(BlockError::StateUnavailable) }
    }
}

pub(crate) fn run_serial<S: StateReader, N: NativeSet>(task: &Task, base: &S, natives: &N, senders: Senders) -> Result<EthOutput, BlockError> {
    let mut seat = Seat::new(task.rules);
    let mut scribe = Scribe { overlay: Overlay::new(base), builder: Builder::new() };
    let mut tally = Tally::new(task.rules, task.block.header.gas_limit);
    let opened = task.group(&mut seat, &scribe.overlay, natives, true)?;
    scribe.take(0, opened.writes.as_slice(), opened.codes.as_slice(), &opened.touched)?;
    for at in 0..task.block.transactions.len() {
        let speculation = task.transaction(&mut seat, &scribe.overlay, natives, at, senders.get(at).as_ref())?;
        scribe.take((at as u32).wrapping_add(1), speculation.writes.as_slice(), speculation.codes.as_slice(), &speculation.touched)?;
        tally.add(Ran::of(speculation).map_err(|error| BlockError::Transaction { index: at as u32, error })?)?;
    }
    let closed = task.group(&mut seat, &scribe.overlay, natives, false)?;
    scribe.take(task.block.last_index(), closed.writes.as_slice(), closed.codes.as_slice(), &closed.touched)?;
    Ok(tally.finish(closed.requests, Some(scribe.builder.finish())))
}
