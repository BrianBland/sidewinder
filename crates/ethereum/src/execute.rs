use std::cell::RefCell;

use bal::Bal;
use evm::NativeSet;
use executor::Senders;
use sched::Crew;
use sched::Lanes;
use sched::Parked;
use sched::Report;
use sched::Source;
use sched::StateReader;

use crate::block::EthBlock;
use crate::fault::BlockError;
use crate::header::Rules;
use crate::listed::run_listed;
use crate::listed::run_served;
use crate::output::EthOutput;
use crate::scheduled::run_crewed;
use crate::scheduled::run_scheduled;
use crate::serial::run_serial;
use crate::unit::Task;

pub fn read_list<'a>(block: &EthBlock, raw: &'a [u8]) -> Result<Bal<'a>, BlockError> {
    if block.header.block_access_list_hash != Some(Bal::hash(raw)) {
        return Err(BlockError::ListHash);
    }
    Bal::parse(raw, block.transactions.len(), block.header.gas_limit).map_err(BlockError::List)
}

pub fn execute_block<S: StateReader + Sync, N: NativeSet, L: Lanes + Sync>(
    rules: &Rules,
    base: &S,
    natives: &N,
    lanes: &L,
    block: &EthBlock,
    list: Option<&Bal>,
    senders: Senders,
    workers: usize,
) -> Result<EthOutput, BlockError> {
    let task = Task::new(rules, block);
    let output = match list {
        Some(list) if list.last_index() != block.last_index() => return Err(BlockError::ListIndices),
        Some(list) => run_listed(&task, base, natives, lanes, list, senders, workers)?,
        None if rules.has_list() => run_serial(&task, base, natives, senders)?,
        None => run_scheduled(&task, base, natives, lanes, senders, workers)?.0,
    };
    output.agrees_with(&block.header)?;
    if let Some(list) = &output.list {
        let _ = Bal::parse(list.as_slice(), block.transactions.len(), block.header.gas_limit).map_err(BlockError::List)?;
    }
    Ok(output)
}

pub fn foretell<S: Source>(parked: &Parked, source: &RefCell<S>, list: &Bal) {
    let accounts = list.accounts();
    parked.ask_for(
        source,
        accounts.iter().map(|entry| &entry.address),
        accounts.iter().flat_map(|entry| {
            let changed = list.slots_of(entry).iter().map(|slot| &slot.key);
            changed.chain(list.reads_of(entry).iter()).map(|key| (&entry.address, key))
        }),
    );
}

pub fn execute_block_served<S: Source, N: NativeSet, L: Lanes + Sync>(
    rules: &Rules,
    parked: &Parked,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &EthBlock,
    list: &Bal,
    senders: Senders,
    workers: usize,
) -> Result<EthOutput, BlockError> {
    if list.last_index() != block.last_index() {
        return Err(BlockError::ListIndices);
    }
    let output = run_served(&Task::new(rules, block), parked, source, natives, lanes, list, senders, workers)?;
    output.agrees_with(&block.header)?;
    Ok(output)
}

pub fn execute_block_crewed<S: Source, N: NativeSet, L: Lanes + Clone + Send + Sync + 'static>(
    rules: &Rules,
    crew: &Crew<Parked, L>,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &EthBlock,
    senders: Senders,
    workers: usize,
) -> Result<(EthOutput, Report), BlockError> {
    if rules.has_list() {
        return Err(BlockError::UnsupportedFork);
    }
    let (output, report) = run_crewed(&Task::new(rules, block), crew, source, natives, lanes, senders, workers)?;
    output.agrees_with(&block.header)?;
    Ok((output, report))
}

pub fn build_list<S: StateReader, N: NativeSet>(rules: &Rules, base: &S, natives: &N, block: &EthBlock, senders: Senders) -> Result<EthOutput, BlockError> {
    run_serial(&Task::new(rules, block), base, natives, senders)
}
