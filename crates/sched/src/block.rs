use chainspec::ChainConfig;
use evm::Address;
use evm::NativeSet;
use evm::B256;
use executor::AccountWrite;
use executor::BlockContext;
use executor::BlockError;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::BlockOutput;
use executor::Speculation;
use l1fee::L1BlockInfo;

use std::cell::RefCell;
use std::sync::Arc;

use crate::crew::Crew;
use crate::engine::speculate_served;
use crate::engine::Report;
use crate::engine::Serve;
use crate::engine::Settler;
use crate::engine::Unserved;
use crate::park::Parked;
use crate::park::Server;
use crate::park::Source;
use crate::state::Lanes;
use crate::state::ReaderDb;
use crate::state::StateReader;

fn l1_info_of(transactions: &[&[u8]]) -> Option<L1BlockInfo> {
    if transactions.len() == 0 {
        return None;
    }
    let first = match types::decode(transactions[0]) {
        Ok(first) => first,
        Err(_) => return None,
    };
    if !first.is_deposit() {
        return None;
    }
    match l1fee::parse_l1_info(first.input()) {
        Ok(info) => Some(info),
        Err(_) => None,
    }
}

pub fn serial_prefix(transactions: &[&[u8]]) -> usize {
    let mut count: usize = 0;
    while count < transactions.len() {
        let raw = transactions[count];
        if raw.len() == 0 || raw[0] != types::DEPOSIT_TX_TYPE {
            break;
        }
        count += 1;
    }
    count
}

pub fn execute_block<S: StateReader + Sync, N: NativeSet, L: Lanes + Sync>(
    config: &ChainConfig,
    base: &S,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
) -> Result<(BlockOutput, Report), BlockError> {
    run(config, base, natives, block, 0, |context, overlay, codes, rest, senders, _, _| {
        let (speculations, report) =
            speculate_served::<S, L, Unserved>(context, base, lanes, overlay, codes, rest, senders, Vec::new(), 0, workers, None, None);
        (speculations, report, 0)
    })
}

pub fn execute_block_served<S: Source, N: NativeSet, L: Lanes + Sync>(
    config: &ChainConfig,
    parked: &Parked,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockOutput, Report), BlockError> {
    parked.expect(source, block.transactions, block.senders);
    let settled = parked.settled(source);
    let mut server = Server { parked, source };
    run(config, &settled, natives, block, probe_rounds, |context, overlay, codes, rest, senders, probing, settler| {
        server.probe(probing);
        let (speculations, report) =
            speculate_served(context, parked, lanes, overlay, codes, rest, senders, Vec::new(), 0, workers, Some(&mut server), if probing { None } else { Some(settler) });
        let missed = server.missed();
        if !probing || missed == 0 {
            server.probe(false);
        }
        (speculations, report, missed)
    })
}

pub fn execute_block_crewed<S: Source, N: NativeSet, L: Lanes + Clone + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, L>,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockOutput, Report), BlockError> {
    let parked = crew.base();
    parked.expect(source, block.transactions, block.senders);
    let settled = parked.settled(source);
    let mut server = Server { parked, source };
    let mut bodies: Option<Arc<Vec<Vec<u8>>>> = None;
    run(config, &settled, natives, block, probe_rounds, |context, overlay, codes, rest, senders, probing, settler| {
        if bodies.is_none() {
            bodies = Some(Arc::new(rest.iter().map(|body| body.to_vec()).collect()));
        }
        let shared_bodies = match &bodies {
            Some(shared_bodies) => shared_bodies.clone(),
            None => Arc::new(Vec::new()),
        };
        server.probe(probing);
        let (speculations, report) =
            crew.speculate(context, lanes.clone(), overlay, codes, &shared_bodies, senders, Vec::new(), 0, workers, &mut server, if probing { None } else { Some(settler) });
        let missed = server.missed();
        if !probing || missed == 0 {
            server.probe(false);
        }
        (speculations, report, missed)
    })
}

fn run<C: StateReader, N: NativeSet, F>(
    config: &ChainConfig,
    serial: &C,
    natives: &N,
    block: &BlockInput,
    probe_rounds: u32,
    mut step: F,
) -> Result<(BlockOutput, Report), BlockError>
where
    F: FnMut(&BlockContext, &[AccountWrite], &[(B256, Vec<u8>)], &[&[u8]], Option<&[Address]>, bool, &mut dyn Settler) -> (Vec<Option<Speculation>>, Report, u64),
{
    let began = sys::time::monotonic_nanos();
    let l1_info = l1_info_of(block.transactions);
    let db = ReaderDb::new(serial);
    let mut executor = match BlockExecutor::new(config, db, natives, block, l1_info) {
        Ok(executor) => executor,
        Err(error) => return Err(BlockError { transaction_index: 0, error }),
    };
    let total = block.transactions.len();
    let prefix = serial_prefix(block.transactions);
    let mut index: usize = 0;
    while index < prefix {
        let known_sender = match block.senders {
            Some(senders) => Some(&senders[index]),
            None => None,
        };
        match executor.execute(block.transactions[index], known_sender) {
            Ok(()) => {}
            Err(error) => return Err(BlockError { transaction_index: index, error }),
        }
        index += 1;
    }
    let mut rest: Vec<&[u8]> = Vec::with_capacity(total - prefix);
    let mut rest_senders: Vec<Address> = Vec::new();
    index = prefix;
    while index < total {
        rest.push(block.transactions[index]);
        match block.senders {
            Some(senders) => rest_senders.push(senders[index]),
            None => {}
        }
        index += 1;
    }
    let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
    let overlay = executor.overlay(&mut codes);
    let context = executor.context().clone();
    let mut round: u32 = 0;
    let prepared = sys::time::monotonic_nanos();
    let (speculations, mut report) = loop {
        let probing = round < probe_rounds;
        let (speculations, mut report, missed) = step(
            &context,
            overlay.as_slice(),
            codes.as_slice(),
            rest.as_slice(),
            match block.senders {
                Some(_) => Some(rest_senders.as_slice()),
                None => None,
            },
            probing,
            &mut executor,
        );
        if !probing || missed == 0 {
            report.probes = round;
            break (speculations, report);
        }
        round += 1;
    };
    let speculated = sys::time::monotonic_nanos();
    let mut position = report.settled as usize;
    let mut pending = speculations.into_iter().skip(position);
    while position < rest.len() {
        let speculation = match pending.next() {
            Some(speculation) => speculation,
            None => None,
        };
        let mut sender: Option<Address> = match block.senders {
            Some(_) => Some(rest_senders[position]),
            None => None,
        };
        let committed = match speculation {
            Some(speculation) => {
                match speculation.sender {
                    Some(recovered) => {
                        sender = Some(recovered);
                    }
                    None => {}
                }
                executor.commit(speculation)
            }
            None => false,
        };
        if !committed {
            report.fallbacks += 1;
            let known_sender = match &sender {
                Some(sender) => Some(sender),
                None => None,
            };
            match executor.execute(rest[position], known_sender) {
                Ok(()) => {}
                Err(error) => return Err(BlockError { transaction_index: prefix + position, error }),
            }
        }
        position += 1;
    }
    let committed = sys::time::monotonic_nanos();
    let (output, _) = executor.finish();
    report.phase_nanos = [prepared - began, speculated - prepared, committed - speculated, sys::time::monotonic_nanos() - committed];
    Ok((output, report))
}
