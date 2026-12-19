use chainspec::ChainConfig;
use evm::Address;
use evm::NativeSet;
use evm::B256;
use executor::BlockError;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::BlockOutput;
use l1fee::L1BlockInfo;

use std::cell::RefCell;

use crate::engine::speculate_served;
use crate::engine::Report;
use crate::engine::Serve;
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
    run(config, base, base, None::<&mut Unserved>, 0, natives, lanes, block, workers)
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
    let settled = parked.settled(source);
    let mut server = Server { parked, source };
    run(config, &settled, parked, Some(&mut server), probe_rounds, natives, lanes, block, workers)
}

fn run<C: StateReader, S: StateReader + Sync, V: Serve, N: NativeSet, L: Lanes + Sync>(
    config: &ChainConfig,
    serial: &C,
    base: &S,
    serve: Option<&mut V>,
    probe_rounds: u32,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
) -> Result<(BlockOutput, Report), BlockError> {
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
    let mut serve = serve;
    let mut round: u32 = 0;
    let (speculations, mut report) = loop {
        let probing = round < probe_rounds && serve.is_some();
        let hook: Option<&mut V> = match &mut serve {
            Some(serve) => {
                serve.probe(probing);
                Some(&mut **serve)
            }
            None => None,
        };
        let (speculations, mut report) = speculate_served(
            executor.context(),
            base,
            lanes,
            overlay.as_slice(),
            codes.as_slice(),
            rest.as_slice(),
            match block.senders {
                Some(_) => Some(rest_senders.as_slice()),
                None => None,
            },
            workers,
            hook,
        );
        let missed = match &mut serve {
            Some(serve) => serve.missed(),
            None => 0,
        };
        if !probing || missed == 0 {
            report.probes = round;
            match &mut serve {
                Some(serve) => serve.probe(false),
                None => {}
            }
            break (speculations, report);
        }
        round += 1;
    };
    let mut position: usize = 0;
    let mut pending = speculations.into_iter();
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
    let (output, _) = executor.finish();
    Ok((output, report))
}
