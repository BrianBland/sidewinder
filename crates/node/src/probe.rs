use chainspec::ChainConfig;
use evm::NativeSet;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::Senders;

use crate::header::ExecHeader;
use crate::state::Backing;
use crate::state::Overlay;
use crate::sync::Body;

pub struct ProbeReport {
    pub executed: usize,
    pub failed: usize,
}

pub fn probe_block<B: Backing, N: NativeSet>(
    config: &ChainConfig,
    state: Overlay<B>,
    natives: &N,
    header: &ExecHeader,
    body: Body,
    senders: Senders,
) -> (ProbeReport, Option<Overlay<B>>) {
    let mut report = ProbeReport { executed: 0, failed: 0 };
    let transactions = match body.transactions() {
        Some(transactions) => transactions,
        None => return (report, Some(state)),
    };
    if !senders.covers(transactions.len()) {
        return (report, Some(state));
    }
    let input = BlockInput {
        number: header.number,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        base_fee: header.base_fee,
        coinbase: header.coinbase,
        prevrandao: header.prevrandao,
        parent_hash: header.parent_hash,
        parent_beacon_block_root: header.parent_beacon_block_root,
        transactions: &transactions,
        senders,
    };
    let l1_info = executor::l1_info_from_first_transaction(&transactions);
    let mut executor = match BlockExecutor::new(config, state, natives, &input, l1_info) {
        Ok(executor) => executor,
        Err(_) => return (report, None),
    };
    let mut index = 0usize;
    while index < transactions.len() {
        match executor.execute(transactions[index], senders.get(index).as_ref()) {
            Ok(()) => report.executed += 1,
            Err(_) => report.failed += 1,
        }
        index += 1;
    }
    let (_, state) = executor.finish();
    (report, Some(state))
}
