use std::cell::RefCell;

use evm::Database;
use evm::NativeSet;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::BlockOutput;
use executor::Senders;
use executor::TxError;
use sched::Crew;
use sched::Frame;
use sched::Lanes;
use sched::Parked;
use sched::Report;
use sched::Source;
use sched::StateReader;
use u256::U256;

use crate::fault::BlockError;
use crate::groups::close_block;
use crate::groups::open_block;
use crate::output::EthOutput;
use crate::requests::add_deposits;
use crate::requests::typed;
use crate::requests::DEPOSITS;
use crate::unit::Task;

struct EthFrame<'f, 't, 'a> {
    task: &'f Task<'t, 'a>,
    requests: Vec<Vec<u8>>,
    fault: Option<BlockError>,
}

impl<'f, 't, 'a> EthFrame<'f, 't, 'a> {
    fn new(task: &'f Task<'t, 'a>) -> EthFrame<'f, 't, 'a> {
        EthFrame { task, requests: Vec::new(), fault: None }
    }

    fn output(self, done: Result<(BlockOutput, Report), executor::BlockError>) -> Result<(EthOutput, Report), BlockError> {
        if let Some(fault) = self.fault {
            return Err(fault);
        }
        let (output, report) = done.map_err(|fault| BlockError::Transaction { index: fault.transaction_index as u32, error: fault.error })?;
        let mut deposits: Vec<u8> = Vec::new();
        for receipt in output.receipts.iter() {
            if !add_deposits(&self.task.rules.deposit_contract, receipt.logs.as_slice(), &mut deposits) {
                return Err(BlockError::Deposit);
            }
        }
        let mut requests: Vec<Vec<u8>> = Vec::with_capacity(self.requests.len() + 1);
        requests.extend(typed(DEPOSITS, deposits.as_slice()));
        requests.extend(self.requests);
        let output = EthOutput {
            receipts: output.receipts,
            receipts_trie: output.receipts_trie,
            receipts_root: output.receipts_root,
            logs_bloom: output.logs_bloom,
            gas_used: output.gas_used,
            blob_gas_used: output.blob_gas_used.unwrap_or(0),
            requests,
            state: Some(output.state),
            list: None,
        };
        Ok((output, report))
    }

    fn input<'i>(&self, senders: Senders<'i>) -> BlockInput<'i>
    where
        't: 'i,
    {
        let header = &self.task.block.header;
        BlockInput {
            number: header.number,
            timestamp: header.timestamp,
            gas_limit: header.gas_limit,
            base_fee: header.base_fee.unwrap_or(U256::ZERO),
            coinbase: header.beneficiary,
            prevrandao: header.mix_hash,
            parent_hash: header.parent_hash,
            parent_beacon_block_root: header.parent_beacon_block_root,
            transactions: self.task.block.transactions.as_slice(),
            senders,
        }
    }
}

impl Frame for EthFrame<'_, '_, '_> {
    fn open<'n, D: Database, N: NativeSet>(&mut self, db: D, natives: &'n N) -> Result<BlockExecutor<'n, D, N>, TxError> {
        let mut executor = BlockExecutor::open(self.task.context.clone(), db, natives, self.task.rules.most_blob_gas());
        open_block(&mut executor, &self.task.block.header);
        Ok(executor)
    }

    fn close<D: Database, N: NativeSet>(&mut self, executor: &mut BlockExecutor<'_, D, N>) -> Result<(), TxError> {
        match close_block(executor, self.task.rules, self.task.block.withdrawals.as_slice()) {
            Ok(requests) => {
                self.requests = requests;
                Ok(())
            }
            Err(fault) => {
                self.fault = Some(fault);
                Err(TxError::SystemCallFailed)
            }
        }
    }

    fn missed(&mut self, missing: u32) {
        if missing != 0 {
            self.fault = Some(BlockError::StateUnavailable);
        }
    }
}

pub(crate) fn run_scheduled<S: StateReader + Sync, N: NativeSet, L: Lanes + Sync>(
    task: &Task,
    base: &S,
    natives: &N,
    lanes: &L,
    senders: Senders,
    workers: usize,
) -> Result<(EthOutput, Report), BlockError> {
    let mut frame = EthFrame::new(task);
    let input = frame.input(senders);
    let done = sched::execute_framed(&mut frame, base, natives, lanes, &input, workers);
    frame.output(done)
}

pub(crate) fn run_crewed<S: Source, N: NativeSet, L: Lanes + Clone + Send + Sync + 'static>(
    task: &Task,
    crew: &Crew<Parked, L>,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    senders: Senders,
    workers: usize,
) -> Result<(EthOutput, Report), BlockError> {
    let mut frame = EthFrame::new(task);
    let input = frame.input(senders);
    let done = sched::execute_framed_crewed(&mut frame, crew, source, natives, lanes, &input, workers, 0);
    frame.output(done)
}
