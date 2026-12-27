use evm::Address;
use evm::Journal;
use evm::Machine;
use evm::NativeSet;
use evm::B256;
use executor::capture_writes;
use executor::speculate_absolute;
use executor::take_touched;
use executor::AccountWrite;
use executor::BlockContext;
use executor::Speculation;
use executor::Touched;
use sched::StateReader;

use crate::block::EthBlock;
use crate::fault::BlockError;
use crate::groups::close_block;
use crate::groups::open_block;
use crate::groups::Bench;
use crate::header::Rules;
use crate::view::Codes;
use crate::view::UnitDb;

pub(crate) struct Seat {
    machine: Machine,
    pub(crate) codes: Codes,
}

impl Seat {
    pub(crate) fn new(rules: &Rules) -> Seat {
        Seat { machine: Machine::new(rules.spec), codes: Codes::new() }
    }
}

pub(crate) struct Group {
    pub(crate) requests: Vec<Vec<u8>>,
    pub(crate) writes: Vec<AccountWrite>,
    pub(crate) codes: Vec<(B256, Vec<u8>)>,
    pub(crate) touched: Touched,
}

pub(crate) struct Task<'t, 'a> {
    pub(crate) rules: &'t Rules,
    pub(crate) context: BlockContext,
    pub(crate) block: &'t EthBlock<'a>,
}

impl<'t, 'a> Task<'t, 'a> {
    pub(crate) fn new(rules: &'t Rules, block: &'t EthBlock<'a>) -> Task<'t, 'a> {
        Task { rules, context: rules.context(&block.header), block }
    }

    pub(crate) fn group<R: StateReader, N: NativeSet>(&self, seat: &mut Seat, reader: &R, natives: &N, opens: bool) -> Result<Group, BlockError> {
        let mut journal = Journal::new(UnitDb::new(reader, &mut seat.codes));
        journal.record_touches(true);
        let mut bench = Bench { machine: &mut seat.machine, journal, context: &self.context, natives };
        let requests = if opens {
            open_block(&mut bench, &self.block.header);
            Ok(Vec::new())
        } else {
            close_block(&mut bench, self.rules, self.block.withdrawals.as_slice())
        };
        let mut journal = bench.journal;
        let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
        let writes = capture_writes(&journal, &mut codes, None);
        let touched = take_touched(&mut journal);
        if journal.into_db().missing != 0 {
            return Err(BlockError::StateUnavailable);
        }
        Ok(Group { requests: requests?, writes, codes, touched })
    }

    pub(crate) fn transaction<R: StateReader, N: NativeSet>(
        &self,
        seat: &mut Seat,
        reader: &R,
        natives: &N,
        at: usize,
        sender: Option<&Address>,
    ) -> Result<Speculation, BlockError> {
        let Some(raw) = self.block.transactions.get(at).copied() else {
            return Err(BlockError::StateUnavailable);
        };
        let db = UnitDb::new(reader, &mut seat.codes);
        let (speculation, db) = speculate_absolute(&mut seat.machine, &self.context, natives, db, raw, sender);
        if db.missing != 0 {
            return Err(BlockError::StateUnavailable);
        }
        match &speculation.result {
            Ok(_) => Ok(speculation),
            Err(error) => Err(BlockError::Transaction { index: at as u32, error: *error }),
        }
    }
}
