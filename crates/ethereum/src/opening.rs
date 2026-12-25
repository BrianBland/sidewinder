use evm::NativeSet;
use evm::B256;
use executor::AccountWrite;
use sched::StateReader;

use crate::block::EthBlock;
use crate::fault::BlockError;
use crate::header::Rules;
use crate::unit::Seat;
use crate::unit::Task;

pub fn open_state<R: StateReader, N: NativeSet>(rules: &Rules, reader: &R, natives: &N, block: &EthBlock) -> Result<(Vec<AccountWrite>, Vec<(B256, Vec<u8>)>), BlockError> {
    let group = Task::new(rules, block).group(&mut Seat::new(rules), reader, natives, true)?;
    Ok((group.writes, group.codes))
}
