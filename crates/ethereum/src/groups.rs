use evm::Address;
use evm::Database;
use evm::Journal;
use evm::Machine;
use evm::NativeSet;
use executor::system_call;
use executor::BlockContext;
use executor::BlockExecutor;
use executor::TxError;
use executor::BEACON_ROOTS_ADDRESS;
use executor::HISTORY_STORAGE_ADDRESS;
use payload::Withdrawal;
use types::Header;
use u256::U256;

use crate::fault::BlockError;
use crate::header::Rules;
use crate::requests::typed;

pub(crate) const WITHDRAWALS_ADDRESS: Address = [
    0x00, 0x00, 0x09, 0x61, 0xef, 0x48, 0x0e, 0xb5, 0x5e, 0x80, 0xd1, 0x9a, 0xd8, 0x35, 0x79, 0xa6, 0x4c, 0x00, 0x70, 0x02,
];
const CONSOLIDATIONS_ADDRESS: Address = [
    0x00, 0x00, 0xbb, 0xdd, 0xc7, 0xce, 0x48, 0x86, 0x42, 0xfb, 0x57, 0x9f, 0x8b, 0x00, 0xf3, 0xa5, 0x90, 0x00, 0x72, 0x51,
];
pub(crate) const BUILDER_DEPOSITS_ADDRESS: Address = [
    0x00, 0x00, 0xbf, 0xf4, 0x69, 0x84, 0xe3, 0x72, 0x56, 0x91, 0xfa, 0x54, 0x0a, 0x8c, 0x75, 0x89, 0x30, 0x0d, 0x82, 0x82,
];
pub(crate) const BUILDER_EXITS_ADDRESS: Address = [
    0x00, 0x00, 0x64, 0xd6, 0x78, 0x50, 0x5a, 0xd4, 0x8f, 0x8c, 0xcb, 0x09, 0x3b, 0xc6, 0x56, 0x13, 0x80, 0x0e, 0x82, 0x82,
];
pub const REQUEST_CONTRACTS: [Address; 4] = [WITHDRAWALS_ADDRESS, CONSOLIDATIONS_ADDRESS, BUILDER_DEPOSITS_ADDRESS, BUILDER_EXITS_ADDRESS];
const GWEI: u64 = 1_000_000_000;

pub(crate) trait Stage {
    type Db: Database;
    fn call(&mut self, target: &Address, data: &[u8]) -> Result<Vec<u8>, TxError>;
    fn state(&mut self) -> &mut Journal<Self::Db>;
}

pub(crate) struct Bench<'b, D, N> {
    pub(crate) machine: &'b mut Machine,
    pub(crate) journal: Journal<D>,
    pub(crate) context: &'b BlockContext,
    pub(crate) natives: &'b N,
}

impl<D: Database, N: NativeSet> Stage for Bench<'_, D, N> {
    type Db = D;

    fn call(&mut self, target: &Address, data: &[u8]) -> Result<Vec<u8>, TxError> {
        system_call(self.machine, &mut self.journal, self.context, self.natives, target, data)
    }

    fn state(&mut self) -> &mut Journal<D> {
        &mut self.journal
    }
}

impl<D: Database, N: NativeSet> Stage for BlockExecutor<'_, D, N> {
    type Db = D;

    fn call(&mut self, target: &Address, data: &[u8]) -> Result<Vec<u8>, TxError> {
        self.system_call(target, data)
    }

    fn state(&mut self) -> &mut Journal<D> {
        self.journal()
    }
}

pub(crate) fn open_block<S: Stage>(stage: &mut S, header: &Header) {
    if let Some(root) = &header.parent_beacon_block_root {
        let _ = stage.call(&BEACON_ROOTS_ADDRESS, root.as_slice());
    }
    let _ = stage.call(&HISTORY_STORAGE_ADDRESS, header.parent_hash.as_slice());
}

fn withdraw<D: Database>(journal: &mut Journal<D>, withdrawals: &[Withdrawal]) -> bool {
    for withdrawal in withdrawals.iter() {
        let account = journal.load_account(&withdrawal.address);
        journal.note_account(account);
        let amount = U256::from_u128(withdrawal.amount as u128 * GWEI as u128);
        if amount.is_zero() {
            continue;
        }
        if journal.balance(account).overflowing_add(amount).1 {
            return false;
        }
        journal.credit(account, amount);
    }
    journal.end_tx();
    true
}

pub(crate) fn close_block<S: Stage>(stage: &mut S, rules: &Rules, withdrawals: &[Withdrawal]) -> Result<Vec<Vec<u8>>, BlockError> {
    if !withdraw(stage.state(), withdrawals) {
        return Err(BlockError::Withdrawal);
    }
    let mut requests: Vec<Vec<u8>> = Vec::new();
    let calls = [(1u8, &WITHDRAWALS_ADDRESS), (2, &CONSOLIDATIONS_ADDRESS), (3, &BUILDER_DEPOSITS_ADDRESS), (4, &BUILDER_EXITS_ADDRESS)];
    let count = if rules.has_list() { calls.len() } else { 2 };
    for (kind, target) in calls[..count].iter() {
        match stage.call(target, &[]) {
            Ok(body) => requests.extend(typed(*kind, body.as_slice())),
            Err(error) => return Err(BlockError::SystemCall { target: **target, error }),
        }
    }
    Ok(requests)
}
