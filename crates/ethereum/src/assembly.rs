use std::rc::Rc;

use bal::Bal;
use bal::Builder;
use chainspec::EthereumConfig;
use chainspec::EthereumFork;
use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::Journal;
use evm::Machine;
use evm::NativeSet;
use evm::StateDiff;
use evm::B256;
use executor::speculate;
use executor::take_touched;
use executor::AccountWrite;
use executor::BlockContext;
use executor::BlockExecutor;
use executor::ExecutedReceipt;
use executor::GasUse;
use executor::Room;
use executor::SlotWrite;
use executor::Speculation;
use executor::Touched;
use executor::TxError;
use keyed::lawful::HashMap;
use payload::Withdrawal;
use types::Header;
use types::OrderedRoot;
use u256::U256;

use crate::block::EthBlock;
use crate::block::LARGEST_BLOCK;
use crate::fault::BlockError;
use crate::fees::next_base_fee;
use crate::fees::next_excess_blob_gas;
use crate::groups::close_block;
use crate::groups::open_block;
use crate::groups::Stage;
use crate::header::Rules;
use crate::header::GAS_LIMIT_STEP;
use crate::header::LEAST_GAS_LIMIT;
use crate::header::NO_OMMERS;
use crate::requests::add_deposits;
use crate::requests::requests_hash;
use crate::requests::typed;
use crate::requests::DEPOSITS;

pub const BLOCK_SLACK: usize = 1_024;
const WITHDRAWAL: usize = 64;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Intent {
    pub timestamp: u64,
    pub prev_randao: B256,
    pub fee_recipient: Address,
    pub withdrawals: Vec<Withdrawal>,
    pub parent_beacon_block_root: B256,
    pub slot_number: Option<u64>,
    pub gas_target: u64,
    pub extra_data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Passed {
    Refused(TxError),
    NoRoom,
    TooLarge,
    Deposit,
    Stale,
}

pub fn steer_gas_limit(parent: u64, target: u64) -> u64 {
    let most = (parent / GAS_LIMIT_STEP).saturating_sub(1);
    target.max(LEAST_GAS_LIMIT).clamp(parent.saturating_sub(most), parent.saturating_add(most))
}

pub fn draft_header<'a>(config: &EthereumConfig, parent: &Header, parent_hash: &B256, intent: &'a Intent) -> Result<(Rules, Header<'a>), BlockError> {
    let rules = Rules::at(config, intent.timestamp)?;
    if intent.slot_number.is_some() != rules.has_list() || intent.extra_data.len() > 32 {
        return Err(BlockError::Shape);
    }
    if intent.timestamp <= parent.timestamp {
        return Err(BlockError::Timestamp);
    }
    let header = Header {
        parent_hash: *parent_hash,
        ommers_hash: NO_OMMERS,
        beneficiary: intent.fee_recipient,
        state_root: [0u8; 32],
        transactions_root: [0u8; 32],
        receipts_root: [0u8; 32],
        logs_bloom: [0u8; 256],
        difficulty: U256::ZERO,
        number: parent.number.wrapping_add(1),
        gas_limit: steer_gas_limit(parent.gas_limit, intent.gas_target),
        gas_used: 0,
        timestamp: intent.timestamp,
        extra_data: intent.extra_data.as_slice(),
        mix_hash: intent.prev_randao,
        nonce: [0u8; 8],
        base_fee: Some(next_base_fee(parent).ok_or(BlockError::BaseFee)?),
        withdrawals_root: None,
        blob_gas_used: Some(0),
        excess_blob_gas: Some(next_excess_blob_gas(parent, &rules.blobs, rules.fork >= EthereumFork::Osaka)),
        parent_beacon_block_root: Some(intent.parent_beacon_block_root),
        requests_hash: None,
        block_access_list_hash: None,
        slot_number: intent.slot_number,
    };
    Ok((rules, header))
}

pub struct Assembled<'a> {
    pub header: Header<'a>,
    pub receipts: Vec<ExecutedReceipt>,
    pub state: StateDiff,
    pub requests: Vec<Vec<u8>>,
    pub list: Option<Vec<u8>>,
    pub gas: GasUse,
}

#[derive(Default)]
struct Before {
    balance: Option<U256>,
    nonce: Option<u64>,
    code: Option<B256>,
    slots: HashMap<[u64; 4], U256>,
}

struct Scribe {
    builder: Builder,
    index: u32,
    before: HashMap<Address, Before>,
    codes: Vec<(B256, Vec<u8>)>,
}

fn account_of<D: Database>(journal: &mut Journal<D>, address: &Address) -> AccountInfo {
    let known = journal.peek_account_info(address);
    known.unwrap_or_else(|| journal.db_basic(address)).unwrap_or(AccountInfo::EMPTY)
}

fn slot_of<D: Database>(journal: &mut Journal<D>, address: &Address, key: U256) -> U256 {
    let known = journal.held_account(address).and_then(|account| journal.peek_slot(account, key));
    known.unwrap_or_else(|| journal.db_storage(address, &key))
}

impl Scribe {
    fn note_account(&mut self, address: &Address, info: &AccountInfo) {
        let before = self.before.entry(*address).or_default();
        before.balance = before.balance.or(Some(info.balance));
        before.nonce = before.nonce.or(Some(info.nonce));
        before.code = before.code.or(Some(info.code_hash));
    }

    fn note_slot(&mut self, address: &Address, key: U256, value: U256) {
        self.before.entry(*address).or_default().slots.entry(key.0).or_insert(value);
    }

    fn note_speculation<D: Database>(&mut self, journal: &mut Journal<D>, speculation: &Speculation) {
        for write in speculation.writes.iter() {
            let info = account_of(journal, &write.address);
            self.note_account(&write.address, &info);
            for slot in write.storage.iter() {
                let value = slot_of(journal, &write.address, slot.key);
                self.note_slot(&write.address, slot.key, value);
            }
        }
        for (address, _) in speculation.credits.iter() {
            let info = account_of(journal, address);
            self.note_account(address, &info);
        }
        for delta in speculation.deltas.iter() {
            let value = slot_of(journal, &delta.address, delta.key);
            self.note_slot(&delta.address, delta.key, value);
        }
        self.codes.extend(speculation.codes.iter().cloned());
        self.touched(&speculation.touched);
    }

    fn note_trail<D: Database>(&mut self, journal: &mut Journal<D>) {
        for trailed in journal.trail().iter() {
            let account = journal.account(trailed.account);
            let before = self.before.entry(account.address).or_default();
            before.balance = before.balance.or(trailed.balance);
            before.nonce = before.nonce.or(trailed.nonce);
            before.code = before.code.or(trailed.code_hash);
            if let (Some(_), Some(code)) = (trailed.code_hash, &account.code) {
                self.codes.push((account.info.code_hash, code.bytes().to_vec()));
            }
            for (slot, value) in trailed.slots.iter() {
                if let Some(held) = account.slots.get(*slot as usize) {
                    before.slots.entry(held.key.0).or_insert(*value);
                }
            }
        }
        let touched = take_touched(journal);
        self.touched(&touched);
    }

    fn touched(&mut self, touched: &Touched) {
        for address in touched.accounts.iter() {
            self.builder.touched_account(address);
        }
        for (address, key) in touched.slots.iter() {
            self.builder.touched_slot(address, key);
        }
    }

    fn turn<D: Database>(&mut self, journal: &mut Journal<D>) {
        let mut writes: Vec<AccountWrite> = Vec::with_capacity(self.before.len());
        for (address, before) in std::mem::take(&mut self.before) {
            let now = account_of(journal, &address);
            let mut storage: Vec<SlotWrite> = Vec::with_capacity(before.slots.len());
            for (key, value) in before.slots {
                let present = slot_of(journal, &address, U256(key));
                if present != value {
                    storage.push(SlotWrite { key: U256(key), value: present, start: Some(value), from_base: false });
                }
            }
            writes.push(AccountWrite {
                address,
                balance: before.balance.filter(|balance| *balance != now.balance).map(|_| now.balance),
                nonce: before.nonce.filter(|nonce| *nonce != now.nonce).map(|_| now.nonce),
                code: before.code.filter(|code| *code != now.code_hash).map(|_| now.code_hash),
                cleared: false,
                storage,
            });
        }
        self.builder.writes(self.index, writes.as_slice(), self.codes.as_slice());
        self.codes.clear();
        self.index = self.index.wrapping_add(1);
    }
}

struct Watched<'w, 'a, D: Database, N> {
    executor: &'w mut BlockExecutor<'a, D, N>,
    scribe: Option<&'w mut Scribe>,
}

impl<D: Database, N: NativeSet> Watched<'_, '_, D, N> {
    fn absorb(&mut self) {
        if let Some(scribe) = self.scribe.as_mut() {
            scribe.note_trail(self.executor.journal());
        }
    }
}

impl<D: Database, N: NativeSet> Stage for Watched<'_, '_, D, N> {
    type Db = D;

    fn call(&mut self, target: &Address, data: &[u8]) -> Result<Vec<u8>, TxError> {
        self.absorb();
        let result = self.executor.system_call(target, data);
        self.absorb();
        result
    }

    fn state(&mut self) -> &mut Journal<D> {
        self.executor.journal()
    }
}

struct Within<'j, D> {
    journal: &'j mut Journal<D>,
    codes: &'j HashMap<B256, Rc<Bytecode>>,
}

impl<D: Database> Database for Within<'_, D> {
    fn basic(&mut self, address: &Address) -> Option<AccountInfo> {
        match self.journal.peek_account_info(address) {
            Some(known) => known,
            None => self.journal.db_basic(address),
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => self.journal.db.code_by_hash(code_hash),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        slot_of(self.journal, address, *slot)
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.journal.db.block_hash(number)
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        if let Some(account) = self.journal.held_account(address) {
            let account = self.journal.account(account);
            if account.slots.iter().any(|slot| !slot.present.is_zero()) {
                return true;
            }
            if account.storage_cleared {
                return false;
            }
        }
        self.journal.db.has_storage(address)
    }
}

pub struct Assembly<'a, D: Database, N> {
    rules: Rules,
    header: Header<'a>,
    withdrawals: &'a [Withdrawal],
    executor: BlockExecutor<'a, D, N>,
    machine: Machine,
    natives: &'a N,
    scribe: Option<Scribe>,
    codes: HashMap<B256, Rc<Bytecode>>,
    deposits: Vec<u8>,
    size: usize,
    transactions: OrderedRoot,
}

fn sized(raw: &[u8]) -> usize {
    if raw.first().is_some_and(|first| *first >= 0xc0) { raw.len() } else { rlp::encoded_len_bytes(raw) }
}

impl<'a, D: Database, N: NativeSet> Assembly<'a, D, N> {
    pub fn open(rules: Rules, header: Header<'a>, intent: &'a Intent, db: D, natives: &'a N) -> Assembly<'a, D, N> {
        let mut assembly = Assembly::bare(rules, header, intent, db, natives);
        if rules.has_list() {
            assembly.scribe = Some(Scribe { builder: Builder::new(), index: 0, before: HashMap::default(), codes: Vec::new() });
            assembly.executor.journal().record_touches(true);
            assembly.executor.journal().set_trailing(true);
        }
        open_block(&mut Watched { executor: &mut assembly.executor, scribe: assembly.scribe.as_mut() }, &assembly.header);
        if let Some(scribe) = assembly.scribe.as_mut() {
            scribe.turn(assembly.executor.journal());
            assembly.executor.journal().set_trailing(false);
        }
        assembly
    }

    pub fn bare(rules: Rules, header: Header<'a>, intent: &'a Intent, db: D, natives: &'a N) -> Assembly<'a, D, N> {
        let executor = BlockExecutor::open(rules.context(&header), db, natives, rules.most_blob_gas());
        Assembly {
            machine: Machine::new(rules.spec),
            rules,
            header,
            withdrawals: intent.withdrawals.as_slice(),
            executor,
            natives,
            scribe: None,
            codes: HashMap::default(),
            deposits: Vec::new(),
            size: WITHDRAWAL.saturating_mul(intent.withdrawals.len()).saturating_add(BLOCK_SLACK),
            transactions: OrderedRoot::new(),
        }
    }

    pub fn context(&self) -> &BlockContext {
        self.executor.context()
    }

    pub fn room(&self) -> Room {
        self.executor.room_left()
    }

    pub fn spent(&self) -> GasUse {
        self.executor.spent()
    }

    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn header(&self) -> &Header<'a> {
        &self.header
    }

    pub fn db(&mut self) -> &mut D {
        self.executor.base_mut()
    }

    pub fn speculate(&mut self, raw: &[u8], sender: Option<&Address>) -> Speculation {
        let context = self.executor.context().clone();
        let within = Within { journal: self.executor.journal(), codes: &self.codes };
        speculate(&mut self.machine, &context, self.natives, within, raw, sender).0
    }

    pub fn commit(&mut self, raw: &[u8], leaf: Option<B256>, speculation: &Speculation) -> Result<(), Passed> {
        let outcome = match &speculation.result {
            Ok(outcome) => outcome,
            Err(error) => return Err(Passed::Refused(*error)),
        };
        if self.room().admits(&self.rules.spec, speculation.gas_limit, speculation.blob_gas).is_err() {
            return Err(Passed::NoRoom);
        }
        if self.size.saturating_add(sized(raw)) > LARGEST_BLOCK {
            return Err(Passed::TooLarge);
        }
        if !self.executor.holds(speculation) {
            return Err(Passed::Stale);
        }
        let before = self.deposits.len();
        if !add_deposits(&self.rules.deposit_contract, outcome.logs.as_slice(), &mut self.deposits) {
            self.deposits.truncate(before);
            return Err(Passed::Deposit);
        }
        if let Some(scribe) = self.scribe.as_mut() {
            scribe.note_speculation(self.executor.journal(), speculation);
        }
        for (hash, code) in speculation.codes.iter() {
            self.codes.insert(*hash, Rc::new(Bytecode::new(code.as_slice())));
        }
        self.executor.apply_copy(speculation);
        if let Some(scribe) = self.scribe.as_mut() {
            scribe.turn(self.executor.journal());
        }
        match leaf {
            Some(leaf) => self.transactions.push_hashed(leaf),
            None => self.transactions.push(raw),
        }
        self.size = self.size.saturating_add(sized(raw));
        Ok(())
    }

    pub fn close(mut self, raw_of: impl Fn(usize) -> &'a [u8]) -> Result<(Assembled<'a>, D), BlockError> {
        if self.scribe.is_some() {
            let _ = take_touched(self.executor.journal());
            self.executor.journal().set_trailing(true);
        }
        let mut watched = Watched { executor: &mut self.executor, scribe: self.scribe.as_mut() };
        let called = close_block(&mut watched, &self.rules, self.withdrawals)?;
        watched.absorb();
        let list = match self.scribe.take() {
            Some(mut scribe) => {
                scribe.turn(self.executor.journal());
                Some(scribe.builder.finish())
            }
            None => None,
        };
        if let Some(list) = &list {
            let _ = Bal::parse(list.as_slice(), self.transactions.len(), self.header.gas_limit).map_err(BlockError::List)?;
        }
        let mut requests: Vec<Vec<u8>> = Vec::with_capacity(called.len() + 1);
        requests.extend(typed(DEPOSITS, self.deposits.as_slice()));
        requests.extend(called);
        let gas = self.executor.spent();
        let (output, db) = self.executor.finish();
        let mut header = self.header;
        header.transactions_root = if self.transactions.len() == 0 {
            types::ordered_trie_root(&[])
        } else {
            self.transactions.root_with(|index, out| out.extend_from_slice(raw_of(index)))
        };
        header.withdrawals_root = Some(EthBlock::withdrawals_root_of(self.withdrawals));
        header.receipts_root = output.receipts_root;
        header.logs_bloom = output.logs_bloom;
        header.gas_used = output.gas_used;
        header.blob_gas_used = Some(output.blob_gas_used.unwrap_or(0));
        header.requests_hash = Some(requests_hash(requests.as_slice()));
        header.block_access_list_hash = list.as_ref().map(|list| Bal::hash(list.as_slice()));
        Ok((Assembled { header, receipts: output.receipts, state: output.state, requests, list, gas }, db))
    }
}
