use std::rc::Rc;

use evm::AccountInfo;
use chainspec::Fork;
use evm::Address;
use evm::BlockEnv;
use evm::Bytecode;
use evm::Database;
use evm::Journal;
use evm::Machine;
use evm::NativeSet;
use evm::Predicate;
use evm::ReadSet;
use evm::Spec;
use evm::B256;
use evm::ENV_BLOB_BASEFEE;
use evm::ENV_NUMBER;
use evm::ENV_PREVRANDAO;
use evm::ENV_TIMESTAMP;
use evm::FIELD_BALANCE;
use evm::FIELD_CODE;
use evm::FIELD_LIVE;
use evm::FIELD_NONCE;
use evm::KECCAK_EMPTY;
use l1fee::L1BlockInfo;
use u256::U256;

use crate::receipt::bloom_of;
use crate::receipt::encode_logs;
use crate::transaction::execute_with_fees;
use crate::transaction::recover_sender;
use crate::transaction::BlockContext;
use crate::transaction::FeeCredits;
use crate::transaction::TxError;
use crate::transaction::TxOutcome;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SlotWrite {
    pub key: U256,
    pub value: U256,
    pub start: Option<U256>,
    pub from_base: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountWrite {
    pub address: Address,
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<B256>,
    pub cleared: bool,
    pub storage: Vec<SlotWrite>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotGuard {
    pub address: Address,
    pub key: U256,
    pub predicate: Predicate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotDelta {
    pub address: Address,
    pub key: U256,
    pub delta: U256,
}

#[derive(Clone)]
pub struct Speculation {
    pub sender: Option<Address>,
    pub result: Result<TxOutcome, TxError>,
    pub fees: Option<FeeCredits>,
    pub type_byte: u8,
    pub gas_limit: u64,
    pub reads: ReadSet,
    pub writes: Vec<AccountWrite>,
    pub credits: Vec<(Address, U256)>,
    pub guards: Vec<SlotGuard>,
    pub deltas: Vec<SlotDelta>,
    pub codes: Vec<(B256, Vec<u8>)>,
    pub stamp: ContextStamp,
    pub bloom: Option<Box<[u8; 256]>>,
    pub encoded_logs: Vec<u8>,
}

#[derive(Clone)]
pub struct ContextStamp {
    pub reads: u8,
    pub fork: Fork,
    pub spec: Spec,
    pub block: BlockEnv,
    pub l1_info: Option<L1BlockInfo>,
}

impl ContextStamp {
    pub fn of(context: &BlockContext, reads: u8) -> ContextStamp {
        ContextStamp { reads, fork: context.fork, spec: context.spec, block: context.block.clone(), l1_info: context.l1_info }
    }

    pub fn admits(&self, context: &BlockContext) -> bool {
        let then = &self.block;
        let now = &context.block;
        let fees = match (&self.l1_info, &context.l1_info) {
            (Some(a), Some(b)) => a.same_fees(b),
            (None, None) => true,
            _ => false,
        };
        fees && self.fork == context.fork
            && self.spec == context.spec
            && then.basefee == now.basefee
            && then.coinbase == now.coinbase
            && then.gas_limit == now.gas_limit
            && self.field_holds(ENV_NUMBER, then.number == now.number)
            && self.field_holds(ENV_TIMESTAMP, then.timestamp == now.timestamp)
            && self.field_holds(ENV_PREVRANDAO, then.prevrandao == now.prevrandao)
            && self.field_holds(ENV_BLOB_BASEFEE, then.blob_basefee == now.blob_basefee)
    }

    fn field_holds(&self, field: u8, same: bool) -> bool {
        (self.reads & field) == 0 || same
    }
}

pub fn account_read_holds(seen: &Option<AccountInfo>, now: &Option<AccountInfo>, fields: u8, floor: U256) -> bool {
    let before = match seen {
        Some(info) => info,
        None => &AccountInfo::EMPTY,
    };
    let after = match now {
        Some(info) => info,
        None => &AccountInfo::EMPTY,
    };
    let seen_void = match seen {
        Some(info) => info.is_empty(),
        None => false,
    };
    let now_void = match now {
        Some(info) => info.is_empty(),
        None => false,
    };
    if seen_void != now_void {
        return false;
    }
    if (fields & FIELD_LIVE) != 0 && before.is_empty() != after.is_empty() {
        return false;
    }
    if (fields & FIELD_BALANCE) != 0 && before.balance != after.balance {
        return false;
    }
    if (fields & FIELD_NONCE) != 0 && before.nonce != after.nonce {
        return false;
    }
    if (fields & FIELD_CODE) != 0 && before.code_hash != after.code_hash {
        return false;
    }
    !after.balance.lt(floor)
}

pub fn capture_writes<D: Database>(
    journal: &Journal<D>,
    codes: &mut Vec<(B256, Vec<u8>)>,
    credits: Option<&mut Vec<(Address, U256)>>,
) -> Vec<AccountWrite> {
    let mut credits = credits;
    let mut writes: Vec<AccountWrite> = Vec::new();
    let mut index: usize = 0;
    while index < journal.account_count() {
        let account = journal.account(index);
        let before = match &account.db_info {
            Some(info) => info,
            None => &AccountInfo::EMPTY,
        };
        let after = if account.exists { &account.info } else { &AccountInfo::EMPTY };
        let mut balance = if after.balance != before.balance { Some(after.balance) } else { None };
        if after.balance.gt(before.balance) || (after.balance.lt(before.balance) && account.exists && !journal.balance_observed(index)) {
            match &mut credits {
                Some(credits) => {
                    credits.push((account.address, after.balance.sub(before.balance)));
                    balance = None;
                }
                None => {}
            }
        }
        let nonce = if after.nonce != before.nonce { Some(after.nonce) } else { None };
        let mut code: Option<B256> = None;
        if after.code_hash != before.code_hash {
            code = Some(after.code_hash);
            if after.code_hash != KECCAK_EMPTY {
                match &account.code {
                    Some(bytecode) => {
                        let mut bytes: Vec<u8> = Vec::with_capacity(bytecode.len());
                        bytes.extend_from_slice(bytecode.bytes());
                        codes.push((after.code_hash, bytes));
                    }
                    None => {}
                }
            }
        }
        let mut storage: Vec<SlotWrite> = Vec::new();
        let mut at: usize = 0;
        while at < account.slots.len() {
            if account.slots[at].present != account.slots[at].db_value {
                storage.push(SlotWrite { key: account.slots[at].key, value: account.slots[at].present, start: Some(account.slots[at].db_value), from_base: account.slots[at].from_base });
            }
            at += 1;
        }
        let cleared = account.storage_cleared;
        let changed = match balance {
            Some(_) => true,
            None => false,
        } || match nonce {
            Some(_) => true,
            None => false,
        } || match code {
            Some(_) => true,
            None => false,
        };
        if changed || storage.len() != 0 || (cleared && !stays_absent(account)) {
            writes.push(AccountWrite { address: account.address, balance, nonce, code, cleared, storage });
        }
        index += 1;
    }
    writes
}

fn stays_absent(account: &evm::Account) -> bool {
    account.db_info.is_none() && !account.exists
}

pub struct Changes {
    pub writes: Vec<AccountWrite>,
    pub codes: Vec<(B256, Vec<u8>)>,
    pub credits: Vec<(Address, U256)>,
}

pub fn trail_changes<D: Database>(journal: &Journal<D>) -> Changes {
    let mut changes = Changes { writes: Vec::new(), codes: Vec::new(), credits: Vec::new() };
    for trailed in journal.trail().iter() {
        let account = journal.account(trailed.account);
        let now = if account.exists { &account.info } else { &AccountInfo::EMPTY };
        let mut balance = trailed.balance.filter(|before| *before != now.balance).map(|_| now.balance);
        if account.exists && !trailed.renewed {
            if let (Some(after), Some(before)) = (balance, trailed.balance) {
                changes.credits.push((account.address, after.sub(before)));
                balance = None;
            }
        }
        let nonce = trailed.nonce.filter(|before| *before != now.nonce).map(|_| now.nonce);
        let code = trailed.code_hash.filter(|before| *before != now.code_hash).map(|_| now.code_hash);
        if let (Some(hash), Some(bytecode)) = (code, &account.code) {
            if hash != KECCAK_EMPTY {
                changes.codes.push((hash, bytecode.bytes().to_vec()));
            }
        }
        let mut storage: Vec<SlotWrite> = Vec::with_capacity(trailed.slots.len());
        for (slot, before) in trailed.slots.iter() {
            let slot = &account.slots[*slot as usize];
            if slot.present != *before {
                storage.push(SlotWrite { key: slot.key, value: slot.present, start: Some(*before), from_base: false });
            }
        }
        let cleared = trailed.renewed && account.storage_cleared;
        if balance.is_some() || nonce.is_some() || code.is_some() || !storage.is_empty() || (cleared && !stays_absent(account)) {
            changes.writes.push(AccountWrite { address: account.address, balance, nonce, code, cleared, storage });
        }
    }
    changes
}

pub fn fold_symbols<D: Database>(
    journal: &Journal<D>,
    writes: &mut Vec<AccountWrite>,
    reads: &mut ReadSet,
) -> (Vec<SlotGuard>, Vec<SlotDelta>) {
    let mut guards: Vec<SlotGuard> = Vec::new();
    let mut deltas: Vec<SlotDelta> = Vec::new();
    let symbols = journal.symbols();
    let predicates = journal.predicates();
    let mut index: usize = 0;
    while index < symbols.len() {
        let symbol = symbols[index];
        let id = (index + 1) as u32;
        let account = journal.account(symbol.account);
        index += 1;
        if symbol.pinned || account.storage_cleared {
            continue;
        }
        reads.storage.retain(|read| !(read.address == symbol.address && read.slot == symbol.key));
        for predicate in predicates.iter() {
            if predicate.symbol == id {
                guards.push(SlotGuard { address: symbol.address, key: symbol.key, predicate: *predicate });
            }
        }
        let slot = &account.slots[symbol.slot];
        if slot.tag != id {
            continue;
        }
        for write in writes.iter_mut() {
            if write.address == symbol.address {
                write.storage.retain(|slot| slot.key != symbol.key);
            }
        }
        let delta = slot.present.sub(symbol.value);
        if !delta.is_zero() {
            deltas.push(SlotDelta { address: symbol.address, key: symbol.key, delta });
        }
    }
    if deltas.len() != 0 {
        writes.retain(|write| {
            write.cleared || write.storage.len() != 0 || write.balance.is_some() || write.nonce.is_some() || write.code.is_some()
        });
    }
    (guards, deltas)
}

pub fn guards_hold<D: Database>(journal: &mut Journal<D>, guards: &[SlotGuard]) -> bool {
    let mut cached: Option<(Address, Option<usize>)> = None;
    for guard in guards.iter() {
        let account = match cached {
            Some((address, found)) if address == guard.address => found,
            _ => {
                let found = journal.held_account(&guard.address);
                cached = Some((guard.address, found));
                found
            }
        };
        let value = match account.and_then(|account| journal.peek_slot(account, guard.key)) {
            Some(value) => value,
            None => journal.db_storage(&guard.address, &guard.key),
        };
        if !guard.predicate.holds_for(value) {
            return false;
        }
    }
    true
}

pub fn apply_deltas<D: Database>(journal: &mut Journal<D>, deltas: &[SlotDelta]) {
    for delta in deltas.iter() {
        let account = journal.load_account(&delta.address);
        let (value, _) = journal.sload(account, delta.key);
        let _ = journal.sstore(account, delta.key, value.add(delta.delta));
    }
}

pub(crate) fn apply_deltas_commit<D: Database>(journal: &mut Journal<D>, deltas: &[SlotDelta]) {
    let mut cached: Option<(Address, usize)> = None;
    for delta in deltas.iter() {
        let account = match cached {
            Some((address, found)) if address == delta.address => found,
            _ => {
                let found = journal.load_account_commit(&delta.address, None);
                cached = Some((delta.address, found));
                found
            }
        };
        journal.commit_delta(account, delta.key, delta.delta);
    }
}

pub fn reads_hold<D: Database>(journal: &mut Journal<D>, reads: &ReadSet) -> bool {
    reads_hold_checked(journal, reads, false)
}

pub(crate) fn reads_hold_checked<D: Database>(journal: &mut Journal<D>, reads: &ReadSet, same_base: bool) -> bool {
    let mut index: usize = 0;
    while index < reads.accounts.len() {
        let read = &reads.accounts[index];
        match journal.peek_account_info(&read.address) {
            Some(now) => {
                if !account_read_holds(&read.info, &now, read.fields, read.floor) {
                    return false;
                }
            }
            None => {
                if same_base && read.from_base {
                    if !account_read_holds(&read.info, &read.info, read.fields, read.floor) {
                        return false;
                    }
                } else {
                    let now = journal.db_basic(&read.address);
                    if !account_read_holds(&read.info, &now, read.fields, read.floor) {
                        return false;
                    }
                }
            }
        }
        index += 1;
    }
    let mut cached: Option<(Address, Option<usize>)> = None;
    index = 0;
    while index < reads.storage.len() {
        let read = &reads.storage[index];
        let account = match cached {
            Some((address, found)) if address == read.address => found,
            _ => {
                let found = journal.held_account(&read.address);
                cached = Some((read.address, found));
                found
            }
        };
        match account.and_then(|account| journal.peek_slot(account, read.slot)) {
            Some(value) => {
                if value != read.value {
                    return false;
                }
            }
            None => {
                if !(same_base && read.from_base) {
                    let value = journal.db_storage(&read.address, &read.slot);
                    if value != read.value {
                        return false;
                    }
                }
            }
        }
        index += 1;
    }
    true
}

fn known_account_base(reads: &ReadSet, address: &Address) -> Option<Option<AccountInfo>> {
    let mut index: usize = 0;
    while index < reads.accounts.len() {
        let read = &reads.accounts[index];
        if read.address == *address {
            return if read.from_base { Some(read.info) } else { None };
        }
        index += 1;
    }
    None
}

pub(crate) fn apply_writes_commit<D: Database>(
    journal: &mut Journal<D>,
    writes: &[AccountWrite],
    reads: &ReadSet,
    codes: &[(B256, Vec<u8>)],
    same_base: bool,
) {
    let mut index: usize = 0;
    while index < writes.len() {
        let write = &writes[index];
        let known_base = if same_base && journal.held_account(&write.address).is_none() {
            known_account_base(reads, &write.address)
        } else {
            None
        };
        let account = journal.load_account_commit(&write.address, known_base);
        journal.commit_touch(account);
        let created = write.cleared
            && match write.nonce {
                Some(nonce) => nonce != 0,
                None => false,
            };
        if created {
            journal.commit_created(account);
        }
        if let Some(balance) = write.balance {
            journal.commit_balance(account, balance);
        }
        if let Some(nonce) = write.nonce {
            journal.commit_nonce(account, nonce);
        }
        if let Some(code_hash) = write.code {
            if code_hash == KECCAK_EMPTY {
                journal.commit_clear_code(account);
            } else {
                let mut at: usize = 0;
                while at < codes.len() {
                    if codes[at].0 == code_hash {
                        journal.commit_code(account, code_hash, Rc::new(Bytecode::new(codes[at].1.as_slice())));
                        break;
                    }
                    at += 1;
                }
            }
        }
        let mut at: usize = 0;
        while at < write.storage.len() {
            let slot = &write.storage[at];
            let slot_base = if same_base && slot.from_base { slot.start } else { None };
            journal.commit_slot(account, slot.key, slot.value, slot_base);
            at += 1;
        }
        index += 1;
    }
}

pub(crate) fn apply_credits_commit<D: Database>(
    journal: &mut Journal<D>,
    credits: &[(Address, U256)],
    reads: &ReadSet,
    same_base: bool,
) {
    for (address, amount) in credits.iter() {
        let known_base = if same_base && journal.held_account(address).is_none() {
            known_account_base(reads, address)
        } else {
            None
        };
        let account = journal.load_account_commit(address, known_base);
        journal.commit_credit(account, *amount);
    }
}

pub fn apply_writes<D: Database>(journal: &mut Journal<D>, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)]) {
    let mut index: usize = 0;
    while index < writes.len() {
        let write = &writes[index];
        let account = journal.load_account(&write.address);
        journal.touch(account);
        let created = write.cleared
            && match write.nonce {
                Some(nonce) => nonce != 0,
                None => false,
            };
        if created {
            journal.mark_created(account);
        }
        match write.balance {
            Some(balance) => journal.set_balance(account, balance),
            None => {}
        }
        match write.nonce {
            Some(nonce) => journal.set_nonce(account, nonce),
            None => {}
        }
        match write.code {
            Some(code_hash) => {
                if code_hash == KECCAK_EMPTY {
                    journal.clear_code(account);
                } else {
                    let mut at: usize = 0;
                    while at < codes.len() {
                        if codes[at].0 == code_hash {
                            journal.set_code(account, code_hash, Rc::new(Bytecode::new(codes[at].1.as_slice())));
                            break;
                        }
                        at += 1;
                    }
                }
            }
            None => {}
        }
        let mut at: usize = 0;
        while at < write.storage.len() {
            let _ = journal.sstore(account, write.storage[at].key, write.storage[at].value);
            at += 1;
        }
        index += 1;
    }
}

pub fn speculate<D: Database, N: NativeSet>(
    machine: &mut Machine,
    context: &BlockContext,
    natives: &N,
    db: D,
    raw: &[u8],
    known_sender: Option<&Address>,
) -> (Speculation, D) {
    let empty = ReadSet { accounts: Vec::new(), storage: Vec::new() };
    let type_byte = if raw.len() != 0 && raw[0] < 0x80 { raw[0] } else { 0 };
    let tx = match types::decode(raw) {
        Ok(tx) => tx,
        Err(_) => {
            return (
                Speculation {
                    sender: None,
                    result: Err(TxError::Malformed),
                    fees: None,
                    type_byte,
                    gas_limit: 0,
                    reads: empty,
                    writes: Vec::new(),
                    credits: Vec::new(),
                    guards: Vec::new(),
                    deltas: Vec::new(),
                    codes: Vec::new(),
                    stamp: ContextStamp::of(context, 0),
                    bloom: None,
                    encoded_logs: Vec::new(),
                },
                db,
            );
        }
    };
    let recovered = match known_sender {
        Some(sender) => Some(*sender),
        None => recover_sender(&tx),
    };
    let sender = match recovered {
        Some(sender) => sender,
        None => {
            return (
                Speculation {
                    sender: None,
                    result: Err(TxError::InvalidSignature),
                    fees: None,
                    type_byte: tx.tx_type.type_byte(),
                    gas_limit: tx.gas_limit,
                    reads: empty,
                    writes: Vec::new(),
                    credits: Vec::new(),
                    guards: Vec::new(),
                    deltas: Vec::new(),
                    codes: Vec::new(),
                    stamp: ContextStamp::of(context, 0),
                    bloom: None,
                    encoded_logs: Vec::new(),
                },
                db,
            );
        }
    };
    let mut journal = Journal::new(db);
    journal.set_tracing(true);
    let block_gas = context.block.gas_limit;
    let executed = execute_with_fees(machine, &mut journal, context, natives, &tx, &sender, block_gas, block_gas, true, None);
    let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
    let mut fees: Option<FeeCredits> = None;
    let mut writes: Vec<AccountWrite> = Vec::new();
    let mut credits: Vec<(Address, U256)> = Vec::new();
    let mut bloom: Option<Box<[u8; 256]>> = None;
    let mut encoded_logs: Vec<u8> = Vec::new();
    let result = match executed {
        Ok((outcome, deferred)) => {
            fees = deferred;
            writes = capture_writes(&journal, &mut codes, Some(&mut credits));
            if !outcome.logs.is_empty() {
                bloom = Some(Box::new(bloom_of(outcome.logs.as_slice())));
                encode_logs(outcome.logs.as_slice(), &mut encoded_logs);
            }
            Ok(outcome)
        }
        Err(error) => Err(error),
    };
    let mut reads = journal.take_read_set();
    let (guards, deltas) = match &result {
        Ok(_) => fold_symbols(&journal, &mut writes, &mut reads),
        Err(_) => (Vec::new(), Vec::new()),
    };
    (
        Speculation {
            sender: Some(sender),
            result,
            fees,
            type_byte: tx.tx_type.type_byte(),
            gas_limit: tx.gas_limit,
            reads,
            writes,
            credits,
            guards,
            deltas,
            codes,
            stamp: ContextStamp::of(context, journal.env_reads()),
            bloom,
            encoded_logs,
        },
        journal.into_db(),
    )
}
