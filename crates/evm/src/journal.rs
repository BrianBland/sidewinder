use keyed::HashMap;
use std::rc::Rc;
use u256::{slot::whole, U256};

use crate::index::SlotIndex;
use crate::types::{AccountInfo, Address, Bytecode, Database, Log, B256, KECCAK_EMPTY};

pub const FIELD_BALANCE: u8 = 1;
pub const FIELD_NONCE: u8 = 2;
pub const FIELD_CODE: u8 = 4;
pub const FIELD_ALL: u8 = 7;
pub const FIELD_LIVE: u8 = 8;
pub const TAG_NONE: u32 = 0;
pub const TAG_CONCRETE: u32 = u32::MAX;
const TAG_OVERWRITTEN: u32 = 1 << 31;

fn origin_of(tag: u32) -> u32 {
    if tag == TAG_CONCRETE {
        TAG_NONE
    } else {
        tag & !TAG_OVERWRITTEN
    }
}

fn overwritten(symbol: u32) -> u32 {
    if symbol == TAG_NONE {
        TAG_CONCRETE
    } else {
        symbol | TAG_OVERWRITTEN
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Test {
    Lt,
    Gt,
    Eq,
    IsZero,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Predicate {
    pub symbol: u32,
    pub test: Test,
    pub offset: U256,
    pub operand: U256,
    pub same: bool,
    pub holds: bool,
}

impl Predicate {
    pub fn holds_for(&self, base: U256) -> bool {
        let x = base.add(self.offset);
        let y = if self.same { base.add(self.operand) } else { self.operand };
        let result = match self.test {
            Test::Lt => x.lt(y),
            Test::Gt => y.lt(x),
            Test::Eq => x == y,
            Test::IsZero => x.is_zero(),
        };
        result == self.holds
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Symbol {
    pub account: usize,
    pub slot: usize,
    pub address: Address,
    pub key: U256,
    pub value: U256,
    pub pinned: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Side {
    Affine(U256),
    Concrete(U256),
}

#[repr(C)]
pub struct Slot {
    pub accessed_tx: u32,
    pub tag: u32,
    pub key: U256,
    pub present: U256,
    pub original: U256,
    pub db_value: U256,
    pub from_base: bool,
}

struct Fleeting {
    address: Address,
    key: [u64; 4],
    present: U256,
}

pub struct Account {
    pub address: Address,
    pub info: AccountInfo,
    pub db_info: Option<AccountInfo>,
    pub code: Option<Rc<Bytecode>>,
    pub exists: bool,
    pub touched: bool,
    pub destroyed: bool,
    pub storage_cleared: bool,
    pub storage_wiped: bool,
    pub warm_tx: u64,
    pub created_tx: u64,
    pub read_index: usize,
    pub slot_index: SlotIndex,
    pub slots: Vec<Slot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRead {
    pub address: Address,
    pub info: Option<AccountInfo>,
    pub fields: u8,
    pub floor: U256,
    pub from_base: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRead {
    pub address: Address,
    pub slot: U256,
    pub value: U256,
    pub from_base: bool,
}

#[derive(Clone)]
pub struct ReadSet {
    pub accounts: Vec<AccountRead>,
    pub storage: Vec<StorageRead>,
}

pub struct AccountDiff {
    pub address: Address,
    pub info: AccountInfo,
    pub storage: Vec<(U256, U256)>,
    pub storage_wiped: bool,
}

pub struct StateDiff {
    pub accounts: Vec<AccountDiff>,
    pub destroyed: Vec<Address>,
    pub code: Vec<(B256, Rc<Bytecode>)>,
}

impl StateDiff {
    pub fn simple(&self) -> bool {
        if !self.destroyed.is_empty() {
            return false;
        }
        let mut index = 0usize;
        while index < self.accounts.len() {
            if self.accounts[index].storage_wiped {
                return false;
            }
            index += 1;
        }
        true
    }

    pub fn absorb(&mut self, delta: StateDiff) -> bool {
        if !self.simple() || !delta.simple() {
            return false;
        }
        let mut position: keyed::HashMap<Address, usize> = keyed::HashMap::with_capacity_and_hasher(self.accounts.len(), keyed::Keyed::default());
        let mut index = 0usize;
        while index < self.accounts.len() {
            position.insert(self.accounts[index].address, index);
            index += 1;
        }
        let StateDiff { accounts, destroyed: _, code } = delta;
        for account in accounts {
            match position.get(&account.address) {
                Some(at) => {
                    let existing = &mut self.accounts[*at];
                    existing.info = account.info;
                    for (slot, value) in account.storage {
                        let mut found = false;
                        let mut cursor = 0usize;
                        while cursor < existing.storage.len() {
                            if existing.storage[cursor].0 == slot {
                                existing.storage[cursor].1 = value;
                                found = true;
                                break;
                            }
                            cursor += 1;
                        }
                        if !found {
                            existing.storage.push((slot, value));
                        }
                    }
                }
                None => {
                    position.insert(account.address, self.accounts.len());
                    self.accounts.push(account);
                }
            }
        }
        self.code.extend(code);
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    pub undo_len: usize,
    pub logs_len: usize,
}

pub use gas::SstoreState;

enum Undo {
    AccountWarmed { account: u32 },
    SlotWarmed { account: u32, slot: u32 },
    Balance { account: u32, previous: U256 },
    Nonce { account: u32, previous: u64 },
    Code { account: u32, previous: Box<(B256, Option<Rc<Bytecode>>)> },
    Storage { account: u32, slot: u32, previous_tag: u32, previous: U256 },
    Transient { position: u32, previous: U256 },
    Touched { account: u32 },
    Created { account: u32, previous_created_tx: u64, previous_storage_cleared: bool, previous_slots: usize },
    Destroyed { account: u32 },
}

const _: () = assert!(std::mem::size_of::<Undo>() == 48);

pub struct Trailed {
    pub account: usize,
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code_hash: Option<B256>,
    pub renewed: bool,
    pub slots: Vec<(u32, U256)>,
}

pub struct Journal<D> {
    pub db: D,
    index: HashMap<Address, u32>,
    accounts: Vec<Account>,
    undo: Vec<Undo>,
    logs: Vec<Log>,
    fleeting: Vec<Fleeting>,
    transient: HashMap<(Address, [u64; 4]), u32>,
    reads: ReadSet,
    tx: u64,
    empty_code: Rc<Bytecode>,
    tracing: bool,
    symbols: Vec<Symbol>,
    predicates: Vec<Predicate>,
    env_reads: u8,
    trailing: bool,
    trail: Vec<Trailed>,
    trailed: HashMap<u32, u32>,
    commit_touched: Vec<u32>,
}

pub(crate) struct Past<'a> {
    index: &'a HashMap<Address, u32>,
    accounts: &'a [Account],
    fleeting: &'a [Fleeting],
    transient: &'a HashMap<(Address, [u64; 4]), u32>,
    undo: &'a [Undo],
    tx: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct PastSlot {
    pub present: U256,
    pub original: U256,
    pub warm: bool,
}

pub(crate) enum Undone {
    Slot { address: Address, key: U256, value: U256 },
    SlotWarmth { address: Address, key: U256 },
    Transient { address: Address, key: [u64; 4], value: U256 },
    Balance { address: Address, value: U256 },
    Nonce { address: Address, value: u64 },
    Code { address: Address, hash: B256, code: Option<Rc<Bytecode>> },
    AccountWarmth { address: Address },
}

impl<'a> Past<'a> {
    pub(crate) fn account(&self, address: &Address) -> Option<&'a Account> {
        match self.index.get(address) {
            Some(position) => Some(&self.accounts[*position as usize]),
            None => None,
        }
    }

    pub(crate) fn account_warm(&self, account: &Account) -> bool {
        account.warm_tx == self.tx
    }

    pub(crate) fn slot(&self, address: &Address, key: U256) -> Option<PastSlot> {
        let account = match self.account(address) {
            Some(account) => account,
            None => return None,
        };
        match account.slot_index.find(key, account.slots.as_slice()) {
            Some(position) => {
                let slot = &account.slots[position];
                let warm = slot.accessed_tx == self.tx as u32;
                Some(PastSlot { present: slot.present, original: if warm { slot.original } else { slot.present }, warm })
            }
            None => {
                if account.storage_cleared {
                    Some(PastSlot { present: U256::ZERO, original: U256::ZERO, warm: false })
                } else {
                    None
                }
            }
        }
    }

    pub(crate) fn transient(&self, address: &Address, key: U256) -> U256 {
        match self.transient.get(&(*address, key.0)) {
            Some(position) => self.fleeting[*position as usize].present,
            None => U256::ZERO,
        }
    }

    pub(crate) fn written_since(&self, checkpoint: Checkpoint) -> usize {
        self.undo.len() - checkpoint.undo_len
    }

    fn slot_name(&self, account: u32, slot: u32) -> (Address, U256) {
        let account = &self.accounts[account as usize];
        (account.address, account.slots[slot as usize].key)
    }

    pub(crate) fn undone(&self, checkpoint: Checkpoint) -> Vec<Undone> {
        let mut out: Vec<Undone> = Vec::new();
        let mut index = self.undo.len();
        while index > checkpoint.undo_len {
            index -= 1;
            match &self.undo[index] {
                Undo::Storage { account, slot, previous, .. } => {
                    let (address, key) = self.slot_name(*account, *slot);
                    out.push(Undone::Slot { address, key, value: *previous })
                }
                Undo::SlotWarmed { account, slot } => {
                    let (address, key) = self.slot_name(*account, *slot);
                    out.push(Undone::SlotWarmth { address, key })
                }
                Undo::Transient { position, previous } => {
                    let held = &self.fleeting[*position as usize];
                    out.push(Undone::Transient { address: held.address, key: held.key, value: *previous })
                }
                Undo::Balance { account, previous } => {
                    out.push(Undone::Balance { address: self.accounts[*account as usize].address, value: *previous })
                }
                Undo::Nonce { account, previous } => {
                    out.push(Undone::Nonce { address: self.accounts[*account as usize].address, value: *previous })
                }
                Undo::Code { account, previous } => {
                    out.push(Undone::Code { address: self.accounts[*account as usize].address, hash: previous.0, code: previous.1.clone() })
                }
                Undo::AccountWarmed { account } => {
                    out.push(Undone::AccountWarmth { address: self.accounts[*account as usize].address })
                }
                Undo::Touched { .. } | Undo::Created { .. } | Undo::Destroyed { .. } => {}
            }
        }
        out
    }
}

pub const ENV_NUMBER: u8 = 1;
pub const ENV_COINBASE: u8 = 2;
pub const ENV_TIMESTAMP: u8 = 4;
pub const ENV_PREVRANDAO: u8 = 8;
pub const ENV_GAS_LIMIT: u8 = 16;
pub const ENV_BLOB_BASEFEE: u8 = 32;

impl<D: Database> Journal<D> {
    pub fn new(db: D) -> Journal<D> {
        Journal {
            db,
            index: HashMap::default(),
            accounts: Vec::new(),
            undo: Vec::new(),
            logs: Vec::new(),
            fleeting: Vec::new(),
            transient: HashMap::default(),
            reads: ReadSet { accounts: Vec::new(), storage: Vec::new() },
            tx: 1,
            empty_code: Rc::new(Bytecode::empty()),
            tracing: false,
            symbols: Vec::new(),
            predicates: Vec::new(),
            env_reads: 0,
            trailing: false,
            trail: Vec::new(),
            trailed: HashMap::default(),
            commit_touched: Vec::new(),
        }
    }

    #[inline(always)]
    pub fn note_env(&mut self, field: u8) {
        self.env_reads |= field;
    }

    pub fn env_reads(&self) -> u8 {
        self.env_reads
    }

    pub fn into_db(self) -> D {
        self.db
    }

    pub(crate) fn past(&mut self) -> (&mut D, Past<'_>) {
        let past = Past {
            index: &self.index,
            accounts: self.accounts.as_slice(),
            fleeting: self.fleeting.as_slice(),
            transient: &self.transient,
            undo: self.undo.as_slice(),
            tx: self.tx,
        };
        (&mut self.db, past)
    }

    #[inline]
    pub fn held_account(&self, address: &Address) -> Option<usize> {
        match self.index.get(address) {
            Some(position) => Some(*position as usize),
            None => None,
        }
    }

    pub fn load_account(&mut self, address: &Address) -> usize {
        match self.held_account(address) {
            Some(position) => position,
            None => self.fetch_account(address),
        }
    }

    pub fn fetch_account(&mut self, address: &Address) -> usize {
        let (db_info, from_base) = self.db.basic_from_base(address);
        let info = match db_info {
            Some(loaded) => loaded,
            None => AccountInfo::empty(),
        };
        let exists = match db_info {
            Some(_) => true,
            None => false,
        };
        let position = self.accounts.len();
        let read_index = self.reads.accounts.len();
        self.reads.accounts.push(AccountRead { address: *address, info: db_info, fields: 0, floor: U256::ZERO, from_base });
        self.accounts.push(Account {
            address: *address,
            info,
            db_info,
            code: None,
            exists,
            touched: false,
            destroyed: false,
            storage_cleared: false,
            storage_wiped: false,
            warm_tx: 0,
            created_tx: 0,
            read_index,
            slot_index: SlotIndex::new(),
            slots: Vec::new(),
        });
        self.index.insert(*address, position as u32);
        position
    }

    #[inline]
    pub fn peek_account_info(&self, address: &Address) -> Option<Option<AccountInfo>> {
        let position = self.held_account(address)?;
        let account = &self.accounts[position];
        Some(if account.exists { Some(account.info) } else { None })
    }

    #[inline]
    pub fn peek_slot(&self, account: usize, key: U256) -> Option<U256> {
        let entry = &self.accounts[account];
        if let Some(position) = entry.slot_index.find(key, entry.slots.as_slice()) {
            return Some(entry.slots[position].present);
        }
        if entry.storage_cleared {
            return Some(U256::ZERO);
        }
        None
    }

    #[inline]
    pub fn db_basic(&mut self, address: &Address) -> Option<AccountInfo> {
        self.db.basic(address)
    }

    #[inline]
    pub fn db_storage(&mut self, address: &Address, key: &U256) -> U256 {
        let key = whole(*key);
        self.db.storage(address, &key)
    }

    #[inline]
    pub fn db_basic_since(&mut self, address: &Address, base: Option<AccountInfo>) -> Option<AccountInfo> {
        self.db.basic_since(address, base)
    }

    #[inline]
    pub fn db_storage_since(&mut self, address: &Address, key: &U256, base: U256) -> U256 {
        let key = whole(*key);
        self.db.storage_since(address, &key, base)
    }

    pub fn load_account_commit(&mut self, address: &Address, known_base: Option<Option<AccountInfo>>) -> usize {
        if let Some(position) = self.held_account(address) {
            return position;
        }
        let db_info = match known_base {
            Some(known) => self.db.basic_since(address, known),
            None => self.db.basic(address),
        };
        let info = match db_info {
            Some(loaded) => loaded,
            None => AccountInfo::empty(),
        };
        let exists = db_info.is_some();
        let position = self.accounts.len();
        self.accounts.push(Account {
            address: *address,
            info,
            db_info,
            code: None,
            exists,
            touched: false,
            destroyed: false,
            storage_cleared: false,
            storage_wiped: false,
            warm_tx: 0,
            created_tx: 0,
            read_index: usize::MAX,
            slot_index: SlotIndex::new(),
            slots: Vec::new(),
        });
        self.index.insert(*address, position as u32);
        position
    }

    #[inline]
    pub fn commit_touch(&mut self, account: usize) {
        if !self.accounts[account].touched {
            self.accounts[account].touched = true;
            self.commit_touched.push(account as u32);
        }
    }

    pub fn commit_created(&mut self, account: usize) {
        self.commit_touch(account);
        self.accounts[account].created_tx = self.tx;
        self.accounts[account].storage_cleared = true;
        self.accounts[account].info.nonce = 1;
    }

    #[inline]
    pub fn commit_balance(&mut self, account: usize, balance: U256) {
        self.commit_touch(account);
        self.accounts[account].info.balance = whole(balance);
    }

    #[inline]
    pub fn commit_credit(&mut self, account: usize, amount: U256) {
        self.commit_touch(account);
        let balance = whole(self.accounts[account].info.balance.add(amount));
        self.accounts[account].info.balance = balance;
    }

    #[inline]
    pub fn commit_nonce(&mut self, account: usize, nonce: u64) {
        self.commit_touch(account);
        self.accounts[account].info.nonce = nonce;
    }

    pub fn commit_code(&mut self, account: usize, code_hash: B256, code: Rc<Bytecode>) {
        self.commit_touch(account);
        self.accounts[account].code = Some(code);
        self.accounts[account].info.code_hash = code_hash;
    }

    pub fn commit_clear_code(&mut self, account: usize) {
        let code = Rc::clone(&self.empty_code);
        self.commit_code(account, KECCAK_EMPTY, code);
    }

    #[inline]
    pub fn commit_slot(&mut self, account: usize, key: U256, value: U256, known_base: Option<U256>) {
        let key = whole(key);
        let value = whole(value);
        if let Some(position) = self.held_slot(account, key) {
            if self.accounts[account].slots[position].present != value {
                self.commit_touch(account);
                self.accounts[account].slots[position].present = value;
            }
            return;
        }
        let db_value = if self.accounts[account].storage_cleared {
            U256::ZERO
        } else if let Some(base) = known_base {
            let address = self.accounts[account].address;
            self.db.storage_since(&address, &key, whole(base))
        } else {
            let address = self.accounts[account].address;
            self.db.storage(&address, &key)
        };
        if db_value != value {
            self.commit_touch(account);
        }
        let position = self.accounts[account].slots.len();
        self.accounts[account].slots.push(Slot {
            key,
            db_value,
            original: db_value,
            present: value,
            accessed_tx: 0,
            tag: TAG_NONE,
            from_base: false,
        });
        self.accounts[account].slot_index.insert(key, position);
    }

    #[inline]
    pub fn commit_delta(&mut self, account: usize, key: U256, delta: U256) {
        let key = whole(key);
        if let Some(position) = self.held_slot(account, key) {
            let present = self.accounts[account].slots[position].present;
            let next = whole(present.add(delta));
            if present != next {
                self.commit_touch(account);
                self.accounts[account].slots[position].present = next;
            }
            return;
        }
        let db_value = if self.accounts[account].storage_cleared {
            U256::ZERO
        } else {
            let address = self.accounts[account].address;
            self.db.storage(&address, &key)
        };
        let next = whole(db_value.add(delta));
        if db_value != next {
            self.commit_touch(account);
        }
        let position = self.accounts[account].slots.len();
        self.accounts[account].slots.push(Slot {
            key,
            db_value,
            original: db_value,
            present: next,
            accessed_tx: 0,
            tag: TAG_NONE,
            from_base: false,
        });
        self.accounts[account].slot_index.insert(key, position);
    }

    #[inline]
    fn advance_tx(&mut self) {
        if self.tx < u32::MAX as u64 {
            self.tx += 1;
            return;
        }
        for item in self.accounts.iter_mut() {
            item.warm_tx = 0;
            item.created_tx = 0;
            for slot in item.slots.iter_mut() {
                slot.accessed_tx = 0;
            }
        }
        self.tx = 1;
    }

    pub fn finish_commit(&mut self) {
        let mut index: usize = 0;
        while index < self.commit_touched.len() {
            let account = self.commit_touched[index] as usize;
            self.settle(account);
            index += 1;
        }
        self.commit_touched.clear();
        self.advance_tx();
    }

    pub fn account(&self, account: usize) -> &Account {
        &self.accounts[account]
    }

    pub fn account_count(&self) -> usize {
        self.accounts.len()
    }

    pub fn balance_observed(&self, account: usize) -> bool {
        let read_index = self.accounts[account].read_index;
        if read_index < self.reads.accounts.len() && self.reads.accounts[read_index].address == self.accounts[account].address {
            return (self.reads.accounts[read_index].fields & FIELD_BALANCE) != 0;
        }
        true
    }

    pub fn covers(&mut self, account: usize, amount: U256) -> bool {
        let current = self.accounts[account].info.balance;
        if current.lt(amount) {
            self.observe(account, FIELD_BALANCE);
            return false;
        }
        let base = match self.accounts[account].db_info {
            Some(info) => info.balance,
            None => U256::ZERO,
        };
        let floor = if current.lt(base) {
            amount.add(base.sub(current))
        } else {
            let gained = current.sub(base);
            if gained.lt(amount) {
                amount.sub(gained)
            } else {
                U256::ZERO
            }
        };
        let read_index = self.accounts[account].read_index;
        if read_index < self.reads.accounts.len() && self.reads.accounts[read_index].address == self.accounts[account].address {
            if self.reads.accounts[read_index].floor.lt(floor) {
                self.reads.accounts[read_index].floor = floor;
            }
        } else {
            self.observe(account, FIELD_BALANCE);
        }
        true
    }

    pub fn debit(&mut self, account: usize, amount: U256) {
        self.touch(account);
        let previous = self.accounts[account].info.balance;
        let balance = previous.sub(amount);
        if previous != balance {
            self.undo.push(Undo::Balance { account: account as u32, previous });
            self.accounts[account].info.balance = balance;
        }
    }

    fn observe(&mut self, account: usize, fields: u8) {
        let read_index = self.accounts[account].read_index;
        if read_index < self.reads.accounts.len() {
            if self.reads.accounts[read_index].address == self.accounts[account].address {
                self.reads.accounts[read_index].fields |= fields;
            }
        }
    }

    pub fn warm_address(&mut self, address: &Address) -> (usize, bool) {
        let account = self.load_account(address);
        (account, self.warm_account(account))
    }

    #[inline]
    pub fn warm_account(&mut self, account: usize) -> bool {
        let cold = self.accounts[account].warm_tx != self.tx;
        if cold {
            self.accounts[account].warm_tx = self.tx;
            self.undo.push(Undo::AccountWarmed { account: account as u32 });
        }
        cold
    }

    #[inline]
    pub fn is_warm(&self, account: usize) -> bool {
        self.accounts[account].warm_tx == self.tx
    }

    pub fn warm_slot(&mut self, address: &Address, key: U256) {
        let account = self.load_account(address);
        let slot = self.slot_position(account, key);
        let _ = self.warm_slot_at(account, slot);
    }

    pub fn address_of(&self, account: usize) -> Address {
        self.accounts[account].address
    }

    pub fn balance(&mut self, account: usize) -> U256 {
        self.observe(account, FIELD_BALANCE);
        self.accounts[account].info.balance
    }

    pub fn nonce(&mut self, account: usize) -> u64 {
        self.observe(account, FIELD_NONCE);
        self.accounts[account].info.nonce
    }

    pub fn code_hash(&mut self, account: usize) -> B256 {
        self.observe(account, FIELD_CODE);
        self.accounts[account].info.code_hash
    }

    pub fn is_empty(&mut self, account: usize) -> bool {
        self.observe(account, FIELD_LIVE);
        self.accounts[account].info.is_empty()
    }

    pub fn exists_in_state(&mut self, account: usize) -> bool {
        self.observe(account, FIELD_ALL);
        self.accounts[account].exists || self.accounts[account].touched
    }

    pub fn is_created_in_tx(&self, account: usize) -> bool {
        self.accounts[account].created_tx == self.tx
    }

    pub fn code(&mut self, account: usize) -> Rc<Bytecode> {
        self.observe(account, FIELD_CODE);
        let cached: Option<Rc<Bytecode>> = match &self.accounts[account].code {
            Some(code) => Some(Rc::clone(code)),
            None => None,
        };
        match cached {
            Some(code) => {
                return code;
            }
            None => {}
        }
        let code_hash = self.accounts[account].info.code_hash;
        let code = if code_hash == KECCAK_EMPTY {
            Rc::clone(&self.empty_code)
        } else {
            self.db.code_by_hash(&code_hash)
        };
        self.accounts[account].code = Some(Rc::clone(&code));
        code
    }

    pub fn touch(&mut self, account: usize) {
        if !self.accounts[account].touched {
            self.accounts[account].touched = true;
            self.undo.push(Undo::Touched { account: account as u32 });
        }
    }

    pub fn set_balance(&mut self, account: usize, balance: U256) {
        let balance = whole(balance);
        self.touch(account);
        self.observe(account, FIELD_BALANCE);
        let previous = self.accounts[account].info.balance;
        if previous != balance {
            self.undo.push(Undo::Balance { account: account as u32, previous });
            self.accounts[account].info.balance = balance;
        }
    }

    pub fn add_balance(&mut self, account: usize, amount: U256) {
        self.observe(account, FIELD_BALANCE);
        let balance = self.accounts[account].info.balance.add(amount);
        self.set_balance(account, balance);
    }

    pub fn credit(&mut self, account: usize, amount: U256) {
        self.touch(account);
        let previous = self.accounts[account].info.balance;
        let balance = whole(previous.add(amount));
        if previous != balance {
            self.undo.push(Undo::Balance { account: account as u32, previous });
            self.accounts[account].info.balance = balance;
        }
    }

    pub fn sub_balance(&mut self, account: usize, amount: U256) -> bool {
        self.observe(account, FIELD_BALANCE);
        let balance = self.accounts[account].info.balance;
        if balance.lt(amount) {
            return false;
        }
        self.set_balance(account, balance.sub(amount));
        true
    }

    pub fn transfer(&mut self, from: usize, to: usize, amount: U256) -> bool {
        self.touch(to);
        if amount.is_zero() {
            return true;
        }
        if !self.covers(from, amount) {
            return false;
        }
        if from == to {
            return true;
        }
        self.debit(from, amount);
        self.credit(to, amount);
        true
    }

    pub fn ferry(&mut self, from: usize, to: usize, spent: U256, value: U256) {
        let sender = &mut self.accounts[from];
        sender.info.balance = whole(sender.info.balance.sub(spent));
        sender.info.nonce += 1;
        sender.exists = true;
        let receiver = &mut self.accounts[to];
        receiver.info.balance = whole(receiver.info.balance.add(value));
        receiver.exists = true;
    }

    pub fn set_nonce(&mut self, account: usize, nonce: u64) {
        self.touch(account);
        self.observe(account, FIELD_NONCE);
        let previous = self.accounts[account].info.nonce;
        if previous != nonce {
            self.undo.push(Undo::Nonce { account: account as u32, previous });
            self.accounts[account].info.nonce = nonce;
        }
    }

    pub fn set_code(&mut self, account: usize, code_hash: B256, code: Rc<Bytecode>) {
        self.touch(account);
        self.observe(account, FIELD_CODE);
        let previous_hash = self.accounts[account].info.code_hash;
        let previous_code = std::mem::replace(&mut self.accounts[account].code, Some(code));
        self.undo.push(Undo::Code { account: account as u32, previous: Box::new((previous_hash, previous_code)) });
        self.accounts[account].info.code_hash = code_hash;
    }

    pub fn clear_code(&mut self, account: usize) {
        let code = Rc::clone(&self.empty_code);
        self.set_code(account, KECCAK_EMPTY, code);
    }

    pub fn has_collision(&mut self, account: usize, check_storage: bool) -> bool {
        self.observe(account, FIELD_ALL);
        if self.accounts[account].info.nonce != 0 || self.accounts[account].info.code_hash != KECCAK_EMPTY {
            return true;
        }
        if !check_storage {
            return false;
        }
        let mut index: usize = 0;
        while index < self.accounts[account].slots.len() {
            if self.tracing {
                let tag = self.accounts[account].slots[index].tag;
                self.trace_pin(tag);
            }
            if !self.accounts[account].slots[index].present.is_zero() {
                return true;
            }
            index += 1;
        }
        if self.accounts[account].storage_cleared {
            return false;
        }
        let address = self.accounts[account].address;
        self.db.has_storage(&address)
    }

    pub fn mark_created(&mut self, account: usize) {
        self.touch(account);
        let previous_created_tx = self.accounts[account].created_tx;
        let previous_storage_cleared = self.accounts[account].storage_cleared;
        let previous_slots = self.accounts[account].slots.len();
        self.undo.push(Undo::Created { account: account as u32, previous_created_tx, previous_storage_cleared, previous_slots });
        self.accounts[account].created_tx = self.tx;
        self.accounts[account].storage_cleared = true;
        self.set_nonce(account, 1);
    }

    #[inline]
    pub fn held_slot(&self, account: usize, key: U256) -> Option<usize> {
        let account = &self.accounts[account];
        account.slot_index.find(key, account.slots.as_slice())
    }

    fn slot_position(&mut self, account: usize, key: U256) -> usize {
        match self.held_slot(account, key) {
            Some(position) => position,
            None => self.fetch_slot(account, key),
        }
    }

    pub fn slot_stalls(&mut self, account: usize, key: U256) -> bool {
        let key = whole(key);
        if self.accounts[account].storage_cleared {
            return false;
        }
        let address = self.accounts[account].address;
        self.db.stalls(&address, Some(&key))
    }

    pub fn fetch_slot(&mut self, account: usize, key: U256) -> usize {
        let key = whole(key);
        let (value, from_base) = if self.accounts[account].storage_cleared {
            (U256::ZERO, false)
        } else {
            let address = self.accounts[account].address;
            let (loaded, from_base) = self.db.storage_from_base(&address, &key);
            self.reads.storage.push(StorageRead { address, slot: key, value: loaded, from_base });
            (loaded, from_base)
        };
        let position = self.accounts[account].slots.len();
        self.accounts[account].slots.push(Slot {
            key,
            db_value: value,
            original: value,
            present: value,
            accessed_tx: 0,
            tag: TAG_NONE,
            from_base,
        });
        self.accounts[account].slot_index.insert(key, position);
        position
    }

    fn warm_slot_at(&mut self, account: usize, slot: usize) -> bool {
        if self.accounts[account].slots[slot].accessed_tx == self.tx as u32 {
            return false;
        }
        let present = self.accounts[account].slots[slot].present;
        self.accounts[account].slots[slot].accessed_tx = self.tx as u32;
        self.accounts[account].slots[slot].original = present;
        self.undo.push(Undo::SlotWarmed { account: account as u32, slot: slot as u32 });
        true
    }

    pub fn sload(&mut self, account: usize, key: U256) -> (U256, bool) {
        let slot = self.slot_position(account, key);
        self.sload_at(account, slot)
    }

    #[inline]
    pub fn sload_at(&mut self, account: usize, slot: usize) -> (U256, bool) {
        let cold = self.warm_slot_at(account, slot);
        if self.tracing {
            self.observe_slot(account, slot);
        }
        (self.accounts[account].slots[slot].present, cold)
    }

    #[inline(never)]
    fn observe_slot(&mut self, account: usize, slot: usize) {
        let tag = self.accounts[account].slots[slot].tag;
        if tag == TAG_NONE {
            self.accounts[account].slots[slot].tag = TAG_CONCRETE;
        } else {
            self.trace_pin(tag);
        }
    }

    pub fn sload_traced(&mut self, account: usize, key: U256) -> (U256, bool, u32) {
        let slot = self.slot_position(account, key);
        let cold = self.warm_slot_at(account, slot);
        let mut tag = TAG_NONE;
        if self.tracing {
            let _ = self.symbol_at(account, slot);
            let current = self.accounts[account].slots[slot].tag;
            if (current & TAG_OVERWRITTEN) == 0 {
                tag = current;
            }
        }
        (self.accounts[account].slots[slot].present, cold, tag)
    }

    pub fn set_tracing(&mut self, on: bool) {
        self.tracing = on;
    }

    pub fn tracing(&self) -> bool {
        self.tracing
    }

    pub fn sstore(&mut self, account: usize, key: U256, value: U256) -> SstoreState {
        let slot = self.slot_position(account, key);
        self.sstore_at(account, slot, value)
    }

    #[inline]
    pub fn sstore_at(&mut self, account: usize, slot: usize, value: U256) -> SstoreState {
        if self.tracing {
            return self.store_concrete(account, slot, value);
        }
        let cold = self.warm_slot_at(account, slot);
        let original = self.accounts[account].slots[slot].original;
        let present = self.accounts[account].slots[slot].present;
        if present != value {
            self.touch(account);
            let previous_tag = self.accounts[account].slots[slot].tag;
            self.undo.push(Undo::Storage { account: account as u32, slot: slot as u32, previous: present, previous_tag });
            self.accounts[account].slots[slot].present = value;
        }
        SstoreState { original, present, cold }
    }

    #[inline(never)]
    fn store_concrete(&mut self, account: usize, slot: usize, value: U256) -> SstoreState {
        let tag = self.accounts[account].slots[slot].tag;
        let symbol = origin_of(tag);
        self.trace_pin(symbol);
        self.store_at(account, slot, value, overwritten(symbol))
    }

    fn store_at(&mut self, account: usize, slot: usize, value: U256, tag: u32) -> SstoreState {
        let cold = self.warm_slot_at(account, slot);
        let original = self.accounts[account].slots[slot].original;
        let present = self.accounts[account].slots[slot].present;
        let previous_tag = self.accounts[account].slots[slot].tag;
        if present != value {
            self.touch(account);
        }
        if present != value || previous_tag != tag {
            self.undo.push(Undo::Storage { account: account as u32, slot: slot as u32, previous: present, previous_tag });
            self.accounts[account].slots[slot].present = value;
            self.accounts[account].slots[slot].tag = tag;
        }
        SstoreState { original, present, cold }
    }

    pub fn symbols(&self) -> &[Symbol] {
        self.symbols.as_slice()
    }

    pub fn predicates(&self) -> &[Predicate] {
        self.predicates.as_slice()
    }

    fn symbol_at(&mut self, account: usize, slot: usize) -> u32 {
        let tag = self.accounts[account].slots[slot].tag;
        if tag != TAG_NONE {
            return origin_of(tag);
        }
        if self.accounts[account].storage_cleared {
            self.accounts[account].slots[slot].tag = TAG_CONCRETE;
            return TAG_NONE;
        }
        self.symbols.push(Symbol {
            account,
            slot,
            address: self.accounts[account].address,
            key: self.accounts[account].slots[slot].key,
            value: self.accounts[account].slots[slot].present,
            pinned: false,
        });
        let symbol = self.symbols.len() as u32;
        self.accounts[account].slots[slot].tag = symbol;
        symbol
    }

    pub fn trace_pin(&mut self, tag: u32) {
        if tag != TAG_NONE && (tag & TAG_OVERWRITTEN) == 0 {
            self.symbols[(tag - 1) as usize].pinned = true;
        }
    }

    pub fn trace_live(&self, tag: u32) -> bool {
        tag != TAG_NONE && (tag & TAG_OVERWRITTEN) == 0 && !self.symbols[(tag - 1) as usize].pinned
    }

    pub fn trace_test(&mut self, symbol: u32, test: Test, x: U256, y: Side, holds: bool) {
        if !self.trace_live(symbol) {
            return;
        }
        let base = self.symbols[(symbol - 1) as usize].value;
        let (operand, same) = match y {
            Side::Affine(value) => (value.sub(base), true),
            Side::Concrete(value) => (value, false),
        };
        self.predicates.push(Predicate { symbol, test, offset: x.sub(base), operand, same, holds });
    }

    fn trace_equal(&mut self, symbol: u32, left: Side, right: Side) {
        match (left, right) {
            (Side::Affine(x), Side::Concrete(y)) | (Side::Concrete(y), Side::Affine(x)) => {
                self.trace_test(symbol, Test::Eq, x, Side::Concrete(y), x == y);
            }
            _ => {}
        }
    }

    fn trace_zero(&mut self, symbol: u32, side: Side) {
        match side {
            Side::Affine(x) => self.trace_test(symbol, Test::IsZero, x, Side::Concrete(U256::ZERO), x.is_zero()),
            Side::Concrete(_) => {}
        }
    }

    pub fn trace_store(&mut self, account: usize, key: U256, value: U256, value_tag: u32) -> SstoreState {
        let slot = self.slot_position(account, key);
        if !self.tracing {
            let tag = self.accounts[account].slots[slot].tag;
            return self.store_at(account, slot, value, tag);
        }
        let symbol = self.symbol_at(account, slot);
        let original = self.accounts[account].slots[slot].original;
        let present = self.accounts[account].slots[slot].present;
        let present_tag = self.accounts[account].slots[slot].tag;
        if self.trace_live(symbol) {
            if self.symbols[(symbol - 1) as usize].value != original {
                self.trace_pin(symbol);
            } else {
                let original_side = Side::Affine(original);
                let present_side = if present_tag == symbol { Side::Affine(present) } else { Side::Concrete(present) };
                let value_side = if value_tag == symbol { Side::Affine(value) } else { Side::Concrete(value) };
                self.trace_equal(symbol, present_side, value_side);
                self.trace_equal(symbol, original_side, value_side);
                self.trace_zero(symbol, present_side);
                self.trace_zero(symbol, value_side);
            }
        }
        let tag = if value_tag == symbol && self.trace_live(symbol) {
            symbol
        } else {
            self.trace_pin(value_tag);
            overwritten(symbol)
        };
        self.store_at(account, slot, value, tag)
    }

    pub fn tload(&self, address: &Address, key: U256) -> U256 {
        match self.transient.get(&(*address, key.0)) {
            Some(position) => self.fleeting[*position as usize].present,
            None => U256::ZERO,
        }
    }

    pub fn tstore(&mut self, address: &Address, key: U256, value: U256) {
        let next = self.fleeting.len() as u32;
        let position = *self.transient.entry((*address, key.0)).or_insert(next);
        if position == next {
            self.fleeting.push(Fleeting { address: *address, key: key.0, present: U256::ZERO });
        }
        let held = &mut self.fleeting[position as usize].present;
        if *held != value {
            self.undo.push(Undo::Transient { position, previous: *held });
            *held = value;
        }
    }

    pub fn log(&mut self, log: Log) {
        self.logs.push(log);
    }

    pub fn logs(&self) -> &[Log] {
        self.logs.as_slice()
    }

    pub fn take_logs(&mut self) -> Vec<Log> {
        std::mem::replace(&mut self.logs, Vec::new())
    }

    pub fn selfdestruct(&mut self, account: usize, beneficiary: usize, always: bool) {
        let balance = self.balance(account);
        self.touch(beneficiary);
        if account != beneficiary {
            self.set_balance(account, U256::ZERO);
            self.credit(beneficiary, balance);
        }
        if always || self.accounts[account].created_tx == self.tx {
            self.set_balance(account, U256::ZERO);
            if !self.accounts[account].destroyed {
                self.accounts[account].destroyed = true;
                self.undo.push(Undo::Destroyed { account: account as u32 });
            }
        }
    }

    pub fn written_since(&self, checkpoint: Checkpoint, out: &mut Vec<(Address, U256, U256, U256)>) {
        let first = out.len();
        let mut index = checkpoint.undo_len;
        while index < self.undo.len() {
            if let Undo::Storage { account, slot, previous, .. } = &self.undo[index] {
                let address = self.accounts[*account as usize].address;
                let entry = &self.accounts[*account as usize].slots[*slot as usize];
                let mut seen = first;
                while seen < out.len() && (out[seen].0 != address || out[seen].1 != entry.key) {
                    seen += 1;
                }
                if seen == out.len() {
                    out.push((address, entry.key, *previous, entry.present));
                }
            }
            index += 1;
        }
    }

    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint { undo_len: self.undo.len(), logs_len: self.logs.len() }
    }

    pub fn revert(&mut self, checkpoint: Checkpoint) {
        while self.undo.len() > checkpoint.undo_len {
            match self.undo.pop() {
                Some(entry) => self.apply_undo(entry),
                None => {}
            }
        }
        self.logs.truncate(checkpoint.logs_len);
    }

    fn apply_undo(&mut self, entry: Undo) {
        match entry {
            Undo::AccountWarmed { account } => {
                self.accounts[account as usize].warm_tx = 0;
            }
            Undo::SlotWarmed { account, slot } => {
                self.accounts[account as usize].slots[slot as usize].accessed_tx = 0;
            }
            Undo::Balance { account, previous } => {
                self.accounts[account as usize].info.balance = previous;
            }
            Undo::Nonce { account, previous } => {
                self.accounts[account as usize].info.nonce = previous;
            }
            Undo::Code { account, previous } => {
                let (previous_hash, previous_code) = *previous;
                self.accounts[account as usize].info.code_hash = previous_hash;
                self.accounts[account as usize].code = previous_code;
            }
            Undo::Storage { account, slot, previous, previous_tag } => {
                self.accounts[account as usize].slots[slot as usize].tag = previous_tag;
                self.accounts[account as usize].slots[slot as usize].present = previous;
            }
            Undo::Transient { position, previous } => {
                self.fleeting[position as usize].present = previous;
            }
            Undo::Touched { account } => {
                self.accounts[account as usize].touched = false;
            }
            Undo::Created { account, previous_created_tx, previous_storage_cleared, previous_slots } => {
                let item = &mut self.accounts[account as usize];
                item.created_tx = previous_created_tx;
                item.storage_cleared = previous_storage_cleared;
                if !previous_storage_cleared && item.slots.len() > previous_slots {
                    item.slots.truncate(previous_slots);
                    item.slot_index = SlotIndex::new();
                    for (index, slot) in item.slots.iter().enumerate() {
                        item.slot_index.insert(slot.key, index);
                    }
                }
            }
            Undo::Destroyed { account } => {
                self.accounts[account as usize].destroyed = false;
            }
        }
    }

    fn settle(&mut self, account: usize) {
        self.accounts[account].touched = false;
        if self.accounts[account].destroyed || self.accounts[account].info.is_empty() {
            let had_state = match self.accounts[account].db_info {
                Some(_) => true,
                None => false,
            };
            self.accounts[account].info = AccountInfo::empty();
            self.accounts[account].code = None;
            self.accounts[account].exists = false;
            self.accounts[account].destroyed = false;
            self.accounts[account].storage_cleared = true;
            if had_state {
                self.accounts[account].storage_wiped = true;
            }
            let mut index: usize = 0;
            while index < self.accounts[account].slots.len() {
                self.accounts[account].slots[index].present = U256::ZERO;
                self.accounts[account].slots[index].db_value = U256::ZERO;
                index += 1;
            }
        } else {
            self.accounts[account].exists = true;
        }
    }

    pub fn set_trailing(&mut self, on: bool) {
        self.trailing = on;
        self.trail.clear();
    }

    pub fn trail(&self) -> &[Trailed] {
        self.trail.as_slice()
    }

    fn follow_undo(&mut self) {
        self.trail.clear();
        self.trailed.clear();
        for entry in self.undo.iter() {
            let account = match entry {
                Undo::Balance { account, .. }
                | Undo::Nonce { account, .. }
                | Undo::Code { account, .. }
                | Undo::Storage { account, .. }
                | Undo::Created { account, .. }
                | Undo::Destroyed { account } => *account,
                _ => continue,
            };
            let next = self.trail.len() as u32;
            let place = *self.trailed.entry(account).or_insert(next);
            if place == next {
                self.trail.push(Trailed { account: account as usize, balance: None, nonce: None, code_hash: None, renewed: false, slots: Vec::new() });
            }
            let trailed = &mut self.trail[place as usize];
            match entry {
                Undo::Balance { previous, .. } => trailed.balance = trailed.balance.or(Some(*previous)),
                Undo::Nonce { previous, .. } => trailed.nonce = trailed.nonce.or(Some(*previous)),
                Undo::Code { previous, .. } => trailed.code_hash = trailed.code_hash.or(Some(previous.0)),
                Undo::Storage { slot, previous, .. } => trailed.slots.push((*slot, *previous)),
                _ => trailed.renewed = true,
            }
        }
        for trailed in self.trail.iter_mut() {
            trailed.slots.sort_by_key(|slot| slot.0);
            trailed.slots.dedup_by_key(|slot| slot.0);
        }
    }

    pub fn end_tx(&mut self) {
        if self.trailing {
            self.follow_undo();
        }
        let mut index: usize = 0;
        while index < self.undo.len() {
            let settled: Option<usize> = match &self.undo[index] {
                Undo::Touched { account } => Some(*account as usize),
                Undo::Destroyed { account } => Some(*account as usize),
                _ => None,
            };
            match settled {
                Some(account) => self.settle(account),
                None => {}
            }
            index += 1;
        }
        self.undo.clear();
        self.transient.clear();
        self.fleeting.clear();
        self.advance_tx();
    }

    pub fn read_set(&self) -> &ReadSet {
        &self.reads
    }

    pub fn take_read_set(&mut self) -> ReadSet {
        std::mem::replace(&mut self.reads, ReadSet { accounts: Vec::new(), storage: Vec::new() })
    }

    pub fn finalize(&mut self) -> StateDiff {
        self.end_tx();
        let mut diff = StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
        let mut index: usize = 0;
        while index < self.accounts.len() {
            let account = &self.accounts[index];
            let had_state = match account.db_info {
                Some(_) => true,
                None => false,
            };
            if !account.exists {
                if had_state {
                    diff.destroyed.push(account.address);
                }
            } else {
                let mut storage: Vec<(U256, U256)> = Vec::new();
                let mut at: usize = 0;
                while at < account.slots.len() {
                    if account.slots[at].present != account.slots[at].db_value {
                        storage.push((account.slots[at].key, account.slots[at].present));
                    }
                    at += 1;
                }
                let info_changed = match &account.db_info {
                    Some(previous) => *previous != account.info,
                    None => true,
                };
                let code_changed = match &account.db_info {
                    Some(previous) => previous.code_hash != account.info.code_hash,
                    None => true,
                };
                if code_changed && account.info.code_hash != KECCAK_EMPTY {
                    match &account.code {
                        Some(code) => diff.code.push((account.info.code_hash, Rc::clone(code))),
                        None => {}
                    }
                }
                if info_changed || storage.len() != 0 || account.storage_wiped {
                    diff.accounts.push(AccountDiff {
                        address: account.address,
                        info: account.info,
                        storage,
                        storage_wiped: account.storage_wiped,
                    });
                }
            }
            index += 1;
        }
        self.accounts.clear();
        self.index.clear();
        diff
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::Journal;
    use crate::InMemoryDb;
    use u256::U256;

    #[test]
    fn creation_revert_discards_synthetic_slots() {
        let address = [1u8; 20];
        let mut db = InMemoryDb::new();
        db.set_account(&address, U256::ONE, 0);
        db.set_storage(&address, U256::ZERO, U256::ONE);
        let mut journal = Journal::new(db);
        let account = journal.load_account(&address);
        assert!(!journal.has_collision(account, false));
        let mark = journal.checkpoint();
        journal.mark_created(account);
        assert_eq!(journal.sload(account, U256::ZERO), (U256::ZERO, true));
        journal.revert(mark);
        assert_eq!(journal.sload(account, U256::ZERO), (U256::ONE, true));
    }

    #[test]
    fn first_access_after_stamp_rollover_is_cold() {
        let mut journal = Journal::new(InMemoryDb::new());
        let account = journal.load_account(&[2u8; 20]);
        journal.warm_account(account);
        journal.sload(account, U256::ONE);
        journal.tx = u32::MAX as u64;
        journal.end_tx();
        assert!(journal.warm_account(account));
        assert!(journal.sload(account, U256::ZERO).1);
        assert!(journal.sload(account, U256::ONE).1);
    }
}
