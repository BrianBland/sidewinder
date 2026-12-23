use evm::AccountInfo;
use evm::Address;
use evm::Bytecode;
use evm::StateDiff;
use evm::B256;
use executor::AccountWrite;
use executor::SlotWrite;
use keyed::HashMap;
use keyed::HashSet;
use u256::U256;

pub trait ChangeSink {
    fn bucket(&self, account_key: &B256, depth: usize) -> usize;
    fn account(&mut self, address: &Address, info: &AccountInfo);
    fn slot(&mut self, address: &Address, slot: &U256, value: &U256);
    fn code(&mut self, hash: &B256, code: &Bytecode);
}

#[derive(Clone, Copy)]
enum Undo {
    Created { at: usize },
    Info { at: usize, info: AccountInfo },
    Added { at: usize },
    Value { at: usize, position: usize, value: U256 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dropped {
    Account(Address),
    Slot(Address, U256),
}

pub struct Cumulative {
    simple: bool,
    diff: StateDiff,
    accounts: HashMap<Address, usize>,
    slots: Vec<HashMap<[u64; 4], usize>>,
    codes: HashSet<B256>,
    recent: Vec<usize>,
    recent_codes: Vec<usize>,
    writes: Vec<AccountWrite>,
    keys: Vec<B256>,
    bucket_depth: usize,
    bucketed: usize,
    buckets: HashMap<usize, Vec<usize>>,
    log: Vec<Undo>,
}

impl Cumulative {
    fn holding(simple: bool, diff: StateDiff) -> Cumulative {
        Cumulative {
            simple,
            diff,
            accounts: HashMap::default(),
            slots: Vec::new(),
            codes: HashSet::default(),
            recent: Vec::new(),
            recent_codes: Vec::new(),
            writes: Vec::new(),
            keys: Vec::new(),
            bucket_depth: 0,
            bucketed: 0,
            buckets: HashMap::default(),
            log: Vec::new(),
        }
    }

    pub fn new(diff: StateDiff) -> Cumulative {
        if !diff.simple() {
            return Cumulative::holding(false, diff);
        }
        let mut cumulative = Cumulative::holding(true, StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() });
        cumulative.absorb(diff);
        cumulative
    }

    pub fn simple(&self) -> bool {
        self.simple
    }

    pub fn diff(&self) -> &StateDiff {
        &self.diff
    }

    pub fn writes(&self) -> &[AccountWrite] {
        self.writes.as_slice()
    }

    pub fn absorb(&mut self, delta: StateDiff) -> bool {
        if !self.simple || !delta.simple() {
            return false;
        }
        self.recent.clear();
        self.recent_codes.clear();
        self.log.clear();
        let StateDiff { accounts, destroyed: _, code } = delta;
        for account in accounts {
            let at = match self.accounts.get(&account.address).copied() {
                Some(at) => {
                    self.log.push(Undo::Info { at, info: self.diff.accounts[at].info });
                    self.diff.accounts[at].info = account.info;
                    self.writes[at].balance = Some(account.info.balance);
                    self.writes[at].nonce = Some(account.info.nonce);
                    for (slot, value) in account.storage {
                        match self.slots[at].get(&slot.0).copied() {
                            Some(position) => {
                                self.log.push(Undo::Value { at, position, value: self.diff.accounts[at].storage[position].1 });
                                self.diff.accounts[at].storage[position].1 = value;
                                self.writes[at].storage[position].value = value;
                            }
                            None => {
                                self.log.push(Undo::Added { at });
                                self.slots[at].insert(slot.0, self.diff.accounts[at].storage.len());
                                self.diff.accounts[at].storage.push((slot, value));
                                self.writes[at].storage.push(SlotWrite { key: slot, value, start: None, from_base: false });
                            }
                        }
                    }
                    at
                }
                None => {
                    let at = self.diff.accounts.len();
                    let mut index: HashMap<[u64; 4], usize> = HashMap::with_capacity_and_hasher(account.storage.len(), keyed::Keyed::default());
                    for (position, (slot, _)) in account.storage.iter().enumerate() {
                        index.insert(slot.0, position);
                    }
                    self.log.push(Undo::Created { at });
                    self.writes.push(AccountWrite {
                        address: account.address,
                        balance: Some(account.info.balance),
                        nonce: Some(account.info.nonce),
                        code: None,
                        cleared: false,
                        storage: account.storage.iter().map(|(key, value)| SlotWrite { key: *key, value: *value, start: None, from_base: false }).collect(),
                    });
                    self.accounts.insert(account.address, at);
                    self.slots.push(index);
                    self.keys.push(keccak::keccak256(&account.address));
                    self.diff.accounts.push(account);
                    at
                }
            };
            self.recent.push(at);
        }
        for (hash, bytecode) in code {
            if self.codes.insert(hash) {
                self.recent_codes.push(self.diff.code.len());
                self.diff.code.push((hash, bytecode));
            }
        }
        true
    }

    fn index_buckets<S: ChangeSink>(&mut self, depth: usize, sink: &S) {
        if depth != self.bucket_depth {
            self.buckets.clear();
            self.bucketed = 0;
            self.bucket_depth = depth;
        }
        while self.bucketed < self.keys.len() {
            let bucket = sink.bucket(&self.keys[self.bucketed], depth);
            self.buckets.entry(bucket).or_default().push(self.bucketed);
            self.bucketed += 1;
        }
    }

    fn write_buckets<S: ChangeSink>(&self, touched: &HashSet<usize>, sink: &mut S) {
        for bucket in touched.iter() {
            let members = match self.buckets.get(bucket) {
                Some(members) => members,
                None => continue,
            };
            for at in members.iter() {
                let account = &self.diff.accounts[*at];
                sink.account(&account.address, &account.info);
                for (slot, value) in account.storage.iter() {
                    sink.slot(&account.address, slot, value);
                }
            }
        }
    }

    fn touched<S: ChangeSink>(&self, depth: usize, sink: &S) -> HashSet<usize> {
        let mut touched: HashSet<usize> = HashSet::with_capacity_and_hasher(self.recent.len(), keyed::Keyed::default());
        for at in self.recent.iter() {
            touched.insert(sink.bucket(&self.keys[*at], depth));
        }
        touched
    }

    pub fn write_recent<S: ChangeSink>(&mut self, depth: usize, sink: &mut S) {
        self.index_buckets(depth, sink);
        let touched = self.touched(depth, sink);
        for at in self.recent_codes.iter() {
            let (hash, code) = &self.diff.code[*at];
            sink.code(hash, code);
        }
        self.write_buckets(&touched, sink);
    }

    fn forget<S: ChangeSink>(&mut self, at: usize, sink: &S) -> Option<Dropped> {
        let account = self.diff.accounts.pop()?;
        self.writes.pop();
        self.slots.pop();
        self.accounts.remove(&account.address);
        let key = self.keys.pop()?;
        if self.bucketed > at {
            self.bucketed = at;
            if let Some(members) = self.buckets.get_mut(&sink.bucket(&key, self.bucket_depth)) {
                members.pop();
            }
        }
        Some(Dropped::Account(account.address))
    }

    pub fn undo_recent<S: ChangeSink>(&mut self, depth: usize, sink: &mut S) -> Vec<Dropped> {
        self.index_buckets(depth, sink);
        let touched = self.touched(depth, sink);
        let mut dropped: Vec<Dropped> = Vec::new();
        while let Some(undo) = self.log.pop() {
            match undo {
                Undo::Created { at } => {
                    for (slot, _) in self.diff.accounts[at].storage.iter() {
                        dropped.push(Dropped::Slot(self.diff.accounts[at].address, *slot));
                    }
                    if let Some(account) = self.forget(at, sink) {
                        dropped.push(account);
                    }
                }
                Undo::Info { at, info } => {
                    self.diff.accounts[at].info = info;
                    self.writes[at].balance = Some(info.balance);
                    self.writes[at].nonce = Some(info.nonce);
                }
                Undo::Added { at } => {
                    self.writes[at].storage.pop();
                    if let Some((slot, _)) = self.diff.accounts[at].storage.pop() {
                        self.slots[at].remove(&slot.0);
                        dropped.push(Dropped::Slot(self.diff.accounts[at].address, slot));
                    }
                }
                Undo::Value { at, position, value } => {
                    self.diff.accounts[at].storage[position].1 = value;
                    self.writes[at].storage[position].value = value;
                }
            }
        }
        while self.recent_codes.pop().is_some() {
            if let Some((hash, _)) = self.diff.code.pop() {
                self.codes.remove(&hash);
            }
        }
        self.recent.clear();
        self.write_buckets(&touched, sink);
        dropped
    }
}
