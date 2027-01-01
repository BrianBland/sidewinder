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

struct Before {
    info: AccountInfo,
    slots: usize,
    values: Vec<(usize, U256)>,
}

struct Touched {
    at: usize,
    before: Option<Before>,
}

pub struct Dropped {
    pub address: Address,
    pub whole: bool,
    pub slots: Vec<U256>,
}

pub struct Cumulative {
    simple: bool,
    diff: StateDiff,
    accounts: HashMap<Address, usize>,
    slots: Vec<HashMap<[u64; 4], usize>>,
    codes: HashSet<B256>,
    recent: Vec<Touched>,
    recent_codes: Vec<usize>,
    writes: Vec<AccountWrite>,
    keys: Vec<B256>,
    bucket_depth: usize,
    bucketed: usize,
    buckets: HashMap<usize, Vec<usize>>,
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

    pub fn into_diff(self) -> StateDiff {
        self.diff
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
        let StateDiff { accounts, destroyed: _, code } = delta;
        for account in accounts {
            let touched = match self.accounts.get(&account.address).copied() {
                Some(at) => {
                    let known = &mut self.diff.accounts[at];
                    let mut before = Before { info: std::mem::replace(&mut known.info, account.info), slots: known.storage.len(), values: Vec::new() };
                    self.writes[at].balance = Some(account.info.balance);
                    self.writes[at].nonce = Some(account.info.nonce);
                    for (slot, value) in account.storage {
                        match self.slots[at].get(&slot.0).copied() {
                            Some(position) => {
                                before.values.push((position, std::mem::replace(&mut self.diff.accounts[at].storage[position].1, value)));
                                self.writes[at].storage[position].value = value;
                            }
                            None => {
                                self.slots[at].insert(slot.0, self.diff.accounts[at].storage.len());
                                self.diff.accounts[at].storage.push((slot, value));
                                self.writes[at].storage.push(SlotWrite { key: slot, value, start: None, from_base: false });
                            }
                        }
                    }
                    Touched { at, before: Some(before) }
                }
                None => {
                    let at = self.diff.accounts.len();
                    let mut index: HashMap<[u64; 4], usize> = HashMap::with_capacity_and_hasher(account.storage.len(), keyed::Keyed::default());
                    for (position, (slot, _)) in account.storage.iter().enumerate() {
                        index.insert(slot.0, position);
                    }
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
                    Touched { at, before: None }
                }
            };
            self.recent.push(touched);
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
        for account in self.recent.iter() {
            touched.insert(sink.bucket(&self.keys[account.at], depth));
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
    fn drop_newest<S: ChangeSink>(&mut self, sink: &S) -> Option<Dropped> {
        let account = self.diff.accounts.pop()?;
        let at = self.diff.accounts.len();
        self.writes.truncate(at);
        self.slots.truncate(at);
        self.accounts.remove(&account.address);
        let key = self.keys.pop()?;
        self.bucketed = at;
        self.buckets.get_mut(&sink.bucket(&key, self.bucket_depth))?.pop();
        Some(Dropped { address: account.address, whole: true, slots: account.storage.into_iter().map(|(slot, _)| slot).collect() })
    }

    fn restore(&mut self, at: usize, before: Before) -> Dropped {
        let (account, write) = (&mut self.diff.accounts[at], &mut self.writes[at]);
        account.info = before.info;
        (write.balance, write.nonce) = (Some(before.info.balance), Some(before.info.nonce));
        for (position, value) in before.values {
            account.storage[position].1 = value;
            write.storage[position].value = value;
        }
        write.storage.truncate(before.slots);
        let slots: Vec<U256> = account.storage.drain(before.slots..).map(|(slot, _)| slot).collect();
        for slot in &slots {
            self.slots[at].remove(&slot.0);
        }
        Dropped { address: account.address, whole: false, slots }
    }

    pub fn undo_recent<S: ChangeSink>(&mut self, depth: usize, sink: &mut S) -> Vec<Dropped> {
        self.index_buckets(depth, sink);
        let touched = self.touched(depth, sink);
        let mut dropped = Vec::with_capacity(self.recent.len());
        while let Some(Touched { at, before }) = self.recent.pop() {
            dropped.extend(match before {
                Some(before) => Some(self.restore(at, before)),
                None => self.drop_newest(sink),
            });
        }
        for (hash, _) in self.diff.code.drain(self.diff.code.len() - self.recent_codes.len()..) {
            self.codes.remove(&hash);
        }
        self.recent_codes.clear();
        self.write_buckets(&touched, sink);
        dropped
    }
}
