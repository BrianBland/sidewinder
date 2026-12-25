use evm::AccountInfo;
use evm::Address;
use evm::B256;
use evm::KECCAK_EMPTY;
use keyed::HashMap;
use record::account::AccountValue;
use u256::U256;

use crate::layered::Layered;
use crate::parse::parse;
use crate::parse::BalError;

const BUCKETS: usize = 65_536;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Range {
    pub(crate) fn of(from: usize, to: usize) -> Range {
        Range { from: from as u32, to: to as u32 }
    }

    pub fn len(&self) -> usize {
        (self.to - self.from) as usize
    }

    pub(crate) fn within<'s, T>(&self, all: &'s [T]) -> &'s [T] {
        &all[self.from as usize..self.to as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct AccountEntry {
    pub address: Address,
    pub slots: Range,
    pub reads: Range,
    pub balances: Range,
    pub nonces: Range,
    pub codes: Range,
}

impl AccountEntry {
    pub fn changes_info(&self) -> bool {
        self.balances.len() + self.nonces.len() + self.codes.len() != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SlotEntry {
    pub key: U256,
    pub values: Range,
}

#[derive(Clone, Copy)]
pub(crate) struct Code<'a> {
    pub index: u32,
    pub hash: B256,
    pub bytes: &'a [u8],
}

pub trait Sink {
    fn account(&mut self, address: &Address, value: Option<&AccountValue>);
    fn slot(&mut self, address: &Address, key: &U256, value: U256);
    fn code(&mut self, hash: &B256, code: &[u8]);
}

pub struct Bal<'a> {
    pub(crate) last: u32,
    pub(crate) accounts: Vec<AccountEntry>,
    pub(crate) slots: Vec<SlotEntry>,
    pub(crate) values: Vec<(u32, U256)>,
    pub(crate) reads: Vec<U256>,
    pub(crate) balances: Vec<(u32, U256)>,
    pub(crate) nonces: Vec<(u32, u64)>,
    pub(crate) codes: Vec<Code<'a>>,
    pub(crate) weights: Vec<u32>,
    starts: Vec<u32>,
    by_hash: HashMap<B256, u32>,
}

fn first_from<T>(changes: &[(u32, T)], index: u32) -> usize {
    let mut low: usize = 0;
    let mut high: usize = changes.len().min(index as usize);
    let mut step: usize = 1;
    while step <= high {
        if changes[high - step].0 < index {
            low = high - step + 1;
            break;
        }
        high -= step;
        step *= 2;
    }
    while low < high {
        let middle = (low + high) / 2;
        if changes[middle].0 < index {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    low
}

pub(crate) fn before<T: Copy>(changes: &[(u32, T)], index: u32) -> Option<T> {
    let low = first_from(changes, index);
    if low == 0 { None } else { Some(changes[low - 1].1) }
}

pub(crate) fn exactly<T: Copy>(changes: &[(u32, T)], index: u32) -> Option<T> {
    let low = first_from(changes, index);
    if low < changes.len() && changes[low].0 == index { Some(changes[low].1) } else { None }
}

fn bucket_of(address: &Address) -> usize {
    (address[0] as usize) << 8 | address[1] as usize
}

impl<'a> Bal<'a> {
    pub fn parse(raw: &'a [u8], transactions: usize, gas_limit: u64) -> Result<Bal<'a>, BalError> {
        parse(raw, transactions, gas_limit)
    }

    pub fn hash(raw: &[u8]) -> B256 {
        keccak::keccak256(raw)
    }

    pub(crate) fn empty(last: u32) -> Bal<'a> {
        Bal {
            last,
            accounts: Vec::new(),
            slots: Vec::new(),
            values: Vec::new(),
            reads: Vec::new(),
            balances: Vec::new(),
            nonces: Vec::new(),
            codes: Vec::new(),
            weights: vec![0u32; last as usize + 1],
            starts: Vec::new(),
            by_hash: HashMap::default(),
        }
    }

    pub(crate) fn settle(&mut self) {
        self.starts = vec![0u32; BUCKETS + 1];
        for entry in self.accounts.iter() {
            self.starts[bucket_of(&entry.address) + 1] += 1;
        }
        let mut bucket: usize = 0;
        while bucket < BUCKETS {
            self.starts[bucket + 1] += self.starts[bucket];
            bucket += 1;
        }
        let mut inputs: Vec<&[u8]> = Vec::with_capacity(self.codes.len());
        for code in self.codes.iter() {
            inputs.push(code.bytes);
        }
        let mut hashes: Vec<B256> = vec![[0u8; 32]; inputs.len()];
        keccak::keccak256_many(inputs.as_slice(), hashes.as_mut_slice());
        let mut index: usize = 0;
        while index < hashes.len() {
            self.codes[index].hash = hashes[index];
            self.by_hash.insert(hashes[index], index as u32);
            index += 1;
        }
    }

    pub fn accounts(&self) -> &[AccountEntry] {
        self.accounts.as_slice()
    }

    pub fn last_index(&self) -> u32 {
        self.last
    }

    pub fn slots_of(&self, entry: &AccountEntry) -> &[SlotEntry] {
        entry.slots.within(self.slots.as_slice())
    }

    pub fn reads_of(&self, entry: &AccountEntry) -> &[U256] {
        entry.reads.within(self.reads.as_slice())
    }

    pub fn values_of(&self, slot: &SlotEntry) -> &[(u32, U256)] {
        slot.values.within(self.values.as_slice())
    }

    pub fn balances_of(&self, entry: &AccountEntry) -> &[(u32, U256)] {
        entry.balances.within(self.balances.as_slice())
    }

    pub fn nonces_of(&self, entry: &AccountEntry) -> &[(u32, u64)] {
        entry.nonces.within(self.nonces.as_slice())
    }

    pub fn code_of(&self, entry: &AccountEntry, at: usize) -> Option<(u32, B256, &'a [u8])> {
        let codes = entry.codes.within(self.codes.as_slice());
        if at < codes.len() { Some((codes[at].index, codes[at].hash, codes[at].bytes)) } else { None }
    }

    pub fn items(&self) -> usize {
        self.accounts.len() + self.slots.len() + self.reads.len()
    }

    pub fn place(&self, address: &Address) -> Option<usize> {
        let bucket = bucket_of(address);
        let mut low = self.starts[bucket] as usize;
        let mut high = self.starts[bucket + 1] as usize;
        while low < high {
            let middle = (low + high) / 2;
            if self.accounts[middle].address < *address {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low < self.accounts.len() && self.accounts[low].address == *address { Some(low) } else { None }
    }

    pub(crate) fn slot_place(&self, entry: &AccountEntry, key: &U256) -> Option<usize> {
        let mut low = entry.slots.from as usize;
        let mut high = entry.slots.to as usize;
        let end = high;
        while low < high {
            let middle = (low + high) / 2;
            if self.slots[middle].key.lt(*key) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low < end && self.slots[low].key == *key { Some(low) } else { None }
    }

    pub(crate) fn read_place(&self, entry: &AccountEntry, key: &U256) -> Option<usize> {
        let mut low = entry.reads.from as usize;
        let mut high = entry.reads.to as usize;
        let end = high;
        while low < high {
            let middle = (low + high) / 2;
            if self.reads[middle].lt(*key) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low < end && self.reads[low] == *key { Some(low) } else { None }
    }

    pub(crate) fn code_before(&self, entry: &AccountEntry, index: u32) -> Option<B256> {
        let mut found: Option<B256> = None;
        for code in entry.codes.within(self.codes.as_slice()).iter() {
            if code.index >= index {
                break;
            }
            found = Some(code.hash);
        }
        found
    }

    pub(crate) fn code_at(&self, entry: &AccountEntry, index: u32) -> Option<B256> {
        for code in entry.codes.within(self.codes.as_slice()).iter() {
            if code.index == index {
                return Some(code.hash);
            }
        }
        None
    }

    pub fn code(&self, hash: &B256) -> Option<&'a [u8]> {
        match self.by_hash.get(hash) {
            Some(at) => Some(self.codes[*at as usize].bytes),
            None => None,
        }
    }

    pub fn at<'s, S>(&'s self, index: u32, base: &'s S) -> Layered<'s, 'a, S> {
        Layered::new(self, index, base)
    }

    pub(crate) fn info_before(&self, entry: &AccountEntry, index: u32, base: Option<AccountInfo>) -> Option<AccountInfo> {
        let balance = before(entry.balances.within(self.balances.as_slice()), index);
        let nonce = before(entry.nonces.within(self.nonces.as_slice()), index);
        let code = self.code_before(entry, index);
        if balance.is_none() && nonce.is_none() && code.is_none() {
            return base;
        }
        let mut info = base.unwrap_or(AccountInfo::EMPTY);
        if let Some(balance) = balance {
            info.balance = balance;
        }
        if let Some(nonce) = nonce {
            info.nonce = nonce;
        }
        if let Some(code) = code {
            info.code_hash = code;
        }
        if info.nonce == 0 && info.balance.is_zero() && info.code_hash == KECCAK_EMPTY { None } else { Some(info) }
    }

    pub fn changes<K: Sink, F: FnMut(&Address) -> Option<AccountValue>>(&self, mut old: F, out: &mut K) {
        let end = self.last + 1;
        for entry in self.accounts.iter() {
            if entry.slots.len() == 0 && !entry.changes_info() {
                continue;
            }
            let was = old(&entry.address);
            let info = was.map(|value| AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash });
            let root = was.map_or(record::account::EMPTY_STORAGE_ROOT, |value| value.storage_root);
            match self.info_before(entry, end, info) {
                Some(info) => out.account(
                    &entry.address,
                    Some(&AccountValue { nonce: info.nonce, balance: info.balance, code_hash: info.code_hash, storage_root: root }),
                ),
                None => {
                    if was.is_some() {
                        out.account(&entry.address, None);
                    }
                }
            }
            for slot in self.slots_of(entry).iter() {
                let values = slot.values.within(self.values.as_slice());
                out.slot(&entry.address, &slot.key, values[values.len() - 1].1);
            }
            let codes = entry.codes.within(self.codes.as_slice());
            if codes.len() != 0 && codes[codes.len() - 1].bytes.len() != 0 {
                out.code(&codes[codes.len() - 1].hash, codes[codes.len() - 1].bytes);
            }
        }
    }
}
