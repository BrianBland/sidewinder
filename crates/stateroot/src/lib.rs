use keccak::keccak256;
use mdbx::format::lexical_less;
use mdbx::reth::{decode_account, decode_storage_entry};
use mdbx::{Cursor, Env, Snapshot, Tree};
use trie::{encode_branch, HashBuilder, NodeRef, EMPTY_ROOT};

#[cfg(test)]
mod tests;

pub const SHARD_COUNT: usize = 256;
pub const SHARD_DEPTH: usize = 2;
pub const KEY_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Mdbx(mdbx::Error),
    Trie(trie::Error),
    AccountKey,
    AccountValue,
    StorageKey,
    StorageValue,
    ShardCount,
    Sparse,
    AwaitingStorageRoot,
    NotAwaiting,
}

fn from_mdbx<T>(result: Result<T, mdbx::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Mdbx(error)),
    }
}

fn from_trie<T>(result: Result<T, trie::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Trie(error)),
    }
}

pub fn empty_code_hash() -> [u8; 32] {
    let nothing: &[u8] = &[];
    keccak256(nothing)
}

pub fn encode_account_leaf(out: &mut Vec<u8>, nonce: u64, balance: &[u8; 32], storage_root: &[u8; 32], code_hash: &[u8; 32]) {
    let payload = rlp::encoded_len_u64(nonce) + rlp::encoded_len_be_trimmed(balance) + 33 + 33;
    rlp::encode_list_header(out, payload);
    rlp::encode_u64(out, nonce);
    rlp::encode_be_trimmed(out, balance);
    rlp::encode_bytes(out, storage_root);
    rlp::encode_bytes(out, code_hash);
}

pub fn encode_storage_leaf(out: &mut Vec<u8>, value: &[u8; 32]) {
    rlp::encode_be_trimmed(out, value);
}

fn is_zero(word: &[u8; 32]) -> bool {
    let mut index = 0;
    while index < 32 {
        if word[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

fn branch_of(children: &[NodeRef; 16], scratch: &mut Vec<u8>) -> Result<bool, Error> {
    let mut present = 0;
    let mut index = 0;
    while index < 16 {
        if !children[index].is_empty() {
            present += 1;
        }
        index += 1;
    }
    scratch.clear();
    if present == 0 {
        return Ok(false);
    }
    if present == 1 {
        return Err(Error::Sparse);
    }
    let nothing: &[u8] = &[];
    encode_branch(scratch, children, nothing);
    Ok(true)
}

pub fn combine_root(shards: &[NodeRef]) -> Result<[u8; 32], Error> {
    if shards.len() != SHARD_COUNT {
        return Err(Error::ShardCount);
    }
    let mut scratch: Vec<u8> = Vec::new();
    let mut top = [NodeRef::empty(); 16];
    let mut high = 0;
    while high < 16 {
        let mut group = [NodeRef::empty(); 16];
        let mut low = 0;
        while low < 16 {
            group[low] = shards[high * 16 + low];
            low += 1;
        }
        if branch_of(&group, &mut scratch)? {
            top[high] = NodeRef::of_node(scratch.as_slice());
        }
        high += 1;
    }
    if branch_of(&top, &mut scratch)? {
        return Ok(keccak256(scratch.as_slice()));
    }
    Ok(EMPTY_ROOT)
}

pub fn shard_start(shard: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0] = shard;
    key
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub accounts: u64,
    pub slots: u64,
    pub storage_tries: u64,
    pub orphan_storage_keys: u64,
    pub zero_slots: u64,
    pub extended_accounts: u64,
}

impl Counts {
    pub fn new() -> Counts {
        Counts { accounts: 0, slots: 0, storage_tries: 0, orphan_storage_keys: 0, zero_slots: 0, extended_accounts: 0 }
    }
}

pub struct StorageHasher {
    builder: HashBuilder,
    leaf: Vec<u8>,
    pub slots: u64,
    pub zero_slots: u64,
}

impl StorageHasher {
    pub fn new() -> StorageHasher {
        StorageHasher { builder: HashBuilder::new(), leaf: Vec::new(), slots: 0, zero_slots: 0 }
    }

    pub fn begin(&mut self) {
        self.builder.reset();
        self.slots = 0;
        self.zero_slots = 0;
    }

    pub fn add(&mut self, slot: &[u8; 32], value: &[u8; 32]) -> Result<(), Error> {
        if is_zero(value) {
            self.zero_slots += 1;
            return Ok(());
        }
        self.leaf.clear();
        encode_storage_leaf(&mut self.leaf, value);
        from_trie(self.builder.add_leaf(slot, self.leaf.as_slice()))?;
        self.slots += 1;
        Ok(())
    }

    pub fn root(&mut self) -> [u8; 32] {
        self.builder.root()
    }

    pub fn subtrie(&mut self) -> Result<NodeRef, Error> {
        from_trie(self.builder.finish_subtrie(SHARD_DEPTH))
    }

    pub fn add_current_key(&mut self, storages: &mut Cursor) -> Result<(), Error> {
        loop {
            let entry = {
                let (_, duplicate) = from_mdbx(storages.entry())?;
                match decode_storage_entry(duplicate) {
                    Some(entry) => entry,
                    None => return Err(Error::StorageValue),
                }
            };
            self.add(&entry.slot, &entry.value)?;
            if !from_mdbx(storages.next_dup())? {
                return Ok(());
            }
        }
    }

    pub fn storage_shard(&mut self, storages: &mut Cursor, address: &[u8; 32], shard: u8) -> Result<NodeRef, Error> {
        self.begin();
        let start = shard_start(shard);
        let mut more = from_mdbx(storages.seek_dup(address, &start))?;
        while more {
            let entry = {
                let (_, duplicate) = from_mdbx(storages.entry())?;
                match decode_storage_entry(duplicate) {
                    Some(entry) => entry,
                    None => return Err(Error::StorageValue),
                }
            };
            if entry.slot[0] != shard {
                break;
            }
            self.add(&entry.slot, &entry.value)?;
            more = from_mdbx(storages.next_dup())?;
        }
        self.subtrie()
    }
}

#[derive(Clone, Copy)]
struct Awaiting {
    address: [u8; 32],
    nonce: u64,
    balance: [u8; 32],
    code_hash: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Step {
    More,
    Large([u8; 32], u64),
    Done(NodeRef),
}

pub struct AccountShard<'e, 'a> {
    accounts: Cursor<'e, 'a>,
    storages: Cursor<'e, 'a>,
    shard: u8,
    started: bool,
    more_accounts: bool,
    more_storages: bool,
    builder: HashBuilder,
    storage: StorageHasher,
    leaf: Vec<u8>,
    empty_code: [u8; 32],
    awaiting: Option<Awaiting>,
    pub large_threshold: u64,
    pub counts: Counts,
}

impl<'e, 'a> AccountShard<'e, 'a> {
    pub fn new(env: &'e Env<'a>, snapshot: &Snapshot, accounts: &Tree, storages: &Tree, large_threshold: u64) -> AccountShard<'e, 'a> {
        AccountShard {
            accounts: Cursor::new(env, snapshot, accounts),
            storages: Cursor::new(env, snapshot, storages),
            shard: 0,
            started: false,
            more_accounts: false,
            more_storages: false,
            builder: HashBuilder::new(),
            storage: StorageHasher::new(),
            leaf: Vec::new(),
            empty_code: empty_code_hash(),
            awaiting: None,
            large_threshold,
            counts: Counts::new(),
        }
    }

    pub fn begin(&mut self, shard: u8) {
        self.shard = shard;
        self.started = false;
        self.more_accounts = false;
        self.more_storages = false;
        self.builder.reset();
        self.awaiting = None;
        self.counts = Counts::new();
    }

    fn push_account(&mut self, account: &Awaiting, storage_root: &[u8; 32]) -> Result<(), Error> {
        self.leaf.clear();
        encode_account_leaf(&mut self.leaf, account.nonce, &account.balance, storage_root, &account.code_hash);
        from_trie(self.builder.add_leaf(&account.address, self.leaf.as_slice()))?;
        self.counts.accounts += 1;
        self.more_accounts = from_mdbx(self.accounts.next_key())?;
        Ok(())
    }

    pub fn supply_storage_root(&mut self, storage_root: &[u8; 32], slots: u64) -> Result<(), Error> {
        let account = match self.awaiting {
            Some(account) => account,
            None => return Err(Error::NotAwaiting),
        };
        self.awaiting = None;
        self.counts.slots += slots;
        self.counts.storage_tries += 1;
        self.push_account(&account, storage_root)
    }

    fn skip_orphans(&mut self, bound: &[u8; 32]) -> Result<(), Error> {
        while self.more_storages {
            let before = {
                let key = from_mdbx(self.storages.key())?;
                if key.len() != KEY_SIZE {
                    return Err(Error::StorageKey);
                }
                lexical_less(key, bound)
            };
            if !before {
                return Ok(());
            }
            self.counts.orphan_storage_keys += 1;
            self.more_storages = from_mdbx(self.storages.next_key())?;
        }
        Ok(())
    }

    pub fn step(&mut self, budget: usize) -> Result<Step, Error> {
        if self.awaiting.is_some() {
            return Err(Error::AwaitingStorageRoot);
        }
        if !self.started {
            let start = shard_start(self.shard);
            self.more_accounts = from_mdbx(self.accounts.seek(&start))?;
            self.more_storages = from_mdbx(self.storages.seek(&start))?;
            self.started = true;
        }
        let mut done = 0;
        while self.more_accounts && done < budget {
            let account = {
                let (key, value) = from_mdbx(self.accounts.entry())?;
                if key.len() != KEY_SIZE {
                    return Err(Error::AccountKey);
                }
                if key[0] != self.shard {
                    self.more_accounts = false;
                    break;
                }
                let decoded = match decode_account(value) {
                    Some(decoded) => decoded,
                    None => return Err(Error::AccountValue),
                };
                if decoded.extension.len() != 0 {
                    self.counts.extended_accounts += 1;
                }
                let mut address = [0u8; 32];
                address.copy_from_slice(key);
                let code_hash = match decoded.code_hash {
                    Some(code_hash) => code_hash,
                    None => self.empty_code,
                };
                Awaiting { address, nonce: decoded.nonce, balance: decoded.balance, code_hash }
            };
            self.skip_orphans(&account.address)?;
            let mut storage_root = EMPTY_ROOT;
            let mut matched = false;
            if self.more_storages {
                let key = from_mdbx(self.storages.key())?;
                matched = !lexical_less(&account.address, key);
            }
            if matched {
                let duplicates = from_mdbx(self.storages.dup_count())?;
                if duplicates >= self.large_threshold {
                    self.awaiting = Some(account);
                    self.more_storages = from_mdbx(self.storages.next_key())?;
                    return Ok(Step::Large(account.address, duplicates));
                }
                self.storage.begin();
                self.storage.add_current_key(&mut self.storages)?;
                self.counts.slots += self.storage.slots;
                self.counts.zero_slots += self.storage.zero_slots;
                self.counts.storage_tries += 1;
                storage_root = self.storage.root();
                self.more_storages = from_mdbx(self.storages.next_key())?;
            }
            self.push_account(&account, &storage_root)?;
            done += 1;
        }
        if self.more_accounts {
            return Ok(Step::More);
        }
        if self.shard == 255 {
            while self.more_storages {
                self.counts.orphan_storage_keys += 1;
                self.more_storages = from_mdbx(self.storages.next_key())?;
            }
        } else {
            let bound = shard_start(self.shard + 1);
            self.skip_orphans(&bound)?;
        }
        Ok(Step::Done(from_trie(self.builder.finish_subtrie(SHARD_DEPTH))?))
    }
}
