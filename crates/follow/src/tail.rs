use std::sync::{Arc, RwLock};

use coil::snapshot::Glance;
use coil::{AccountValue, ChangeSet, CheckpointState, Snapshot};
use evm::{AccountDiff, AccountInfo, Address, StateDiff, B256};
use keyed::HashMap;
use u256::U256;

const CACHE_ENTRIES: usize = 65_536;
const PATIENCE_NANOS: u64 = 2_000_000_000;
const PAUSE_MICROS: u64 = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Stale,
    Failed,
}

#[derive(Clone)]
struct Holding {
    info: Option<Option<AccountInfo>>,
    wiped: bool,
    slots: HashMap<B256, U256>,
}

impl Holding {
    fn new() -> Holding {
        Holding { info: None, wiped: false, slots: HashMap::default() }
    }
}

pub struct BlockChanges {
    accounts: Vec<AccountDiff>,
    destroyed: Vec<Address>,
    code: Vec<(B256, Vec<u8>)>,
}

impl BlockChanges {
    pub fn new(diff: StateDiff) -> BlockChanges {
        let mut code: Vec<(B256, Vec<u8>)> = Vec::with_capacity(diff.code.len());
        for (hash, bytecode) in diff.code.iter() {
            code.push((*hash, bytecode.bytes().to_vec()));
        }
        BlockChanges { accounts: diff.accounts, destroyed: diff.destroyed, code }
    }

    pub fn bytes(&self) -> usize {
        let mut total = self.destroyed.len() * size_of::<Address>() + self.accounts.len() * size_of::<AccountDiff>();
        for account in self.accounts.iter() {
            total += account.storage.len() * size_of::<(U256, U256)>();
        }
        for (_, bytes) in self.code.iter() {
            total += bytes.len();
        }
        total
    }
}

pub struct UndoneChanges {
    accounts: Vec<(B256, Option<AccountInfo>)>,
    slots: Vec<(B256, B256, U256)>,
}

fn info_of(value: &AccountValue) -> AccountInfo {
    AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }
}

impl UndoneChanges {
    pub fn new() -> UndoneChanges {
        UndoneChanges { accounts: Vec::new(), slots: Vec::new() }
    }

    pub fn add(&mut self, changes: &ChangeSet) {
        for account in changes.accounts.iter() {
            self.accounts.push((account.key, account.value.as_ref().map(info_of)));
        }
        for slot in changes.slots.iter() {
            self.slots.push((slot.account_key, slot.slot_key, slot.value));
        }
    }
}

#[derive(Clone)]
pub struct Layer {
    last: u64,
    weight: usize,
    accounts: HashMap<B256, Holding>,
    code: HashMap<B256, Arc<Vec<u8>>>,
}

impl Layer {
    fn new(last: u64) -> Layer {
        Layer { last, weight: 1, accounts: HashMap::default(), code: HashMap::default() }
    }

    fn holding(&mut self, key: B256) -> &mut Holding {
        self.accounts.entry(key).or_insert_with(Holding::new)
    }

    pub fn of_block(lsn: u64, changes: BlockChanges) -> Layer {
        let mut layer = Layer::new(lsn);
        for (hash, bytes) in changes.code {
            layer.code.insert(hash, Arc::new(bytes));
        }
        for address in changes.destroyed.iter() {
            let holding = layer.holding(keccak::keccak256_20(address));
            holding.info = Some(None);
            holding.wiped = true;
        }
        for account in changes.accounts.iter() {
            layer.weight += 1 + account.storage.len();
            let holding = layer.holding(keccak::keccak256_20(&account.address));
            holding.info = Some(Some(account.info));
            holding.wiped = holding.wiped || account.storage_wiped;
            for (slot, value) in account.storage.iter() {
                holding.slots.insert(keccak::keccak256_32(&slot.to_be_bytes()), *value);
            }
        }
        layer
    }

    pub fn of_rewind(lsn: u64, undone: UndoneChanges) -> Layer {
        let mut layer = Layer::new(lsn);
        layer.weight += undone.accounts.len() + undone.slots.len();
        for (key, info) in undone.accounts {
            let holding = layer.holding(key);
            holding.info = Some(info);
            holding.wiped = holding.wiped || info.is_none();
        }
        for (account, slot, value) in undone.slots {
            layer.holding(account).slots.insert(slot, value);
        }
        layer
    }

    fn under(&self, newer: &Layer) -> Layer {
        let mut merged = self.clone();
        merged.last = newer.last;
        merged.weight += newer.weight;
        for (hash, bytes) in newer.code.iter() {
            merged.code.insert(*hash, Arc::clone(bytes));
        }
        for (key, over) in newer.accounts.iter() {
            let holding = merged.holding(*key);
            if over.info.is_some() {
                holding.info = over.info;
            }
            if over.wiped {
                holding.wiped = true;
                holding.slots.clear();
            }
            for (slot, value) in over.slots.iter() {
                holding.slots.insert(*slot, *value);
            }
        }
        merged
    }
}

#[derive(Clone)]
pub struct View {
    head: u64,
    whole_from: u64,
    checkpoint: Arc<CheckpointState>,
    layers: Vec<Arc<Layer>>,
}

impl View {
    pub fn is_whole(&self) -> bool {
        self.checkpoint.lsn >= self.whole_from
    }

    pub fn checkpoint(&self) -> &Arc<CheckpointState> {
        &self.checkpoint
    }

    pub fn layers(&self) -> usize {
        self.layers.len()
    }
}

pub struct Tail {
    view: View,
    waiting: Option<Arc<CheckpointState>>,
}

impl Tail {
    pub fn new(checkpoint: CheckpointState) -> Tail {
        let head = checkpoint.lsn;
        Tail { view: View { head, whole_from: head, checkpoint: Arc::new(checkpoint), layers: Vec::new() }, waiting: None }
    }

    pub fn view(&self) -> View {
        self.view.clone()
    }

    pub fn push(&mut self, first: u64, layer: Layer) {
        if first != self.view.head + 1 {
            self.view.layers.clear();
            self.view.whole_from = first - 1;
        }
        self.view.head = layer.last;
        let mut top = Arc::new(layer);
        while let Some(below) = self.view.layers.pop() {
            if top.weight * 2 < below.weight {
                self.view.layers.push(below);
                break;
            }
            top = Arc::new(below.under(&top));
        }
        self.view.layers.push(top);
        if let Some(waiting) = self.waiting.take() {
            self.rebase(waiting);
        }
    }

    pub fn rebase(&mut self, checkpoint: Arc<CheckpointState>) {
        if checkpoint.lsn > self.view.head {
            self.waiting = Some(checkpoint);
        } else if checkpoint.lsn >= self.view.checkpoint.lsn {
            let lsn = checkpoint.lsn;
            self.view.checkpoint = checkpoint;
            self.view.layers.retain(|layer| layer.last > lsn);
        }
    }

    pub fn settle(&mut self, lsn: u64) {
        if self.view.checkpoint.lsn == lsn {
            self.view.checkpoint = Arc::new(self.view.checkpoint.settle());
        }
        if let Some(waiting) = &mut self.waiting {
            if waiting.lsn == lsn {
                *waiting = Arc::new(waiting.settle());
            }
        }
    }
}

struct Cache {
    lsn: u64,
    accounts: HashMap<B256, Option<AccountInfo>>,
    slots: HashMap<(B256, B256), U256>,
}

impl Cache {
    fn turn_to(&mut self, lsn: u64) -> bool {
        if lsn > self.lsn || self.accounts.len() + self.slots.len() >= CACHE_ENTRIES {
            self.lsn = self.lsn.max(lsn);
            self.accounts.clear();
            self.slots.clear();
        }
        lsn == self.lsn
    }
}

pub struct TailReader {
    snapshot: Snapshot,
    cache: RwLock<Cache>,
}

impl TailReader {
    pub fn new(snapshot: Snapshot) -> TailReader {
        TailReader { snapshot, cache: RwLock::new(Cache { lsn: 0, accounts: HashMap::default(), slots: HashMap::default() }) }
    }

    pub fn advance_code(&self, len: u64) -> bool {
        self.snapshot.advance_code(len).is_ok()
    }

    fn below<T, R, L>(&self, view: &View, latest: &L, read: R) -> Result<T, Fault>
    where
        R: Fn(&CheckpointState) -> Result<Glance<T>, coil::Error>,
        L: Fn() -> Arc<CheckpointState>,
    {
        let mut checkpoint = Arc::clone(&view.checkpoint);
        let mut began: Option<u64> = None;
        loop {
            match read(&checkpoint) {
                Ok(Glance::Ready(value)) => return Ok(value),
                Ok(Glance::Superseded) => {}
                Err(_) => return Err(Fault::Failed),
            }
            let next = latest();
            if next.lsn > view.head {
                return Err(Fault::Stale);
            }
            if next.lsn == checkpoint.lsn {
                let now = sys::time::monotonic_nanos();
                let since = *began.get_or_insert(now);
                if now - since > PATIENCE_NANOS {
                    return Err(Fault::Failed);
                }
                std::thread::sleep(std::time::Duration::from_micros(PAUSE_MICROS));
            }
            checkpoint = next;
        }
    }

    pub fn account<L: Fn() -> Arc<CheckpointState>>(&self, view: &View, address: &Address, latest: &L) -> Result<Option<AccountInfo>, Fault> {
        let key = keccak::keccak256_20(address);
        for layer in view.layers.iter().rev() {
            if let Some(info) = layer.accounts.get(&key).and_then(|holding| holding.info) {
                return Ok(info);
            }
        }
        self.below(view, latest, |checkpoint| {
            if let Ok(cache) = self.cache.read() {
                if cache.lsn == checkpoint.lsn {
                    if let Some(found) = cache.accounts.get(&key) {
                        return Ok(Glance::Ready(*found));
                    }
                }
            }
            match self.snapshot.account_located(checkpoint, &key)? {
                Glance::Superseded => Ok(Glance::Superseded),
                Glance::Ready(found) => {
                    let info = found.map(|(value, _)| info_of(&value));
                    if let Ok(mut cache) = self.cache.write() {
                        if cache.turn_to(checkpoint.lsn) {
                            cache.accounts.insert(key, info);
                        }
                    }
                    Ok(Glance::Ready(info))
                }
            }
        })
    }

    pub fn slot<L: Fn() -> Arc<CheckpointState>>(&self, view: &View, address: &Address, slot: &[u8; 32], latest: &L) -> Result<U256, Fault> {
        let key = keccak::keccak256_20(address);
        let slot_key = keccak::keccak256_32(slot);
        for layer in view.layers.iter().rev() {
            if let Some(holding) = layer.accounts.get(&key) {
                if let Some(value) = holding.slots.get(&slot_key) {
                    return Ok(*value);
                }
                if holding.wiped {
                    return Ok(U256::ZERO);
                }
            }
        }
        self.below(view, latest, |checkpoint| {
            if let Ok(cache) = self.cache.read() {
                if cache.lsn == checkpoint.lsn {
                    if let Some(found) = cache.slots.get(&(key, slot_key)) {
                        return Ok(Glance::Ready(*found));
                    }
                }
            }
            match self.snapshot.slot_hashed(checkpoint, &key, &slot_key)? {
                Glance::Superseded => Ok(Glance::Superseded),
                Glance::Ready(value) => {
                    if let Ok(mut cache) = self.cache.write() {
                        if cache.turn_to(checkpoint.lsn) {
                            cache.slots.insert((key, slot_key), value);
                        }
                    }
                    Ok(Glance::Ready(value))
                }
            }
        })
    }

    pub fn code(&self, view: &View, hash: &B256) -> Result<Vec<u8>, Fault> {
        if *hash == evm::KECCAK_EMPTY {
            return Ok(Vec::new());
        }
        for layer in view.layers.iter().rev() {
            if let Some(bytes) = layer.code.get(hash) {
                return Ok(bytes.as_slice().to_vec());
            }
        }
        let mut out = Vec::new();
        match self.snapshot.code(hash, &mut out) {
            Ok(true) => Ok(out),
            _ => Err(Fault::Failed),
        }
    }
}
