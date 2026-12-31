use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use coil::snapshot::Glance;
use coil::{AccountValue, ChangeSet, CheckpointState, Snapshot};
use evm::{AccountDiff, AccountInfo, Address, StateDiff, B256};
use keyed::HashMap;
use rootd::subtrie::{encode_account_leaf, encode_slot_leaf, prefix_end, prefix_start};
use rootd::{Climb, Hang, Lookout, Trodden, Twig};
use u256::U256;

const CACHE_ENTRIES: usize = 65_536;
const PATIENCE_NANOS: u64 = 2_000_000_000;
const PAUSE_MICROS: u64 = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Stale,
    Moved,
    Failed,
    Unknown,
    TooMany,
    Damaged,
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

fn copy_of(change: &AccountDiff) -> AccountDiff {
    AccountDiff { address: change.address, info: change.info, storage: change.storage.clone(), storage_wiped: change.storage_wiped }
}

impl Clone for BlockChanges {
    fn clone(&self) -> BlockChanges {
        BlockChanges { accounts: self.accounts.iter().map(copy_of).collect(), destroyed: self.destroyed.clone(), code: self.code.clone() }
    }
}

struct Listed {
    changes: BlockChanges,
}

impl bal::Sink for Listed {
    fn account(&mut self, address: &Address, value: Option<&AccountValue>) {
        match value {
            Some(value) => self.changes.accounts.push(AccountDiff { address: *address, info: info_of(value), storage: Vec::new(), storage_wiped: false }),
            None => self.changes.destroyed.push(*address),
        }
    }

    fn slot(&mut self, address: &Address, key: &U256, value: U256) {
        if let Some(account) = self.changes.accounts.last_mut().filter(|account| account.address == *address) {
            account.storage.push((*key, value));
        }
    }

    fn code(&mut self, hash: &B256, code: &[u8]) {
        self.changes.code.push((*hash, code.to_vec()));
    }
}

impl BlockChanges {
    pub fn of_list(list: &bal::Bal, old: impl FnMut(&Address) -> Option<AccountValue>) -> BlockChanges {
        let mut listed = Listed { changes: BlockChanges { accounts: Vec::with_capacity(list.accounts().len()), destroyed: Vec::new(), code: Vec::new() } };
        list.changes(old, &mut listed);
        listed.changes
    }

    pub fn write_into(&self, changes: &mut ChangeSet) {
        changes.clear();
        for (hash, code) in self.code.iter() {
            changes.add_code(hash, code);
        }
        for address in self.destroyed.iter() {
            changes.delete_account(address);
        }
        for account in self.accounts.iter() {
            let value = AccountValue { nonce: account.info.nonce, balance: account.info.balance, code_hash: account.info.code_hash, storage_root: coil::EMPTY_STORAGE_ROOT };
            if account.storage_wiped {
                changes.renew_account(&account.address, &value);
            } else {
                changes.set_account(&account.address, &value);
            }
            for (slot, value) in account.storage.iter() {
                changes.set_slot(&account.address, &slot.to_be_bytes(), *value);
            }
        }
    }

    pub fn diff(&self) -> StateDiff {
        let code = self.code.iter().map(|(hash, code)| (*hash, std::rc::Rc::new(evm::Bytecode::new(code)))).collect();
        StateDiff { accounts: self.accounts.iter().map(copy_of).collect(), destroyed: self.destroyed.clone(), code }
    }

    pub fn new(diff: StateDiff) -> BlockChanges {
        let mut code: Vec<(B256, Vec<u8>)> = Vec::with_capacity(diff.code.len());
        for (hash, bytecode) in diff.code.iter() {
            code.push((*hash, bytecode.bytes().to_vec()));
        }
        BlockChanges { accounts: diff.accounts, destroyed: diff.destroyed, code }
    }

    pub fn touched(&self) -> Vec<Address> {
        self.destroyed.iter().copied().chain(self.accounts.iter().map(|account| account.address)).collect()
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

    pub fn touched(&self) -> Vec<B256> {
        self.accounts.iter().map(|(key, _)| *key).collect()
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
    pub fn head(&self) -> u64 {
        self.head
    }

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
                Err(coil::Error::TooLarge) => return Err(Fault::TooMany),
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

pub const MOST_UNTRACKED: usize = 1 << 16;
const RANGES_AT_ONCE: usize = 64;

pub struct SlotProof {
    pub value: U256,
    pub nodes: Vec<Vec<u8>>,
}

pub struct AccountProof {
    pub account: Option<AccountValue>,
    pub nodes: Vec<Vec<u8>>,
    pub slots: Vec<SlotProof>,
}

pub(crate) struct Rewritten {
    wiped: bool,
    slots: BTreeMap<B256, U256>,
}

pub(crate) type Range = (B256, Option<B256>);

pub(crate) fn range_of(hang: &Hang) -> Range {
    (prefix_start(hang.prefix, hang.depth), prefix_end(hang.prefix, hang.depth))
}

fn within(range: &Range, key: &B256) -> bool {
    *key >= range.0 && range.1.is_none_or(|end| *key < end)
}

impl View {
    pub(crate) fn rewritten(&self, account_key: &B256) -> Option<Rewritten> {
        let mut found: Option<Rewritten> = None;
        for layer in self.layers.iter() {
            let Some(holding) = layer.accounts.get(account_key).filter(|holding| holding.wiped || !holding.slots.is_empty()) else { continue };
            let over = found.get_or_insert(Rewritten { wiped: false, slots: BTreeMap::new() });
            if holding.wiped {
                over.wiped = true;
                over.slots.clear();
            }
            for (slot, value) in holding.slots.iter() {
                over.slots.insert(*slot, *value);
            }
        }
        found
    }

    fn accounts_in(&self, range: &Range) -> Vec<(B256, Option<Option<AccountInfo>>, bool)> {
        let mut found: BTreeMap<B256, (Option<Option<AccountInfo>>, bool)> = BTreeMap::new();
        for layer in self.layers.iter() {
            for (key, holding) in layer.accounts.iter() {
                if within(range, key) {
                    let entry = found.entry(*key).or_insert((None, false));
                    entry.0 = holding.info.or(entry.0);
                    entry.1 = entry.1 || holding.wiped || !holding.slots.is_empty();
                }
            }
        }
        found.into_iter().map(|(key, (info, storage))| (key, info, storage)).collect()
    }
}

fn account_leaves(accounts: &BTreeMap<B256, AccountValue>) -> Vec<(B256, Vec<u8>)> {
    let mut leaves: Vec<(B256, Vec<u8>)> = Vec::with_capacity(accounts.len());
    for (key, value) in accounts.iter() {
        let mut encoded = Vec::new();
        encode_account_leaf(&mut encoded, value);
        leaves.push((*key, encoded));
    }
    leaves
}

pub(crate) fn account_twig(accounts: &BTreeMap<B256, AccountValue>, hang: &Hang) -> Option<Twig> {
    let twig = Twig::grow(account_leaves(accounts), hang.from);
    if hang.holds(&twig) { Some(twig) } else { None }
}

pub(crate) fn hangs_of(climbs: &[Climb]) -> BTreeMap<(usize, usize), Hang> {
    climbs.iter().filter_map(|climb| climb.hang).map(|hang| ((hang.depth, hang.prefix), hang)).collect()
}

pub(crate) fn slot_proofs<R: Fn()>(climbs: Vec<Climb>, slot_keys: &[B256], hangs: &BTreeMap<(usize, usize), Hang>, found: Vec<Vec<(B256, U256)>>, rest: &R) -> Result<Vec<SlotProof>, Fault> {
    if hangs.len() != found.len() || climbs.len() != slot_keys.len() {
        return Err(Fault::Damaged);
    }
    let mut twigs: BTreeMap<(usize, usize), (Twig, BTreeMap<B256, U256>)> = BTreeMap::new();
    for ((at, hang), slots) in hangs.iter().zip(found.into_iter()) {
        rest();
        let values: BTreeMap<B256, U256> = slots.iter().copied().collect();
        let twig = Twig::grow(slot_leaves(slots), hang.from);
        if !hang.holds(&twig) {
            return Err(Fault::Failed);
        }
        twigs.insert(*at, (twig, values));
    }
    let mut out: Vec<SlotProof> = Vec::with_capacity(climbs.len());
    for (climb, key) in climbs.into_iter().zip(slot_keys.iter()) {
        rest();
        let mut proof = SlotProof { value: U256::ZERO, nodes: climb.nodes };
        if let Some((twig, values)) = climb.hang.and_then(|hang| twigs.get(&(hang.depth, hang.prefix))) {
            twig.collect(key, &mut proof.nodes);
            proof.value = values.get(key).copied().unwrap_or(U256::ZERO);
        }
        out.push(proof);
    }
    Ok(out)
}

pub(crate) fn slot_leaves(slots: Vec<(B256, U256)>) -> Vec<(B256, Vec<u8>)> {
    let mut leaves: Vec<(B256, Vec<u8>)> = Vec::with_capacity(slots.len());
    for (key, value) in slots {
        let mut encoded = Vec::new();
        encode_slot_leaf(&mut encoded, value);
        leaves.push((key, encoded));
    }
    leaves
}

impl TailReader {
    pub(crate) fn slot_ranges<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, account_key: &B256, over: Option<&Rewritten>, ranges: &[Range], latest: &L, rest: &R) -> Result<Vec<Vec<(B256, U256)>>, Fault> {
        let mut out: Vec<Vec<(B256, U256)>> = Vec::with_capacity(ranges.len());
        for some in ranges.chunks(RANGES_AT_ONCE) {
            rest();
            if over.is_some_and(|over| over.wiped) {
                out.resize(out.len() + some.len(), Vec::new());
            } else {
                out.extend(self.below(view, latest, |checkpoint| self.snapshot.slots_between(checkpoint, account_key, some, MOST_UNTRACKED))?);
            }
        }
        let Some(over) = over else { return Ok(out) };
        if out.len() != ranges.len() {
            return Err(Fault::Damaged);
        }
        for (range, slots) in ranges.iter().zip(out.iter_mut()) {
            let mut merged: BTreeMap<B256, U256> = std::mem::take(slots).into_iter().collect();
            for (key, value) in over.slots.range(range.0..).take_while(|(key, _)| within(range, key)) {
                if value.is_zero() {
                    merged.remove(key);
                } else {
                    merged.insert(*key, *value);
                }
            }
            *slots = merged.into_iter().collect();
        }
        Ok(out)
    }

    fn whole_storage<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, account_key: &B256, latest: &L, rest: &R) -> Result<Vec<(B256, U256)>, Fault> {
        let over = view.rewritten(account_key);
        let whole: [Range; 1] = [([0u8; 32], None)];
        Ok(self.slot_ranges(view, account_key, over.as_ref(), &whole, latest, rest)?.pop().unwrap_or_default())
    }

    pub(crate) fn accounts_under<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, range: &Range, known: &BTreeMap<B256, Option<AccountValue>>, latest: &L, rest: &R) -> Result<BTreeMap<B256, AccountValue>, Fault> {
        let mut changed = view.accounts_in(range);
        changed.retain(|(other, _, _)| !known.contains_key(other));
        let mut roots: Vec<Option<B256>> = Vec::with_capacity(changed.len());
        for (other, _, storage) in changed.iter() {
            roots.push(if *storage { lookout.storage(other).map(|place| lookout.root(&place)) } else { None });
        }
        rest();
        let kept = self.below(view, latest, |checkpoint| self.snapshot.accounts_between(checkpoint, &range.0, range.1.as_ref(), MOST_UNTRACKED))?;
        let mut accounts: BTreeMap<B256, AccountValue> = kept.into_iter().collect();
        if changed.len() != roots.len() {
            return Err(Fault::Damaged);
        }
        for ((other, info, storage), root) in changed.iter().zip(roots.into_iter()) {
            if let Some(None) = info {
                accounts.remove(other);
                continue;
            }
            let value = accounts.entry(*other).or_insert(AccountValue::empty());
            if let Some(Some(info)) = info {
                (value.balance, value.nonce, value.code_hash) = (info.balance, info.nonce, info.code_hash);
            }
            if *storage {
                value.storage_root = match root {
                    Some(root) => root,
                    None => Twig::grow(slot_leaves(self.whole_storage(view, other, latest, rest)?), 0).root().ok_or(Fault::Failed)?,
                };
            }
        }
        for (other, value) in known.iter() {
            match value {
                Some(value) => accounts.insert(*other, *value),
                None => accounts.remove(other),
            };
        }
        Ok(accounts)
    }

    pub(crate) fn slots_under<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, account_key: &B256, hangs: &BTreeMap<(usize, usize), Hang>, latest: &L, rest: &R) -> Result<Vec<Vec<(B256, U256)>>, Fault> {
        let ranges: Vec<Range> = hangs.values().map(range_of).collect();
        let over = if ranges.is_empty() { None } else { view.rewritten(account_key) };
        self.slot_ranges(view, account_key, over.as_ref(), ranges.as_slice(), latest, rest)
    }

    pub fn prove<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, state_root: &B256, address: &Address, slots: &[B256], latest: &L, rest: &R) -> Result<AccountProof, Fault> {
        let keys: Vec<B256> = slots.iter().map(keccak::keccak256_32).collect();
        self.prove_hashed(view, lookout, state_root, &keccak::keccak256_20(address), keys.as_slice(), latest, rest)
    }

    pub fn prove_hashed<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, state_root: &B256, key: &B256, slot_keys: &[B256], latest: &L, rest: &R) -> Result<AccountProof, Fault> {
        let trunk = lookout.climb(lookout.accounts(), state_root, key, &mut Trodden::new()).ok_or(Fault::Moved)?;
        let place = lookout.storage(key);
        let claimed = place.as_ref().map(|place| lookout.root(place));
        let mut climbs: Vec<Climb> = Vec::with_capacity(slot_keys.len());
        let mut trodden = Trodden::new();
        if let Some(root) = &claimed {
            for slot in slot_keys.iter() {
                climbs.push(lookout.climb(place, root, slot, &mut trodden).ok_or(Fault::Moved)?);
            }
        }
        let mut nodes = trunk.nodes;
        let Some(hang) = trunk.hang else { return Ok(AccountProof::absent(nodes, slot_keys.len())) };
        let accounts = self.accounts_under(view, lookout, &range_of(&hang), &BTreeMap::new(), latest, rest)?;
        let account = accounts.get(key).copied();
        account_twig(&accounts, &hang).ok_or(Fault::Moved)?.collect(key, &mut nodes);
        let Some(account) = account else { return Ok(AccountProof::absent(nodes, slot_keys.len())) };
        if claimed.is_some_and(|root| root != account.storage_root) {
            return Err(Fault::Moved);
        }
        if claimed.is_none() {
            for slot in slot_keys.iter() {
                climbs.push(lookout.climb(None, &account.storage_root, slot, &mut trodden).ok_or(Fault::Moved)?);
            }
        }
        let hangs = hangs_of(climbs.as_slice());
        let found = self.slots_under(view, key, &hangs, latest, rest)?;
        let slots = slot_proofs(climbs, slot_keys, &hangs, found, rest)?;
        Ok(AccountProof { account: Some(account), nodes, slots })
    }
}

impl AccountProof {
    pub(crate) fn absent(nodes: Vec<Vec<u8>>, slots: usize) -> AccountProof {
        let mut proof = AccountProof { account: None, nodes, slots: Vec::with_capacity(slots) };
        while proof.slots.len() < slots {
            proof.slots.push(SlotProof { value: U256::ZERO, nodes: Vec::new() });
        }
        proof
    }
}
