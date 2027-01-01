use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use annals::ACCOUNTS;
use coil::codec::{decode_account, decode_word};
use coil::{AccountValue, ChangeSet, CheckpointState, Snapshot};
use evm::{AccountDiff, AccountInfo, Address, StateDiff, B256};
use keyed::HashMap;
use rootd::subtrie::{encode_account_leaf, encode_slot_leaf, prefix_end, prefix_start};
use rootd::{Climb, Hang, Lookout, Twig};
use u256::U256;

use crate::older::{Route, Then};

const CACHE_ENTRIES: usize = 32_768;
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
    pub accounts: Vec<AccountDiff>,
    pub destroyed: Vec<Address>,
    pub code: Vec<(B256, Vec<u8>)>,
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

    pub fn of_blocks(lsn: u64, blocks: impl IntoIterator<Item = BlockChanges>) -> Layer {
        let mut layer = Layer::new(lsn);
        for changes in blocks {
            layer.add(changes);
        }
        layer
    }

    fn add(&mut self, changes: BlockChanges) {
        for (hash, bytes) in changes.code {
            self.code.insert(hash, Arc::new(bytes));
        }
        for address in changes.destroyed.iter() {
            *self.holding(keccak::keccak256_20(address)) = Holding { info: Some(None), wiped: true, slots: HashMap::default() };
        }
        for account in changes.accounts.iter() {
            self.weight += 1 + account.storage.len();
            let holding = self.holding(keccak::keccak256_20(&account.address));
            holding.info = Some(Some(account.info));
            if account.storage_wiped {
                holding.wiped = true;
                holding.slots.clear();
            }
            for (slot, value) in account.storage.iter() {
                holding.slots.insert(keccak::keccak256_32(&slot.to_be_bytes()), *value);
            }
        }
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
}

struct Cache<K, V> {
    kept: RwLock<(u64, HashMap<K, V>)>,
}

impl<K: Eq + std::hash::Hash, V: Copy> Cache<K, V> {
    fn new() -> Cache<K, V> {
        Cache { kept: RwLock::new((0, HashMap::default())) }
    }

    fn read(&self, lsn: u64, key: K, look: impl FnOnce(&K) -> Result<V, coil::Error>) -> Result<V, coil::Error> {
        if let Some(found) = self.kept.read().ok().filter(|kept| kept.0 == lsn).and_then(|kept| kept.1.get(&key).copied()) {
            return Ok(found);
        }
        let value = look(&key)?;
        if let Ok(mut kept) = self.kept.write() {
            if lsn > kept.0 || kept.1.len() >= CACHE_ENTRIES {
                *kept = (kept.0.max(lsn), HashMap::default());
            }
            if lsn == kept.0 {
                kept.1.insert(key, value);
            }
        }
        Ok(value)
    }
}

pub struct TailReader {
    snapshot: Snapshot,
    accounts: Cache<B256, Option<AccountInfo>>,
    slots: Cache<(B256, B256), U256>,
}

impl TailReader {
    pub fn new(snapshot: Snapshot) -> TailReader {
        TailReader { snapshot, accounts: Cache::new(), slots: Cache::new() }
    }

    pub fn advance_code(&self, len: u64) -> bool {
        self.snapshot.advance_code(len).is_ok()
    }

    fn below<T, R, L>(&self, view: &View, latest: &L, read: R) -> Result<T, Fault>
    where
        R: Fn(&CheckpointState) -> Result<T, coil::Error>,
        L: Fn() -> Arc<CheckpointState>,
    {
        let mut checkpoint = Arc::clone(&view.checkpoint);
        let mut began: Option<u64> = None;
        loop {
            match read(&checkpoint) {
                Ok(value) => return Ok(value),
                Err(coil::Error::Superseded) => {}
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
            self.accounts.read(checkpoint.lsn, key, |key| Ok(self.snapshot.account_hashed(checkpoint, key)?.map(|value| info_of(&value))))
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
            self.slots.read(checkpoint.lsn, (key, slot_key), |(key, slot_key)| self.snapshot.slot_hashed(checkpoint, key, slot_key))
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

fn slot_proofs<R: Fn()>(climbs: Vec<Climb>, slot_keys: &[B256], hangs: &BTreeMap<(usize, usize), Hang>, found: Vec<Vec<(B256, U256)>>, rest: &R) -> Result<Vec<SlotProof>, Fault> {
    if hangs.len() != found.len() || climbs.len() != slot_keys.len() {
        return Err(Fault::Damaged);
    }
    let mut twigs: BTreeMap<(usize, usize), (Twig, BTreeMap<B256, U256>)> = BTreeMap::new();
    for ((at, hang), slots) in hangs.iter().zip(found.into_iter()) {
        rest();
        let values: BTreeMap<B256, U256> = slots.iter().copied().collect();
        let twig = Twig::grow(slot_leaves(slots), hang.from);
        if !hang.holds(&twig) {
            return Err(Fault::Moved);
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

fn lay_over(slots: &mut Vec<(B256, U256)>, newer: impl Iterator<Item = (B256, U256)>) {
    let mut newer = newer.peekable();
    if newer.peek().is_none() {
        return;
    }
    let mut merged: BTreeMap<B256, U256> = std::mem::take(slots).into_iter().collect();
    merged.extend(newer);
    slots.extend(merged.into_iter().filter(|(_, value)| !value.is_zero()));
}

impl TailReader {
    pub(crate) fn slots_under<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, then: Option<&Then<'_>>, account_key: &B256, ranges: &[Range], latest: &L, rest: &R) -> Result<Vec<Vec<(B256, U256)>>, Fault> {
        let over = if ranges.is_empty() { None } else { view.rewritten(account_key) };
        let mut out: Vec<Vec<(B256, U256)>> = Vec::with_capacity(ranges.len());
        for some in ranges.chunks(RANGES_AT_ONCE) {
            rest();
            if over.as_ref().is_some_and(|over| over.wiped) {
                out.resize(out.len() + some.len(), Vec::new());
            } else {
                out.extend(self.below(view, latest, |checkpoint| self.snapshot.slots_between(checkpoint, account_key, some, MOST_UNTRACKED))?);
            }
        }
        if out.len() != ranges.len() {
            return Err(Fault::Damaged);
        }
        for (range, slots) in ranges.iter().zip(out.iter_mut()) {
            if let Some(over) = &over {
                lay_over(slots, over.slots.range(range.0..).take_while(|(key, _)| within(range, key)).map(|(key, value)| (*key, *value)));
            }
            if let Some(then) = then {
                rest();
                let olds = then.olds(account_key, range)?;
                let olds: Vec<(B256, U256)> = olds.iter().map(|(slot, old)| Some((*slot, decode_word(old)?))).collect::<Option<_>>().ok_or(Fault::Damaged)?;
                lay_over(slots, olds.into_iter());
            }
        }
        Ok(out)
    }

    pub fn accounts_spanning<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then<'_>>, range: &Range, latest: &L, rest: &R) -> Result<BTreeMap<B256, AccountValue>, Fault> {
        let mut known: BTreeMap<B256, Option<AccountValue>> = BTreeMap::new();
        for (key, old) in then.map_or(Ok(BTreeMap::new()), |then| then.olds(&ACCOUNTS, range))? {
            known.insert(key, if old.is_empty() { None } else { Some(decode_account(&old).ok_or(Fault::Damaged)?.0) });
        }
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
                    None => Twig::grow(slot_leaves(self.slots_under(view, None, other, &[([0u8; 32], None)], latest, rest)?.concat()), 0).root().ok_or(Fault::Failed)?,
                };
            }
        }
        for (other, value) in known {
            match value {
                Some(value) => accounts.insert(other, value),
                None => accounts.remove(&other),
            };
        }
        Ok(accounts)
    }

    pub fn prove<L: Fn() -> Arc<CheckpointState>, R: Fn()>(&self, view: &View, lookout: &Lookout, then: Option<&Then<'_>>, route: &mut Route, state_root: &B256, key: &B256, slot_keys: &[B256], latest: &L, rest: &R) -> Result<AccountProof, Fault> {
        let trunk = route.accounts.climb(lookout, then, &ACCOUNTS, state_root, key, rest)?;
        let mut nodes = trunk.nodes;
        let Some(hang) = trunk.hang else { return Ok(AccountProof::absent(nodes, slot_keys.len())) };
        let accounts = self.accounts_spanning(view, lookout, then, &range_of(&hang), latest, rest)?;
        account_twig(&accounts, &hang).ok_or(Fault::Moved)?.collect(key, &mut nodes);
        let Some(account) = accounts.get(key).copied() else { return Ok(AccountProof::absent(nodes, slot_keys.len())) };
        let climbs = slot_keys.iter().map(|slot| route.storage.climb(lookout, then, key, &account.storage_root, slot, rest)).collect::<Result<Vec<Climb>, Fault>>()?;
        let hangs: BTreeMap<(usize, usize), Hang> = climbs.iter().filter_map(|climb| climb.hang).map(|hang| ((hang.depth, hang.prefix), hang)).collect();
        let ranges: Vec<Range> = hangs.values().map(range_of).collect();
        let found = self.slots_under(view, then, key, ranges.as_slice(), latest, rest)?;
        Ok(AccountProof { account: Some(account), nodes, slots: slot_proofs(climbs, slot_keys, &hangs, found, rest)? })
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
