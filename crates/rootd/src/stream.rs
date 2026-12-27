use crate::lanes::{AccountOverlay, MODE_DELETE, MODE_INHERIT, MODE_SET};
use crate::state::{Error, RootState};
use crate::subtrie::prefix_of;
use crate::table::TrieState;
use coil::changes::{AccountChange, SlotChange};
use coil::{AccountValue, ChangeSet, Leaves, EMPTY_STORAGE_ROOT};
use keyed::{HashMap, Keyed};
use std::hash::{BuildHasher, Hasher};
use u256::U256;

const NO_CHANGE: usize = 0xffff_ffff_ffff_ffff;

#[derive(Clone)]
struct Pending {
    address: [u8; 20],
    plain: bool,
    mode: u8,
    value: AccountValue,
    root: Option<[u8; 32]>,
    result: Option<AccountValue>,
    changed: bool,
    slots: Vec<SlotChange>,
    inbox: Vec<SlotChange>,
    queued: bool,
    wiped: bool,
    existed: bool,
    live: bool,
    base: HashMap<[u8; 32], bool>,
    slot_delta: i64,
    anchor: Option<(u64, i64)>,
}

impl Pending {
    fn inherit(address: [u8; 20], plain: bool, existed: bool) -> Pending {
        Pending {
            address,
            plain,
            mode: MODE_INHERIT,
            value: AccountValue::empty(),
            root: None,
            result: None,
            changed: false,
            slots: Vec::new(),
            inbox: Vec::new(),
            queued: false,
            wiped: false,
            existed,
            live: existed,
            base: HashMap::default(),
            slot_delta: 0,
            anchor: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct StreamStats {
    pub feeds: u64,
    pub folds: u64,
    pub fed_slots: u64,
    pub fed_accounts: u64,
    pub reconciled: u64,
    pub regrown: u64,
    pub fold_nanos: u64,
    pub finish_nanos: u64,
}

impl StreamStats {
    pub fn new() -> StreamStats {
        StreamStats { feeds: 0, folds: 0, fed_slots: 0, fed_accounts: 0, reconciled: 0, regrown: 0, fold_nanos: 0, finish_nanos: 0 }
    }
}

pub struct Stream {
    accounts: HashMap<[u8; 32], Pending>,
    queue: Vec<[u8; 32]>,
    cells: HashMap<usize, Vec<[u8; 32]>>,
    wiped: Vec<[u8; 32]>,
    stale: bool,
    cell_depth: usize,
    digest: u64,
    open: bool,
    invalid: bool,
    touches: Vec<([u8; 32], Option<[u8; 32]>)>,
    account_anchor: Option<u64>,
    account_delta: i64,
    pub stats: StreamStats,
}

fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn slot_digest(account: &[u8; 32], slot: &[u8; 32], value: &U256) -> u64 {
    let mut hasher = Keyed::default().build_hasher();
    hasher.write_u8(0);
    hasher.write(account);
    hasher.write(slot);
    hasher.write(&value.to_be_bytes());
    mix(hasher.finish())
}

fn account_digest(key: &[u8; 32], value: Option<&AccountValue>) -> u64 {
    let mut hasher = Keyed::default().build_hasher();
    match value {
        Some(value) => {
            hasher.write_u8(1);
            hasher.write(key);
            hasher.write_u64(value.nonce);
            hasher.write(&value.balance.to_be_bytes());
            hasher.write(&value.code_hash);
        }
        None => {
            hasher.write_u8(2);
            hasher.write(key);
        }
    }
    mix(hasher.finish())
}

fn pending_account_digest(key: &[u8; 32], pending: &Pending) -> u64 {
    if pending.mode == MODE_SET {
        account_digest(key, Some(&pending.value))
    } else if pending.mode == MODE_DELETE {
        account_digest(key, None)
    } else {
        0
    }
}

fn changes_digest(changes: &ChangeSet) -> u64 {
    let mut digest = 0u64;
    let mut account = 0usize;
    for change in changes.accounts.iter() {
        digest = digest.wrapping_add(account_digest(&change.key, change.value.as_ref()));
    }
    for change in changes.slots.iter() {
        while account < changes.accounts.len() && changes.accounts[account].key < change.account_key {
            account += 1;
        }
        let deleted = account < changes.accounts.len() && changes.accounts[account].key == change.account_key && changes.accounts[account].value.is_none();
        if !deleted {
            digest = digest.wrapping_add(slot_digest(&change.account_key, &change.slot_key, &change.value));
        }
    }
    digest
}

fn live(value: &U256) -> i64 {
    if value.is_zero() { 0 } else { 1 }
}

fn merge_inbox(pending: &mut Pending, dirty: &mut Vec<[u8; 32]>, digest: &mut u64, account: &[u8; 32]) {
    let slots = &mut pending.slots;
    let inbox = &mut pending.inbox;
    let base = &pending.base;
    let delta = &mut pending.slot_delta;
    inbox.sort_by(|left, right| left.slot_key.cmp(&right.slot_key));
    let mut kept = 0usize;
    let mut index = 0usize;
    while index < inbox.len() {
        if kept > 0 && inbox[kept - 1].slot_key == inbox[index].slot_key {
            inbox[kept - 1] = inbox[index];
        } else {
            inbox[kept] = inbox[index];
            kept += 1;
        }
        index += 1;
    }
    inbox.truncate(kept);
    let mut merged: Vec<SlotChange> = Vec::with_capacity(slots.len() + inbox.len());
    let mut i = 0usize;
    let mut j = 0usize;
    while i < slots.len() || j < inbox.len() {
        if j >= inbox.len() || (i < slots.len() && slots[i].slot_key < inbox[j].slot_key) {
            merged.push(slots[i]);
            i += 1;
            continue;
        }
        if i < slots.len() && slots[i].slot_key == inbox[j].slot_key {
            *digest = digest.wrapping_sub(slot_digest(account, &slots[i].slot_key, &slots[i].value));
            *delta -= live(&slots[i].value);
            i += 1;
        } else if let Some(true) = base.get(&inbox[j].slot_key) {
            *delta -= 1;
        }
        *delta += live(&inbox[j].value);
        *digest = digest.wrapping_add(slot_digest(account, &inbox[j].slot_key, &inbox[j].value));
        dirty.push(inbox[j].slot_key);
        merged.push(inbox[j]);
        j += 1;
    }
    *slots = merged;
    inbox.clear();
}

impl Stream {
    pub fn new() -> Stream {
        Stream {
            accounts: HashMap::default(),
            queue: Vec::new(),
            cells: HashMap::default(),
            wiped: Vec::new(),
            stale: false,
            cell_depth: usize::MAX,
            digest: 0,
            open: false,
            invalid: false,
            touches: Vec::new(),
            account_anchor: None,
            account_delta: 0,
            stats: StreamStats::new(),
        }
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    fn begin(&mut self) {
        if self.stale {
            self.accounts.clear();
            self.cells.clear();
            self.wiped.clear();
            self.stale = false;
        }
        self.open = true;
    }

    fn reset(&mut self) {
        self.stale = true;
        self.queue.clear();
        self.cell_depth = usize::MAX;
        self.digest = 0;
        self.open = false;
        self.invalid = false;
        self.account_anchor = None;
        self.account_delta = 0;
    }

    fn entry(&mut self, store: &mut dyn Leaves, key: &[u8; 32], address: [u8; 20], plain: bool) -> Result<&mut Pending, Error> {
        if !self.accounts.contains_key(key) {
            let existed = match store.account_hashed(key) {
                Ok(value) => value.is_some(),
                Err(error) => return Err(Error::Store(error)),
            };
            self.accounts.insert(*key, Pending::inherit(address, plain, existed));
            if self.cell_depth != usize::MAX {
                let prefix = prefix_of(key, self.cell_depth);
                self.cells.entry(prefix).or_insert_with(Vec::new).push(*key);
            }
        }
        let queue = &mut self.queue;
        let pending = match self.accounts.get_mut(key) {
            Some(pending) => pending,
            None => unreachable!(),
        };
        if !pending.queued {
            pending.queued = true;
            queue.push(*key);
        }
        Ok(pending)
    }

    fn take(&mut self, store: &mut dyn Leaves, changes: &ChangeSet) -> Result<(), Error> {
        for change in changes.accounts.iter() {
            let mut digest = self.digest;
            let mut wiped = false;
            let pending = self.entry(store, &change.key, change.address, change.plain)?;
            digest = digest.wrapping_sub(pending_account_digest(&change.key, pending));
            if change.plain {
                pending.address = change.address;
                pending.plain = true;
            }
            match change.value {
                Some(value) => {
                    if pending.mode == MODE_DELETE && !pending.wiped {
                        pending.wiped = true;
                        wiped = true;
                    }
                    pending.mode = MODE_SET;
                    pending.value = value;
                }
                None => {
                    for slot in pending.slots.iter() {
                        digest = digest.wrapping_sub(slot_digest(&change.key, &slot.slot_key, &slot.value));
                    }
                    pending.slots.clear();
                    pending.inbox.clear();
                    pending.root = None;
                    pending.slot_delta = 0;
                    pending.anchor = None;
                    pending.mode = MODE_DELETE;
                }
            }
            digest = digest.wrapping_add(pending_account_digest(&change.key, pending));
            self.digest = digest;
            if wiped {
                self.wiped.push(change.key);
            }
        }
        for change in changes.slots.iter() {
            let mut invalid = false;
            {
                let pending = self.entry(store, &change.account_key, change.address, change.plain)?;
                if change.plain && !pending.plain {
                    pending.address = change.address;
                    pending.plain = true;
                }
                if pending.mode == MODE_DELETE {
                    invalid = !change.value.is_zero();
                } else {
                    if !pending.base.contains_key(&change.slot_key) {
                        let before = if pending.existed {
                            match store.storage_hashed(&change.account_key, &change.slot_key) {
                                Ok(value) => !value.is_zero(),
                                Err(error) => return Err(Error::Store(error)),
                            }
                        } else {
                            false
                        };
                        pending.base.insert(change.slot_key, before);
                    }
                    pending.inbox.push(*change);
                }
            }
            if invalid {
                self.invalid = true;
            }
            self.touches.push((change.account_key, Some(change.slot_key)));
        }
        for change in changes.accounts.iter() {
            self.touches.push((change.key, None));
        }
        self.stats.fed_slots += changes.slots.len() as u64;
        self.stats.fed_accounts += changes.accounts.len() as u64;
        Ok(())
    }

    fn reindex(&mut self, depth: usize) {
        if self.cell_depth == depth {
            return;
        }
        self.cells.clear();
        for key in self.accounts.keys() {
            let prefix = prefix_of(key, depth);
            self.cells.entry(prefix).or_insert_with(Vec::new).push(*key);
        }
        self.cell_depth = depth;
    }
}

impl RootState {
    pub fn feed(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        changes.seal().ok_or(Error::InvalidChange)?;
        if !self.stream.open {
            self.stream.begin();
            self.forget_hints();
        }
        self.stream.stats.feeds += 1;
        self.stream.take(store, changes)?;
        let mut touches = std::mem::take(&mut self.stream.touches);
        self.hint(store, touches.as_slice());
        touches.clear();
        self.stream.touches = touches;
        if self.config.stream_fold {
            self.fold(store)?;
        }
        Ok(())
    }

    pub fn streaming(&self) -> bool {
        self.stream.open
    }

    pub fn stream_stats(&self) -> crate::stream::StreamStats {
        self.stream.stats
    }

    pub fn fold(&mut self, store: &mut dyn Leaves) -> Result<[u8; 32], Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if !self.stream.open || self.stream.queue.len() == 0 {
            return Ok(self.root);
        }
        if self.stream.invalid {
            self.poisoned = true;
            return Err(Error::InvalidChange);
        }
        self.poisoned = true;
        let began = sys::time::monotonic_nanos();
        let result = self.fold_stream(store);
        self.stream.stats.fold_nanos += sys::time::monotonic_nanos() - began;
        let root = result?;
        self.root = root;
        self.poisoned = false;
        Ok(root)
    }

    fn fold_stream(&mut self, store: &mut dyn Leaves) -> Result<[u8; 32], Error> {
        self.stream.stats.folds += 1;
        if self.stream.account_anchor.is_none() {
            self.stream.account_anchor = Some(self.accounts.count);
        }
        let mut depth = self.accounts.depth;
        let mut root = self.fold_pass(store, false)?;
        while self.accounts.depth > depth {
            depth = self.accounts.depth;
            self.stream.stats.regrown += 1;
            root = self.fold_pass(store, true)?;
        }
        let anchor = match self.stream.account_anchor {
            Some(anchor) => anchor as i64,
            None => return Err(Error::Corrupt),
        };
        let count = anchor + self.stream.account_delta;
        if count < 0 {
            return Err(Error::Corrupt);
        }
        self.accounts.count = count as u64;
        Ok(root)
    }

    fn fold_pass(&mut self, store: &mut dyn Leaves, everyone: bool) -> Result<[u8; 32], Error> {
        let depth = self.accounts.depth;
        let mut queue = std::mem::take(&mut self.stream.queue);
        let mut members: Vec<[u8; 32]> = Vec::with_capacity(queue.len());
        if everyone {
            members.extend(self.stream.accounts.keys().copied());
        } else {
            self.stream.reindex(depth);
            let mut prefixes: Vec<usize> = queue.iter().map(|key| prefix_of(key, depth)).collect();
            prefixes.sort_unstable();
            prefixes.dedup();
            for prefix in prefixes.iter() {
                if let Some(list) = self.stream.cells.get(prefix) {
                    members.extend_from_slice(list.as_slice());
                }
            }
        }
        members.sort_unstable();
        members.dedup();
        let mut slots: Vec<SlotChange> = Vec::new();
        let mut overlay: Vec<AccountOverlay> = Vec::with_capacity(members.len());
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(members.len());
        let mut dirty: Vec<[u8; 32]> = Vec::new();
        let mut tries: Vec<([u8; 32], Option<TrieState>, i64)> = Vec::new();
        let mut digest = self.stream.digest;
        for key in members.iter() {
            let pending = match self.stream.accounts.get_mut(key) {
                Some(pending) => pending,
                None => return Err(Error::Corrupt),
            };
            pending.queued = false;
            let first = dirty.len();
            let delta_before = pending.slot_delta;
            if pending.inbox.len() > 0 {
                merge_inbox(pending, &mut dirty, &mut digest, key);
            }
            let slot_start = slots.len();
            if dirty.len() > first || pending.mode == MODE_DELETE {
                slots.extend_from_slice(pending.slots.as_slice());
            }
            if dirty.len() > first && pending.mode != MODE_DELETE {
                tries.push((*key, self.storage.get(key), delta_before));
            }
            ranges.push((first, dirty.len()));
            overlay.push(AccountOverlay {
                key: *key,
                mode: pending.mode,
                value: pending.value,
                root: match pending.root {
                    Some(root) => root,
                    None => EMPTY_STORAGE_ROOT,
                },
                has_root: pending.root.is_some(),
                result: None,
                changed: false,
                orphan: false,
                change: NO_CHANGE,
                slot_start,
                slot_end: slots.len(),
            });
        }
        self.stream.digest = digest;
        queue.clear();
        self.stream.queue = queue;
        let root = self.fold_core(store, slots.as_slice(), overlay.as_mut_slice(), Some((ranges.as_slice(), dirty.as_slice())), false)?;
        for entry in overlay.iter() {
            if let Some(pending) = self.stream.accounts.get_mut(&entry.key) {
                pending.result = entry.result;
                pending.changed |= entry.changed;
                if entry.has_root && entry.mode != MODE_DELETE {
                    pending.root = Some(entry.root);
                }
                let live = entry.result.is_some();
                if live != pending.live {
                    self.stream.account_delta += if live { 1 } else { -1 };
                    pending.live = live;
                }
            }
        }
        for (key, before, delta_before) in tries.iter() {
            let pending = match self.stream.accounts.get_mut(key) {
                Some(pending) => pending,
                None => return Err(Error::Corrupt),
            };
            let after = match self.storage.get(key) {
                Some(state) if state.depth > 0 => state,
                _ => {
                    pending.anchor = None;
                    continue;
                }
            };
            let tracked = match before {
                Some(state) => state.depth > 0,
                None => false,
            };
            if !tracked {
                pending.anchor = Some((after.count, pending.slot_delta));
                continue;
            }
            let anchor = match pending.anchor {
                Some(anchor) => anchor,
                None => {
                    let start = match before {
                        Some(state) => state.count,
                        None => 0,
                    };
                    pending.anchor = Some((start, *delta_before));
                    (start, *delta_before)
                }
            };
            let count = anchor.0 as i64 + pending.slot_delta - anchor.1;
            if count < 0 {
                return Err(Error::Corrupt);
            }
            if count as u64 != after.count {
                self.storage.put(key, TrieState { depth: after.depth, id: after.id, count: count as u64 }, self.place(after.id));
            }
        }
        Ok(root)
    }

    pub(crate) fn finish_stream(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet) -> Result<[u8; 32], Error> {
        let began = sys::time::monotonic_nanos();
        if self.stream.queue.len() > 0 {
            self.fold_stream_unguarded(store)?;
        }
        if self.wiped_with_storage(store)? {
            return Err(Error::InvalidChange);
        }
        if self.stream.invalid || changes_digest(changes) != self.stream.digest {
            self.stream.stats.reconciled += 1;
            self.reconcile(store, changes)?;
            if self.stream.queue.len() > 0 {
                self.fold_stream_unguarded(store)?;
            }
        }
        let root = self.root;
        self.write_back(store, changes)?;
        self.stream.reset();
        self.stream.stats.finish_nanos += sys::time::monotonic_nanos() - began;
        Ok(root)
    }

    fn fold_stream_unguarded(&mut self, store: &mut dyn Leaves) -> Result<(), Error> {
        let root = self.fold_stream(store)?;
        self.root = root;
        Ok(())
    }

    fn wiped_with_storage(&mut self, store: &mut dyn Leaves) -> Result<bool, Error> {
        let wiped = std::mem::take(&mut self.stream.wiped);
        for key in wiped.iter() {
            let before = match store.account_hashed(key) {
                Ok(value) => value,
                Err(error) => return Err(Error::Store(error)),
            };
            if let Some(value) = before {
                if value.storage_root != EMPTY_STORAGE_ROOT {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn reconcile(&mut self, store: &mut dyn Leaves, changes: &ChangeSet) -> Result<(), Error> {
        let mut fix = ChangeSet::new();
        let mut account = 0usize;
        let mut slot = 0usize;
        let mut wanted: HashMap<[u8; 32], (Option<Option<AccountValue>>, usize, usize, usize)> = HashMap::default();
        while account < changes.accounts.len() || slot < changes.slots.len() {
            let key = if slot >= changes.slots.len() || (account < changes.accounts.len() && changes.accounts[account].key <= changes.slots[slot].account_key) {
                changes.accounts[account].key
            } else {
                changes.slots[slot].account_key
            };
            let mut value: Option<Option<AccountValue>> = None;
            let mut origin = NO_CHANGE;
            if account < changes.accounts.len() && changes.accounts[account].key == key {
                value = Some(changes.accounts[account].value);
                origin = account;
                account += 1;
            }
            let low = slot;
            while slot < changes.slots.len() && changes.slots[slot].account_key == key {
                slot += 1;
            }
            wanted.insert(key, (value, low, slot, origin));
        }
        let keys: Vec<[u8; 32]> = self.stream.accounts.keys().copied().collect();
        for key in keys.iter() {
            let pending = match self.stream.accounts.get(key) {
                Some(pending) => pending.clone(),
                None => continue,
            };
            let target = wanted.get(key).copied();
            let (want_value, low, high, origin) = match target {
                Some(found) => found,
                None => (None, 0usize, 0usize, NO_CHANGE),
            };
            if pending.mode == MODE_DELETE && want_value != Some(None) {
                let before = match store.account_hashed(key) {
                    Ok(value) => value,
                    Err(error) => return Err(Error::Store(error)),
                };
                let root = match before {
                    Some(value) => value.storage_root,
                    None => EMPTY_STORAGE_ROOT,
                };
                if let Some(entry) = self.stream.accounts.get_mut(key) {
                    entry.root = if high > low { None } else { Some(root) };
                }
            }
            match want_value {
                Some(Some(value)) => {
                    if pending.mode != MODE_SET || pending.value != value {
                        fix.accounts.push(changes.accounts[origin]);
                    }
                }
                Some(None) => {
                    if pending.mode != MODE_DELETE {
                        fix.accounts.push(changes.accounts[origin]);
                    }
                }
                None => {
                    if pending.mode != MODE_INHERIT {
                        match store.account_hashed(key) {
                            Ok(Some(value)) => fix.set_account_hashed(key, &value),
                            Ok(None) => fix.delete_account_hashed(key),
                            Err(error) => return Err(Error::Store(error)),
                        }
                    }
                }
            }
            if want_value == Some(None) {
                continue;
            }
            let mut index = 0usize;
            let mut cursor = low;
            while index < pending.slots.len() {
                let have = pending.slots[index];
                while cursor < high && changes.slots[cursor].slot_key < have.slot_key {
                    cursor += 1;
                }
                if cursor < high && changes.slots[cursor].slot_key == have.slot_key {
                    if changes.slots[cursor].value != have.value {
                        fix.slots.push(changes.slots[cursor]);
                    }
                } else {
                    let before = match store.storage_hashed(key, &have.slot_key) {
                        Ok(value) => value,
                        Err(error) => return Err(Error::Store(error)),
                    };
                    if before != have.value {
                        fix.set_slot_hashed(key, &have.slot_key, before);
                    }
                }
                index += 1;
            }
        }
        for (key, (value, low, high, origin)) in wanted.iter() {
            let pending = self.stream.accounts.get(key);
            if pending.is_none() && *origin != NO_CHANGE {
                fix.accounts.push(changes.accounts[*origin]);
            }
            if *value == Some(None) {
                continue;
            }
            let mut at = *low;
            while at < *high {
                let change = changes.slots[at];
                let present = match pending {
                    Some(pending) => pending.slots.binary_search_by(|probe| probe.slot_key.cmp(&change.slot_key)).is_ok(),
                    None => false,
                };
                if !present {
                    fix.slots.push(change);
                }
                at += 1;
            }
        }
        fix.seal().ok_or(Error::InvalidChange)?;
        self.stream.take(store, &fix)?;
        self.stream.touches.clear();
        Ok(())
    }

    fn write_back(&mut self, store: &mut dyn Leaves, changes: &mut ChangeSet) -> Result<(), Error> {
        let mut added = false;
        for change in changes.accounts.iter_mut() {
            if change.value.is_some() {
                if let Some(pending) = self.stream.accounts.get(&change.key) {
                    change.value = pending.result;
                }
            }
        }
        let mut extra: Vec<AccountChange> = Vec::new();
        for (key, pending) in self.stream.accounts.iter() {
            if pending.mode == MODE_INHERIT && pending.changed {
                if let Some(value) = pending.result {
                    let before = match store.account_hashed(key) {
                        Ok(value) => value,
                        Err(error) => return Err(Error::Store(error)),
                    };
                    if before != Some(value) {
                        extra.push(AccountChange { key: *key, address: pending.address, plain: pending.plain, value: Some(value) });
                        added = true;
                    }
                }
            }
        }
        if added {
            changes.accounts.extend(extra);
            changes.accounts.sort_by(|left, right| left.key.cmp(&right.key));
        }
        Ok(())
    }

    pub fn abandon(&mut self, store: &mut dyn Leaves) -> Result<[u8; 32], Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        if !self.stream.open {
            return Ok(self.root);
        }
        self.poisoned = true;
        let mut empty = ChangeSet::new();
        let root = self.finish_stream(store, &mut empty)?;
        self.root = root;
        self.poisoned = false;
        Ok(root)
    }
}
