use std::sync::Arc;

use evm::Address;
use evm::B256;
use keyed::lawful::HashMap;
use u256::U256;

use crate::heap::bin_of;
use crate::heap::Bins;
use crate::heap::Heap;
use crate::law::Law;
use crate::order::bumped;
use crate::order::funded;
use crate::order::tip_bound;
use crate::order::tips_first;
use crate::order::worse_of;
use crate::refusal::Refusal;
use crate::vetted::lawful;
use crate::vetted::Vetted;

pub const WINDOW: u64 = 64;
const PLAIN_BUMP: u32 = 110;
const BLOB_BUMP: u32 = 200;
const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    Empty,
    Delegated,
    Contract,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub code: Code,
}

pub trait Accounts {
    fn account(&mut self, address: &Address) -> Option<Account>;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub count: usize,
    pub bytes: usize,
    pub blob_count: usize,
    pub blob_bytes: usize,
    pub least_tip: u128,
    pub lifetime: u64,
    pub keeps_ready: bool,
    pub by_arrival: bool,
}

impl Limits {
    pub fn usual() -> Limits {
        Limits { count: 65_536, bytes: 268_435_456, blob_count: 4_096, blob_bytes: 1_073_741_824, least_tip: 1_000_000, lifetime: 10_800, keeps_ready: true, by_arrival: false }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    Included,
    Replaced,
    Evicted,
    Stale,
    Unlawful,
    Gapped,
    Old,
    Invalid,
}

pub const CAUSES: usize = 8;

impl Cause {
    pub fn ordinal(self) -> usize {
        match self {
            Cause::Included => 0,
            Cause::Replaced => 1,
            Cause::Evicted => 2,
            Cause::Stale => 3,
            Cause::Unlawful => 4,
            Cause::Gapped => 5,
            Cause::Old => 6,
            Cause::Invalid => 7,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Cause::Included => "included",
            Cause::Replaced => "replaced",
            Cause::Evicted => "evicted",
            Cause::Stale => "stale",
            Cause::Unlawful => "unlawful",
            Cause::Gapped => "gapped",
            Cause::Old => "old",
            Cause::Invalid => "invalid",
        }
    }
}

pub struct Departed {
    pub tx: Arc<Vetted>,
    pub cause: Cause,
}

#[derive(Clone)]
pub struct Seen {
    pub tx: Arc<Vetted>,
    pub local: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pick {
    pub sender: u32,
    pub entry: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Counts {
    pub pending: usize,
    pub queued: usize,
    pub senders: usize,
    pub moved: u64,
}

#[derive(Clone, Copy)]
struct Link {
    nonce: u64,
    tip: u128,
    fee: u128,
    cost: U256,
    seq: u64,
    id: u32,
    gas: u32,
    size: u32,
}

struct Entry {
    tx: Option<Arc<Vetted>>,
    sender: u32,
    nonce: u64,
    born: u64,
    older: u32,
    newer: u32,
    local: bool,
}

struct Sender {
    address: Address,
    account: Account,
    held: Vec<Link>,
    spent: U256,
    ready: u32,
    gapless: u32,
    taken: u32,
    blob_at: u32,
    away: bool,
    kept: bool,
    blob: bool,
    dirty: bool,
    live: bool,
}

#[derive(Clone, Copy, Default)]
struct Side {
    count: usize,
    bytes: usize,
}

pub struct Line {
    pub sender: Address,
    pub account: Account,
    pub txs: Vec<Arc<Vetted>>,
}

pub struct Pool {
    law: Law,
    limits: Limits,
    height: u64,
    now: u64,
    clock: u64,
    entries: Vec<Entry>,
    spare_entries: Vec<u32>,
    senders: Vec<Sender>,
    spare_senders: Vec<u32>,
    places: HashMap<B256, u32>,
    named: HashMap<Address, u32>,
    authorities: HashMap<Address, u32>,
    sides: [Side; 2],
    tips: Bins,
    caps: Bins,
    least_tips: Heap,
    least_caps: Heap,
    blobbers: Vec<u32>,
    oldest: u32,
    newest: u32,
    log: Vec<(u32, bool)>,
    dirty: Vec<u32>,
    kept: Vec<u32>,
    deferred: Vec<u32>,
    shifted: Vec<(Address, Account)>,
    departed: Vec<Departed>,
    left: [u64; CAUSES],
    quiet: bool,
    pending: usize,
    moved: u64,
}

fn replaces(old: &Vetted, new: &Vetted) -> bool {
    let percent = if old.is_blob() { BLOB_BUMP } else { PLAIN_BUMP };
    bumped(old.fee, new.fee, percent) && bumped(old.tip, new.tip, percent) && (!old.is_blob() || bumped(old.blob_fee, new.blob_fee, percent))
}

fn spot(held: &[Link], nonce: u64) -> Result<usize, usize> {
    let mut low = 0;
    let mut high = held.len();
    while low < high {
        let middle = low + (high - low) / 2;
        let Some(link) = held.get(middle) else { break };
        if link.nonce < nonce {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    if held.get(low).is_some_and(|link| link.nonce == nonce) { Ok(low) } else { Err(low) }
}

fn side_of(sides: &mut [Side; 2], blob: bool) -> &mut Side {
    if blob { &mut sides[1] } else { &mut sides[0] }
}

fn gapless(held: &[Link], nonce: u64) -> usize {
    let mut count = 0;
    while count < held.len() && held[count].nonce == nonce.wrapping_add(count as u64) {
        count += 1;
    }
    count
}

impl Pool {
    pub fn new(law: Law, limits: Limits) -> Pool {
        Pool {
            law,
            limits,
            height: 0,
            now: 0,
            clock: 0,
            entries: Vec::new(),
            spare_entries: Vec::new(),
            senders: Vec::new(),
            spare_senders: Vec::new(),
            places: HashMap::default(),
            named: HashMap::default(),
            authorities: HashMap::default(),
            sides: [Side::default(); 2],
            tips: Bins::new(),
            caps: Bins::new(),
            least_tips: Heap::new(),
            least_caps: Heap::new(),
            blobbers: Vec::new(),
            oldest: NONE,
            newest: NONE,
            log: Vec::new(),
            dirty: Vec::new(),
            kept: Vec::new(),
            deferred: Vec::new(),
            shifted: Vec::new(),
            departed: Vec::new(),
            left: [0u64; CAUSES],
            quiet: false,
            pending: 0,
            moved: 0,
        }
    }

    pub fn law(&self) -> &Law {
        &self.law
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn set_limits(&mut self, limits: Limits) {
        self.limits = Limits { by_arrival: self.limits.by_arrival, ..limits };
        self.shed();
    }

    pub fn holds(&self, hash: &B256) -> bool {
        self.places.contains_key(hash)
    }

    pub fn account(&self, sender: &Address) -> Option<Account> {
        let who = self.named.get(sender)?;
        Some(self.senders.get(*who as usize)?.account)
    }

    pub fn get(&self, hash: &B256) -> Option<Seen> {
        let entry = self.entries.get(*self.places.get(hash)? as usize)?;
        entry.tx.as_ref().map(|tx| Seen { tx: tx.clone(), local: entry.local })
    }

    pub fn is_ready(&self, hash: &B256) -> bool {
        let Some(id) = self.places.get(hash) else { return false };
        let Some(entry) = self.entries.get(*id as usize) else { return false };
        let Some(sender) = self.senders.get(entry.sender as usize) else { return false };
        spot(sender.held.as_slice(), entry.nonce).is_ok_and(|at| at < sender.ready as usize)
    }

    pub fn senders(&self) -> Vec<Address> {
        self.named.keys().copied().collect()
    }

    pub fn next_nonce(&self, sender: &Address) -> Option<u64> {
        let who = self.named.get(sender)?;
        let sender = self.senders.get(*who as usize)?;
        Some(sender.account.nonce.saturating_add(sender.gapless as u64))
    }

    pub fn take_departed(&mut self) -> Vec<Departed> {
        std::mem::take(&mut self.departed)
    }

    pub fn departed(&self) -> usize {
        self.departed.len()
    }

    pub fn left(&self) -> &[u64; CAUSES] {
        &self.left
    }

    pub fn set_quiet(&mut self, quiet: bool) {
        self.quiet = quiet;
        if quiet {
            self.departed = Vec::new();
        }
    }

    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn size(&self) -> (usize, usize, usize, usize) {
        (self.sides[0].count, self.sides[0].bytes, self.sides[1].count, self.sides[1].bytes)
    }

    pub fn len(&self) -> usize {
        self.sides[0].count.wrapping_add(self.sides[1].count)
    }

    pub fn counts(&self) -> Counts {
        Counts { pending: self.pending, queued: self.len().saturating_sub(self.pending), senders: self.named.len(), moved: self.moved }
    }

    pub fn tx(&self, entry: u32) -> Option<&Arc<Vetted>> {
        self.entries.get(entry as usize)?.tx.as_ref()
    }

    pub fn sender_of(&self, address: &Address) -> Option<u32> {
        self.named.get(address).copied()
    }

    pub fn address_of(&self, sender: u32) -> Option<Address> {
        Some(self.senders.get(sender as usize)?.address)
    }

    fn count(&mut self, tx: &Vetted, id: u32) {
        let side = side_of(&mut self.sides, tx.is_blob());
        side.count = side.count.wrapping_add(1);
        side.bytes = side.bytes.wrapping_add(tx.bytes());
        self.places.insert(tx.hash, id);
        for authority in tx.authorities.iter() {
            let held = self.authorities.entry(*authority).or_insert(0);
            *held = held.wrapping_add(1);
        }
    }

    fn forget(&mut self, id: u32, cause: Cause) {
        let Some(entry) = self.entries.get(id as usize) else { return };
        let (older, newer) = (entry.older, entry.newer);
        if older == NONE {
            self.oldest = newer;
        } else if let Some(entry) = self.entries.get_mut(older as usize) {
            entry.newer = newer;
        }
        if newer == NONE {
            self.newest = older;
        } else if let Some(entry) = self.entries.get_mut(newer as usize) {
            entry.older = older;
        }
        let Some(entry) = self.entries.get_mut(id as usize) else { return };
        let Some(tx) = entry.tx.take() else { return };
        self.spare_entries.push(id);
        let side = side_of(&mut self.sides, tx.is_blob());
        side.count = side.count.wrapping_sub(1);
        side.bytes = side.bytes.wrapping_sub(tx.bytes());
        self.places.remove(&tx.hash);
        for authority in tx.authorities.iter() {
            let left = self.authorities.get(authority).copied().unwrap_or(0);
            if left <= 1 {
                self.authorities.remove(authority);
            } else {
                self.authorities.insert(*authority, left - 1);
            }
        }
        if let Some(count) = self.left.get_mut(cause.ordinal()) {
            *count = count.wrapping_add(1);
        }
        if !self.quiet {
            self.departed.push(Departed { tx, cause });
        }
    }

    fn enter(&mut self, tx: Arc<Vetted>, sender: u32, local: bool) -> u32 {
        let entry = Entry { nonce: tx.nonce, tx: Some(tx), sender, born: self.now, older: self.newest, newer: NONE, local };
        let reused = self.spare_entries.pop();
        let place = match reused {
            Some(id) => self.entries.get_mut(id as usize),
            None => None,
        };
        let id = match place {
            Some(place) => {
                *place = entry;
                reused.unwrap_or(NONE)
            }
            None => {
                self.entries.push(entry);
                (self.entries.len() as u32).wrapping_sub(1)
            }
        };
        if self.newest == NONE {
            self.oldest = id;
        } else if let Some(entry) = self.entries.get_mut(self.newest as usize) {
            entry.newer = id;
        }
        self.newest = id;
        id
    }

    fn held_by(&self, address: &Address) -> usize {
        match self.named.get(address) {
            Some(who) => self.senders.get(*who as usize).map_or(0, |sender| sender.held.len()),
            None => 0,
        }
    }

    fn over(&self, blob: bool) -> bool {
        let side = if blob { &self.sides[1] } else { &self.sides[0] };
        let (count, bytes) = if blob { (self.limits.blob_count, self.limits.blob_bytes) } else { (self.limits.count, self.limits.bytes) };
        side.count > count || side.bytes > bytes
    }

    fn touch(&mut self, who: u32) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        if !sender.dirty {
            sender.dirty = true;
            self.dirty.push(who);
        }
    }

    fn flush(&mut self) {
        while let Some(who) = self.dirty.pop() {
            if let Some(sender) = self.senders.get_mut(who as usize) {
                sender.dirty = false;
            }
            self.settle(who);
        }
    }

    fn settle(&mut self, who: u32) {
        let base = self.law.base_fee;
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        let last = match sender.held.last() {
            Some(link) => link.seq,
            None => {
                self.pending = self.pending.wrapping_sub(sender.ready as usize);
                let (address, blob_at, account) = (sender.address, sender.blob_at, sender.account);
                *sender = Sender { address, account, held: Vec::new(), spent: U256::ZERO, ready: 0, gapless: 0, taken: 0, blob_at: NONE, away: false, kept: false, blob: false, dirty: false, live: false };
                self.named.remove(&address);
                self.tips.remove(who);
                self.caps.remove(who);
                self.least_tips.remove(who);
                self.least_caps.remove(who);
                self.unlist(blob_at);
                self.spare_senders.push(who);
                return;
            }
        };
        let nonce = sender.account.nonce;
        let balance = sender.account.balance;
        let mut ready: usize = 0;
        let mut sum = U256::ZERO;
        let mut least_tip = u128::MAX;
        let mut least_cap = u128::MAX;
        let run = gapless(sender.held.as_slice(), nonce);
        for (at, link) in sender.held.iter().enumerate() {
            least_tip = least_tip.min(link.tip);
            least_cap = least_cap.min(link.fee);
            if at == ready && at < run {
                if let Some(next) = funded(sum, link.cost, balance) {
                    sum = next;
                    ready = ready.wrapping_add(1);
                }
            }
        }
        self.pending = self.pending.wrapping_add(ready).wrapping_sub(sender.ready as usize);
        sender.ready = ready as u32;
        sender.gapless = run as u32;
        if sender.taken > sender.ready {
            sender.taken = sender.ready;
        }
        let loose = ready < sender.held.len();
        let (blob, blob_at) = (sender.blob, sender.blob_at);
        if blob {
            self.least_tips.remove(who);
            self.least_caps.remove(who);
            if blob_at == NONE {
                sender.blob_at = self.blobbers.len() as u32;
                self.blobbers.push(who);
            }
        } else {
            sender.blob_at = NONE;
            self.unlist(blob_at);
            self.least_tips.set(who, !(if loose { 0 } else { least_tip.saturating_add(1) }), !last);
            self.least_caps.set(who, !(if loose { 0 } else { least_cap.saturating_add(1) }), !last);
        }
        self.offer(who, base);
    }

    fn unlist(&mut self, blob_at: u32) {
        if blob_at == NONE {
            return;
        }
        let Some(moved) = self.blobbers.pop() else { return };
        if let Some(place) = self.blobbers.get_mut(blob_at as usize) {
            *place = moved;
            if let Some(sender) = self.senders.get_mut(moved as usize) {
                sender.blob_at = blob_at;
            }
        }
    }

    fn offer(&mut self, who: u32, base: u128) {
        let Some(sender) = self.senders.get(who as usize) else { return };
        let head = if sender.away || sender.kept || sender.taken >= sender.ready { None } else { sender.held.get(sender.taken as usize).copied() };
        let Some(link) = head else {
            self.tips.remove(who);
            self.caps.remove(who);
            return;
        };
        if self.tips.find(who).is_some_and(|slot| slot.seq == link.seq) || self.caps.find(who).is_some_and(|slot| slot.seq == link.seq) {
            return;
        }
        self.tips.remove(who);
        self.caps.remove(who);
        if self.limits.by_arrival {
            self.tips.put(who, 0, link.seq, link.gas, link.size);
        } else if tip_bound(link.tip, link.fee, base) {
            self.tips.put(who, link.tip, link.seq, link.gas, link.size);
        } else {
            self.caps.put(who, link.fee, link.seq, link.gas, link.size);
        }
    }

    fn head(&self, who: u32) -> Option<Link> {
        let sender = self.senders.get(who as usize)?;
        sender.held.get(sender.taken as usize).copied()
    }

    fn pays_blobs(&self, who: u32, entry: u32) -> bool {
        let blob = self.senders.get(who as usize).is_some_and(|sender| sender.blob);
        !blob || self.tx(entry).is_some_and(|tx| tx.blob_fee >= self.law.blob_fee)
    }

    pub fn best(&mut self) -> Option<Pick> {
        self.best_within(u64::MAX, u32::MAX)
    }

    pub fn best_within(&mut self, gas: u64, size: u32) -> Option<Pick> {
        let base = self.law.base_fee;
        let gas = gas.min(u32::MAX as u64) as u32;
        loop {
            let senders = &self.senders;
            let fits = |who: u32| {
                let Some(sender) = senders.get(who as usize) else { return false };
                let Some(link) = sender.held.get(sender.taken as usize) else { return false };
                link.gas <= gas && link.size <= size
            };
            let tip = self.tips.top_fit(gas, size, fits);
            if self.limits.by_arrival {
                let slot = tip?;
                let Some(link) = self.head(slot.who) else {
                    self.tips.remove(slot.who);
                    continue;
                };
                if link.fee < base || !self.pays_blobs(slot.who, link.id) {
                    self.pass(slot.who);
                    continue;
                }
                return Some(Pick { sender: slot.who, entry: link.id });
            }
            let cap = self.caps.top_fit(gas, size, fits).filter(|slot| slot.key >= base);
            let from_tips = match (tip, cap) {
                (None, None) => return None,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(tip), Some(cap)) => tips_first(tip.key, tip.seq, cap.key, cap.seq, base),
            };
            let slot = if from_tips { tip? } else { cap? };
            let Some(link) = self.head(slot.who) else {
                self.tips.remove(slot.who);
                self.caps.remove(slot.who);
                continue;
            };
            let bound_by_tip = tip_bound(link.tip, link.fee, base);
            if bound_by_tip != from_tips {
                self.moved = self.moved.wrapping_add(1);
                if from_tips {
                    self.tips.remove(slot.who);
                    self.caps.put(slot.who, link.fee, link.seq, link.gas, link.size);
                } else {
                    self.caps.remove(slot.who);
                    self.tips.put(slot.who, link.tip, link.seq, link.gas, link.size);
                }
                continue;
            }
            if !self.pays_blobs(slot.who, link.id) {
                self.pass(slot.who);
                continue;
            }
            return Some(Pick { sender: slot.who, entry: link.id });
        }
    }

    pub fn take(&mut self, who: u32) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        if sender.taken >= sender.ready {
            return;
        }
        sender.taken = sender.taken.wrapping_add(1);
        self.log.push((who, false));
        self.offer(who, self.law.base_fee);
    }

    pub fn pass(&mut self, who: u32) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        if sender.away || !sender.live {
            return;
        }
        sender.away = true;
        self.log.push((who, true));
        self.tips.remove(who);
        self.caps.remove(who);
    }

    pub fn recall(&mut self, who: u32) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        if sender.away {
            sender.away = false;
            self.offer(who, self.law.base_fee);
        }
    }

    pub fn mark(&self) -> usize {
        self.log.len()
    }

    pub fn rewind_to(&mut self, mark: usize) {
        while self.log.len() > mark {
            let Some((who, passed)) = self.log.pop() else { break };
            if let Some(sender) = self.senders.get_mut(who as usize) {
                if passed {
                    sender.away = false;
                } else {
                    sender.taken = sender.taken.saturating_sub(1);
                }
            }
            self.offer(who, self.law.base_fee);
        }
    }

    pub fn rewind(&mut self) {
        while let Some((who, _)) = self.log.pop() {
            let Some(sender) = self.senders.get_mut(who as usize) else { continue };
            if sender.taken != 0 || sender.away {
                sender.taken = 0;
                sender.away = false;
                self.offer(who, self.law.base_fee);
            }
        }
        self.deferred.clear();
        if self.shifted.is_empty() {
            return;
        }
        while let Some((address, account)) = self.shifted.pop() {
            if let Some(who) = self.named.get(&address).copied() {
                self.refresh(who, account);
                self.mend(who);
            }
        }
        self.flush();
    }

    pub fn defer(&mut self, who: u32) {
        if self.senders.get(who as usize).is_some_and(|sender| sender.live && !sender.away) {
            self.pass(who);
            self.deferred.push(who);
        }
    }

    pub fn began(&self, who: u32) -> bool {
        self.senders.get(who as usize).is_some_and(|sender| sender.taken > 0)
    }

    pub fn deferred(&self) -> usize {
        self.deferred.len()
    }

    pub fn resume(&mut self) -> usize {
        let deferred = std::mem::take(&mut self.deferred);
        for who in deferred.iter() {
            self.recall(*who);
        }
        deferred.len()
    }

    pub fn shift(&mut self, address: &Address, account: Account) {
        let Some(who) = self.named.get(address).copied() else { return };
        let Some(sender) = self.senders.get(who as usize) else { return };
        self.shifted.push((*address, sender.account));
        self.refresh(who, account);
        self.mend(who);
        self.flush();
    }

    pub fn set_base_fee(&mut self, base_fee: u128) {
        self.law.base_fee = base_fee;
    }

    pub fn set_order(&mut self, by_arrival: bool) {
        if self.limits.by_arrival == by_arrival {
            return;
        }
        self.limits.by_arrival = by_arrival;
        for who in 0..self.senders.len() as u32 {
            self.tips.remove(who);
            self.caps.remove(who);
            if self.senders.get(who as usize).is_some_and(|sender| sender.live) {
                self.offer(who, self.law.base_fee);
            }
        }
    }

    pub fn taken(&self) -> usize {
        self.log.len()
    }

    pub fn keep_out(&mut self, who: u32) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        if sender.kept || !sender.live {
            return;
        }
        sender.kept = true;
        self.kept.push(who);
        self.tips.remove(who);
        self.caps.remove(who);
    }

    pub fn let_in(&mut self) -> usize {
        let kept = std::mem::take(&mut self.kept);
        for who in kept.iter() {
            let Some(sender) = self.senders.get_mut(*who as usize) else { continue };
            if sender.kept {
                sender.kept = false;
                self.offer(*who, self.law.base_fee);
            }
        }
        kept.len()
    }

    pub fn insert(&mut self, tx: Arc<Vetted>, account: Option<Account>, local: bool) -> Result<Option<Arc<Vetted>>, Refusal> {
        let reserve = tx.cost;
        self.admit(tx, reserve, account, local)
    }

    pub fn admit(&mut self, tx: Arc<Vetted>, reserve: U256, account: Option<Account>, local: bool) -> Result<Option<Arc<Vetted>>, Refusal> {
        let hash = tx.hash;
        let blob = tx.is_blob();
        if tx.tip < self.limits.least_tip {
            return Err(Refusal::TipTooLow);
        }
        let old = self.place(tx, reserve, account, local)?;
        self.flush();
        if self.over(blob) {
            self.shed();
            if !self.holds(&hash) {
                return Err(Refusal::PoolFull);
            }
        }
        Ok(old)
    }

    fn place(&mut self, tx: Arc<Vetted>, reserve: U256, account: Option<Account>, local: bool) -> Result<Option<Arc<Vetted>>, Refusal> {
        if self.holds(&tx.hash) {
            return Err(Refusal::Known);
        }
        let blob = tx.is_blob();
        let known = match self.named.get(&tx.sender).copied() {
            Some(who) => self.senders.get(who as usize).map(|sender| (who, sender)),
            None => None,
        };
        let account = match known {
            Some((_, sender)) => sender.account,
            None => account.ok_or(Refusal::StateMissing)?,
        };
        if account.code == Code::Contract {
            return Err(Refusal::SenderHasCode);
        }
        if tx.nonce < account.nonce {
            return Err(Refusal::NonceTooLow);
        }
        let ahead = tx.nonce - account.nonce;
        if ahead >= WINDOW {
            return Err(Refusal::NonceTooHigh);
        }
        let named = self.authorities.contains_key(&tx.sender);
        let empty: Vec<Link> = Vec::new();
        let (held, spent, other_kind) = match known {
            Some((_, sender)) => (&sender.held, sender.spent, !sender.held.is_empty() && sender.blob != blob),
            None => (&empty, U256::ZERO, false),
        };
        if other_kind {
            return Err(Refusal::OtherKind);
        }
        let at = spot(held.as_slice(), tx.nonce);
        let old = match at {
            Ok(at) => held.get(at).copied(),
            Err(_) => None,
        };
        if old.is_none() {
            if (account.code == Code::Delegated || named) && !(held.is_empty() && tx.nonce == account.nonce) {
                return Err(Refusal::InFlight);
            }
            if blob && ahead != gapless(held.as_slice(), account.nonce) as u64 {
                return Err(Refusal::NonceGap);
            }
        }
        let after = held.len().wrapping_add(old.is_none() as usize);
        if tx.authorities.iter().any(|authority| if *authority == tx.sender { after > 1 } else { self.held_by(authority) > 1 }) {
            return Err(Refusal::AuthorityInFlight);
        }
        if old.is_some_and(|old| self.tx(old.id).is_some_and(|held| !replaces(held, &tx))) {
            return Err(Refusal::ReplacementTooCheap);
        }
        let others = spent.sub(old.map_or(U256::ZERO, |old| old.cost));
        let (cost, over) = others.overflowing_add(reserve);
        if over || account.balance.lt(cost) {
            return Err(Refusal::Funds);
        }
        let who = match known {
            Some((who, _)) => who,
            None => {
                let sender = Sender { address: tx.sender, account, held: Vec::new(), spent: U256::ZERO, ready: 0, gapless: 0, taken: 0, blob_at: NONE, away: false, kept: false, blob, dirty: false, live: true };
                let reused = self.spare_senders.pop();
                let place = match reused {
                    Some(who) => self.senders.get_mut(who as usize),
                    None => None,
                };
                let who = match place {
                    Some(place) => {
                        *place = sender;
                        reused.unwrap_or(NONE)
                    }
                    None => {
                        self.senders.push(sender);
                        (self.senders.len() as u32).wrapping_sub(1)
                    }
                };
                self.named.insert(tx.sender, who);
                who
            }
        };
        self.clock = self.clock.wrapping_add(1);
        let id = self.enter(tx.clone(), who, local);
        let link = Link { nonce: tx.nonce, tip: tx.tip, fee: tx.fee, cost: reserve, seq: self.clock, id, gas: tx.gas_limit.min(u32::MAX as u64) as u32, size: tx.size };
        let Some(sender) = self.senders.get_mut(who as usize) else { return Err(Refusal::StateMissing) };
        sender.spent = cost;
        sender.blob = blob;
        let gone = match at {
            Ok(at) => sender.held.get_mut(at).map(|held| std::mem::replace(held, link)),
            Err(at) => {
                sender.held.insert(at.min(sender.held.len()), link);
                None
            }
        };
        let old = match gone {
            Some(gone) => self.tx(gone.id).cloned(),
            None => None,
        };
        if let Some(gone) = gone {
            self.forget(gone.id, Cause::Replaced);
        }
        self.count(&tx, id);
        self.touch(who);
        Ok(old)
    }

    fn cut(&mut self, who: u32, at: usize, cause: Cause) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        if at >= sender.held.len() {
            return;
        }
        let link = sender.held.remove(at);
        sender.spent = sender.spent.sub(link.cost);
        self.forget(link.id, cause);
        self.touch(who);
    }

    fn found(&self, hash: &B256) -> Option<(u32, usize)> {
        let entry = self.entries.get(*self.places.get(hash)? as usize)?;
        let sender = self.senders.get(entry.sender as usize)?;
        match spot(sender.held.as_slice(), entry.nonce) {
            Ok(at) => Some((entry.sender, at)),
            Err(_) => None,
        }
    }

    pub fn remove(&mut self, hash: &B256, cause: Cause) -> bool {
        let Some((who, at)) = self.found(hash) else { return false };
        self.cut(who, at, cause);
        self.flush();
        true
    }

    pub fn reserve(&mut self, hash: &B256, reserve: U256) -> bool {
        let Some((who, at)) = self.found(hash) else { return false };
        let Some(sender) = self.senders.get_mut(who as usize) else { return false };
        let Some(link) = sender.held.get_mut(at) else { return false };
        let (spent, over) = sender.spent.sub(link.cost).overflowing_add(reserve);
        link.cost = reserve;
        sender.spent = if over { U256::MAX } else { spent };
        self.touch(who);
        self.flush();
        true
    }

    fn worst_blob(&self) -> Option<u32> {
        let mut worst: Option<(i128, u64, u32)> = None;
        for who in self.blobbers.iter() {
            let Some(sender) = self.senders.get(*who as usize) else { continue };
            let Some(newest) = sender.held.last() else { continue };
            let last = newest.seq;
            let mut worth = if (sender.ready as usize) < sender.held.len() { i128::MIN } else { i128::MAX };
            for link in sender.held.iter() {
                if let Some(tx) = self.tx(link.id) {
                    worth = worth.min(tx.worth(&self.law));
                }
            }
            if worst.is_none_or(|(least, newest, _)| worth < least || (worth == least && last > newest)) {
                worst = Some((worth, last, *who));
            }
        }
        worst.map(|(_, _, who)| who)
    }

    fn worst(&self) -> Option<u32> {
        let by_tip = self.least_tips.top()?;
        let by_cap = self.least_caps.top()?;
        if worse_of(!by_tip.key, !by_tip.seq, !by_cap.key, !by_cap.seq, self.law.base_fee) { Some(by_tip.who) } else { Some(by_cap.who) }
    }

    fn shed(&mut self) {
        for blob in [false, true] {
            while self.over(blob) {
                let Some(who) = (if blob { self.worst_blob() } else { self.worst() }) else { break };
                let Some(last) = self.senders.get(who as usize).and_then(|sender| sender.held.len().checked_sub(1)) else { break };
                self.cut(who, last, Cause::Evicted);
                self.flush();
            }
        }
    }

    fn refresh(&mut self, who: u32, account: Account) {
        let Some(sender) = self.senders.get_mut(who as usize) else { return };
        sender.account = account;
        self.touch(who);
        if account.code == Code::Contract {
            while self.senders.get(who as usize).is_some_and(|sender| !sender.held.is_empty()) {
                self.cut(who, 0, Cause::Unlawful);
            }
            return;
        }
        while self.senders.get(who as usize).is_some_and(|sender| sender.held.first().is_some_and(|link| link.nonce < account.nonce)) {
            self.cut(who, 0, Cause::Stale);
        }
        while account.code == Code::Delegated {
            let Some(last) = self.senders.get(who as usize).and_then(|sender| sender.held.len().checked_sub(1)) else { break };
            if last == 0 {
                break;
            }
            self.cut(who, last, Cause::Unlawful);
        }
    }

    fn mend(&mut self, who: u32) {
        loop {
            let Some(sender) = self.senders.get(who as usize) else { return };
            let Some(last) = sender.held.len().checked_sub(1) else { return };
            if !sender.blob || gapless(sender.held.as_slice(), sender.account.nonce) == sender.held.len() {
                return;
            }
            self.cut(who, last, Cause::Gapped);
        }
    }

    pub fn follow(&mut self, law: Law, height: u64, included: &[B256], touched: &[(Address, Account)], returned: Vec<(Arc<Vetted>, Option<Account>)>) {
        self.advance(law, height, self.now, included, touched, returned);
    }

    pub fn advance(&mut self, law: Law, height: u64, now: u64, included: &[B256], touched: &[(Address, Account)], returned: Vec<(Arc<Vetted>, Option<Account>)>) {
        self.rewind();
        self.now = self.now.max(now);
        for hash in included.iter() {
            if let Some((who, at)) = self.found(hash) {
                self.cut(who, at, Cause::Included);
            }
        }
        let mut changed: Vec<u32> = Vec::with_capacity(touched.len());
        for (address, account) in touched.iter() {
            if let Some(who) = self.named.get(address).copied() {
                self.refresh(who, *account);
                changed.push(who);
            }
        }
        let other_rules = !self.law.same_rules(&law);
        self.law = law;
        self.height = height;
        if other_rules {
            self.apply_rules();
        }
        for (tx, account) in returned {
            let (reserve, sender) = (tx.cost, tx.sender);
            let _ = self.place(tx, reserve, account, false);
            if let Some(who) = self.named.get(&sender).copied() {
                changed.push(who);
            }
        }
        for who in changed.iter() {
            self.mend(*who);
        }
        if other_rules {
            for who in 0..self.senders.len() as u32 {
                self.mend(who);
            }
        }
        self.flush();
        self.expire();
        self.shed();
    }

    fn apply_rules(&mut self) {
        let mut lost: Vec<B256> = Vec::new();
        for entry in self.entries.iter() {
            if let Some(tx) = &entry.tx {
                if lawful(tx.raw.as_slice(), &tx.sender, tx.sidecar.as_deref(), &self.law).is_err() {
                    lost.push(tx.hash);
                }
            }
        }
        for hash in lost {
            if let Some((who, at)) = self.found(&hash) {
                self.cut(who, at, Cause::Unlawful);
            }
        }
    }

    fn expire(&mut self) {
        if self.limits.lifetime == 0 {
            return;
        }
        while self.oldest != NONE {
            let id = self.oldest;
            let Some(entry) = self.entries.get(id as usize) else { break };
            let (who, nonce, born, newer) = (entry.sender, entry.nonce, entry.born, entry.newer);
            if born.saturating_add(self.limits.lifetime) > self.now {
                break;
            }
            let Some(sender) = self.senders.get(who as usize) else { break };
            let Ok(at) = spot(sender.held.as_slice(), nonce) else { break };
            if self.limits.keeps_ready && at < sender.ready as usize {
                let (newest, now) = (self.newest, self.now);
                if newer != NONE {
                    self.oldest = newer;
                    if let Some(entry) = self.entries.get_mut(newer as usize) {
                        entry.older = NONE;
                    }
                    if let Some(entry) = self.entries.get_mut(newest as usize) {
                        entry.newer = id;
                    }
                    self.newest = id;
                }
                if let Some(entry) = self.entries.get_mut(id as usize) {
                    if newer != NONE {
                        entry.older = newest;
                        entry.newer = NONE;
                    }
                    entry.born = now;
                }
                continue;
            }
            self.cut(who, at, Cause::Old);
            self.flush();
        }
    }

    pub fn lines(&mut self, most_gas: u64, kept: &[(Address, usize)]) -> Vec<Line> {
        self.rewind();
        let mut lines: Vec<Line> = Vec::new();
        let mut spots: HashMap<u32, usize> = HashMap::default();
        let mut gas: u64 = 0;
        for (address, count) in kept.iter() {
            let Some(who) = self.named.get(address).copied() else { continue };
            for _ in 0..*count {
                let Some(entry) = self.next_of(who) else { break };
                gas = gas.saturating_add(self.line_up(&mut lines, &mut spots, Pick { sender: who, entry }));
            }
        }
        while gas < most_gas {
            let Some(pick) = self.best() else { break };
            gas = gas.saturating_add(self.line_up(&mut lines, &mut spots, pick));
        }
        self.rewind();
        lines
    }

    fn next_of(&self, who: u32) -> Option<u32> {
        let sender = self.senders.get(who as usize)?;
        if !sender.live || sender.away || sender.taken >= sender.ready {
            return None;
        }
        let link = self.head(who)?;
        (link.fee >= self.law.base_fee && self.pays_blobs(who, link.id)).then_some(link.id)
    }

    fn line_up(&mut self, lines: &mut Vec<Line>, spots: &mut HashMap<u32, usize>, pick: Pick) -> u64 {
        let (Some(tx), Some(sender)) = (self.tx(pick.entry).cloned(), self.senders.get(pick.sender as usize)) else {
            self.pass(pick.sender);
            return 0;
        };
        let gas = tx.gas_limit;
        let listed = match spots.get(&pick.sender) {
            Some(spot) => lines.get_mut(*spot),
            None => None,
        };
        match listed {
            Some(line) => line.txs.push(tx),
            None => {
                spots.insert(pick.sender, lines.len());
                lines.push(Line { sender: sender.address, account: sender.account, txs: vec![tx] });
            }
        }
        self.take(pick.sender);
        gas
    }

    pub fn each(&self, mut visit: impl FnMut(&Seen, bool)) {
        for sender in self.senders.iter() {
            for (at, link) in sender.held.iter().enumerate() {
                let Some(entry) = self.entries.get(link.id as usize) else { continue };
                if let Some(tx) = &entry.tx {
                    visit(&Seen { tx: tx.clone(), local: entry.local }, at < sender.ready as usize);
                }
            }
        }
    }

    pub fn of(&self, sender: &Address) -> Vec<(Seen, bool)> {
        let mut out: Vec<(Seen, bool)> = Vec::new();
        let Some(who) = self.named.get(sender) else { return out };
        let Some(sender) = self.senders.get(*who as usize) else { return out };
        for (at, link) in sender.held.iter().enumerate() {
            let Some(entry) = self.entries.get(link.id as usize) else { continue };
            if let Some(tx) = &entry.tx {
                out.push((Seen { tx: tx.clone(), local: entry.local }, at < sender.ready as usize));
            }
        }
        out
    }

    pub fn sound(&self) -> bool {
        let mut pending: usize = 0;
        let mut held: usize = 0;
        for (who, sender) in self.senders.iter().enumerate() {
            if sender.live != !sender.held.is_empty() || sender.dirty {
                return false;
            }
            if !sender.live {
                continue;
            }
            if self.named.get(&sender.address).copied() != Some(who as u32) || sender.taken > sender.ready || sender.ready > sender.gapless || sender.gapless as usize > sender.held.len() {
                return false;
            }
            pending = pending.wrapping_add(sender.ready as usize);
            held = held.wrapping_add(sender.held.len());
            let offered = !sender.away && !sender.kept && sender.taken < sender.ready;
            let places = self.tips.find(who as u32).is_some() as usize + self.caps.find(who as u32).is_some() as usize;
            if places != offered as usize {
                return false;
            }
            if offered {
                let Some(link) = sender.held.get(sender.taken as usize) else { return false };
                if self.tips.home(who as u32).or(self.caps.home(who as u32)) != Some(bin_of(link.gas, link.size)) {
                    return false;
                }
            }
            if sender.blob == self.least_tips.find(who as u32).is_some() || sender.blob == self.least_caps.find(who as u32).is_some() || sender.blob != (sender.blob_at != NONE) {
                return false;
            }
        }
        pending == self.pending && held == self.len() && held == self.places.len() && self.tips.sound() && self.caps.sound() && self.least_tips.sound() && self.least_caps.sound()
    }
}
