use std::sync::Arc;

use evm::Address;
use evm::B256;
use keyed::HashMap;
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
        if held[middle].nonce < nonce {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    if low < held.len() && held[low].nonce == nonce { Ok(low) } else { Err(low) }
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
        self.named.get(sender).map(|who| self.senders[*who as usize].account)
    }

    pub fn get(&self, hash: &B256) -> Option<Seen> {
        let entry = &self.entries[*self.places.get(hash)? as usize];
        entry.tx.as_ref().map(|tx| Seen { tx: tx.clone(), local: entry.local })
    }

    pub fn is_ready(&self, hash: &B256) -> bool {
        let Some(id) = self.places.get(hash) else { return false };
        let entry = &self.entries[*id as usize];
        let sender = &self.senders[entry.sender as usize];
        spot(sender.held.as_slice(), entry.nonce).is_ok_and(|at| at < sender.ready as usize)
    }

    pub fn senders(&self) -> Vec<Address> {
        self.named.keys().copied().collect()
    }

    pub fn next_nonce(&self, sender: &Address) -> Option<u64> {
        self.named.get(sender).map(|who| {
            let sender = &self.senders[*who as usize];
            sender.account.nonce + sender.gapless as u64
        })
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
        self.sides[0].count + self.sides[1].count
    }

    pub fn counts(&self) -> Counts {
        Counts { pending: self.pending, queued: self.len() - self.pending, senders: self.named.len(), moved: self.moved }
    }

    pub fn tx(&self, entry: u32) -> &Arc<Vetted> {
        match &self.entries[entry as usize].tx {
            Some(tx) => tx,
            None => panic!("a pick outlived its transaction"),
        }
    }

    pub fn sender_of(&self, address: &Address) -> Option<u32> {
        self.named.get(address).copied()
    }

    pub fn address_of(&self, sender: u32) -> Address {
        self.senders[sender as usize].address
    }

    fn count(&mut self, tx: &Vetted, id: u32) {
        let side = &mut self.sides[tx.is_blob() as usize];
        side.count += 1;
        side.bytes += tx.bytes();
        self.places.insert(tx.hash, id);
        for authority in tx.authorities.iter() {
            *self.authorities.entry(*authority).or_insert(0) += 1;
        }
    }

    fn forget(&mut self, id: u32, cause: Cause) {
        let (older, newer) = (self.entries[id as usize].older, self.entries[id as usize].newer);
        if older == NONE {
            self.oldest = newer;
        } else {
            self.entries[older as usize].newer = newer;
        }
        if newer == NONE {
            self.newest = older;
        } else {
            self.entries[newer as usize].older = older;
        }
        let Some(tx) = self.entries[id as usize].tx.take() else { return };
        self.spare_entries.push(id);
        let side = &mut self.sides[tx.is_blob() as usize];
        side.count -= 1;
        side.bytes -= tx.bytes();
        self.places.remove(&tx.hash);
        for authority in tx.authorities.iter() {
            let left = self.authorities.get(authority).copied().unwrap_or(0);
            if left <= 1 {
                self.authorities.remove(authority);
            } else {
                self.authorities.insert(*authority, left - 1);
            }
        }
        self.left[cause.ordinal()] += 1;
        if !self.quiet {
            self.departed.push(Departed { tx, cause });
        }
    }

    fn enter(&mut self, tx: Arc<Vetted>, sender: u32, local: bool) -> u32 {
        let entry = Entry { nonce: tx.nonce, tx: Some(tx), sender, born: self.now, older: self.newest, newer: NONE, local };
        let id = match self.spare_entries.pop() {
            Some(id) => {
                self.entries[id as usize] = entry;
                id
            }
            None => {
                self.entries.push(entry);
                self.entries.len() as u32 - 1
            }
        };
        if self.newest == NONE {
            self.oldest = id;
        } else {
            self.entries[self.newest as usize].newer = id;
        }
        self.newest = id;
        id
    }

    fn held_by(&self, address: &Address) -> usize {
        self.named.get(address).map_or(0, |who| self.senders[*who as usize].held.len())
    }

    fn over(&self, blob: bool) -> bool {
        let side = &self.sides[blob as usize];
        let (count, bytes) = if blob { (self.limits.blob_count, self.limits.blob_bytes) } else { (self.limits.count, self.limits.bytes) };
        side.count > count || side.bytes > bytes
    }

    fn touch(&mut self, who: u32) {
        let sender = &mut self.senders[who as usize];
        if !sender.dirty {
            sender.dirty = true;
            self.dirty.push(who);
        }
    }

    fn flush(&mut self) {
        while let Some(who) = self.dirty.pop() {
            self.senders[who as usize].dirty = false;
            self.settle(who);
        }
    }

    fn settle(&mut self, who: u32) {
        let base = self.law.base_fee;
        let sender = &mut self.senders[who as usize];
        if sender.held.is_empty() {
            self.pending -= sender.ready as usize;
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
                    ready += 1;
                }
            }
        }
        self.pending = self.pending + ready - sender.ready as usize;
        sender.ready = ready as u32;
        sender.gapless = run as u32;
        if sender.taken > sender.ready {
            sender.taken = sender.ready;
        }
        let last = sender.held[sender.held.len() - 1].seq;
        let loose = ready < sender.held.len();
        let (blob, blob_at) = (sender.blob, sender.blob_at);
        if blob {
            self.least_tips.remove(who);
            self.least_caps.remove(who);
            if blob_at == NONE {
                self.senders[who as usize].blob_at = self.blobbers.len() as u32;
                self.blobbers.push(who);
            }
        } else {
            self.unlist(blob_at);
            self.senders[who as usize].blob_at = NONE;
            self.least_tips.set(who, !(if loose { 0 } else { least_tip.saturating_add(1) }), !last);
            self.least_caps.set(who, !(if loose { 0 } else { least_cap.saturating_add(1) }), !last);
        }
        self.offer(who, base);
    }

    fn unlist(&mut self, blob_at: u32) {
        if blob_at == NONE {
            return;
        }
        let moved = self.blobbers[self.blobbers.len() - 1];
        self.blobbers[blob_at as usize] = moved;
        self.senders[moved as usize].blob_at = blob_at;
        let _ = self.blobbers.pop();
    }

    fn offer(&mut self, who: u32, base: u128) {
        let sender = &self.senders[who as usize];
        if sender.away || sender.kept || sender.taken >= sender.ready {
            self.tips.remove(who);
            self.caps.remove(who);
            return;
        }
        let link = sender.held[sender.taken as usize];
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

    fn head(&self, who: u32) -> Link {
        let sender = &self.senders[who as usize];
        sender.held[sender.taken as usize]
    }

    fn pays_blobs(&self, who: u32, entry: u32) -> bool {
        !self.senders[who as usize].blob || self.entries[entry as usize].tx.as_ref().is_some_and(|tx| tx.blob_fee >= self.law.blob_fee)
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
                let sender = &senders[who as usize];
                let link = sender.held[sender.taken as usize];
                link.gas <= gas && link.size <= size
            };
            let tip = self.tips.top_fit(gas, size, fits);
            if self.limits.by_arrival {
                let slot = tip?;
                let link = self.head(slot.who);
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
            let link = self.head(slot.who);
            let bound_by_tip = tip_bound(link.tip, link.fee, base);
            if bound_by_tip != from_tips {
                self.moved += 1;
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
        let sender = &mut self.senders[who as usize];
        if sender.taken >= sender.ready {
            return;
        }
        sender.taken += 1;
        self.log.push((who, false));
        self.offer(who, self.law.base_fee);
    }

    pub fn pass(&mut self, who: u32) {
        let sender = &mut self.senders[who as usize];
        if sender.away || !sender.live {
            return;
        }
        sender.away = true;
        self.log.push((who, true));
        self.tips.remove(who);
        self.caps.remove(who);
    }

    pub fn recall(&mut self, who: u32) {
        if (who as usize) < self.senders.len() && self.senders[who as usize].away {
            self.senders[who as usize].away = false;
            self.offer(who, self.law.base_fee);
        }
    }

    pub fn mark(&self) -> usize {
        self.log.len()
    }

    pub fn rewind_to(&mut self, mark: usize) {
        while self.log.len() > mark {
            let Some((who, passed)) = self.log.pop() else { break };
            let sender = &mut self.senders[who as usize];
            if passed {
                sender.away = false;
            } else if sender.taken > 0 {
                sender.taken -= 1;
            }
            self.offer(who, self.law.base_fee);
        }
    }

    pub fn rewind(&mut self) {
        while let Some((who, _)) = self.log.pop() {
            let sender = &mut self.senders[who as usize];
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
        if self.senders[who as usize].live && !self.senders[who as usize].away {
            self.pass(who);
            self.deferred.push(who);
        }
    }

    pub fn began(&self, who: u32) -> bool {
        self.senders[who as usize].taken > 0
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
        self.shifted.push((*address, self.senders[who as usize].account));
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
            if self.senders[who as usize].live {
                self.offer(who, self.law.base_fee);
            }
        }
    }

    pub fn taken(&self) -> usize {
        self.log.len()
    }

    pub fn keep_out(&mut self, who: u32) {
        let sender = &mut self.senders[who as usize];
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
            if self.senders[*who as usize].kept {
                self.senders[*who as usize].kept = false;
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
        let known = self.named.get(&tx.sender).copied();
        let account = match known {
            Some(who) => self.senders[who as usize].account,
            None => account.ok_or(Refusal::StateMissing)?,
        };
        if account.code == Code::Contract {
            return Err(Refusal::SenderHasCode);
        }
        if tx.nonce < account.nonce {
            return Err(Refusal::NonceTooLow);
        }
        if tx.nonce - account.nonce >= WINDOW {
            return Err(Refusal::NonceTooHigh);
        }
        let named = self.authorities.contains_key(&tx.sender);
        let empty: Vec<Link> = Vec::new();
        let (held, spent, other_kind) = match known {
            Some(who) => {
                let sender = &self.senders[who as usize];
                (&sender.held, sender.spent, !sender.held.is_empty() && sender.blob != blob)
            }
            None => (&empty, U256::ZERO, false),
        };
        if other_kind {
            return Err(Refusal::OtherKind);
        }
        let at = spot(held.as_slice(), tx.nonce);
        let old = at.ok().map(|at| held[at]);
        if old.is_none() {
            if (account.code == Code::Delegated || named) && !(held.is_empty() && tx.nonce == account.nonce) {
                return Err(Refusal::InFlight);
            }
            if blob && tx.nonce != account.nonce + gapless(held.as_slice(), account.nonce) as u64 {
                return Err(Refusal::NonceGap);
            }
        }
        let after = held.len() + old.is_none() as usize;
        if tx.authorities.iter().any(|authority| if *authority == tx.sender { after > 1 } else { self.held_by(authority) > 1 }) {
            return Err(Refusal::AuthorityInFlight);
        }
        if old.is_some_and(|old| !replaces(self.tx(old.id), &tx)) {
            return Err(Refusal::ReplacementTooCheap);
        }
        let others = spent.sub(old.map_or(U256::ZERO, |old| old.cost));
        let (cost, over) = others.overflowing_add(reserve);
        if over || account.balance.lt(cost) {
            return Err(Refusal::Funds);
        }
        let who = match known {
            Some(who) => who,
            None => {
                let sender = Sender { address: tx.sender, account, held: Vec::new(), spent: U256::ZERO, ready: 0, gapless: 0, taken: 0, blob_at: NONE, away: false, kept: false, blob, dirty: false, live: true };
                let who = match self.spare_senders.pop() {
                    Some(who) => {
                        self.senders[who as usize] = sender;
                        who
                    }
                    None => {
                        self.senders.push(sender);
                        self.senders.len() as u32 - 1
                    }
                };
                self.named.insert(tx.sender, who);
                who
            }
        };
        self.clock += 1;
        let id = self.enter(tx.clone(), who, local);
        let link = Link { nonce: tx.nonce, tip: tx.tip, fee: tx.fee, cost: reserve, seq: self.clock, id, gas: tx.gas_limit.min(u32::MAX as u64) as u32, size: tx.size };
        let sender = &mut self.senders[who as usize];
        sender.spent = cost;
        sender.blob = blob;
        let gone = match at {
            Ok(at) => Some(std::mem::replace(&mut sender.held[at], link)),
            Err(at) => {
                sender.held.insert(at, link);
                None
            }
        };
        let old = gone.map(|gone| self.tx(gone.id).clone());
        if let Some(gone) = gone {
            self.forget(gone.id, Cause::Replaced);
        }
        self.count(&tx, id);
        self.touch(who);
        Ok(old)
    }

    fn cut(&mut self, who: u32, at: usize, cause: Cause) {
        let sender = &mut self.senders[who as usize];
        let link = sender.held.remove(at);
        sender.spent = sender.spent.sub(link.cost);
        self.forget(link.id, cause);
        self.touch(who);
    }

    pub fn remove(&mut self, hash: &B256, cause: Cause) -> bool {
        let Some(id) = self.places.get(hash).copied() else { return false };
        let (who, nonce) = (self.entries[id as usize].sender, self.entries[id as usize].nonce);
        let Ok(at) = spot(self.senders[who as usize].held.as_slice(), nonce) else { return false };
        self.cut(who, at, cause);
        self.flush();
        true
    }

    pub fn reserve(&mut self, hash: &B256, reserve: U256) -> bool {
        let Some(id) = self.places.get(hash).copied() else { return false };
        let (who, nonce) = (self.entries[id as usize].sender, self.entries[id as usize].nonce);
        let sender = &mut self.senders[who as usize];
        let Ok(at) = spot(sender.held.as_slice(), nonce) else { return false };
        let (spent, over) = sender.spent.sub(sender.held[at].cost).overflowing_add(reserve);
        sender.spent = if over { U256::MAX } else { spent };
        sender.held[at].cost = reserve;
        self.touch(who);
        self.flush();
        true
    }

    fn worst_blob(&self) -> Option<u32> {
        let mut worst: Option<(i128, u64, u32)> = None;
        for who in self.blobbers.iter() {
            let sender = &self.senders[*who as usize];
            let last = sender.held[sender.held.len() - 1].seq;
            let mut worth = if (sender.ready as usize) < sender.held.len() { i128::MIN } else { i128::MAX };
            for link in sender.held.iter() {
                worth = worth.min(self.tx(link.id).worth(&self.law));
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
                let last = self.senders[who as usize].held.len() - 1;
                self.cut(who, last, Cause::Evicted);
                self.flush();
            }
        }
    }

    fn refresh(&mut self, who: u32, account: Account) {
        self.senders[who as usize].account = account;
        self.touch(who);
        if account.code == Code::Contract {
            while !self.senders[who as usize].held.is_empty() {
                self.cut(who, 0, Cause::Unlawful);
            }
            return;
        }
        while self.senders[who as usize].held.first().is_some_and(|link| link.nonce < account.nonce) {
            self.cut(who, 0, Cause::Stale);
        }
        while account.code == Code::Delegated && self.senders[who as usize].held.len() > 1 {
            let last = self.senders[who as usize].held.len() - 1;
            self.cut(who, last, Cause::Unlawful);
        }
    }

    fn mend(&mut self, who: u32) {
        loop {
            let sender = &self.senders[who as usize];
            if !sender.blob || sender.held.is_empty() || gapless(sender.held.as_slice(), sender.account.nonce) == sender.held.len() {
                return;
            }
            let last = sender.held.len() - 1;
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
            if let Some(id) = self.places.get(hash).copied() {
                let (who, nonce) = (self.entries[id as usize].sender, self.entries[id as usize].nonce);
                if let Ok(at) = spot(self.senders[who as usize].held.as_slice(), nonce) {
                    self.cut(who, at, Cause::Included);
                }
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
            if let Some(id) = self.places.get(&hash).copied() {
                let (who, nonce) = (self.entries[id as usize].sender, self.entries[id as usize].nonce);
                if let Ok(at) = spot(self.senders[who as usize].held.as_slice(), nonce) {
                    self.cut(who, at, Cause::Unlawful);
                }
            }
        }
    }

    fn expire(&mut self) {
        if self.limits.lifetime == 0 {
            return;
        }
        while self.oldest != NONE {
            let id = self.oldest;
            let (who, nonce, born) = (self.entries[id as usize].sender, self.entries[id as usize].nonce, self.entries[id as usize].born);
            if born.saturating_add(self.limits.lifetime) > self.now {
                break;
            }
            let sender = &self.senders[who as usize];
            let Ok(at) = spot(sender.held.as_slice(), nonce) else { break };
            if self.limits.keeps_ready && at < sender.ready as usize {
                let newer = self.entries[id as usize].newer;
                if newer != NONE {
                    self.oldest = newer;
                    self.entries[newer as usize].older = NONE;
                    self.entries[self.newest as usize].newer = id;
                    self.entries[id as usize].older = self.newest;
                    self.entries[id as usize].newer = NONE;
                    self.newest = id;
                }
                self.entries[id as usize].born = self.now;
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
        let sender = &self.senders[who as usize];
        if !sender.live || sender.away || sender.taken >= sender.ready {
            return None;
        }
        let link = self.head(who);
        (link.fee >= self.law.base_fee && self.pays_blobs(who, link.id)).then_some(link.id)
    }

    fn line_up(&mut self, lines: &mut Vec<Line>, spots: &mut HashMap<u32, usize>, pick: Pick) -> u64 {
        let tx = self.tx(pick.entry).clone();
        let gas = tx.gas_limit;
        match spots.get(&pick.sender) {
            Some(spot) => lines[*spot].txs.push(tx),
            None => {
                spots.insert(pick.sender, lines.len());
                let sender = &self.senders[pick.sender as usize];
                lines.push(Line { sender: sender.address, account: sender.account, txs: vec![tx] });
            }
        }
        self.take(pick.sender);
        gas
    }

    pub fn each(&self, mut visit: impl FnMut(&Seen, bool)) {
        for sender in self.senders.iter() {
            for (at, link) in sender.held.iter().enumerate() {
                let entry = &self.entries[link.id as usize];
                if let Some(tx) = &entry.tx {
                    visit(&Seen { tx: tx.clone(), local: entry.local }, at < sender.ready as usize);
                }
            }
        }
    }

    pub fn of(&self, sender: &Address) -> Vec<(Seen, bool)> {
        let Some(who) = self.named.get(sender) else { return Vec::new() };
        let sender = &self.senders[*who as usize];
        sender.held.iter().enumerate().filter_map(|(at, link)| self.entries[link.id as usize].tx.as_ref().map(|tx| (Seen { tx: tx.clone(), local: self.entries[link.id as usize].local }, at < sender.ready as usize))).collect()
    }

    pub fn sound(&self) -> bool {
        let mut pending = 0;
        let mut held = 0;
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
            pending += sender.ready as usize;
            held += sender.held.len();
            let offered = !sender.away && !sender.kept && sender.taken < sender.ready;
            let places = self.tips.find(who as u32).is_some() as usize + self.caps.find(who as u32).is_some() as usize;
            if places != offered as usize {
                return false;
            }
            if offered {
                let link = sender.held[sender.taken as usize];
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
