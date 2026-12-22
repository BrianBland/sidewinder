use coil::view::Miss;
use coil::Store;
use executor::Speculation;
use keyed::HashSet;
use rootd::subtrie::prefix_end;
use rootd::subtrie::prefix_of;
use rootd::subtrie::prefix_start;
use rootd::RootState;

pub type Touch = ([u8; 32], Option<[u8; 32]>);

const RANGE_PAGES: u64 = 64;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Range {
    account: Option<[u8; 32]>,
    depth: usize,
    prefix: usize,
}

pub struct Warmth {
    resident: HashSet<Range>,
}

impl Range {
    fn accounts(roots: &RootState, key: &[u8; 32]) -> Range {
        let depth = roots.account_trie().depth;
        Range { account: None, depth, prefix: prefix_of(key, depth) }
    }

    fn slots(roots: &RootState, account_key: &[u8; 32], slot_key: &[u8; 32]) -> Range {
        let depth = roots.storage_trie(account_key).map(|state| state.depth).unwrap_or(0);
        Range { account: Some(*account_key), depth, prefix: prefix_of(slot_key, depth) }
    }

    fn missing(&self, store: &Store) -> Option<u64> {
        let start = prefix_start(self.prefix, self.depth);
        let end = prefix_end(self.prefix, self.depth);
        let reader = store.reader();
        let scanned = match &self.account {
            Some(account_key) => reader.scan_storage(account_key, &start, end.as_ref(), |_, _| true),
            None => reader.scan_accounts(&start, end.as_ref(), |_, _| true),
        };
        match scanned {
            Err(Miss::Need(page)) => Some(page),
            _ => None,
        }
    }

    fn post(&self, store: &mut Store, page: u64) {
        let _ = store.prewarm_trickle(&[page], u32::MAX);
        let opened = match &self.account {
            Some(account_key) => store.reader().account(account_key).is_ok(),
            None => true,
        };
        if opened {
            let end = prefix_end(self.prefix, self.depth);
            let _ = store.prefetch_range(self.account.as_ref(), &prefix_start(self.prefix, self.depth), end.as_ref(), RANGE_PAGES);
        }
    }
}

impl Warmth {
    pub fn new() -> Warmth {
        Warmth { resident: HashSet::default() }
    }

    pub fn clear(&mut self) {
        self.resident.clear();
    }

    pub fn warm(&mut self, store: &mut Store, roots: &RootState, touches: &[Touch]) -> bool {
        let mut warm = true;
        for (account_key, slot_key) in touches.iter() {
            warm &= self.settle(store, Range::accounts(roots, account_key));
            if let Some(slot_key) = slot_key {
                warm &= self.settle(store, Range::slots(roots, account_key, slot_key));
            }
        }
        warm
    }

    fn settle(&mut self, store: &mut Store, range: Range) -> bool {
        if self.resident.contains(&range) {
            return true;
        }
        match range.missing(store) {
            Some(page) => {
                range.post(store, page);
                false
            }
            None => {
                self.resident.insert(range);
                true
            }
        }
    }
}

pub fn root_touches(speculation: &Speculation) -> Vec<Touch> {
    let mut touches: Vec<Touch> = Vec::new();
    for write in speculation.writes.iter() {
        let key = keccak::keccak256(&write.address);
        touches.push((key, None));
        for (slot, _) in write.storage.iter() {
            touches.push((key, Some(keccak::keccak256(&slot.to_be_bytes()))));
        }
    }
    for (address, _) in speculation.credits.iter() {
        touches.push((keccak::keccak256(address), None));
    }
    for delta in speculation.deltas.iter() {
        touches.push((keccak::keccak256(&delta.address), Some(keccak::keccak256(&delta.key.to_be_bytes()))));
    }
    touches
}
