use std::sync::mpsc::{sync_channel, Receiver, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use evm::{Address, B256};
use ledger::Depth;

use crate::beacon_api::{Answer, Library};
use crate::blobs::{BlobStore, SLOTS_KEPT};
use crate::history::Entry;
use crate::rpc_service::Blocks;

const PATIENCE: Duration = Duration::from_secs(25);
const BLOB_TRANSACTION: u8 = 3;

pub enum Lack {
    Unknown,
    Late(String),
}

pub struct Order {
    pub slot: u64,
    pub beacon_root: B256,
    pub versioned: Vec<B256>,
    pub reply: SyncSender<Result<Vec<Vec<u8>>, Lack>>,
}

#[derive(Clone, Copy)]
pub struct Clock {
    pub genesis_time: u64,
    pub seconds_per_slot: u64,
}

impl Clock {
    fn slot_at(&self, time: u64) -> Option<u64> {
        time.checked_sub(self.genesis_time).filter(|passed| passed % self.seconds_per_slot == 0).map(|passed| passed / self.seconds_per_slot)
    }

    fn time_of(&self, slot: u64) -> Option<u64> {
        slot.checked_mul(self.seconds_per_slot)?.checked_add(self.genesis_time)
    }
}

pub struct BlobFetch {
    pub blocks: Blocks,
    pub store: Option<Arc<BlobStore>>,
    pub orders: Mutex<Sender<Order>>,
    pub clock: Clock,
    pub inboxes: Option<Vec<Address>>,
}

pub fn first_from(first: u64, last: u64, time: u64, mut time_of: impl FnMut(u64) -> Option<u64>) -> Option<u64> {
    let (mut low, mut high) = (first, last + 1);
    while low < high {
        let middle = low + (high - low) / 2;
        if time_of(middle)? < time { low = middle + 1 } else { high = middle }
    }
    if low <= last { Some(low) } else { None }
}

pub fn blob_hashes<'a>(raws: impl IntoIterator<Item = &'a [u8]>, inboxes: Option<&[Address]>) -> Option<Vec<B256>> {
    let mut hashes = Vec::new();
    for raw in raws.into_iter().filter(|raw| raw.first() == Some(&BLOB_TRANSACTION)) {
        let transaction = types::decode(raw).ok()?;
        if inboxes.is_none_or(|inboxes| transaction.to.is_some_and(|to| inboxes.contains(&to))) {
            hashes.extend((0..transaction.blob_versioned_hash_count).filter_map(|at| transaction.blob_versioned_hash(at)));
        }
    }
    Some(hashes)
}

fn blobs_in(entry: &Entry, inboxes: Option<&[Address]>) -> Vec<B256> {
    blob_hashes(entry.raw_transactions().iter(), inboxes).unwrap_or_default()
}

pub fn inboxes_on(l1_chain_id: u64) -> Vec<Address> {
    [chainspec::Chain::BaseMainnet, chainspec::Chain::BaseSepolia]
        .into_iter()
        .filter_map(chainspec::chain_config)
        .filter(|config| config.l1_chain_id == l1_chain_id)
        .map(|config| config.batch_inbox_address)
        .collect()
}

impl BlobFetch {
    fn time_of(&self, number: u64) -> Option<u64> {
        types::decode_header(self.blocks.entry(number, Depth::Header)?.raw_header()).ok().map(|header| header.timestamp)
    }

    fn number_in(&self, slot: u64) -> Option<u64> {
        let time = self.clock.time_of(slot)?;
        let newest = self.blocks.newest();
        let ahead = self.time_of(newest)?.checked_sub(time)? / self.clock.seconds_per_slot;
        let mut lowest = newest.saturating_sub(ahead);
        while self.time_of(lowest).is_none() && lowest < newest {
            lowest += (newest - lowest).div_ceil(2);
        }
        first_from(lowest, newest, time, |number| self.time_of(number)).filter(|number| self.time_of(*number) == Some(time))
    }

    fn root_of(&self, number: u64) -> Option<B256> {
        types::decode_header(self.blocks.entry(number + 1, Depth::Header)?.raw_header()).ok()?.parent_beacon_block_root
    }

    fn order(&self, slot: u64, beacon_root: B256, versioned: Vec<B256>) -> Result<Vec<Vec<u8>>, Lack> {
        let (reply, answer): (_, Receiver<_>) = sync_channel(1);
        let sent = self.orders.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).send(Order { slot, beacon_root, versioned, reply });
        if sent.is_err() {
            return Err(Lack::Late(String::from("no network to ask for blobs")));
        }
        answer.recv_timeout(PATIENCE).unwrap_or_else(|_| Err(Lack::Late(String::from("the network did not answer in time"))))
    }

    fn bring(&self, slot: u64, root: B256, of_block: &[B256], wanted: Vec<B256>) -> Result<Vec<Vec<u8>>, Lack> {
        let blobs = self.order(slot, root, wanted.clone())?;
        if let Some(store) = &self.store {
            let named: Vec<(B256, Vec<u8>)> = wanted.into_iter().zip(blobs.iter().cloned()).collect();
            if let Err(reason) = store.keep(slot, &root, of_block, &named) {
                crate::halt::say(&format!("E\tblobs\t{}", reason));
            }
        }
        Ok(blobs)
    }

    pub fn fill(&self, number: u64) -> Option<usize> {
        let store = self.store.as_ref()?;
        let entry = self.blocks.entry(number, Depth::Whole)?;
        let wanted = blobs_in(&entry, self.inboxes.as_deref());
        if wanted.is_empty() {
            return None;
        }
        let slot = self.clock.slot_at(types::decode_header(entry.raw_header()).ok()?.timestamp)?;
        let root = self.root_of(number)?;
        store.forget_before(slot.saturating_sub(SLOTS_KEPT));
        if store.has(slot, &root, &wanted) {
            return Some(0);
        }
        self.bring(slot, root, &blobs_in(&entry, None), wanted).ok().map(|blobs| blobs.len())
    }
}

impl Library for Arc<BlobFetch> {
    fn fetch(&self, slot: u64, wanted: &[B256]) -> Answer {
        let Some(number) = self.number_in(slot) else { return Answer::Missing("no block is known in this slot") };
        let Some(entry) = self.blocks.entry(number, Depth::Whole) else { return Answer::Missing("the block of this slot is not held any more") };
        let of_block = blobs_in(&entry, None);
        let chosen: Vec<B256> = of_block.iter().filter(|hash| wanted.is_empty() || wanted.contains(hash)).copied().collect();
        if chosen.is_empty() {
            return Answer::Blobs(Vec::new());
        }
        let Some(root) = self.root_of(number) else { return Answer::Failed(String::from("the block after this slot has not come yet")) };
        match self.bring(slot, root, &of_block, chosen) {
            Ok(blobs) => Answer::Blobs(blobs),
            Err(Lack::Unknown) => Answer::Missing("the beacon block of this slot does not carry these blobs"),
            Err(Lack::Late(reason)) => Answer::Failed(reason),
        }
    }

    fn is_final(&self, slot: u64) -> bool {
        self.number_in(slot).is_some_and(|number| self.blocks.is_final(number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob_transaction(to: Address, hashes: &[B256]) -> Vec<u8> {
        let mut raw = vec![BLOB_TRANSACTION];
        let whole = rlp::begin_list(&mut raw);
        for number in [1, 0, 1, 1, 21_000] {
            rlp::encode_u64(&mut raw, number);
        }
        rlp::encode_bytes(&mut raw, &to);
        rlp::encode_u64(&mut raw, 0);
        rlp::encode_bytes(&mut raw, &[]);
        raw.push(0xc0);
        rlp::encode_u64(&mut raw, 1);
        let named = rlp::begin_list(&mut raw);
        for hash in hashes {
            rlp::encode_bytes(&mut raw, hash);
        }
        rlp::end_list(&mut raw, named);
        for number in [0, 1, 1] {
            rlp::encode_u64(&mut raw, number);
        }
        rlp::end_list(&mut raw, whole);
        raw
    }

    #[test]
    fn only_blobs_sent_to_an_inbox_are_kept_unless_all_are_wanted() {
        let inboxes = inboxes_on(1);
        assert_eq!(inboxes.len(), 1);
        let (ours, theirs) = ([[1; 32], [2; 32]], [[3; 32]]);
        let raws = [blob_transaction([9; 20], &theirs), vec![2, 0xc0], blob_transaction(inboxes[0], &ours)];
        let views = || raws.iter().map(Vec::as_slice);
        assert_eq!(blob_hashes(views(), Some(&inboxes)), Some(ours.to_vec()));
        assert_eq!(blob_hashes(views(), None), Some(vec![[3; 32], [1; 32], [2; 32]]));
        assert_eq!(blob_hashes([&raws[0][..40]], None), None);
    }

    #[test]
    fn the_block_of_a_time_is_found_among_skipped_slots() {
        let times = [100u64, 112, 148, 160, 172, 220];
        let find = |time| first_from(0, 5, time, |number| times.get(number as usize).copied());
        for (number, time) in times.iter().enumerate() {
            assert_eq!(find(*time), Some(number as u64));
        }
        assert_eq!((find(124), find(0), find(221)), (Some(2), Some(0), None));
        assert_eq!(first_from(0, 5, 148, |_| None), None);
        let clock = Clock { genesis_time: 1000, seconds_per_slot: 12 };
        assert_eq!((clock.slot_at(1024), clock.slot_at(1025), clock.slot_at(999), clock.time_of(2)), (Some(2), None, None, Some(1024)));
    }
}
