use std::sync::mpsc::SyncSender;

use evm::{Address, B256};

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
    pub fn slot_at(&self, time: u64) -> Option<u64> {
        time.checked_sub(self.genesis_time).filter(|passed| passed % self.seconds_per_slot == 0).map(|passed| passed / self.seconds_per_slot)
    }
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
    fn only_blobs_sent_to_an_inbox_are_named_unless_all_are_wanted() {
        let inboxes = [[8; 20]];
        let (ours, theirs) = ([[1; 32], [2; 32]], [[3; 32]]);
        let raws = [blob_transaction([9; 20], &theirs), vec![2, 0xc0], blob_transaction(inboxes[0], &ours)];
        let views = || raws.iter().map(Vec::as_slice);
        assert_eq!(blob_hashes(views(), Some(&inboxes)), Some(ours.to_vec()));
        assert_eq!(blob_hashes(views(), None), Some(vec![[3; 32], [1; 32], [2; 32]]));
        assert_eq!(blob_hashes([&raws[0][..40]], None), None);
    }

    #[test]
    fn a_time_between_slots_or_before_the_first_has_no_slot() {
        let clock = Clock { genesis_time: 1000, seconds_per_slot: 12 };
        assert_eq!((clock.slot_at(1024), clock.slot_at(1025), clock.slot_at(999)), (Some(2), None, None));
    }
}
