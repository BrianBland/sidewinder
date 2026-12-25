use std::cmp::Ordering;

use evm::Address;
use evm::B256;
use executor::AccountWrite;
use keyed::HashMap;
use u256::U256;

#[derive(Default)]
struct Account {
    changes: Vec<(U256, u32, U256)>,
    touched: Vec<U256>,
    balances: Vec<(u32, U256)>,
    nonces: Vec<(u32, u64)>,
    codes: Vec<(u32, B256)>,
}

pub struct Builder {
    places: HashMap<Address, usize>,
    accounts: Vec<(Address, Account)>,
    codes: HashMap<B256, Vec<u8>>,
}

fn word_order(left: &U256, right: &U256) -> Ordering {
    if (*left).lt(*right) {
        Ordering::Less
    } else if *left == *right {
        Ordering::Equal
    } else {
        Ordering::Greater
    }
}

fn put_word(out: &mut Vec<u8>, word: &U256) {
    rlp::encode_be_trimmed(out, word.to_be_bytes().as_slice());
}

impl Builder {
    pub fn new() -> Builder {
        Builder { places: HashMap::default(), accounts: Vec::new(), codes: HashMap::default() }
    }

    fn account(&mut self, address: &Address) -> &mut Account {
        let place = match self.places.get(address) {
            Some(place) => *place,
            None => {
                self.places.insert(*address, self.accounts.len());
                self.accounts.push((*address, Account::default()));
                self.accounts.len() - 1
            }
        };
        &mut self.accounts[place].1
    }

    pub fn touched_account(&mut self, address: &Address) {
        let _ = self.account(address);
    }

    pub fn touched_slot(&mut self, address: &Address, key: &U256) {
        self.account(address).touched.push(*key);
    }

    pub fn writes(&mut self, index: u32, writes: &[AccountWrite], codes: &[(B256, Vec<u8>)]) {
        for (hash, code) in codes.iter() {
            if !self.codes.contains_key(hash) {
                self.codes.insert(*hash, code.clone());
            }
        }
        for write in writes.iter() {
            if write.balance.is_none() && write.nonce.is_none() && write.code.is_none() && write.storage.len() == 0 {
                continue;
            }
            let account = self.account(&write.address);
            if let Some(balance) = write.balance {
                account.balances.push((index, balance));
            }
            if let Some(nonce) = write.nonce {
                account.nonces.push((index, nonce));
            }
            if let Some(code) = write.code {
                account.codes.push((index, code));
            }
            for slot in write.storage.iter() {
                account.changes.push((slot.key, index, slot.value));
            }
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.accounts.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let mut out: Vec<u8> = Vec::new();
        let whole = rlp::begin_list(&mut out);
        for (address, account) in self.accounts.iter_mut() {
            account.changes.sort_unstable_by(|left, right| word_order(&left.0, &right.0).then(left.1.cmp(&right.1)));
            account.touched.sort_unstable_by(word_order);
            account.balances.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            account.nonces.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            account.codes.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            let entry = rlp::begin_list(&mut out);
            rlp::encode_bytes(&mut out, address.as_slice());
            let slots = rlp::begin_list(&mut out);
            let mut at: usize = 0;
            while at < account.changes.len() {
                let key = account.changes[at].0;
                let slot = rlp::begin_list(&mut out);
                put_word(&mut out, &key);
                let values = rlp::begin_list(&mut out);
                while at < account.changes.len() && account.changes[at].0 == key {
                    let change = rlp::begin_list(&mut out);
                    rlp::encode_u64(&mut out, account.changes[at].1 as u64);
                    put_word(&mut out, &account.changes[at].2);
                    rlp::end_list(&mut out, change);
                    at += 1;
                }
                rlp::end_list(&mut out, values);
                rlp::end_list(&mut out, slot);
            }
            rlp::end_list(&mut out, slots);
            let reads = rlp::begin_list(&mut out);
            let mut changed: usize = 0;
            let mut last: Option<U256> = None;
            for key in account.touched.iter() {
                while changed < account.changes.len() && account.changes[changed].0.lt(*key) {
                    changed += 1;
                }
                let is_changed = changed < account.changes.len() && account.changes[changed].0 == *key;
                if !is_changed && last != Some(*key) {
                    put_word(&mut out, key);
                }
                last = Some(*key);
            }
            rlp::end_list(&mut out, reads);
            let balances = rlp::begin_list(&mut out);
            for (index, balance) in account.balances.iter() {
                let change = rlp::begin_list(&mut out);
                rlp::encode_u64(&mut out, *index as u64);
                put_word(&mut out, balance);
                rlp::end_list(&mut out, change);
            }
            rlp::end_list(&mut out, balances);
            let nonces = rlp::begin_list(&mut out);
            for (index, nonce) in account.nonces.iter() {
                let change = rlp::begin_list(&mut out);
                rlp::encode_u64(&mut out, *index as u64);
                rlp::encode_u64(&mut out, *nonce);
                rlp::end_list(&mut out, change);
            }
            rlp::end_list(&mut out, nonces);
            let codes = rlp::begin_list(&mut out);
            for (index, hash) in account.codes.iter() {
                let change = rlp::begin_list(&mut out);
                rlp::encode_u64(&mut out, *index as u64);
                match self.codes.get(hash) {
                    Some(code) => rlp::encode_bytes(&mut out, code.as_slice()),
                    None => rlp::encode_bytes(&mut out, &[]),
                }
                rlp::end_list(&mut out, change);
            }
            rlp::end_list(&mut out, codes);
            rlp::end_list(&mut out, entry);
        }
        rlp::end_list(&mut out, whole);
        out
    }
}

impl Default for Builder {
    fn default() -> Builder {
        Builder::new()
    }
}
