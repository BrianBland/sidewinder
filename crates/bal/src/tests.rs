use std::collections::BTreeMap;

use evm::AccountInfo;
use evm::Address;
use evm::B256;
use executor::AccountWrite;
use executor::SlotWrite;
use record::account::AccountValue;
use record::account::EMPTY_STORAGE_ROOT;
use sched::StateReader;
use u256::U256;

use crate::list::code_at;
use crate::list::exactly;
use crate::list::NO_CODE;
use crate::vectors::Case;
use crate::vectors::Held;
use crate::vectors::CASES;
use crate::Audit;
use crate::Bal;
use crate::BalError;
use crate::Builder;
use crate::Sink;

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let bytes = text.as_bytes();
    let digit = |byte: u8| if byte < b'a' { byte - b'0' } else { byte - b'a' + 10 };
    for index in 0..N {
        out[index] = digit(bytes[2 * index]) << 4 | digit(bytes[2 * index + 1]);
    }
    out
}

fn word(text: &str) -> U256 {
    U256::from_be_bytes(&fixed::<32>(text))
}

#[derive(Default, PartialEq, Debug)]
struct State {
    accounts: BTreeMap<Address, AccountInfo>,
    slots: BTreeMap<(Address, B256), U256>,
}

impl State {
    fn of(held: &[Held]) -> State {
        let mut state = State::default();
        for it in held.iter() {
            let address: Address = fixed(it.address);
            if let Some((nonce, balance, code)) = it.info {
                state.accounts.insert(address, AccountInfo { balance: word(balance), nonce, code_hash: keccak::keccak256(code) });
            }
            for (key, value) in it.slots.iter() {
                state.slots.insert((address, fixed(key)), word(value));
            }
        }
        state
    }
}

impl StateReader for State {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        Some(self.accounts.get(address).copied())
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.slots.get(&(*address, slot.to_be_bytes())).copied()
    }

    fn code(&self, _code_hash: &B256) -> Option<Vec<u8>> {
        None
    }

    fn block_hash(&self, _number: u64) -> Option<B256> {
        None
    }
}

impl Sink for State {
    fn account(&mut self, address: &Address, value: Option<&AccountValue>) {
        match value {
            Some(value) => {
                assert!(value.storage_root == EMPTY_STORAGE_ROOT);
                self.accounts.insert(*address, AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash });
            }
            None => assert!(self.accounts.remove(address).is_some()),
        }
    }

    fn slot(&mut self, address: &Address, key: &U256, value: U256) {
        self.slots.insert((*address, key.to_be_bytes()), value);
    }

    fn code(&mut self, hash: &B256, code: &[u8]) {
        assert!(*hash == keccak::keccak256(code));
    }
}

fn parsed(case: &'static Case) -> Bal<'static> {
    Bal::parse(case.raw, case.transactions, case.gas_limit).unwrap()
}

fn writes_at(list: &Bal, index: u32) -> Vec<AccountWrite> {
    let mut writes: Vec<AccountWrite> = Vec::new();
    for entry in list.accounts().iter() {
        let mut storage: Vec<SlotWrite> = Vec::new();
        for slot in list.slots_of(entry).iter() {
            if let Some(value) = exactly(slot.values.within(&list.values), index) {
                storage.push(SlotWrite { key: slot.key, value, start: None, from_base: false });
            }
        }
        let write = AccountWrite {
            address: entry.address,
            balance: exactly(entry.balances.within(&list.balances), index),
            nonce: exactly(entry.nonces.within(&list.nonces), index),
            code: code_at(entry.codes.within(list.codes.as_slice()), index),
            cleared: false,
            storage,
        };
        if write.balance.is_some() || write.nonce.is_some() || write.code.is_some() || !write.storage.is_empty() {
            writes.push(write);
        }
    }
    writes
}

fn codes_of(list: &Bal) -> Vec<(B256, Vec<u8>)> {
    list.codes.iter().map(|code| (code.hash, code.bytes.to_vec())).collect()
}

fn verdict(list: &Bal, change: impl Fn(u32, &mut Vec<AccountWrite>), skipped: Option<(usize, bool)>) -> bool {
    let audit = Audit::new(list);
    let mut fine = true;
    for index in 0..=list.last_index() {
        let mut writes = writes_at(list, index);
        change(index, &mut writes);
        fine &= audit.writes(index, &writes);
    }
    for (place, entry) in list.accounts().iter().enumerate() {
        if skipped != Some((place, false)) {
            fine &= audit.touched_account(&entry.address);
        }
        for (at, key) in list.slots_of(entry).iter().map(|slot| slot.key).chain(list.reads_of(entry).iter().copied()).enumerate() {
            if skipped != Some((place, true)) || at != 0 {
                fine &= audit.touched_slot(&entry.address, &key);
            }
        }
    }
    fine && audit.complete()
}

#[test]
fn lists_of_the_reference_have_their_hash_and_are_built_again_from_their_parts() {
    for case in CASES.iter() {
        let list = parsed(case);
        assert!(Bal::hash(case.raw) == fixed::<32>(case.hash));
        let mut builder = Builder::new();
        for index in (0..=list.last_index()).rev() {
            builder.writes(index, &writes_at(&list, index), &codes_of(&list));
        }
        for entry in list.accounts().iter().rev() {
            builder.touched_account(&entry.address);
            for _ in 0..2 {
                list.reads_of(entry).iter().for_each(|key| builder.touched_slot(&entry.address, key));
                list.slots_of(entry).iter().for_each(|slot| builder.touched_slot(&entry.address, &slot.key));
            }
        }
        assert!(builder.finish() == case.raw);
    }
}

#[test]
fn the_state_behind_the_last_index_is_the_state_after_the_block() {
    for case in CASES.iter() {
        let list = parsed(case);
        let (before, after) = (State::of(case.before), State::of(case.after));
        assert!(before != after);
        let (first, last) = (list.at(0, &before), list.at(list.last_index() + 1, &before));
        for entry in list.accounts().iter() {
            assert!(first.account(&entry.address) == before.account(&entry.address));
            assert!(last.account(&entry.address) == after.account(&entry.address));
            for key in list.slots_of(entry).iter().map(|slot| slot.key).chain(list.reads_of(entry).iter().copied()) {
                assert!(first.storage(&entry.address, &key) == before.storage(&entry.address, &key));
                assert!(last.storage(&entry.address, &key) == after.storage(&entry.address, &key));
            }
        }
        let mut written = State::of(case.before);
        list.changes(|address| before.accounts.get(address).map(|info| AccountValue { nonce: info.nonce, balance: info.balance, code_hash: info.code_hash, storage_root: EMPTY_STORAGE_ROOT }), &mut written);
        assert!(written == after);
    }
}

#[test]
fn a_view_sees_the_writes_of_smaller_indices_only() {
    let mut seen = 0;
    for case in CASES.iter() {
        let list = parsed(case);
        let before = State::of(case.before);
        let mut running = State::of(case.before);
        for index in 0..=list.last_index() {
            let view = list.at(index, &before);
            for entry in list.accounts().iter() {
                assert!(view.account(&entry.address) == running.account(&entry.address));
                for slot in list.slots_of(entry).iter() {
                    assert!(view.storage(&entry.address, &slot.key) == running.storage(&entry.address, &slot.key));
                    seen += 1;
                }
            }
            for write in writes_at(&list, index).iter() {
                let mut info = running.accounts.get(&write.address).copied().unwrap_or(AccountInfo::EMPTY);
                info.balance = write.balance.unwrap_or(info.balance);
                info.nonce = write.nonce.unwrap_or(info.nonce);
                info.code_hash = write.code.unwrap_or(info.code_hash);
                if info == AccountInfo::EMPTY {
                    running.accounts.remove(&write.address);
                } else {
                    running.accounts.insert(write.address, info);
                }
                for slot in write.storage.iter() {
                    running.slots.insert((write.address, slot.key.to_be_bytes()), slot.value);
                }
            }
        }
    }
    assert!(seen > 100);
}

#[test]
fn an_audit_accepts_the_true_accesses_and_nothing_else() {
    let mut lies = 0;
    for case in CASES.iter() {
        let list = parsed(case);
        assert!(verdict(&list, |_, _| {}, None));
        for (place, entry) in list.accounts().iter().enumerate() {
            assert!(!verdict(&list, |_, _| {}, Some((place, false))));
            if entry.slots.len() + entry.reads.len() != 0 {
                assert!(!verdict(&list, |_, _| {}, Some((place, true))));
            }
        }
        for index in 0..=list.last_index() {
            let count = writes_at(&list, index).len();
            for at in 0..count {
                let one = U256::from_u64(1);
                let bend = |kind: u32| {
                    move |now: u32, writes: &mut Vec<AccountWrite>| {
                        if now != index {
                            return;
                        }
                        let write = &mut writes[at];
                        match kind {
                            0 => write.balance = Some(write.balance.map_or(one, |balance| balance.add(one))),
                            1 => write.nonce = Some(write.nonce.map_or(1, |nonce| nonce + 1)),
                            2 => write.code = Some([7u8; 32]),
                            3 => write.storage.push(SlotWrite { key: U256::MAX, value: one, start: None, from_base: false }),
                            4 => write.storage.iter_mut().for_each(|slot| slot.value = slot.value.add(one)),
                            _ => {
                                writes.remove(at);
                            }
                        }
                    }
                };
                for kind in 0..6 {
                    if kind != 4 || !writes_at(&list, index)[at].storage.is_empty() {
                        assert!(!verdict(&list, bend(kind), None));
                        lies += 1;
                    }
                }
            }
        }
    }
    assert!(lies > 100);
}

#[test]
fn an_account_or_a_slot_that_the_list_lacks_is_seen() {
    for case in CASES.iter() {
        let list = parsed(case);
        let audit = Audit::new(&list);
        assert!(!audit.touched_account(&[0xff; 20]));
        assert!(!audit.touched_account(&[0; 20]));
        assert!(!audit.touched_slot(&[0xff; 20], &U256::ZERO));
        assert!(!audit.touched_slot(&list.accounts()[0].address, &U256::MAX));
        assert!(!audit.writes(list.last_index() + 1, &[]));
    }
}

fn text(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    rlp::encode_bytes(&mut out, bytes);
    out
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let marker = rlp::begin_list(&mut out);
    items.iter().for_each(|item| out.extend_from_slice(item));
    rlp::end_list(&mut out, marker);
    out
}

fn change(index: u8, value: u8) -> Vec<u8> {
    let small = |value: u8| if value == 0 { text(&[]) } else { text(&[value]) };
    list(&[small(index), small(value)])
}

fn entry(address: u8, slots: &[(u8, &[u8])], reads: &[u8], balances: &[u8]) -> Vec<u8> {
    let slots: Vec<Vec<u8>> = slots.iter().map(|(key, indices)| list(&[text(&[*key]), list(&indices.iter().map(|index| change(*index, 9)).collect::<Vec<_>>())])).collect();
    let reads: Vec<Vec<u8>> = reads.iter().map(|key| text(&[*key])).collect();
    let balances: Vec<Vec<u8>> = balances.iter().map(|index| change(*index, 5)).collect();
    list(&[text(&[address; 20]), list(&slots), list(&reads), list(&balances), list(&[]), list(&[])])
}

fn fault(raw: &[u8]) -> Option<BalError> {
    Bal::parse(raw, 3, 10 * crate::GAS_PER_ITEM).err()
}

#[test]
fn a_list_out_of_order_or_too_large_is_refused_before_anything_runs() {
    let fine = entry(2, &[(4, &[0, 2, 4]), (6, &[1])], &[5, 7], &[1, 4]);
    assert!(fault(&list(&[fine.clone(), entry(3, &[], &[], &[])])).is_none());
    assert!(fault(&list(&[])).is_none());
    assert!(fault(&list(&[fine.clone(), fine.clone()])) == Some(BalError::AddressOrder));
    assert!(fault(&list(&[entry(3, &[], &[], &[]), fine.clone()])) == Some(BalError::AddressOrder));
    assert!(fault(&list(&[entry(2, &[(6, &[1]), (4, &[1])], &[], &[])])) == Some(BalError::SlotOrder));
    assert!(fault(&list(&[entry(2, &[(4, &[1]), (4, &[2])], &[], &[])])) == Some(BalError::SlotOrder));
    assert!(fault(&list(&[entry(2, &[], &[5, 5], &[])])) == Some(BalError::SlotOrder));
    assert!(fault(&list(&[entry(2, &[], &[6, 5], &[])])) == Some(BalError::SlotOrder));
    assert!(fault(&list(&[entry(2, &[(4, &[1]), (6, &[1])], &[5, 6], &[])])) == Some(BalError::SlotReadAndChanged));
    assert!(fault(&list(&[entry(2, &[(4, &[])], &[], &[])])) == Some(BalError::SlotWithoutChange));
    assert!(fault(&list(&[entry(2, &[(4, &[2, 1])], &[], &[])])) == Some(BalError::IndexOrder));
    assert!(fault(&list(&[entry(2, &[(4, &[2, 2])], &[], &[])])) == Some(BalError::IndexOrder));
    assert!(fault(&list(&[entry(2, &[], &[], &[1, 1])])) == Some(BalError::IndexOrder));
    assert!(fault(&list(&[entry(2, &[(4, &[5])], &[], &[])])) == Some(BalError::IndexRange));
    assert!(fault(&list(&[entry(2, &[], &[], &[5])])) == Some(BalError::IndexRange));
    assert!(fault(&list(&[entry(2, &[], &[1, 2, 3, 4, 5, 6, 7, 8, 9], &[])])).is_none());
    assert!(fault(&list(&[entry(2, &[], &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], &[])])) == Some(BalError::TooManyItems));
    assert!(fault(&list(&(1..12).map(|address| entry(address, &[], &[], &[])).collect::<Vec<_>>())) == Some(BalError::TooManyItems));
    assert!(fault(&vec![0u8; 1_048_576 + 1_251]) == Some(BalError::TooLong));
}

#[test]
fn other_encodings_of_the_same_list_are_refused() {
    let raw = list(&[entry(2, &[(4, &[1])], &[5], &[1])]);
    assert!(fault(&raw).is_none());
    for cut in 0..raw.len() {
        assert!(fault(&raw[..cut]).is_some());
    }
    let mut longer = raw.clone();
    longer.push(0xc0);
    assert!(fault(&longer) == Some(BalError::Encoding));
    let bent = |fields: &[Vec<u8>]| fault(&list(&[list(fields)]));
    let (address, none) = (text(&[2; 20]), list(&[]));
    let rest = |third: Vec<u8>| [address.clone(), none.clone(), third, none.clone(), none.clone(), none.clone()];
    assert!(bent(&rest(none.clone())).is_none());
    assert!(bent(&rest(list(&[vec![0x00]]))) == Some(BalError::Encoding));
    assert!(bent(&rest(list(&[vec![0x81, 0x05]]))) == Some(BalError::Encoding));
    assert!(bent(&rest(list(&[text(&[0, 5])]))) == Some(BalError::Encoding));
    assert!(bent(&rest(list(&[text(&[1; 33])]))) == Some(BalError::Encoding));
    assert!(bent(&rest(text(&[]))) == Some(BalError::Encoding));
    assert!(bent(&rest(none.clone())[..5]) == Some(BalError::Encoding));
    let mut seven = rest(none.clone()).to_vec();
    seven.push(none.clone());
    assert!(bent(&seven) == Some(BalError::Encoding));
    let mut short = rest(none.clone());
    short[0] = text(&[2; 19]);
    assert!(bent(&short) == Some(BalError::Encoding));
}

#[test]
fn an_emptied_account_is_gone_and_a_nought_word_is_no_storage() {
    let raw = list(&[list(&[text(&[2; 20]), list(&[list(&[text(&[4]), list(&[change(1, 9), change(2, 0)])])]), list(&[]), list(&[change(1, 5), change(2, 0)]), list(&[]), list(&[])])]);
    let bal = Bal::parse(&raw, 3, 100_000).unwrap();
    let base = State::default();
    assert!(bal.at(1, &base).account(&[2; 20]) == Some(None));
    assert!(bal.at(2, &base).account(&[2; 20]) == Some(Some(AccountInfo { balance: U256::from_u64(5), ..AccountInfo::EMPTY })));
    assert!(bal.at(3, &base).account(&[2; 20]) == Some(None));
    assert!(!bal.at(1, &base).has_storage(&[2; 20]) && bal.at(2, &base).has_storage(&[2; 20]) && !bal.at(3, &base).has_storage(&[2; 20]));
}

#[test]
fn the_change_before_or_at_an_index_is_the_one_a_scan_finds() {
    for pattern in 0u32..256 {
        let changes: Vec<(u32, u32)> = (0..8).filter(|bit| pattern >> bit & 1 == 1).map(|bit| (bit * bit / 2 + bit, bit)).collect();
        for index in 0..40 {
            let earlier = changes.iter().rev().find(|change| change.0 < index).map(|change| change.1);
            assert_eq!(crate::list::before(changes.as_slice(), index), earlier);
            let same = changes.iter().find(|change| change.0 == index).map(|change| change.1);
            assert_eq!(crate::list::exactly(changes.as_slice(), index), same);
        }
    }
}

#[test]
fn no_code_has_the_hash_of_nothing() {
    assert_eq!(NO_CODE, evm::KECCAK_EMPTY);
    assert_eq!(NO_CODE, keccak::keccak256(&[]));
}
