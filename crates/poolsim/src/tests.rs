use std::cell::Cell;
use std::rc::Rc;

use builder::BuildSettings;
use builder::BuiltBlock;
use builder::NoClock;
use builder::NoRoots;
use builder::Outcome;
use builder::PlanOrder;
use builder::Pool;
use builder::RejectReason;
use builder::SealRoots;
use evm::Address;
use evm::B256;
use u256::U256;

use crate::arrival::arrival_ms;
use crate::arrival::visible_until_ms;
use crate::arrival::ArrivalModel;
use crate::probe::ProbeLanes;
use crate::probe::SimProbe;
use crate::sim::attributes_of;
use crate::sim::fill_pool;
use crate::sim::parent_of;
use crate::sim::replay_settings;
use crate::sim::simulate;
use crate::sim::ActualBlock;
use crate::sim::KnownRoots;
use crate::sim::SimOutcome;
use crate::state::AccountState;
use crate::state::CodeStore;
use crate::state::Prestate;
use crate::state::WindowDb;
use crate::vectors;
use crate::vectors::HeaderVector;

fn nibble(byte: u8) -> u8 {
    if byte >= b'a' {
        byte - b'a' + 10
    } else {
        byte - b'0'
    }
}

fn unhex(text: &str) -> Vec<u8> {
    unhex_bytes(text.as_bytes())
}

fn unhex_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut index: usize = 0;
    while index + 1 < bytes.len() {
        out.push((nibble(bytes[index]) << 4) | nibble(bytes[index + 1]));
        index += 2;
    }
    out
}

fn address(text: &str) -> Address {
    let bytes = unhex(text);
    let mut out = [0u8; 20];
    let mut index: usize = 0;
    while index < 20 {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

fn hash(text: &str) -> B256 {
    let bytes = unhex(text);
    let mut out = [0u8; 32];
    let mut index: usize = 0;
    while index < 32 {
        out[index] = bytes[index];
        index += 1;
    }
    out
}

fn word(text: &str) -> U256 {
    match U256::from_hex_str(text) {
        Some(value) => value,
        None => U256::MAX,
    }
}

struct Fixture {
    codes: CodeStore,
    prestate: Prestate,
    transactions: Vec<Vec<u8>>,
    senders: Vec<Address>,
    extra_data: Vec<u8>,
    parent_extra_data: Vec<u8>,
    misses: Rc<Cell<u32>>,
}

fn fixture() -> Fixture {
    let mut codes = CodeStore::new();
    let mut code_hashes: Vec<B256> = Vec::new();
    let mut index: usize = 0;
    while index < vectors::CODES.len() {
        code_hashes.push(codes.add(unhex_bytes(vectors::CODES[index]).as_slice()));
        index += 1;
    }
    let mut prestate = Prestate::new(vectors::ANCHOR.0);
    index = 0;
    while index < vectors::ACCOUNTS.len() {
        let (account, exists, balance, nonce, code) = vectors::ACCOUNTS[index];
        let state = if exists {
            let code_hash = if code == 0 { evm::KECCAK_EMPTY } else { code_hashes[code - 1] };
            Some(AccountState { balance: word(balance), nonce, code_hash })
        } else {
            None
        };
        prestate.accounts.push((address(account), state));
        index += 1;
    }
    index = 0;
    while index < vectors::STORAGE.len() {
        let (account, slot, value) = vectors::STORAGE[index];
        prestate.storage.push((address(account), word(slot), word(value)));
        index += 1;
    }
    index = 0;
    while index < vectors::BLOCK_HASHES.len() {
        prestate.block_hashes.push((vectors::BLOCK_HASHES[index].0, hash(vectors::BLOCK_HASHES[index].1)));
        index += 1;
    }
    let mut transactions: Vec<Vec<u8>> = Vec::new();
    let mut senders: Vec<Address> = Vec::new();
    index = 0;
    while index < vectors::TRANSACTIONS.len() {
        transactions.push(unhex_bytes(vectors::TRANSACTIONS[index].0));
        senders.push(address(vectors::TRANSACTIONS[index].1));
        index += 1;
    }
    Fixture {
        codes,
        prestate,
        transactions,
        senders,
        extra_data: unhex(vectors::ANCHOR.9),
        parent_extra_data: unhex(vectors::PARENT.9),
        misses: Rc::new(Cell::new(0)),
    }
}

fn block_of<'a>(
    header: &HeaderVector,
    extra_data: &'a [u8],
    transactions: &'a [&'a [u8]],
    senders: &'a [Address],
) -> ActualBlock<'a> {
    ActualBlock {
        number: header.0,
        hash: hash(header.1),
        parent_hash: hash(header.2),
        timestamp: header.3,
        timestamp_ms: header.4,
        gas_limit: header.5,
        gas_used: header.6,
        base_fee: header.7,
        blob_gas_used: Some(header.8),
        extra_data,
        miner: address(vectors::ANCHOR_MINER),
        mix_hash: hash(vectors::ANCHOR_MIX_HASH),
        parent_beacon_block_root: Some(hash(vectors::ANCHOR_BEACON_ROOT)),
        state_root: hash(vectors::ANCHOR_STATE_ROOT),
        withdrawals_root: hash(vectors::ANCHOR_WITHDRAWALS_ROOT),
        receipts_root: hash(vectors::ANCHOR_RECEIPTS_ROOT),
        transactions_root: hash(vectors::ANCHOR_TRANSACTIONS_ROOT),
        transactions,
        senders,
    }
}

fn slices_of(fixture: &Fixture) -> Vec<&[u8]> {
    let mut slices: Vec<&[u8]> = Vec::with_capacity(fixture.transactions.len());
    let mut index: usize = 0;
    while index < fixture.transactions.len() {
        slices.push(fixture.transactions[index].as_slice());
        index += 1;
    }
    slices
}

fn user_count() -> usize {
    vectors::TRANSACTIONS.len() - vectors::SEQUENCER_COUNT
}

fn user_hash(index: usize) -> B256 {
    hash(vectors::TRANSACTIONS[vectors::SEQUENCER_COUNT + index].2)
}

fn run<S: builder::Source>(fixture: &Fixture, extra: &[&Prestate], pool: &mut S, settings: &BuildSettings) -> SimOutcome {
    let slices = slices_of(&fixture);
    let block = block_of(&vectors::ANCHOR, fixture.extra_data.as_slice(), slices.as_slice(), fixture.senders.as_slice());
    let none: Vec<&[u8]> = Vec::new();
    let parent_block = block_of(&vectors::PARENT, fixture.parent_extra_data.as_slice(), none.as_slice(), &[]);
    let parent = parent_of(&parent_block);
    let attributes = match attributes_of(&block) {
        Some(attributes) => attributes,
        None => panic!("anchor extra data"),
    };
    let mut prestates: Vec<&Prestate> = Vec::new();
    let mut index: usize = 0;
    while index < extra.len() {
        prestates.push(extra[index]);
        index += 1;
    }
    prestates.push(&fixture.prestate);
    let db = WindowDb::merge(vectors::ANCHOR.0, prestates.as_slice(), &fixture.codes, Rc::clone(&fixture.misses));
    let probe = SimProbe::new(Rc::clone(&fixture.misses));
    let config = chainspec::chain_config(chainspec::Chain::BaseMainnet).unwrap();
    simulate(config, db, &probe, &mut NoRoots, &NoClock, &parent, &attributes, pool, settings)
}

fn sealed(outcome: &SimOutcome) -> &BuiltBlock {
    match &outcome.result.outcome {
        Outcome::Sealed(built) => built,
        _ => panic!("build did not seal"),
    }
}

fn insert_user(fixture: &Fixture, pool: &mut Pool, index: usize, arrival: u64) -> B256 {
    let at = vectors::SEQUENCER_COUNT + index;
    match pool.insert_recovered(fixture.transactions[at].as_slice(), &fixture.senders[at], arrival) {
        Ok(id) => id,
        Err(_) => panic!("pool refused a block transaction"),
    }
}

fn position_of(built: &BuiltBlock, _pool: &Pool, wanted: &B256) -> Option<usize> {
    let mut index: usize = 0;
    while index < built.included.len() {
        if built.included[index].hash == *wanted {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn tip_settings() -> BuildSettings {
    BuildSettings {
        order: PlanOrder::TipDescending,
        visible_until: 0xffff_ffff_ffff_ffff,
        gas_limit_cap: None,
        max_uncompressed_block_size: None,
        max_da_tx_size: None,
        max_da_block_size: None,
    }
}

#[test]
fn replaying_a_mainnet_block_reproduces_its_hash_and_fees() {
    let fixture = fixture();
    let slices = slices_of(&fixture);
    let block = block_of(&vectors::ANCHOR, fixture.extra_data.as_slice(), slices.as_slice(), fixture.senders.as_slice());
    let none: Vec<&[u8]> = Vec::new();
    let parent_block = block_of(&vectors::PARENT, fixture.parent_extra_data.as_slice(), none.as_slice(), &[]);
    let parent = parent_of(&parent_block);
    let attributes = match attributes_of(&block) {
        Some(attributes) => attributes,
        None => panic!("anchor extra data"),
    };
    assert!(attributes.sequencer_transactions.len() == vectors::SEQUENCER_COUNT);
    let model = ArrivalModel { seed: 0, slot_ms: 0, jitter_ms: 0, seal_offset_ms: 0, all_visible: true };
    let mut pool = Pool::new();
    assert!(fill_pool(&mut pool, &[&block], &model) == user_count());
    let db = WindowDb::merge(block.number, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses));
    let probe = SimProbe::new(Rc::clone(&fixture.misses));
    let mut roots =
        KnownRoots { roots: SealRoots { state_root: block.state_root, withdrawals_root: block.withdrawals_root } };
    let config = chainspec::chain_config(chainspec::Chain::BaseMainnet).unwrap();
    let outcome =
        simulate(config, db, &probe, &mut roots, &NoClock, &parent, &attributes, &mut pool, &replay_settings());
    let built = sealed(&outcome);
    assert!(outcome.rounds == 1);
    assert!(outcome.state_misses == 0);
    assert!(built.header.gas_used == block.gas_used);
    assert!(built.header.base_fee == block.base_fee);
    assert!(built.header.blob_gas_used == block.blob_gas_used);
    assert!(built.header.transactions_root == block.transactions_root);
    assert!(built.header.receipts_root == block.receipts_root);
    assert!(built.hash == Some(block.hash));
    assert!(built.transaction_count() == vectors::TRANSACTIONS.len());
    let mut index: usize = 0;
    while index < built.receipts.len() {
        assert!(built.receipts[index].gas_used == vectors::TRANSACTIONS[index].3);
        index += 1;
    }
    let stats = &outcome.result.stats;
    assert!(stats.included as usize == user_count());
    assert!(stats.rejected_total() == 0);
    assert!(stats.pool_gas_used == block.gas_used - vectors::SEQUENCER_GAS_USED);
    assert!(stats.fees.priority == U256::from_u128(vectors::ACTUAL_PRIORITY_FEES));
    assert!(stats.fees.base == U256::from_u128(vectors::ACTUAL_BASE_FEES));
    assert!(stats.fees.l1 == U256::from_u128(vectors::ACTUAL_L1_FEES));
    match outcome.reexecution {
        Some(check) => assert!(check.identical()),
        None => assert!(false),
    }
}

#[test]
fn tip_order_keeps_each_sender_in_nonce_order() {
    let fixture = fixture();
    let mut pool = Pool::new();
    let mut index = user_count();
    while index > 0 {
        index -= 1;
        let _ = insert_user(&fixture, &mut pool, index, 0);
    }
    let outcome = run(&fixture, &[], &mut pool, &tip_settings());
    let built = sealed(&outcome);
    assert!(outcome.result.stats.included as usize == user_count());
    assert!(outcome.result.stats.rejected_total() == 0);
    let (first, second) = vectors::SAME_SENDER_PAIR;
    match (position_of(built, &pool, &user_hash(first)), position_of(built, &pool, &user_hash(second))) {
        (Some(first_at), Some(second_at)) => assert!(first_at < second_at),
        _ => assert!(false),
    }
    let mut at: usize = 1;
    while at < built.included.len() {
        let before = builder::effective_tip(&built.included[at - 1], U256::from_u64(vectors::ANCHOR.7));
        let after = builder::effective_tip(&built.included[at], U256::from_u64(vectors::ANCHOR.7));
        let same_sender = built.included[at - 1].sender == built.included[at].sender;
        match (before, after) {
            (Some(before), Some(after)) => assert!(same_sender || !before.lt(after)),
            _ => assert!(false),
        }
        at += 1;
    }
    match outcome.reexecution {
        Some(check) => assert!(check.identical()),
        None => assert!(false),
    }
}

#[test]
fn missing_chain_head_leaves_the_successor_out_as_a_gap() {
    let fixture = fixture();
    let (first, second) = vectors::SAME_SENDER_PAIR;
    let mut pool = Pool::new();
    let mut index: usize = 0;
    while index < user_count() {
        if index != first {
            let _ = insert_user(&fixture, &mut pool, index, 0);
        }
        index += 1;
    }
    let outcome = run(&fixture, &[], &mut pool, &replay_settings());
    let built = sealed(&outcome);
    let stats = &outcome.result.stats;
    assert!(stats.rejected_total() == 0);
    assert!(stats.unreached == 1);
    assert!(stats.included as usize == user_count() - 2);
    assert!(stats.executed == stats.included);
    assert!(position_of(built, &pool, &user_hash(second)).is_none());
    assert!(pool.holds(&user_hash(second)) && pool.refused(&user_hash(second)).is_none());
    assert!(!pool.inner().is_ready(&user_hash(second)));
}

#[test]
fn rejected_chain_head_drops_its_tail() {
    let fixture = fixture();
    let (first, second) = vectors::SAME_SENDER_PAIR;
    let mut pool = Pool::new();
    let head = insert_user(&fixture, &mut pool, first, 0);
    let tail = insert_user(&fixture, &mut pool, second, 0);
    let mut sequencer_bytes: usize = 0;
    let mut index: usize = 0;
    while index < vectors::SEQUENCER_COUNT {
        sequencer_bytes += fixture.transactions[index].len();
        index += 1;
    }
    let head_len = fixture.transactions[vectors::SEQUENCER_COUNT + first].len();
    assert!(fixture.transactions[vectors::SEQUENCER_COUNT + second].len() < head_len);
    let mut settings = replay_settings();
    settings.max_uncompressed_block_size = Some((sequencer_bytes + head_len - 1) as u64);
    let outcome = run(&fixture, &[], &mut pool, &settings);
    let built = sealed(&outcome);
    let stats = &outcome.result.stats;
    assert!(stats.rejected_for(RejectReason::UncompressedSizeLimit) == 1);
    assert!(stats.rejected_total() == 1 && stats.unreached == 1);
    assert!(stats.included == 0 && stats.executed == 0);
    assert!(built.header.gas_used == vectors::SEQUENCER_GAS_USED);
    assert!(pool.holds(&head) && pool.holds(&tail));
    settings.max_uncompressed_block_size = Some((sequencer_bytes + head_len) as u64);
    let roomier = run(&fixture, &[], &mut pool, &settings);
    assert!(roomier.result.stats.included == 1);
    assert!(roomier.result.stats.rejected_for(RejectReason::UncompressedSizeLimit) == 1);
    assert!(sealed(&roomier).included[0].hash == head);
}

#[test]
fn gas_cap_skips_what_does_not_fit_and_stops_when_full() {
    let fixture = fixture();
    let mut pool = Pool::new();
    let mut index: usize = 0;
    while index < user_count() {
        let _ = insert_user(&fixture, &mut pool, index, 0);
        index += 1;
    }
    let mut settings = replay_settings();
    settings.gas_limit_cap = Some(vectors::GAS_CAP);
    let outcome = run(&fixture, &[], &mut pool, &settings);
    let built = sealed(&outcome);
    let stats = &outcome.result.stats;
    assert!(built.included.len() == vectors::GAS_CAP_INCLUDED.len());
    index = 0;
    while index < built.included.len() {
        assert!(built.included[index].hash == user_hash(vectors::GAS_CAP_INCLUDED[index]));
        index += 1;
    }
    assert!(stats.rejected_for(RejectReason::BlockGasLimit) == 0);
    assert!(stats.unreached == vectors::GAS_CAP_UNREACHED + vectors::GAS_CAP_CHAIN_DROPPED + vectors::GAS_CAP_OVER_LIMIT);
    assert!(built.header.gas_used == vectors::GAS_CAP_GAS_USED);
    assert!(built.header.gas_used <= vectors::GAS_CAP);
    match outcome.reexecution {
        Some(check) => assert!(check.identical()),
        None => assert!(false),
    }
}

#[test]
fn stale_nonce_is_rejected_once_then_served_from_the_cache() {
    let fixture = fixture();
    let mut pool = Pool::new();
    let stale_raw = unhex(vectors::STALE.0);
    let stale = match pool.insert(stale_raw.as_slice(), 0) {
        Ok(id) => id,
        Err(_) => panic!("stale transaction refused"),
    };
    assert!(stale == hash(vectors::STALE.2));
    let mut index: usize = 0;
    while index < user_count() {
        let _ = insert_user(&fixture, &mut pool, index, 0);
        index += 1;
    }
    let first = run(&fixture, &[], &mut pool, &tip_settings());
    assert!(first.result.stats.rejected_for(RejectReason::NonceTooLow) == 1);
    assert!(first.result.stats.rejected_total() == 1);
    assert!(first.result.stats.included as usize == user_count());
    assert!(first.result.stats.executed as usize == user_count());
    assert!(pool.refused(&hash(vectors::STALE.2)) == Some(RejectReason::NonceTooLow) && !pool.holds(&stale));
    let second = run(&fixture, &[], &mut pool, &tip_settings());
    assert!(second.result.stats.rejected_total() == 0);
    assert!(second.result.stats.included as usize == user_count());
    assert!(sealed(&first).header.receipts_root == sealed(&second).header.receipts_root);
}

#[test]
fn sender_funded_in_a_later_block_cannot_pay_yet() {
    let fixture = fixture();
    let (raw, sender, exists, balance, nonce) = vectors::UNFUNDED;
    let mut later = Prestate::new(vectors::UNFUNDED_FIRST_TOUCH_BLOCK);
    let state = if exists {
        Some(AccountState { balance: word(balance), nonce, code_hash: evm::KECCAK_EMPTY })
    } else {
        None
    };
    later.accounts.push((address(sender), state));
    let mut pool = Pool::new();
    let raw_bytes = unhex(raw);
    let id = match pool.insert(raw_bytes.as_slice(), 0) {
        Ok(id) => id,
        Err(_) => panic!("unfunded transaction refused"),
    };
    let outcome = run(&fixture, &[&later], &mut pool, &tip_settings());
    assert!(pool.get(&id).is_some_and(|tx| tx.sender == address(sender) && tx.nonce == nonce));
    let built = sealed(&outcome);
    let stats = &outcome.result.stats;
    assert!(stats.rejected_for(RejectReason::InsufficientFunds) == 1);
    assert!(stats.rejected_total() == 1);
    assert!(stats.included == 0 && stats.executed == 0);
    assert!(outcome.state_misses == 0);
    assert!(built.header.gas_used == vectors::SEQUENCER_GAS_USED);
    assert!(pool.refused(&id).is_none());
}

#[test]
fn window_state_takes_each_key_from_the_first_block_that_touched_it() {
    let fixture = fixture();
    let mut later = Prestate::new(vectors::MERGE_LATER_BLOCK);
    let mut index: usize = 0;
    while index < vectors::MERGE_STORAGE_CONFLICTS.len() {
        let (account, slot, _, value) = vectors::MERGE_STORAGE_CONFLICTS[index];
        later.storage.push((address(account), word(slot), word(value)));
        index += 1;
    }
    index = 0;
    while index < vectors::MERGE_STORAGE_ONLY_LATER.len() {
        let (account, slot, value) = vectors::MERGE_STORAGE_ONLY_LATER[index];
        later.storage.push((address(account), word(slot), word(value)));
        index += 1;
    }
    index = 0;
    while index < vectors::MERGE_ACCOUNT_CONFLICTS.len() {
        let (account, _, _, balance, nonce) = vectors::MERGE_ACCOUNT_CONFLICTS[index];
        let state = AccountState { balance: word(balance), nonce, code_hash: evm::KECCAK_EMPTY };
        later.accounts.push((address(account), Some(state)));
        index += 1;
    }
    let anchor = vectors::ANCHOR.0;
    let mut order: usize = 0;
    while order < 2 {
        let db = if order == 0 {
            WindowDb::merge(anchor, &[&fixture.prestate, &later], &fixture.codes, Rc::clone(&fixture.misses))
        } else {
            WindowDb::merge(anchor, &[&later, &fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses))
        };
        index = 0;
        while index < vectors::MERGE_STORAGE_CONFLICTS.len() {
            let (account, slot, value, later_value) = vectors::MERGE_STORAGE_CONFLICTS[index];
            assert!(word(value) != word(later_value));
            assert!(db.slot(&address(account), word(slot)) == Some(word(value)));
            index += 1;
        }
        index = 0;
        while index < vectors::MERGE_STORAGE_ONLY_LATER.len() {
            let (account, slot, value) = vectors::MERGE_STORAGE_ONLY_LATER[index];
            assert!(db.slot(&address(account), word(slot)) == Some(word(value)));
            index += 1;
        }
        index = 0;
        while index < vectors::MERGE_ACCOUNT_CONFLICTS.len() {
            let (account, balance, nonce, later_balance, later_nonce) = vectors::MERGE_ACCOUNT_CONFLICTS[index];
            assert!(word(balance) != word(later_balance) || nonce != later_nonce);
            match db.account(&address(account)) {
                Some(Some(info)) => assert!(info.balance == word(balance) && info.nonce == nonce),
                _ => assert!(false),
            }
            index += 1;
        }
        order += 1;
    }
    let db = WindowDb::merge(
        vectors::MERGE_LATER_BLOCK,
        &[&fixture.prestate, &later],
        &fixture.codes,
        Rc::clone(&fixture.misses),
    );
    index = 0;
    while index < vectors::MERGE_STORAGE_CONFLICTS.len() {
        let (account, slot, _, later_value) = vectors::MERGE_STORAGE_CONFLICTS[index];
        assert!(db.slot(&address(account), word(slot)) == Some(word(later_value)));
        index += 1;
    }
    assert!(db.account_count() == vectors::MERGE_ACCOUNT_CONFLICTS.len());
}

#[test]
fn transactions_of_the_next_slot_are_visible_only_if_they_arrived_before_sealing() {
    let fixture = fixture();
    let model = ArrivalModel {
        seed: vectors::JITTER_SEED,
        slot_ms: 200,
        jitter_ms: vectors::JITTER_MS,
        seal_offset_ms: vectors::SEAL_OFFSET_MS,
        all_visible: false,
    };
    let next_slot_ms = vectors::ANCHOR.4 + 200;
    let mut pool = Pool::new();
    let mut index: usize = 0;
    while index < user_count() {
        let arrival = arrival_ms(&model, next_slot_ms, &user_hash(index));
        assert!(arrival == next_slot_ms - 200 - vectors::JITTERS[index]);
        let _ = insert_user(&fixture, &mut pool, index, arrival);
        index += 1;
    }
    let mut settings = replay_settings();
    settings.visible_until = visible_until_ms(&model, vectors::ANCHOR.4);
    let outcome = run(&fixture, &[], &mut pool, &settings);
    let stats = &outcome.result.stats;
    assert!(vectors::HIDDEN_FROM_PREVIOUS_SLOT > 0);
    assert!(stats.not_visible == vectors::HIDDEN_FROM_PREVIOUS_SLOT);
    assert!(stats.considered as usize == user_count() - vectors::HIDDEN_FROM_PREVIOUS_SLOT as usize);
    assert!(stats.included + stats.rejected_total() + stats.unreached == stats.considered);
    let built = sealed(&outcome);
    index = 0;
    while index < built.included.len() {
        assert!(pool.arrival(&built.included[index].hash).unwrap() <= settings.visible_until);
        index += 1;
    }
}

struct DiffDb {
    base: WindowDb,
    accounts: keyed::HashMap<Address, Option<evm::AccountInfo>>,
    storage: keyed::HashMap<(Address, [u64; 4]), U256>,
    wiped: keyed::HashSet<Address>,
    codes: keyed::HashMap<B256, Rc<evm::Bytecode>>,
}

impl DiffDb {
    fn new(base: WindowDb) -> DiffDb {
        DiffDb {
            base,
            accounts: keyed::HashMap::default(),
            storage: keyed::HashMap::default(),
            wiped: keyed::HashSet::default(),
            codes: keyed::HashMap::default(),
        }
    }

    fn apply(&mut self, diff: &evm::StateDiff) {
        for (hash, code) in diff.code.iter() {
            self.codes.insert(*hash, Rc::clone(code));
        }
        for address in diff.destroyed.iter() {
            self.wiped.insert(*address);
            self.storage.retain(|key, _| key.0 != *address);
            self.accounts.insert(*address, None);
        }
        for account in diff.accounts.iter() {
            if account.storage_wiped {
                self.wiped.insert(account.address);
                self.storage.retain(|key, _| key.0 != account.address);
            }
            self.accounts.insert(account.address, Some(account.info));
            for (slot, value) in account.storage.iter() {
                self.storage.insert((account.address, slot.0), *value);
            }
        }
    }
}

impl evm::Database for DiffDb {
    fn basic(&mut self, address: &Address) -> Option<evm::AccountInfo> {
        match self.accounts.get(address) {
            Some(found) => *found,
            None => self.base.basic(address),
        }
    }

    fn code_by_hash(&mut self, code_hash: &B256) -> Rc<evm::Bytecode> {
        match self.codes.get(code_hash) {
            Some(code) => Rc::clone(code),
            None => self.base.code_by_hash(code_hash),
        }
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        match self.storage.get(&(*address, slot.0)) {
            Some(value) => *value,
            None if self.wiped.contains(address) => U256::ZERO,
            None => self.base.storage(address, slot),
        }
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.base.block_hash(number)
    }

    fn has_storage(&mut self, address: &Address) -> bool {
        self.base.has_storage(address)
    }
}

fn user_pool(fixture: &Fixture, from: usize, to: usize) -> Pool {
    let mut pool = Pool::new();
    let mut index = from;
    while index < to {
        let _ = insert_user(fixture, &mut pool, index, index as u64);
        index += 1;
    }
    pool
}

fn touched(diff: &evm::StateDiff, addresses: &mut Vec<Address>, slots: &mut Vec<(Address, U256)>) {
    for account in diff.accounts.iter() {
        addresses.push(account.address);
        for (slot, _) in account.storage.iter() {
            slots.push((account.address, *slot));
        }
    }
    for address in diff.destroyed.iter() {
        addresses.push(*address);
    }
}

#[test]
fn extending_a_sealed_block_matches_building_it_whole() {
    use evm::Database;
    let fixture = fixture();
    let users = user_count();
    let mut whole_pool = user_pool(&fixture, 0, users);
    let whole_outcome = run(&fixture, &[], &mut whole_pool, &replay_settings());
    let whole = sealed(&whole_outcome);
    let cuts = [0, users / 3, (2 * users) / 3, users];
    let mut first_pool = user_pool(&fixture, cuts[0], cuts[1]);
    let first_outcome = run(&fixture, &[], &mut first_pool, &replay_settings());
    let first_fees = first_outcome.result.stats.fees;
    let mut first = match first_outcome.result.outcome {
        Outcome::Sealed(built) => built,
        _ => panic!("first part did not seal"),
    };
    let mut continuation = builder::Continuation::start(&mut first, first_fees);
    let mut layered = DiffDb::new(WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses)));
    layered.apply(&first.state);
    let mut addresses: Vec<Address> = Vec::new();
    let mut slots: Vec<(Address, U256)> = Vec::new();
    touched(&first.state, &mut addresses, &mut slots);
    let slices = slices_of(&fixture);
    let block = block_of(&vectors::ANCHOR, fixture.extra_data.as_slice(), slices.as_slice(), fixture.senders.as_slice());
    let none: Vec<&[u8]> = Vec::new();
    let parent_block = block_of(&vectors::PARENT, fixture.parent_extra_data.as_slice(), none.as_slice(), &[]);
    let parent = parent_of(&parent_block);
    let attributes = attributes_of(&block).unwrap();
    let config = chainspec::chain_config(chainspec::Chain::BaseMainnet).unwrap();
    let probe = SimProbe::new(Rc::clone(&fixture.misses));
    let mut deltas: Vec<evm::StateDiff> = Vec::new();
    let mut step = 1;
    while step < 3 {
        let mut pool = user_pool(&fixture, cuts[step], cuts[step + 1]);
        let result = builder::extend(config, layered, &probe, &NoClock, &parent, &attributes, &mut continuation, &mut pool, &replay_settings());
        layered = result.db.unwrap();
        match result.outcome {
            builder::Extension::Extended { state, appended } => {
                assert_eq!(appended, cuts[step + 1] - cuts[step]);
                touched(&state, &mut addresses, &mut slots);
                layered.apply(&state);
                deltas.push(state);
            }
            builder::Extension::Failed(error) => panic!("extend failed {:?}", error),
        }
        step += 1;
    }
    assert!(continuation.transaction_bytes == whole.transaction_bytes);
    assert!(continuation.transaction_spans == whole.transaction_spans);
    assert!(continuation.header.transactions_root == block.transactions_root);
    assert!(continuation.header.receipts_root == block.receipts_root);
    assert!(continuation.header.gas_used == block.gas_used);
    assert!(continuation.header.blob_gas_used == block.blob_gas_used);
    assert!(continuation.header.logs_bloom == whole.header.logs_bloom);
    assert!(continuation.fees.priority == U256::from_u128(vectors::ACTUAL_PRIORITY_FEES));
    assert!(continuation.fees.base == U256::from_u128(vectors::ACTUAL_BASE_FEES));
    assert!(continuation.fees.l1 == U256::from_u128(vectors::ACTUAL_L1_FEES));
    let mut reference = DiffDb::new(WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses)));
    reference.apply(&whole.state);
    touched(&whole.state, &mut addresses, &mut slots);
    assert!(addresses.len() >= users && slots.len() > 0);
    let mut merged = first.state;
    for delta in deltas {
        assert!(merged.absorb(delta));
    }
    let mut absorbed = DiffDb::new(WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses)));
    absorbed.apply(&merged);
    for address in addresses.iter() {
        let expected = reference.basic(address);
        assert_eq!(layered.basic(address), expected, "account {:?}", address);
        assert_eq!(absorbed.basic(address), expected, "absorbed account {:?}", address);
    }
    for (address, slot) in slots.iter() {
        let expected = reference.storage(address, slot);
        assert_eq!(layered.storage(address, slot), expected);
        assert_eq!(absorbed.storage(address, slot), expected);
    }
}

struct Withholding<P> {
    inner: P,
    every: usize,
}

impl<D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Withholding<P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(
        &self,
        executor: &mut executor::BlockExecutor<'_, D, N>,
        transactions: &[&[u8]],
        senders: &[Address],
        stats: &mut builder::SpeculationStats,
    ) -> Vec<Option<executor::Speculation>> {
        let mut speculations = self.inner.speculate(executor, transactions, senders, stats);
        let mut index: usize = 0;
        while index < speculations.len() {
            if index % self.every == self.every - 1 {
                speculations[index] = None;
            }
            index += 1;
        }
        speculations
    }
}

struct Isolated<P> {
    inner: P,
}

impl<D: evm::Database, N: evm::NativeSet, P: builder::Speculator<D, N>> builder::Speculator<D, N> for Isolated<P> {
    fn budget(&self, gas_remaining: u64) -> u64 {
        self.inner.budget(gas_remaining)
    }

    fn speculate(
        &self,
        executor: &mut executor::BlockExecutor<'_, D, N>,
        transactions: &[&[u8]],
        senders: &[Address],
        stats: &mut builder::SpeculationStats,
    ) -> Vec<Option<executor::Speculation>> {
        let mut speculations: Vec<Option<executor::Speculation>> = Vec::with_capacity(transactions.len());
        let mut index: usize = 0;
        while index < transactions.len() {
            let mut one = self.inner.speculate(executor, &transactions[index..index + 1], &senders[index..index + 1], stats);
            speculations.push(one.pop().unwrap_or(None));
            index += 1;
        }
        speculations
    }
}

struct Reseal {
    layered: Option<DiffDb>,
    continuation: builder::Continuation,
    pool: Pool,
    first: evm::StateDiff,
    deltas: Vec<evm::StateDiff>,
    appended: Vec<usize>,
    deferred: Vec<u32>,
    stale: Vec<u32>,
    unfinished: Vec<u32>,
    committed: u32,
}

fn first_seal(fixture: &Fixture, users: &[usize]) -> Reseal {
    let mut pool = Pool::new();
    for user in users.iter() {
        let _ = insert_user(fixture, &mut pool, *user, *user as u64);
    }
    let outcome = run(fixture, &[], &mut pool, &replay_settings());
    let fees = outcome.result.stats.fees;
    let mut first = match outcome.result.outcome {
        Outcome::Sealed(built) => built,
        _ => panic!("first part did not seal"),
    };
    let continuation = builder::Continuation::start(&mut first, fees);
    let mut layered = DiffDb::new(WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses)));
    layered.apply(&first.state);
    Reseal { layered: Some(layered), continuation, pool, first: first.state, deltas: Vec::new(), appended: Vec::new(), deferred: Vec::new(), stale: Vec::new(), unfinished: Vec::new(), committed: 0 }
}

fn reseal_with<P: builder::Speculator<DiffDb, SimProbe>>(fixture: &Fixture, reseal: &mut Reseal, users: &[usize], speculator: &P, inclusion: builder::Inclusion) {
    for user in users.iter() {
        let _ = insert_user(fixture, &mut reseal.pool, *user, *user as u64);
    }
    let slices = slices_of(fixture);
    let block = block_of(&vectors::ANCHOR, fixture.extra_data.as_slice(), slices.as_slice(), fixture.senders.as_slice());
    let none: Vec<&[u8]> = Vec::new();
    let parent_block = block_of(&vectors::PARENT, fixture.parent_extra_data.as_slice(), none.as_slice(), &[]);
    let parent = parent_of(&parent_block);
    let attributes = attributes_of(&block).unwrap();
    let config = chainspec::chain_config(chainspec::Chain::BaseMainnet).unwrap();
    let probe = SimProbe::new(Rc::clone(&fixture.misses));
    let layered = reseal.layered.take().unwrap();
    let result = builder::extend_with(config, layered, &probe, &NoClock, &parent, &attributes, &mut reseal.continuation, &mut reseal.pool, &replay_settings(), speculator, inclusion);
    let mut layered = result.db.unwrap();
    match result.outcome {
        builder::Extension::Extended { state, appended } => {
            layered.apply(&state);
            reseal.deltas.push(state);
            reseal.appended.push(appended);
            reseal.deferred.push(result.stats.deferred);
            reseal.stale.push(result.stats.speculation.stale);
            reseal.unfinished.push(result.stats.speculation.unfinished);
            reseal.committed += result.stats.speculation.committed;
        }
        builder::Extension::Failed(error) => panic!("extend failed {:?}", error),
    }
    reseal.layered = Some(layered);
}

fn assert_whole(fixture: &Fixture, reseal: Reseal) {
    let users = user_count();
    let mut whole_pool = user_pool(fixture, 0, users);
    let whole_outcome = run(fixture, &[], &mut whole_pool, &replay_settings());
    let whole = sealed(&whole_outcome);
    let slices = slices_of(fixture);
    let block = block_of(&vectors::ANCHOR, fixture.extra_data.as_slice(), slices.as_slice(), fixture.senders.as_slice());
    let continuation = &reseal.continuation;
    assert!(continuation.transaction_bytes == whole.transaction_bytes);
    assert!(continuation.transaction_spans == whole.transaction_spans);
    assert!(continuation.header.transactions_root == block.transactions_root);
    assert!(continuation.header.receipts_root == block.receipts_root);
    assert!(continuation.header.gas_used == block.gas_used);
    assert!(continuation.header.blob_gas_used == block.blob_gas_used);
    assert!(continuation.header.logs_bloom == whole.header.logs_bloom);
    assert!(continuation.fees.priority == U256::from_u128(vectors::ACTUAL_PRIORITY_FEES));
    assert!(continuation.fees.base == U256::from_u128(vectors::ACTUAL_BASE_FEES));
    assert!(continuation.fees.l1 == U256::from_u128(vectors::ACTUAL_L1_FEES));
    let mut addresses: Vec<Address> = Vec::new();
    let mut slots: Vec<(Address, U256)> = Vec::new();
    touched(&whole.state, &mut addresses, &mut slots);
    touched(&reseal.first, &mut addresses, &mut slots);
    for delta in reseal.deltas.iter() {
        touched(delta, &mut addresses, &mut slots);
    }
    let mut reference = DiffDb::new(WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses)));
    reference.apply(&whole.state);
    let mut layered = reseal.layered.unwrap();
    use evm::Database;
    for address in addresses.iter() {
        assert_eq!(layered.basic(address), reference.basic(address), "account {:?}", address);
    }
    for (address, slot) in slots.iter() {
        assert_eq!(layered.storage(address, slot), reference.storage(address, slot));
    }
}

fn assert_each_once(fixture: &Fixture, reseal: &Reseal) {
    let users = user_count();
    let mut seen: keyed::HashSet<Vec<u8>> = keyed::HashSet::default();
    let mut index: usize = 0;
    while index < reseal.continuation.transaction_spans.len() {
        let (at, len) = reseal.continuation.transaction_spans[index];
        assert!(seen.insert(reseal.continuation.transaction_bytes[at..at + len].to_vec()));
        index += 1;
    }
    let mut user: usize = 0;
    while user < users {
        let raw = &fixture.transactions[vectors::SEQUENCER_COUNT + user];
        assert!(seen.contains(raw), "user transaction {} missing", user);
        user += 1;
    }
}

fn adjacent_pair(fixture: &Fixture) -> usize {
    let mut index: usize = 1;
    while index + 2 < user_count() {
        let at = vectors::SEQUENCER_COUNT + index;
        if fixture.senders[at] == fixture.senders[at + 1] {
            return index;
        }
        index += 1;
    }
    panic!("fixture has no adjacent same-sender pair");
}

#[test]
fn resealing_one_kept_pool_with_speculation_matches_building_it_whole() {
    let fixture = fixture();
    let users = user_count();
    let gap = adjacent_pair(&fixture);
    let window = WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses));
    let shared = window.shared();
    let speculator = builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 4, budget_percent: 1000 };
    let mut first: Vec<usize> = (0..gap).collect();
    first.push(gap + 1);
    let mut reseal = first_seal(&fixture, first.as_slice());
    let middle = gap + (users - gap) / 2;
    let mut later: Vec<usize> = vec![gap];
    later.extend(gap + 2..middle);
    reseal_with(&fixture, &mut reseal, later.as_slice(), &speculator, builder::Inclusion::Exact);
    reseal_with(&fixture, &mut reseal, &[], &speculator, builder::Inclusion::Exact);
    let rest: Vec<usize> = (middle..users).collect();
    reseal_with(&fixture, &mut reseal, rest.as_slice(), &speculator, builder::Inclusion::Covered);
    assert_eq!(reseal.appended, vec![middle - gap, 0, users - middle]);
    assert_eq!(reseal.deferred, vec![0, 0, 0]);
    assert!(reseal.committed > 0);
    assert_whole(&fixture, reseal);
}

#[test]
fn covered_reseal_defers_what_speculation_missed_and_takes_it_next() {
    let fixture = fixture();
    let users = user_count();
    let window = WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses));
    let shared = window.shared();
    let speculator = builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 4, budget_percent: 1000 };
    let withholding = Withholding { inner: builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 4, budget_percent: 1000 }, every: 5 };
    let cut = users / 3;
    let first: Vec<usize> = (0..cut).collect();
    let mut reseal = first_seal(&fixture, first.as_slice());
    let rest: Vec<usize> = (cut..users).collect();
    reseal_with(&fixture, &mut reseal, rest.as_slice(), &withholding, builder::Inclusion::Covered);
    let deferred = reseal.deferred[0] as usize;
    assert!(deferred > 0);
    assert!(reseal.appended[0] + deferred <= users - cut);
    assert!(reseal.appended[0] > 0);
    reseal_with(&fixture, &mut reseal, &[], &builder::NoSpeculation, builder::Inclusion::Covered);
    assert_eq!(reseal.appended[1], 0);
    assert_eq!(reseal.deferred[1] as usize, deferred);
    reseal_with(&fixture, &mut reseal, &[], &speculator, builder::Inclusion::Exact);
    assert_eq!(reseal.deferred[2], 0);
    assert_eq!(reseal.appended[0] + reseal.appended[2], users - cut);
    assert_each_once(&fixture, &reseal);
}

#[test]
fn covered_reseal_defers_stale_speculations_instead_of_executing_them() {
    let fixture = fixture();
    let users = user_count();
    let gap = adjacent_pair(&fixture);
    let window = WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses));
    let shared = window.shared();
    let speculator = builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 4, budget_percent: 1000 };
    let isolated = Isolated { inner: builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 4, budget_percent: 1000 } };
    let first: Vec<usize> = (0..gap).collect();
    let mut reseal = first_seal(&fixture, first.as_slice());
    let rest: Vec<usize> = (gap..users).collect();
    reseal_with(&fixture, &mut reseal, rest.as_slice(), &isolated, builder::Inclusion::Covered);
    assert!(reseal.stale[0] > 0);
    assert!(reseal.deferred[0] >= reseal.stale[0]);
    assert!(reseal.appended[0] < users - gap);
    reseal_with(&fixture, &mut reseal, &[], &speculator, builder::Inclusion::Exact);
    assert_eq!(reseal.deferred[1], 0);
    assert_eq!(reseal.appended[0] + reseal.appended[1], users - gap);
    assert_each_once(&fixture, &reseal);
}

#[test]
fn covered_reseals_tell_an_invalid_transaction_from_an_unfinished_one() {
    let fixture = fixture();
    let pair = adjacent_pair(&fixture);
    let window = WindowDb::merge(vectors::ANCHOR.0, &[&fixture.prestate], &fixture.codes, Rc::clone(&fixture.misses));
    let shared = window.shared();
    let isolated = Isolated { inner: builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 1, budget_percent: 1000 } };
    let withholding = Withholding { inner: builder::Parallel { base: &*shared, lanes: &ProbeLanes, workers: 1, budget_percent: 1000 }, every: 1 };
    let first: Vec<usize> = (0..pair).collect();
    let mut reseal = first_seal(&fixture, first.as_slice());
    reseal_with(&fixture, &mut reseal, &[pair, pair + 1], &isolated, builder::Inclusion::Covered);
    reseal_with(&fixture, &mut reseal, &[], &withholding, builder::Inclusion::Covered);
    reseal_with(&fixture, &mut reseal, &[], &isolated, builder::Inclusion::Exact);
    assert_eq!(reseal.appended, vec![1, 0, 1]);
    assert_eq!(reseal.deferred, vec![1, 1, 0]);
    assert_eq!(reseal.stale, vec![1, 0, 0]);
    assert_eq!(reseal.unfinished, vec![0, 1, 0]);
}

fn hashes_of(outcome: &SimOutcome) -> Vec<B256> {
    sealed(outcome).included.iter().map(|tx| tx.hash).collect()
}

#[test]
fn the_live_pool_gives_a_second_block_what_it_gave_the_first() {
    let fixture = fixture();
    let mut pool = user_pool(&fixture, 0, user_count());
    let settings = tip_settings();
    let first = hashes_of(&run(&fixture, &[], &mut pool, &settings));
    assert!(!first.is_empty());
    let again = hashes_of(&run(&fixture, &[], pool.live(), &settings));
    assert_eq!(again, first);
}

#[test]
fn a_transaction_that_can_never_run_leaves_the_live_pool() {
    let fixture = fixture();
    let mut pool = user_pool(&fixture, 0, user_count());
    let settings = tip_settings();
    let first = hashes_of(&run(&fixture, &[], &mut pool, &settings));
    let model = pool.get(&first[0]).unwrap();
    let broken = txpool::Vetted {
        raw: vec![2, 0xc0],
        hash: [7u8; 32],
        sender: [9u8; 20],
        kind: model.kind,
        nonce: 0,
        gas_limit: model.gas_limit,
        least_gas: model.least_gas,
        fee: model.fee.saturating_mul(1000),
        tip: model.fee.saturating_mul(1000),
        blob_fee: 0,
        blobs: 0,
        cost: U256::from_u64(1),
        leaf: None,
        authorities: Vec::new(),
        sidecar: None,
        size: 2,
        transfer: None,
    };
    let rich = txpool::Account { nonce: 0, balance: U256::MAX, code: txpool::Code::Empty };
    assert!(pool.live().insert(std::sync::Arc::new(broken), Some(rich), false).is_ok());
    assert!(pool.live().holds(&[7u8; 32]));
    let again = hashes_of(&run(&fixture, &[], pool.live(), &settings));
    assert_eq!(again, first);
    assert!(!pool.live().holds(&[7u8; 32]));
}

#[test]
fn data_limits_keep_transactions_out_of_a_block_and_in_the_pool() {
    let fixture = fixture();
    let mut pool = user_pool(&fixture, 0, user_count());
    let whole = hashes_of(&run(&fixture, &[], &mut pool, &tip_settings()));
    assert!(whole.len() > 2);
    let mut small = tip_settings();
    small.max_da_tx_size = Some(1);
    let mut pool = user_pool(&fixture, 0, user_count());
    assert!(hashes_of(&run(&fixture, &[], &mut pool, &small)).is_empty());
    assert!(pool.holds(&whole[0]));
    let mut short = tip_settings();
    short.max_da_block_size = Some(250);
    let mut pool = user_pool(&fixture, 0, user_count());
    let some = hashes_of(&run(&fixture, &[], &mut pool, &short));
    assert!(!some.is_empty() && some.len() < whole.len());
    assert!(whole.iter().all(|hash| pool.holds(hash)));
}
