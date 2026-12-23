use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, RwLock};

use coil::io::path;
use coil::{BlockInfo, ChangeSet, CheckpointEvent, Store};
use rootd::{Lookout, RootState};
use evm::{AccountDiff, AccountInfo, Address, Bytecode, StateDiff, B256, KECCAK_EMPTY};
use sys::numbers::AT_FDCWD;
use sysraw::PageBacking;
use u256::U256;

use crate::commit::changes_from_diff;
use crate::tail::{BlockChanges, Fault, Layer, Tail, TailReader, UndoneChanges, View};

const ADDRESSES: u64 = 24;
const SLOTS: u64 = 40;
const HEAVY_SLOTS: u64 = 900;

type Contract = (AccountInfo, BTreeMap<u64, U256>);

#[derive(Clone, Default)]
struct World {
    root: B256,
    accounts: BTreeMap<u64, Contract>,
}

fn slots_of(index: u64) -> u64 {
    if index == 0 { HEAVY_SLOTS } else { SLOTS }
}

struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % limit
    }
}

fn address_of(index: u64) -> Address {
    let mut address = [0x5au8; 20];
    address[12..20].copy_from_slice(&index.to_be_bytes());
    address
}

fn block_hash(serial: u64) -> B256 {
    keccak::keccak256(&serial.to_be_bytes())
}

fn code_of(seed: u64) -> Vec<u8> {
    [vec![0x60u8, 0x00], seed.to_be_bytes().to_vec()].concat()
}

fn roll_block(world: &mut World, dice: &mut Dice, serial: u64) -> StateDiff {
    let mut diff = StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() };
    let first = dice.below(ADDRESSES);
    for step in 0..5u64 {
        let index = (first + step * 5) % ADDRESSES;
        let address = address_of(index);
        let known = world.accounts.remove(&index);
        let fate = dice.below(10);
        if fate == 0 && known.is_some() {
            diff.destroyed.push(address);
            continue;
        }
        let storage_wiped = known.as_ref().map_or(true, |(_, slots)| slots.values().all(|value| value.is_zero()));
        let (mut info, mut slots) = known.unwrap_or((AccountInfo { balance: U256::ZERO, nonce: 0, code_hash: KECCAK_EMPTY }, BTreeMap::new()));
        if storage_wiped {
            slots.clear();
        }
        info.balance = U256::from_u64(serial * 1000 + index);
        info.nonce += 1;
        if fate < 3 {
            let code = code_of(serial * 100 + index);
            info.code_hash = keccak::keccak256(code.as_slice());
            diff.code.push((info.code_hash, Rc::new(Bytecode::new(code.as_slice()))));
        }
        let mut storage: Vec<(U256, U256)> = Vec::new();
        let base = dice.below(slots_of(index));
        for slot in 0..dice.below(if index == 0 { 60 } else { 6 }) {
            let slot = (base + slot * 3) % slots_of(index);
            let value = if dice.below(4) == 0 { U256::ZERO } else { U256::from_u64(serial * 10_000 + slot + 1) };
            storage.push((U256::from_u64(slot), value));
            slots.insert(slot, value);
        }
        diff.accounts.push(AccountDiff { address, info, storage, storage_wiped });
        world.accounts.insert(index, (info, slots));
    }
    diff
}

enum Update {
    Block(u64, BlockChanges, World),
    Rewind(u64, u64, UndoneChanges, World),
    Checkpoint(CheckpointEvent),
}

type Published = (View, Arc<World>);

fn publish(shared: &RwLock<Published>, tail: &Tail, world: &Arc<World>) {
    *shared.write().unwrap() = (tail.view(), Arc::clone(world));
}

fn compare(reader: &TailReader, shared: &RwLock<Published>, dice: &mut Dice) -> Result<(), Fault> {
    let (view, world) = shared.read().unwrap().clone();
    let latest = || Arc::clone(shared.read().unwrap().0.checkpoint());
    assert!(view.is_whole());
    assert!(view.layers() < 20);
    for _ in 0..8 {
        let index = dice.below(ADDRESSES);
        let address = address_of(index);
        let slot = dice.below(SLOTS);
        let info = reader.account(&view, &address, &latest)?;
        let value = reader.slot(&view, &address, &U256::from_u64(slot).to_be_bytes(), &latest)?;
        match world.accounts.get(&index) {
            Some((expected, slots)) => {
                assert_eq!(info, Some(*expected));
                assert_eq!(value, slots.get(&slot).copied().unwrap_or(U256::ZERO));
                assert_eq!(keccak::keccak256(reader.code(&view, &expected.code_hash)?.as_slice()), expected.code_hash);
            }
            None => assert_eq!((info, value), (None, U256::ZERO)),
        }
    }
    Ok(())
}

fn root_config() -> rootd::Config {
    let mut config = rootd::Config::new();
    (config.account_leaves, config.storage_leaves) = (1, 1);
    config.arena_bytes = 64 << 20;
    config.backing = PageBacking::Base;
    config
}

fn prove(reader: &TailReader, shared: &RwLock<Published>, lookout: &Lookout, dice: &mut Dice, deep: &AtomicU64) -> Result<(), Fault> {
    let (view, world) = shared.read().unwrap().clone();
    let latest = || Arc::clone(shared.read().unwrap().0.checkpoint());
    let index = if dice.below(3) == 0 { 0 } else { dice.below(ADDRESSES + 6) };
    let address = address_of(index);
    let slots: Vec<u64> = (0..dice.below(5)).map(|_| dice.below(slots_of(index) + 6)).collect();
    let words: Vec<B256> = slots.iter().map(|slot| U256::from_u64(*slot).to_be_bytes()).collect();
    let proof = reader.prove(&view, lookout, &world.root, &address, words.as_slice(), &latest, &|| {})?;
    let nodes: Vec<&[u8]> = proof.nodes.iter().map(|node| node.as_slice()).collect();
    let leaf = trie::verify_account_proof(&world.root, &address, nodes.as_slice()).unwrap();
    let known = world.accounts.get(&index);
    assert_eq!(leaf.is_some(), known.is_some());
    assert_eq!(proof.account.is_some(), known.is_some());
    assert_eq!(proof.slots.len(), slots.len());
    let (Some(leaf), Some(account), Some((info, values))) = (leaf, proof.account, known) else {
        assert!(proof.slots.iter().all(|slot| slot.value.is_zero() && slot.nodes.is_empty()));
        return Ok(());
    };
    assert_eq!((leaf.balance, leaf.nonce, leaf.code_hash), (info.balance.to_be_bytes(), info.nonce, info.code_hash));
    assert_eq!((account.balance, account.nonce, account.code_hash, account.storage_root), (info.balance, info.nonce, info.code_hash, leaf.storage_root));
    for ((slot, word), proof) in slots.iter().zip(words.iter()).zip(proof.slots.iter()) {
        let nodes: Vec<&[u8]> = proof.nodes.iter().map(|node| node.as_slice()).collect();
        let value = trie::verify_storage_proof(&leaf.storage_root, word, nodes.as_slice()).unwrap();
        assert_eq!(value, proof.value.to_be_bytes());
        assert_eq!(proof.value, values.get(slot).copied().unwrap_or(U256::ZERO));
        deep.fetch_add((nodes.len() > 2) as u64, Ordering::Relaxed);
    }
    Ok(())
}

fn small_config() -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = 2048;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.account_bits = 1;
    config.small_bits = 0;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 64;
    config.wal_segment_bytes = 1 << 20;
    config.checkpoint_background = true;
    config.checkpoint_blocks = 5;
    config.checkpoint_pace.bytes_per_second = 8 << 20;
    config
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".dwb", ".journal", ".meta", ".code", ".cidx"] {
        let _ = sys::file::unlinkat(AT_FDCWD, path(prefix, suffix.as_bytes()).as_slice(), 0);
    }
    for seq in 1..1024u64 {
        coil::wal::remove_segment(prefix, seq);
    }
}

#[test]
fn views_stay_exact_while_blocks_rewinds_and_checkpoints_race_with_readers() {
    let prefix = format!("/tmp/follow-tail-{}", sys::thread::getpid()).into_bytes();
    remove_files(prefix.as_slice());
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    let mut worlds: Vec<World> = vec![World::default()];
    let mut hashes: Vec<B256> = vec![block_hash(0)];
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let mut changes = ChangeSet::new();
    let mut roots = RootState::empty(root_config()).unwrap();
    worlds[0].root = roots.root();
    let lookout = Arc::new(roots.lookout());
    store.commit(&BlockInfo { number: 0, hash: hashes[0], parent_hash: [0u8; 32] }, &mut changes).unwrap();
    store.checkpoint().unwrap();

    let (snapshot, checkpoint) = store.snapshot().unwrap();
    let reader = Arc::new(TailReader::new(snapshot));
    let mut tail = Tail::new(checkpoint);
    let shared: Arc<RwLock<Published>> = Arc::new(RwLock::new((tail.view(), Arc::new(worlds[0].clone()))));
    let (sender, updates) = mpsc::channel::<Update>();
    let hook = sender.clone();
    store.set_checkpoint_hook(Some(Arc::new(move |event| {
        let _ = hook.send(Update::Checkpoint(event));
    })));

    let turned = Arc::new(AtomicU64::new(0));
    let updater = {
        let (shared, reader, turned) = (Arc::clone(&shared), Arc::clone(&reader), Arc::clone(&turned));
        let first = Arc::new(worlds[0].clone());
        std::thread::spawn(move || {
            let mut world = first;
            let mut dice = Dice(77);
            while let Ok(update) = updates.recv() {
                if dice.below(8) == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(dice.below(12)));
                }
                match update {
                    Update::Block(lsn, changes, next) => {
                        tail.push(lsn, Layer::of_block(lsn, changes));
                        world = Arc::new(next);
                    }
                    Update::Rewind(first, last, undone, next) => {
                        tail.push(first, Layer::of_rewind(last, undone));
                        world = Arc::new(next);
                    }
                    Update::Checkpoint(CheckpointEvent::Starting(state)) => {
                        assert!(reader.advance_code(state.code_len));
                        tail.rebase(state);
                        turned.fetch_add(1, Ordering::Relaxed);
                    }
                    Update::Checkpoint(CheckpointEvent::Finished { lsn }) => tail.settle(lsn),
                }
                publish(&shared, &tail, &world);
            }
        })
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (exact, stale) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (proved, moved, deep) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let mut readers = Vec::new();
    for seed in 1..5u64 {
        let (reader, shared, stop, exact, stale) = (Arc::clone(&reader), Arc::clone(&shared), Arc::clone(&stop), Arc::clone(&exact), Arc::clone(&stale));
        readers.push(std::thread::spawn(move || {
            let mut dice = Dice(seed * 0x1234_5677);
            while !stop.load(Ordering::Acquire) {
                match compare(&reader, &shared, &mut dice) {
                    Ok(()) => exact.fetch_add(1, Ordering::Relaxed),
                    Err(Fault::Stale) => stale.fetch_add(1, Ordering::Relaxed),
                    Err(Fault::Moved | Fault::Failed) => panic!("a read failed"),
                };
            }
        }));
    }

    for seed in 5..8u64 {
        let (reader, shared, stop, lookout) = (Arc::clone(&reader), Arc::clone(&shared), Arc::clone(&stop), Arc::clone(&lookout));
        let (proved, moved, deep) = (Arc::clone(&proved), Arc::clone(&moved), Arc::clone(&deep));
        readers.push(std::thread::spawn(move || {
            let mut dice = Dice(seed * 0x1234_5677);
            while !stop.load(Ordering::Acquire) {
                match prove(&reader, &shared, &lookout, &mut dice, &deep) {
                    Ok(()) => proved.fetch_add(1, Ordering::Relaxed),
                    Err(Fault::Stale | Fault::Moved) => moved.fetch_add(1, Ordering::Relaxed),
                    Err(Fault::Failed) => panic!("a proof failed"),
                };
            }
        }));
    }

    let mut rewinds: u64 = 0;
    let mut serial: u64 = 0;
    let proofs = || proved.load(Ordering::Relaxed) > 1000 && moved.load(Ordering::Relaxed) > 100 && deep.load(Ordering::Relaxed) > 100;
    let covered = || turned.load(Ordering::Relaxed) > 10 && exact.load(Ordering::Relaxed) > 1000 && proofs();
    while serial < 600 || (serial < 20_000 && !covered()) {
        serial += 1;
        let number = worlds.len() as u64;
        let mut world = worlds.last().unwrap().clone();
        let diff = roll_block(&mut world, &mut dice, serial);
        changes_from_diff(&diff, &mut changes);
        world.root = roots.apply(&mut store, &mut changes, number).unwrap();
        let info = BlockInfo { number, hash: block_hash(serial), parent_hash: *hashes.last().unwrap() };
        store.commit(&info, &mut changes).unwrap();
        store.checkpoint_copy(2048).unwrap();
        sender.send(Update::Block(store.lsn(), BlockChanges::new(diff), world.clone())).unwrap();
        worlds.push(world);
        hashes.push(info.hash);
        if dice.below(9) == 0 {
            let depth = (1 + dice.below(12)).min(worlds.len() as u64 - 1).min(store.unwindable_blocks() as u64) as usize;
            let first = store.lsn() + 1;
            store.undo_changes(depth, &mut changes).unwrap();
            let mut undone = UndoneChanges::new();
            undone.add(&changes);
            if depth > 0 {
                let root = roots.apply(&mut store, &mut changes, number - depth as u64).unwrap();
                assert_eq!(root, worlds[worlds.len() - 1 - depth].root);
            }
            for _ in 0..depth {
                store.unwind().unwrap();
                worlds.pop();
                hashes.pop();
            }
            if depth > 0 {
                sender.send(Update::Rewind(first, store.lsn(), undone, worlds.last().unwrap().clone())).unwrap();
                rewinds += 1;
            }
        }
        std::thread::sleep(std::time::Duration::from_micros(700));
    }
    store.checkpoint().unwrap();
    store.set_checkpoint_hook(None);
    drop(sender);
    updater.join().unwrap();
    assert!(covered() && rewinds > 30);
    for _ in 0..200 {
        compare(&reader, &shared, &mut dice).unwrap();
        prove(&reader, &shared, &lookout, &mut dice, &deep).unwrap();
    }
    stop.store(true, Ordering::Release);
    for handle in readers {
        handle.join().unwrap();
    }
    drop(store);
    remove_files(prefix.as_slice());
}

fn every_proof_holds(tag: &str, account_leaves: u64, storage_leaves: u64) {
    let prefix = format!("/tmp/follow-{tag}-{}", sys::thread::getpid()).into_bytes();
    remove_files(prefix.as_slice());
    let mut config = small_config();
    config.checkpoint_background = false;
    config.checkpoint_blocks = 1 << 20;
    let mut store = Store::create(prefix.as_slice(), config).unwrap();
    let mut changes = ChangeSet::new();
    let mut root_config = root_config();
    (root_config.account_leaves, root_config.storage_leaves) = (account_leaves, storage_leaves);
    let mut roots = RootState::empty(root_config).unwrap();
    let lookout = roots.lookout();
    store.commit(&BlockInfo { number: 0, hash: block_hash(0), parent_hash: [0u8; 32] }, &mut changes).unwrap();
    store.checkpoint().unwrap();
    let (snapshot, checkpoint) = store.snapshot().unwrap();
    let reader = TailReader::new(snapshot);
    let mut tail = Tail::new(checkpoint);
    let mut dice = Dice(0x1357_9bdf);
    let mut worlds: Vec<World> = vec![World::default()];
    let deep = AtomicU64::new(0);
    for serial in 1..=250u64 {
        let mut world = worlds.last().unwrap().clone();
        let diff = roll_block(&mut world, &mut dice, serial);
        changes_from_diff(&diff, &mut changes);
        let number = worlds.len() as u64;
        world.root = roots.apply(&mut store, &mut changes, number).unwrap();
        store.commit(&BlockInfo { number, hash: block_hash(serial), parent_hash: store.head().hash }, &mut changes).unwrap();
        tail.push(store.lsn(), Layer::of_block(store.lsn(), BlockChanges::new(diff)));
        worlds.push(world);
        if serial % 30 == 0 {
            let first = store.lsn() + 1;
            store.undo_changes(4, &mut changes).unwrap();
            let mut undone = UndoneChanges::new();
            undone.add(&changes);
            roots.apply(&mut store, &mut changes, number - 4).unwrap();
            for _ in 0..4 {
                store.unwind().unwrap();
                worlds.pop();
            }
            tail.push(first, Layer::of_rewind(store.lsn(), undone));
        }
        if serial % 47 == 0 {
            store.checkpoint().unwrap();
            tail.rebase(Arc::new(store.snapshot().unwrap().1));
        }
        let shared = RwLock::new((tail.view(), Arc::new(worlds.last().unwrap().clone())));
        for _ in 0..40 {
            prove(&reader, &shared, &lookout, &mut dice, &deep).unwrap();
        }
    }
    assert!(deep.load(Ordering::Relaxed) > 1000);
    drop(store);
    remove_files(prefix.as_slice());
}

#[test]
fn every_proof_holds_with_blocks_and_rewinds_above_the_checkpoint() {
    every_proof_holds("alone", 1, 1);
}

#[test]
fn every_proof_holds_when_accounts_share_a_subtrie() {
    every_proof_holds("shared", 16, 8);
}

#[test]
fn every_proof_holds_when_nothing_is_tracked() {
    every_proof_holds("plain", 1 << 20, 1 << 20);
}

#[test]
fn a_gap_in_the_blocks_is_not_whole_until_a_checkpoint_covers_it() {
    let prefix = format!("/tmp/follow-gap-{}", sys::thread::getpid()).into_bytes();
    remove_files(prefix.as_slice());
    let mut store = Store::create(prefix.as_slice(), small_config()).unwrap();
    let mut changes = ChangeSet::new();
    store.commit(&BlockInfo { number: 0, hash: block_hash(0), parent_hash: [0u8; 32] }, &mut changes).unwrap();
    store.checkpoint().unwrap();
    let (snapshot, checkpoint) = store.snapshot().unwrap();
    let reader = TailReader::new(snapshot);
    let mut tail = Tail::new(checkpoint);
    let mut dice = Dice(5);
    let mut world = World::default();
    for (serial, sent, checkpoint_after, whole) in [(1, true, false, true), (2, false, false, true), (3, true, false, false), (4, true, true, true), (5, false, false, true), (6, false, true, true), (7, true, false, true)] {
        let diff = roll_block(&mut world, &mut dice, serial);
        changes_from_diff(&diff, &mut changes);
        store.commit(&BlockInfo { number: serial, hash: block_hash(serial), parent_hash: block_hash(serial - 1) }, &mut changes).unwrap();
        if sent {
            tail.push(store.lsn(), Layer::of_block(store.lsn(), BlockChanges::new(diff)));
        }
        if checkpoint_after {
            store.checkpoint().unwrap();
            let checkpoint = store.snapshot().unwrap().1;
            assert!(reader.advance_code(checkpoint.code_len));
            tail.rebase(Arc::new(checkpoint));
        }
        assert_eq!(tail.view().is_whole(), whole);
        if sent && whole {
            let shared = RwLock::new((tail.view(), Arc::new(world.clone())));
            for _ in 0..40 {
                compare(&reader, &shared, &mut dice).unwrap();
            }
        }
    }
    drop(store);
    remove_files(prefix.as_slice());
}
