use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, RwLock};

use coil::io::path;
use coil::{BlockInfo, ChangeSet, CheckpointEvent, Store};
use annals::{Annals, Chart, Limits, Opened, Settings, Writer};
use rootd::{Hang, Lookout, RootState, Twig};
use evm::{AccountDiff, AccountInfo, Address, Bytecode, StateDiff, B256, KECCAK_EMPTY};
use sys::numbers::AT_FDCWD;
use sysraw::PageBacking;
use u256::U256;

use crate::commit::changes_from_diff;
use crate::older::{state_step, Route, Then, Window};
use crate::ranges::{Twigs, TWIGS_KEPT};
use crate::tail::{AccountProof, BlockChanges, Fault, Layer, Tail, TailReader, UndoneChanges, View};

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
    Block(u64, BlockChanges, World, Vec<u8>, rootd::Olds),
    Rewind(u64, u64, UndoneChanges, u64, B256, u64),
    Checkpoint(CheckpointEvent),
}

struct Chapter {
    state: Arc<Chart>,
    references: Window,
    version: u64,
    worlds: Vec<(u64, Arc<World>)>,
}

static BOOKS: AtomicU64 = AtomicU64::new(0);

struct Books {
    prefix: String,
    state: (Arc<Annals>, Writer),
    references: Window,
    version: u64,
    worlds: Vec<(u64, Arc<World>)>,
}

impl Books {
    fn new(roots: &mut RootState, hash: &B256, world: &World) -> Books {
        roots.keep_olds();
        let prefix = format!("follow-books-{}-{}-", sys::thread::getpid(), BOOKS.fetch_add(1, Ordering::Relaxed));
        let open = |name: &str| {
            let settings = Settings { prefix: format!("/tmp/{}{}-", prefix, name).into_bytes(), chain: 1, limits: Limits::of(1 << 30) };
            let Opened { annals, writer, .. } = annals::open(settings, &[], 0, hash, || None);
            (annals, writer)
        };
        Books { state: open("state"), prefix, references: Window::default(), version: roots.take_olds().version, worlds: vec![(0, Arc::new(world.clone()))] }
    }

    fn block(&mut self, number: u64, world: World, record: &[u8], olds: rootd::Olds) {
        self.state.0.push(state_step(record).unwrap());
        let (parent, hash) = (coil::record::parent(record).try_into().unwrap(), coil::record::hash(record).try_into().unwrap());
        self.references = self.references.with((number - 1 - coil::record::skipped(record) as u64, parent), number, hash, olds.list);
        self.version = olds.version;
        self.worlds.push((number, Arc::new(world)));
        if self.worlds.len() > 500 {
            self.worlds.remove(0);
        }
        self.state.1.flush(&Open).unwrap();
    }

    fn rewind(&mut self, number: u64, hash: &B256, version: u64) {
        self.state.0.rewind(number, hash);
        self.references = self.references.rewound(number, hash);
        self.version = version;
        self.worlds.retain(|world| world.0 <= number);
    }

    fn head(&self) -> Arc<World> {
        Arc::clone(&self.worlds.last().unwrap().1)
    }

    fn chapter(&self) -> Arc<Chapter> {
        Arc::new(Chapter { state: self.state.0.chart(), references: self.references.clone(), version: self.version, worlds: self.worlds.clone() })
    }
}

impl Drop for Books {
    fn drop(&mut self) {
        for entry in std::fs::read_dir("/tmp").unwrap().map(|entry| entry.unwrap()) {
            if entry.file_name().to_string_lossy().starts_with(&self.prefix) {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
    }
}

struct Open;

impl annals::Gate for Open {
    fn wait(&self) {}

    fn written(&self, _fd: i32, _offset: u64, _len: u64) {}
}

type Published = (View, Arc<World>, Arc<Chapter>);

fn publish(shared: &RwLock<Published>, tail: &Tail, books: &Books) {
    *shared.write().unwrap() = (tail.view(), books.head(), books.chapter());
}

fn compare(reader: &TailReader, shared: &RwLock<Published>, dice: &mut Dice) -> Result<(), Fault> {
    let (view, world, _) = shared.read().unwrap().clone();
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

fn prove(reader: &TailReader, shared: &RwLock<Published>, lookout: &Lookout, dice: &mut Dice, deep: &AtomicU64, older: &AtomicU64) -> Result<(), Fault> {
    let (view, mut world, chapter) = shared.read().unwrap().clone();
    let latest = || Arc::clone(shared.read().unwrap().0.checkpoint());
    let index = if dice.below(3) == 0 { 0 } else { dice.below(ADDRESSES + 6) };
    let key = keccak::keccak256_20(&address_of(index));
    let slots: Vec<u64> = (0..dice.below(5)).map(|_| dice.below(slots_of(index) + 6)).collect();
    let words: Vec<B256> = slots.iter().map(|slot| U256::from_u64(*slot).to_be_bytes()).collect();
    let keys: Vec<B256> = words.iter().map(keccak::keccak256_32).collect();
    let head = chapter.worlds.last().unwrap().0;
    let oldest = chapter.worlds.iter().map(|(block, _)| *block).find(|block| chapter.references.covers(*block)).unwrap_or(head);
    let number = if oldest < head && dice.below(2) == 0 { oldest + dice.below(head - oldest) } else { head };
    let proof = if number < head {
        world = Arc::clone(&chapter.worlds.iter().find(|(block, _)| *block == number).unwrap().1);
        let then = Then { number, state: &chapter.state, references: &chapter.references, version: chapter.version };
        older.fetch_add(1, Ordering::Relaxed);
        reader.prove(&view, lookout, Some(&then), &mut Route::new(), &world.root, &key, keys.as_slice(), &latest, &|| {})?
    } else {
        reader.prove(&view, lookout, None, &mut Route::new(), &world.root, &key, keys.as_slice(), &latest, &|| {})?
    };
    holds(&proof, &world, index, slots.as_slice(), words.as_slice(), deep);
    Ok(())
}

fn holds(proof: &AccountProof, world: &World, index: u64, slots: &[u64], words: &[B256], deep: &AtomicU64) {
    let address = address_of(index);
    let nodes: Vec<&[u8]> = proof.nodes.iter().map(|node| node.as_slice()).collect();
    let leaf = trie::verify_account_proof(&world.root, &address, nodes.as_slice()).unwrap();
    let known = world.accounts.get(&index);
    assert_eq!(leaf.is_some(), known.is_some());
    assert_eq!(proof.account.is_some(), known.is_some());
    assert_eq!(proof.slots.len(), slots.len());
    let (Some(leaf), Some(account), Some((info, values))) = (leaf, proof.account, known) else {
        assert!(proof.slots.iter().all(|slot| slot.value.is_zero() && slot.nodes.is_empty()));
        return;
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
    config.checkpoint_blocks = 5;
    config
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".cidx"] {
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
    let mut books = Books::new(&mut roots, &hashes[0], &worlds[0]);
    let shared: Arc<RwLock<Published>> = Arc::new(RwLock::new((tail.view(), books.head(), books.chapter())));
    let (sender, updates) = mpsc::channel::<Update>();
    let hook = sender.clone();
    store.set_checkpoint_hook(Some(Arc::new(move |event| {
        let _ = hook.send(Update::Checkpoint(event));
    })));

    let turned = Arc::new(AtomicU64::new(0));
    let updater = {
        let (shared, reader, turned) = (Arc::clone(&shared), Arc::clone(&reader), Arc::clone(&turned));
        std::thread::spawn(move || {
            let mut dice = Dice(77);
            while let Ok(update) = updates.recv() {
                if dice.below(8) == 0 {
                    std::thread::sleep(std::time::Duration::from_millis(dice.below(12)));
                }
                match update {
                    Update::Block(lsn, changes, next, record, olds) => {
                        tail.push(lsn, Layer::of_blocks(lsn, [changes]));
                        books.block(coil::record::block(&record), next, &record, olds);
                    }
                    Update::Rewind(first, last, undone, number, hash, version) => {
                        tail.push(first, Layer::of_rewind(last, undone));
                        books.rewind(number, &hash, version);
                    }
                    Update::Checkpoint(CheckpointEvent::Starting(state)) => {
                        assert!(reader.advance_code(state.code_len));
                        tail.rebase(state);
                        turned.fetch_add(1, Ordering::Relaxed);
                    }
                    Update::Checkpoint(CheckpointEvent::Finished { .. }) => {},
                }
                publish(&shared, &tail, &books);
            }
            books
        })
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (exact, stale) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let (proved, moved, deep, older) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let mut readers = Vec::new();
    for seed in 1..5u64 {
        let (reader, shared, stop, exact, stale) = (Arc::clone(&reader), Arc::clone(&shared), Arc::clone(&stop), Arc::clone(&exact), Arc::clone(&stale));
        readers.push(std::thread::spawn(move || {
            let mut dice = Dice(seed * 0x1234_5677);
            while !stop.load(Ordering::Acquire) {
                match compare(&reader, &shared, &mut dice) {
                    Ok(()) => exact.fetch_add(1, Ordering::Relaxed),
                    Err(Fault::Stale) => stale.fetch_add(1, Ordering::Relaxed),
                    Err(_) => panic!("a read failed"),
                };
            }
        }));
    }

    for seed in 5..8u64 {
        let (reader, shared, stop, lookout) = (Arc::clone(&reader), Arc::clone(&shared), Arc::clone(&stop), Arc::clone(&lookout));
        let (proved, moved, deep, older) = (Arc::clone(&proved), Arc::clone(&moved), Arc::clone(&deep), Arc::clone(&older));
        readers.push(std::thread::spawn(move || {
            let mut dice = Dice(seed * 0x1234_5677);
            while !stop.load(Ordering::Acquire) {
                match prove(&reader, &shared, &lookout, &mut dice, &deep, &older) {
                    Ok(()) => proved.fetch_add(1, Ordering::Relaxed),
                    Err(Fault::Stale | Fault::Moved) => moved.fetch_add(1, Ordering::Relaxed),
                    Err(fault) => panic!("a proof failed: {:?}", fault),
                };
            }
        }));
    }

    let mut rewinds: u64 = 0;
    let mut serial: u64 = 0;
    let proofs = || proved.load(Ordering::Relaxed) > 1000 && moved.load(Ordering::Relaxed) > 100 && deep.load(Ordering::Relaxed) > 100 && older.load(Ordering::Relaxed) > 1000;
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
        sender.send(Update::Block(store.lsn(), BlockChanges::new(diff), world.clone(), store.last_record().to_vec(), roots.take_olds())).unwrap();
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
                sender.send(Update::Rewind(first, store.lsn(), undone, worlds.len() as u64 - 1, *hashes.last().unwrap(), roots.take_olds().version)).unwrap();
                rewinds += 1;
            }
        }
        std::thread::sleep(std::time::Duration::from_micros(700));
    }
    store.checkpoint().unwrap();
    store.set_checkpoint_hook(None);
    drop(sender);
    let _books = updater.join().unwrap();
    assert!(covered() && rewinds > 30);
    for _ in 0..200 {
        compare(&reader, &shared, &mut dice).unwrap();
        prove(&reader, &shared, &lookout, &mut dice, &deep, &older).unwrap();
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
    let mut worlds: Vec<World> = vec![World { root: roots.root(), ..World::default() }];
    let mut hashes: Vec<B256> = vec![block_hash(0)];
    let (deep, older) = (AtomicU64::new(0), AtomicU64::new(0));
    let mut books = Books::new(&mut roots, &hashes[0], &worlds[0]);
    for serial in 1..=250u64 {
        let mut world = worlds.last().unwrap().clone();
        let diff = roll_block(&mut world, &mut dice, serial);
        changes_from_diff(&diff, &mut changes);
        let number = worlds.len() as u64;
        world.root = roots.apply(&mut store, &mut changes, number).unwrap();
        store.commit(&BlockInfo { number, hash: block_hash(serial), parent_hash: store.head().hash }, &mut changes).unwrap();
        tail.push(store.lsn(), Layer::of_blocks(store.lsn(), [BlockChanges::new(diff)]));
        books.block(number, world.clone(), store.last_record(), roots.take_olds());
        worlds.push(world);
        hashes.push(block_hash(serial));
        if serial % 30 == 0 {
            let first = store.lsn() + 1;
            store.undo_changes(4, &mut changes).unwrap();
            let mut undone = UndoneChanges::new();
            undone.add(&changes);
            roots.apply(&mut store, &mut changes, number - 4).unwrap();
            for _ in 0..4 {
                store.unwind().unwrap();
                worlds.pop();
                hashes.pop();
            }
            tail.push(first, Layer::of_rewind(store.lsn(), undone));
            books.rewind(number - 4, hashes.last().unwrap(), roots.take_olds().version);
        }
        if serial % 47 == 0 {
            store.checkpoint().unwrap();
            tail.rebase(Arc::new(store.snapshot().unwrap().1));
        }
        let shared = RwLock::new((tail.view(), books.head(), books.chapter()));
        for _ in 0..40 {
            prove(&reader, &shared, &lookout, &mut dice, &deep, &older).unwrap();
        }
    }
    assert!(deep.load(Ordering::Relaxed) > 1000 && older.load(Ordering::Relaxed) > 3000);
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
            tail.push(store.lsn(), Layer::of_blocks(store.lsn(), [BlockChanges::new(diff)]));
        }
        if checkpoint_after {
            store.checkpoint().unwrap();
            let checkpoint = store.snapshot().unwrap().1;
            assert!(reader.advance_code(checkpoint.code_len));
            tail.rebase(Arc::new(checkpoint));
        }
        assert_eq!(tail.view().is_whole(), whole);
        if sent && whole {
            let shared = RwLock::new((tail.view(), Arc::new(world.clone()), Books::new(&mut RootState::empty(root_config()).unwrap(), &[0; 32], &world).chapter()));
            for _ in 0..40 {
                compare(&reader, &shared, &mut dice).unwrap();
            }
        }
    }
    drop(store);
    remove_files(prefix.as_slice());
}

fn leaves_of(seed: u8, count: u8) -> Vec<([u8; 32], Vec<u8>)> {
    let mut leaves = Vec::new();
    for at in 0..count {
        let mut key = [0u8; 32];
        key[0] = at * 16;
        key[31] = at;
        leaves.push((key, vec![seed, at + 1]));
    }
    leaves
}

fn grown(seed: u8, count: u8) -> (Hang, Twig) {
    let twig = Twig::grow(leaves_of(seed, count), 0);
    (Hang::whole(&twig.root().expect("a root")), twig)
}

#[test]
fn a_kept_subtree_is_used_only_for_the_state_it_was_built_from() {
    let ((old, first), (new, second)) = (grown(1, 9), grown(2, 9));
    let (trie, other) = ([7u8; 32], [8u8; 32]);
    let mut twigs = Twigs::new();
    assert!(twigs.find(&trie, &old).is_none());
    twigs.keep(&trie, &old, first);
    assert!(twigs.find(&trie, &old).is_some());
    assert!(twigs.find(&other, &old).is_none());
    assert!(twigs.find(&trie, &new).is_none());
    twigs.keep(&trie, &new, second);
    assert_eq!(twigs.kept.len(), 1);
    assert!(twigs.find(&trie, &new).is_some());
    assert!(twigs.find(&trie, &old).is_none());
    for filler in 0..TWIGS_KEPT as u8 {
        let (hang, twig) = grown(3 + filler, 5);
        twigs.keep(&[20 + filler; 32], &hang, twig);
    }
    assert_eq!(twigs.kept.len(), TWIGS_KEPT);
    assert!(twigs.find(&trie, &new).is_none());
    assert_eq!((twigs.built, twigs.found), (2 + TWIGS_KEPT as u64, 2));
}

#[test]
fn a_short_step_does_not_panic() {
    assert!(crate::older::state_step(&[1u8, 0, 0]).is_none());
}

#[test]
fn a_window_follows_one_branch_within_its_bounds() {
    let old = |prefix: u32, tag: u8| rootd::Old { trie: [3; 32], level: 1, prefix, tag, bytes: [tag; 32] };
    let hash = |number: u64| [number as u8; 32];
    let grown = |window: &Window, number: u64| window.with((number - 1, &hash(number - 1)), number, hash(number), vec![old(number as u32 % 16, 1), old(number as u32 % 16, 2)]);
    let covered = |window: &Window, upto: u64| (0..upto).filter(|number| window.covers(*number)).collect::<Vec<u64>>();
    let mut window = Window::default();
    for number in 11..=14 {
        window = grown(&window, number);
    }
    assert_eq!(covered(&window, 20), [10, 11, 12, 13]);
    let each = size_of::<rootd::Old>();
    assert_eq!(window.bytes(), 4 * each);
    let mut few = window.clone();
    few.trim(2 * each);
    assert_eq!(covered(&few, 20), [12, 13]);
    few.trim(0);
    assert!(covered(&few, 20).is_empty());
    assert_eq!(covered(&window.rewound(12, &hash(12)), 20), [10, 11]);
    assert!(covered(&window.rewound(12, &[0; 32]), 20).is_empty());
    assert!(covered(&window.rewound(10, &hash(10)), 20).is_empty());
    assert_eq!(covered(&window.with((14, &[0; 32]), 15, hash(15), Vec::new()), 20), [14]);
    assert_eq!(covered(&window.with((15, &hash(15)), 16, hash(16), Vec::new()), 20), [15]);
    for number in 15..=210 {
        window = grown(&window, number);
    }
    assert_eq!(covered(&window, 220), (18..210).collect::<Vec<u64>>());
}
