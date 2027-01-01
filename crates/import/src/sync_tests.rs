use crate::Error;
use crate::arena::Run;
use crate::arena::Pages;
use crate::finish::CodeLog;
use coil::code::CodeStore;
use crate::sync::{Hand, Shared};
use crate::plan::Plan;
use coil::wal;
use coil::{AccountValue, EMPTY_CODE_HASH, Leaves, Store};
use executor::{AccountWrite, SlotWrite};
use keyed::{HashMap, HashSet};
use rootd::RootState;
use snap::mock;
use snap::mock::{fair, Dice, Town, Wire, World};
use snap::sync::{Batch, Config, Engine, Order, Pivot};
use snap::work::Rules;
use sys::numbers::{AT_FDCWD, O_CLOEXEC, O_CREAT, O_RDWR};
use std::sync::mpsc;
use std::time::Duration;
use sysraw::PageBacking;
use u256::U256;

fn prefix(tag: u32) -> Vec<u8> {
    format!("/tmp/import-sync-{}-{}", sys::thread::getpid(), tag).into_bytes()
}

fn remove_files(prefix: &[u8]) {
    for suffix in [".pages", ".tab0", ".tab1", ".gen0", ".gen1", ".meta", ".code", ".cidx", ".sync", ".cells", ".chain"] {
        let name = coil::io::path(prefix, suffix.as_bytes());
        let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
    }
    let mut seq = 1u64;
    while seq < 64 {
        wal::remove_segment(prefix, seq);
        seq += 1;
    }
}

fn store_config() -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = 8192;
    config.ring_entries = 32;
    config.backing = PageBacking::Base;
    config.account_bits = 1;
    config.small_bits = 0;
    config.hot_account_sets = 16;
    config.hot_slot_sets = 16;
    config.undo_blocks = 4;
    config.wal_segment_bytes = 1 << 20;
    config.checkpoint_dirty_pages = 0;
    config.checkpoint_blocks = 0;
    config
}

fn root_config() -> rootd::Config {
    let mut config = rootd::Config::new();
    config.arena_bytes = 256 << 20;
    config.backing = PageBacking::Base;
    config
}

fn sync_config() -> Config {
    let mut config = Config::new();
    config.shard_bits = 4;
    config.active_shards = 4;
    config.inflight = 1;
    config.first_bytes = 4096;
    config.least_bytes = 512;
    config.most_bytes = 16_384;
    config.timeout_ms = 1500;
    config.storage_run = 16;
    config.code_run = 8;
    config.list_run = 4;
    config.stale_blocks = 4;
    config.first_id = 1 << 62;
    config.rules = Rules { account_leaves: 1, storage_leaves: 8, deepest: 8, least_large: 16, part_slots: 3000 };
    config
}

fn seal(world: &mut World) -> u64 {
    world.settle();
    let mut writes: Vec<AccountWrite> = Vec::new();
    let mut codes: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for touch in world.pending().iter() {
        let mut write = AccountWrite { address: touch.address, balance: None, nonce: None, code: None, cleared: false, storage: Vec::new() };
        match &touch.account {
            Some(account) => {
                write.balance = Some(U256::from_be_bytes(&account.balance));
                write.nonce = Some(account.nonce);
                if let Some(code) = &touch.code {
                    let hash = keccak::keccak256(code.as_slice());
                    write.code = Some(hash);
                    codes.push((hash, code.clone()));
                }
            }
            None => {
                write.balance = Some(U256::ZERO);
                write.nonce = Some(0);
                write.code = Some(EMPTY_CODE_HASH);
            }
        }
        for slot in touch.slots.iter() {
            write.storage.push(SlotWrite { key: U256::from_be_bytes(&slot.number), value: U256::from_be_bytes(&slot.value), start: None, from_base: false });
        }
        writes.push(write);
    }
    let mut builder = bal::Builder::new();
    builder.writes(1, writes.as_slice(), codes.as_slice());
    world.seal(Some(builder.finish()))
}

fn busy_block(world: &mut World, dice: &mut Dice, town: &mut Town, round: u64) {
    town.busy_block(world, dice, round);
    seal(world);
}

struct Net {
    wire: Wire,
    sealed: usize,
    parts: usize,
    lose_rest: bool,
    lost: bool,
    left: HashMap<u64, u32>,
    high: HashMap<u64, u64>,
    reached: u64,
    by_parts: u64,
}

impl Net {
    fn step(&mut self, hand: &mut Hand) {
        self.wire.step();
        for ticket in self.wire.engine.take_orders() {
            if self.lost {
                continue;
            }
            match &ticket.order {
                snap::sync::Order::Batch(batch) => {
                    let high = self.high.entry(batch.shard).or_insert(0);
                    if batch.pivot > *high {
                        *high = batch.pivot;
                    }
                }
                snap::sync::Order::Seal { shard, owed: _ } => {
                    self.sealed += 1;
                    let high = self.high.get(shard).copied().unwrap_or(0);
                    if high > self.reached {
                        self.reached = high;
                    }
                }
                snap::sync::Order::Part(part) => {
                    if part.last {
                        self.parts += 1;
                        let left = self.left.get_mut(&part.large).unwrap();
                        *left -= 1;
                        self.lost = self.lose_rest && *left == 0;
                        if part.pivot > self.reached {
                            self.reached = part.pivot;
                        }
                        if part.pivot > self.by_parts {
                            self.by_parts = part.pivot;
                        }
                    }
                }
                snap::sync::Order::Large(start) => {
                    self.left.insert(start.id, 1u32 << start.part_bits);
                }
                _ => {}
            }
            hand.apply(ticket.lane, ticket.order).unwrap();
            self.wire.engine.stored(ticket.id);
        }
    }
}

fn dump(store: &mut Store) -> (Vec<([u8; 32], AccountValue)>, Vec<([u8; 32], [u8; 32], U256)>) {
    let mut accounts = Vec::new();
    store
        .scan_accounts(&[0u8; 32], None, &mut |key, value| {
            accounts.push((*key, *value));
            true
        })
        .unwrap();
    let mut slots = Vec::new();
    for (key, _) in accounts.iter() {
        store
            .scan_storage(key, &[0u8; 32], None, &mut |slot, value| {
                slots.push((*key, *slot, value));
                true
            })
            .unwrap();
    }
    (accounts, slots)
}

fn expect(world: &World, number: u64) -> (Vec<([u8; 32], AccountValue)>, Vec<([u8; 32], [u8; 32], U256)>) {
    let mut accounts = Vec::new();
    let mut slots = Vec::new();
    for entry in world.block(number).entries.iter() {
        let account = &entry.account;
        accounts.push((entry.key, AccountValue { nonce: account.nonce, balance: U256::from_be_bytes(&account.balance), code_hash: account.code_hash, storage_root: account.storage_root }));
        for slot in entry.slots.iter() {
            slots.push((entry.key, slot.key, U256::from_be_bytes(&slot.value)));
        }
    }
    (accounts, slots)
}

const KILL_AMID: u8 = 1;
const KILL_AFTER_A_CONTRACT: u8 = 2;
const KILL_LATE: u8 = 3;
const LITTLE_ROOM: u8 = 4;
const LITTLE_ARENA: usize = 40_000;

fn sync(tag: u32, seed: u64, mode: u8) {
    let kill = mode != 0 && mode != LITTLE_ROOM;
    let prefix = prefix(tag);
    remove_files(prefix.as_slice());
    let mut dice = Dice::new(seed);
    let mut world = World::new(6, 100);
    let mut homes = Town::found(&mut world, &mut dice, [900, 220, 2, 2], 4300);
    seal(&mut world);
    let mut peers = vec![fair(1, 90), fair(2, 120), fair(3, 150), fair(4, 110), fair(5, 1000), fair(6, 5000), fair(7, 100), fair(8, 130), fair(9, 100), fair(10, 140)];
    peers[6].lie = Some((mock::LIE_DROP, 3));
    peers[7].lie = Some((mock::LIE_FLIP, 4));
    peers[8].cap = 1400;
    peers[9].behind = 2;
    let config = sync_config();
    let head = world.head();
    let first = Pivot { number: head.number, hash: head.hash };
    let mut net = Net { wire: Wire::new(world, peers, config), sealed: 0, parts: 0, lose_rest: mode == KILL_AFTER_A_CONTRACT, lost: false, left: HashMap::default(), high: HashMap::default(), reached: 0, by_parts: 0 };
    let mut shared = Shared::create(prefix.as_slice()).unwrap();
    let mut ticks = 0u64;
    let mut rounds = 0u64;
    let mut killed = !kill;
    let mut resumed = false;
    loop {
        let stop = {
            let mut hand = Hand::new(&shared, 4, 16);
            let mut stop = false;
            while !net.wire.engine.finished() {
                assert!(net.wire.engine.fault().is_none(), "{:?}", net.wire.engine.fault());
                ticks += 1;
                assert!(ticks < 400_000, "not finished: {:?}", net.wire.engine.stats);
                if ticks % 50 == 0 && rounds < 40 {
                    rounds += 1;
                    busy_block(&mut net.wire.world, &mut dice, &mut homes, rounds);
                    if rounds % 2 == 0 {
                        net.wire.pivot();
                    }
                }
                net.step(&mut hand);
                if !killed && ((mode == KILL_AMID && net.sealed >= 5 && net.parts >= 3) || (mode == KILL_LATE && net.sealed >= 2 && net.reached > first.number && net.reached > net.by_parts) || net.lost) {
                    stop = true;
                    break;
                }
            }
            if !stop {
                hand.close().unwrap();
            }
            stop
        };
        if !stop {
            break;
        }
        killed = true;
        resumed = true;
        assert!(net.sealed < 16);
        drop(shared);
        let (reopened, resume) = Shared::open(prefix.as_slice()).unwrap().unwrap();
        assert!((mode != KILL_AMID || resume.sealed.len() >= 5) && resume.sealed.len() == net.sealed);
        assert!((mode == KILL_LATE || resume.larges.len() >= 1) && resume.larges.iter().map(|large| large.done.iter().filter(|done| **done).count()).sum::<usize>() == net.parts);
        assert!(mode != KILL_AFTER_A_CONTRACT || resume.larges.iter().any(|large| large.done.iter().all(|done| *done)));
        assert!(resume.reached == net.reached && resume.reached >= first.number, "{} {}", resume.reached, net.reached);
        assert!(mode != KILL_LATE || net.reached > net.by_parts);
        net.lose_rest = false;
        net.lost = false;
        net.high.clear();
        shared = reopened;
        net.wire.engine = Engine::resumed(config, resume);
        net.wire.waiting.clear();
        net.wire.greet();
        for round in 0..3 {
            busy_block(&mut net.wire.world, &mut dice, &mut homes, 100 + round);
        }
        net.wire.pivot();
    }
    assert!(killed && resumed == kill);
    let (last, root) = net.wire.engine.head().unwrap();
    assert!(net.wire.world.block(last.number).root == root);
    assert!(last.number >= first.number + 3);
    shared.finish().unwrap();
    let index = coil::io::path(prefix.as_slice(), b".cidx");
    assert!(std::fs::metadata(std::str::from_utf8(&index[..index.len() - 1]).unwrap()).unwrap().len() > 0);
    let mut store = Store::open(prefix.as_slice(), store_config()).unwrap();
    assert!(store.head().number == first.number && store.head().hash == first.hash);
    let mut corrected = 0usize;
    for address in homes.mediums.iter().chain(homes.larges.iter()) {
        let key = keccak::keccak256_20(address);
        let locator = match shared.locator_of(&key).unwrap() {
            Some(locator) => locator,
            None => continue,
        };
        let skip = coil::segment::skip(locator.size);
        let mut bytes = 0u64;
        let mut count = 0usize;
        store
            .scan_storage(&key, &[0u8; 32], None, &mut |_, value| {
                let word = value.to_be_bytes();
                let zeros = word.iter().take_while(|byte| **byte == 0).count();
                bytes += (32 - skip + 4 + 32 - zeros) as u64;
                count += 1;
                true
            })
            .unwrap();
        if count >= 3000 {
            assert!(locator.bytes == bytes, "{} {}", locator.bytes, bytes);
            corrected += 1;
        }
    }
    assert!(corrected >= 1);
    let mut room = root_config();
    if mode == LITTLE_ROOM {
        room.arena_bytes = LITTLE_ARENA;
    }
    let mut roots = RootState::empty(room).unwrap();
    let planted = shared.plant(&mut store, &mut roots).unwrap();
    if mode == LITTLE_ROOM {
        assert!(!planted.scanned && planted.skipped >= 1 && planted.tries >= 1, "{:?}", planted);
    } else {
        assert!(!planted.scanned && planted.skipped == 0);
        assert!(planted.tries >= 4, "{:?}", planted);
    }
    if kill {
        drop(roots);
        drop(store);
        drop(shared);
        let (reopened, _) = Shared::open(prefix.as_slice()).unwrap().unwrap();
        assert!(reopened.finished().unwrap() && reopened.newest_header().unwrap() == Some(last));
        shared = reopened;
        store = Store::open(prefix.as_slice(), store_config()).unwrap();
        let mut lazy = root_config();
        lazy.eager_storage = false;
        roots = RootState::build(&mut store, lazy, first.number).unwrap();
    }
    if !kill {
        assert!(matches!(shared.replay(&mut store, &mut roots, &first), Err(Error::Root(_))));
    }
    let replayed = shared.replay(&mut store, &mut roots, &last).unwrap();
    assert!(replayed == root);
    assert!(store.head().number == last.number && store.head().hash == last.hash);
    let wanted = expect(&net.wire.world, last.number);
    let got = dump(&mut store);
    assert!(got.0.len() == wanted.0.len() && got.1.len() == wanted.1.len(), "{} {} {} {}", got.0.len(), wanted.0.len(), got.1.len(), wanted.1.len());
    assert!(got == wanted);
    let mut code = Vec::new();
    let mut with_code = 0usize;
    for (_, account) in wanted.0.iter() {
        if account.code_hash != EMPTY_CODE_HASH {
            assert!(store.code(&account.code_hash, &mut code).unwrap());
            assert!(keccak::keccak256(code.as_slice()) == account.code_hash);
            with_code += 1;
        }
    }
    assert!(with_code > 100);
    let rebuilt = RootState::build(&mut store, root_config(), last.number).unwrap();
    assert!(rebuilt.root() == root);
    assert!(rebuilt.account_trie().count == roots.account_trie().count);
    if !kill {
        let liars: Vec<u64> = net.wire.dropped.iter().filter(|dropped| matches!(dropped.cause, snap::sync::Cause::Lied(_))).map(|dropped| dropped.peer).collect();
        assert!(liars.contains(&7) && liars.contains(&8) && liars.len() == 2, "{:?}", net.wire.dropped);
        assert!(net.wire.peers[8].alive && net.wire.peers[8].replies > 10);
        assert!(net.wire.engine.stats.lies >= 2);
    }
    store.checkpoint().unwrap();
    drop(store);
    let reference = prefix_of_reference(tag);
    remove_files(reference.as_slice());
    let mut direct = Store::create(reference.as_slice(), store_config()).unwrap();
    let mut changes = coil::ChangeSet::new();
    let mut at = 0usize;
    let mut slot_at = 0usize;
    let mut number = 0u64;
    while at < wanted.0.len() {
        changes.clear();
        let end = if at + 40 < wanted.0.len() { at + 40 } else { wanted.0.len() };
        while at < end {
            let (key, value) = wanted.0[at];
            changes.set_account_hashed(&key, &value);
            while slot_at < wanted.1.len() && wanted.1[slot_at].0 == key {
                changes.set_slot_hashed(&key, &wanted.1[slot_at].1, wanted.1[slot_at].2);
                slot_at += 1;
            }
            at += 1;
        }
        number += 1;
        direct.commit(&coil::BlockInfo { number, hash: [number as u8; 32], parent_hash: [0u8; 32] }, &mut changes).unwrap();
    }
    assert!(slot_at == wanted.1.len());
    assert!(dump(&mut direct) == wanted);
    drop(direct);
    remove_files(reference.as_slice());
    drop(shared);
    remove_files(prefix.as_slice());
}

fn prefix_of_reference(tag: u32) -> Vec<u8> {
    prefix(tag + 500)
}

#[test]
fn ten_peers_fill_a_store_equal_to_one_built_directly() {
    sync(1, 0x5eed_0001, 0);
}

#[test]
fn a_killed_sync_resumes_from_its_manifest_and_ends_in_the_same_store() {
    sync(2, 0x5eed_0002, KILL_AMID);
}

#[test]
fn a_sync_killed_after_a_seal_at_a_later_pivot_knows_that_pivot() {
    sync(8, 0x5eed_0008, KILL_LATE);
}

#[test]
fn storage_tries_that_find_no_room_in_the_root_state_are_proved_from_the_store() {
    sync(9, 0x5eed_0009, LITTLE_ROOM);
}

#[test]
fn a_kill_after_the_last_part_of_a_contract_is_resumed() {
    sync(6, 0x5eed_0006, KILL_AFTER_A_CONTRACT);
}

fn opened(prefix: &[u8], suffix: &[u8]) -> i32 {
    sys::file::openat(AT_FDCWD, coil::io::path(prefix, suffix).as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644).unwrap()
}

fn buffered(prefix: &[u8], suffix: &[u8]) -> Pages {
    Pages::new(opened(prefix, suffix)).unwrap()
}

fn filled(fill: u8, pages: usize) -> Vec<u8> {
    vec![fill; pages * coil::PAGE_SIZE]
}

#[test]
fn recorded_runs_lay_every_page_back_where_it_was_written() {
    let prefix = prefix(3);
    remove_files(prefix.as_slice());
    let mut pages = buffered(prefix.as_slice(), b".pages");
    pages.keep_runs();
    pages.write(10, filled(1, 1).as_slice()).unwrap();
    assert!(pages.write(coil::map::PAGE_NUMBERS, filled(9, 1).as_slice()).is_err());
    pages.write(11, filled(2, 1).as_slice()).unwrap();
    let mut two = filled(3, 1);
    two.extend_from_slice(filled(4, 1).as_slice());
    pages.write(12, two.as_slice()).unwrap();
    pages.write(10, filled(5, 1).as_slice()).unwrap();
    let runs = pages.take_runs();
    assert!(runs == vec![Run { first: 10, slot: 1, count: 1 }, Run { first: 11, slot: 3, count: 3 }, Run { first: 10, slot: 6, count: 1 }], "{:?}", runs);
    assert!(pages.take_runs().is_empty());
    assert!(pages.slots() == 7);
    sys::file::close(pages.fd).unwrap();
    let mut again = buffered(prefix.as_slice(), b".pages");
    again.keep_runs();
    for run in runs.iter().rev() {
        again.lay(run).unwrap();
    }
    assert!(again.slots() == 7);
    assert!(again.lay(&Run { first: 1, slot: 0, count: 1 }).is_err());
    assert!(again.lay(&Run { first: coil::map::PAGE_NUMBERS - 1, slot: 1, count: 2 }).is_err());
    again.write(14, filled(6, 1).as_slice()).unwrap();
    assert!(again.take_runs() == vec![Run { first: 14, slot: 7, count: 1 }]);
    let mut buffer = filled(0, 1);
    for (number, fill) in [(10u64, 5u8), (11, 2), (12, 3), (13, 4), (14, 6)] {
        assert!(again.read(number, buffer.as_mut_slice()).unwrap());
        assert!(buffer.iter().all(|byte| *byte == fill), "{} {}", number, buffer[0]);
    }
    assert!(!again.read(15, buffer.as_mut_slice()).unwrap());
    sys::file::close(again.fd).unwrap();
    remove_files(prefix.as_slice());
}

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[test]
fn a_shard_sealed_while_another_thread_syncs_its_pages_waits_for_their_record() {
    let prefix = prefix(12);
    remove_files(prefix.as_slice());
    let shared = Shared::create(prefix.as_slice()).unwrap();
    let first = Pivot { number: 1, hash: [1; 32] };
    shared.main(Order::Plan(snap::sync::Plan { first, accounts: 100_000, depth: 2, shard_bits: 4 })).unwrap();
    let last_key = [0x0f; 32];
    let account = snap::Account { nonce: 1, balance: [0; 32], storage_root: trie::EMPTY_ROOT, code_hash: EMPTY_CODE_HASH };
    let batch = Batch { shard: 0, pivot: 1, keys: vec![last_key], accounts: vec![account], storages: Vec::new(), larges: Vec::new(), cells: Vec::new() };
    let (written, wait_written) = mpsc::channel();
    let (go, wait_go) = mpsc::channel();
    let (sealed, wait_sealed) = mpsc::channel();
    std::thread::scope(|scope| {
        let shared = &shared;
        scope.spawn(move || {
            let mut hand = Hand::new(shared, 4, 16);
            hand.apply(0, Order::Batch(batch)).unwrap();
            written.send(()).unwrap();
            wait_go.recv().unwrap();
            hand.apply(0, Order::Seal { shard: 0, owed: Vec::new() }).unwrap();
            sealed.send(()).unwrap();
            hand.close().unwrap();
        });
        wait_written.recv().unwrap();
        shared
            .settle_by(|_| {
                go.send(()).unwrap();
                let _ = wait_sealed.recv_timeout(Duration::from_millis(200));
                Ok(())
            })
            .unwrap();
    });
    let fd = sys::file::openat(AT_FDCWD, coil::io::path(prefix.as_slice(), b".sync").as_slice(), sys::numbers::O_RDWR, 0).unwrap();
    let mut log = vec![0u8; 1 << 20];
    let len = coil::io::read_full(fd, log.as_mut_slice(), 0).unwrap();
    sys::file::close(fd).unwrap();
    let mut plan: Option<Plan> = None;
    let mut recorded: HashSet<u64> = HashSet::default();
    let (mut at, mut seals) = (0, 0);
    while at < len {
        let size = u32::from_le_bytes(log[at..at + 4].try_into().unwrap()) as usize;
        let body = &log[at + 21..at + 12 + size];
        match log[at + 12] {
            1 => plan = Plan::new(body[50], body[51], body[49]),
            2 => {
                let (accounts, range) = (plan.unwrap().accounts(), plan.unwrap().account_range(0));
                assert!(range.1 - range.0 > 8);
                for bucket in range.0..range.1 {
                    assert!(recorded.contains(&(accounts.base + bucket)), "sealed before the record of page {}", accounts.base + bucket);
                }
                seals += 1;
            }
            6 => {
                for run in body[4..].chunks(16) {
                    let count = u32::from_le_bytes(run[12..16].try_into().unwrap()) as u64;
                    recorded.extend(word(run, 0)..word(run, 0) + count);
                }
            }
            kind => panic!("kind {}", kind),
        }
        at += 12 + size;
    }
    assert!(seals == 1);
    remove_files(prefix.as_slice());
}

fn code_file(prefix: &[u8]) -> Vec<u8> {
    let name = coil::io::path(prefix, b".code");
    let fd = sys::file::openat(AT_FDCWD, name.as_slice(), sys::numbers::O_RDONLY, 0).unwrap();
    let mut out = vec![0u8; 1 << 20];
    let got = coil::io::read_full(fd, out.as_mut_slice(), 0).unwrap();
    sys::file::close(fd).unwrap();
    out.truncate(got);
    out
}

#[test]
fn the_code_log_writes_the_bytes_of_the_code_store_and_goes_on_after_a_torn_end() {
    let mut dice = Dice::new(0x5eed_0004);
    let mut codes: Vec<([u8; 32], Vec<u8>)> = Vec::new();
    for len in [0usize, 1, 7, 8, 9, 15, 16, 100, 4097, 24576] {
        let mut code = vec![0u8; len];
        dice.fill(code.as_mut_slice());
        codes.push((keccak::keccak256(code.as_slice()), code));
    }
    let stored = prefix(4);
    let logged = prefix(5);
    remove_files(stored.as_slice());
    remove_files(logged.as_slice());
    let fd = opened(stored.as_slice(), b".code");
    let mut store = CodeStore::open(fd, 0).unwrap();
    for (hash, code) in codes.iter() {
        assert!(store.put(hash, code.as_slice()).unwrap());
    }
    let whole = store.len();
    sys::file::close(fd).unwrap();
    let mut log = CodeLog::create(logged.as_slice()).unwrap();
    let mut durable = 0u64;
    for (index, (hash, code)) in codes.iter().enumerate() {
        log.put(hash, code.as_slice()).unwrap();
        if index == 5 {
            durable = log.sync().unwrap();
        }
    }
    assert!(log.finish().unwrap() == whole);
    let wanted = code_file(stored.as_slice());
    assert!(wanted.len() as u64 == whole && code_file(logged.as_slice()) == wanted);
    let mut again = CodeLog::open(logged.as_slice(), durable).unwrap();
    assert!(code_file(logged.as_slice()).len() as u64 == durable && durable > 0 && durable < whole);
    for (hash, code) in codes.iter().skip(6) {
        again.put(hash, code.as_slice()).unwrap();
    }
    assert!(again.sync().unwrap() == whole);
    assert!(again.finish().unwrap() == whole);
    assert!(code_file(logged.as_slice()) == wanted);
    let mut large = CodeLog::create(logged.as_slice()).unwrap();
    assert!(large.put(&[0u8; 32], vec![0u8; coil::code::MAX_CODE + 1].as_slice()).is_err());
    assert!(large.finish().unwrap() == 0);
    remove_files(stored.as_slice());
    remove_files(logged.as_slice());
}

#[test]
fn malformed_batch_and_part_return_error() {
    let dir = prefix(99);
    remove_files(dir.as_slice());
    let shared = Shared::create(dir.as_slice()).unwrap();
    let plan = snap::sync::Plan { first: Pivot { number: 10, hash: [1u8; 32] }, accounts: 100, depth: 1, shard_bits: 0 };
    shared.main(snap::sync::Order::Plan(plan)).unwrap();
    let mut hand = Hand::new(&shared, 16, 16);
    let bad_batch = snap::sync::Batch {
        shard: 0,
        pivot: 10,
        keys: vec![[1u8; 32], [2u8; 32]],
        accounts: vec![],
        storages: vec![],
        larges: vec![],
        cells: vec![],
    };
    assert!(matches!(hand.apply(0, snap::sync::Order::Batch(bad_batch)), Err(crate::Error::Order)));
    remove_files(dir.as_slice());
}
