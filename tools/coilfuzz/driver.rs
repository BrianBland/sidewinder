use std::collections::BTreeMap;
use keyed::HashMap;

use coil::codec::Home;
use coil::AccountValue;
use coil::BlockInfo;
use coil::ChangeSet;
use coil::Leaves;
use coil::Store;
use u256::U256;

type Slots = BTreeMap<([u8; 32], [u8; 32]), U256>;
type Accounts = BTreeMap<[u8; 32], AccountValue>;
type Names = HashMap<[u8; 32], [u8; 32]>;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn key(&mut self) -> [u8; 32] {
        let mut key = [0u8; 32];
        for chunk in key.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        key
    }

    fn account(&mut self, names: &mut Names) -> [u8; 32] {
        let mut name = [0u8; 32];
        name[..20].copy_from_slice(&self.key()[..20]);
        let key = keccak::keccak256_20(&address(&name));
        names.insert(key, name);
        key
    }

    fn slot(&mut self, names: &mut Names) -> [u8; 32] {
        let mut name = self.key();
        if self.below(2) == 0 {
            name = U256::from_u64(self.below(40)).to_be_bytes();
            if self.below(3) == 0 {
                name = keccak::keccak256_32(&name);
                name[31] = name[31].wrapping_add(self.below(8) as u8);
            }
        }
        let key = keccak::keccak256_32(&name);
        names.insert(key, name);
        key
    }

    fn near(&mut self, head: [u8; 5]) -> [u8; 32] {
        let mut key = self.key();
        key[..5].copy_from_slice(&head);
        key
    }

    fn word(&mut self) -> U256 {
        U256([self.next() | 1, if self.below(2) == 0 { 0 } else { self.next() }, 0, 0])
    }
}

fn address(name: &[u8; 32]) -> [u8; 20] {
    let mut address = [0u8; 20];
    address.copy_from_slice(&name[..20]);
    address
}

struct Options {
    dir: String,
    seed: u64,
    blocks: u64,
    accounts: usize,
    group_pages: usize,
    filter_pages: usize,
    pool_pages: usize,
    tight: bool,
    unwind: bool,
    reopen: bool,
    scrub: bool,
    cuts: bool,
    hands: usize,
}

struct Step {
    number: u64,
    parent: u64,
    changes: ChangeSet,
    slots: Vec<(([u8; 32], [u8; 32]), Option<U256>)>,
    accounts: Vec<([u8; 32], Option<AccountValue>)>,
}

fn info(number: u64, parent: u64) -> BlockInfo {
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&number.to_le_bytes());
    let mut parent_hash = [0u8; 32];
    parent_hash[..8].copy_from_slice(&parent.to_le_bytes());
    BlockInfo { number, hash, parent_hash }
}

fn set_account(changes: &mut ChangeSet, names: &Names, plain: bool, key: &[u8; 32], value: &AccountValue) {
    if plain { changes.set_account(&address(&names[key]), value) } else { changes.set_account_hashed(key, value) }
}

fn set_slot(changes: &mut ChangeSet, names: &Names, plain: bool, account: &[u8; 32], slot: &[u8; 32], word: U256) {
    match names.get(slot) {
        Some(name) if plain => changes.set_slot(&address(&names[account]), name, word),
        _ => changes.set_slot_hashed(account, slot, word),
    }
}

fn wipe(changes: &mut ChangeSet, names: &Names, plain: bool, key: &[u8; 32]) {
    if plain { changes.delete_account(&address(&names[key])) } else { changes.delete_account_hashed(key) }
}

fn pages_listed(store: &Store) -> u64 {
    let roster = store.roster();
    let mut pages: Vec<u32> = roster.each_storage().flat_map(|(storage, _)| roster.groups(storage)).flat_map(|group| group.pages()).collect();
    let listed = pages.len();
    pages.sort_unstable();
    pages.dedup();
    assert!(roster.is_whole() && pages.len() == listed, "a page is listed twice");
    listed as u64
}

fn leaks(store: &mut Store, number: u64) -> bool {
    for step in 0..64 {
        if store.allocated_pages() == pages_listed(store) {
            return false;
        }
        store.commit(&info(number + step, number + step - 1), &mut ChangeSet::new()).unwrap();
    }
    println!("{} pages are held and {} are listed", store.allocated_pages(), pages_listed(store));
    true
}

fn commit(store: &mut Store, number: u64, parent: u64, changes: &mut ChangeSet) {
    store.spell_out_renewed(changes).unwrap();
    if number == parent + 1 {
        store.commit(&info(number, parent), changes).unwrap();
    } else {
        store.commit_stride(&info(number, parent), changes).unwrap();
    }
}

fn open(options: &Options, base: &str, top: &str, rng: &mut Rng, seen: &mut Seen) -> Store {
    seen.disturb(rng, &format!("{}.values", top));
    let mut config = config(options);
    config.older_generation = rng.below(6) == 0 && !seen.at_oldest;
    let mut store = Store::open_overlay(base.as_bytes(), top.as_bytes(), config).unwrap();
    seen.disturbed |= config.older_generation;
    seen.at_oldest |= config.older_generation && store.fell_back();
    let audit = store.audit();
    assert!(audit.twice == 0, "a slot has two owners after opening: {:?}", audit);
    store.share_strides(options.hands, 1 + rng.below(80) as usize);
    if rng.below(2) == 0 {
        store.load_filters().unwrap();
    }
    store
}

#[derive(Default)]
struct Seen {
    folds: u64,
    fallbacks: u64,
    copies: u64,
    at_oldest: bool,
    restored: u64,
    refused: u64,
    moves: [u64; 3],
    filters: [u64; 6],
    disturbed: bool,
    image: Vec<u8>,
}

impl Seen {
    fn disturb(&mut self, rng: &mut Rng, path: &str) {
        self.disturbed = false;
        let Ok(mut image) = std::fs::read(path) else {
            if rng.below(2) == 0 && !self.image.is_empty() {
                std::fs::write(path, &self.image).unwrap();
                self.disturbed = true;
            }
            return;
        };
        let old = std::mem::replace(&mut self.image, image.clone());
        match rng.below(6) {
            0 => {
                let at = rng.below(image.len() as u64) as usize;
                image[at] ^= 1 << rng.below(8);
            }
            1 => image.truncate(rng.below(image.len() as u64) as usize),
            2 => image = old,
            _ => return,
        }
        std::fs::write(path, &image).unwrap();
        self.disturbed = true;
    }

    fn close(&mut self, store: Store) {
        let written = store.stats();
        self.folds += written.folds;
        self.restored += written.hot_restored;
        self.refused += written.hot_refused;
        assert!(written.hot_refused == 0 || self.disturbed, "values of a clean stop were refused");
        self.copies += written.frozen_copies;
        self.moves = [self.moves[0] + written.page_evens, self.moves[1] + written.page_splits, self.moves[2] + written.page_joins];
        let filters = [written.filter_asks, written.filter_misses, written.filter_denials, written.filter_wasted, written.filter_reads, written.filter_builds];
        self.filters.iter_mut().zip(filters).for_each(|(sum, count)| *sum += count);
        self.at_oldest &= written.checkpoints == 0;
        self.fallbacks += store.fell_back() as u64;
    }
}

struct Reads {
    slots: Vec<([u8; 32], [u8; 32], U256)>,
    accounts: Vec<([u8; 32], Option<AccountValue>)>,
}

fn bring(store: &mut Store, lens: &mut Option<std::sync::Arc<coil::Lens>>) {
    if store.starving() {
        *lens = None;
        store.recall().unwrap();
    }
    store.prefetch_poll(true).unwrap();
}

impl Reads {
    fn agree(&self, store: &mut Store, names: &Names, lend: bool, block: u64) -> bool {
        let mut lens = if lend { store.lend() } else { None };
        let mut ok = true;
        for (key, want) in self.accounts.iter() {
            let address = address(&names[key]);
            let mut got = lens.as_ref().and_then(|lens| lens.account(1, &address));
            while got.is_none() {
                got = store.poke_account(&address).unwrap();
                if got.is_none() {
                    bring(store, &mut lens);
                }
            }
            if got != Some(*want) {
                println!("block {} account {:02x?} read as the node reads it differs", block, &key[..4]);
                ok = false;
            }
        }
        for (account, slot, want) in self.slots.iter() {
            let (address, name) = (address(&names[account]), names[slot]);
            let mut got = lens.as_ref().and_then(|lens| lens.slot(2, &address, &name));
            while got.is_none() {
                got = store.poke_storage(&address, &name).unwrap();
                if got.is_none() {
                    bring(store, &mut lens);
                }
            }
            if got != Some(*want) {
                println!("block {} account {:02x?} slot {:02x?} read as the node reads it differs", block, &account[..4], &slot[..4]);
                ok = false;
            }
        }
        drop(lens);
        store.recall().unwrap();
        ok
    }
}

fn config(options: &Options) -> coil::Config {
    let mut config = coil::Config::new();
    config.pool_pages = options.pool_pages;
    config.backing = sysraw::PageBacking::Transparent;
    config.group_pages = options.group_pages;
    config.filter_pages = options.filter_pages;
    config.hot_account_sets = if options.tight { 1 << 5 } else { 1 << 10 };
    config.hot_slot_sets = if options.tight { 1 << 5 } else { 1 << 12 };
    config.undo_blocks = 64;
    config.wal_segment_bytes = 4 << 20;
    config.checkpoint_dirty_pages = 512;
    config.code_sample = 64 << 10;
    config.fold_bytes = [0, 1, 1 << 16][(options.seed % 3) as usize];
    config
}

fn remove(prefix: &str) {
    let path = std::path::Path::new(prefix);
    let stem = format!("{}.", path.file_name().unwrap().to_str().unwrap());
    if let Ok(entries) = std::fs::read_dir(path.parent().unwrap()) {
        for entry in entries.flatten() {
            if entry.file_name().to_str().unwrap_or("").starts_with(&stem) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

fn slots_of(slots: &Slots, account: &[u8; 32]) -> Vec<([u8; 32], U256)> {
    slots.range((*account, [0u8; 32])..=(*account, [0xffu8; 32])).map(|(key, value)| (key.1, *value)).collect()
}

fn check(store: &mut Store, accounts: &Accounts, slots: &Slots, which: &[[u8; 32]], tag: &str) -> bool {
    let mut ok = true;
    for account in which.iter() {
        if store.account_hashed(account).unwrap() != accounts.get(account).copied() {
            println!("{} account {:02x?} differs", tag, &account[..4]);
            ok = false;
        }
        let mut seen: Vec<([u8; 32], U256)> = Vec::new();
        store.scan_storage(account, &[0u8; 32], None, &mut |key, value| {
            seen.push((*key, value));
            true
        })
        .unwrap();
        let want = slots_of(slots, account);
        let coded: usize = want.iter().map(|(key, value)| coil::store::coded_len(key, 32 - value.to_be_bytes().iter().take_while(|byte| **byte == 0).count())).sum();
        let home = store.storage_home(account).unwrap();
        let fits = match home {
            Home::Empty => want.is_empty(),
            Home::Inline => coil::codec::packs(want.len(), coded) && !want.is_empty(),
            Home::Stored(_) => !want.is_empty(),
        };
        if !fits {
            println!("{} account {:02x?} with {} slots in {} coded bytes has home {:?}", tag, &account[..4], want.len(), coded, home);
            ok = false;
        }
        if seen != want {
            let missing = want.iter().filter(|entry| !seen.contains(entry)).count();
            let extra = seen.iter().filter(|entry| !want.contains(entry)).count();
            println!("{} account {:02x?} scan want {} got {} missing {} extra {}", tag, &account[..4], want.len(), seen.len(), missing, extra);
            ok = false;
        }
        for (key, value) in want.iter() {
            if store.storage_hashed(account, key).unwrap() != *value {
                println!("{} account {:02x?} slot {:02x?} point read differs", tag, &account[..4], &key[..4]);
                ok = false;
                break;
            }
        }
    }
    ok
}

struct ScrubCheck {
    held: Option<([u8; 32], [u8; 32], Vec<([u8; 32], U256)>)>,
    visits: u64,
    aborts: u64,
    bad: u64,
}

impl ScrubCheck {
    fn step(&mut self, store: &mut Store, accounts: &Accounts, slots: &Slots) -> u64 {
        let mut finished: Vec<([u8; 32], [u8; 32], Vec<([u8; 32], U256)>)> = Vec::new();
        let held = &mut self.held;
        let aborts = &mut self.aborts;
        let step = store
            .scrub_step(6, 16, |key, root, part_slots, part| {
                if part == coil::scrub::Part::Abort {
                    *held = None;
                    *aborts += 1;
                    return;
                }
                let mut current = match held.take() {
                    Some(current) if current.0 == *key && part != coil::scrub::Part::Whole => current,
                    _ => (*key, *root, Vec::new()),
                };
                current.2.extend_from_slice(part_slots);
                if part == coil::scrub::Part::More {
                    *held = Some(current);
                } else {
                    finished.push(current);
                }
            })
            .unwrap();
        for (key, root, seen) in finished.into_iter() {
            self.visits += 1;
            let want_root = accounts.get(&key).map(|value| value.storage_root).unwrap_or(coil::EMPTY_STORAGE_ROOT);
            if root != want_root || seen != slots_of(slots, &key) {
                println!("scrub account {:02x?} root ok {} want {} got {}", &key[..4], root == want_root, slots_of(slots, &key).len(), seen.len());
                self.bad += 1;
            }
        }
        self.bad
    }
}

type Codes = Vec<([u8; 32], Vec<u8>)>;

fn add_codes(changes: &mut ChangeSet, codes: &mut Codes, rng: &mut Rng) {
    for _ in 0..rng.below(4) {
        let (kind, size) = (rng.below(6), rng.below(2_000));
        let mut code: Vec<u8> = (0..size).map(|at| (at * at / 7 + kind * 41) as u8).collect();
        for _ in 0..size / 100 {
            code[rng.below(size) as usize] = rng.next() as u8;
        }
        let hash = rng.key();
        changes.add_code(&hash, &code);
        codes.push((hash, code));
    }
}

fn holds(store: &mut Store, codes: &Codes, tag: &str) -> bool {
    let mut out = Vec::new();
    let lost = codes.iter().filter(|(hash, code)| !store.code(hash, &mut out).unwrap() || out != *code).count();
    if lost > 0 {
        println!("{tag} {lost} of {} codes are missing or wrong", codes.len());
    }
    lost == 0
}

fn undo(slots: &mut Slots, accounts: &mut Accounts, steps: &[Step]) {
    for step in steps.iter().rev() {
        for (key, value) in step.slots.iter() {
            match value {
                Some(value) => slots.insert(*key, *value),
                None => slots.remove(key),
            };
        }
        for (key, value) in step.accounts.iter() {
            match value {
                Some(value) => accounts.insert(*key, *value),
                None => accounts.remove(key),
            };
        }
    }
}

fn run(options: &Options) -> u64 {
    let base = format!("{}/base{}", options.dir, options.seed);
    let top = format!("{}/top{}", options.dir, options.seed);
    remove(&base);
    remove(&top);
    let mut rng = Rng(options.seed.wrapping_mul(2654435761) | 1);
    let mut accounts: Accounts = BTreeMap::new();
    let mut slots: Slots = BTreeMap::new();
    let mut names = Names::default();
    let mut keys: Vec<[u8; 32]> = (0..options.accounts).map(|_| rng.account(&mut names)).collect();
    let growers: Vec<[u8; 32]> = keys[..6].to_vec();
    let targets = [300u64, 900, 2500, 7500, 12000, 20000];
    let mut changes = ChangeSet::new();
    let filter_pages = if options.seed % 5 > 1 { options.filter_pages } else { usize::MAX };
    let mut store = Store::create(base.as_bytes(), coil::Config { filter_pages, ..config(options) }).unwrap();
    let mut number = 1u64;
    for chunk in keys.chunks(400) {
        changes.clear();
        for account in chunk.iter() {
            let value = AccountValue { nonce: 1, balance: U256([rng.next(), 0, 0, 0]), code_hash: rng.key(), storage_root: rng.key() };
            changes.set_account_hashed(account, &value);
            accounts.insert(*account, value);
            let count = if growers.contains(account) { 1 + rng.below(5) } else { rng.below(4) + if rng.below(10) == 0 { rng.below(200) } else { 0 } };
            for _ in 0..count {
                let slot = rng.slot(&mut names);
                let word = rng.word();
                changes.set_slot_hashed(account, &slot, word);
                slots.insert((*account, slot), word);
            }
        }
        store.commit(&info(number, number - 1), &mut changes).unwrap();
        number += 1;
    }
    store.checkpoint().unwrap();
    store.sync().unwrap();
    drop(store);
    let mut seen = Seen::default();
    let mut store = open(options, &base, &top, &mut rng, &mut seen);
    let mut failures = 0u64;
    if !check(&mut store, &accounts, &slots, &keys, "open") {
        failures += 1;
    }
    let mut codes = Codes::new();
    let mut history: Vec<Step> = Vec::new();
    let mut unwinds = 0u64;
    let mut cuts = 0u64;
    let mut wiped = 0u64;
    let crowd = (options.seed % 2 == 0).then(|| [0x5a, options.seed as u8, 0xff, 0, 0x81]);
    let mut strides = 0u64;
    let mut scrub = ScrubCheck { held: None, visits: 0, aborts: 0, bad: 0 };
    let mut block = 0u64;
    while block < options.blocks && failures < 4 {
        let mut before_slots: HashMap<([u8; 32], [u8; 32]), Option<U256>> = HashMap::default();
        let mut before_accounts: HashMap<[u8; 32], Option<AccountValue>> = HashMap::default();
        changes.clear();
        let plain = rng.below(8) > 0;
        let mut touched: Vec<[u8; 32]> = Vec::new();
        for (index, grower) in growers.iter().enumerate() {
            if rng.below(3) != 0 {
                continue;
            }
            let have = slots_of(&slots, grower);
            let fresh = AccountValue { nonce: 1, balance: U256([7, 0, 0, 0]), code_hash: rng.key(), storage_root: rng.key() };
            before_accounts.insert(*grower, accounts.get(grower).copied());
            touched.push(*grower);
            if index < 5 && !have.is_empty() && rng.below(150) == 0 {
                before_slots.extend(have.iter().map(|(slot, value)| ((*grower, *slot), Some(*value))));
                slots.retain(|key, _| key.0 != *grower);
                wiped += 1;
                if plain && rng.below(2) == 0 {
                    changes.renew_account(&address(&names[grower]), &fresh);
                    accounts.insert(*grower, fresh);
                } else {
                    wipe(&mut changes, &names, plain, grower);
                    accounts.remove(grower);
                }
                continue;
            }
            let adds = if (have.len() as u64) < targets[index] { 1 + rng.below(1 + targets[index] / 60) } else { rng.below(10) };
            let shrinks = index < 4 && rng.below(120) == 0;
            let edits = if shrinks { have.len() as u64 * 2 } else if (have.len() as u64) >= targets[index] { rng.below(12) } else { rng.below(3) };
            set_account(&mut changes, &names, plain, grower, accounts.entry(*grower).or_insert(fresh));
            for _ in 0..adds {
                let slot = match crowd {
                    Some(head) if index == 5 => rng.near(head),
                    _ => rng.slot(&mut names),
                };
                let word = rng.word();
                before_slots.entry((*grower, slot)).or_insert(slots.get(&(*grower, slot)).copied());
                set_slot(&mut changes, &names, plain, grower, &slot, word);
                slots.insert((*grower, slot), word);
            }
            for _ in 0..if have.is_empty() { 0 } else { edits } {
                let slot = have[rng.below(have.len() as u64) as usize].0;
                before_slots.entry((*grower, slot)).or_insert(slots.get(&(*grower, slot)).copied());
                if block % 2 == 0 || shrinks {
                    set_slot(&mut changes, &names, plain, grower, &slot, U256::ZERO);
                    slots.remove(&(*grower, slot));
                } else {
                    let word = rng.word();
                    set_slot(&mut changes, &names, plain, grower, &slot, word);
                    slots.insert((*grower, slot), word);
                }
            }
        }
        for _ in 0..rng.below(20) {
            let account = keys[6 + rng.below(keys.len() as u64 - 6) as usize];
            before_accounts.entry(account).or_insert(accounts.get(&account).copied());
            let mut value = accounts[&account];
            value.nonce += 1;
            set_account(&mut changes, &names, plain, &account, &value);
            accounts.insert(account, value);
            for _ in 0..rng.below(4) {
                let existing = slots_of(&slots, &account);
                let (slot, word) = if !existing.is_empty() && rng.below(2) == 0 {
                    (existing[rng.below(existing.len() as u64) as usize].0, U256::ZERO)
                } else {
                    (rng.slot(&mut names), rng.word())
                };
                before_slots.entry((account, slot)).or_insert(slots.get(&(account, slot)).copied());
                set_slot(&mut changes, &names, plain, &account, &slot, word);
                if word.is_zero() {
                    slots.remove(&(account, slot));
                } else {
                    slots.insert((account, slot), word);
                }
            }
            touched.push(account);
        }
        if rng.below(200) == 0 {
            let account = rng.account(&mut names);
            let value = AccountValue { nonce: 0, balance: U256([1, 0, 0, 0]), code_hash: rng.key(), storage_root: rng.key() };
            before_accounts.insert(account, None);
            set_account(&mut changes, &names, plain, &account, &value);
            accounts.insert(account, value);
            keys.push(account);
        }
        let mut reads = Reads {
            slots: before_slots.iter().filter(|(key, _)| names.contains_key(&key.1)).map(|(key, value)| (key.0, key.1, value.unwrap_or(U256::ZERO))).collect(),
            accounts: before_accounts.iter().map(|(key, value)| (*key, *value)).collect(),
        };
        reads.accounts.push((rng.account(&mut names), None));
        for account in touched.iter() {
            let place = (*account, rng.slot(&mut names));
            let held = before_slots.get(&place).copied().unwrap_or(slots.get(&place).copied());
            reads.slots.push((place.0, place.1, held.unwrap_or(U256::ZERO)));
        }
        if !reads.agree(&mut store, &names, options.hands > 0 && rng.below(2) == 0, block) {
            failures += 1;
        }
        add_codes(&mut changes, &mut codes, &mut rng);
        let parent = number - 1;
        if options.hands > 0 && rng.below(3) > 0 {
            number += 1 + rng.below(40);
            strides += 1;
        }
        commit(&mut store, number, parent, &mut changes);
        history.push(Step { number, parent, changes: std::mem::replace(&mut changes, ChangeSet::new()), slots: before_slots.into_iter().collect(), accounts: before_accounts.into_iter().collect() });
        number += 1;
        if history.len() > 60 {
            history.remove(0);
        }
        if options.scrub && scrub.step(&mut store, &accounts, &slots) > 0 {
            failures += 1;
            scrub.bad = 0;
        }
        if rng.below(4) == 0 {
            store.filter_step().unwrap();
        }
        if block % 97 == 0 && !check(&mut store, &accounts, &slots, &touched, &format!("block {}", block)) {
            failures += 1;
        }
        if options.unwind && history.len() > 5 && rng.below(300) == 0 {
            let depth = 1 + rng.below(history.len() as u64 - 1) as usize;
            let clean = rng.below(2) == 0;
            if clean {
                store.save_values().unwrap();
            }
            seen.close(store);
            store = open(options, &base, &top, &mut rng, &mut seen);
            scrub.held = None;
            let from = history.len() - depth;
            while store.head().number > history[from].parent {
                store.unwind().unwrap();
            }
            let mut old_slots = slots.clone();
            let mut old_accounts = accounts.clone();
            undo(&mut old_slots, &mut old_accounts, &history[from..]);
            let all: Vec<[u8; 32]> = old_accounts.keys().copied().collect();
            if !check(&mut store, &old_accounts, &old_slots, &all, &format!("unwind {} at block {}", depth, block)) {
                failures += 1;
            }
            for step in history[from..].iter_mut() {
                commit(&mut store, step.number, step.parent, &mut step.changes);
            }
            let tag = format!("replay {} at block {}", depth, block);
            if !check(&mut store, &accounts, &slots, &all, &tag) || !holds(&mut store, &codes, &tag) {
                failures += 1;
            }
            unwinds += 1;
        }
        if options.cuts && rng.below(150) == 0 {
            let stage = 1 + rng.below(coil::store::FAULTS as u64) as u8;
            let cut = store.checkpoint_interrupted(stage);
            if cut.is_err() && cut != Err(coil::Error::Injected) {
                println!("cut at stage {} of block {} gave {:?}", stage, block, cut);
                failures += 1;
            }
            seen.close(store);
            store = open(options, &base, &top, &mut rng, &mut seen);
            scrub.held = None;
            let all: Vec<[u8; 32]> = accounts.keys().copied().collect();
            let tag = format!("cut at stage {} of block {}", stage, block);
            if store.head().number != number - 1 || !check(&mut store, &accounts, &slots, &all, &tag) || !holds(&mut store, &codes, &tag) {
                failures += 1;
            }
            cuts += 1;
        }
        if options.reopen && (block % 1000 == 999 || rng.below(400) == 0) {
            if rng.below(3) == 0 {
                store.sync().unwrap();
            } else {
                store.save_values().unwrap();
            }
            seen.close(store);
            store = open(options, &base, &top, &mut rng, &mut seen);
            scrub.held = None;
        }
        block += 1;
    }
    if !check(&mut store, &accounts, &slots, &keys, "final") || !holds(&mut store, &codes, "final") {
        failures += 1;
    }
    let sizes: Vec<usize> = growers.iter().map(|grower| slots_of(&slots, grower).len()).collect();
    let audit = store.audit();
    if audit.twice != 0 {
        println!("a slot has two owners at the end: {:?}", audit);
        failures += 1;
    }
    let passes = store.scrub_passes();
    while options.scrub && store.scrub_passes() < passes + 2 {
        failures += scrub.step(&mut store, &accounts, &slots);
        store.filter_step().unwrap();
    }
    if leaks(&mut store, number) {
        failures += 1;
    }
    seen.close(store);
    let code_bytes = std::fs::metadata(format!("{top}.code")).unwrap().len();
    println!("seed {} blocks {} codes {} in {} of {} bytes strides {} unwinds {} cuts {} wiped {} evens, splits, joins {:?}, filters asked, not held, denied, wasted, read, built {:?}, growers {:?} scrub_visits {} scrub_aborts {} scrub_passes {} folds {} fallbacks {} copies {} restored {} refused {} failures {}", options.seed, block, codes.len(), code_bytes, codes.iter().map(|(_, code)| code.len()).sum::<usize>(), strides, unwinds, cuts, wiped, seen.moves, seen.filters, sizes, scrub.visits, scrub.aborts, passes, seen.folds, seen.fallbacks, seen.copies, seen.restored, seen.refused, failures);
    remove(&base);
    remove(&top);
    failures
}

fn main() {
    let raw: Vec<String> = std::env::args().collect();
    let mut values: HashMap<String, String> = HashMap::default();
    let mut index = 1;
    while index + 1 < raw.len() {
        values.insert(raw[index].trim_start_matches("--").to_string(), raw[index + 1].clone());
        index += 2;
    }
    let number = |name: &str, default: u64| values.get(name).map(|value| value.parse().unwrap()).unwrap_or(default);
    let options = Options {
        dir: values.get("dir").cloned().unwrap_or("/var/tmp/sw-coilfuzz".to_string()),
        seed: number("seed", 1),
        blocks: number("blocks", 6000),
        accounts: number("accounts", 400) as usize,
        group_pages: number("group-pages", 4) as usize,
        filter_pages: number("filter-pages", 2) as usize,
        pool_pages: number("pool-pages", 2048) as usize,
        tight: number("tight", 1) == 1,
        unwind: number("unwind", 1) == 1,
        reopen: number("reopen", 1) == 1,
        scrub: number("scrub", 1) == 1,
        cuts: number("cuts", 1) == 1,
        hands: number("hands", 4) as usize,
    };
    std::fs::create_dir_all(&options.dir).unwrap();
    if run(&options) > 0 {
        std::process::exit(1);
    }
}
