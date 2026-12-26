use std::cell::Cell;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use annals::{Annals, Chart, Did, Error, Flaw, Limits, Opened, Settings, Step, Why, Writer};
use evm::{AccountInfo, B256};
use u256::U256;

use crate::archive::{explain_errno, sequences, set_aside, CHUNK, KEPT_FREE, LEAST_FREE, NICE, REST_AFTER_TROUBLE, TO_THE_END};

pub struct Kind {
    pub name: &'static str,
    pub what: &'static str,
    count: fn(u64, u64),
    gaps: &'static meter::Counter,
}

pub static STATE: Kind = Kind { name: "state_history", what: "state", count: crate::metrics::state_history, gaps: &crate::metrics::STATE_HISTORY_GAPS };
pub static PROOFS: Kind = Kind { name: "proof_history", what: "proofs", count: crate::metrics::proof_history, gaps: &crate::metrics::PROOF_HISTORY_GAPS };

const SUFFIX: &str = ".state";
const MOST_READ_BACK: usize = 4096;
const BYTES_PER_INDEX_BYTE: u64 = 64;
const MERGING: u64 = 64 << 20;

struct Bell {
    rung: bool,
    closed: bool,
    asked: u64,
    wanted: Option<Wanted>,
    answered: (u64, bool),
}

#[derive(Clone, Copy)]
struct Wanted {
    ticket: u64,
    number: u64,
    hash: B256,
}

pub struct Past {
    kind: &'static Kind,
    annals: Arc<Annals>,
    bell: Mutex<Bell>,
    rings: Condvar,
    answers: Condvar,
    urgent: AtomicBool,
    hurry: AtomicBool,
    lost: AtomicBool,
    lull: Arc<coil::Lull>,
}

pub struct Keeper {
    writer: Writer,
    path: String,
    budget: u64,
}

struct Quiet<'a> {
    lull: &'a coil::Lull,
    hurry: &'a AtomicBool,
    urgent: &'a AtomicBool,
    to_the_end: bool,
    unsent: Cell<u64>,
}

impl annals::Gate for Quiet<'_> {
    fn wait(&self) -> bool {
        self.lull.wait_either(self.hurry, self.urgent);
        self.to_the_end || !self.hurry.load(Ordering::Acquire)
    }

    fn written(&self, fd: i32, _offset: u64, len: u64) {
        self.unsent.set(self.unsent.get() + len);
        if self.unsent.get() >= CHUNK as u64 && !self.hurry.load(Ordering::Acquire) {
            let _ = sysraw::file::write_out(fd, 0, TO_THE_END);
            self.unsent.set(0);
        }
    }
}

fn meaning(flaw: Flaw) -> String {
    match flaw {
        Flaw::Foreign => String::from("not a history file of this node"),
        Flaw::Version(version) => format!("written by another version of the node (format {})", version),
        Flaw::Chain(chain) => format!("holds the history of chain {}", chain),
        Flaw::Damaged => String::from("damaged"),
        Flaw::Io(errno) => format!("cannot be read: Io({})", errno),
    }
}

fn explain(error: Error) -> String {
    match error {
        Error::Io(errno) => explain_errno(errno),
        Error::Damaged => String::from("a file is damaged"),
        Error::Stopped => String::from("stopped"),
    }
}

pub fn most_memory(budget: u64) -> u64 {
    if budget == 0 { 0 } else { 2 * Limits::of(budget).memory + MERGING + budget / BYTES_PER_INDEX_BYTE }
}

pub fn account_in(value: &[u8]) -> Option<Option<AccountInfo>> {
    if value.is_empty() {
        return Some(None);
    }
    let (value, _) = coil::codec::decode_account(value)?;
    Some(Some(AccountInfo { balance: value.balance, nonce: value.nonce, code_hash: value.code_hash }))
}

pub fn word_in(value: &[u8]) -> Option<U256> {
    coil::codec::decode_word(value)
}

pub fn from_log(store: &mut coil::Store) -> impl FnMut() -> Option<Step> + '_ {
    let (mut back, mut bytes) = (0, Vec::new());
    move || {
        let found = back < MOST_READ_BACK && matches!(store.record_back(back, &mut bytes), Ok(true));
        back += 1;
        if found { follow::state_step(&bytes) } else { None }
    }
}

impl Past {
    pub fn open(kind: &'static Kind, path: &str, chain: u64, budget: u64, flush: u64, head: coil::BlockInfo, lull: Arc<coil::Lull>, older: impl FnMut() -> Option<Step>) -> Result<(Arc<Past>, Keeper), String> {
        std::fs::create_dir_all(path).map_err(|error| error.to_string())?;
        let present = sequences(path, SUFFIX)?;
        let settings = Settings { prefix: format!("{}/", path).into_bytes(), chain, limits: Limits { flush_steps: flush, ..Limits::of(budget) } };
        let Opened { annals, writer, refused, unfinished, unused, recovered } = annals::open(settings, &present, head.number, &head.hash, older).map_err(explain)?;
        for (seq, flaw) in refused {
            let name = format!("{:010}{}", seq, SUFFIX);
            match flaw {
                Flaw::Io(_) => crate::halt::say(&format!("E\t{}\t{}/{}\t{}: left alone", kind.name, path, name, meaning(flaw))),
                _ => set_aside(kind.name, path, &name, &meaning(flaw)),
            }
        }
        let chart = annals.chart();
        println!("I\t{}\tfirst\t{}\tlast\t{}\tmb\t{}\tfrom_log\t{}\tunused\t{}\tunfinished\t{}", kind.name, chart.oldest(), chart.number(), chart.disk_bytes() >> 20, recovered, unused, unfinished);
        let bell = Bell { rung: true, closed: false, asked: 0, wanted: None, answered: (0, false) };
        let past = Past { kind, annals, bell: Mutex::new(bell), rings: Condvar::new(), answers: Condvar::new(), urgent: AtomicBool::new(false), hurry: AtomicBool::new(false), lost: AtomicBool::new(false), lull };
        past.count();
        Ok((Arc::new(past), Keeper { writer, path: String::from(path), budget }))
    }

    fn count(&self) {
        let chart = self.annals.chart();
        (self.kind.count)(chart.oldest(), chart.disk_bytes());
    }

    pub fn chart(&self) -> Arc<Chart> {
        self.annals.chart()
    }

    pub fn ring(&self, closing: bool) {
        let mut bell = self.bell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        bell.rung = true;
        bell.closed |= closing;
        drop(bell);
        self.rings.notify_one();
    }

    pub fn add(&self, step: Option<Step>, number: u64, hash: &B256) {
        let Some(step) = step.filter(|step| step.number == number && step.hash == *hash && !self.lost.load(Ordering::Acquire)) else { return self.restart(number, hash) };
        let follows = self.annals.follows(&step);
        let empty = self.chart().runs() == 0;
        if step.skipped > 0 && (empty || !follows) {
            return self.restart(number, hash);
        }
        if !follows && !empty {
            self.kind.gaps.add(1);
        }
        self.annals.push(step);
        self.ring(false);
    }

    pub fn restart(&self, number: u64, hash: &B256) {
        if self.chart().runs() > 0 {
            self.kind.gaps.add(1);
        }
        self.annals.restart(number, hash);
        self.ring(false);
    }

    pub fn rewind(&self, number: u64, hash: &B256) {
        self.annals.rewind(number, hash);
        self.ring(false);
    }

    pub fn close(&self) {
        self.hurry.store(true, Ordering::Release);
        self.ring(true);
    }

    pub fn abandon(&self) {
        self.lost.store(true, Ordering::Release);
        let chart = self.chart();
        self.annals.restart(chart.number(), &chart.hash());
        self.answer(self.wanted(), false);
    }

    pub fn settle(&self, number: u64, hash: &B256, patience: Duration) -> bool {
        let until = Instant::now() + patience;
        let mut bell = self.bell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if bell.closed || self.lost.load(Ordering::Acquire) {
            return false;
        }
        bell.asked += 1;
        let ticket = bell.asked;
        bell.wanted = Some(Wanted { ticket, number, hash: *hash });
        bell.rung = true;
        self.urgent.store(true, Ordering::Release);
        self.rings.notify_one();
        while bell.answered.0 < ticket {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                bell.wanted = None;
                self.urgent.store(false, Ordering::Release);
                return false;
            }
            bell = self.answers.wait_timeout(bell, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
        bell.answered.1
    }

    fn answer(&self, wanted: Option<Wanted>, kept: bool) {
        let mut bell = self.bell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let (Some(answered), Some(waiting)) = (wanted, bell.wanted) {
            if answered.ticket == waiting.ticket {
                bell.wanted = None;
                bell.answered = (answered.ticket, kept);
                self.urgent.store(false, Ordering::Release);
                self.answers.notify_all();
            }
        }
    }

    fn wanted(&self) -> Option<Wanted> {
        self.bell.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).wanted
    }

    fn is_closed(&self) -> bool {
        self.hurry.load(Ordering::Acquire)
    }

    fn rest(&self, longest: Option<Duration>) {
        let until = longest.map(|longest| Instant::now() + longest);
        let mut bell = self.bell.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        while !bell.rung && !bell.closed {
            bell = match until {
                None => self.rings.wait(bell).unwrap_or_else(|poisoned| poisoned.into_inner()),
                Some(until) => {
                    let left = until.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    self.rings.wait_timeout(bell, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0
                }
            };
        }
        bell.rung = false;
    }

    pub fn run(&self, mut keeper: Keeper) {
        let _ = sysraw::thread::set_nice(0, NICE);
        let mut resting: Option<Instant> = None;
        let mut said = false;
        let trouble = |reason: String, said: &mut bool| {
            if !std::mem::replace(said, true) {
                crate::halt::say(&format!("E\t{}\tnothing is written for now: {}", self.kind.name, reason));
            }
            Some(Instant::now() + REST_AFTER_TROUBLE)
        };
        while !self.is_closed() {
            resting = resting.filter(|until| Instant::now() < *until);
            if let Some(free) = std::fs::File::open(&keeper.path).ok().and_then(|directory| sysraw::file::free_bytes(directory.as_raw_fd()).ok()) {
                keeper.writer.set_budget(keeper.budget.min((self.chart().disk_bytes() + free).saturating_sub(KEPT_FREE)));
                if free < LEAST_FREE && resting.is_none() {
                    resting = trouble(format!("less than {} GB are free, and the state of the head needs them", LEAST_FREE >> 30), &mut said);
                }
            }
            let gate = Quiet { lull: &self.lull, hurry: &self.hurry, urgent: &self.urgent, to_the_end: false, unsent: Cell::new(0) };
            if let Some(wanted) = self.wanted() {
                let chart = self.chart();
                if resting.is_some() || (chart.number() >= wanted.number && !chart.has(wanted.number)) {
                    self.answer(Some(wanted), false);
                } else if chart.hash_of(wanted.number) == Ok(Some(wanted.hash)) {
                    match keeper.writer.finish(&gate) {
                        Ok(()) => self.answer(Some(wanted), true),
                        Err(Error::Stopped) => {}
                        Err(error) => resting = trouble(explain(error), &mut said),
                    }
                    continue;
                }
            }
            match keeper.writer.turn(resting.is_none(), &gate) {
                Ok(Did::Work) => {}
                Ok(Did::Nothing) => {
                    if resting.is_none() {
                        said = false;
                    }
                    self.count();
                    self.rest(resting.map(|until| until.saturating_duration_since(Instant::now())));
                }
                Ok(Did::Shortened(why, upto)) => self.shortened(&keeper.path, why, upto),
                Err(Error::Stopped) => {}
                Err(error) => resting = trouble(explain(error), &mut said),
            }
        }
        let gate = Quiet { lull: &self.lull, hurry: &self.hurry, urgent: &self.urgent, to_the_end: true, unsent: Cell::new(0) };
        let finished = keeper.writer.finish(&gate);
        self.answer(self.wanted(), false);
        if let Err(error) = finished {
            trouble(explain(error), &mut said);
        }
    }

    fn shortened(&self, path: &str, why: Why, upto: u64) {
        let reason = match why {
            Why::Budget => return,
            Why::Memory => "writing cannot keep up",
            Why::Damage(seq) => {
                if let Some(seq) = seq {
                    set_aside(self.kind.name, path, &format!("{:010}{}", seq, SUFFIX), "cannot be read back");
                }
                "a file is damaged"
            }
        };
        if self.kind.gaps.total() < MOST_COMPLAINTS {
            crate::halt::say(&format!("E\t{}\t{} before block {} is given up: {}", self.kind.name, self.kind.what, upto, reason));
        }
        self.kind.gaps.add(1);
    }
}

const MOST_COMPLAINTS: u64 = 20;

#[cfg(test)]
mod tests {
    use super::*;
    use coil::{AccountValue, BlockInfo, ChangeSet, Leaves, Store};
    use std::collections::BTreeMap;

    type World = BTreeMap<u8, (u64, BTreeMap<u8, u64>)>;

    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: u64) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) % sides
        }
    }

    struct Table {
        store: Store,
        worlds: BTreeMap<u64, (B256, World, bool)>,
        first: u64,
        dealt: u64,
        wiped: u64,
        dice: Dice,
    }

    fn slot_of(slot: u8) -> [u8; 32] {
        [slot; 32]
    }

    impl Table {
        fn new(directory: &str, seed: u64) -> Table {
            let mut config = coil::Config::new();
            config.pool_pages = 1 << 12;
            config.undo_blocks = 4096;
            let mut store = Store::create(format!("{}/coil", directory).as_bytes(), config).unwrap();
            store.commit(&BlockInfo { number: 1000, hash: [1; 32], parent_hash: [0; 32] }, &mut ChangeSet::new()).unwrap();
            Table { store, worlds: BTreeMap::from([(1000, ([1; 32], World::new(), false))]), first: 1000, dealt: 0, wiped: 0, dice: Dice(seed) }
        }

        fn head(&self) -> (u64, B256, World) {
            let (number, (hash, world, _)) = self.worlds.last_key_value().unwrap();
            (*number, *hash, world.clone())
        }

        fn deal(&mut self, skipped: u64) -> (u64, B256) {
            let (above, parent, mut world) = self.head();
            let mut changes = ChangeSet::new();
            let mut wiped = 0;
            for account in 0..6u8 {
                if self.dice.roll(3) > 0 {
                    continue;
                }
                let address = [account + 1; 20];
                let (kind, known) = (self.dice.roll(6), world.contains_key(&account));
                if known && kind == 0 {
                    world.remove(&account);
                    changes.delete_account(&address);
                    continue;
                }
                let entry = world.entry(account).or_default();
                entry.0 = 1 + self.dice.roll(1 << 20);
                let renewed = known && kind == 1;
                let gone = if renewed { std::mem::take(&mut entry.1) } else { BTreeMap::new() };
                for _ in 0..self.dice.roll(5) {
                    let (slot, value) = (self.dice.roll(8) as u8, self.dice.roll(4) * self.dice.roll(1 << 20));
                    entry.1.insert(slot, value);
                    changes.set_slot(&address, &slot_of(slot), U256::from_u64(value));
                }
                wiped += gone.keys().filter(|slot| !entry.1.contains_key(slot)).count() as u64;
                entry.1.retain(|_, value| *value > 0);
                let storage_root = if entry.1.is_empty() { coil::EMPTY_STORAGE_ROOT } else { [7; 32] };
                let value = AccountValue { nonce: 1, balance: U256::from_u64(entry.0), code_hash: coil::EMPTY_CODE_HASH, storage_root };
                if renewed {
                    changes.renew_account(&address, &value);
                } else {
                    changes.set_account(&address, &value);
                }
            }
            self.store.spell_out_renewed(&mut changes).unwrap();
            self.dealt += 1;
            self.wiped += wiped;
            let info = BlockInfo { number: above + skipped + 1, hash: keccak::keccak256(&self.dealt.to_be_bytes()), parent_hash: parent };
            if skipped > 0 {
                self.store.commit_stride(&info, &mut changes).unwrap();
            } else {
                self.store.commit(&info, &mut changes).unwrap();
            }
            self.worlds.insert(info.number, (info.hash, world, skipped > 0));
            (info.number, info.hash)
        }

        fn undo(&mut self) -> bool {
            if self.worlds.len() < 2 || self.worlds.last_key_value().unwrap().1.2 {
                return false;
            }
            self.store.unwind().unwrap();
            self.worlds.pop_last();
            true
        }

        fn reads(&mut self, chart: &Chart, number: u64) {
            let world = self.worlds[&number].1.clone();
            let mut scratch = Vec::new();
            for account in 0..6u8 {
                let address = [account + 1; 20];
                let trie = keccak::keccak256_20(&address);
                let info = match chart.find(&annals::ACCOUNTS, &trie, number, &mut scratch).unwrap() {
                    Some(value) => account_in(&value).unwrap().map(|info| info.balance),
                    None => self.store.account(&address).unwrap().map(|value| value.balance),
                };
                let entry = world.get(&account);
                assert_eq!(info, entry.map(|entry| U256::from_u64(entry.0)), "account {} at {}", account, number);
                for slot in 0..8u8 {
                    let word = match chart.find(&trie, &keccak::keccak256(&slot_of(slot)), number, &mut scratch).unwrap() {
                        Some(value) => word_in(&value).unwrap(),
                        None => self.store.storage(&address, &slot_of(slot)).unwrap(),
                    };
                    assert_eq!(word, U256::from_u64(entry.and_then(|entry| entry.1.get(&slot)).copied().unwrap_or(0)), "slot {} of {} at {}", slot, account, number);
                }
            }
        }

        fn check(&mut self, past: &Past, every: bool) {
            let chart = past.chart();
            let (head, hash, _) = self.head();
            assert_eq!((chart.number(), chart.hash()), (head, hash));
            for number in 1000..head + 2 {
                let known = self.worlds.get(&number).map(|world| world.0).filter(|_| number >= self.first);
                assert_eq!(chart.has(number), known.is_some(), "{} of {}..{}", number, self.first, head);
                if known.is_some() && (every || self.dice.roll(16) == 0) {
                    assert_eq!(chart.hash_of(number).unwrap(), known);
                    self.reads(&chart, number);
                }
            }
        }
    }

    #[test]
    fn older_state_reads_as_it_was_through_strides_reorgs_holes_and_restarts() {
        let (mut from_files, mut holes, mut strides, mut wiped) = (0, 0, 0, 0);
        for seed in 0..6 {
            let directory = format!("{}/sw-past-{}-{}", std::env::temp_dir().display(), std::process::id(), seed);
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).unwrap();
            let mut table = Table::new(&directory, seed);
            for _ in 0..8 {
                let (head, lull, flush) = (table.store.head(), table.store.lull(), 1 + table.dice.roll(24));
                let (past, keeper) = Past::open(&STATE, &format!("{}/state", directory), 8453, 1 << 30, flush, head, lull, from_log(&mut table.store)).unwrap();
                let chart = past.chart();
                assert!(chart.oldest() <= table.first, "{} {}", chart.oldest(), table.first);
                from_files += (chart.disk_bytes() > 0) as u64;
                table.first = chart.oldest();
                table.check(&past, true);
                let works = table.dice.roll(4) > 0;
                std::thread::scope(|scope| {
                    if works {
                        scope.spawn(|| past.run(keeper));
                    }
                    for _ in 0..40 {
                        match table.dice.roll(24) {
                            0 => {
                                let (number, hash) = table.deal(0);
                                past.add(None, number, &hash);
                                table.first = number;
                                holes += 1;
                            }
                            1 | 2 => {
                                let skipped = 1 + table.dice.roll(9);
                                let empty = past.chart().runs() == 0;
                                let (number, hash) = table.deal(skipped);
                                past.add(follow::state_step(table.store.last_record()), number, &hash);
                                if empty {
                                    table.first = number;
                                } else {
                                    strides += 1;
                                }
                            }
                            3 | 4 => {
                                let wanted = 1 + table.dice.roll(4);
                                if (0..wanted).filter(|_| table.undo()).count() > 0 {
                                    let (number, hash, _) = table.head();
                                    past.rewind(number, &hash);
                                    if number < table.first {
                                        table.first = number;
                                    }
                                }
                            }
                            _ => {
                                let (number, hash) = table.deal(0);
                                past.add(follow::state_step(table.store.last_record()), number, &hash);
                            }
                        }
                        table.check(&past, false);
                    }
                    past.close();
                });
                table.check(&past, true);
            }
            wiped += table.wiped;
            std::fs::remove_dir_all(&directory).unwrap();
        }
        assert!(from_files > 20 && holes > 20 && strides > 50 && wiped > 200, "{} {} {} {}", from_files, holes, strides, wiped);
    }

    fn copy_of(directory: &str, copy: &str) {
        let once = || -> std::io::Result<()> {
            let _ = std::fs::remove_dir_all(copy);
            std::fs::create_dir_all(copy)?;
            for file in std::fs::read_dir(directory)? {
                let file = file?;
                std::fs::copy(file.path(), format!("{}/{}", copy, file.file_name().to_string_lossy()))?;
            }
            Ok(())
        };
        assert!((0..100).any(|_| once().is_ok()));
    }

    struct Closing<'a>(&'a Past);

    impl Drop for Closing<'_> {
        fn drop(&mut self) {
            self.0.close();
        }
    }

    #[test]
    fn a_settled_block_is_on_disk_and_every_question_is_answered() {
        let long = Duration::from_secs(20);
        let directory = format!("{}/sw-settle-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let (kept, copy) = (format!("{}/kept", directory), format!("{}/copy", directory));
        let mut table = Table::new(&directory, 77);
        let open = |table: &Table, path: &str| Past::open(&PROOFS, path, 8453, 1 << 30, 1 << 20, table.store.head(), table.store.lull(), || None).unwrap();
        let (past, keeper) = open(&table, &kept);
        std::thread::scope(|scope| {
            scope.spawn(|| past.run(keeper));
            let _closing = Closing(&past);
            for round in 0..12 {
                for _ in 0..table.dice.roll(6) {
                    let (number, hash) = table.deal(0);
                    past.add(follow::state_step(table.store.last_record()), number, &hash);
                }
                let (number, hash) = table.deal(if round % 4 == 3 { 5 } else { 0 });
                let step = follow::state_step(table.store.last_record());
                let asking = scope.spawn({
                    let past = &past;
                    move || past.settle(number, &hash, long)
                });
                while round % 2 == 0 && past.wanted().is_none() {
                    std::thread::yield_now();
                }
                past.add(step, number, &hash);
                assert!(asking.join().unwrap());
                copy_of(&kept, &copy);
                let (reopened, _) = open(&table, &copy);
                assert_eq!(reopened.chart().number(), number);
                assert_eq!(reopened.chart().oldest(), past.chart().oldest());
                table.check(&reopened, true);
            }
            let (number, hash, _) = table.head();
            let began = Instant::now();
            assert!(!past.settle(number - 2, &hash, long));
            assert!(!past.settle(999, &hash, long));
            assert!(began.elapsed() < long);
            assert!(!past.settle(number, &[9; 32], Duration::from_millis(30)));
            assert!(!past.settle(number + 1, &hash, Duration::from_millis(30)));
            assert!(past.settle(number, &hash, long));
            let began = Instant::now();
            scope.spawn(|| {
                while past.wanted().is_none() {
                    std::thread::yield_now();
                }
                past.close();
            });
            assert!(!past.settle(number + 1, &hash, long));
            assert!(!past.settle(number, &hash, long));
            assert!(began.elapsed() < long);
        });
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_block_that_waits_for_its_save_does_not_hold_up_what_the_save_waits_for() {
        let directory = format!("{}/sw-settle-reading-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let mut table = Table::new(&directory, 78);
        let (past, keeper) = Past::open(&PROOFS, &format!("{}/kept", directory), 8453, 1 << 30, 1, table.store.head(), table.store.lull(), || None).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| past.run(keeper));
            let _closing = Closing(&past);
            let _reading = table.store.lull().read();
            let (number, hash) = table.deal(0);
            past.add(follow::state_step(table.store.last_record()), number, &hash);
            std::thread::sleep(Duration::from_millis(50));
            assert!(past.settle(number, &hash, Duration::from_secs(20)));
        });
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
