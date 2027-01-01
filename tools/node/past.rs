use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use annals::{Annals, Chart, Flaw, Limits, Opened, Settings, Step, Writer};
use evm::{AccountInfo, B256};
use u256::U256;

use crate::archive::{explain, meaning, names_of, sequences, set_aside, Behind, Pressing, Quiet, CHUNK, KEPT_FREE, LEAST_FREE, MOST_PILED, MOST_WAITING, NEVER, NICE, REST_AFTER_TROUBLE};
use crate::metrics::STATE_HISTORY_GAPS;

const SUFFIXES: [&str; 2] = [".state", ".olds"];
const MOST_READ_BACK: usize = 4096;
const MOST_UNWRITTEN: u64 = 32;
const BYTES_PER_INDEX_BYTE: u64 = 28;

struct Bell {
    rung: bool,
    closed: bool,
}

pub struct Past {
    annals: Arc<Annals>,
    bell: Mutex<Bell>,
    rings: Condvar,
    hurry: AtomicBool,
    lost: AtomicBool,
    troubled: AtomicBool,
    lull: Arc<coil::Lull>,
}

pub struct Keeper {
    writer: Writer,
    written: u64,
    path: String,
    budget: u64,
}

pub fn most_memory(budget: u64) -> u64 {
    if budget == 0 { 0 } else { MOST_WAITING as u64 + Limits::of(budget).memory() + budget / BYTES_PER_INDEX_BYTE }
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
    pub fn open(path: &str, chain: u64, budget: u64, head: coil::BlockInfo, lull: Arc<coil::Lull>, older: impl FnMut() -> Option<Step>) -> Result<(Arc<Past>, Keeper), String> {
        std::fs::create_dir_all(path).map_err(|error| error.to_string())?;
        let present = sequences(path, SUFFIXES)?;
        let settings = Settings { prefix: format!("{}/", path).into_bytes(), chain, limits: Limits::of(budget) };
        let Opened { annals, writer, refused, recovered } = annals::open(settings, &present, head.number, &head.hash, older);
        for (seq, flaw) in refused {
            for name in names_of(path, seq, SUFFIXES) {
                match flaw {
                    Flaw::Io(_) => crate::say::alarm(&format!("E\tstate_history\t{}/{}\t{}: left alone", path, name, meaning(flaw))),
                    Flaw::Foreign | Flaw::Version(_) | Flaw::Chain(_) | Flaw::Damaged => set_aside("state_history", path, &name, &meaning(flaw)),
                }
            }
        }
        println!("I\tstate_history\tfirst\t{}\tlast\t{}\tmb\t{}\tfrom_log\t{}", annals.chart().oldest().map_err(explain)?, head.number, annals.disk_bytes() >> 20, recovered);
        let bell = Bell { rung: true, closed: false };
        let past = Past { annals, bell: Mutex::new(bell), rings: Condvar::new(), hurry: AtomicBool::new(false), lost: AtomicBool::new(false), troubled: AtomicBool::new(false), lull };
        past.count();
        Ok((Arc::new(past), Keeper { writer, written: head.number, path: String::from(path), budget }))
    }

    fn count(&self) {
        if let Ok(oldest) = self.annals.chart().oldest() {
            crate::metrics::state_history(oldest, self.annals.disk_bytes());
        }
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

    pub fn lags(&self, queued: usize) -> bool {
        !self.troubled.load(Ordering::Acquire) && (queued + self.annals.waiting() > MOST_WAITING / 2 || self.annals.unpressed() > MOST_PILED)
    }

    pub fn add(&self, step: Option<Step>, number: u64, hash: &B256) {
        let Some(step) = step.filter(|step| step.number == number && step.hash == *hash && !self.lost.load(Ordering::Acquire)) else { return self.restart(number, hash) };
        let follows = self.annals.follows(&step);
        if (step.skipped > 0 && !follows) || self.annals.waiting() > MOST_WAITING {
            return self.restart(number, hash);
        }
        if !follows && !self.annals.is_empty() {
            STATE_HISTORY_GAPS.add(1);
        }
        self.annals.push(step);
        self.ring(false);
    }

    pub fn restart(&self, number: u64, hash: &B256) {
        if !self.annals.is_empty() {
            STATE_HISTORY_GAPS.add(1);
        }
        self.annals.restart(number, hash);
        self.ring(false);
    }

    pub fn rewind(&self, number: u64, hash: &B256) {
        self.annals.rewind(number, hash);
        self.ring(false);
    }

    pub fn pressing(self: &Arc<Past>) -> Pressing {
        let (past, presser) = (Arc::clone(self), self.annals.presser());
        let press = move || {
            let piled = || past.annals.unpressed() > 1;
            let gate = Behind(Quiet::new(&past.lull, &past.hurry, &piled));
            if past.is_closed() { None } else { Some(presser.press(&gate).map_err(explain)) }
        };
        Pressing { kind: "state_history", press: Box::new(press), resting: None }
    }

    pub fn close(&self) {
        self.hurry.store(true, Ordering::Release);
        self.ring(true);
    }

    pub fn abandon(&self) {
        self.lost.store(true, Ordering::Release);
        let chart = self.chart();
        self.annals.restart(chart.number(), &chart.hash());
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

    fn quiet(&self) -> Quiet<'_> {
        Quiet::new(&self.lull, &self.hurry, &NEVER)
    }

    fn write(&self, keeper: &mut Keeper) -> Result<(), annals::Error> {
        let number = self.chart().number();
        if self.annals.waiting() >= CHUNK || number.abs_diff(keeper.written) >= MOST_UNWRITTEN {
            keeper.writer.flush(&self.quiet())?;
            keeper.written = number;
        }
        Ok(())
    }

    pub fn run(&self, mut keeper: Keeper) {
        let _ = sysraw::thread::set_nice(0, NICE);
        let mut resting: Option<Instant> = None;
        let mut said = false;
        while !self.is_closed() {
            resting = resting.filter(|until| Instant::now() < *until);
            if let Some(seq) = self.annals.broken() {
                self.give_up(&keeper.path, seq);
            }
            let mut trouble = None;
            if let Some(free) = std::fs::File::open(&keeper.path).ok().and_then(|directory| sysraw::file::free_bytes(directory.as_raw_fd()).ok()) {
                keeper.writer.set_budget(keeper.budget.min((self.annals.disk_bytes() + free).saturating_sub(KEPT_FREE)));
                if free < LEAST_FREE {
                    trouble = Some(format!("less than {} GB are free, and the state of the head needs them", LEAST_FREE >> 30));
                }
            }
            if resting.is_none() {
                match trouble.or_else(|| self.write(&mut keeper).err().map(explain)) {
                    Some(reason) => {
                        if !std::mem::replace(&mut said, true) {
                            crate::say::alarm(&format!("E\tstate_history\tnothing is written for now: {}", reason));
                        }
                        resting = Some(Instant::now() + REST_AFTER_TROUBLE);
                    }
                    None => said = false,
                }
                self.troubled.store(resting.is_some(), Ordering::Release);
            }
            self.count();
            self.rest(resting.map(|until| until.saturating_duration_since(Instant::now())));
        }
        if let Err(error) = keeper.writer.flush(&self.quiet()) {
            crate::say::alarm(&format!("E\tstate_history\tthe newest blocks are not written: {}", explain(error)));
        }
    }

    fn give_up(&self, path: &str, seq: u64) {
        for name in names_of(path, seq, SUFFIXES) {
            set_aside("state_history", path, &name, "cannot be read back");
        }
        self.annals.give_up(seq);
        if STATE_HISTORY_GAPS.total() < MOST_COMPLAINTS {
            crate::say::alarm("E\tstate_history\tstate of the blocks up to that file is given up");
        }
        STATE_HISTORY_GAPS.add(1);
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
        worlds: BTreeMap<u64, (B256, World)>,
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
            Table { store, worlds: BTreeMap::from([(1000, ([1; 32], World::new()))]), first: 1000, dealt: 0, wiped: 0, dice: Dice(seed) }
        }

        fn head(&self) -> (u64, B256, World) {
            let (number, (hash, world)) = self.worlds.last_key_value().unwrap();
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
            self.worlds.insert(info.number, (info.hash, world));
            (info.number, info.hash)
        }

        fn undo(&mut self) -> bool {
            if self.worlds.len() < 2 {
                return false;
            }
            self.store.unwind().unwrap();
            self.worlds.pop_last();
            true
        }

        fn reads(&mut self, chart: &Chart, number: u64) {
            let world = self.worlds[&number].1.clone();
            for account in 0..6u8 {
                let address = [account + 1; 20];
                let trie = keccak::keccak256_20(&address);
                let info = match chart.find(&annals::ACCOUNTS, &trie, number).unwrap() {
                    Some(value) => account_in(&value).unwrap().map(|info| info.balance),
                    None => self.store.account(&address).unwrap().map(|value| value.balance),
                };
                let entry = world.get(&account);
                assert_eq!(info, entry.map(|entry| U256::from_u64(entry.0)), "account {} at {}", account, number);
                for slot in 0..8u8 {
                    let word = match chart.find(&trie, &keccak::keccak256(&slot_of(slot)), number).unwrap() {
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
                let (head, lull) = (table.store.head(), table.store.lull());
                let (past, keeper) = Past::open(&format!("{}/state", directory), 8453, 1 << 30, head, lull, from_log(&mut table.store)).unwrap();
                let chart = past.chart();
                let oldest = chart.oldest().unwrap();
                assert!(oldest <= table.first, "{} {}", oldest, table.first);
                from_files += (sequences(&format!("{}/state", directory), SUFFIXES).unwrap().len() > 0) as u64;
                table.first = oldest;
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
                                let (number, hash) = table.deal(skipped);
                                past.add(follow::state_step(table.store.last_record()), number, &hash);
                                strides += 1;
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

    struct Closing<'a>(&'a Past);

    impl Drop for Closing<'_> {
        fn drop(&mut self) {
            self.0.close();
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_back_is_given_up() {
        let directory = format!("{}/sw-past-spoiled-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let mut table = Table::new(&directory, 79);
        let kept = format!("{}/kept", directory);
        let (past, keeper) = Past::open(&kept, 8453, 1 << 30, table.store.head(), table.store.lull(), || None).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(|| past.run(keeper));
            let _closing = Closing(&past);
            for _ in 0..MOST_UNWRITTEN {
                let (number, hash) = table.deal(0);
                past.add(follow::state_step(table.store.last_record()), number, &hash);
            }
            let (head, until) = (table.head().0, Instant::now() + Duration::from_secs(20));
            while past.annals.waiting() > 0 && Instant::now() < until {
                std::thread::yield_now();
            }
            assert_eq!(past.annals.waiting(), 0);
            let name = format!("{}/0000000001{}", kept, SUFFIXES[0]);
            let len = std::fs::metadata(&name).unwrap().len();
            std::os::unix::fs::FileExt::write_all_at(&std::fs::File::options().write(true).open(&name).unwrap(), &vec![9; len as usize - 88], 88).unwrap();
            let chart = past.chart();
            let found = (0..6u8).map(|account| chart.find(&annals::ACCOUNTS, &keccak::keccak256_20(&[account + 1; 20]), 1000));
            assert!(found.into_iter().any(|found| found == Err(annals::Error::Damaged)));
            past.ring(false);
            while past.annals.broken().is_some() && Instant::now() < until {
                std::thread::yield_now();
            }
            assert_eq!(past.chart().oldest(), Ok(head));
            assert!(std::path::Path::new(&format!("{}.set-aside", name)).exists());
            table.first = head;
            for _ in 0..9 {
                let (number, hash) = table.deal(0);
                past.add(follow::state_step(table.store.last_record()), number, &hash);
                table.check(&past, true);
            }
        });
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn steps_nobody_writes_do_not_pile_up() {
        let directory = format!("{}/sw-past-pile-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let head = coil::BlockInfo { number: 0, hash: [0; 32], parent_hash: [0; 32] };
        let (past, _keeper) = Past::open(&directory, 8453, 1 << 30, head, coil::Lull::new(), || None).unwrap();
        let word = |number: u64| keccak::keccak256(&number.to_be_bytes());
        let mut fullest = 0;
        for number in 1..200u64 {
            let mut step = Step::new(number, 0, word(number), if number == 1 { [0; 32] } else { word(number - 1) });
            for slot in 0..4000u64 {
                step.keep(&[1; 32], &word(slot), &[7; 255]);
            }
            past.add(Some(step), number, &word(number));
            fullest = fullest.max(past.annals.waiting());
        }
        assert!(fullest > MOST_WAITING && fullest < MOST_WAITING + (4 << 20));
        assert!(past.chart().oldest().unwrap() > 50 && past.chart().has(199));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
