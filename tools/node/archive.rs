use std::cell::Cell;
use std::collections::VecDeque;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use evm::B256;
use keyed::HashMap;
use ledger::{Flaw, Ledger, Limits, Opened, Settings, Writer};

use crate::history::Entry;

pub const MOST_WAITING: usize = 128 << 20;
pub const CHUNK: usize = 1 << 20;
const LADEN: usize = MOST_WAITING / 8;
pub const MOST_PILED: usize = 3;
const LONGEST_STAGED: Duration = Duration::from_millis(200);
const LOOK_AGAIN: Duration = Duration::from_millis(2);
pub const REST_AFTER_TROUBLE: Duration = Duration::from_secs(30);
pub const KEPT_FREE: u64 = 8 << 30;
pub const LEAST_FREE: u64 = 4 << 30;
const UNCHECKED_BLOCKS: u64 = 1 << 14;
pub const NICE: i32 = 10;
const TO_THE_END: u64 = 0;
const BYTES_PER_FILTER_BYTE: u64 = 80;
const SUFFIXES: [&str; 2] = [".blocks", ".chapter"];
const PRESS_AGAIN: Duration = Duration::from_millis(200);
const SIGNERS: usize = 6;

enum Task {
    Keep { ticket: u64, entry: Arc<Entry>, bytes: usize },
    Missing { ticket: u64, first: u64, last: u64 },
}

struct Desk {
    tasks: VecDeque<Task>,
    waiting: usize,
    shedding: bool,
    closed: bool,
    given: (u64, u64),
}

pub struct Archive {
    ledger: Arc<Ledger>,
    pub settled: Arc<AtomicU64>,
    desk: Mutex<Desk>,
    bell: Condvar,
    hurry: AtomicBool,
    urgent: AtomicBool,
    troubled: AtomicBool,
    lost: AtomicBool,
    lull: Arc<coil::Lull>,
}

pub struct Shelves {
    writer: Writer,
    directory: std::fs::File,
    budget: u64,
}

pub static NEVER: fn() -> bool = || false;

pub struct Quiet<'a> {
    lull: &'a coil::Lull,
    hurry: &'a AtomicBool,
    pressed: &'a dyn Fn() -> bool,
    unsent: Cell<u64>,
}

impl Quiet<'_> {
    pub fn new<'a>(lull: &'a coil::Lull, hurry: &'a AtomicBool, pressed: &'a dyn Fn() -> bool) -> Quiet<'a> {
        Quiet { lull, hurry, pressed, unsent: Cell::new(0) }
    }
}

impl ledger::Gate for Quiet<'_> {
    fn wait(&self) {
        self.lull.wait_unless(|| self.hurry.load(Ordering::Acquire) || (self.pressed)());
    }

    fn written(&self, fd: i32, _offset: u64, len: u64) {
        self.unsent.set(self.unsent.get() + len);
        if self.unsent.get() >= CHUNK as u64 && !self.hurry.load(Ordering::Acquire) {
            let _ = sysraw::file::write_out(fd, 0, TO_THE_END);
            self.unsent.set(0);
        }
    }
}

pub struct Behind<'a>(pub Quiet<'a>);

impl ledger::Gate for Behind<'_> {
    fn goes_on(&self) -> bool {
        !self.0.hurry.load(Ordering::Acquire)
    }

    fn wait(&self) {
        self.0.wait();
    }

    fn written(&self, fd: i32, offset: u64, len: u64) {
        self.0.written(fd, offset, len);
    }
}

pub struct Pressing {
    pub kind: &'static str,
    pub press: Box<dyn FnMut() -> Option<Result<bool, String>> + Send>,
    pub resting: Option<Instant>,
}

impl Pressing {
    fn turn(&mut self) -> bool {
        if self.resting.is_some_and(|until| Instant::now() < until) {
            return true;
        }
        let Some(pressed) = (self.press)() else { return false };
        let trouble = pressed.err();
        if let (Some(reason), None) = (&trouble, self.resting) {
            crate::say::alarm(&format!("E\t{}\tnothing is made smaller for now: {}", self.kind, reason));
        }
        self.resting = trouble.map(|_| Instant::now() + REST_AFTER_TROUBLE);
        true
    }
}

pub fn run_presses(mut pressings: Vec<Pressing>) {
    let _ = sysraw::thread::set_nice(0, NICE);
    while !pressings.is_empty() {
        pressings.retain_mut(Pressing::turn);
        std::thread::sleep(PRESS_AGAIN);
    }
}

pub fn sequences(directory: &str, suffixes: [&str; 2]) -> Result<Vec<u64>, String> {
    let held = std::fs::read_dir(directory).map_err(|error| error.to_string())?;
    Ok(held.filter_map(|item| item.ok()?.file_name().to_str().and_then(|name| suffixes.iter().find_map(|suffix| sequence(name, suffix)))).collect())
}

pub fn names_of(directory: &str, seq: u64, suffixes: [&str; 2]) -> Vec<String> {
    let names = suffixes.map(|suffix| format!("{:010}{}", seq, suffix));
    names.into_iter().filter(|name| std::path::Path::new(directory).join(name).exists()).collect()
}

fn sequence(name: &str, suffix: &str) -> Option<u64> {
    let digits = name.strip_suffix(suffix)?;
    if digits.len() == 10 && digits.bytes().all(|byte| byte.is_ascii_digit()) { digits.parse().ok() } else { None }
}

pub fn meaning(flaw: Flaw) -> String {
    match flaw {
        Flaw::Foreign => String::from("not a history file of this node"),
        Flaw::Version(version) => format!("written by another version of the node (format {})", version),
        Flaw::Chain(chain) => format!("belongs to chain {}", chain),
        Flaw::Damaged => String::from("its first page is damaged"),
        Flaw::Io(errno) => format!("cannot be read: Io({})", errno),
    }
}

fn explain_errno(errno: i32) -> String {
    match errno {
        28 => String::from("the disk is full"),
        5 => String::from("the disk reported an error"),
        errno => format!("Io({})", errno),
    }
}

pub fn explain(error: ledger::Error) -> String {
    match error {
        ledger::Error::Io(errno) => explain_errno(errno),
        ledger::Error::Damaged => String::from("a file is damaged"),
        ledger::Error::Gone => String::from("a file is gone"),
    }
}

pub fn set_aside(kind: &str, directory: &str, name: &str, meaning: &str) {
    let free = (0..1000).map(|copy| if copy == 0 { format!("{}/{}.set-aside", directory, name) } else { format!("{}/{}.set-aside-{}", directory, name, copy) }).find(|path| !std::path::Path::new(path).exists());
    let moved = free.is_some_and(|free| std::fs::rename(format!("{}/{}", directory, name), free).is_ok());
    let fate = if moved { "set aside, nothing in it is used" } else { "left alone, nothing in it is used" };
    crate::say::alarm(&format!("E\t{}\t{}/{}\t{}: {}", kind, directory, name, meaning, fate));
}

fn refuse(directory: &str, seq: u64, flaw: Flaw) {
    for name in names_of(directory, seq, SUFFIXES) {
        match flaw {
            Flaw::Io(_) => crate::say::alarm(&format!("E\trpc_history\t{}/{}\t{}: left alone", directory, name, meaning(flaw))),
            Flaw::Foreign | Flaw::Version(_) | Flaw::Chain(_) | Flaw::Damaged => set_aside("rpc_history", directory, &name, &meaning(flaw)),
        }
    }
}

fn agreed(ledger: &Ledger, head: u64, hashes: &HashMap<u64, B256>) -> u64 {
    let mut known: Vec<u64> = hashes.keys().copied().filter(|number| *number <= head).collect();
    known.sort_unstable();
    for number in known.iter().rev() {
        if matches!(ledger.by_number(*number), Ok(Some(place)) if place.hash == hashes[number]) {
            return number + 1;
        }
    }
    ledger.reach().min(known.first().copied().unwrap_or(0)).saturating_sub(UNCHECKED_BLOCKS)
}

pub fn most_memory(budget: u64) -> u64 {
    if budget == 0 { 0 } else { MOST_WAITING as u64 + Limits::of(budget).memory() + budget / BYTES_PER_FILTER_BYTE }
}

pub fn open_history(directory: &str, chain: u64, budget: u64, store: &coil::Store, hashes: &HashMap<u64, B256>) -> Option<(Arc<Archive>, Shelves)> {
    if directory.is_empty() || budget == 0 {
        return None;
    }
    let opened = Archive::open(directory, chain, budget, store.lull(), store.head().number, hashes);
    opened.map_err(|reason| crate::say::alarm(&format!("E\trpc_history\t{} cannot be used, blocks are kept in memory only: {}", directory, reason))).ok()
}

impl Archive {
    pub fn open(directory: &str, chain: u64, budget: u64, lull: Arc<coil::Lull>, head: u64, hashes: &HashMap<u64, B256>) -> Result<(Arc<Archive>, Shelves), String> {
        std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        let present = sequences(directory, SUFFIXES)?;
        let handle = std::fs::File::open(directory).map_err(|error| error.to_string())?;
        let hurry = AtomicBool::new(true);
        let settings = Settings { prefix: format!("{}/", directory).into_bytes(), chain, limits: Limits::of(budget) };
        let Opened { ledger, mut writer, refused, torn, scanned } = ledger::open(settings, &present);
        for (seq, flaw) in refused {
            refuse(directory, seq, flaw);
        }
        let reached = ledger.reach();
        writer.cut(agreed(&ledger, head, hashes));
        writer.flush(&Quiet::new(&lull, &hurry, &NEVER)).map_err(explain)?;
        let (first, end) = (ledger.oldest(), ledger.reach());
        println!(
            "I\trpc_history\tfirst\t{}\tlast\t{}\tmissing_below_head\t{}\tdropped\t{}\tmb\t{}\tread_again\t{}\ttorn\t{}",
            first.map_or_else(|| String::from("-"), |first| first.to_string()),
            first.map_or_else(|| String::from("-"), |_| (end - 1).to_string()),
            (head + 1).saturating_sub(end),
            reached.saturating_sub(end),
            ledger.size() >> 20,
            scanned.len(),
            torn.len()
        );
        let archive = Archive {
            ledger,
            settled: Arc::new(AtomicU64::new(0)),
            desk: Mutex::new(Desk { tasks: VecDeque::new(), waiting: 0, shedding: false, closed: false, given: (0, 0) }),
            bell: Condvar::new(),
            hurry: AtomicBool::new(false),
            urgent: AtomicBool::new(false),
            troubled: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            lull,
        };
        archive.count();
        Ok((Arc::new(archive), Shelves { writer, directory: handle, budget }))
    }

    fn hold(&self) -> MutexGuard<'_, Desk> {
        self.desk.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn header_of(&self, number: u64, hash: &B256) -> Option<Vec<u8>> {
        let place = self.ledger.by_number(number).ok()?.filter(|place| place.hash == *hash)?;
        Some(self.ledger.read(&place, ledger::Depth::Header).ok()?.header)
    }

    pub fn newest(&self) -> Option<(u64, B256, Vec<u8>)> {
        let number = self.ledger.reach().checked_sub(1)?;
        let place = self.ledger.by_number(number).ok()??;
        Some((number, place.hash, self.ledger.read(&place, ledger::Depth::Header).ok()?.header))
    }

    pub fn disk(&self) -> Option<&Ledger> {
        if self.lost.load(Ordering::Acquire) { None } else { Some(&self.ledger) }
    }

    fn count(&self) {
        crate::metrics::rpc_history(self.ledger.oldest(), self.ledger.size());
    }

    fn waiting(&self) -> usize {
        let waiting = self.hold().waiting;
        waiting + self.ledger.waiting()
    }

    pub fn lags(&self, queued: usize) -> bool {
        !self.troubled.load(Ordering::Acquire) && (queued + self.waiting() > MOST_WAITING / 2 || self.ledger.unpressed() > MOST_PILED)
    }

    pub fn keep(&self, ticket: u64, entry: Arc<Entry>) {
        let bytes = entry.bytes_weight();
        let mut desk = self.hold();
        if desk.closed {
            return;
        }
        desk.given = (ticket, entry.number());
        desk.shedding = desk.waiting + self.ledger.waiting() + bytes > if desk.shedding { MOST_WAITING / 2 } else { MOST_WAITING };
        if desk.shedding || !entry.is_whole() {
            drop(desk);
            return self.miss(ticket, entry.number());
        }
        desk.waiting += bytes;
        desk.tasks.push_back(Task::Keep { ticket, entry, bytes });
        drop(desk);
        self.bell.notify_one();
    }

    pub fn miss(&self, ticket: u64, number: u64) {
        let mut desk = self.hold();
        if desk.closed {
            return;
        }
        desk.given = (ticket, number);
        if let Some(Task::Missing { ticket: newest, last, .. }) = desk.tasks.back_mut() {
            if number == *last + 1 {
                (*newest, *last) = (ticket, number);
                return;
            }
        }
        desk.tasks.push_back(Task::Missing { ticket, first: number, last: number });
        drop(desk);
        self.bell.notify_one();
    }

    pub fn settle(&self, number: u64, hash: &B256, patience: Duration) -> bool {
        self.press(true);
        let kept = self.settles(number, hash, Instant::now() + patience) && self.ledger.sync().is_ok();
        self.press(false);
        kept
    }

    fn press(&self, urgent: bool) {
        let desk = self.hold();
        self.urgent.store(urgent, Ordering::Release);
        drop(desk);
        self.bell.notify_one();
    }

    fn holds(&self, number: u64, hash: &B256) -> bool {
        self.ledger.is_stored(number) && matches!(self.ledger.by_number(number), Ok(Some(place)) if place.hash == *hash)
    }

    fn settles(&self, number: u64, hash: &B256, until: Instant) -> bool {
        loop {
            if self.holds(number, hash) {
                return true;
            }
            let (ticket, newest) = self.hold().given;
            let left_out = newest >= number && self.settled.load(Ordering::Acquire) >= ticket;
            if left_out || self.lost.load(Ordering::Acquire) || Instant::now() >= until {
                return self.holds(number, hash);
            }
            std::thread::sleep(LOOK_AGAIN);
        }
    }

    pub fn pressing(self: &Arc<Archive>) -> Pressing {
        let (archive, presser) = (Arc::clone(self), self.ledger.presser());
        let press = move || {
            let piled = || archive.ledger.unpressed() > 1;
            let gate = Behind(Quiet::new(&archive.lull, &archive.hurry, &piled));
            if archive.hurry.load(Ordering::Acquire) { None } else { Some(presser.press(&gate).map_err(explain)) }
        };
        Pressing { kind: "rpc_history", press: Box::new(press), resting: None }
    }

    pub fn close(&self) {
        self.hurry.store(true, Ordering::Release);
        self.hold().closed = true;
        self.bell.notify_all();
    }

    pub fn abandon(&self) {
        let mut desk = self.hold();
        desk.closed = true;
        desk.tasks.clear();
        self.lost.store(true, Ordering::Release);
        self.settled.store(u64::MAX, Ordering::Release);
    }

    fn next(&self, patience: Option<Duration>) -> Next {
        let ends = patience.map(|patience| Instant::now() + patience);
        let mut desk = self.hold();
        loop {
            if !desk.closed && ends.is_some_and(|end| Instant::now() >= end || self.urgent.load(Ordering::Acquire)) {
                return Next::Late;
            }
            if let Some(task) = desk.tasks.pop_front() {
                return Next::Task(task);
            }
            if desk.closed {
                return Next::Closed;
            }
            desk = match ends {
                None => self.bell.wait(desk).unwrap_or_else(|poisoned| poisoned.into_inner()),
                Some(ends) => {
                    let left = ends.saturating_duration_since(Instant::now());
                    self.bell.wait_timeout(desk, left).unwrap_or_else(|poisoned| poisoned.into_inner()).0
                }
            };
        }
    }

    pub fn run(&self, shelves: Shelves) {
        let _ = sysraw::thread::set_nice(0, NICE);
        let mut scribe = Scribe { archive: self, shelves, staged_at: None, ticket: 0, resting: None, hole: None };
        loop {
            let patience = scribe.staged_at.map(|since| LONGEST_STAGED.saturating_sub(since.elapsed()));
            match self.next(patience) {
                Next::Task(task) => scribe.take(task),
                Next::Late => scribe.flush(),
                Next::Closed => {
                    scribe.flush();
                    return;
                }
            }
        }
    }
}

pub struct Past {
    pub number: u64,
    pub hash: B256,
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub receipts: Vec<ledger::Receipt>,
}

pub fn fill(directory: &str, chain: u64, budget: u64, blocks: impl Iterator<Item = Option<Past>>) -> Result<u64, String> {
    std::fs::create_dir_all(directory).map_err(|error| error.to_string())?;
    let present = sequences(directory, SUFFIXES)?;
    let (lull, hurry) = (coil::Lull::new(), AtomicBool::new(true));
    let gate = Quiet::new(&lull, &hurry, &NEVER);
    let settings = Settings { prefix: format!("{}/", directory).into_bytes(), chain, limits: Limits::of(budget) };
    let Opened { ledger, mut writer, .. } = ledger::open(settings, &present);
    let mut kept = 0;
    for block in blocks {
        let block = block.ok_or("a block cannot be read")?;
        let transactions = node::transactions_of(&block.body).ok_or("a block body cannot be read")?;
        let mut tx_hashes = vec![[0u8; 32]; transactions.len()];
        keccak::keccak256_many(transactions.as_slice(), tx_hashes.as_mut_slice());
        let senders: Vec<evm::Address> = crate::chain::recover(&transactions, SIGNERS).ok_or("a signature cannot be read")?;
        let withdrawals = crate::history::withdrawals_of(&block.body);
        let draft = ledger::Draft { number: block.number, hash: &block.hash, header: &block.header, timestamp_millis: None, transactions, tx_hashes: &tx_hashes, senders: &senders, receipts: &block.receipts, withdrawals: &withdrawals, access_list: &[] };
        kept += u64::from(writer.put(&draft));
        if ledger.waiting() >= CHUNK {
            writer.flush(&gate).map_err(explain)?;
        }
    }
    writer.flush(&gate).map_err(explain)?;
    Ok(kept)
}

enum Next {
    Task(Task),
    Late,
    Closed,
}

struct Scribe<'a> {
    archive: &'a Archive,
    shelves: Shelves,
    staged_at: Option<Instant>,
    ticket: u64,
    resting: Option<Instant>,
    hole: Option<(u64, u64)>,
}

impl Scribe<'_> {
    fn missed(&mut self, first: u64, last: u64) {
        crate::metrics::RPC_HISTORY_DROPPED.add(last - first + 1);
        self.shelves.writer.cut(first);
        self.hole = Some(self.hole.map_or((first, last), |(from, to)| (from.min(first), to.max(last))));
    }

    fn take(&mut self, task: Task) {
        self.staged_at.get_or_insert_with(Instant::now);
        match task {
            Task::Missing { ticket, first, last } => {
                self.missed(first, last);
                self.ticket = ticket;
            }
            Task::Keep { ticket, entry, bytes } => {
                self.ticket = ticket;
                self.archive.hold().waiting -= bytes;
                self.keep(&entry);
            }
        }
        if self.archive.ledger.waiting() >= CHUNK {
            self.flush();
        }
    }

    fn keep(&mut self, entry: &Entry) {
        let number = entry.number();
        if !self.shelves.writer.put(&entry.draft()) {
            return self.missed(number, number);
        }
        if let Some((first, last)) = self.hole.take() {
            crate::say::alarm(&format!("E\trpc_history\tblocks {} to {} are missing on the disk", first, last));
        }
    }

    fn write(&mut self) -> Result<(), String> {
        let writer = &mut self.shelves.writer;
        if let Ok(free) = sysraw::file::free_bytes(self.shelves.directory.as_raw_fd()) {
            writer.set_budget(self.shelves.budget.min((self.archive.ledger.size() + free).saturating_sub(KEPT_FREE)));
            if free < LEAST_FREE {
                return Err(format!("less than {} GB are free, and the state needs them", LEAST_FREE >> 30));
            }
        }
        let archive = self.archive;
        let pressed = || archive.urgent.load(Ordering::Acquire) || archive.waiting() > LADEN;
        writer.flush(&Quiet::new(&archive.lull, &archive.hurry, &pressed)).map_err(explain)
    }

    fn flush(&mut self) {
        if self.resting.is_none_or(|until| Instant::now() >= until) {
            let failed = self.write().err();
            if let (Some(reason), None) = (&failed, self.resting) {
                crate::say::alarm(&format!("E\trpc_history\tnothing is written for now: {}", reason));
            }
            self.archive.troubled.store(failed.is_some(), Ordering::Release);
            self.resting = failed.map(|_| Instant::now() + REST_AFTER_TROUBLE);
        }
        self.archive.settled.store(self.ticket, Ordering::Release);
        self.staged_at = None;
        self.archive.count();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{Chronicle, History, Marks};
    use crate::rpc_service::tests::test_entry;

    #[test]
    fn the_free_space_is_what_df_shows() {
        let directory = std::fs::File::open(std::env::temp_dir()).unwrap();
        let free = sysraw::file::free_bytes(directory.as_raw_fd()).unwrap();
        let said = std::process::Command::new("df").args(["--output=avail", "-B1"]).arg(std::env::temp_dir()).output().unwrap();
        let shown: u64 = String::from_utf8(said.stdout).unwrap().lines().last().unwrap().trim().parse().unwrap();
        assert!(free.abs_diff(shown) < 8 << 30);
    }

    #[test]
    fn a_block_left_out_takes_the_one_it_replaced_with_it() {
        let directory = format!("{}/sw-archive-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let reopen = |head: u64, known: &HashMap<u64, B256>| Archive::open(&directory, 8453, 1 << 30, coil::Lull::new(), head, known).unwrap();
        let old: Vec<Arc<Entry>> = (0..8).map(|number| test_entry(number, 1, 10)).collect();
        let new = test_entry(6, 2, 10);
        let (archive, shelves) = reopen(0, &HashMap::default());
        for (at, entry) in old.iter().enumerate() {
            archive.keep(at as u64 + 1, Arc::clone(entry));
        }
        archive.miss(9, 5);
        archive.keep(10, Arc::clone(&new));
        let long = Duration::from_secs(600);
        assert!(!archive.settle(6, &new.hash(), Duration::ZERO));
        std::thread::scope(|scope| {
            let waits = scope.spawn(|| archive.settle(6, &new.hash(), long));
            archive.close();
            archive.run(shelves);
            assert!(waits.join().unwrap());
        });
        assert_eq!(archive.settled.load(Ordering::Acquire), 10);
        assert!(archive.settle(4, &old[4].hash(), Duration::ZERO));
        assert!(!archive.settle(5, &old[5].hash(), long));
        assert!(!archive.settle(6, &old[6].hash(), long));
        let wanted: Vec<Option<B256>> = (0..8).map(|number| if number < 5 { Some(old[number].hash()) } else if number == 6 { Some(new.hash()) } else { None }).collect();
        let held = |archive: &Archive| (0..8).map(|number| archive.ledger.by_number(number).unwrap().map(|place| place.hash)).collect::<Vec<Option<B256>>>();
        assert_eq!(held(&archive), wanted);
        let known = |numbers: &[u64], wrong: u64| numbers.iter().map(|number| (*number, if *number >= wrong { [9; 32] } else { wanted[*number as usize].unwrap() })).collect::<HashMap<u64, B256>>();
        assert_eq!(held(&reopen(7, &known(&[3, 4, 6], 9)).0), wanted);
        assert_eq!(held(&reopen(6, &known(&[3, 4, 6], 6)).0)[4..], [wanted[4], None, None, None]);
        assert_eq!(held(&reopen(3, &known(&[2, 3, 4], 9)).0)[3..], [wanted[3], None, None, None, None]);
        assert!(held(&reopen(9, &known(&[2, 3], 0)).0).iter().all(|hash| hash.is_none()));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_block_that_waits_for_its_save_does_not_hold_up_what_the_save_waits_for() {
        let directory = format!("{}/sw-archive-reading-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let lull = coil::Lull::new();
        let (archive, shelves) = Archive::open(&directory, 8453, 1 << 30, Arc::clone(&lull), 0, &HashMap::default()).unwrap();
        let entry = test_entry(1, 1, 10);
        std::thread::scope(|scope| {
            scope.spawn(|| archive.run(shelves));
            let reading = lull.read();
            archive.keep(1, Arc::clone(&entry));
            let kept = archive.settle(1, &entry.hash(), Duration::from_secs(20));
            drop(reading);
            archive.close();
            assert!(kept);
        });
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn blocks_that_pile_up_are_written_though_the_store_is_read_all_the_time() {
        let directory = format!("{}/sw-archive-laden-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let lull = coil::Lull::new();
        let (archive, shelves) = Archive::open(&directory, 8453, 1 << 26, Arc::clone(&lull), 0, &HashMap::default()).unwrap();
        for number in 1..=8 {
            assert!(!archive.lags(0));
            archive.keep(number, test_entry(number, 1000, MOST_WAITING / 16_000));
        }
        assert!(archive.lags(MOST_WAITING / 16));
        std::thread::scope(|scope| {
            let reading = lull.read();
            scope.spawn(|| archive.run(shelves));
            let end = Instant::now() + Duration::from_secs(20);
            while archive.waiting() > LADEN && Instant::now() < end {
                std::thread::sleep(LOOK_AGAIN);
            }
            std::thread::sleep(LONGEST_STAGED * 2);
            let (left, lags) = (archive.waiting(), archive.lags(0));
            drop(reading);
            archive.close();
            assert!((1..=LADEN).contains(&left) && !lags, "{}", left);
        });
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn blocks_the_disk_still_has_are_not_served_once_they_are_undone() {
        let directory = format!("{}/sw-archive-undone-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let (archive, shelves) = Archive::open(&directory, 8453, 1 << 30, coil::Lull::new(), 0, &HashMap::default()).unwrap();
        let blocks: Vec<Arc<Entry>> = (0..8).map(|number| test_entry(number, 1, 10)).collect();
        for (at, entry) in blocks.iter().enumerate() {
            archive.keep(at as u64 + 1, Arc::clone(entry));
        }
        archive.close();
        archive.run(shelves);
        let mut history = History::new(4, 1 << 20);
        history.above_disk(Arc::clone(&archive.settled), 6);
        let history = std::sync::RwLock::new(history);
        let served = || {
            let chronicle = Chronicle { history: &history, disk: archive.disk(), marks: Marks { head: 7, safe: None, finalized: None } };
            let finds = |tag: rpc::BlockTag| matches!(chronicle.find_whole(tag), Ok(Some(_)));
            blocks.iter().map(|block| {
                let named = finds(rpc::BlockTag::Hash(block.hash()));
                assert_eq!(named, finds(rpc::BlockTag::Number(block.number())));
                named
            }).filter(|named| *named).count()
        };
        assert_eq!(served(), 7);
        history.write().unwrap().truncate_from(4);
        assert_eq!(served(), 4);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_full_file_far_behind_the_newest_block_is_made_smaller_and_still_answers() {
        let directory = format!("{}/sw-archive-press-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let open = |head: u64, known: &HashMap<u64, B256>| Archive::open(&directory, 8453, 1 << 26, coil::Lull::new(), head, known).unwrap();
        let blocks: Vec<Arc<Entry>> = (0..120).map(|number| test_entry(number * 10, 1000, 100)).collect();
        let (archive, shelves) = open(0, &HashMap::default());
        for (at, entry) in blocks.iter().enumerate() {
            archive.keep(at as u64 + 1, Arc::clone(entry));
        }
        archive.close();
        archive.run(shelves);
        assert!((archive.pressing().press)().is_none());
        let (archive, _) = open(1190, &[(1190, blocks[119].hash())].into_iter().collect());
        let (before, mut pressing) = (archive.ledger.size(), archive.pressing());
        while (pressing.press)().unwrap().unwrap() {}
        assert!(archive.ledger.size() < before);
        assert_eq!(names_of(&directory, 1, SUFFIXES), ["0000000001.chapter"]);
        for block in blocks.iter() {
            let place = archive.ledger.by_number(block.number()).unwrap().unwrap();
            assert!(place.hash == block.hash() && archive.ledger.read(&place, ledger::Depth::Whole).unwrap().header == block.draft().header);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn an_indexed_range_can_extend_from_disk_into_memory() {
        let directory = format!("{}/sw-archive-range-{}", std::env::temp_dir().display(), std::process::id());
        let _ = std::fs::remove_dir_all(&directory);
        let (archive, shelves) = Archive::open(&directory, 8453, 1 << 30, coil::Lull::new(), 0, &HashMap::default()).unwrap();
        for number in 1..=5 {
            archive.keep(number, test_entry(number, 2, 10));
        }
        archive.close();
        archive.run(shelves);
        let mut history = History::new(4, 1 << 20);
        history.above_disk(Arc::clone(&archive.settled), 5);
        let entry = test_entry(6, 2, 10);
        let draft = entry.draft();
        let txs = types::Bundle::gather(draft.transactions.iter().copied());
        history.insert(6, *draft.hash, draft.header.to_vec(), txs, draft.tx_hashes.to_vec(), Some(draft.receipts.to_vec()), Some(draft.senders.to_vec()), crate::history::Beyond::default());
        let history = std::sync::RwLock::new(history);
        let chronicle = Chronicle { history: &history, disk: archive.disk(), marks: Marks { head: 6, safe: None, finalized: None } };
        let mut filter = rpc::LogFilter {
            block_hash: None,
            from_block: Some(rpc::BlockTag::Number(1)),
            to_block: Some(rpc::BlockTag::Number(6)),
            addresses: vec![[0xaa; 20]],
            topics: Vec::new(),
        };
        let places = chronicle.logs(&filter).unwrap();
        assert_eq!(places.iter().map(crate::history::Held::number).collect::<Vec<_>>(), (1..=6).collect::<Vec<_>>());
        assert!(matches!(places.last(), Some(crate::history::Held::Memory(_))));
        filter.addresses.clear();
        let network = crate::network::Network::Base(&chainspec::BASE_MAINNET);
        let refusal = crate::history::Reader { blocks: chronicle, network: &network, most_bytes: 2, rest: &mut || () }.logs(&filter).err();
        assert!(refusal.is_some_and(|refusal| refusal.code == rpc::LIMIT_EXCEEDED));
        std::fs::remove_dir_all(&directory).unwrap();
    }

}
