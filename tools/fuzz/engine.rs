use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicIsize, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Meter;

static LIVE: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

fn grew(by: isize) {
    let live = LIVE.fetch_add(by, Relaxed) + by;
    if live > PEAK.load(Relaxed) {
        PEAK.store(live, Relaxed);
    }
}

unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        grew(layout.size() as isize);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Relaxed);
        unsafe { System.dealloc(block, layout) }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        grew(size as isize - layout.size() as isize);
        unsafe { System.realloc(block, layout, size) }
    }
}

static COUNTERS_START: AtomicUsize = AtomicUsize::new(0);
static COUNTERS_STOP: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, stop: *mut u8) {
    COUNTERS_START.store(start as usize, Relaxed);
    COUNTERS_STOP.store(stop as usize, Relaxed);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_pcs_init(_start: *const usize, _stop: *const usize) {}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_pc_indir(_callee: usize) {}

const COMPARED: usize = 1024;

struct Compared(UnsafeCell<[(u64, u64, u8); COMPARED]>);

unsafe impl Sync for Compared {}

static SEEN: Compared = Compared(UnsafeCell::new([(0, 0, 0); COMPARED]));

fn compared(wanted: u64, had: u64, width: u8) {
    if wanted == had {
        return;
    }
    let slot = (wanted.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 54) as usize;
    unsafe { (*SEEN.0.get())[slot] = (wanted, had, width) };
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp1(_left: u8, _right: u8) {}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp2(left: u16, right: u16) {
    compared(left as u64, right as u64, 2);
    compared(right as u64, left as u64, 2);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp4(left: u32, right: u32) {
    compared(left as u64, right as u64, 4);
    compared(right as u64, left as u64, 4);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_cmp8(left: u64, right: u64) {
    compared(left, right, 8);
    compared(right, left, 8);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp1(wanted: u8, had: u8) {
    compared(wanted as u64, had as u64, 1);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp2(wanted: u16, had: u16) {
    compared(wanted as u64, had as u64, 2);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp4(wanted: u32, had: u32) {
    compared(wanted as u64, had as u64, 4);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_const_cmp8(wanted: u64, had: u64) {
    compared(wanted, had, 8);
}

#[unsafe(no_mangle)]
pub extern "C" fn __sanitizer_cov_trace_switch(had: u64, cases: *const u64) {
    let (count, bits) = unsafe { (*cases, *cases.add(1)) };
    for index in 0..count.min(64) {
        compared(unsafe { *cases.add(2 + index as usize) }, had, (bits / 8) as u8);
    }
}

unsafe extern "C" {
    fn mmap(at: *mut u8, len: usize, protection: i32, flags: i32, fd: i32, offset: i64) -> *mut u8;
    fn clock_gettime(clock: i32, out: *mut [i64; 2]) -> i32;
}

const THREAD_CPU_CLOCK: i32 = 3;

fn cpu_nanos() -> u64 {
    let mut now = [0i64; 2];
    unsafe { clock_gettime(THREAD_CPU_CLOCK, &mut now) };
    now[0] as u64 * 1_000_000_000 + now[1] as u64
}

pub struct Digest(u64);

impl Digest {
    pub fn new() -> Digest {
        Digest(0x51_7c_c1_b7_27_22_0a_95)
    }

    pub fn word(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(23) ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.word(bytes.len() as u64);
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.word(u64::from_le_bytes(word));
        }
    }

    pub fn text<T: std::fmt::Debug>(&mut self, value: &T) {
        self.bytes(format!("{value:?}").as_bytes());
    }

    pub fn finish(self) -> u64 {
        self.0 ^ (self.0 >> 31)
    }
}

pub fn digest_of(bytes: &[u8]) -> u64 {
    let mut digest = Digest::new();
    digest.bytes(bytes);
    digest.finish()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Shape {
    Bytes,
    Rlp { skip: usize },
}

pub struct Target {
    pub name: &'static str,
    pub run: fn(&[u8]) -> u64,
    pub seeds: fn() -> Vec<Vec<u8>>,
    pub words: &'static [&'static [u8]],
    pub shape: Shape,
    pub max_len: usize,
    pub peak_bytes: usize,
    pub cpu_ms: u64,
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = self.0;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^ (word >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        ((self.next() as u128 * bound.max(1) as u128) >> 64) as usize
    }

    fn small(&mut self, bound: usize) -> usize {
        let widest = 64 - (bound.max(1) as u64).leading_zeros();
        let bits = 1 + self.below(widest as usize);
        self.below(1 << bits).min(bound)
    }
}

enum Item {
    Leaf(Vec<u8>),
    List(Vec<Item>),
}

fn parse_items(bytes: &[u8], depth: usize) -> Option<Vec<Item>> {
    let mut items = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let first = bytes[at];
        let (list, start, len) = match first {
            0..=0x7f => (false, at, 1),
            0x80..=0xb7 => (false, at + 1, first as usize - 0x80),
            0xc0..=0xf7 => (true, at + 1, first as usize - 0xc0),
            _ => {
                let list = first >= 0xf8;
                let width = first as usize - if list { 0xf7 } else { 0xb7 };
                let mut len = 0usize;
                for byte in bytes.get(at + 1..at + 1 + width)? {
                    len = len.checked_mul(256)?.checked_add(*byte as usize)?;
                }
                (list, at + 1 + width, len)
            }
        };
        let body = bytes.get(start..start.checked_add(len)?)?;
        items.push(if list && depth > 0 { Item::List(parse_items(body, depth - 1)?) } else { Item::Leaf(body.to_vec()) });
        at = start + len;
    }
    Some(items)
}

fn put_head(out: &mut Vec<u8>, base: u8, len: usize) {
    if len < 56 {
        out.push(base + len as u8);
        return;
    }
    let bytes = (len as u64).to_be_bytes();
    let skip = bytes.iter().take_while(|byte| **byte == 0).count();
    out.push(base + 55 + (8 - skip) as u8);
    out.extend_from_slice(&bytes[skip..]);
}

fn put_items(items: &[Item], out: &mut Vec<u8>) {
    for item in items {
        match item {
            Item::Leaf(bytes) if bytes.len() == 1 && bytes[0] < 0x80 => out.push(bytes[0]),
            Item::Leaf(bytes) => {
                put_head(out, 0x80, bytes.len());
                out.extend_from_slice(bytes);
            }
            Item::List(children) => {
                let mut body = Vec::new();
                put_items(children, &mut body);
                put_head(out, 0xc0, body.len());
                out.extend_from_slice(&body);
            }
        }
    }
}

fn count_items(items: &[Item]) -> usize {
    items.iter().map(|item| 1 + if let Item::List(children) = item { count_items(children) } else { 0 }).sum()
}

fn copy_item(item: &Item) -> Item {
    match item {
        Item::Leaf(bytes) => Item::Leaf(bytes.clone()),
        Item::List(children) => Item::List(children.iter().map(copy_item).collect()),
    }
}

fn nth_item<'a>(items: &'a mut Vec<Item>, left: &mut usize) -> Option<(&'a mut Vec<Item>, usize)> {
    let mut found = None;
    for index in 0..items.len() {
        if *left == 0 {
            found = Some((index, false));
            break;
        }
        *left -= 1;
        if let Item::List(children) = &items[index] {
            let inside = count_items(children);
            if *left < inside {
                found = Some((index, true));
                break;
            }
            *left -= inside;
        }
    }
    match found {
        Some((index, false)) => Some((items, index)),
        Some((index, true)) => match &mut items[index] {
            Item::List(children) => nth_item(children, left),
            Item::Leaf(_) => None,
        },
        None => None,
    }
}

const ODD: [u64; 24] = [
    0, 1, 2, 7, 8, 16, 31, 32, 33, 55, 56, 63, 64, 100, 127, 128, 255, 256, 4096, 65535, 65536, 0x7fff_ffff, 0xffff_ffff, u64::MAX,
];

struct Mutator<'a> {
    random: Random,
    target: &'a Target,
}

impl<'a> Mutator<'a> {
    fn put_word(&mut self, bytes: &mut Vec<u8>, word: &[u8], over: bool) {
        let at = self.random.below(bytes.len() + 1);
        let end = if over { (at + word.len()).min(bytes.len()) } else { at };
        bytes.splice(at..end, word.iter().copied());
    }

    fn compared_word(&mut self, bytes: &mut Vec<u8>) -> bool {
        for _ in 0..16 {
            let (wanted, had, width) = unsafe { (*SEEN.0.get())[self.random.below(COMPARED)] };
            if width == 0 {
                continue;
            }
            let width = width as usize;
            let nudge = [0u64, 0, 0, 1, u64::MAX][self.random.below(5)];
            let (new, old) = (wanted.wrapping_add(nudge), had);
            let forms = [
                (new.to_be_bytes()[8 - width..].to_vec(), old.to_be_bytes()[8 - width..].to_vec()),
                (new.to_le_bytes()[..width].to_vec(), old.to_le_bytes()[..width].to_vec()),
            ];
            let (new, old) = &forms[self.random.below(2)];
            for trim in 0..width {
                let (new, old) = (&new[trim..], &old[trim..]);
                let places: Vec<usize> = if bytes.len() < old.len() {
                    Vec::new()
                } else {
                    (0..=bytes.len() - old.len()).filter(|at| bytes[*at..].starts_with(old)).take(32).collect()
                };
                if !places.is_empty() {
                    let at = places[self.random.below(places.len())];
                    bytes[at..at + new.len()].copy_from_slice(new);
                    return true;
                }
            }
            if self.random.below(4) == 0 {
                let new = new.clone();
                self.put_word(bytes, &new, true);
                return true;
            }
        }
        false
    }

    fn step(&mut self, bytes: &mut Vec<u8>, other: &[u8]) {
        if bytes.is_empty() {
            bytes.push(self.random.next() as u8);
            return;
        }
        let at = self.random.below(bytes.len());
        match self.random.below(16) {
            0 => bytes[at] ^= 1 << self.random.below(8) as u8,
            1 => bytes[at] = self.random.next() as u8,
            2 => bytes[at] = bytes[at].wrapping_add(self.random.below(9) as u8).wrapping_sub(4),
            3 => {
                let word = ODD[self.random.below(ODD.len())];
                let width = [1, 2, 4, 8][self.random.below(4)];
                let whole = if self.random.below(2) == 0 { word.to_be_bytes()[8 - width..].to_vec() } else { word.to_le_bytes()[..width].to_vec() };
                let over = self.random.below(3) != 0;
                self.put_word(bytes, &whole, over);
            }
            4 | 5 => {
                let len = self.random.small(bytes.len() - at);
                bytes.drain(at..at + len);
            }
            6 => {
                let len = self.random.small(bytes.len() - at);
                let times = if self.random.below(4) == 0 { 1 << self.random.below(7) } else { 1 };
                let piece = bytes[at..at + len].repeat(times.min(1 + self.target.max_len / len.max(1)));
                let into = self.random.below(bytes.len());
                bytes.splice(into..into, piece);
            }
            7 => {
                let len = self.random.small(bytes.len() - at);
                let into = self.random.below(bytes.len() - len + 1);
                bytes.copy_within(at..at + len, into);
            }
            8 if !other.is_empty() => {
                let from = self.random.below(other.len());
                let len = self.random.small(other.len() - from);
                let end = if self.random.below(2) == 0 { at } else { (at + len).min(bytes.len()) };
                bytes.splice(at..end, other[from..from + len].iter().copied());
            }
            9 if !other.is_empty() => {
                bytes.truncate(at);
                bytes.extend_from_slice(&other[self.random.below(other.len())..]);
            }
            10 if !self.target.words.is_empty() => {
                let word = self.target.words[self.random.below(self.target.words.len())];
                let over = self.random.below(2) == 0;
                self.put_word(bytes, word, over);
            }
            11 => {
                let len = self.random.small(64);
                let filler = self.random.next() as u8;
                bytes.splice(at..at, std::iter::repeat_n(filler, len));
            }
            12 => self.resize_field(bytes),
            _ => {
                if !self.compared_word(bytes) {
                    bytes[at] = self.random.next() as u8;
                }
            }
        }
    }

    fn resize_field(&mut self, bytes: &mut Vec<u8>) {
        for _ in 0..16 {
            let width = 1 + self.random.below(2);
            if bytes.len() < width + 1 {
                return;
            }
            let at = self.random.below(bytes.len() - width);
            let start = at + width;
            let len = bytes[at..start].iter().fold(0, |sum, byte| sum << 8 | *byte as usize);
            if len == 0 || len > bytes.len() - start {
                continue;
            }
            let from = start + self.random.below(len);
            let change = self.random.small(len + start - from).max(1);
            let new = if self.random.below(3) != 0 {
                bytes.drain(from..from + change);
                len - change
            } else {
                let piece = bytes[from..from + change].to_vec();
                bytes.splice(from..from, piece);
                len + change
            };
            bytes[at..start].copy_from_slice(&new.to_be_bytes()[8 - width..]);
            return;
        }
    }

    fn step_items(&mut self, items: &mut Vec<Item>, other: &mut Vec<Item>) {
        let count = count_items(items);
        if count == 0 {
            items.push(Item::Leaf(Vec::new()));
            return;
        }
        let mut left = self.random.below(count);
        let choice = self.random.below(10);
        let Some((list, index)) = nth_item(items, &mut left) else { return };
        match choice {
            0 => {
                list.remove(index);
            }
            1 => {
                let twin = copy_item(&list[index]);
                for _ in 0..1 + self.random.small(8) {
                    list.insert(index, copy_item(&twin));
                }
            }
            2 => {
                let into = self.random.below(list.len());
                list.swap(index, into);
            }
            3 => {
                let inner = std::mem::replace(&mut list[index], Item::Leaf(Vec::new()));
                list[index] = Item::List(vec![inner]);
            }
            4 => {
                let mut left = self.random.below(count_items(other).max(1));
                if let Some((from, at)) = nth_item(other, &mut left) {
                    list[index] = copy_item(&from[at]);
                }
            }
            5 => {
                let word = ODD[self.random.below(ODD.len())].to_be_bytes();
                let skip = word.iter().take_while(|byte| **byte == 0).count();
                list[index] = Item::Leaf(word[skip..].to_vec());
            }
            6 => list[index] = Item::Leaf(vec![self.random.next() as u8; [0, 1, 20, 32, 33, 64, 256][self.random.below(7)]]),
            _ => {
                if let Item::Leaf(bytes) = &mut list[index] {
                    self.step(bytes, &[]);
                } else {
                    list.insert(index, Item::Leaf(Vec::new()));
                }
            }
        }
    }

    fn mutate(&mut self, input: &[u8], other: &[u8]) -> Vec<u8> {
        let depth = self.random.below(4);
        let steps = 1 + self.random.below(1 << depth);
        let mut out = input.to_vec();
        if let Shape::Rlp { skip } = self.target.shape {
            if input.len() > skip && self.random.below(4) != 0 {
                if let Some(mut items) = parse_items(&input[skip..], 16) {
                    let mut spare = if other.len() > skip { parse_items(&other[skip..], 16).unwrap_or_default() } else { Vec::new() };
                    for _ in 0..steps {
                        self.step_items(&mut items, &mut spare);
                    }
                    out.truncate(skip);
                    put_items(&items, &mut out);
                    out.truncate(self.target.max_len);
                    return out;
                }
            }
        }
        for _ in 0..steps {
            self.step(&mut out, other);
        }
        out.truncate(self.target.max_len);
        out
    }
}

static MESSAGE: Mutex<String> = Mutex::new(String::new());
static STARTED: AtomicU64 = AtomicU64::new(0);

struct Finding {
    kind: &'static str,
    key: String,
}

struct Runner<'a> {
    target: &'a Target,
    current: *mut u8,
    room: usize,
    covered: Vec<u8>,
    edges: usize,
    limits: bool,
}

impl<'a> Runner<'a> {
    fn new(target: &'a Target, current: &Path, limits: bool) -> Runner<'a> {
        let room = target.max_len + 4096;
        let file = std::fs::File::options().read(true).write(true).create(true).truncate(true).open(current).unwrap();
        file.set_len(room as u64).unwrap();
        let at = unsafe { mmap(std::ptr::null_mut(), room, 3, 1, std::os::fd::AsRawFd::as_raw_fd(&file), 0) };
        assert!(at as isize != -1);
        let edges = COUNTERS_STOP.load(Relaxed) - COUNTERS_START.load(Relaxed);
        Runner { target, current: at, room, covered: vec![0; edges], edges: 0, limits }
    }

    fn counters(&self) -> &'static mut [u8] {
        let start = COUNTERS_START.load(Relaxed);
        if start == 0 {
            return &mut [];
        }
        unsafe { std::slice::from_raw_parts_mut(start as *mut u8, COUNTERS_STOP.load(Relaxed) - start) }
    }

    fn run(&mut self, input: &[u8]) -> Result<u64, Finding> {
        let len = input.len().min(self.room - 8);
        unsafe {
            std::ptr::copy_nonoverlapping((len as u64).to_le_bytes().as_ptr(), self.current, 8);
            std::ptr::copy_nonoverlapping(input.as_ptr(), self.current.add(8), len);
        }
        self.counters().fill(0);
        let before = LIVE.load(Relaxed);
        PEAK.store(before, Relaxed);
        STARTED.store(BOOT.get().unwrap().elapsed().as_millis() as u64 + 1, Relaxed);
        let clock = cpu_nanos();
        let found = catch_unwind(AssertUnwindSafe(|| (self.target.run)(input)));
        let mut spent = cpu_nanos() - clock;
        let peak = PEAK.load(Relaxed) - before;
        for _ in 0..2 {
            if self.limits && found.is_ok() && spent > self.target.cpu_ms * 1_000_000 {
                let clock = cpu_nanos();
                (self.target.run)(input);
                spent = spent.min(cpu_nanos() - clock);
            }
        }
        STARTED.store(0, Relaxed);
        match found {
            Err(_) => Err(Finding { kind: "panic", key: std::mem::take(&mut *MESSAGE.lock().unwrap()) }),
            Ok(_) if self.limits && peak > self.target.peak_bytes as isize => Err(Finding { kind: "memory", key: format!("2^{} bytes", 63 - peak.leading_zeros()) }),
            Ok(_) if self.limits && spent > self.target.cpu_ms * 1_000_000 => Err(Finding { kind: "slow", key: format!("2^{} us", 63 - (spent / 1000).leading_zeros()) }),
            Ok(value) => Ok(value),
        }
    }

    fn learned(&mut self) -> bool {
        let counters = self.counters();
        let mut fresh = false;
        let (words, _) = counters.as_chunks::<8>();
        for (index, word) in words.iter().enumerate() {
            if u64::from_ne_bytes(*word) == 0 {
                continue;
            }
            for offset in 0..8 {
                let class = match word[offset] {
                    0 => continue,
                    1 => 1,
                    2 => 2,
                    3 => 4,
                    4..=7 => 8,
                    8..=15 => 16,
                    16..=31 => 32,
                    32..=127 => 64,
                    _ => 128,
                };
                let covered = &mut self.covered[index * 8 + offset];
                if *covered & class == 0 {
                    self.edges += (*covered == 0) as usize;
                    *covered |= class;
                    fresh = true;
                }
            }
        }
        fresh
    }

    fn shrink(&mut self, input: &[u8], key: &str) -> Vec<u8> {
        let mut best = input.to_vec();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut piece = best.len() / 2;
        while piece > 0 && Instant::now() < deadline {
            let mut at = 0;
            while at < best.len() && Instant::now() < deadline {
                let mut shorter = best.clone();
                shorter.drain(at..(at + piece).min(best.len()));
                match self.run(&shorter) {
                    Err(found) if found.key == key => best = shorter,
                    _ => at += piece,
                }
            }
            piece /= 2;
        }
        best
    }
}

static BOOT: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn name_of(input: &[u8]) -> String {
    format!("{:016x}", digest_of(input))
}

fn read_new(dir: &Path, known: &mut BTreeSet<String>) -> Vec<Vec<u8>> {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(entries) => entries.filter_map(|entry| entry.ok()?.file_name().into_string().ok()).filter(|name| !name.starts_with('.')).collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names.into_iter().filter(|name| known.insert(name.clone())).filter_map(|name| std::fs::read(dir.join(name)).ok()).collect()
}

struct Entry {
    input: Vec<u8>,
    picks: u32,
}

struct Campaign<'a> {
    runner: Runner<'a>,
    entries: Vec<Entry>,
    corpus: PathBuf,
    findings: PathBuf,
    known: BTreeSet<String>,
    found: BTreeMap<String, u64>,
    runs: u64,
}

impl<'a> Campaign<'a> {
    fn try_input(&mut self, input: Vec<u8>, keep: bool) {
        self.runs += 1;
        match self.runner.run(&input) {
            Ok(_) => {
                if self.runner.learned() {
                    if keep {
                        let name = name_of(&input);
                        let partial = self.corpus.join(format!(".{name}.{}", std::process::id()));
                        if std::fs::write(&partial, &input).is_ok() {
                            let _ = std::fs::rename(&partial, self.corpus.join(&name));
                        }
                        self.known.insert(name);
                    }
                    self.entries.push(Entry { input, picks: 0 });
                }
            }
            Err(found) => {
                let label = format!("{}: {}", found.kind, found.key);
                let times = self.found.entry(label.clone()).or_insert(0);
                *times += 1;
                if *times == 1 {
                    let input = self.runner.shrink(&input, &found.key);
                    let stem = format!("{}-{}-{:08x}", self.runner.target.name, found.kind, digest_of(found.key.as_bytes()) as u32);
                    let path = self.findings.join(&stem);
                    if !path.exists() {
                        let _ = std::fs::write(&path, &input);
                        let _ = std::fs::write(self.findings.join(format!("{stem}.txt")), format!("{label}\n"));
                        println!("found {label} -> {}", path.display());
                    }
                }
            }
        }
    }

    fn pick(&mut self, random: &mut Random) -> usize {
        let count = self.entries.len();
        let mut best = if random.below(2) == 0 { random.below(count) } else { count - 1 - random.small(count - 1) };
        for _ in 0..2 {
            let rival = random.below(count);
            if self.entries[rival].picks < self.entries[best].picks {
                best = rival;
            }
        }
        self.entries[best].picks += 1;
        best
    }
}

fn watch(current: PathBuf, findings: PathBuf, name: &'static str) {
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let started = STARTED.load(Relaxed);
        let now = BOOT.get().unwrap().elapsed().as_millis() as u64;
        if started != 0 && now > started + 60_000 {
            let _ = std::fs::copy(&current, findings.join(format!("{name}-hang.raw")));
            eprintln!("{name}: one input ran for a minute");
            std::process::exit(9);
        }
    });
}

fn option(arguments: &[String], name: &str) -> Option<String> {
    arguments.iter().position(|argument| argument == name).and_then(|at| arguments.get(at + 1).cloned())
}

pub fn start(targets: &'static [Target]) {
    BOOT.set(Instant::now()).unwrap();
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if arguments.first().is_some_and(|argument| argument == "--list") {
        for target in targets {
            println!("{}", target.name);
        }
        return;
    }
    let name = arguments.first().cloned().unwrap_or_default();
    let Some(target) = targets.iter().find(|target| target.name == name) else {
        eprintln!("unknown target {name:?}");
        std::process::exit(2);
    };
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(|at| format!("{}:{}", at.file().rsplit("crates/").next().unwrap_or(""), at.line())).unwrap_or_default();
        let text = info.payload().downcast_ref::<&str>().map(|text| text.to_string()).or_else(|| info.payload().downcast_ref::<String>().cloned()).unwrap_or_default();
        let message = format!("{place} {}", text.chars().take(120).collect::<String>());
        if STARTED.load(Relaxed) == 0 {
            eprintln!("panic outside a run: {message}");
        }
        *MESSAGE.lock().unwrap() = message;
    }));
    let work = PathBuf::from(option(&arguments, "--work").unwrap_or_else(|| "/var/tmp/sw-fuzz".to_string()));
    let findings = work.join("findings");
    let corpus = work.join("corpus").join(target.name);
    std::fs::create_dir_all(&findings).unwrap();
    std::fs::create_dir_all(&corpus).unwrap();
    let current = findings.join(format!(".current-{}-{}", target.name, std::process::id()));
    if let Some(path) = option(&arguments, "--once") {
        let input = std::fs::read(path).unwrap();
        let mut runner = Runner::new(target, &current, true);
        match runner.run(&input) {
            Ok(value) => println!("ok {value:016x}"),
            Err(found) => println!("{} {}", found.kind, found.key),
        }
        let _ = std::fs::remove_file(&current);
        return;
    }
    if arguments.iter().any(|argument| argument == "--digest") {
        let mut runner = Runner::new(target, &current, false);
        let mut names: Vec<PathBuf> = std::fs::read_dir(&corpus).unwrap().filter_map(|entry| Some(entry.ok()?.path())).collect();
        names.sort();
        let mut out = std::io::BufWriter::new(std::io::stdout().lock());
        for path in names {
            let input = std::fs::read(&path).unwrap();
            let verdict = match runner.run(&input) {
                Ok(value) => format!("{value:016x}"),
                Err(found) => format!("{} {}", found.kind, found.key),
            };
            writeln!(out, "{} {verdict}", path.file_name().unwrap().to_string_lossy()).unwrap();
        }
        let _ = std::fs::remove_file(&current);
        return;
    }
    let seconds: u64 = option(&arguments, "--seconds").and_then(|text| text.parse().ok()).unwrap_or(30);
    let seed: u64 = option(&arguments, "--seed").and_then(|text| text.parse().ok()).unwrap_or(1);
    let quiet = arguments.iter().any(|argument| argument == "--no-limits");
    watch(current.clone(), findings.clone(), target.name);
    let mut campaign = Campaign {
        runner: Runner::new(target, &current, !quiet),
        entries: Vec::new(),
        corpus: corpus.clone(),
        findings,
        known: BTreeSet::new(),
        found: BTreeMap::new(),
        runs: 0,
    };
    let deadline = Instant::now() + Duration::from_secs(seconds);
    for input in (target.seeds)() {
        campaign.try_input(input, true);
    }
    for input in read_new(&corpus, &mut campaign.known) {
        campaign.try_input(input, false);
    }
    if campaign.entries.is_empty() {
        campaign.entries.push(Entry { input: Vec::new(), picks: 0 });
    }
    let first = (campaign.runner.edges, campaign.runs);
    let mut mutator = Mutator { random: Random(seed), target };
    let mut random = Random(seed ^ 0x5851_f42d_4c95_7f2d);
    let mut synced = Instant::now();
    while Instant::now() < deadline {
        for _ in 0..64 {
            let (one, two) = (campaign.pick(&mut random), random.below(campaign.entries.len()));
            let input = mutator.mutate(&campaign.entries[one].input, &campaign.entries[two].input);
            campaign.try_input(input, true);
            if Instant::now() >= deadline {
                break;
            }
        }
        if synced.elapsed() > Duration::from_secs(5) {
            for input in read_new(&corpus, &mut campaign.known) {
                campaign.try_input(input, false);
            }
            synced = Instant::now();
        }
    }
    println!(
        "done {}\truns {}\tedges {}\tfrom {}\tcorpus {}\tfindings {}",
        target.name,
        campaign.runs - first.1,
        campaign.runner.edges,
        first.0,
        campaign.entries.len(),
        campaign.found.len()
    );
    let _ = std::fs::remove_file(&current);
}
