use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use coil::AccountValue;
use elnet::serve as kinds;
use elnet::{Ask, Cost};
use ethwire::message;
use evm::B256;
use follow::{Fault, Route, Span, Then, Twigs};
use ledger::Depth;
use u256::U256;

use crate::history::{Chronicle, Entry, Held, Pages};
use crate::rpc_service::{Serving, Sight};

const MOST_HEADERS: u64 = 1024;
const MOST_HASHES: usize = 1024;
const ROOTS_KEPT: u64 = 192;
const THREAD_CPU: i64 = 3;
const PEER_NICE: i32 = 15;
const GLANCE: Duration = Duration::from_micros(200);
const LONGEST_WAIT: Duration = Duration::from_secs(2);
const WANTED_LEAVES: usize = 4096;
const FIRST_STEP: u64 = 1 << 48;
const TRIES: usize = 6;
pub const WHY_NOTHING: [&str; 5] = ["root_not_kept", "view_not_whole", "block_not_in_history", "moved", "fault"];
const NOT_KEPT: usize = 0;
const NOT_WHOLE: usize = 1;
const NO_HISTORY: usize = 2;
const MOVED: usize = 3;
const FAULT: usize = 4;
const ACCOUNT_WEIGHT: usize = 104;
const SLOT_WEIGHT: usize = 67;
const NO_KEY: B256 = [0u8; 32];
const LAST_KEY: B256 = [0xffu8; 32];
const NO_OMMERS: B256 = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];

#[derive(Clone, Copy)]
pub struct Sizes {
    pub soft: usize,
    pub hard: usize,
    pub check: bool,
}

impl Sizes {
    pub fn usual() -> Sizes {
        Sizes { soft: 2 << 20, hard: 8 << 20, check: false }
    }
}

pub struct Done {
    pub peer: u64,
    pub ticket: u64,
    pub snap: bool,
    pub code: u64,
    pub packed: Vec<u8>,
    pub cost: Cost,
    pub kind: Option<usize>,
    pub empty: bool,
}

struct Queue {
    jobs: Mutex<VecDeque<Ask>>,
    bell: Condvar,
    done: Mutex<Vec<Done>>,
    stopping: AtomicBool,
    wake: Option<i32>,
}

pub struct Crew {
    queue: Arc<Queue>,
    threads: Vec<JoinHandle<()>>,
}

fn hold<T>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Crew {
    pub fn start(serving: Serving, threads: usize, sizes: Sizes, wake: Option<i32>) -> Result<Crew, String> {
        let queue = Arc::new(Queue { jobs: Mutex::new(VecDeque::new()), bell: Condvar::new(), done: Mutex::new(Vec::new()), stopping: AtomicBool::new(false), wake });
        let mut crew = Crew { queue: Arc::clone(&queue), threads: Vec::new() };
        for index in 0..threads.max(1) {
            let (queue, mut worker) = (Arc::clone(&queue), Worker::new(serving.clone(), sizes));
            let thread = std::thread::Builder::new().name(format!("serve-{}", index)).spawn(move || {
                let _ = sysraw::thread::set_nice(0, PEER_NICE);
                while let Some(ask) = queue.next() {
                    let done = worker.work(&ask);
                    hold(&queue.done).push(done);
                    if let Some(fd) = queue.wake {
                        let _ = sys::file::write(fd, &1u64.to_ne_bytes());
                    }
                }
            });
            crew.threads.push(thread.map_err(|error| format!("serve thread {}", error))?);
        }
        Ok(crew)
    }

    pub fn give(&self, ask: Ask) {
        hold(&self.queue.jobs).push_back(ask);
        self.queue.bell.notify_one();
    }

    pub fn take(&self) -> Vec<Done> {
        std::mem::take(&mut *hold(&self.queue.done))
    }

    pub fn stop(&mut self) {
        self.queue.stopping.store(true, Ordering::Release);
        self.queue.bell.notify_all();
        for thread in std::mem::take(&mut self.threads) {
            let _ = thread.join();
        }
    }
}

impl Queue {
    fn next(&self) -> Option<Ask> {
        let mut jobs = hold(&self.jobs);
        loop {
            if self.stopping.load(Ordering::Acquire) {
                return None;
            }
            if let Some(ask) = jobs.pop_front() {
                return Some(ask);
            }
            jobs = self.bell.wait_timeout(jobs, Duration::from_millis(200)).unwrap_or_else(|poisoned| poisoned.into_inner()).0;
        }
    }
}

struct Moment {
    sight: Sight,
    number: u64,
}

impl Moment {
    fn then(&self) -> Option<Then<'_>> {
        if self.number == self.sight.number {
            return None;
        }
        Some(Then { number: self.number, state: self.sight.state.as_deref()?, references: self.sight.references.as_deref()?, version: self.sight.version })
    }
}

pub struct Worker {
    serving: Serving,
    sizes: Sizes,
    reads: Cell<u64>,
    roots: Vec<(u64, B256, B256)>,
    step: Cell<u64>,
    slot_step: Cell<(B256, u64)>,
    verifier: snap::range::Verifier,
    pub checked: u64,
    pub empty: bool,
    pub nothing: [u64; 5],
    why: usize,
    twigs: RefCell<Twigs>,
}

fn ahead(from: &B256, width: u64) -> Option<B256> {
    let next = u64::from_be_bytes(*from.first_chunk()?).checked_add(width)?;
    let mut end = [0u8; 32];
    *end.first_chunk_mut()? = next.to_be_bytes();
    Some(end)
}

fn after(key: &B256) -> Option<B256> {
    let mut next = *key;
    for byte in next.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Some(next);
        }
    }
    None
}

fn walk<V>(origin: &B256, limit: &B256, cap: usize, step: &mut u64, weight: usize, read: impl Fn(&Span) -> Result<Vec<(B256, V)>, Fault>) -> Result<(Vec<(B256, V)>, bool), Fault> {
    let mut out: Vec<(B256, V)> = Vec::new();
    let mut cursor = Some(*origin);
    let mut width = (*step).max(1);
    while let Some(from) = cursor {
        let end = ahead(&from, width);
        let found = match read(&(from, end)) {
            Ok(found) => found,
            Err(Fault::TooMany) if width > 1 => {
                width = (width / 16).max(1);
                continue;
            }
            Err(fault) => return Err(fault),
        };
        let count = found.len();
        for (key, value) in found {
            let last = key >= *limit;
            out.push((key, value));
            if last || out.len() * weight >= cap {
                *step = width;
                return Ok((out, false));
            }
        }
        cursor = end;
        if count < WANTED_LEAVES / 2 {
            width = width.saturating_mul(2);
        } else if count > WANTED_LEAVES * 2 {
            width = (width / 2).max(1);
        }
    }
    *step = width;
    Ok((out, true))
}

fn join(nodes: &mut Vec<Vec<u8>>, more: Vec<Vec<u8>>) {
    for node in more {
        if !nodes.contains(&node) {
            nodes.push(node);
        }
    }
}

fn header_shape(header: &[u8]) -> Option<(B256, usize)> {
    let mut fields = rlp::decode_exact(header).ok()?.items().ok()?;
    let _ = fields.next()?.ok()?;
    let ommers = fields.next()?.ok()?.as_hash().ok()?;
    let mut count = 2;
    while let Some(field) = fields.next() {
        let _ = field.ok()?;
        count += 1;
    }
    Some((ommers, count))
}

pub fn put_body(out: &mut Vec<u8>, entry: &Entry) -> bool {
    let Some((ommers, fields)) = header_shape(entry.raw_header()) else { return false };
    if ommers != NO_OMMERS {
        return false;
    }
    let body = rlp::begin_list(out);
    let list = rlp::begin_list(out);
    let transactions = entry.raw_transactions();
    for index in 0..transactions.len() {
        message::put_transaction(out, transactions.raw(index));
    }
    rlp::end_list(out, list);
    out.push(0xc0);
    if !entry.raw_withdrawals().is_empty() {
        out.extend_from_slice(entry.raw_withdrawals());
    } else if fields > 16 {
        out.push(0xc0);
    }
    rlp::end_list(out, body);
    true
}

pub fn put_receipts(out: &mut Vec<u8>, entry: &Entry, from: usize, most: usize) -> bool {
    let receipts = entry.receipts();
    let list = rlp::begin_list(out);
    let (mut logs, mut at) = (Vec::new(), from);
    while let Some(receipt) = receipts.get(at) {
        logs.clear();
        for log in receipt.logs.iter() {
            message::put_log(&mut logs, &log.address, log.topics.get(..log.topic_count).unwrap_or_default(), log.data.as_slice());
        }
        message::put_receipt69(
            out,
            &message::ReceiptFacts {
                tx_type: receipt.type_byte,
                succeeded: receipt.success,
                cumulative_gas: receipt.cumulative_gas_used,
                logs: logs.as_slice(),
                deposit_nonce: receipt.deposit_nonce,
                deposit_receipt_version: receipt.deposit_receipt_version,
            },
        );
        at += 1;
        if out.len() >= most {
            break;
        }
    }
    rlp::end_list(out, list);
    at < receipts.len()
}

pub fn nothing(snap: bool, code: u64, version: u64, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = kinds::empty_reply(snap, code, version, kinds::request_id(snap, code, version, data).unwrap_or(0), &mut out);
    out
}

impl Worker {
    pub fn new(serving: Serving, sizes: Sizes) -> Worker {
        Worker { serving, sizes, reads: Cell::new(0), roots: Vec::new(), step: Cell::new(FIRST_STEP), slot_step: Cell::new((NO_KEY, u64::MAX)), verifier: snap::range::Verifier::new(), checked: 0, empty: false, nothing: [0; 5], why: 0, twigs: RefCell::new(Twigs::new()) }
    }

    fn rest(&self) {
        if !self.serving.block_runs() {
            return;
        }
        let began = Instant::now();
        while self.serving.block_runs() && began.elapsed() < LONGEST_WAIT {
            std::thread::sleep(GLANCE);
        }
    }

    fn read(&self) {
        self.reads.set(self.reads.get() + 1);
        self.rest();
    }

    pub fn work(&mut self, ask: &Ask) -> Done {
        self.reads.set(0);
        let began = sys::time::clock_nanos(THREAD_CPU).unwrap_or(0);
        self.rest();
        let payload = self.answer(ask);
        let mut packed = Vec::new();
        let kind = kinds::kind_of(ask.snap, ask.code);
        if kind == Some(kinds::ACCOUNT_RANGE) || kind == Some(kinds::STORAGE_RANGES) || snappy::compress(payload.as_slice(), &mut packed).is_err() {
            packed.clear();
            kinds::pack_literal(payload.as_slice(), &mut packed);
        }
        let spent = sys::time::clock_nanos(THREAD_CPU).unwrap_or(0).saturating_sub(began);
        Done { peer: ask.peer, ticket: ask.ticket, snap: ask.snap, code: ask.code + 1, packed, cost: Cost { reads: self.reads.get(), micros: spent / 1000 }, kind, empty: self.empty }
    }

    pub fn answer(&mut self, ask: &Ask) -> Vec<u8> {
        let data = ask.data.as_slice();
        let found = if ask.snap {
            if ask.code == snap::message::GET_ACCOUNT_RANGE {
                self.account_range(data)
            } else if ask.code == snap::message::GET_STORAGE_RANGES {
                self.storage_ranges(data)
            } else if ask.code == snap::message::GET_BYTE_CODES {
                self.byte_codes(data)
            } else if ask.code == snap::message::GET_BLOCK_ACCESS_LISTS {
                self.snap_access_lists(data)
            } else {
                None
            }
        } else if ask.code == message::GET_BLOCK_HEADERS {
            self.headers(data)
        } else if ask.code == message::GET_BLOCK_BODIES {
            self.bodies(data)
        } else if ask.code == message::GET_RECEIPTS {
            self.receipts(ask.version, data)
        } else if ask.code == message::GET_BLOCK_ACCESS_LISTS {
            self.access_lists(data)
        } else {
            None
        };
        self.empty = found.is_none();
        found.unwrap_or_else(|| nothing(ask.snap, ask.code, ask.version, data))
    }

    fn entry(&self, blocks: &Chronicle, held: &Held, depth: Depth) -> Option<Arc<Entry>> {
        if let Held::Disk(_) = held {
            self.read();
        }
        let mut idle = || {};
        Pages { disk: blocks.disk, rest: &mut idle }.fetch(held, depth).ok()
    }

    fn headers(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = message::decode_get_block_headers(data).ok()?;
        let blocks = self.serving.blocks();
        let head = blocks.marks.head;
        let mut number = match request.start {
            message::BlockId::Number(number) => Some(number),
            message::BlockId::Hash(hash) => blocks.number_by_hash(&hash),
        };
        let mut out = Vec::new();
        let outer = rlp::begin_list(&mut out);
        rlp::encode_u64(&mut out, request.request_id);
        let list = rlp::begin_list(&mut out);
        let (mut count, step) = (0u64, request.skip.saturating_add(1));
        while let Some(at) = number.filter(|at| *at <= head) {
            if count >= request.limit.min(MOST_HEADERS) || out.len() >= self.sizes.soft {
                break;
            }
            let Ok(Some(held)) = blocks.at(at) else { break };
            let Some(entry) = self.entry(&blocks, &held, Depth::Header) else { break };
            out.extend_from_slice(entry.raw_header());
            count += 1;
            number = if request.reverse { at.checked_sub(step) } else { at.checked_add(step) };
        }
        rlp::end_list(&mut out, list);
        rlp::end_list(&mut out, outer);
        Some(out)
    }

    fn bodies(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = message::decode_hash_request(data).ok()?;
        let blocks = self.serving.blocks();
        let mut out = Vec::new();
        let outer = rlp::begin_list(&mut out);
        rlp::encode_u64(&mut out, request.request_id);
        let list = rlp::begin_list(&mut out);
        let (mut hashes, mut seen) = (request.hashes, 0);
        while let Some(Ok(hash)) = hashes.next() {
            if seen >= MOST_HASHES || out.len() >= self.sizes.soft {
                break;
            }
            seen += 1;
            let Ok(Some(held)) = blocks.body_of(&hash) else { continue };
            let Some(entry) = self.entry(&blocks, &held, Depth::Whole) else { continue };
            let before = out.len();
            if !put_body(&mut out, &entry) {
                out.truncate(before);
            }
        }
        rlp::end_list(&mut out, list);
        rlp::end_list(&mut out, outer);
        Some(out)
    }

    fn receipts(&self, version: u64, data: &[u8]) -> Option<Vec<u8>> {
        let (id, first, mut hashes) = if version >= message::ETH70 {
            let request = message::decode_get_receipts70(data).ok()?;
            (request.request_id, request.first_receipt, request.hashes)
        } else {
            let request = message::decode_hash_request(data).ok()?;
            (request.request_id, 0, request.hashes)
        };
        if version < message::ETH69 {
            return None;
        }
        let blocks = self.serving.blocks();
        let (mut lists, mut seen, mut cut) = (Vec::new(), 0usize, false);
        while let Some(Ok(hash)) = hashes.next() {
            if seen >= MOST_HASHES || lists.len() >= self.sizes.soft {
                break;
            }
            let Ok(Some(held)) = blocks.body_of(&hash) else { break };
            let Some(entry) = self.entry(&blocks, &held, Depth::Logs) else { break };
            let from = if seen == 0 { first.min(usize::MAX as u64) as usize } else { 0 };
            if from > entry.receipts().len() {
                break;
            }
            seen += 1;
            cut = put_receipts(&mut lists, &entry, from, if version >= message::ETH70 { self.sizes.hard } else { usize::MAX });
            if cut {
                break;
            }
        }
        let mut out = Vec::new();
        if version >= message::ETH70 {
            message::encode_receipts70(id, cut, &[lists.as_slice()], &mut out);
        } else {
            message::encode_receipts69(id, &[lists.as_slice()], &mut out);
        }
        Some(out)
    }

    fn lists_of(&self, hashes: &mut dyn FnMut() -> Option<B256>, cap: usize) -> Vec<Vec<u8>> {
        let blocks = self.serving.blocks();
        let (mut lists, mut size): (Vec<Vec<u8>>, usize) = (Vec::new(), 0);
        while let Some(hash) = hashes() {
            if lists.len() >= MOST_HASHES || size >= cap {
                break;
            }
            let list = match blocks.named(&hash) {
                Ok(Some(held)) => {
                    if let Held::Disk(_) = held {
                        self.read();
                    }
                    let mut idle = || {};
                    Pages { disk: blocks.disk, rest: &mut idle }.access_list(&held).ok().flatten().unwrap_or_default()
                }
                _ => Vec::new(),
            };
            size += list.len() + 1;
            lists.push(list);
        }
        lists
    }

    fn access_lists(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = message::decode_hash_request(data).ok()?;
        let mut hashes = request.hashes;
        let lists = self.lists_of(&mut || hashes.next().and_then(|hash| hash.ok()), self.sizes.soft);
        let views: Vec<&[u8]> = lists.iter().map(|list| list.as_slice()).collect();
        let mut out = Vec::new();
        snap::message::encode_block_access_lists(request.request_id, views.as_slice(), &mut out);
        Some(out)
    }

    fn snap_access_lists(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_hash_request(data).ok()?;
        let mut hashes = request.hashes;
        let lists = self.lists_of(&mut || hashes.next().and_then(|hash| hash.ok()), (request.bytes.min(self.sizes.soft as u64)) as usize);
        let views: Vec<&[u8]> = lists.iter().map(|list| list.as_slice()).collect();
        let mut out = Vec::new();
        snap::message::encode_block_access_lists(request.request_id, views.as_slice(), &mut out);
        Some(out)
    }

    fn byte_codes(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_hash_request(data).ok()?;
        let cap = request.bytes.min(self.sizes.soft as u64) as usize;
        let sight = self.serving.sight();
        let (mut codes, mut size, mut seen): (Vec<Vec<u8>>, usize, usize) = (Vec::new(), 0, 0);
        let mut hashes = request.hashes;
        while let Some(Ok(hash)) = hashes.next() {
            if seen >= snap::message::MAX_CODES_PER_REQUEST || size >= cap {
                break;
            }
            seen += 1;
            if hash == snap::account::EMPTY_CODE_HASH {
                size += 1;
                codes.push(Vec::new());
                continue;
            }
            self.read();
            let Ok(code) = self.serving.reader().code(&sight.view, &hash) else { continue };
            if keccak::keccak256(code.as_slice()) != hash {
                continue;
            }
            size += code.len();
            codes.push(code);
        }
        let views: Vec<&[u8]> = codes.iter().map(|code| code.as_slice()).collect();
        let mut out = Vec::new();
        snap::message::encode_blobs(request.request_id, views.as_slice(), &mut out);
        Some(out)
    }

    fn learn(&mut self, sight: &Sight) {
        if self.roots.last().is_some_and(|last| last.0 == sight.number && last.1 == sight.hash) {
            return;
        }
        let blocks = self.serving.blocks();
        while let Some(last) = self.roots.last() {
            if last.0 < sight.number && matches!(blocks.hash_of(last.0), Ok(Some(hash)) if hash == last.1) {
                break;
            }
            self.roots.pop();
        }
        let lowest = sight.number.saturating_sub(ROOTS_KEPT - 1);
        let mut first = self.roots.last().map_or(lowest, |last| last.0 + 1);
        if first < lowest {
            self.roots.clear();
            first = lowest;
        }
        for number in first..sight.number {
            match blocks.header_of(number) {
                Ok(Some((hash, header))) => self.roots.push((number, hash, header.state_root)),
                _ => self.roots.clear(),
            }
        }
        if let Some(root) = sight.state_root {
            self.roots.push((sight.number, sight.hash, root));
        }
        let extra = self.roots.len().saturating_sub(ROOTS_KEPT as usize);
        self.roots = std::mem::take(&mut self.roots).into_iter().skip(extra).collect();
    }

    fn moment(&mut self, root: &B256) -> Option<Moment> {
        let sight = self.serving.sight();
        if !sight.view.is_whole() {
            self.why = NOT_WHOLE;
            return None;
        }
        self.learn(&sight);
        self.why = NOT_KEPT;
        let (number, hash) = self.roots.iter().rev().find(|known| known.2 == *root).map(|known| (known.0, known.1))?;
        if number != sight.number {
            self.why = NO_HISTORY;
            let (state, references) = (sight.state.as_ref()?, sight.references.as_ref()?);
            let held = |chart: &annals::Chart| chart.has(number) && matches!(chart.hash_of(number), Ok(Some(found)) if found == hash);
            if !held(state) || !held(references) {
                return None;
            }
        }
        Some(Moment { sight, number })
    }

    fn settled(&self, moment: &Moment) -> Result<bool, Fault> {
        if moment.sight.references.is_none() {
            return Ok(false);
        }
        if self.serving.lookout().version() == moment.sight.version { Ok(true) } else { Err(Fault::Moved) }
    }

    fn later(&mut self, moment: &Moment, root: &B256) -> Result<Option<Moment>, Fault> {
        match self.settled(moment) {
            Ok(_) => Ok(None),
            Err(_) => match self.moment(root) {
                Some(fresh) => Ok(Some(fresh)),
                None => Err(Fault::Moved),
            },
        }
    }

    fn account_proof(&self, at: &Moment, root: &B256, origin: &B256, last: Option<&B256>) -> Result<Vec<Vec<u8>>, Fault> {
        let then = at.then();
        let (view, reader, lookout) = (&at.sight.view, self.serving.reader(), self.serving.lookout());
        let (latest, rest) = (|| self.serving.checkpoint(), || self.read());
        let mut route = Route::new();
        let mut twigs = self.twigs.borrow_mut();
        let mut proof = reader.account_edge(view, lookout, then.as_ref(), &mut route, &mut twigs, root, origin, &latest, &rest)?;
        if let Some(last) = last {
            join(&mut proof, reader.account_edge(view, lookout, then.as_ref(), &mut route, &mut twigs, root, last, &latest, &rest)?);
        }
        self.settled(at)?;
        Ok(proof)
    }

    fn accounts(&mut self, moment: &Moment, root: &B256, origin: &B256, limit: &B256, cap: usize) -> Result<(Vec<(B256, AccountValue)>, Vec<Vec<u8>>), Fault> {
        let mut guarded = self.settled(moment)?;
        let leaves = {
            let then = moment.then();
            let (view, reader, lookout) = (&moment.sight.view, self.serving.reader(), self.serving.lookout());
            let (latest, rest) = (|| self.serving.checkpoint(), || self.read());
            let mut step = self.step.get();
            let (leaves, _) = walk(origin, limit, cap, &mut step, ACCOUNT_WEIGHT, |span| Ok(reader.accounts_spanning(view, lookout, then.as_ref(), span, &latest, &rest)?.into_iter().collect()))?;
            self.step.set(step);
            leaves
        };
        let mut tries = 0;
        let proof = loop {
            let fresh = self.later(moment, root)?;
            guarded = guarded && fresh.is_none();
            match self.account_proof(fresh.as_ref().unwrap_or(moment), root, origin, leaves.last().map(|last| &last.0)) {
                Ok(proof) => break proof,
                Err(Fault::Moved) if tries < TRIES => tries += 1,
                Err(fault) => return Err(fault),
            }
        };
        if !guarded || self.sizes.check {
            let mut plain = snap::range::Leaves::new();
            let mut encoded = Vec::new();
            for (key, value) in leaves.iter() {
                encoded.clear();
                rootd::subtrie::encode_account_leaf(&mut encoded, value);
                plain.push(key, encoded.as_slice());
            }
            self.check(root, origin, &plain, &proof)?;
        }
        Ok((leaves, proof))
    }

    fn check(&mut self, root: &B256, origin: &B256, leaves: &snap::range::Leaves, proof: &[Vec<u8>]) -> Result<(), Fault> {
        let nodes: Vec<&[u8]> = proof.iter().map(|node| node.as_slice()).collect();
        let mut cells = Vec::new();
        self.checked += 1;
        match self.verifier.verify(root, origin, leaves, nodes.as_slice(), snap::range::NO_CELLS, &mut cells) {
            Ok(_) => Ok(()),
            Err(_) => Err(Fault::Moved),
        }
    }

    fn note(&mut self, why: usize) {
        if let Some(count) = self.nothing.get_mut(why) {
            *count += 1;
        }
    }

    fn account_range(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_get_account_range(data).ok()?;
        let cap = request.bytes.min(self.sizes.soft as u64) as usize;
        for attempt in 0..TRIES {
            let Some(moment) = self.moment(&request.root) else {
                self.note(self.why);
                return None;
            };
            match self.accounts(&moment, &request.root, &request.origin, &request.limit, cap) {
                Ok((leaves, proof)) => {
                    let mut out = Vec::with_capacity(leaves.len() * ACCOUNT_WEIGHT + 4096);
                    let (marker, list) = snap::message::begin_entries(request.request_id, &mut out);
                    let mut slim = Vec::new();
                    for (key, value) in leaves.iter() {
                        slim.clear();
                        let account = snap::account::Account { nonce: value.nonce, balance: value.balance.to_be_bytes(), storage_root: value.storage_root, code_hash: value.code_hash };
                        snap::account::encode_slim(&account, &mut slim);
                        snap::message::put_account(&mut out, key, slim.as_slice());
                    }
                    rlp::end_list(&mut out, list);
                    let nodes: Vec<&[u8]> = proof.iter().map(|node| node.as_slice()).collect();
                    snap::message::put_blobs(&mut out, nodes.as_slice());
                    rlp::end_list(&mut out, marker);
                    return Some(out);
                }
                Err(Fault::Moved) | Err(Fault::Stale) => {
                    std::thread::sleep(Duration::from_millis(1 << attempt));
                    self.rest();
                }
                Err(_) => {
                    self.nothing[FAULT] += 1;
                    return None;
                }
            }
        }
        self.nothing[MOVED] += 1;
        None
    }

    fn slot_proof(&self, at: &Moment, asked: &[(B256, B256, bool)], lists: &[Vec<(B256, U256)>], all: bool) -> Result<(Vec<Vec<u8>>, Vec<(usize, B256)>), Fault> {
        let then = at.then();
        let (view, reader, lookout) = (&at.sight.view, self.serving.reader(), self.serving.lookout());
        let (latest, rest) = (|| self.serving.checkpoint(), || self.read());
        let (mut proof, mut roots): (Vec<Vec<u8>>, Vec<(usize, B256)>) = (Vec::new(), Vec::new());
        for (index, (account, origin, partial)) in asked.iter().enumerate() {
            if !*partial && !all {
                continue;
            }
            let found = reader.accounts_spanning(view, lookout, then.as_ref(), &(*account, after(account)), &latest, &rest)?;
            let Some(value) = found.get(account) else { return Err(Fault::Moved) };
            if *partial {
                let mut route = Route::new();
                let mut twigs = self.twigs.borrow_mut();
                proof = reader.slot_edge(view, lookout, then.as_ref(), &mut route, &mut twigs, account, &value.storage_root, origin, &latest, &rest)?;
                if let Some(last) = lists.get(index).and_then(|list| list.last()) {
                    join(&mut proof, reader.slot_edge(view, lookout, then.as_ref(), &mut route, &mut twigs, account, &value.storage_root, &last.0, &latest, &rest)?);
                }
            }
            roots.push((index, value.storage_root));
        }
        self.settled(at)?;
        Ok((proof, roots))
    }

    fn storages(&mut self, moment: &Moment, request: &snap::message::StorageRequest, cap: usize) -> Result<(Vec<Vec<(B256, U256)>>, Vec<Vec<u8>>), Fault> {
        let mut guarded = self.settled(moment)?;
        let (mut lists, mut used): (Vec<Vec<(B256, U256)>>, usize) = (Vec::new(), 0);
        let mut asked: Vec<(B256, B256, bool)> = Vec::new();
        {
            let then = moment.then();
            let (view, reader, lookout) = (&moment.sight.view, self.serving.reader(), self.serving.lookout());
            let (latest, rest) = (|| self.serving.checkpoint(), || self.read());
            let (mut accounts, mut origin, mut limit) = (request.accounts, request.origin, request.limit);
            while let Some(Ok(account)) = accounts.next() {
                if used >= cap || lists.len() >= MOST_HASHES {
                    break;
                }
                let found = reader.accounts_spanning(view, lookout, then.as_ref(), &(account, after(&account)), &latest, &rest)?;
                if !found.contains_key(&account) {
                    break;
                }
                let known = self.slot_step.get();
                let mut step = if known.0 == account { known.1 } else { u64::MAX };
                let (slots, whole) = walk(&origin, &limit, cap - used, &mut step, SLOT_WEIGHT, |span| reader.slots_spanning(view, then.as_ref(), &account, span, &latest, &rest))?;
                self.slot_step.set((account, step));
                used += slots.len() * SLOT_WEIGHT;
                let partial = !(whole && origin == NO_KEY);
                asked.push((account, origin, partial));
                lists.push(slots);
                if partial {
                    break;
                }
                (origin, limit) = (NO_KEY, LAST_KEY);
            }
        }
        let mut tries = 0;
        let (proof, roots) = loop {
            let fresh = self.later(moment, &request.root)?;
            guarded = guarded && fresh.is_none();
            match self.slot_proof(fresh.as_ref().unwrap_or(moment), asked.as_slice(), lists.as_slice(), !guarded || self.sizes.check) {
                Ok(found) => break found,
                Err(Fault::Moved) if tries < TRIES => tries += 1,
                Err(fault) => return Err(fault),
            }
        };
        if !guarded || self.sizes.check {
            let last = asked.len().saturating_sub(1);
            for (index, root) in roots.iter() {
                let mut plain = snap::range::Leaves::new();
                let mut encoded = Vec::new();
                let (Some(list), Some((_, origin, _))) = (lists.get(*index), asked.get(*index)) else { continue };
                for (key, value) in list.iter() {
                    encoded.clear();
                    rootd::subtrie::encode_slot_leaf(&mut encoded, *value);
                    plain.push(key, encoded.as_slice());
                }
                self.check(root, origin, &plain, if *index == last { proof.as_slice() } else { &[] })?;
            }
        }
        Ok((lists, proof))
    }

    fn storage_ranges(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_get_storage_ranges(data).ok()?;
        let cap = request.bytes.min(self.sizes.soft as u64) as usize;
        for attempt in 0..TRIES {
            let Some(moment) = self.moment(&request.root) else {
                self.note(self.why);
                return None;
            };
            match self.storages(&moment, &request, cap) {
                Ok((lists, proof)) => {
                    let mut out = Vec::new();
                    let (marker, all) = snap::message::begin_entries(request.request_id, &mut out);
                    let mut body = Vec::new();
                    for slots in lists.iter() {
                        let list = rlp::begin_list(&mut out);
                        for (key, value) in slots.iter() {
                            body.clear();
                            rootd::subtrie::encode_slot_leaf(&mut body, *value);
                            snap::message::put_entry(&mut out, key, body.as_slice());
                        }
                        rlp::end_list(&mut out, list);
                    }
                    rlp::end_list(&mut out, all);
                    let nodes: Vec<&[u8]> = proof.iter().map(|node| node.as_slice()).collect();
                    snap::message::put_blobs(&mut out, nodes.as_slice());
                    rlp::end_list(&mut out, marker);
                    return Some(out);
                }
                Err(Fault::Moved) | Err(Fault::Stale) => {
                    std::thread::sleep(Duration::from_millis(1 << attempt));
                    self.rest();
                }
                Err(_) => {
                    self.nothing[FAULT] += 1;
                    return None;
                }
            }
        }
        self.nothing[MOVED] += 1;
        None
    }
}
