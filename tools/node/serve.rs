use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use coil::AccountValue;
use elnet::serve as kinds;
use elnet::{Ask, Cost, Kind};
use ethwire::message;
use evm::B256;
use follow::{Fault, Route, Span, Then, Twigs};
use ledger::Depth;
use snap::keys::successor;
use u256::U256;

use crate::history::{Chronicle, Entry, Held};
use crate::rpc_service::{Published, Shared};
use crate::worker::{next, spawn};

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
}

impl Sizes {
    pub fn usual() -> Sizes {
        Sizes { soft: 2 << 20, hard: 8 << 20 }
    }
}

pub struct Done {
    pub peer: u64,
    pub ticket: u64,
    pub kind: Kind,
    pub packed: Vec<u8>,
    pub cost: Cost,
    pub empty: bool,
}

pub struct Crew {
    jobs: Sender<Ask>,
    done: Receiver<Done>,
    threads: Vec<JoinHandle<()>>,
}

impl Crew {
    pub fn start(serving: Arc<Shared>, threads: usize, sizes: Sizes, wake: Option<i32>) -> Result<Crew, String> {
        let ((jobs, line), (finished, done)) = (channel(), channel());
        let line = Arc::new(Mutex::new(line));
        let mut crew = Crew { jobs, done, threads: Vec::new() };
        for index in 0..threads.max(1) {
            let (line, finished, mut worker) = (Arc::clone(&line), finished.clone(), Worker::new(Arc::clone(&serving), sizes));
            crew.threads.push(spawn(&format!("serve-{}", index), move || {
                let _ = sysraw::thread::set_nice(0, PEER_NICE);
                while let Some(ask) = next(&line) {
                    if finished.send(worker.work(&ask)).is_err() {
                        return;
                    }
                    if let Some(fd) = wake {
                        let _ = sys::file::write(fd, &1u64.to_ne_bytes());
                    }
                }
            })?);
        }
        Ok(crew)
    }

    pub fn give(&self, ask: Ask) {
        let _ = self.jobs.send(ask);
    }

    pub fn take(&self) -> impl Iterator<Item = Done> + '_ {
        self.done.try_iter()
    }

    pub fn stop(self) {
        drop((self.jobs, self.done));
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

struct Moment {
    sight: Arc<Published>,
    number: u64,
}

impl Moment {
    fn then(&self) -> Option<Then<'_>> {
        if self.number == self.sight.number {
            return None;
        }
        Some(Then { number: self.number, state: self.sight.chart.as_deref()?, references: self.sight.references.as_deref()?, version: self.sight.version })
    }
}

pub struct Worker {
    serving: Arc<Shared>,
    sizes: Sizes,
    reads: Cell<u64>,
    roots: Vec<(u64, B256, B256)>,
    step: u64,
    slot_step: (B256, u64),
    verifier: snap::range::Verifier,
    twigs: RefCell<Twigs>,
}

struct Look<'a> {
    worker: &'a Worker,
    at: &'a Moment,
}

impl Look<'_> {
    fn accounts(&self, span: &Span) -> Result<BTreeMap<B256, AccountValue>, Fault> {
        let serving = &self.worker.serving;
        serving.reader.accounts_spanning(&self.at.sight.state, &serving.lookout, self.at.then().as_ref(), span, &|| serving.checkpoint(), &|| self.worker.read())
    }

    fn slots(&self, account: &B256, span: &Span) -> Result<Vec<(B256, U256)>, Fault> {
        let serving = &self.worker.serving;
        serving.reader.slots_spanning(&self.at.sight.state, self.at.then().as_ref(), account, span, &|| serving.checkpoint(), &|| self.worker.read())
    }

    fn account_edges(&self, root: &B256, keys: &[B256]) -> Result<Vec<Vec<u8>>, Fault> {
        let (serving, mut route, mut proof) = (&self.worker.serving, Route::new(), Vec::new());
        for key in keys {
            let mut twigs = self.worker.twigs.borrow_mut();
            join(&mut proof, serving.reader.account_edge(&self.at.sight.state, &serving.lookout, self.at.then().as_ref(), &mut route, &mut twigs, root, key, &|| serving.checkpoint(), &|| self.worker.read())?);
        }
        Ok(proof)
    }

    fn slot_edges(&self, account: &B256, root: &B256, keys: &[B256]) -> Result<Vec<Vec<u8>>, Fault> {
        let (serving, mut route, mut proof) = (&self.worker.serving, Route::new(), Vec::new());
        for key in keys {
            let mut twigs = self.worker.twigs.borrow_mut();
            join(&mut proof, serving.reader.slot_edge(&self.at.sight.state, &serving.lookout, self.at.then().as_ref(), &mut route, &mut twigs, account, root, key, &|| serving.checkpoint(), &|| self.worker.read())?);
        }
        Ok(proof)
    }
}

struct Storage {
    account: B256,
    origin: B256,
    partial: bool,
    slots: Vec<(B256, U256)>,
}

fn edges<V>(origin: &B256, found: &[(B256, V)]) -> Vec<B256> {
    std::iter::once(*origin).chain(found.last().map(|last| last.0)).collect()
}

fn listed(id: u64, proof: Option<&[Vec<u8>]>, entries: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::new();
    let (outer, list) = snap::message::begin_entries(id, &mut out);
    entries(&mut out);
    rlp::end_list(&mut out, list);
    if let Some(proof) = proof {
        let nodes: Vec<&[u8]> = proof.iter().map(|node| node.as_slice()).collect();
        snap::message::put_blobs(&mut out, nodes.as_slice());
    }
    rlp::end_list(&mut out, outer);
    out
}

fn ahead(from: &B256, width: u64) -> Option<B256> {
    let next = u64::from_be_bytes(*from.first_chunk()?).checked_add(width)?;
    let mut end = [0u8; 32];
    *end.first_chunk_mut()? = next.to_be_bytes();
    Some(end)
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
        message::put_receipt(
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

pub fn nothing(ask: &Ask) -> Vec<u8> {
    let mut out = Vec::new();
    kinds::empty_reply(ask.kind, ask.version, kinds::request_id(ask.kind, ask.version, &ask.data).unwrap_or(0), &mut out);
    out
}

impl Worker {
    pub fn new(serving: Arc<Shared>, sizes: Sizes) -> Worker {
        Worker { serving, sizes, reads: Cell::new(0), roots: Vec::new(), step: FIRST_STEP, slot_step: (NO_KEY, u64::MAX), verifier: snap::range::Verifier::new(), twigs: RefCell::new(Twigs::new()) }
    }

    fn rest(&self) {
        if !self.serving.runs_block() {
            return;
        }
        let began = Instant::now();
        while self.serving.runs_block() && began.elapsed() < LONGEST_WAIT {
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
        let found = self.find(ask);
        let empty = found.is_none();
        let payload = found.unwrap_or_else(|| nothing(ask));
        let mut packed = Vec::new();
        if matches!(ask.kind, Kind::AccountRange | Kind::StorageRanges) || snappy::compress(payload.as_slice(), &mut packed).is_err() {
            packed.clear();
            kinds::pack_literal(payload.as_slice(), &mut packed);
        }
        let spent = sys::time::clock_nanos(THREAD_CPU).unwrap_or(0).saturating_sub(began);
        Done { peer: ask.peer, ticket: ask.ticket, kind: ask.kind, packed, cost: Cost { reads: self.reads.get(), micros: spent / 1000 }, empty }
    }

    pub fn answer(&mut self, ask: &Ask) -> Vec<u8> {
        self.find(ask).unwrap_or_else(|| nothing(ask))
    }

    fn find(&mut self, ask: &Ask) -> Option<Vec<u8>> {
        let data = ask.data.as_slice();
        match ask.kind {
            Kind::Headers => self.headers(data),
            Kind::Bodies => self.bodies(data),
            Kind::Receipts => self.receipts(ask.version, data),
            Kind::AccessLists => {
                let mut request = message::decode_hash_request(data).ok()?;
                Some(self.access_lists(request.request_id, std::iter::from_fn(|| request.hashes.next()?.ok()), self.sizes.soft))
            }
            Kind::SnapAccessLists => {
                let mut request = snap::message::decode_hash_request(data).ok()?;
                Some(self.access_lists(request.request_id, std::iter::from_fn(|| request.hashes.next()?.ok()), self.cap(request.bytes)))
            }
            Kind::AccountRange => self.account_range(data),
            Kind::StorageRanges => self.storage_ranges(data),
            Kind::ByteCodes => self.byte_codes(data),
            Kind::Pooled | Kind::TrieNodes | Kind::Announcement | Kind::Broadcast => None,
        }
    }

    fn cap(&self, bytes: u64) -> usize {
        bytes.min(self.sizes.soft as u64) as usize
    }

    fn entry(&self, blocks: &Chronicle, held: &Held, depth: Depth) -> Option<Arc<Entry>> {
        if let Held::Disk(_) = held {
            self.read();
        }
        blocks.fetch(held, depth).ok()
    }

    fn headers(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = message::decode_get_block_headers(data).ok()?;
        let blocks = self.serving.blocks();
        let mut number = match request.start {
            message::BlockId::Number(number) => Some(number),
            message::BlockId::Hash(hash) => blocks.number_by_hash(&hash),
        };
        let step = request.skip.saturating_add(1);
        Some(listed(request.request_id, None, |out| {
            for _ in 0..request.limit.min(MOST_HEADERS) {
                let Some(at) = number.filter(|at| *at <= blocks.marks.head && out.len() < self.sizes.soft) else { break };
                let Ok(Some(held)) = blocks.at(at) else { break };
                let Some(entry) = self.entry(&blocks, &held, Depth::Header) else { break };
                out.extend_from_slice(entry.raw_header());
                number = if request.reverse { at.checked_sub(step) } else { at.checked_add(step) };
            }
        }))
    }

    fn bodies(&self, data: &[u8]) -> Option<Vec<u8>> {
        let mut request = message::decode_hash_request(data).ok()?;
        let blocks = self.serving.blocks();
        Some(listed(request.request_id, None, |out| {
            for _ in 0..MOST_HASHES {
                let Some(Ok(hash)) = request.hashes.next().filter(|_| out.len() < self.sizes.soft) else { break };
                let Ok(Some(held)) = blocks.find_whole(rpc::BlockTag::Hash(hash)) else { continue };
                let Some(entry) = self.entry(&blocks, &held, Depth::Whole) else { continue };
                let before = out.len();
                if !put_body(out, &entry) {
                    out.truncate(before);
                }
            }
        }))
    }

    fn receipts(&self, version: u64, data: &[u8]) -> Option<Vec<u8>> {
        let (id, first, mut hashes) = if version >= message::ETH70 {
            let request = message::decode_get_receipts70(data).ok()?;
            (request.request_id, request.first_receipt, request.hashes)
        } else {
            let request = message::decode_hash_request(data).ok()?;
            (request.request_id, 0, request.hashes)
        };
        let blocks = self.serving.blocks();
        let (mut lists, mut seen, mut cut) = (Vec::new(), 0usize, false);
        while let Some(Ok(hash)) = hashes.next() {
            if seen >= MOST_HASHES || lists.len() >= self.sizes.soft {
                break;
            }
            let Ok(Some(held)) = blocks.find_whole(rpc::BlockTag::Hash(hash)) else { break };
            let Some(entry) = self.entry(&blocks, &held, Depth::Logs) else { break };
            let from = if seen == 0 { first as usize } else { 0 };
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
            message::encode_response(id, &[lists.as_slice()], &mut out);
        }
        Some(out)
    }

    fn access_lists(&self, id: u64, hashes: impl Iterator<Item = B256>, cap: usize) -> Vec<u8> {
        let blocks = self.serving.blocks();
        let (mut lists, mut size): (Vec<Vec<u8>>, usize) = (Vec::new(), 0);
        for hash in hashes.take(MOST_HASHES) {
            if size >= cap {
                break;
            }
            let list = match blocks.named(&hash) {
                Ok(Some(held)) => {
                    if let Held::Disk(_) = held {
                        self.read();
                    }
                    blocks.access_list(&held).ok().flatten().unwrap_or_default()
                }
                Ok(None) | Err(_) => Vec::new(),
            };
            size += list.len() + 1;
            lists.push(list);
        }
        let views: Vec<&[u8]> = lists.iter().map(|list| list.as_slice()).collect();
        let mut out = Vec::new();
        snap::message::encode_block_access_lists(id, views.as_slice(), &mut out);
        out
    }

    fn byte_codes(&self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_hash_request(data).ok()?;
        let (cap, sight) = (self.cap(request.bytes), self.serving.published());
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
            let Ok(code) = self.serving.reader.code(&sight.state, &hash) else { continue };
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

    fn learn(&mut self, sight: &Published) {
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
        if let Some(header) = &sight.header {
            self.roots.push((sight.number, sight.hash, header.state_root));
        }
        let extra = self.roots.len().saturating_sub(ROOTS_KEPT as usize);
        self.roots = std::mem::take(&mut self.roots).into_iter().skip(extra).collect();
    }

    fn moment(&mut self, root: &B256) -> Option<Moment> {
        let sight = self.serving.published();
        if !sight.state.is_whole() {
            return None;
        }
        self.learn(&sight);
        let (number, hash) = self.roots.iter().rev().find(|known| known.2 == *root).map(|known| (known.0, known.1))?;
        if number != sight.number {
            let (chart, references) = (sight.chart.as_ref()?, sight.references.as_ref()?);
            if !references.covers(number) || !chart.has(number) || !matches!(chart.hash_of(number), Ok(Some(found)) if found == hash) {
                return None;
            }
        }
        Some(Moment { sight, number })
    }

    fn settled(&self, moment: &Moment) -> Result<bool, Fault> {
        if moment.sight.references.is_none() {
            return Ok(false);
        }
        if self.serving.lookout.version() == moment.sight.version { Ok(true) } else { Err(Fault::Moved) }
    }

    fn patiently<T>(&mut self, root: &B256, read: impl Fn(&mut Worker, &Moment) -> Result<T, Fault>) -> Option<T> {
        for attempt in 0..TRIES {
            let moment = self.moment(root)?;
            match read(self, &moment) {
                Ok(found) => return Some(found),
                Err(Fault::Moved | Fault::Stale) => {
                    std::thread::sleep(Duration::from_millis(1 << attempt));
                    self.rest();
                }
                Err(Fault::Failed | Fault::Unknown | Fault::TooMany | Fault::Damaged) => return None,
            }
        }
        None
    }

    fn proved<T>(&mut self, moment: &Moment, root: &B256, guarded: &mut bool, prove: impl Fn(&Look, bool) -> Result<T, Fault>) -> Result<T, Fault> {
        for _ in 0..=TRIES {
            let fresh = if self.settled(moment).is_ok() { None } else { Some(self.moment(root).ok_or(Fault::Moved)?) };
            *guarded = *guarded && fresh.is_none();
            let at = fresh.as_ref().unwrap_or(moment);
            match prove(&Look { worker: self, at }, *guarded).and_then(|proof| self.settled(at).map(|_| proof)) {
                Err(Fault::Moved) => {}
                done => return done,
            }
        }
        Err(Fault::Moved)
    }

    fn check<V>(&mut self, root: &B256, origin: &B256, entries: &[(B256, V)], encode: impl Fn(&mut Vec<u8>, &V), proof: &[Vec<u8>]) -> Result<(), Fault> {
        let (mut leaves, mut encoded, mut cells) = (snap::range::Leaves::new(), Vec::new(), Vec::new());
        for (key, value) in entries {
            encoded.clear();
            encode(&mut encoded, value);
            leaves.push(key, encoded.as_slice());
        }
        let nodes: Vec<&[u8]> = proof.iter().map(|node| node.as_slice()).collect();
        if self.verifier.verify(root, origin, &leaves, nodes.as_slice(), snap::range::NO_CELLS, &mut cells).is_ok() { Ok(()) } else { Err(Fault::Moved) }
    }

    fn accounts(&mut self, moment: &Moment, request: &snap::message::GetAccountRange) -> Result<(Vec<(B256, AccountValue)>, Vec<Vec<u8>>), Fault> {
        let (mut guarded, mut step) = (self.settled(moment)?, self.step);
        let look = Look { worker: self, at: moment };
        let (leaves, _) = walk(&request.origin, &request.limit, self.cap(request.bytes), &mut step, ACCOUNT_WEIGHT, |span| Ok(look.accounts(span)?.into_iter().collect()))?;
        self.step = step;
        let proof = self.proved(moment, &request.root, &mut guarded, |look, _| look.account_edges(&request.root, &edges(&request.origin, &leaves)))?;
        if !guarded {
            self.check(&request.root, &request.origin, &leaves, |out, value| roots::subtrie::encode_account_leaf(out, value), &proof)?;
        }
        Ok((leaves, proof))
    }

    fn account_range(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_get_account_range(data).ok()?;
        let (leaves, proof) = self.patiently(&request.root, |worker, moment| worker.accounts(moment, &request))?;
        Some(listed(request.request_id, Some(&proof), |out| {
            let mut slim = Vec::new();
            for (key, value) in leaves.iter() {
                slim.clear();
                let account = snap::account::Account { nonce: value.nonce, balance: value.balance.to_be_bytes(), storage_root: value.storage_root, code_hash: value.code_hash };
                snap::account::encode_slim(&account, &mut slim);
                snap::message::put_account(out, key, slim.as_slice());
            }
        }))
    }

    fn slots(&mut self, moment: &Moment, request: &snap::message::StorageRequest) -> Result<Vec<Storage>, Fault> {
        let (mut accounts, mut origin, mut limit) = (request.accounts, request.origin, request.limit);
        let (mut found, mut left): (Vec<Storage>, usize) = (Vec::new(), self.cap(request.bytes));
        while let Some(Ok(account)) = accounts.next() {
            if left == 0 || found.len() >= MOST_HASHES {
                break;
            }
            let look = Look { worker: self, at: moment };
            if !look.accounts(&(account, successor(&account)))?.contains_key(&account) {
                break;
            }
            let mut step = if self.slot_step.0 == account { self.slot_step.1 } else { u64::MAX };
            let (slots, whole) = walk(&origin, &limit, left, &mut step, SLOT_WEIGHT, |span| look.slots(&account, span))?;
            self.slot_step = (account, step);
            left = left.saturating_sub(slots.len() * SLOT_WEIGHT);
            let partial = !(whole && origin == NO_KEY);
            found.push(Storage { account, origin, partial, slots });
            if partial {
                break;
            }
            (origin, limit) = (NO_KEY, LAST_KEY);
        }
        Ok(found)
    }

    fn storages(&mut self, moment: &Moment, request: &snap::message::StorageRequest) -> Result<(Vec<Storage>, Vec<Vec<u8>>), Fault> {
        let mut guarded = self.settled(moment)?;
        let found = self.slots(moment, request)?;
        let (proof, roots) = self.proved(moment, &request.root, &mut guarded, |look, guarded| {
            let (mut proof, mut roots) = (Vec::new(), Vec::new());
            for storage in found.iter().filter(|storage| storage.partial || !guarded) {
                let accounts = look.accounts(&(storage.account, successor(&storage.account)))?;
                let root = accounts.get(&storage.account).ok_or(Fault::Moved)?.storage_root;
                if storage.partial {
                    proof = look.slot_edges(&storage.account, &root, &edges(&storage.origin, &storage.slots))?;
                }
                roots.push(root);
            }
            Ok((proof, roots))
        })?;
        if !guarded {
            let last = found.len().saturating_sub(1);
            for (index, (storage, root)) in found.iter().zip(&roots).enumerate() {
                let proof = if index == last { proof.as_slice() } else { &[] };
                self.check(root, &storage.origin, &storage.slots, |out, value| roots::subtrie::encode_slot_leaf(out, *value), proof)?;
            }
        }
        Ok((found, proof))
    }

    fn storage_ranges(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let request = snap::message::decode_get_storage_ranges(data).ok()?;
        let (found, proof) = self.patiently(&request.root, |worker, moment| worker.storages(moment, &request))?;
        Some(listed(request.request_id, Some(&proof), |out| {
            let mut body = Vec::new();
            for storage in found.iter() {
                let list = rlp::begin_list(out);
                for (key, value) in storage.slots.iter() {
                    body.clear();
                    roots::subtrie::encode_slot_leaf(&mut body, *value);
                    snap::message::put_entry(out, key, body.as_slice());
                }
                rlp::end_list(out, list);
            }
        }))
    }
}
