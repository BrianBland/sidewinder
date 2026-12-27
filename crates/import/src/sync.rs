use crate::arena::{Arena, Pages, Run};
use crate::finish::{CodeLog, finalize, open_pages, reopen_pages};
use crate::importer::{Importer, Totals};
use crate::plan::{Plan, SLOT_MEAN_BYTES};
use crate::{Error, from_coil};
use coil::codec::{ACCOUNT_MAX, LOCATOR_EXTENT, Locator, checksum, compare, decode_account, encode_account, push_u32, push_u64};
use coil::io::{io, path, read_full, write_all};
use coil::map::lock;
use coil::page;
use coil::page::KIND_SLOT;
use coil::segment::{self, Segment};
use coil::store::{ideal_size, room_for};
use coil::{AccountValue, BlockInfo, ChangeSet, PAGE_SIZE, Store};
use keyed::HashMap;
use rootd::{Planting, RootState};
use snap::range::Cell;
use snap::sync::{Batch, LANE_PARTS, LargeResume, LargeStart, Order, PartSlots, Pivot, Resume};
use snap::work::slot_value;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_RDWR, O_TRUNC};
use sysraw::{HugeArena, PageBacking};
use trie::NodeRef;
use u256::U256;

const REC_PLAN: u8 = 1;
const REC_SEAL: u8 = 2;
const REC_LARGE: u8 = 3;
const REC_PART: u8 = 4;
const REC_LARGE_DONE: u8 = 5;
const REC_FINISHED: u8 = 6;
const REC_RUNS: u8 = 7;
const RECORD_HEAD: usize = 13;
const RUN_BYTES: usize = 16;
const CELLS_ACCOUNTS: u8 = 1;
const CELLS_STORAGE: u8 = 2;
const CELL_BYTES: usize = 46;
const CHAIN_HEADER: u8 = 1;
const CHAIN_LIST: u8 = 2;
const CHAIN_HEAD: usize = 45;
const LSN: u64 = 1;
const ACCOUNT_MEAN_BYTES: u64 = 72;
const SMALL_SHARE: u64 = 24;
const SMALL_MEAN_BYTES: u64 = 320;
const ANY_TRANSACTIONS: usize = 1 << 20;

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if self.bytes.len() - self.at < len {
            return None;
        }
        let out = &self.bytes[self.at..self.at + len];
        self.at += len;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        let bytes = self.take(1)?;
        Some(bytes[0])
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]))
    }

    fn key(&mut self) -> Option<[u8; 32]> {
        let bytes = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        Some(out)
    }

    fn keys(&mut self) -> Option<Vec<[u8; 32]>> {
        let count = self.u32()? as usize;
        let mut out = Vec::new();
        let mut index = 0usize;
        while index < count {
            out.push(self.key()?);
            index += 1;
        }
        Some(out)
    }
}

fn push_keys(out: &mut Vec<u8>, keys: &[[u8; 32]]) {
    push_u32(out, keys.len() as u32);
    let mut index = 0usize;
    while index < keys.len() {
        out.extend_from_slice(keys[index].as_slice());
        index += 1;
    }
}

fn push_cell(out: &mut Vec<u8>, cell: &Cell) {
    push_u64(out, cell.prefix);
    out.push(cell.branch as u8);
    let mut bytes = [0u8; 32];
    match cell.node.as_hash() {
        Some(hash) => {
            out.push(32);
            bytes = hash;
        }
        None => {
            let inline = cell.node.inline_node();
            out.push(inline.len() as u8);
            bytes[0..inline.len()].copy_from_slice(inline);
        }
    }
    out.extend_from_slice(bytes.as_slice());
    push_u32(out, cell.leaves);
}

fn push_cells(out: &mut Vec<u8>, cells: &[Cell]) {
    let mut index = 0usize;
    while index < cells.len() {
        push_cell(out, &cells[index]);
        index += 1;
    }
}

struct Seed {
    prefix: usize,
    node: NodeRef,
    branch: bool,
    leaves: u64,
}

fn read_cell(reader: &mut Reader) -> Option<Seed> {
    let prefix = reader.u64()? as usize;
    let branch = reader.u8()? != 0;
    let len = reader.u8()? as usize;
    let bytes = reader.key()?;
    let leaves = reader.u32()? as u64;
    if len > 32 {
        return None;
    }
    let node = if len == 32 { NodeRef::hash(&bytes) } else { NodeRef::of_node(&bytes[0..len]) };
    Some(Seed { prefix, node, branch, leaves })
}

fn open_file(prefix: &[u8], suffix: &[u8], fresh: bool) -> Result<Option<i32>, Error> {
    let name = path(prefix, suffix);
    let flags = if fresh { O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC } else { O_RDWR | O_CLOEXEC };
    match sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644) {
        Ok(fd) => Ok(Some(fd)),
        Err(errno) => {
            if errno.0 == ENOENT && !fresh {
                Ok(None)
            } else {
                Err(Error::Coil(coil::Error::Io(errno.0)))
            }
        }
    }
}

fn read_whole(fd: i32) -> Result<Vec<u8>, Error> {
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let got = from_coil(read_full(fd, chunk.as_mut_slice(), out.len() as u64))?;
        out.extend_from_slice(&chunk[0..got]);
        if got < chunk.len() {
            return Ok(out);
        }
    }
}

fn account_value(account: &snap::Account) -> AccountValue {
    AccountValue { nonce: account.nonce, balance: U256::from_be_bytes(&account.balance), code_hash: account.code_hash, storage_root: account.storage_root }
}

fn part_start(part: u64, bits: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    if bits > 0 {
        key[0..8].copy_from_slice((part << (64 - bits as u32)).to_be_bytes().as_slice());
    }
    key
}

struct Log {
    fd: i32,
    len: u64,
}

impl Log {
    fn append(&mut self, kind: u8, arena_end: u64, body: &[u8]) -> Result<(), Error> {
        self.write(kind, arena_end, body)?;
        from_coil(io(sys::file::fsync(self.fd)))
    }

    fn write(&mut self, kind: u8, arena_end: u64, body: &[u8]) -> Result<(), Error> {
        let mut inner: Vec<u8> = Vec::with_capacity(body.len() + 9);
        inner.push(kind);
        push_u64(&mut inner, arena_end);
        inner.extend_from_slice(body);
        let mut bytes: Vec<u8> = Vec::with_capacity(inner.len() + 12);
        push_u32(&mut bytes, inner.len() as u32);
        push_u64(&mut bytes, checksum(inner.as_slice()));
        bytes.extend_from_slice(inner.as_slice());
        from_coil(write_all(self.fd, bytes.as_slice(), self.len))?;
        self.len += bytes.len() as u64;
        Ok(())
    }
}

struct Codes {
    sink: Option<CodeLog>,
    fresh: Vec<[u8; 32]>,
}

#[derive(Clone, Copy)]
struct Entry {
    at: u64,
    len: u32,
    hash: [u8; 32],
}

struct Chain {
    fd: i32,
    len: u64,
    headers: HashMap<u64, Entry>,
    lists: HashMap<u64, Entry>,
}

struct LargeState {
    start: LargeStart,
    segment: Segment,
    done: Vec<bool>,
    cells: Vec<(u64, u64)>,
    entries: u64,
    bytes: u64,
    closed: bool,
}

#[derive(Clone, Copy)]
struct Sealed {
    shard: u64,
    cells: (u64, u64),
}

struct State {
    plan: Option<(snap::sync::Plan, Plan)>,
    seals: Vec<Sealed>,
    larges: Vec<LargeState>,
    owed: Vec<[u8; 32]>,
    stored: Vec<[u8; 32]>,
    accounts: u64,
    slots: u64,
    account_bytes: u64,
    small_bytes: u64,
    pages: u64,
    spare: Vec<(u64, u64)>,
    reached: u64,
    finished: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Counts {
    pub accounts: u64,
    pub slots: u64,
    pub account_bytes: u64,
    pub small_bytes: u64,
    pub pages: u64,
    pub sealed: u64,
    pub larges: u64,
    pub end_page: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Planted {
    pub cells: u64,
    pub tries: u64,
    pub skipped: u64,
    pub scanned: bool,
}

pub struct Shared {
    prefix: Vec<u8>,
    pages: Pages,
    patch: Mutex<HugeArena>,
    arena: Arena,
    cells_fd: i32,
    cells_len: AtomicU64,
    settling: Mutex<()>,
    log: Mutex<Log>,
    codes: Mutex<Codes>,
    chain: Mutex<Chain>,
    state: Mutex<State>,
}

fn held<T>(lock: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, Error> {
    match lock.lock() {
        Ok(guard) => Ok(guard),
        Err(_) => Err(Error::State),
    }
}

fn blank_state() -> State {
    State { plan: None, seals: Vec::new(), larges: Vec::new(), owed: Vec::new(), stored: Vec::new(), accounts: 0, slots: 0, account_bytes: 0, small_bytes: 0, pages: 0, spare: Vec::new(), reached: 0, finished: false }
}

fn store_plan(plan: &snap::sync::Plan) -> Plan {
    let account_bytes = plan.accounts.saturating_mul(ACCOUNT_MEAN_BYTES);
    let small_bytes = plan.accounts / SMALL_SHARE * SMALL_MEAN_BYTES;
    Plan::sized(account_bytes, small_bytes, plan.shard_bits)
}

fn large_segment(base: u64, size: u8, room: u8) -> Segment {
    Segment::within(base, size, room, KIND_SLOT)
}

fn large_size(start: &LargeStart) -> u8 {
    let mut size = ideal_size(start.slots.saturating_mul(SLOT_MEAN_BYTES));
    while segment::depth(size) < start.part_bits as u32 && size < segment::LARGEST - 1 {
        size += 1;
    }
    size
}

fn find_account(pages: &Pages, accounts: &Segment, key: &[u8; 32], buffer: &mut [u8]) -> Result<Option<(u64, usize)>, Error> {
    let (mut id, size) = accounts.home(key).ok_or(Error::State)?;
    let suffix = &key[segment::skip(size)..32];
    loop {
        if !pages.read(id, buffer)? {
            return Ok(None);
        }
        let count = page::count(buffer);
        let next = page::next(buffer);
        if next != 0 && (count == 0 || compare(suffix, page::key_at(buffer, count - 1)) > 0) {
            id = next;
            continue;
        }
        let (found, index) = page::search(buffer, suffix);
        return Ok(if found { Some((id, index)) } else { None });
    }
}

fn relocate(pages: &Pages, accounts: &Segment, key: &[u8; 32], base: u64, bytes: u64, buffer: &mut [u8]) -> Result<bool, Error> {
    let (id, index) = match find_account(pages, accounts, key, buffer)? {
        Some(found) => found,
        None => return Ok(false),
    };
    let (value, mut locator) = match decode_account(page::value_at(buffer, index)) {
        Some(found) => found,
        None => return Err(Error::State),
    };
    if locator.kind != LOCATOR_EXTENT || locator.base != base {
        return Ok(false);
    }
    locator.bytes = bytes;
    let mut encoded = [0u8; ACCOUNT_MAX];
    let len = encode_account(&value, &locator, &mut encoded);
    if !page::replace(buffer, index, &encoded[0..len]) {
        return Err(Error::State);
    }
    page::seal(buffer);
    pages.write(id, buffer)?;
    Ok(true)
}

fn page_scratch() -> Result<HugeArena, Error> {
    from_coil(io(HugeArena::starting_at(PAGE_SIZE, PageBacking::Base)))
}

struct Changed<'a> {
    changes: &'a mut ChangeSet,
}

impl<'a> bal::Sink for Changed<'a> {
    fn account(&mut self, address: &[u8; 20], value: Option<&AccountValue>) {
        match value {
            Some(value) => self.changes.set_account(address, value),
            None => self.changes.delete_account(address),
        }
    }

    fn slot(&mut self, address: &[u8; 20], key: &U256, value: U256) {
        self.changes.set_slot(address, &key.to_be_bytes(), value);
    }

    fn code(&mut self, hash: &[u8; 32], code: &[u8]) {
        self.changes.add_code(hash, code);
    }
}

impl Shared {
    pub fn create(prefix: &[u8]) -> Result<Shared, Error> {
        let stale = [b".meta".as_slice(), b".cidx".as_slice()];
        let mut index = 0usize;
        while index < stale.len() {
            let name = path(prefix, stale[index]);
            let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
            index += 1;
        }
        let mut pages = open_pages(prefix, true)?;
        pages.keep_runs();
        let sink = CodeLog::create(prefix)?;
        let log = open_file(prefix, b".sync".as_slice(), true)?.ok_or(Error::State)?;
        let cells = open_file(prefix, b".cells".as_slice(), true)?.ok_or(Error::State)?;
        let chain = open_file(prefix, b".chain".as_slice(), true)?.ok_or(Error::State)?;
        Ok(Shared {
            prefix: prefix.to_vec(),
            pages,
            patch: Mutex::new(page_scratch()?),
            arena: Arena::new(0),
            cells_fd: cells,
            cells_len: AtomicU64::new(0),
            settling: Mutex::new(()),
            log: Mutex::new(Log { fd: log, len: 0 }),
            codes: Mutex::new(Codes { sink: Some(sink), fresh: Vec::new() }),
            chain: Mutex::new(Chain { fd: chain, len: 0, headers: HashMap::default(), lists: HashMap::default() }),
            state: Mutex::new(blank_state()),
        })
    }

    pub fn open(prefix: &[u8]) -> Result<Option<(Shared, Resume)>, Error> {
        let log = match open_file(prefix, b".sync".as_slice(), false)? {
            Some(fd) => fd,
            None => return Ok(None),
        };
        let bytes = read_whole(log)?;
        let mut state = blank_state();
        let mut arena_end = 0u64;
        let mut code_len = 0u64;
        let mut cells_len = 0u64;
        let mut wire: Vec<(u64, u64)> = Vec::new();
        let mut runs: Vec<Run> = Vec::new();
        let mut at = 0usize;
        while bytes.len() - at >= 12 {
            let len = u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
            if len < 9 || bytes.len() - at - 12 < len {
                break;
            }
            let inner = &bytes[at + 12..at + 12 + len];
            let mut sum = Reader { bytes: &bytes[at + 4..at + 12], at: 0 };
            if sum.u64() != Some(checksum(inner)) {
                break;
            }
            let mut reader = Reader { bytes: inner, at: 0 };
            let kind = reader.u8().ok_or(Error::Manifest)?;
            let end = reader.u64().ok_or(Error::Manifest)?;
            if end > arena_end {
                arena_end = end;
            }
            if kind == REC_RUNS {
                read_runs(&mut reader, &mut runs).ok_or(Error::Manifest)?;
            } else {
                Shared::replay_record(&mut state, kind, &mut reader, &mut code_len, &mut cells_len, &mut wire).ok_or(Error::Manifest)?;
            }
            at += 12 + len;
        }
        let (plan, sized) = match state.plan {
            Some(plan) => plan,
            None => {
                let _ = sys::file::close(log);
                return Ok(None);
            }
        };
        let mut large = 0usize;
        while large < state.larges.len() {
            if !state.larges[large].done.iter().any(|done| !*done) {
                state.larges[large].closed = true;
            }
            large += 1;
        }
        drop(bytes);
        from_coil(io(sys::file::ftruncate(log, at as u64)))?;
        let mut pages = reopen_pages(prefix, !state.finished)?;
        pages.keep_runs();
        let mut run = 0usize;
        while run < runs.len() {
            pages.lay(&runs[run])?;
            run += 1;
        }
        let sink = if state.finished { None } else { Some(CodeLog::open(prefix, code_len)?) };
        let cells = open_file(prefix, b".cells".as_slice(), false)?.ok_or(Error::Manifest)?;
        let chain = open_file(prefix, b".chain".as_slice(), !state.finished)?.ok_or(Error::Manifest)?;
        let mut links = Chain { fd: chain, len: 0, headers: HashMap::default(), lists: HashMap::default() };
        if state.finished {
            let bytes = read_whole(chain)?;
            let mut reader = Reader { bytes: bytes.as_slice(), at: 0 };
            loop {
                let start = reader.at;
                let entry = match (reader.u8(), reader.u64(), reader.key(), reader.u32()) {
                    (Some(kind), Some(number), Some(hash), Some(len)) => (kind, number, hash, len),
                    _ => break,
                };
                if reader.take(entry.3 as usize).is_none() {
                    break;
                }
                let place = Entry { at: (start + CHAIN_HEAD) as u64, len: entry.3, hash: entry.2 };
                if entry.0 == CHAIN_HEADER {
                    links.headers.insert(entry.1, place);
                } else {
                    links.lists.insert(entry.1, place);
                }
                links.len = reader.at as u64;
            }
        }
        let mut stored = std::mem::take(&mut state.stored);
        stored.sort();
        let mut owed = std::mem::take(&mut state.owed);
        owed.sort();
        owed.dedup();
        let mut kept = 0usize;
        let mut index = 0usize;
        while index < owed.len() {
            if stored.binary_search(&owed[index]).is_err() {
                owed[kept] = owed[index];
                kept += 1;
            }
            index += 1;
        }
        owed.truncate(kept);
        let mut sealed: Vec<u64> = Vec::new();
        index = 0;
        while index < state.seals.len() {
            sealed.push(state.seals[index].shard);
            index += 1;
        }
        let mut larges: Vec<LargeResume> = Vec::new();
        index = 0;
        while index < state.larges.len() {
            let large = &state.larges[index];
            larges.push(LargeResume { start: large.start, done: large.done.clone(), slots: wire[index].0, bytes: wire[index].1 });
            index += 1;
        }
        let resume = Resume { plan, sealed, owed, codes: stored, larges, reached: state.reached };
        let dynamic = sized.dynamic_base();
        let shared = Shared {
            prefix: prefix.to_vec(),
            pages,
            patch: Mutex::new(page_scratch()?),
            arena: Arena::new(if arena_end > dynamic { arena_end } else { dynamic }),
            cells_fd: cells,
            cells_len: AtomicU64::new(cells_len),
            settling: Mutex::new(()),
            log: Mutex::new(Log { fd: log, len: at as u64 }),
            codes: Mutex::new(Codes { sink, fresh: Vec::new() }),
            chain: Mutex::new(links),
            state: Mutex::new(state),
        };
        Ok(Some((shared, resume)))
    }

    fn replay_record(state: &mut State, kind: u8, reader: &mut Reader, code_len: &mut u64, cells_len: &mut u64, wire: &mut Vec<(u64, u64)>) -> Option<()> {
        if kind == REC_PLAN {
            let number = reader.u64()?;
            let hash = reader.key()?;
            let accounts = reader.u64()?;
            let account_bytes = reader.u64()?;
            let depth = reader.u8()?;
            let shard_bits = reader.u8()?;
            let account_size = reader.u8()?;
            let small_size = reader.u8()?;
            let plan = snap::sync::Plan { first: Pivot { number, hash }, accounts, account_bytes, depth, shard_bits };
            state.plan = Some((plan, Plan::new(account_size, small_size, shard_bits)?));
        } else if kind == REC_SEAL {
            let shard = reader.u64()?;
            let _low = reader.u64()?;
            let high = reader.u64()?;
            if high > state.reached {
                state.reached = high;
            }
            state.accounts += reader.u64()?;
            state.slots += reader.u64()?;
            state.account_bytes += reader.u64()?;
            state.small_bytes += reader.u64()?;
            state.pages += reader.u64()?;
            *code_len = reader.u64()?;
            let cells_at = reader.u64()?;
            let cells = reader.u64()?;
            if cells_at + cells > *cells_len {
                *cells_len = cells_at + cells;
            }
            let owed = reader.keys()?;
            let stored = reader.keys()?;
            state.owed.extend_from_slice(owed.as_slice());
            state.stored.extend_from_slice(stored.as_slice());
            state.seals.push(Sealed { shard, cells: (cells_at, cells) });
        } else if kind == REC_LARGE {
            let id = reader.u64()?;
            let shard = reader.u64()?;
            let account = reader.key()?;
            let slots = reader.u64()?;
            let bytes = reader.u64()?;
            let depth = reader.u8()?;
            let part_bits = reader.u8()?;
            let base = reader.u64()?;
            let size = reader.u8()?;
            let room = reader.u8()?;
            if id != state.larges.len() as u64 || part_bits > 8 {
                return None;
            }
            let start = LargeStart { id, shard, account, slots, bytes, depth, part_bits };
            let parts = 1usize << part_bits as u32;
            state.larges.push(LargeState { start, segment: large_segment(base, size, room), done: vec![false; parts], cells: vec![(0u64, 0u64); parts], entries: 0, bytes: 0, closed: false });
            wire.push((0, 0));
        } else if kind == REC_PART {
            let large = reader.u64()? as usize;
            let part = reader.u32()? as usize;
            let pivot = reader.u64()?;
            let entries = reader.u64()?;
            let bytes = reader.u64()?;
            let slots = reader.u64()?;
            let wire_bytes = reader.u64()?;
            let cells_at = reader.u64()?;
            let cells = reader.u64()?;
            if large >= state.larges.len() || part >= state.larges[large].done.len() || state.larges[large].done[part] {
                return None;
            }
            if cells_at + cells > *cells_len {
                *cells_len = cells_at + cells;
            }
            if pivot > state.reached {
                state.reached = pivot;
            }
            state.larges[large].done[part] = true;
            state.larges[large].cells[part] = (cells_at, cells);
            state.larges[large].entries += entries;
            state.larges[large].bytes += bytes;
            wire[large].0 += slots;
            wire[large].1 += wire_bytes;
        } else if kind == REC_LARGE_DONE {
            let large = reader.u64()? as usize;
            if large >= state.larges.len() {
                return None;
            }
            state.larges[large].closed = true;
        } else if kind == REC_FINISHED {
            state.finished = true;
        } else {
            return None;
        }
        Some(())
    }

    fn plans(&self) -> Result<(snap::sync::Plan, Plan), Error> {
        let state = held(&self.state)?;
        state.plan.ok_or(Error::State)
    }

    pub fn finished(&self) -> Result<bool, Error> {
        Ok(held(&self.state)?.finished)
    }

    pub fn newest_header(&self) -> Result<Option<Pivot>, Error> {
        let chain = held(&self.chain)?;
        let mut newest: Option<Pivot> = None;
        for (number, entry) in chain.headers.iter() {
            if newest.map_or(true, |pivot| pivot.number < *number) {
                newest = Some(Pivot { number: *number, hash: entry.hash });
            }
        }
        Ok(newest)
    }

    pub fn first(&self) -> Result<Pivot, Error> {
        Ok(self.plans()?.0.first)
    }

    pub fn counts(&self) -> Result<Counts, Error> {
        let state = held(&self.state)?;
        Ok(Counts {
            accounts: state.accounts,
            slots: state.slots,
            account_bytes: state.account_bytes,
            small_bytes: state.small_bytes,
            pages: state.pages,
            sealed: state.seals.len() as u64,
            larges: state.larges.len() as u64,
            end_page: self.arena.end(),
        })
    }

    fn settle(&self) -> Result<(), Error> {
        self.settle_by(|fd| from_coil(io(sys::file::fsync(fd))))
    }

    pub(crate) fn settle_by(&self, sync: impl FnOnce(i32) -> Result<(), Error>) -> Result<(), Error> {
        let _alone = held(&self.settling)?;
        let runs = self.pages.take_runs();
        sync(self.pages.fd)?;
        if runs.len() == 0 {
            return Ok(());
        }
        let mut body: Vec<u8> = Vec::with_capacity(4 + runs.len() * RUN_BYTES);
        push_u32(&mut body, runs.len() as u32);
        let mut index = 0usize;
        while index < runs.len() {
            push_u64(&mut body, runs[index].first);
            push_u32(&mut body, runs[index].slot as u32);
            push_u32(&mut body, runs[index].count as u32);
            index += 1;
        }
        held(&self.log)?.write(REC_RUNS, self.arena.end(), body.as_slice())
    }

    pub fn locator_of(&self, key: &[u8; 32]) -> Result<Option<Locator>, Error> {
        let (_, sized) = self.plans()?;
        let mut scratch = lock(&self.patch);
        let buffer = unsafe { scratch.as_mut_slice() };
        let index = match find_account(&self.pages, &sized.accounts(), key, &mut buffer[0..PAGE_SIZE])? {
            Some((_, index)) => index,
            None => return Ok(None),
        };
        match decode_account(page::value_at(&buffer[0..PAGE_SIZE], index)) {
            Some((_, locator)) => Ok(Some(locator)),
            None => Err(Error::State),
        }
    }

    fn put_cells(&self, cells: &[u8]) -> Result<(u64, u64), Error> {
        if cells.len() == 0 {
            return Ok((0, 0));
        }
        let at = self.cells_len.fetch_add(cells.len() as u64, Ordering::SeqCst);
        from_coil(write_all(self.cells_fd, cells, at))?;
        from_coil(io(sys::file::fsync(self.cells_fd)))?;
        Ok((at, cells.len() as u64))
    }

    pub fn main(&self, order: Order) -> Result<(), Error> {
        match order {
            Order::Plan(plan) => self.planned(&plan),
            Order::Large(start) => self.large(&start),
            Order::LargeDone { id, slots: _, bytes: _ } => self.large_done(id),
            Order::Code { hash, code } => self.code(&hash, code.as_slice()),
            Order::Header { number, hash, raw } => self.chained(CHAIN_HEADER, number, &hash, raw.as_slice()),
            Order::List { number, hash, raw } => self.chained(CHAIN_LIST, number, &hash, raw.as_slice()),
            _ => Err(Error::State),
        }
    }

    fn planned(&self, plan: &snap::sync::Plan) -> Result<(), Error> {
        let sized = store_plan(plan);
        if Plan::new(sized.account_size, sized.small_size, sized.shard_bits).is_none() {
            return Err(Error::Plan);
        }
        {
            let mut state = held(&self.state)?;
            if state.plan.is_some() {
                return Err(Error::State);
            }
            state.plan = Some((*plan, sized));
        }
        self.arena.start(sized.dynamic_base());
        let mut body: Vec<u8> = Vec::new();
        push_u64(&mut body, plan.first.number);
        body.extend_from_slice(plan.first.hash.as_slice());
        push_u64(&mut body, plan.accounts);
        push_u64(&mut body, plan.account_bytes);
        body.push(plan.depth);
        body.push(plan.shard_bits);
        body.push(sized.account_size);
        body.push(sized.small_size);
        held(&self.log)?.append(REC_PLAN, self.arena.end(), body.as_slice())
    }

    fn large(&self, start: &LargeStart) -> Result<(), Error> {
        if start.part_bits > 8 {
            return Err(Error::Plan);
        }
        let size = large_size(start);
        if segment::depth(size) < start.part_bits as u32 {
            return Err(Error::Plan);
        }
        let room = room_for(size, 1);
        let base = self.arena.grant(1u64 << room);
        let parts = 1usize << start.part_bits as u32;
        {
            let mut state = held(&self.state)?;
            if start.id != state.larges.len() as u64 {
                return Err(Error::State);
            }
            state.larges.push(LargeState { start: *start, segment: large_segment(base, size, room), done: vec![false; parts], cells: vec![(0u64, 0u64); parts], entries: 0, bytes: 0, closed: false });
        }
        let mut body: Vec<u8> = Vec::new();
        push_u64(&mut body, start.id);
        push_u64(&mut body, start.shard);
        body.extend_from_slice(start.account.as_slice());
        push_u64(&mut body, start.slots);
        push_u64(&mut body, start.bytes);
        body.push(start.depth);
        body.push(start.part_bits);
        push_u64(&mut body, base);
        body.push(size);
        body.push(room);
        held(&self.log)?.append(REC_LARGE, self.arena.end(), body.as_slice())
    }

    fn large_done(&self, id: u64) -> Result<(), Error> {
        {
            let mut state = held(&self.state)?;
            let at = id as usize;
            if at >= state.larges.len() || state.larges[at].done.iter().any(|done| !*done) {
                return Err(Error::State);
            }
            state.larges[at].closed = true;
        }
        let mut body: Vec<u8> = Vec::new();
        push_u64(&mut body, id);
        held(&self.log)?.append(REC_LARGE_DONE, self.arena.end(), body.as_slice())
    }

    fn code(&self, hash: &[u8; 32], code: &[u8]) -> Result<(), Error> {
        let mut codes = held(&self.codes)?;
        match &mut codes.sink {
            Some(sink) => {
                sink.put(hash, code)?;
            }
            None => return Err(Error::State),
        }
        codes.fresh.push(*hash);
        Ok(())
    }

    fn chained(&self, kind: u8, number: u64, hash: &[u8; 32], raw: &[u8]) -> Result<(), Error> {
        let mut chain = held(&self.chain)?;
        let mut bytes: Vec<u8> = Vec::with_capacity(raw.len() + CHAIN_HEAD);
        bytes.push(kind);
        push_u64(&mut bytes, number);
        bytes.extend_from_slice(hash.as_slice());
        push_u32(&mut bytes, raw.len() as u32);
        bytes.extend_from_slice(raw);
        from_coil(write_all(chain.fd, bytes.as_slice(), chain.len))?;
        let entry = Entry { at: chain.len + CHAIN_HEAD as u64, len: raw.len() as u32, hash: *hash };
        chain.len += bytes.len() as u64;
        if kind == CHAIN_HEADER {
            chain.headers.insert(number, entry);
        } else {
            chain.lists.insert(number, entry);
        }
        Ok(())
    }

    fn chain_entry(&self, kind: u8, number: u64) -> Result<(Vec<u8>, [u8; 32]), Error> {
        let chain = held(&self.chain)?;
        let found = if kind == CHAIN_HEADER { chain.headers.get(&number) } else { chain.lists.get(&number) };
        let entry = match found {
            Some(entry) => *entry,
            None => return Err(Error::Missing(number)),
        };
        let mut raw = vec![0u8; entry.len as usize];
        if from_coil(read_full(chain.fd, raw.as_mut_slice(), entry.at))? != raw.len() {
            return Err(Error::Missing(number));
        }
        Ok((raw, entry.hash))
    }

    fn locator(&self, large: u64) -> Result<Locator, Error> {
        let state = held(&self.state)?;
        match state.larges.get(large as usize) {
            Some(large) => Ok(Locator::extent(&large.segment, large.start.slots.saturating_mul(SLOT_MEAN_BYTES))),
            None => Err(Error::State),
        }
    }

    fn part_range(&self, large: u64, part: u32) -> Result<(Segment, u64, u64), Error> {
        let state = held(&self.state)?;
        let large = match state.larges.get(large as usize) {
            Some(large) => large,
            None => return Err(Error::State),
        };
        let bits = large.start.part_bits;
        let part = part as u64;
        if part >= 1u64 << bits as u32 || large.done[part as usize] {
            return Err(Error::State);
        }
        let size = large.segment.size;
        let first = segment::bucket_of(size, &part_start(part, bits));
        let end = if part + 1 == 1u64 << bits as u32 { large.segment.buckets() } else { segment::bucket_of(size, &part_start(part + 1, bits)) };
        Ok((large.segment, first, end))
    }

    fn part_done(&self, part: &PartSlots, entries: u64, bytes: u64, slots: u64, wire_bytes: u64, cells: &[u8]) -> Result<(), Error> {
        let region = self.put_cells(cells)?;
        self.settle()?;
        {
            let mut state = held(&self.state)?;
            let large = match state.larges.get_mut(part.large as usize) {
                Some(large) => large,
                None => return Err(Error::State),
            };
            large.done[part.part as usize] = true;
            large.cells[part.part as usize] = region;
            large.entries += entries;
            large.bytes += bytes;
        }
        let mut body: Vec<u8> = Vec::new();
        push_u64(&mut body, part.large);
        push_u32(&mut body, part.part);
        push_u64(&mut body, part.pivot);
        push_u64(&mut body, entries);
        push_u64(&mut body, bytes);
        push_u64(&mut body, slots);
        push_u64(&mut body, wire_bytes);
        push_u64(&mut body, region.0);
        push_u64(&mut body, region.1);
        held(&self.log)?.append(REC_PART, self.arena.end(), body.as_slice())
    }

    fn sealed(&self, shard: u64, owed: &[[u8; 32]], cells: &[u8], delta: &Totals, pages: u64, low: u64, high: u64) -> Result<(), Error> {
        let region = self.put_cells(cells)?;
        self.settle()?;
        let (code_len, fresh) = {
            let mut codes = held(&self.codes)?;
            let len = match &mut codes.sink {
                Some(sink) => sink.sync()?,
                None => return Err(Error::State),
            };
            (len, std::mem::take(&mut codes.fresh))
        };
        {
            let mut state = held(&self.state)?;
            if state.seals.iter().any(|sealed| sealed.shard == shard) {
                return Err(Error::State);
            }
            state.seals.push(Sealed { shard, cells: region });
            state.accounts += delta.accounts;
            state.slots += delta.slots;
            state.account_bytes += delta.account_bytes;
            state.small_bytes += delta.small_bytes;
            state.pages += pages;
        }
        let mut body: Vec<u8> = Vec::new();
        push_u64(&mut body, shard);
        push_u64(&mut body, low);
        push_u64(&mut body, high);
        push_u64(&mut body, delta.accounts);
        push_u64(&mut body, delta.slots);
        push_u64(&mut body, delta.account_bytes);
        push_u64(&mut body, delta.small_bytes);
        push_u64(&mut body, pages);
        push_u64(&mut body, code_len);
        push_u64(&mut body, region.0);
        push_u64(&mut body, region.1);
        push_keys(&mut body, owed);
        push_keys(&mut body, fresh.as_slice());
        held(&self.log)?.append(REC_SEAL, self.arena.end(), body.as_slice())
    }

    pub fn finish(&self) -> Result<Counts, Error> {
        let (plan, sized) = self.plans()?;
        self.finish_with(&plan, &sized)?;
        self.counts()
    }

    fn finish_with(&self, plan: &snap::sync::Plan, sized: &Plan) -> Result<(), Error> {
        let accounts = sized.accounts();
        let (account_bytes, small_bytes, spare) = {
            let mut state = held(&self.state)?;
            if state.finished || state.seals.len() as u64 != sized.shard_count() {
                return Err(Error::State);
            }
            let mut open = 0usize;
            while open < state.larges.len() {
                if !state.larges[open].closed {
                    return Err(Error::Large(open as u64));
                }
                open += 1;
            }
            let mut scratch = lock(&self.patch);
            let buffer = unsafe { scratch.as_mut_slice() };
            let mut index = 0usize;
            while index < state.larges.len() {
                let (key, base, bytes, room) = {
                    let large = &state.larges[index];
                    (large.start.account, large.segment.base, large.bytes, large.segment.room)
                };
                if !relocate(&self.pages, &accounts, &key, base, bytes, &mut buffer[0..PAGE_SIZE])? {
                    state.spare.push((base, 1u64 << room));
                }
                index += 1;
            }
            state.finished = true;
            (state.account_bytes, state.small_bytes, state.spare.clone())
        };
        self.settle()?;
        let code_len = {
            let mut codes = held(&self.codes)?;
            match codes.sink.take() {
                Some(sink) => sink.finish()?,
                None => return Err(Error::State),
            }
        };
        let parent = match self.chain_entry(CHAIN_HEADER, plan.first.number) {
            Ok((raw, _)) => match snap::header::decode(raw.as_slice()) {
                Ok(header) => header.parent_hash,
                Err(_) => [0u8; 32],
            },
            Err(_) => [0u8; 32],
        };
        let head = BlockInfo { number: plan.first.number, hash: plan.first.hash, parent_hash: parent };
        finalize(self.prefix.as_slice(), &self.pages, sized, &head, LSN, account_bytes, small_bytes, code_len, self.arena.end(), spare.as_slice())?;
        from_coil(Store::index_code(self.prefix.as_slice()))?;
        from_coil(io(sys::file::fsync(held(&self.chain)?.fd)))?;
        held(&self.log)?.append(REC_FINISHED, self.arena.end(), &[])
    }

    fn read_cells(&self, region: (u64, u64)) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0u8; region.1 as usize];
        if from_coil(read_full(self.cells_fd, bytes.as_mut_slice(), region.0))? != bytes.len() {
            return Err(Error::Manifest);
        }
        Ok(bytes)
    }

    pub fn plant(&self, store: &mut Store, roots: &mut RootState) -> Result<Planted, Error> {
        let (plan, _) = self.plans()?;
        let (mut seals, larges) = {
            let state = held(&self.state)?;
            if !state.finished {
                return Err(Error::State);
            }
            let mut larges: Vec<(LargeStart, Vec<(u64, u64)>, u64)> = Vec::new();
            let mut index = 0usize;
            while index < state.larges.len() {
                larges.push((state.larges[index].start, state.larges[index].cells.clone(), state.larges[index].entries));
                index += 1;
            }
            (state.seals.clone(), larges)
        };
        seals.sort_by(|left, right| left.shard.cmp(&right.shard));
        let mut out = Planted { cells: 0, tries: 0, skipped: 0, scanned: false };
        let mut top = from_root(roots.plant(plan.depth as usize))?;
        let mut index = 0usize;
        while index < seals.len() {
            let bytes = self.read_cells(seals[index].cells)?;
            let mut reader = Reader { bytes: bytes.as_slice(), at: 0 };
            while reader.at < bytes.len() {
                let kind = reader.u8().ok_or(Error::Manifest)?;
                if kind == CELLS_ACCOUNTS {
                    let count = reader.u32().ok_or(Error::Manifest)?;
                    let mut cell = 0u32;
                    while cell < count {
                        let planted = read_cell(&mut reader).ok_or(Error::Manifest)?;
                        if let Some(planting) = &mut top {
                            if !roots.plant_cell(planting, planted.prefix, &planted.node, planted.branch, planted.leaves) {
                                return Err(Error::Cells);
                            }
                            out.cells += 1;
                        }
                        cell += 1;
                    }
                } else if kind == CELLS_STORAGE {
                    let key = reader.key().ok_or(Error::Manifest)?;
                    let depth = reader.u8().ok_or(Error::Manifest)? as usize;
                    let count = reader.u32().ok_or(Error::Manifest)?;
                    let mut planting = from_root(roots.plant(depth))?;
                    let mut cell = 0u32;
                    while cell < count {
                        let planted = read_cell(&mut reader).ok_or(Error::Manifest)?;
                        if let Some(planting) = &mut planting {
                            if !roots.plant_cell(planting, planted.prefix, &planted.node, planted.branch, planted.leaves) {
                                return Err(Error::Cells);
                            }
                            out.cells += 1;
                        }
                        cell += 1;
                    }
                    match planting {
                        Some(planting) => {
                            let stored = from_coil(store.account_hashed(&key))?;
                            let root = from_root(roots.plant_storage(store, &key, planting))?;
                            match stored {
                                Some(value) => {
                                    if value.storage_root != root {
                                        return Err(Error::Root(root));
                                    }
                                }
                                None => return Err(Error::Cells),
                            }
                            out.tries += 1;
                        }
                        None => out.skipped += 1,
                    }
                } else {
                    return Err(Error::Manifest);
                }
            }
            index += 1;
        }
        index = 0;
        while index < larges.len() {
            let (start, regions, _) = &larges[index];
            index += 1;
            if from_coil(store.account_hashed(&start.account))?.is_none() {
                continue;
            }
            let mut planting = match from_root(roots.plant(start.depth as usize))? {
                Some(planting) => planting,
                None => {
                    out.skipped += 1;
                    continue;
                }
            };
            let mut part = 0usize;
            while part < regions.len() {
                let bytes = self.read_cells(regions[part])?;
                let mut reader = Reader { bytes: bytes.as_slice(), at: 0 };
                while reader.at < bytes.len() {
                    let planted = read_cell(&mut reader).ok_or(Error::Manifest)?;
                    if !roots.plant_cell(&mut planting, planted.prefix, &planted.node, planted.branch, planted.leaves) {
                        return Err(Error::Cells);
                    }
                    out.cells += 1;
                }
                part += 1;
            }
            from_root(roots.plant_storage(store, &start.account, planting))?;
            out.tries += 1;
        }
        match top {
            Some(planting) => {
                from_root(roots.plant_accounts(store, planting, plan.first.number))?;
            }
            None => {
                from_root(roots.build_accounts(store, plan.first.number))?;
                out.scanned = true;
            }
        }
        Ok(out)
    }

    pub fn replay(&self, store: &mut Store, roots: &mut RootState, head: &Pivot) -> Result<[u8; 32], Error> {
        let (plan, _) = self.plans()?;
        let mut changes = ChangeSet::new();
        let mut root = roots.root();
        let mut number = store.head().number + 1;
        if number <= plan.first.number {
            return Err(Error::Missing(number));
        }
        let (raw, _) = self.chain_entry(CHAIN_HEADER, number - 1)?;
        let (mut parent, mut expected) = match snap::header::decode(raw.as_slice()) {
            Ok(header) => (header.hash, header.state_root),
            Err(_) => return Err(Error::Missing(number - 1)),
        };
        if parent != store.head().hash {
            return Err(Error::Missing(number - 1));
        }
        while number <= head.number {
            let (raw, _) = self.chain_entry(CHAIN_HEADER, number)?;
            let header = match snap::header::decode(raw.as_slice()) {
                Ok(header) => header,
                Err(_) => return Err(Error::Missing(number)),
            };
            let (list, _) = self.chain_entry(CHAIN_LIST, number)?;
            if header.number != number || header.parent_hash != parent || header.list_hash != Some(bal::Bal::hash(list.as_slice())) {
                return Err(Error::Missing(number));
            }
            let parsed = match bal::Bal::parse(list.as_slice(), ANY_TRANSACTIONS, u64::MAX) {
                Ok(parsed) => parsed,
                Err(_) => return Err(Error::List(number)),
            };
            changes.clear();
            let mut failed: Option<coil::Error> = None;
            parsed.changes(
                |address| match store.account(address) {
                    Ok(value) => value,
                    Err(error) => {
                        failed = Some(error);
                        None
                    }
                },
                &mut Changed { changes: &mut changes },
            );
            if let Some(error) = failed {
                return Err(Error::Coil(error));
            }
            root = from_root(roots.apply(store, &mut changes, number))?;
            from_coil(store.commit(&BlockInfo { number, hash: header.hash, parent_hash: parent }, &mut changes))?;
            parent = header.hash;
            expected = header.state_root;
            number += 1;
        }
        if parent != head.hash {
            return Err(Error::Missing(head.number));
        }
        if expected != root {
            return Err(Error::Root(root));
        }
        Ok(root)
    }

    pub fn remove_working_files(&self) {
        let names = [b".sync".as_slice(), b".cells".as_slice(), b".chain".as_slice()];
        let mut index = 0usize;
        while index < names.len() {
            let name = path(self.prefix.as_slice(), names[index]);
            let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
            index += 1;
        }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        let _ = sys::file::close(self.pages.fd);
        let _ = sys::file::close(self.cells_fd);
        if let Ok(log) = self.log.lock() {
            let _ = sys::file::close(log.fd);
        }
        if let Ok(chain) = self.chain.lock() {
            let _ = sys::file::close(chain.fd);
        }
    }
}

fn from_root<T>(result: Result<T, rootd::Error>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => Err(Error::Roots(error)),
    }
}

fn read_runs(reader: &mut Reader, out: &mut Vec<Run>) -> Option<()> {
    let count = reader.u32()?;
    let mut index = 0u32;
    while index < count {
        let first = reader.u64()?;
        let slot = reader.u32()? as u64;
        let count = reader.u32()? as u64;
        out.push(Run { first, slot, count });
        index += 1;
    }
    Some(())
}

struct Work<'a> {
    importer: Importer<'a>,
    cells: Vec<u8>,
    before: Totals,
    low: u64,
    high: u64,
    slots: u64,
    wire: u64,
}

pub struct Hand<'a> {
    shared: &'a Shared,
    plan: Option<Plan>,
    idle: Vec<Importer<'a>>,
    shards: HashMap<u64, Work<'a>>,
    parts: HashMap<u64, Work<'a>>,
    window_pages: usize,
    chunk_pages: u64,
}

impl<'a> Hand<'a> {
    pub fn new(shared: &'a Shared, window_pages: usize, chunk_pages: u64) -> Hand<'a> {
        Hand { shared, plan: None, idle: Vec::new(), shards: HashMap::default(), parts: HashMap::default(), window_pages, chunk_pages }
    }

    fn work(&mut self) -> Result<Work<'a>, Error> {
        let importer = match self.idle.pop() {
            Some(importer) => importer,
            None => {
                let plan = match self.plan {
                    Some(plan) => plan,
                    None => {
                        let plan = self.shared.plans()?.1;
                        self.plan = Some(plan);
                        plan
                    }
                };
                Importer::new(&plan, &self.shared.arena, &self.shared.pages, LSN, self.window_pages, self.chunk_pages)?
            }
        };
        let before = importer.totals;
        Ok(Work { importer, cells: Vec::new(), before, low: u64::MAX, high: 0, slots: 0, wire: 0 })
    }

    pub fn apply(&mut self, lane: u64, order: Order) -> Result<(), Error> {
        match order {
            Order::Batch(batch) => self.batch(&batch),
            Order::Seal { shard, owed } => self.seal(shard, owed.as_slice()),
            Order::Part(part) => self.part(lane, &part),
            other => self.shared.main(other),
        }
    }

    fn shard(&mut self, shard: u64) -> Result<(), Error> {
        if !self.shards.contains_key(&shard) {
            let mut work = self.work()?;
            work.importer.begin_shard(shard)?;
            self.shards.insert(shard, work);
        }
        Ok(())
    }

    fn batch(&mut self, batch: &Batch) -> Result<(), Error> {
        self.shard(batch.shard)?;
        let shared = self.shared;
        let work = match self.shards.get_mut(&batch.shard) {
            Some(work) => work,
            None => return Err(Error::State),
        };
        if batch.pivot < work.low {
            work.low = batch.pivot;
        }
        if batch.pivot > work.high {
            work.high = batch.pivot;
        }
        let mut storage = 0usize;
        let mut large = 0usize;
        let mut index = 0usize;
        while index < batch.keys.len() {
            let key = &batch.keys[index];
            let value = account_value(&batch.accounts[index]);
            if large < batch.larges.len() && batch.larges[large].0 == index {
                let locator = shared.locator(batch.larges[large].1)?;
                work.importer.account_located(key, &value, &locator)?;
                large += 1;
                index += 1;
                continue;
            }
            if storage < batch.storages.len() && batch.storages[storage].account == index {
                let slots = &batch.storages[storage];
                work.importer.begin_storage(slots.slots.len() as u64)?;
                let mut slot = 0usize;
                while slot < slots.slots.len() {
                    let word = match slot_value(slots.slots.value(slot)) {
                        Some(word) => word,
                        None => return Err(Error::Value),
                    };
                    work.importer.slot(&slots.slots.keys[slot], &word)?;
                    slot += 1;
                }
                if slots.depth > 0 {
                    work.cells.push(CELLS_STORAGE);
                    work.cells.extend_from_slice(key.as_slice());
                    work.cells.push(slots.depth);
                    push_u32(&mut work.cells, slots.cells.len() as u32);
                    push_cells(&mut work.cells, slots.cells.as_slice());
                }
                storage += 1;
            }
            work.importer.account(key, &value)?;
            index += 1;
        }
        if storage != batch.storages.len() || large != batch.larges.len() {
            return Err(Error::Order);
        }
        if batch.cells.len() > 0 {
            work.cells.push(CELLS_ACCOUNTS);
            push_u32(&mut work.cells, batch.cells.len() as u32);
            push_cells(&mut work.cells, batch.cells.as_slice());
        }
        Ok(())
    }

    fn seal(&mut self, shard: u64, owed: &[[u8; 32]]) -> Result<(), Error> {
        self.shard(shard)?;
        let mut work = match self.shards.remove(&shard) {
            Some(work) => work,
            None => return Err(Error::State),
        };
        work.importer.finish_shard()?;
        let after = work.importer.totals;
        let mut delta = Totals::new();
        delta.accounts = after.accounts - work.before.accounts;
        delta.slots = after.slots - work.before.slots;
        delta.account_bytes = after.account_bytes - work.before.account_bytes;
        delta.small_bytes = after.small_bytes - work.before.small_bytes;
        let pages = after.written_pages - work.before.written_pages;
        if work.low > work.high {
            work.low = work.high;
        }
        self.shared.sealed(shard, owed, work.cells.as_slice(), &delta, pages, work.low, work.high)?;
        self.idle.push(work.importer);
        Ok(())
    }

    fn part(&mut self, lane: u64, part: &PartSlots) -> Result<(), Error> {
        if lane != LANE_PARTS + part.large * 256 + part.part as u64 {
            return Err(Error::State);
        }
        if !self.parts.contains_key(&lane) {
            let (extent, first, end) = self.shared.part_range(part.large, part.part)?;
            let mut work = self.work()?;
            work.importer.begin_part(&extent, first, end)?;
            self.parts.insert(lane, work);
        }
        let work = match self.parts.get_mut(&lane) {
            Some(work) => work,
            None => return Err(Error::State),
        };
        let mut slot = 0usize;
        while slot < part.slots.len() {
            let body = part.slots.value(slot);
            let word = match slot_value(body) {
                Some(word) => word,
                None => return Err(Error::Value),
            };
            work.importer.slot(&part.slots.keys[slot], &word)?;
            work.wire += 32 + body.len() as u64;
            slot += 1;
        }
        work.slots += part.slots.len() as u64;
        push_cells(&mut work.cells, part.cells.as_slice());
        if !part.last {
            return Ok(());
        }
        let mut work = match self.parts.remove(&lane) {
            Some(work) => work,
            None => return Err(Error::State),
        };
        let (entries, bytes) = work.importer.finish_part()?;
        self.shared.part_done(part, entries, bytes, work.slots, work.wire, work.cells.as_slice())?;
        self.idle.push(work.importer);
        Ok(())
    }

    pub fn close(mut self) -> Result<(), Error> {
        if self.shards.len() > 0 || self.parts.len() > 0 {
            return Err(Error::State);
        }
        let mut spare: Vec<(u64, u64)> = Vec::new();
        while let Some(mut importer) = self.idle.pop() {
            spare.extend_from_slice(importer.close()?.as_slice());
        }
        let mut state = held(&self.shared.state)?;
        state.spare.extend_from_slice(spare.as_slice());
        Ok(())
    }
}
