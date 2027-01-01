use crate::arena::{Arena, Pages, Run};
use crate::finish::{CodeLog, Pagefile, finalize, open_pages};
use crate::importer::{Importer, Totals};
use crate::plan::{Plan, SLOT_MEAN_BYTES};
use crate::{Error, from_coil};
use coil::codec::{ACCOUNT_MAX, LOCATOR_EXTENT, Locator, checksum, compare, decode_account, encode_account, push_u32, push_u64};
use coil::io::{io, locked, path, read_full, write_all};
use coil::page;
use coil::page::KIND_SLOT;
use coil::segment::{self, Segment};
use coil::store::{ideal_size, room_for};
use coil::{AccountValue, BlockInfo, ChangeSet, Leaves, PAGE_SIZE, Store};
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
const REC_FINISHED: u8 = 5;
const REC_RUNS: u8 = 6;
const CELLS_ACCOUNTS: u8 = 1;
const CELLS_STORAGE: u8 = 2;
const CHAIN_HEADER: u8 = 1;
const CHAIN_LIST: u8 = 2;
const CHAIN_HEAD: usize = 45;
const LSN: u64 = 1;
const ANY_TRANSACTIONS: usize = 1 << 20;

#[derive(Clone, Copy, Default)]
struct Region {
    at: u64,
    len: u64,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(len)?;
        let out = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }

    fn u32(&mut self) -> Option<u32> {
        let arr = *self.take(4)?.first_chunk::<4>()?;
        Some(u32::from_le_bytes(arr))
    }

    fn u64(&mut self) -> Option<u64> {
        let arr = *self.take(8)?.first_chunk::<8>()?;
        Some(u64::from_le_bytes(arr))
    }

    fn key(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.first_chunk::<32>().copied()
    }

    fn keys(&mut self) -> Option<Vec<[u8; 32]>> {
        let count = self.u32()?;
        (0..count).map(|_| self.key()).collect()
    }

    fn region(&mut self) -> Option<Region> {
        let region = Region { at: self.u64()?, len: self.u64()? };
        region.at.checked_add(region.len).map(|_| region)
    }
}

fn push_keys(out: &mut Vec<u8>, keys: &[[u8; 32]]) {
    push_u32(out, keys.len() as u32);
    for key in keys.iter() {
        out.extend_from_slice(key.as_slice());
    }
}

fn push_region(out: &mut Vec<u8>, region: Region) {
    push_u64(out, region.at);
    push_u64(out, region.len);
}

fn push_cells(out: &mut Vec<u8>, cells: &[Cell]) -> Result<(), Error> {
    push_u32(out, cells.len() as u32);
    for cell in cells.iter() {
        push_u64(out, cell.prefix);
        out.push(cell.branch as u8);
        let hash = cell.node.as_hash();
        let node = hash.as_ref().map_or(cell.node.inline_node(), |hash| hash.as_slice());
        let mut bytes = [0u8; 32];
        bytes.get_mut(0..node.len()).ok_or(Error::State)?.copy_from_slice(node);
        out.push(node.len() as u8);
        out.extend_from_slice(bytes.as_slice());
        push_u32(out, cell.leaves);
    }
    Ok(())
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
    let node = if len == 32 { NodeRef::hash(&bytes) } else { NodeRef::of_node(bytes.get(0..len)?) };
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

fn next_log_record<'a>(bytes: &'a [u8], at: usize) -> Option<(&'a [u8], usize)> {
    let mut head = Reader { bytes, at };
    let len = head.u32()? as usize;
    let expected_sum = head.u64()?;
    if len < 9 {
        return None;
    }
    let inner = head.take(len)?;
    if expected_sum != checksum(inner) {
        return None;
    }
    Some((inner, head.at))
}

fn read_whole(fd: i32) -> Result<Vec<u8>, Error> {
    let mut out: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 1 << 20];
    loop {
        let got = from_coil(read_full(fd, chunk.as_mut_slice(), out.len() as u64))?;
        let slice = chunk.get(0..got).ok_or(Error::Manifest)?;
        out.extend_from_slice(slice);
        if got < chunk.len() {
            return Ok(out);
        }
    }
}

fn account_value(account: &snap::Account) -> AccountValue {
    AccountValue { nonce: account.nonce, balance: U256::from_be_bytes(&account.balance), code_hash: account.code_hash, storage_root: account.storage_root }
}

fn part_start(part: u64, bits: u8) -> [u8; 32] {
    if bits == 0 || bits > 64 {
        return [0u8; 32];
    }
    let [b0, b1, b2, b3, b4, b5, b6, b7] = (part << (64 - bits as u32)).to_be_bytes();
    [b0, b1, b2, b3, b4, b5, b6, b7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

struct Log {
    fd: i32,
    len: u64,
}

impl Log {
    fn append(&mut self, record: &Record, arena_end: u64) -> Result<(), Error> {
        self.write(record, arena_end)?;
        from_coil(io(sys::file::fsync(self.fd)))
    }

    fn write(&mut self, record: &Record, arena_end: u64) -> Result<(), Error> {
        let inner = record.encode(arena_end);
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
    entries: HashMap<(u8, u64), Entry>,
}

struct LargeState {
    start: LargeStart,
    segment: Segment,
    parts: Vec<Option<Region>>,
    bytes: u64,
}

#[derive(Default)]
struct State {
    plan: Option<(snap::sync::Plan, Plan)>,
    seals: HashMap<u64, Region>,
    larges: Vec<LargeState>,
    account_bytes: u64,
    small_bytes: u64,
    code_len: u64,
    spare: Vec<(u64, u64)>,
    reached: u64,
    finished: bool,
}

impl State {
    fn take(&mut self, record: &Record) -> Option<()> {
        match *record {
            Record::Plan { plan, sized } => {
                if self.plan.replace((plan, sized)).is_some() {
                    return None;
                }
            }
            Record::Seal { shard, pivot, account_bytes, small_bytes, code_len, cells, .. } => {
                if self.seals.insert(shard, cells).is_some() {
                    return None;
                }
                self.reached = self.reached.max(pivot);
                self.account_bytes += account_bytes;
                self.small_bytes += small_bytes;
                self.code_len = code_len;
            }
            Record::Large { start, segment } => {
                if start.id != self.larges.len() as u64 || start.part_bits > 8 {
                    return None;
                }
                self.larges.push(LargeState { start, segment, parts: vec![None; 1usize << start.part_bits], bytes: 0 });
            }
            Record::Part { large, part, pivot, bytes, cells } => {
                let large = self.larges.get_mut(usize::try_from(large).ok()?)?;
                if large.parts.get_mut(part as usize)?.replace(cells).is_some() {
                    return None;
                }
                large.bytes += bytes;
                self.reached = self.reached.max(pivot);
            }
            Record::Runs(_) => {}
            Record::Finished => self.finished = true,
        }
        Some(())
    }

    fn regions(&self) -> impl Iterator<Item = &Region> {
        self.seals.values().chain(self.larges.iter().flat_map(|large| large.parts.iter().flatten()))
    }
}

enum Record {
    Plan { plan: snap::sync::Plan, sized: Plan },
    Seal { shard: u64, pivot: u64, account_bytes: u64, small_bytes: u64, code_len: u64, cells: Region, owed: Vec<[u8; 32]>, stored: Vec<[u8; 32]> },
    Large { start: LargeStart, segment: Segment },
    Part { large: u64, part: u32, pivot: u64, bytes: u64, cells: Region },
    Runs(Vec<Run>),
    Finished,
}

impl Record {
    fn kind(&self) -> u8 {
        match self {
            Record::Plan { .. } => REC_PLAN,
            Record::Seal { .. } => REC_SEAL,
            Record::Large { .. } => REC_LARGE,
            Record::Part { .. } => REC_PART,
            Record::Runs(_) => REC_RUNS,
            Record::Finished => REC_FINISHED,
        }
    }

    fn encode(&self, arena_end: u64) -> Vec<u8> {
        let mut out = vec![self.kind()];
        push_u64(&mut out, arena_end);
        match self {
            Record::Plan { plan, sized } => {
                push_u64(&mut out, plan.first.number);
                out.extend_from_slice(plan.first.hash.as_slice());
                push_u64(&mut out, plan.accounts);
                out.extend_from_slice(&[plan.depth, plan.shard_bits, sized.account_size, sized.small_size]);
            }
            Record::Seal { shard, pivot, account_bytes, small_bytes, code_len, cells, owed, stored } => {
                for number in [shard, pivot, account_bytes, small_bytes, code_len] {
                    push_u64(&mut out, *number);
                }
                push_region(&mut out, *cells);
                push_keys(&mut out, owed);
                push_keys(&mut out, stored);
            }
            Record::Large { start, segment } => {
                push_u64(&mut out, start.id);
                out.extend_from_slice(start.account.as_slice());
                push_u64(&mut out, start.slots);
                out.extend_from_slice(&[start.depth, start.part_bits]);
                push_u64(&mut out, segment.base);
                out.extend_from_slice(&[segment.size, segment.room]);
            }
            Record::Part { large, part, pivot, bytes, cells } => {
                push_u64(&mut out, *large);
                push_u32(&mut out, *part);
                push_u64(&mut out, *pivot);
                push_u64(&mut out, *bytes);
                push_region(&mut out, *cells);
            }
            Record::Runs(runs) => {
                push_u32(&mut out, runs.len() as u32);
                for run in runs.iter() {
                    push_u64(&mut out, run.first);
                    push_u32(&mut out, run.slot as u32);
                    push_u32(&mut out, run.count as u32);
                }
            }
            Record::Finished => {}
        }
        out
    }

    fn decode(kind: u8, reader: &mut Reader) -> Option<Record> {
        Some(match kind {
            REC_PLAN => {
                let first = Pivot { number: reader.u64()?, hash: reader.key()? };
                let plan = snap::sync::Plan { first, accounts: reader.u64()?, depth: reader.u8()?, shard_bits: reader.u8()? };
                Record::Plan { plan, sized: Plan::new(reader.u8()?, reader.u8()?, plan.shard_bits)? }
            }
            REC_SEAL => Record::Seal {
                shard: reader.u64()?,
                pivot: reader.u64()?,
                account_bytes: reader.u64()?,
                small_bytes: reader.u64()?,
                code_len: reader.u64()?,
                cells: reader.region()?,
                owed: reader.keys()?,
                stored: reader.keys()?,
            },
            REC_LARGE => {
                let start = LargeStart { id: reader.u64()?, account: reader.key()?, slots: reader.u64()?, depth: reader.u8()?, part_bits: reader.u8()? };
                Record::Large { start, segment: Segment::within(reader.u64()?, reader.u8()?, reader.u8()?, KIND_SLOT) }
            }
            REC_PART => Record::Part { large: reader.u64()?, part: reader.u32()?, pivot: reader.u64()?, bytes: reader.u64()?, cells: reader.region()? },
            REC_RUNS => {
                let count = reader.u32()?;
                Record::Runs((0..count).map(|_| Some(Run { first: reader.u64()?, slot: reader.u32()? as u64, count: reader.u32()? as u64 })).collect::<Option<Vec<Run>>>()?)
            }
            REC_FINISHED => Record::Finished,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Planted {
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
    lock.lock().map_err(|_| Error::State)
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
    let suffix = key.get(segment::skip(size)..32).ok_or(Error::State)?;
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
    let Some((id, index)) = find_account(pages, accounts, key, buffer)? else { return Ok(false) };
    let (value, mut locator) = decode_account(page::value_at(buffer, index)).ok_or(Error::State)?;
    if locator.kind != LOCATOR_EXTENT || locator.base != base {
        return Ok(false);
    }
    locator.bytes = bytes;
    let mut encoded = [0u8; ACCOUNT_MAX];
    let len = encode_account(&value, &locator, &mut encoded);
    let slice = encoded.get(0..len).ok_or(Error::State)?;
    if !page::replace(buffer, index, slice) {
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
        for suffix in [b".meta".as_slice(), b".cidx".as_slice()] {
            let name = path(prefix, suffix);
            let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
        }
        let mut pages = open_pages(prefix, Pagefile::Fresh)?;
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
            chain: Mutex::new(Chain { fd: chain, len: 0, entries: HashMap::default() }),
            state: Mutex::new(State::default()),
        })
    }

    pub fn open(prefix: &[u8]) -> Result<Option<(Shared, Resume)>, Error> {
        let log = match open_file(prefix, b".sync".as_slice(), false)? {
            Some(fd) => fd,
            None => return Ok(None),
        };
        let bytes = read_whole(log)?;
        let mut state = State::default();
        let mut arena_end = 0u64;
        let mut runs: Vec<Run> = Vec::new();
        let (mut owed, mut stored) = (Vec::new(), Vec::new());
        let mut at = 0usize;
        while let Some((inner, next_at)) = next_log_record(bytes.as_slice(), at) {
            let mut reader = Reader { bytes: inner, at: 0 };
            let kind = reader.u8().ok_or(Error::Manifest)?;
            arena_end = arena_end.max(reader.u64().ok_or(Error::Manifest)?);
            let record = Record::decode(kind, &mut reader).ok_or(Error::Manifest)?;
            state.take(&record).ok_or(Error::Manifest)?;
            match record {
                Record::Runs(found) => runs.extend(found),
                Record::Seal { owed: more, stored: kept, .. } => {
                    owed.extend(more);
                    stored.extend(kept);
                }
                _ => {}
            }
            at = next_at;
        }
        let Some((plan, sized)) = state.plan else {
            let _ = sys::file::close(log);
            return Ok(None);
        };
        drop(bytes);
        from_coil(io(sys::file::ftruncate(log, at as u64)))?;
        let mut pages = open_pages(prefix, Pagefile::Kept)?;
        pages.keep_runs();
        for run in runs.iter() {
            pages.lay(run)?;
        }
        let sink = if state.finished { None } else { Some(CodeLog::open(prefix, state.code_len)?) };
        let cells = open_file(prefix, b".cells".as_slice(), false)?.ok_or(Error::Manifest)?;
        let chain = open_file(prefix, b".chain".as_slice(), !state.finished)?.ok_or(Error::Manifest)?;
        let mut links = Chain { fd: chain, len: 0, entries: HashMap::default() };
        let bytes = read_whole(chain)?;
        let mut reader = Reader { bytes: bytes.as_slice(), at: 0 };
        while let Some((kind, number, entry)) = next_link(&mut reader) {
            if kind != CHAIN_HEADER && kind != CHAIN_LIST {
                return Err(Error::Manifest);
            }
            links.entries.insert((kind, number), entry);
            links.len = reader.at as u64;
        }
        stored.sort();
        owed.sort();
        owed.dedup();
        owed.retain(|key| stored.binary_search(key).is_err());
        let sealed: Vec<u64> = state.seals.keys().copied().collect();
        let larges = state.larges.iter().map(|large| LargeResume { start: large.start, done: large.parts.iter().map(Option::is_some).collect() }).collect();
        let resume = Resume { plan, sealed, owed, codes: stored, larges, reached: state.reached };
        let cells_len = state.regions().map(|region| region.at + region.len).fold(0, u64::max);
        let shared = Shared {
            prefix: prefix.to_vec(),
            pages,
            patch: Mutex::new(page_scratch()?),
            arena: Arena::new(arena_end.max(sized.dynamic_base())),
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

    fn record(&self, record: &Record) -> Result<(), Error> {
        held(&self.state)?.take(record).ok_or(Error::State)?;
        held(&self.log)?.append(record, self.arena.end())
    }

    fn plans(&self) -> Result<(snap::sync::Plan, Plan), Error> {
        held(&self.state)?.plan.ok_or(Error::State)
    }

    pub fn finished(&self) -> Result<bool, Error> {
        Ok(held(&self.state)?.finished)
    }

    pub fn newest_header(&self) -> Result<Option<Pivot>, Error> {
        let chain = held(&self.chain)?;
        let headers = chain.entries.iter().filter(|((kind, _), _)| *kind == CHAIN_HEADER);
        Ok(headers.map(|((_, number), entry)| Pivot { number: *number, hash: entry.hash }).max_by_key(|pivot| pivot.number))
    }

    pub fn first(&self) -> Result<Pivot, Error> {
        Ok(self.plans()?.0.first)
    }

    fn settle(&self) -> Result<(), Error> {
        self.settle_by(|fd| from_coil(io(sys::file::fsync(fd))))
    }

    pub(crate) fn settle_by(&self, sync: impl FnOnce(i32) -> Result<(), Error>) -> Result<(), Error> {
        let _alone = held(&self.settling)?;
        let runs = self.pages.take_runs();
        sync(self.pages.fd)?;
        if runs.is_empty() {
            return Ok(());
        }
        held(&self.log)?.write(&Record::Runs(runs), self.arena.end())
    }

    pub fn locator_of(&self, key: &[u8; 32]) -> Result<Option<Locator>, Error> {
        let (_, sized) = self.plans()?;
        let mut scratch = locked(self.patch.lock());
        let buffer = unsafe { scratch.as_mut_slice() };
        let page_buf = buffer.get_mut(0..PAGE_SIZE).ok_or(Error::State)?;
        let Some((_, index)) = find_account(&self.pages, &sized.accounts(), key, page_buf)? else { return Ok(None) };
        let (_, locator) = decode_account(page::value_at(page_buf, index)).ok_or(Error::State)?;
        Ok(Some(locator))
    }

    fn put_cells(&self, cells: &[u8]) -> Result<Region, Error> {
        if cells.is_empty() {
            return Ok(Region::default());
        }
        let len = cells.len() as u64;
        let at = self.cells_len.fetch_add(len, Ordering::SeqCst);
        from_coil(write_all(self.cells_fd, cells, at))?;
        from_coil(io(sys::file::fsync(self.cells_fd)))?;
        Ok(Region { at, len })
    }

    pub fn main(&self, order: Order) -> Result<(), Error> {
        match order {
            Order::Plan(plan) => self.planned(&plan),
            Order::Large(start) => self.large(&start),
            Order::Code { hash, code } => self.code(&hash, code.as_slice()),
            Order::Header { number, hash, raw } => self.chained(CHAIN_HEADER, number, &hash, raw.as_slice()),
            Order::List { number, hash, raw } => self.chained(CHAIN_LIST, number, &hash, raw.as_slice()),
            _ => Err(Error::State),
        }
    }

    fn planned(&self, plan: &snap::sync::Plan) -> Result<(), Error> {
        let sized = Plan::for_accounts(plan.accounts, plan.shard_bits);
        let sized = Plan::new(sized.account_size, sized.small_size, sized.shard_bits).ok_or(Error::Plan)?;
        self.record(&Record::Plan { plan: *plan, sized })?;
        self.arena.start(sized.dynamic_base());
        Ok(())
    }

    fn large(&self, start: &LargeStart) -> Result<(), Error> {
        let size = large_size(start);
        if start.part_bits > 8 || segment::depth(size) < start.part_bits as u32 {
            return Err(Error::Plan);
        }
        let room = room_for(size, 1);
        let segment = Segment::within(self.arena.grant(1u64 << room), size, room, KIND_SLOT);
        self.record(&Record::Large { start: *start, segment })
    }

    fn code(&self, hash: &[u8; 32], code: &[u8]) -> Result<(), Error> {
        let mut codes = held(&self.codes)?;
        codes.sink.as_mut().ok_or(Error::State)?.put(hash, code)?;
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
        chain.entries.insert((kind, number), entry);
        Ok(())
    }

    fn chain_entry(&self, kind: u8, number: u64) -> Result<(Vec<u8>, [u8; 32]), Error> {
        let chain = held(&self.chain)?;
        let entry = *chain.entries.get(&(kind, number)).ok_or(Error::Missing(number))?;
        let mut raw = vec![0u8; entry.len as usize];
        if from_coil(read_full(chain.fd, raw.as_mut_slice(), entry.at))? != raw.len() {
            return Err(Error::Missing(number));
        }
        Ok((raw, entry.hash))
    }

    fn locator(&self, large: u64) -> Result<Locator, Error> {
        let state = held(&self.state)?;
        let large = state.larges.get(large as usize).ok_or(Error::State)?;
        Ok(Locator::extent(&large.segment, large.start.slots.saturating_mul(SLOT_MEAN_BYTES)))
    }

    fn part_range(&self, large: u64, part: u32) -> Result<(Segment, u64, u64), Error> {
        let state = held(&self.state)?;
        let large = state.larges.get(large as usize).ok_or(Error::State)?;
        let Some(None) = large.parts.get(part as usize) else { return Err(Error::State) };
        let (size, bits, part) = (large.segment.size, large.start.part_bits, part as u64);
        let first = segment::bucket_of(size, &part_start(part, bits));
        let end = if part + 1 == large.parts.len() as u64 { large.segment.buckets() } else { segment::bucket_of(size, &part_start(part + 1, bits)) };
        Ok((large.segment, first, end))
    }

    fn part_done(&self, part: &PartSlots, bytes: u64, cells: &[u8]) -> Result<(), Error> {
        let cells = self.put_cells(cells)?;
        self.settle()?;
        self.record(&Record::Part { large: part.large, part: part.part, pivot: part.pivot, bytes, cells })
    }

    fn sealed(&self, shard: u64, owed: &[[u8; 32]], work: &Work) -> Result<(), Error> {
        let cells = self.put_cells(work.cells.as_slice())?;
        self.settle()?;
        let (code_len, stored) = {
            let mut codes = held(&self.codes)?;
            (codes.sink.as_mut().ok_or(Error::State)?.sync()?, std::mem::take(&mut codes.fresh))
        };
        let totals = &work.importer.totals;
        let (account_bytes, small_bytes) = (totals.account_bytes - work.before.account_bytes, totals.small_bytes - work.before.small_bytes);
        self.record(&Record::Seal { shard, pivot: work.pivot, account_bytes, small_bytes, code_len, cells, owed: owed.to_vec(), stored })
    }

    pub fn finish(&self) -> Result<(), Error> {
        let (plan, sized) = self.plans()?;
        let accounts = sized.accounts();
        let (account_bytes, small_bytes, spare) = {
            let mut state = held(&self.state)?;
            if state.finished || state.seals.len() as u64 != sized.shard_count() {
                return Err(Error::State);
            }
            for (open, large) in state.larges.iter().enumerate() {
                if large.parts.iter().any(Option::is_none) {
                    return Err(Error::Large(open as u64));
                }
            }
            let mut scratch = locked(self.patch.lock());
            let buffer = unsafe { scratch.as_mut_slice() };
            let page_buf = buffer.get_mut(0..PAGE_SIZE).ok_or(Error::State)?;
            let mut spare = state.spare.clone();
            for large in state.larges.iter() {
                if !relocate(&self.pages, &accounts, &large.start.account, large.segment.base, large.bytes, page_buf)? {
                    spare.push((large.segment.base, 1u64 << large.segment.room));
                }
            }
            state.finished = true;
            (state.account_bytes, state.small_bytes, spare)
        };
        self.settle()?;
        let code_len = held(&self.codes)?.sink.take().ok_or(Error::State)?.finish()?;
        let parent = match self.chain_entry(CHAIN_HEADER, plan.first.number) {
            Ok((raw, _)) => match snap::header::decode(raw.as_slice()) {
                Ok(header) => header.parent_hash,
                Err(_) => [0u8; 32],
            },
            Err(_) => [0u8; 32],
        };
        let head = BlockInfo { number: plan.first.number, hash: plan.first.hash, parent_hash: parent };
        finalize(self.prefix.as_slice(), &self.pages, &sized, &head, LSN, account_bytes, small_bytes, code_len, self.arena.end(), spare.as_slice())?;
        from_coil(Store::index_code(self.prefix.as_slice()))?;
        from_coil(io(sys::file::fsync(held(&self.chain)?.fd)))?;
        held(&self.log)?.append(&Record::Finished, self.arena.end())
    }

    fn read_cells(&self, region: Region) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0u8; region.len as usize];
        if from_coil(read_full(self.cells_fd, bytes.as_mut_slice(), region.at))? != bytes.len() {
            return Err(Error::Manifest);
        }
        Ok(bytes)
    }

    pub fn plant(&self, store: &mut Store, roots: &mut RootState) -> Result<Planted, Error> {
        let (plan, _) = self.plans()?;
        let state = held(&self.state)?;
        if !state.finished {
            return Err(Error::State);
        }
        let mut seals: Vec<(u64, Region)> = state.seals.iter().map(|(shard, cells)| (*shard, *cells)).collect();
        seals.sort_by_key(|(shard, _)| *shard);
        let mut out = Planted { tries: 0, skipped: 0, scanned: false };
        let mut top = from_root(roots.plant(plan.depth as usize))?;
        for (_, region) in seals {
            let bytes = self.read_cells(region)?;
            let mut reader = Reader { bytes: bytes.as_slice(), at: 0 };
            while reader.at < bytes.len() {
                match reader.u8().ok_or(Error::Manifest)? {
                    CELLS_ACCOUNTS => plant_cells(roots, &mut top, &mut reader)?,
                    CELLS_STORAGE => {
                        let key = reader.key().ok_or(Error::Manifest)?;
                        let depth = reader.u8().ok_or(Error::Manifest)? as usize;
                        let mut planting = from_root(roots.plant(depth))?;
                        plant_cells(roots, &mut planting, &mut reader)?;
                        let Some(planting) = planting else {
                            out.skipped += 1;
                            continue;
                        };
                        let stored = from_coil(store.account_hashed(&key))?.ok_or(Error::Cells)?;
                        let root = from_root(roots.plant_storage(store, &key, planting))?;
                        if stored.storage_root != root {
                            return Err(Error::Root(root));
                        }
                        out.tries += 1;
                    }
                    _ => return Err(Error::Manifest),
                }
            }
        }
        for large in state.larges.iter() {
            if from_coil(store.account_hashed(&large.start.account))?.is_none() {
                continue;
            }
            let mut planting = from_root(roots.plant(large.start.depth as usize))?;
            if planting.is_none() {
                out.skipped += 1;
                continue;
            }
            for region in large.parts.iter().flatten() {
                let bytes = self.read_cells(*region)?;
                let mut reader = Reader { bytes: bytes.as_slice(), at: 0 };
                while reader.at < bytes.len() {
                    plant_cells(roots, &mut planting, &mut reader)?;
                }
            }
            if let Some(planting) = planting {
                from_root(roots.plant_storage(store, &large.start.account, planting))?;
                out.tries += 1;
            }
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
        for suffix in [b".sync".as_slice(), b".cells".as_slice(), b".chain".as_slice()] {
            let name = path(self.prefix.as_slice(), suffix);
            let _ = sys::file::unlinkat(AT_FDCWD, name.as_slice(), 0);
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
    result.map_err(Error::Roots)
}

fn next_link(reader: &mut Reader) -> Option<(u8, u64, Entry)> {
    let (kind, number, hash, len) = (reader.u8()?, reader.u64()?, reader.key()?, reader.u32()?);
    let at = reader.at as u64;
    reader.take(len as usize)?;
    Some((kind, number, Entry { at, len, hash }))
}

fn plant_cells(roots: &mut RootState, planting: &mut Option<Planting>, reader: &mut Reader) -> Result<(), Error> {
    for _ in 0..reader.u32().ok_or(Error::Manifest)? {
        let cell = read_cell(reader).ok_or(Error::Manifest)?;
        if let Some(planting) = planting {
            if !roots.plant_cell(planting, cell.prefix, &cell.node, cell.branch, cell.leaves) {
                return Err(Error::Cells);
            }
        }
    }
    Ok(())
}

struct Work<'a> {
    importer: Importer<'a>,
    cells: Vec<u8>,
    before: Totals,
    pivot: u64,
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
        Ok(Work { importer, cells: Vec::new(), before, pivot: 0 })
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
        let work = self.shards.get_mut(&batch.shard).ok_or(Error::State)?;
        work.pivot = work.pivot.max(batch.pivot);
        if batch.keys.len() != batch.accounts.len() {
            return Err(Error::Order);
        }
        let mut storage = 0usize;
        let mut large = 0usize;
        for (index, (key, account)) in batch.keys.iter().zip(batch.accounts.iter()).enumerate() {
            let value = account_value(account);
            if let Some(&(at, large_id)) = batch.larges.get(large) {
                if at == index {
                    let locator = shared.locator(large_id)?;
                    work.importer.account_located(key, &value, &locator)?;
                    large += 1;
                    continue;
                }
            }
            if let Some(slots) = batch.storages.get(storage) {
                if slots.account == index {
                    if slots.slots.len() != slots.slots.keys.len() {
                        return Err(Error::Value);
                    }
                    work.importer.begin_storage(slots.slots.len() as u64)?;
                    for (slot, slot_key) in slots.slots.keys.iter().enumerate() {
                        let word = slot_value(slots.slots.value(slot)).ok_or(Error::Value)?;
                        work.importer.slot(slot_key, &word)?;
                    }
                    if slots.depth > 0 {
                        work.cells.push(CELLS_STORAGE);
                        work.cells.extend_from_slice(key.as_slice());
                        work.cells.push(slots.depth);
                        push_cells(&mut work.cells, slots.cells.as_slice())?;
                    }
                    storage += 1;
                }
            }
            work.importer.account(key, &value)?;
        }
        if storage != batch.storages.len() || large != batch.larges.len() {
            return Err(Error::Order);
        }
        if batch.cells.len() > 0 {
            work.cells.push(CELLS_ACCOUNTS);
            push_cells(&mut work.cells, batch.cells.as_slice())?;
        }
        Ok(())
    }

    fn seal(&mut self, shard: u64, owed: &[[u8; 32]]) -> Result<(), Error> {
        self.shard(shard)?;
        let mut work = self.shards.remove(&shard).ok_or(Error::State)?;
        work.importer.finish_shard()?;
        self.shared.sealed(shard, owed, &work)?;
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
        let work = self.parts.get_mut(&lane).ok_or(Error::State)?;
        if part.slots.len() != part.slots.keys.len() {
            return Err(Error::Value);
        }
        for (slot, slot_key) in part.slots.keys.iter().enumerate() {
            let word = slot_value(part.slots.value(slot)).ok_or(Error::Value)?;
            work.importer.slot(slot_key, &word)?;
        }
        push_cells(&mut work.cells, part.cells.as_slice())?;
        if !part.last {
            return Ok(());
        }
        let mut work = self.parts.remove(&lane).ok_or(Error::State)?;
        let bytes = work.importer.finish_part()?;
        self.shared.part_done(part, bytes, work.cells.as_slice())?;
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
