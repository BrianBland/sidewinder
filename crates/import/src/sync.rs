use crate::arena::{Arena, Pages, Run};
use crate::finish::{CodeLog, Pagefile, finalize, open_pages};
use crate::importer::Importer;
use crate::writer::{Range, Sizes};
use crate::{Error, from_coil};
use coil::codec::{Home, checksum, push_u32, push_u64};
use coil::io::{io, path, read_full, write_all};
use coil::map::Live;
use coil::roster::{Group, push_group, read_group};
use coil::store::FILTER_PAGES;
use coil::{AccountValue, BlockInfo, ChangeSet, Leaves, Store};
use keyed::HashMap;
use rootd::{Planting, RootState};
use snap::range::Cell;
use snap::sync::{Batch, LANE_PARTS, LargeResume, LargeStart, Order, PartSlots, Pivot, Resume};
use snap::work::slot_value;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_RDWR, O_TRUNC};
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
const GROUP_PAGES: usize = 48;
const MOST_SHARD_BITS: u8 = 32;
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

    fn written(&mut self) -> Option<Written> {
        Some(Written { cells: self.region()?, groups: self.region()? })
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

fn push_written(out: &mut Vec<u8>, written: &Written) {
    push_region(out, written.cells);
    push_region(out, written.groups);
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

fn push_groups(out: &mut Vec<u8>, groups: &[(u32, Group)], live: &Live) -> Option<()> {
    for (storage, group) in groups {
        push_group(out, *storage, group)?;
        out.extend(group.pages().map(|page| live.units(page as u64)));
    }
    Some(())
}

fn read_groups(mut bytes: &[u8], live: &Live, groups: &mut Vec<(u32, Group)>) -> Option<()> {
    while !bytes.is_empty() {
        let (storage, group, rest) = read_group(bytes)?;
        let group = group?;
        let (fills, rest) = rest.split_at_checked(group.pages().count())?;
        group.pages().zip(fills).for_each(|(page, units)| live.set_fill(page as u64, *units));
        groups.push((storage, group));
        bytes = rest;
    }
    Some(())
}

struct Log {
    fd: i32,
    len: u64,
}

impl Log {
    fn append(&mut self, record: &Record, ends: (u64, u32)) -> Result<(), Error> {
        self.write(record, ends)?;
        from_coil(io(sys::file::fsync(self.fd)))
    }

    fn write(&mut self, record: &Record, ends: (u64, u32)) -> Result<(), Error> {
        let inner = record.encode(ends);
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

#[derive(Clone, Copy)]
struct Written {
    cells: Region,
    groups: Region,
}

impl Written {
    fn end(&self) -> u64 {
        (self.cells.at + self.cells.len).max(self.groups.at + self.groups.len)
    }
}

struct LargeState {
    start: LargeStart,
    storage: u32,
    parts: Vec<Option<Written>>,
}

#[derive(Default)]
struct State {
    plan: Option<snap::sync::Plan>,
    seals: HashMap<u64, Written>,
    larges: Vec<LargeState>,
    owned: Vec<u64>,
    code_len: u64,
    reached: u64,
    finished: bool,
}

impl State {
    fn take(&mut self, record: &Record) -> Option<()> {
        match *record {
            Record::Plan(plan) => {
                if plan.shard_bits > MOST_SHARD_BITS || self.plan.replace(plan).is_some() {
                    return None;
                }
            }
            Record::Seal { shard, pivot, code_len, written, ref larges, .. } => {
                if self.seals.insert(shard, written).is_some() {
                    return None;
                }
                self.reached = self.reached.max(pivot);
                self.owned.extend(larges);
                self.code_len = code_len;
            }
            Record::Large { start, storage } => {
                if start.id != self.larges.len() as u64 || start.part_bits > 8 {
                    return None;
                }
                self.larges.push(LargeState { start, storage, parts: vec![None; 1usize << start.part_bits] });
            }
            Record::Part { large, part, pivot, written } => {
                let large = self.larges.get_mut(usize::try_from(large).ok()?)?;
                if large.parts.get_mut(part as usize)?.replace(written).is_some() {
                    return None;
                }
                self.reached = self.reached.max(pivot);
            }
            Record::Runs(_) => {}
            Record::Finished => self.finished = true,
        }
        Some(())
    }

    fn written(&self) -> impl Iterator<Item = &Written> {
        self.seals.values().chain(self.larges.iter().flat_map(|large| large.parts.iter().flatten()))
    }
}

enum Record {
    Plan(snap::sync::Plan),
    Seal { shard: u64, pivot: u64, code_len: u64, written: Written, larges: Vec<u64>, owed: Vec<[u8; 32]>, stored: Vec<[u8; 32]> },
    Large { start: LargeStart, storage: u32 },
    Part { large: u64, part: u32, pivot: u64, written: Written },
    Runs(Vec<Run>),
    Finished,
}

impl Record {
    fn kind(&self) -> u8 {
        match self {
            Record::Plan(_) => REC_PLAN,
            Record::Seal { .. } => REC_SEAL,
            Record::Large { .. } => REC_LARGE,
            Record::Part { .. } => REC_PART,
            Record::Runs(_) => REC_RUNS,
            Record::Finished => REC_FINISHED,
        }
    }

    fn encode(&self, (pages, storages): (u64, u32)) -> Vec<u8> {
        let mut out = vec![self.kind()];
        push_u64(&mut out, pages);
        push_u32(&mut out, storages);
        match self {
            Record::Plan(plan) => {
                push_u64(&mut out, plan.first.number);
                out.extend_from_slice(plan.first.hash.as_slice());
                push_u64(&mut out, plan.accounts);
                out.extend_from_slice(&[plan.depth, plan.shard_bits]);
            }
            Record::Seal { shard, pivot, code_len, written, larges, owed, stored } => {
                for number in [*shard, *pivot, *code_len, larges.len() as u64].iter().chain(larges) {
                    push_u64(&mut out, *number);
                }
                push_written(&mut out, written);
                push_keys(&mut out, owed);
                push_keys(&mut out, stored);
            }
            Record::Large { start, storage } => {
                push_u64(&mut out, start.id);
                out.extend_from_slice(start.account.as_slice());
                push_u64(&mut out, start.slots);
                out.extend_from_slice(&[start.depth, start.part_bits]);
                push_u32(&mut out, *storage);
            }
            Record::Part { large, part, pivot, written } => {
                push_u64(&mut out, *large);
                push_u32(&mut out, *part);
                push_u64(&mut out, *pivot);
                push_written(&mut out, written);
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
                Record::Plan(snap::sync::Plan { first, accounts: reader.u64()?, depth: reader.u8()?, shard_bits: reader.u8()? })
            }
            REC_SEAL => {
                let (shard, pivot, code_len, count) = (reader.u64()?, reader.u64()?, reader.u64()?, reader.u64()?);
                let larges = (0..count).map(|_| reader.u64()).collect::<Option<Vec<u64>>>()?;
                Record::Seal { shard, pivot, code_len, larges, written: reader.written()?, owed: reader.keys()?, stored: reader.keys()? }
            }
            REC_LARGE => {
                let start = LargeStart { id: reader.u64()?, account: reader.key()?, slots: reader.u64()?, depth: reader.u8()?, part_bits: reader.u8()? };
                Record::Large { start, storage: reader.u32()? }
            }
            REC_PART => Record::Part { large: reader.u64()?, part: reader.u32()?, pivot: reader.u64()?, written: reader.written()? },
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
            arena: Arena::new(1, 1),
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
        let mut ends = (0u64, 0u32);
        let mut runs: Vec<Run> = Vec::new();
        let (mut owed, mut stored) = (Vec::new(), Vec::new());
        let mut at = 0usize;
        while let Some((inner, next_at)) = next_log_record(bytes.as_slice(), at) {
            let mut reader = Reader { bytes: inner, at: 0 };
            let kind = reader.u8().ok_or(Error::Manifest)?;
            let (pages, storages) = reader.u64().zip(reader.u32()).ok_or(Error::Manifest)?;
            ends = (ends.0.max(pages), ends.1.max(storages));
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
        let Some(plan) = state.plan else {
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
        let cells_len = state.written().map(Written::end).fold(0, u64::max);
        let shared = Shared {
            prefix: prefix.to_vec(),
            pages,
            arena: Arena::new(ends.0, ends.1),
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
        held(&self.log)?.append(record, self.arena.ends())
    }

    fn plan(&self) -> Result<snap::sync::Plan, Error> {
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
        Ok(self.plan()?.first)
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
        held(&self.log)?.write(&Record::Runs(runs), self.arena.ends())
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
        self.record(&Record::Plan(*plan))
    }

    fn large(&self, start: &LargeStart) -> Result<(), Error> {
        self.record(&Record::Large { start: *start, storage: self.arena.storage() })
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

    fn large_storage(&self, large: u64) -> Result<u32, Error> {
        Ok(held(&self.state)?.larges.get(large as usize).ok_or(Error::State)?.storage)
    }

    fn part_range(&self, large: u64, part: u32) -> Result<(u32, Range), Error> {
        let state = held(&self.state)?;
        let large = state.larges.get(large as usize).ok_or(Error::State)?;
        let Some(None) = large.parts.get(part as usize) else { return Err(Error::State) };
        Ok((large.storage, Range::of(part as u64, large.start.part_bits).ok_or(Error::State)?))
    }

    fn write_down(&self, work: &mut Work<'_>) -> Result<Written, Error> {
        let mut groups = Vec::new();
        push_groups(&mut groups, work.importer.take_groups()?.as_slice(), self.pages.live()).ok_or(Error::State)?;
        let written = Written { cells: self.put_cells(work.cells.as_slice())?, groups: self.put_cells(groups.as_slice())? };
        self.settle()?;
        Ok(written)
    }

    fn part_done(&self, part: &PartSlots, work: &mut Work<'_>) -> Result<(), Error> {
        let written = self.write_down(work)?;
        self.record(&Record::Part { large: part.large, part: part.part, pivot: part.pivot, written })
    }

    fn sealed(&self, shard: u64, owed: &[[u8; 32]], work: &mut Work<'_>) -> Result<(), Error> {
        let written = self.write_down(work)?;
        let (code_len, stored) = {
            let mut codes = held(&self.codes)?;
            (codes.sink.as_mut().ok_or(Error::State)?.sync()?, std::mem::take(&mut codes.fresh))
        };
        self.record(&Record::Seal { shard, pivot: work.pivot, code_len, written, larges: std::mem::take(&mut work.larges), owed: owed.to_vec(), stored })
    }

    fn all_groups(&self) -> Result<Vec<(u32, Group)>, Error> {
        let state = held(&self.state)?;
        let plan = state.plan.ok_or(Error::State)?;
        if state.finished || state.seals.len() as u64 != 1 << plan.shard_bits {
            return Err(Error::State);
        }
        if let Some(open) = state.larges.iter().position(|large| large.parts.iter().any(Option::is_none)) {
            return Err(Error::Large(open as u64));
        }
        let owned = state.larges.iter().filter(|large| state.owned.contains(&large.start.id));
        let mut groups = Vec::new();
        for written in state.seals.values().chain(owned.flat_map(|large| large.parts.iter().flatten())) {
            read_groups(self.read_cells(written.groups)?.as_slice(), self.pages.live(), &mut groups).ok_or(Error::Manifest)?;
        }
        Ok(groups)
    }

    pub fn finish(&self) -> Result<(), Error> {
        let (plan, groups) = (self.plan()?, self.all_groups()?);
        held(&self.state)?.finished = true;
        self.settle()?;
        let code_len = held(&self.codes)?.sink.take().ok_or(Error::State)?.sync()?;
        let parent = match self.chain_entry(CHAIN_HEADER, plan.first.number) {
            Ok((raw, _)) => match snap::header::decode(raw.as_slice()) {
                Ok(header) => header.parent_hash,
                Err(_) => [0u8; 32],
            },
            Err(_) => [0u8; 32],
        };
        let head = BlockInfo { number: plan.first.number, hash: plan.first.hash, parent_hash: parent };
        finalize(self.prefix.as_slice(), &self.pages, &head, groups, code_len)?;
        from_coil(Store::index_code(self.prefix.as_slice()))?;
        from_coil(io(sys::file::fsync(held(&self.chain)?.fd)))?;
        held(&self.log)?.append(&Record::Finished, self.arena.ends())
    }

    fn read_cells(&self, region: Region) -> Result<Vec<u8>, Error> {
        let mut bytes = vec![0u8; region.len as usize];
        if from_coil(read_full(self.cells_fd, bytes.as_mut_slice(), region.at))? != bytes.len() {
            return Err(Error::Manifest);
        }
        Ok(bytes)
    }

    pub fn plant(&self, store: &mut Store, roots: &mut RootState) -> Result<Planted, Error> {
        let plan = self.plan()?;
        let state = held(&self.state)?;
        if !state.finished {
            return Err(Error::State);
        }
        let mut seals: Vec<(u64, Region)> = state.seals.iter().map(|(shard, written)| (*shard, written.cells)).collect();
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
            for written in large.parts.iter().flatten() {
                let bytes = self.read_cells(written.cells)?;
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
        let plan = self.plan()?;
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
            from_root(roots.advance(store, 0))?;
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
        self.check_larges(store, roots)?;
        Ok(root)
    }

    #[cfg(test)]
    pub(crate) fn large_owners(&self) -> Vec<[u8; 32]> {
        held(&self.state).unwrap().larges.iter().map(|large| large.start.account).collect()
    }

    fn check_larges(&self, store: &mut Store, roots: &mut RootState) -> Result<(), Error> {
        for large in held(&self.state)?.larges.iter() {
            if roots.storage_trie(&large.start.account).is_none() {
                continue;
            }
            let stored = from_coil(store.account_hashed(&large.start.account))?.ok_or(Error::Cells)?;
            let root = from_root(roots.warm_storage(store, &large.start.account))?;
            if stored.storage_root != root {
                return Err(Error::Root(root));
            }
        }
        Ok(())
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
    larges: Vec<u64>,
    pivot: u64,
}

pub struct Hand<'a> {
    shared: &'a Shared,
    idle: Vec<Importer<'a>>,
    shards: HashMap<u64, Work<'a>>,
    parts: HashMap<u64, Work<'a>>,
    sizes: Sizes,
}

impl<'a> Hand<'a> {
    pub fn new(shared: &'a Shared, window_pages: usize, chunk_pages: u64) -> Hand<'a> {
        Hand { shared, idle: Vec::new(), shards: HashMap::default(), parts: HashMap::default(), sizes: Sizes { window_pages, chunk_pages, group_pages: GROUP_PAGES, filter_pages: FILTER_PAGES } }
    }

    fn work(&mut self) -> Result<Work<'a>, Error> {
        let importer = match self.idle.pop() {
            Some(importer) => importer,
            None => Importer::new(&self.shared.arena, &self.shared.pages, self.sizes)?,
        };
        Ok(Work { importer, cells: Vec::new(), larges: Vec::new(), pivot: 0 })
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
            work.importer.begin_shard(Range::of(shard, self.shared.plan()?.shard_bits).ok_or(Error::State)?)?;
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
                    work.importer.account_at(key, &value, Home::Stored(shared.large_storage(large_id)?))?;
                    work.larges.push(large_id);
                    large += 1;
                    continue;
                }
            }
            if let Some(slots) = batch.storages.get(storage) {
                if slots.account == index {
                    if slots.slots.len() != slots.slots.keys.len() {
                        return Err(Error::Value);
                    }
                    work.importer.begin_storage()?;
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
        self.shared.sealed(shard, owed, &mut work)?;
        self.idle.push(work.importer);
        Ok(())
    }

    fn part(&mut self, lane: u64, part: &PartSlots) -> Result<(), Error> {
        if lane != LANE_PARTS + part.large * 256 + part.part as u64 {
            return Err(Error::State);
        }
        if !self.parts.contains_key(&lane) {
            let (storage, range) = self.shared.part_range(part.large, part.part)?;
            let mut work = self.work()?;
            work.importer.begin_part(storage, range)?;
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
        work.importer.finish_part()?;
        self.shared.part_done(part, &mut work)?;
        self.idle.push(work.importer);
        Ok(())
    }

    pub fn close(self) -> Result<(), Error> {
        if self.shards.is_empty() && self.parts.is_empty() { Ok(()) } else { Err(Error::State) }
    }
}
