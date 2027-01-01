use crate::arena::{Arena, Chunk, Pages};
use crate::plan::{Plan, SLOT_MEAN_BYTES};
use crate::writer::RangeWriter;
use crate::{Error, from_coil};
use coil::codec::{ENTRY_MAX, LOCATOR_INLINE, LOCATOR_SMALL, Locator, compare, encode_entry};
use coil::io::io;
use coil::page::KIND_SLOT;
use coil::segment::Segment;
use coil::store::{SMALL_MAX_BYTES, SMALL_MAX_SLOTS, blob_home, coded_len, coded_push, ideal_size, room_for};
use coil::{AccountValue, PAGE_SIZE};
use sysraw::{HugeArena, PageBacking};

enum Storage {
    Closed,
    Buffer { expected: u64 },
    Extent,
    Part,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Totals {
    pub accounts: u64,
    pub slots: u64,
    pub account_bytes: u64,
    pub small_bytes: u64,
    pub written_pages: u64,
}

impl Totals {
    pub fn add(&mut self, other: &Totals) {
        self.accounts += other.accounts;
        self.slots += other.slots;
        self.account_bytes += other.account_bytes;
        self.small_bytes += other.small_bytes;
        self.written_pages += other.written_pages;
    }
}

pub struct Importer<'a> {
    plan: Plan,
    arena: &'a Arena,
    pages: &'a Pages,
    lsn: u64,
    chunk: Chunk,
    account_scratch: HugeArena,
    small_scratch: HugeArena,
    extent_scratch: HugeArena,
    accounts: RangeWriter,
    small: RangeWriter,
    extent: RangeWriter,
    shard_open: bool,
    storage: Storage,
    blob: Vec<u8>,
    coded: Vec<u8>,
    blob_slots: usize,
    last_slot: [u8; 32],
    pub totals: Totals,
}

fn trimmed(word: &[u8; 32]) -> &[u8] {
    let mut slice = word.as_slice();
    while let Some((&0, rest)) = slice.split_first() {
        slice = rest;
    }
    slice
}

impl<'a> Importer<'a> {
    pub fn new(plan: &Plan, arena: &'a Arena, pages: &'a Pages, lsn: u64, window_pages: usize, chunk_pages: u64) -> Result<Importer<'a>, Error> {
        if window_pages == 0 {
            return Err(Error::Plan);
        }
        let len = (window_pages + 1) * PAGE_SIZE;
        let account_scratch = from_coil(io(HugeArena::starting_at(len, PageBacking::Base)))?;
        let small_scratch = from_coil(io(HugeArena::starting_at(len, PageBacking::Base)))?;
        let extent_scratch = from_coil(io(HugeArena::starting_at(len, PageBacking::Base)))?;
        Ok(Importer {
            plan: *plan,
            arena,
            pages,
            lsn,
            chunk: Chunk::new(chunk_pages),
            account_scratch,
            small_scratch,
            extent_scratch,
            accounts: RangeWriter::begin(plan.accounts(), 0, 0, lsn, len),
            small: RangeWriter::begin(plan.small(), 0, 0, lsn, len),
            extent: RangeWriter::begin(Segment::new(0, 0, KIND_SLOT), 0, 0, lsn, len),
            shard_open: false,
            storage: Storage::Closed,
            blob: Vec::new(),
            coded: Vec::new(),
            blob_slots: 0,
            last_slot: [0u8; 32],
            totals: Totals::default(),
        })
    }

    fn is_writing(&self) -> bool {
        !matches!(self.storage, Storage::Closed)
    }

    fn window_len(&self) -> usize {
        self.extent_scratch.len()
    }

    pub fn begin_shard(&mut self, shard: u64) -> Result<(), Error> {
        if self.shard_open || self.is_writing() || shard >= self.plan.shard_count() {
            return Err(Error::State);
        }
        let len = self.window_len();
        let (first, end) = self.plan.account_range(shard);
        self.accounts = RangeWriter::begin(self.plan.accounts(), first, end, self.lsn, len);
        let (first, end) = self.plan.small_range(shard);
        self.small = RangeWriter::begin(self.plan.small(), first, end, self.lsn, len);
        self.shard_open = true;
        Ok(())
    }

    pub fn finish_shard(&mut self) -> Result<(), Error> {
        if !self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        self.accounts.finish(self.pages, unsafe { self.account_scratch.as_mut_slice() })?;
        self.small.finish(self.pages, unsafe { self.small_scratch.as_mut_slice() })?;
        self.totals.account_bytes += self.accounts.entry_bytes;
        self.totals.small_bytes += self.small.entry_bytes;
        self.totals.written_pages += self.accounts.written_pages + self.small.written_pages;
        self.shard_open = false;
        Ok(())
    }

    pub fn begin_storage(&mut self, expected_slots: u64) -> Result<(), Error> {
        if !self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        self.storage = Storage::Buffer { expected: expected_slots };
        self.blob.clear();
        self.coded.clear();
        self.blob_slots = 0;
        Ok(())
    }

    pub fn allocate_extent(&mut self, bytes: u64) -> Segment {
        let size = ideal_size(bytes);
        let room = room_for(size, 1);
        Segment::within(self.chunk.take(self.arena, 1u64 << room), size, room, KIND_SLOT)
    }

    fn promote(&mut self, expected: u64) -> Result<(), Error> {
        let slots = expected.max(self.blob_slots as u64 + 1);
        let segment = self.allocate_extent((slots * SLOT_MEAN_BYTES).max(self.blob.len() as u64 + 3 * self.blob_slots as u64));
        self.extent = RangeWriter::begin(segment, 0, segment.buckets(), self.lsn, self.window_len());
        let scratch = unsafe { self.extent_scratch.as_mut_slice() };
        let mut rest = self.blob.as_slice();
        while !rest.is_empty() {
            let (key, tail) = rest.split_first_chunk::<32>().ok_or(Error::State)?;
            let (&len, tail) = tail.split_first().ok_or(Error::State)?;
            let (value, tail) = tail.split_at_checked(len as usize).ok_or(Error::State)?;
            self.extent.push(self.pages, scratch, &mut self.chunk, self.arena, key, value)?;
            rest = tail;
        }
        self.blob.clear();
        self.coded.clear();
        self.blob_slots = 0;
        self.storage = Storage::Extent;
        Ok(())
    }

    pub fn slot(&mut self, slot_key: &[u8; 32], value: &[u8; 32]) -> Result<(), Error> {
        let word = trimmed(value);
        if word.is_empty() {
            return match &mut self.storage {
                Storage::Closed => Err(Error::State),
                Storage::Buffer { expected } => {
                    *expected = expected.saturating_sub(1);
                    Ok(())
                }
                Storage::Extent | Storage::Part => Ok(()),
            };
        }
        if let Storage::Closed = self.storage {
            return Err(Error::State);
        }
        if let Storage::Buffer { expected } = self.storage {
            if self.blob_slots < SMALL_MAX_SLOTS && self.coded.len() + coded_len(slot_key, word.len()) <= SMALL_MAX_BYTES {
                if self.blob_slots > 0 && compare(self.last_slot.as_slice(), slot_key.as_slice()) >= 0 {
                    return Err(Error::Order);
                }
                self.last_slot = *slot_key;
                self.blob.extend_from_slice(slot_key.as_slice());
                self.blob.push(word.len() as u8);
                self.blob.extend_from_slice(word);
                coded_push(&mut self.coded, slot_key.as_slice(), word);
                self.blob_slots += 1;
                return Ok(());
            }
            self.promote(expected)?;
        }
        let scratch = unsafe { self.extent_scratch.as_mut_slice() };
        self.extent.push(self.pages, scratch, &mut self.chunk, self.arena, slot_key, word)
    }

    fn close_extent(&mut self) -> Result<u64, Error> {
        self.extent.finish(self.pages, unsafe { self.extent_scratch.as_mut_slice() })?;
        self.totals.slots += self.extent.entries;
        self.totals.written_pages += self.extent.written_pages;
        Ok(self.extent.entry_bytes)
    }

    pub fn account(&mut self, key: &[u8; 32], value: &AccountValue) -> Result<(), Error> {
        if !self.shard_open {
            return Err(Error::State);
        }
        let locator = match std::mem::replace(&mut self.storage, Storage::Closed) {
            Storage::Part => return Err(Error::State),
            Storage::Closed => Locator::none(),
            Storage::Buffer { .. } if self.blob_slots == 0 => Locator::none(),
            Storage::Buffer { .. } => {
                self.totals.slots += self.blob_slots as u64;
                let mut locator = Locator::none();
                locator.kind = blob_home(self.blob_slots, self.coded.len());
                if locator.kind != LOCATOR_INLINE {
                    let scratch = unsafe { self.small_scratch.as_mut_slice() };
                    self.small.push(self.pages, scratch, &mut self.chunk, self.arena, key, self.coded.as_slice())?;
                    locator.kind = LOCATOR_SMALL;
                }
                locator
            }
            Storage::Extent => {
                let bytes = self.close_extent()?;
                Locator::extent(&self.extent.segment(), bytes)
            }
        };
        self.account_located(key, value, &locator)
    }

    pub fn account_located(&mut self, key: &[u8; 32], value: &AccountValue, locator: &Locator) -> Result<(), Error> {
        if !self.shard_open || self.is_writing() || (locator.kind == LOCATOR_INLINE && self.coded.is_empty()) {
            return Err(Error::State);
        }
        let mut encoded = [0u8; ENTRY_MAX];
        let len = encode_entry(value, locator, self.coded.as_slice(), &mut encoded).ok_or(Error::State)?;
        self.coded.clear();
        let scratch = unsafe { self.account_scratch.as_mut_slice() };
        let slice = encoded.get(0..len).ok_or(Error::State)?;
        self.accounts.push(self.pages, scratch, &mut self.chunk, self.arena, key, slice)?;
        self.totals.accounts += 1;
        Ok(())
    }

    pub fn begin_part(&mut self, extent: &Segment, first: u64, end: u64) -> Result<(), Error> {
        if self.is_writing() || first > end || end > extent.buckets() || extent.kind != KIND_SLOT {
            return Err(Error::State);
        }
        self.extent = RangeWriter::begin(*extent, first, end, self.lsn, self.window_len());
        self.storage = Storage::Part;
        Ok(())
    }

    pub fn finish_part(&mut self) -> Result<u64, Error> {
        let Storage::Part = self.storage else { return Err(Error::State) };
        self.storage = Storage::Closed;
        self.close_extent()
    }

    pub fn close(&mut self) -> Result<Vec<(u64, u64)>, Error> {
        if self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        self.chunk.close();
        Ok(std::mem::take(&mut self.chunk.spare))
    }
}
