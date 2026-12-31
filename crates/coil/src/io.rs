use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use sys::Errno;
use sys::numbers::{AT_FDCWD, EINTR, EIO, O_CLOEXEC, O_DIRECTORY, O_RDONLY};

#[derive(Clone)]
pub struct Fault {
    tripped: Arc<AtomicBool>,
}

impl Fault {
    pub fn new() -> Fault {
        Fault { tripped: Arc::new(AtomicBool::new(false)) }
    }

    #[cold]
    #[inline(never)]
    pub fn trip(&self) {
        self.tripped.store(true, Ordering::Release);
    }

    #[inline(always)]
    pub fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn check(&self, code: u32) -> Result<(), Error> {
        if self.is_tripped() {
            return Err(Error::Corrupt(code));
        }
        Ok(())
    }
}

pub const CORRUPT_PAGE: u32 = 1;
pub const CORRUPT_META: u32 = 2;
pub const CORRUPT_WAL: u32 = 3;
pub const CORRUPT_RECORD: u32 = 4;
pub const CORRUPT_CODE: u32 = 5;
pub const CORRUPT_FRONTIER: u32 = 6;
pub const CORRUPT_SEGMENT: u32 = 7;
pub const CORRUPT_BASE: u32 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    Io(i32),
    Corrupt(u32),
    PoolFull,
    Poisoned,
    NothingToUnwind,
    OrphanStorage,
    InvalidChange,
    Injected,
    TooLarge,
    ArenaFull,
    Missing,
    Exists,
    Lent,
    Unsettled,
    OldStoreSyncOrImportAgain,
    Full,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stats {
    pub page_hits: u64,
    pub page_misses: u64,
    pub page_waits: u64,
    pub page_reads: u64,
    pub page_rereads: u64,
    pub read_retries: u64,
    pub read_ticks: u64,
    pub read_max_ticks: u64,
    pub read_lag_max_ticks: u64,
    pub page_writes: u64,
    pub page_prefetches: u64,
    pub page_evictions: u64,
    pub ring_enters: u64,
    pub direct_writes: u64,
    pub overflow_pages: u64,
    pub spills: u64,
    pub rebuilds: u64,
    pub front_steps: u64,
    pub wal_records: u64,
    pub wal_bytes: u64,
    pub wal_syncs: u64,
    pub checkpoints: u64,
    pub background_checkpoints: u64,
    pub background_checkpoint_nanos: u64,
    pub hot_account_hits: u64,
    pub hot_account_misses: u64,
    pub hot_slot_hits: u64,
    pub hot_slot_misses: u64,
    pub inline_slot_reads: u64,
    pub small_slot_reads: u64,
    pub extent_slot_reads: u64,
    pub code_reads: u64,
    pub code_fills: u64,
    pub code_writes: u64,
    pub settle_nanos: u64,
    pub checkpoint_join_nanos: u64,
    pub start_nanos: u64,
    pub ready_nanos: u64,
    pub record_nanos: u64,
    pub apply_nanos: u64,
    pub table_loads: u64,
    pub frozen_copies: u64,
    pub frozen_waits: u64,
    pub frozen_wait_nanos: u64,
    pub checkpoint_syncs: u64,
    pub checkpoint_writes: u64,
    pub checkpoint_bytes: u64,
    pub checkpoint_pages: u64,
    pub checkpoint_reused: u64,
    pub checkpoint_appended: u64,
    pub folds: u64,
}

impl Stats {
    pub fn new() -> Stats {
        Stats {
            page_hits: 0,
            page_misses: 0,
            page_waits: 0,
            page_reads: 0,
            page_rereads: 0,
            read_retries: 0,
            read_ticks: 0,
            read_max_ticks: 0,
            read_lag_max_ticks: 0,
            page_writes: 0,
            page_prefetches: 0,
            page_evictions: 0,
            ring_enters: 0,
            direct_writes: 0,
            overflow_pages: 0,
            spills: 0,
            rebuilds: 0,
            front_steps: 0,
            wal_records: 0,
            wal_bytes: 0,
            wal_syncs: 0,
            checkpoints: 0,
            background_checkpoints: 0,
            background_checkpoint_nanos: 0,
            hot_account_hits: 0,
            hot_account_misses: 0,
            hot_slot_hits: 0,
            hot_slot_misses: 0,
            inline_slot_reads: 0,
            small_slot_reads: 0,
            extent_slot_reads: 0,
            code_reads: 0,
            code_fills: 0,
            code_writes: 0,
            settle_nanos: 0,
            checkpoint_join_nanos: 0,
            start_nanos: 0,
            ready_nanos: 0,
            record_nanos: 0,
            apply_nanos: 0,
            table_loads: 0,
            frozen_copies: 0,
            frozen_waits: 0,
            frozen_wait_nanos: 0,
            checkpoint_syncs: 0,
            checkpoint_writes: 0,
            checkpoint_bytes: 0,
            checkpoint_pages: 0,
            checkpoint_reused: 0,
            checkpoint_appended: 0,
            folds: 0,
        }
    }
}

pub fn io<T>(result: Result<T, Errno>) -> Result<T, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(errno) => Err(Error::Io(errno.0)),
    }
}

pub fn read_full(fd: i32, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
    offset.checked_add(buffer.len() as u64).ok_or(Error::TooLarge)?;
    let mut done = 0usize;
    let mut rest = buffer;
    while !rest.is_empty() {
        match sys::file::pread(fd, rest, offset + done as u64) {
            Ok(0) => break,
            Ok(count) => {
                rest = rest.get_mut(count..).ok_or(Error::Io(EIO))?;
                done += count;
            }
            Err(Errno(EINTR)) => {}
            Err(errno) => return Err(Error::Io(errno.0)),
        }
    }
    Ok(done)
}

pub fn write_all(fd: i32, data: &[u8], offset: u64) -> Result<(), Error> {
    offset.checked_add(data.len() as u64).ok_or(Error::TooLarge)?;
    let mut done = 0usize;
    let mut rest = data;
    while !rest.is_empty() {
        match sys::file::pwrite(fd, rest, offset + done as u64) {
            Ok(0) => return Err(Error::Io(EIO)),
            Ok(count) => {
                rest = rest.get(count..).ok_or(Error::Io(EIO))?;
                done += count;
            }
            Err(Errno(EINTR)) => {}
            Err(errno) => return Err(Error::Io(errno.0)),
        }
    }
    Ok(())
}

pub fn sync_directory(prefix: &[u8]) -> Result<(), Error> {
    let name = match prefix.rsplitn(2, |byte| *byte == b'/').nth(1) {
        Some(folder) if !folder.is_empty() => path(folder, b""),
        _ => path(b".", b""),
    };
    let fd = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDONLY | O_CLOEXEC | O_DIRECTORY, 0))?;
    let synced = io(sys::file::fsync(fd));
    let _ = sys::file::close(fd);
    synced
}

pub fn path(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    out.push(0);
    out
}

#[inline(always)]
pub(crate) fn copy_bytes(dst: &mut [u8], src: &[u8]) -> Option<()> {
    if dst.len() != src.len() {
        return None;
    }
    for (to, from) in dst.iter_mut().zip(src.iter()) {
        *to = *from;
    }
    Some(())
}
