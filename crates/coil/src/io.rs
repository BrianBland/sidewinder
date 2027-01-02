use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use sys::Errno;
use sys::numbers::{AT_FDCWD, EINTR, EINVAL, EIO, ENOENT, O_CLOEXEC, O_CREAT, O_DIRECT, O_DIRECTORY, O_RDONLY, O_RDWR};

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
    Superseded,
    OldStoreSyncOrImportAgain,
    Full,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Stats {
    pub page_hits: u64,
    pub page_misses: u64,
    pub page_waits: u64,
    pub page_reads: u64,
    pub read_retries: u64,
    pub page_writes: u64,
    pub page_prefetches: u64,
    pub page_evictions: u64,
    pub page_evens: u64,
    pub page_splits: u64,
    pub page_joins: u64,
    pub filters_held: u64,
    pub filter_asks: u64,
    pub filter_misses: u64,
    pub filter_reads: u64,
    pub filter_denials: u64,
    pub filter_wasted: u64,
    pub filter_builds: u64,
    pub wal_bytes: u64,
    pub checkpoints: u64,
    pub background_checkpoint_nanos: u64,
    pub hot_account_hits: u64,
    pub hot_account_misses: u64,
    pub hot_slot_hits: u64,
    pub hot_slot_misses: u64,
    pub hot_restored: u64,
    pub hot_refused: u64,
    pub code_reads: u64,
    pub code_fills: u64,
    pub code_writes: u64,
    pub settle_nanos: u64,
    pub checkpoint_join_nanos: u64,
    pub start_nanos: u64,
    pub ready_nanos: u64,
    pub record_nanos: u64,
    pub apply_nanos: u64,
    pub frozen_copies: u64,
    pub checkpoint_syncs: u64,
    pub checkpoint_pages: u64,
    pub checkpoint_reused: u64,
    pub folds: u64,
}

pub fn locked<G>(entered: std::sync::LockResult<G>) -> G {
    entered.unwrap_or_else(std::sync::PoisonError::into_inner)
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

pub const READ: i64 = O_RDONLY;
pub const DIRECT: i64 = O_DIRECT;
pub const WRITE: i64 = O_RDWR | O_CREAT;

pub struct File(pub i32);

impl Drop for File {
    fn drop(&mut self) {
        let _ = sys::file::close(self.0);
    }
}

impl File {
    pub fn open(prefix: &[u8], suffix: &[u8], flags: i64) -> Result<Option<File>, Error> {
        match sysraw::file::openat(AT_FDCWD, path(prefix, suffix).as_slice(), flags | O_CLOEXEC, 0o644) {
            Ok(fd) => Ok(Some(File(fd))),
            Err(Errno(ENOENT)) => Ok(None),
            Err(Errno(EINVAL)) if flags & O_DIRECT != 0 => File::open(prefix, suffix, flags & !O_DIRECT),
            Err(Errno(errno)) => Err(Error::Io(errno)),
        }
    }

    pub fn made(prefix: &[u8], suffix: &[u8]) -> Result<File, Error> {
        File::open(prefix, suffix, WRITE)?.ok_or(Error::Io(ENOENT))
    }

    pub fn write(prefix: &[u8], suffix: &[u8], bytes: &[u8]) -> Result<(), Error> {
        let file = File::made(prefix, suffix)?;
        io(sys::file::ftruncate(file.0, 0))?;
        write_all(file.0, bytes, 0)?;
        file.sync()
    }

    pub fn cut(&self, length: u64) -> Result<(), Error> {
        io(sys::file::ftruncate(self.0, length))?;
        self.sync()
    }

    pub fn sync(&self) -> Result<(), Error> {
        io(sys::file::fsync(self.0))
    }
}

pub fn sync_directory(prefix: &[u8]) -> Result<(), Error> {
    let folder = prefix.rsplitn(2, |byte| *byte == b'/').nth(1).filter(|folder| !folder.is_empty()).unwrap_or(b".");
    File::open(folder, b"", O_RDONLY | O_DIRECTORY)?.ok_or(Error::Io(ENOENT))?.sync()
}

pub fn path(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    out.extend_from_slice(suffix);
    out.push(0);
    out
}

#[inline(always)]
pub(crate) fn bits(word: u64) -> impl Iterator<Item = u64> {
    let some = |word: u64| (word != 0).then_some(word);
    std::iter::successors(some(word), move |word| some(word & (word - 1))).map(|word| word.trailing_zeros() as u64)
}

pub(crate) fn copy_bytes(dst: &mut [u8], src: &[u8]) -> Option<()> {
    if dst.len() != src.len() {
        return None;
    }
    for (to, from) in dst.iter_mut().zip(src.iter()) {
        *to = *from;
    }
    Some(())
}
