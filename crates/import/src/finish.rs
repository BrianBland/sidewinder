use crate::plan::Plan;
use crate::{Error, from_coil};
use coil::alloc::Allocator;
use coil::code::{CodeStore, MAX_CODE};
use coil::codec::{checksum, push_u64};
use crate::arena::Pages;
use coil::io::{io, path, sync_directory, write_all};
use coil::map;
use coil::store::{META_MAGIC, put_segment};
use coil::wal::{self, Wal};
use coil::BlockInfo;
use sys::numbers::{AT_FDCWD, EINVAL, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR, O_TRUNC};

const CHECKPOINT_SEQ: u64 = 1;
const WAL_FIRST: u64 = 1;
const CODE_HEADER: usize = 48;

pub fn open_pages(prefix: &[u8], direct: bool) -> Result<Pages, Error> {
    let meta = truncate_file(prefix, b".meta".as_slice())?;
    let synced = sys::file::fsync(meta);
    let _ = sys::file::close(meta);
    from_coil(io(synced))?;
    let name = path(prefix, b".pages".as_slice());
    let flags = O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC;
    if direct {
        match sysraw::file::openat(AT_FDCWD, name.as_slice(), flags | O_DIRECT, 0o644) {
            Ok(fd) => return Pages::new(fd),
            Err(errno) => {
                if errno.0 != EINVAL {
                    return Err(Error::Coil(coil::Error::Io(errno.0)));
                }
            }
        }
    }
    Pages::new(from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644)))?)
}

pub fn reopen_pages(prefix: &[u8], direct: bool) -> Result<Pages, Error> {
    let name = path(prefix, b".pages".as_slice());
    let flags = O_RDWR | O_CLOEXEC;
    if direct {
        match sysraw::file::openat(AT_FDCWD, name.as_slice(), flags | O_DIRECT, 0o644) {
            Ok(fd) => return Pages::new(fd),
            Err(errno) => {
                if errno.0 != EINVAL {
                    return Err(Error::Coil(coil::Error::Io(errno.0)));
                }
            }
        }
    }
    Pages::new(from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644)))?)
}

fn truncate_file(prefix: &[u8], suffix: &[u8]) -> Result<i32, Error> {
    let name = path(prefix, suffix);
    from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0o644)))
}

pub struct CodeSink {
    fd: i32,
    store: CodeStore,
}

impl CodeSink {
    pub fn create(prefix: &[u8]) -> Result<CodeSink, Error> {
        let fd = truncate_file(prefix, b".code".as_slice())?;
        match CodeStore::open(fd, 0) {
            Ok(store) => Ok(CodeSink { fd, store }),
            Err(error) => {
                let _ = sys::file::close(fd);
                Err(Error::Coil(error))
            }
        }
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<bool, Error> {
        from_coil(self.store.put(hash, code))
    }

    pub fn count(&self) -> usize {
        self.store.count()
    }

    pub fn finish(self) -> Result<u64, Error> {
        let synced = sys::file::fsync(self.fd);
        let _ = sys::file::close(self.fd);
        from_coil(io(synced))?;
        Ok(self.store.len())
    }
}

pub struct CodeLog {
    fd: i32,
    len: u64,
    scratch: Vec<u8>,
}

impl CodeLog {
    pub fn create(prefix: &[u8]) -> Result<CodeLog, Error> {
        let fd = truncate_file(prefix, b".code".as_slice())?;
        Ok(CodeLog { fd, len: 0, scratch: Vec::new() })
    }

    pub fn open(prefix: &[u8], durable_len: u64) -> Result<CodeLog, Error> {
        let name = path(prefix, b".code".as_slice());
        let fd = from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0o644)))?;
        match sys::file::ftruncate(fd, durable_len) {
            Ok(()) => Ok(CodeLog { fd, len: durable_len, scratch: Vec::new() }),
            Err(errno) => {
                let _ = sys::file::close(fd);
                Err(Error::Coil(coil::Error::Io(errno.0)))
            }
        }
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<(), Error> {
        if code.len() > MAX_CODE {
            return Err(Error::Coil(coil::Error::TooLarge));
        }
        let total = (CODE_HEADER + code.len() + 7) & !7;
        self.scratch.clear();
        self.scratch.resize(total, 0);
        self.scratch[0..32].copy_from_slice(hash.as_slice());
        self.scratch[32..36].copy_from_slice((code.len() as u32).to_le_bytes().as_slice());
        let sum = checksum(&self.scratch[0..36]);
        self.scratch[40..48].copy_from_slice(sum.to_le_bytes().as_slice());
        self.scratch[CODE_HEADER..CODE_HEADER + code.len()].copy_from_slice(code);
        from_coil(write_all(self.fd, self.scratch.as_slice(), self.len))?;
        self.len += total as u64;
        Ok(())
    }

    pub fn sync(&mut self) -> Result<u64, Error> {
        from_coil(io(sys::file::fsync(self.fd)))?;
        Ok(self.len)
    }

    pub fn finish(self) -> Result<u64, Error> {
        let synced = sys::file::fsync(self.fd);
        let _ = sys::file::close(self.fd);
        from_coil(io(synced))?;
        Ok(self.len)
    }
}

pub fn allocator_for(next_page: u64, spare: &[(u64, u64)]) -> Option<Allocator> {
    let mut allocator = Allocator::new();
    allocator.next_page = next_page;
    let mut index = 0usize;
    while index < spare.len() {
        let (mut base, mut pages) = spare[index];
        while pages > 0 {
            let mut order = 0u8;
            while order < 40 && (2u64 << order) <= pages {
                order += 1;
            }
            allocator.free(base, order)?;
            base += 1u64 << order;
            pages -= 1u64 << order;
        }
        index += 1;
    }
    allocator.release_all()?;
    Some(allocator)
}

pub fn finalize(
    prefix: &[u8],
    pages: &Pages,
    plan: &Plan,
    head: &BlockInfo,
    lsn: u64,
    account_bytes: u64,
    small_bytes: u64,
    code_len: u64,
    next_page: u64,
    spare: &[(u64, u64)],
) -> Result<(), Error> {
    if next_page < plan.dynamic_base() {
        return Err(Error::Plan);
    }
    from_coil(io(sys::file::fsync(pages.fd)))?;
    let mut stale = WAL_FIRST;
    while wal::remove_segment(prefix, stale) {
        stale += 1;
    }
    let log = from_coil(Wal::create(prefix, WAL_FIRST, 1 << 20))?;
    drop(log);
    let accounts = plan.accounts();
    let small = plan.small();
    let mut blob = Vec::new();
    push_u64(&mut blob, META_MAGIC);
    push_u64(&mut blob, CHECKPOINT_SEQ);
    push_u64(&mut blob, lsn);
    push_u64(&mut blob, head.number);
    blob.extend_from_slice(head.hash.as_slice());
    blob.extend_from_slice(head.parent_hash.as_slice());
    put_segment(&mut blob, &accounts, account_bytes);
    put_segment(&mut blob, &small, small_bytes);
    push_u64(&mut blob, code_len);
    push_u64(&mut blob, WAL_FIRST);
    allocator_for(next_page, spare).ok_or(Error::Plan)?.encode(&mut blob).ok_or(Error::Plan)?;
    let id = map::fresh_id();
    from_coil(map::create(prefix, id, pages.live(), 0))?;
    from_coil(map::first_record(prefix, id, lsn, pages.slots(), pagemap::record::WHOLE, blob.as_slice()))?;
    from_coil(sync_directory(prefix))?;
    let bytes = map::encode_meta(id);
    let meta = truncate_file(prefix, b".meta".as_slice())?;
    let written = write_all(meta, bytes.as_slice(), 0);
    let synced = sys::file::fsync(meta);
    let _ = sys::file::close(meta);
    from_coil(written)?;
    from_coil(io(synced))?;
    from_coil(sync_directory(prefix))
}
