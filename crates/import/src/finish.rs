use crate::plan::Plan;
use crate::{Error, from_coil};
use coil::alloc::Allocator;
use coil::code::CodeStore;
use coil::codec::{checksum, push_u64};
use coil::io::{io, path, write_all};
use coil::wal::{self, Wal};
use coil::{BlockInfo, PAGE_SIZE};
use sys::numbers::{AT_FDCWD, EINVAL, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR, O_TRUNC};

const META_MAGIC: u64 = 0x3141_5445_4d4c_4f43;
const CHECKPOINT_SEQ: u64 = 1;
const WAL_FIRST: u64 = 1;

pub fn open_pages(prefix: &[u8], direct: bool) -> Result<i32, Error> {
    let name = path(prefix, b".pages".as_slice());
    let flags = O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC;
    if direct {
        match sysraw::file::openat(AT_FDCWD, name.as_slice(), flags | O_DIRECT, 0o644) {
            Ok(fd) => return Ok(fd),
            Err(errno) => {
                if errno.0 != EINVAL {
                    return Err(Error::Coil(coil::Error::Io(errno.0)));
                }
            }
        }
    }
    from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644)))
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

pub fn allocator_for(next_page: u64, spare: &[(u64, u64)]) -> Allocator {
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
            allocator.free(base, order);
            base += 1u64 << order;
            pages -= 1u64 << order;
        }
        index += 1;
    }
    allocator.release_pending();
    allocator
}

pub fn finalize(
    prefix: &[u8],
    pages: i32,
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
    from_coil(io(sys::file::ftruncate(pages, next_page * PAGE_SIZE as u64)))?;
    from_coil(io(sys::file::fsync(pages)))?;
    let images = truncate_file(prefix, b".dwb".as_slice())?;
    let _ = sys::file::close(images);
    let journal = truncate_file(prefix, b".journal".as_slice())?;
    let synced = sys::file::fsync(journal);
    let _ = sys::file::close(journal);
    from_coil(io(synced))?;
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
    push_u64(&mut blob, accounts.base);
    push_u64(&mut blob, accounts.bits as u64);
    push_u64(&mut blob, account_bytes);
    push_u64(&mut blob, small.base);
    push_u64(&mut blob, small.bits as u64);
    push_u64(&mut blob, small_bytes);
    push_u64(&mut blob, code_len);
    push_u64(&mut blob, WAL_FIRST);
    allocator_for(next_page, spare).encode(&mut blob);
    let mut bytes = Vec::new();
    push_u64(&mut bytes, META_MAGIC);
    push_u64(&mut bytes, blob.len() as u64);
    push_u64(&mut bytes, checksum(blob.as_slice()));
    bytes.extend_from_slice(blob.as_slice());
    let meta = truncate_file(prefix, b".meta".as_slice())?;
    let written = write_all(meta, bytes.as_slice(), 0);
    let synced = sys::file::fsync(meta);
    let _ = sys::file::close(meta);
    from_coil(written)?;
    from_coil(io(synced))
}
