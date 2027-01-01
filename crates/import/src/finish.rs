use crate::plan::Plan;
use crate::{Error, from_coil};
use coil::alloc::Allocator;
use coil::code::last_dictionary;
use coil::codec::push_u64;
use crate::arena::Pages;
use coil::io::{File, io, path, sync_directory, write_all};
use coil::map;
use coil::packer::{Pace, Packer, SAMPLE};
use coil::store::{META_MAGIC, put_segment};
use coil::wal::{self, Wal};
use coil::BlockInfo;
use sys::numbers::{AT_FDCWD, EINVAL, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR, O_TRUNC};

const CHECKPOINT_SEQ: u64 = 1;
const WAL_FIRST: u64 = 1;

pub enum Pagefile {
    Fresh,
    Kept,
}

pub fn open_pages(prefix: &[u8], file: Pagefile) -> Result<Pages, Error> {
    let flags = match file {
        Pagefile::Fresh => {
            let meta = truncate_file(prefix, b".meta".as_slice())?;
            let synced = sys::file::fsync(meta);
            let _ = sys::file::close(meta);
            from_coil(io(synced))?;
            O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC
        }
        Pagefile::Kept => O_RDWR | O_CLOEXEC,
    };
    let name = path(prefix, b".pages".as_slice());
    match sysraw::file::openat(AT_FDCWD, name.as_slice(), flags | O_DIRECT, 0o644) {
        Ok(fd) => Pages::new(fd),
        Err(errno) if errno.0 == EINVAL => Pages::new(from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), flags, 0o644)))?),
        Err(errno) => Err(Error::Coil(coil::Error::Io(errno.0))),
    }
}

fn truncate_file(prefix: &[u8], suffix: &[u8]) -> Result<i32, Error> {
    let name = path(prefix, suffix);
    from_coil(io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0o644)))
}

pub struct CodeLog {
    file: File,
    len: u64,
    packer: Packer,
}

impl CodeLog {
    pub fn create(prefix: &[u8]) -> Result<CodeLog, Error> {
        CodeLog::open(prefix, 0)
    }

    pub fn open(prefix: &[u8], durable_len: u64) -> Result<CodeLog, Error> {
        let file = from_coil(File::made(prefix, b".code"))?;
        from_coil(io(sys::file::ftruncate(file.0, durable_len)))?;
        let newest = from_coil(last_dictionary(file.0, durable_len))?;
        Ok(CodeLog { file, len: durable_len, packer: Packer::new(Pace::Bulk, SAMPLE, newest) })
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<(), Error> {
        let packed = from_coil(self.packer.pack(1, &[(*hash, code)], self.len))?;
        from_coil(write_all(self.file.0, packed.bytes.as_slice(), self.len))?;
        self.len += packed.bytes.len() as u64;
        Ok(())
    }

    pub fn sync(&mut self) -> Result<u64, Error> {
        from_coil(self.file.sync())?;
        Ok(self.len)
    }
}

pub fn allocator_for(next_page: u64, spare: &[(u64, u64)]) -> Option<Allocator> {
    let mut allocator = Allocator::new();
    allocator.next_page = next_page;
    for &(mut base, mut pages) in spare.iter() {
        while pages > 0 {
            let mut order = 0u8;
            while order < 40 && (2u64 << order) <= pages {
                order += 1;
            }
            allocator.free(base, order)?;
            base += 1u64 << order;
            pages -= 1u64 << order;
        }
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
    from_coil(map::first_table(prefix, id, pages.live(), 0))?;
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
