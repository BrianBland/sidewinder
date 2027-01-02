use crate::{Error, from_coil};
use coil::code::last_dictionary;
use crate::arena::Pages;
use coil::io::{File, io, path, sync_directory, write_all};
use coil::map::{self, Layout};
use coil::packer::{Pace, Packer, SAMPLE};
use coil::roster::Group;
use coil::rosterfile::gathered;
use coil::wal::{self, Wal};
use coil::BlockInfo;
use record::manifest::{self, Manifest};
use sys::numbers::{AT_FDCWD, EINVAL, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR, O_TRUNC};

const CHECKPOINT_SEQ: u64 = 1;
const WAL_FIRST: u64 = 1;
pub const LSN: u64 = 1;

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

pub fn finalize(prefix: &[u8], pages: &Pages, head: &BlockInfo, mut groups: Vec<(u32, Group)>, code_len: u64) -> Result<(), Error> {
    from_coil(io(sys::file::fsync(pages.fd)))?;
    let mut stale = WAL_FIRST;
    while wal::remove_segment(prefix, stale) {
        stale += 1;
    }
    let log = from_coil(Wal::create(prefix, WAL_FIRST, 1 << 20))?;
    drop(log);
    groups.sort_unstable_by_key(|(storage, group)| (*storage, group.start()));
    let roster = from_coil(gathered(groups.as_slice()))?;
    drop(groups);
    let mut meta = Vec::new();
    manifest::encode(&mut meta, CHECKPOINT_SEQ, LSN, &Manifest { head: *head, code_len, wal_first: WAL_FIRST });
    let id = map::fresh_id();
    from_coil(map::first_table(prefix, id, &Layout { live: pages.live(), roster: &roster }, 0))?;
    from_coil(map::first_record(prefix, id, LSN, pages.slots(), pagemap::record::WHOLE, meta.as_slice()))?;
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
