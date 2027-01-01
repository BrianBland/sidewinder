use crate::format::{Error, META_COUNT, META_SIZE, Meta, PAGE_HEADER_SIZE, is_page_size, le32, le64};
use sys::file;
use sys::numbers::{AT_FDCWD, EINTR, O_CLOEXEC, O_RDONLY};

const META_PROBE_SIZE: usize = PAGE_HEADER_SIZE + META_SIZE;
const SNAPSHOT_ATTEMPTS: usize = 16;

enum Source<'a> {
    File(i32),
    Memory(&'a [u8]),
}

pub struct Env<'a> {
    source: Source<'a>,
    page_size: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub meta: Meta,
    pub meta_page: u32,
}

impl<'a> Drop for Env<'a> {
    fn drop(&mut self) {
        if let Source::File(fd) = self.source {
            let _ = file::close(fd);
        }
    }
}

impl<'a> Env<'a> {
    pub fn open(path: &[u8]) -> Result<Env<'static>, Error> {
        let mut path_with_nul: Vec<u8> = Vec::with_capacity(path.len() + 1);
        path_with_nul.extend_from_slice(path);
        path_with_nul.push(0);
        let fd = file::openat(AT_FDCWD, &path_with_nul, O_RDONLY | O_CLOEXEC, 0).map_err(|errno| Error::Io(errno.0))?;
        let mut env = Env { source: Source::File(fd), page_size: 0 };
        env.page_size = env.probe_page_size()?;
        Ok(env)
    }

    pub fn from_bytes(bytes: &'a [u8]) -> Result<Env<'a>, Error> {
        let mut env = Env { source: Source::Memory(bytes), page_size: 0 };
        env.page_size = env.probe_page_size()?;
        Ok(env)
    }

    pub fn page_size(&self) -> usize {
        self.page_size
    }

    fn probe_page_size(&self) -> Result<usize, Error> {
        let mut probe = [0u8; META_PROBE_SIZE];
        self.read_exact(&mut probe, 0)?;
        if le64(&probe, PAGE_HEADER_SIZE) >> 8 != crate::format::MAGIC {
            return Err(Error::NotMdbx);
        }
        let page_size = le32(&probe, PAGE_HEADER_SIZE + 44) as usize;
        if !is_page_size(page_size) {
            return Err(Error::UnsupportedPageSize);
        }
        Ok(page_size)
    }

    pub fn read_exact(&self, buffer: &mut [u8], offset: u64) -> Result<(), Error> {
        match self.source {
            Source::Memory(bytes) => {
                let rest = usize::try_from(offset).ok().and_then(|start| bytes.get(start..)).ok_or(Error::ShortRead)?;
                buffer.copy_from_slice(rest.get(..buffer.len()).ok_or(Error::ShortRead)?);
                Ok(())
            }
            Source::File(fd) => {
                let mut done = 0;
                while done < buffer.len() {
                    match file::pread(fd, &mut buffer[done..], offset + done as u64) {
                        Ok(0) => return Err(Error::ShortRead),
                        Ok(count) => done += count,
                        Err(errno) if errno.0 == EINTR => {}
                        Err(errno) => return Err(Error::Io(errno.0)),
                    }
                }
                Ok(())
            }
        }
    }

    pub fn read_pages(&self, snapshot: &Snapshot, page: u32, buffer: &mut [u8]) -> Result<(), Error> {
        let count = buffer.len() / self.page_size;
        let limit = snapshot.meta.first_unallocated;
        if page < META_COUNT || page >= limit || count as u64 > (limit - page) as u64 || count * self.page_size != buffer.len() {
            return Err(Error::PageOutOfRange);
        }
        self.read_exact(buffer, page as u64 * self.page_size as u64)
    }

    fn read_meta(&self, page: u32) -> Option<Meta> {
        let mut first = [0u8; META_PROBE_SIZE];
        let mut second = [0u8; META_PROBE_SIZE];
        let offset = page as u64 * self.page_size as u64;
        if self.read_exact(&mut first, offset).is_err() || self.read_exact(&mut second, offset).is_err() {
            return None;
        }
        if first != second {
            return None;
        }
        Meta::parse(&first, page).ok().filter(|meta| meta.page_size == self.page_size)
    }

    fn newest_meta(&self) -> Option<Snapshot> {
        let found = (0..META_COUNT).rev().filter_map(|page| self.read_meta(page).map(|meta| Snapshot { meta, meta_page: page }));
        found.max_by_key(|snapshot| (snapshot.meta.txnid, snapshot.meta.steady))
    }

    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        for _ in 0..SNAPSHOT_ATTEMPTS {
            let first = self.newest_meta();
            if let Some(snapshot) = first.filter(|_| first == self.newest_meta()) {
                return Ok(snapshot);
            }
        }
        Err(Error::NoValidMeta)
    }
}
