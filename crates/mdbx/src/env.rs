use crate::format::{Error, META_COUNT, META_SIZE, MIN_PAGE_SIZE, Meta, PAGE_HEADER_SIZE, bytes_equal, le32, le64};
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
        let fd = match file::openat(AT_FDCWD, &path_with_nul, O_RDONLY | O_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(errno) => return Err(Error::Io(errno.0)),
        };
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
        if page_size < MIN_PAGE_SIZE || page_size > crate::format::MAX_PAGE_SIZE || page_size & (page_size - 1) != 0 {
            return Err(Error::UnsupportedPageSize);
        }
        Ok(page_size)
    }

    pub fn read_exact(&self, buffer: &mut [u8], offset: u64) -> Result<(), Error> {
        match self.source {
            Source::Memory(bytes) => {
                let length = buffer.len();
                if offset > bytes.len() as u64 || length > bytes.len() - offset as usize {
                    return Err(Error::ShortRead);
                }
                let start = offset as usize;
                buffer.copy_from_slice(&bytes[start..start + length]);
                Ok(())
            }
            Source::File(fd) => {
                let mut done = 0;
                while done < buffer.len() {
                    match file::pread(fd, &mut buffer[done..], offset + done as u64) {
                        Ok(0) => return Err(Error::ShortRead),
                        Ok(count) => done += count,
                        Err(errno) => {
                            if errno.0 != EINTR {
                                return Err(Error::Io(errno.0));
                            }
                        }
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
        if !bytes_equal(&first, &second) {
            return None;
        }
        match Meta::parse(&first, page) {
            Ok(meta) => {
                if meta.page_size == self.page_size {
                    Some(meta)
                } else {
                    None
                }
            }
            Err(_) => None,
        }
    }

    fn newest_meta(&self) -> Option<Snapshot> {
        let mut best: Option<Snapshot> = None;
        let mut page = 0;
        while page < META_COUNT {
            if let Some(meta) = self.read_meta(page) {
                let better = match best {
                    None => true,
                    Some(current) => {
                        meta.txnid > current.meta.txnid
                            || (meta.txnid == current.meta.txnid && meta.steady && !current.meta.steady)
                    }
                };
                if better {
                    best = Some(Snapshot { meta, meta_page: page });
                }
            }
            page += 1;
        }
        best
    }

    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        let mut attempt = 0;
        while attempt < SNAPSHOT_ATTEMPTS {
            if let Some(first) = self.newest_meta() {
                if let Some(second) = self.newest_meta() {
                    if first == second {
                        return Ok(first);
                    }
                }
            }
            attempt += 1;
        }
        Err(Error::NoValidMeta)
    }

    pub fn is_current(&self, snapshot: &Snapshot) -> Result<bool, Error> {
        let newest = self.snapshot()?;
        Ok(newest.meta.txnid == snapshot.meta.txnid && newest.meta_page == snapshot.meta_page)
    }
}
