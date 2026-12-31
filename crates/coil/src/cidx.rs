pub use ::record::cidx::{ENTRY, HEADER, INDEX_MAGIC, MIN_SLOTS, tag_of};
use ::record::cidx::{decode_header, encode_header, encode_pair, pair, position, table_bytes};
use crate::io::{CORRUPT_CODE, Error, copy_bytes, io, read_full, write_all};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};

const CHUNK_SLOTS: usize = 1 << 16;
const WINDOW_SLOTS: usize = 32;

struct Window {
    base: Option<u64>,
    bytes: [u8; WINDOW_SLOTS * ENTRY],
}

pub struct IndexFile {
    fd: i32,
    pub first: u64,
    pub covered: u64,
    pub slots: u64,
    pub count: u64,
    writable: bool,
}

impl Drop for IndexFile {
    fn drop(&mut self) {
        let _ = sys::file::close(self.fd);
    }
}

impl IndexFile {
    pub fn open(path_with_nul: &[u8], writable: bool) -> Result<Option<IndexFile>, Error> {
        let flags = if writable { O_RDWR | O_CREAT | O_CLOEXEC } else { O_RDONLY | O_CLOEXEC };
        let fd = match sys::file::openat(AT_FDCWD, path_with_nul, flags, 0o644) {
            Ok(fd) => fd,
            Err(errno) => {
                if errno.0 == ENOENT && !writable {
                    return Ok(None);
                }
                return Err(Error::Io(errno.0));
            }
        };
        let mut index = IndexFile { fd, first: 0, covered: 0, slots: 0, count: 0, writable };
        let mut head = [0u8; HEADER];
        let got = read_full(fd, head.as_mut_slice(), 0)?;
        let size = io(sysraw::file::size(fd))?;
        if got != HEADER {
            return Ok(if writable { Some(index) } else { None });
        }
        let Some((first, covered, slots, count)) = decode_header(&head, size) else {
            return Ok(if writable { Some(index) } else { None });
        };
        index.first = first;
        index.covered = covered;
        index.slots = slots;
        index.count = count;
        Ok(Some(index))
    }

    pub fn clear(&mut self) {
        self.slots = 0;
        self.count = 0;
    }

    pub fn valid(&self) -> bool {
        self.slots != 0
    }

    fn place(&self, tag: u64, offset: u64, seen: &mut Window) -> Result<u64, Error> {
        let mask = self.slots - 1;
        let mut slot = tag & mask;
        for _ in 0..self.slots {
            let base = slot & !(WINDOW_SLOTS as u64 - 1);
            if seen.base != Some(base) {
                if read_full(self.fd, seen.bytes.as_mut_slice(), position(base).ok_or(Error::Corrupt(CORRUPT_CODE))?)? != WINDOW_SLOTS * ENTRY {
                    return Err(Error::Corrupt(CORRUPT_CODE));
                }
                seen.base = Some(base);
            }
            let (held, stored) = pair(&seen.bytes, (slot - base) as usize).ok_or(Error::Corrupt(CORRUPT_CODE))?;
            if held == 0 || (held == tag && stored == offset) {
                return Ok(slot);
            }
            slot = (slot + 1) & mask;
        }
        Err(Error::Corrupt(CORRUPT_CODE))
    }

    pub fn each<F: FnMut(u64, u64)>(&self, mut visit: F) -> Result<(), Error> {
        let mut chunk = Vec::new();
        chunk.resize(CHUNK_SLOTS * ENTRY, 0u8);
        let mut slot = 0u64;
        while slot < self.slots {
            let left = self.slots - slot;
            let count = if left < CHUNK_SLOTS as u64 { left as usize } else { CHUNK_SLOTS };
            let bytes = chunk.get_mut(0..count * ENTRY).ok_or(Error::TooLarge)?;
            if read_full(self.fd, bytes, position(slot).ok_or(Error::Corrupt(CORRUPT_CODE))?)? != count * ENTRY {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let mut at = 0usize;
            while at < count {
                let (tag, offset) = pair(bytes, at).ok_or(Error::Corrupt(CORRUPT_CODE))?;
                if tag != 0 {
                    visit(tag, offset);
                }
                at += 1;
            }
            slot += count as u64;
        }
        Ok(())
    }

    fn rewrite(&mut self, first: u64, entries: &[(u64, u64)], keep: bool) -> Result<(), Error> {
        let mut table: Vec<(u64, u64)> = Vec::new();
        if keep {
            self.each(|tag, offset| table.push((tag, offset)))?;
        }
        table.extend_from_slice(entries);
        let (slots, bytes) = table_bytes(table.as_slice()).ok_or(Error::TooLarge)?;
        io(sys::file::ftruncate(self.fd, 0))?;
        write_all(self.fd, bytes.as_slice(), HEADER as u64)?;
        io(sys::file::fsync(self.fd))?;
        self.first = first;
        self.covered = first;
        self.slots = slots;
        self.count = table.len() as u64;
        Ok(())
    }

    pub fn persist(&mut self, first: u64, covered: u64, entries: &[(u64, u64)]) -> Result<(), Error> {
        if !self.writable {
            return Err(Error::Io(9));
        }
        if !self.valid() || self.first != first {
            self.rewrite(first, entries, false)?;
        } else if self.count.checked_add(entries.len() as u64).ok_or(Error::TooLarge)? >= self.slots / 2 {
            self.rewrite(first, entries, true)?;
        } else if entries.len() > 0 {
            let mut seen = Window { base: None, bytes: [0u8; WINDOW_SLOTS * ENTRY] };
            for &(tag, offset) in entries.iter() {
                let slot = self.place(tag, offset, &mut seen)?;
                let pair = encode_pair(tag, offset);
                write_all(self.fd, pair.as_slice(), position(slot).ok_or(Error::Corrupt(CORRUPT_CODE))?)?;
                let at = (slot % WINDOW_SLOTS as u64) as usize * ENTRY;
                let target = seen.bytes.get_mut(at..at + ENTRY).ok_or(Error::Corrupt(CORRUPT_CODE))?;
                copy_bytes(target, pair.as_slice()).ok_or(Error::Corrupt(CORRUPT_CODE))?;
            }
            self.count += entries.len() as u64;
            io(sys::file::fsync(self.fd))?;
        }
        let head = encode_header(first, covered, self.slots, self.count);
        write_all(self.fd, head.as_slice(), 0)?;
        io(sys::file::fsync(self.fd))?;
        self.covered = covered;
        Ok(())
    }
}
