use crate::codec::{checksum, get_u64, put_u64};
use crate::io::{CORRUPT_CODE, Error, io, read_full, write_all};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR};

pub const INDEX_MAGIC: u64 = 0x3158_4449_4c49_4f43;
pub const HEADER: usize = 64;
pub const ENTRY: usize = 16;
pub const MIN_SLOTS: u64 = 1024;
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

pub fn tag_of(hash: &[u8; 32]) -> u64 {
    let tag = get_u64(hash.as_slice(), 0);
    if tag == 0 { 1 } else { tag }
}

fn encode_header(first: u64, covered: u64, slots: u64, count: u64) -> [u8; HEADER] {
    let mut head = [0u8; HEADER];
    put_u64(head.as_mut_slice(), 0, INDEX_MAGIC);
    put_u64(head.as_mut_slice(), 8, first);
    put_u64(head.as_mut_slice(), 16, covered);
    put_u64(head.as_mut_slice(), 24, slots);
    put_u64(head.as_mut_slice(), 32, count);
    let sum = checksum(&head[0..40]);
    put_u64(head.as_mut_slice(), 40, sum);
    head
}

fn slots_for(entries: u64) -> u64 {
    let mut slots = MIN_SLOTS;
    while slots < entries * 2 + 2 {
        slots *= 2;
    }
    slots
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
        if got != HEADER || get_u64(head.as_slice(), 0) != INDEX_MAGIC || get_u64(head.as_slice(), 40) != checksum(&head[0..40]) {
            return Ok(if writable { Some(index) } else { None });
        }
        let slots = get_u64(head.as_slice(), 24);
        if slots < MIN_SLOTS || slots & (slots - 1) != 0 || size != HEADER as u64 + slots * ENTRY as u64 {
            return Ok(if writable { Some(index) } else { None });
        }
        index.first = get_u64(head.as_slice(), 8);
        index.covered = get_u64(head.as_slice(), 16);
        index.slots = slots;
        index.count = get_u64(head.as_slice(), 32);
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
                if read_full(self.fd, seen.bytes.as_mut_slice(), HEADER as u64 + base * ENTRY as u64)? != WINDOW_SLOTS * ENTRY {
                    return Err(Error::Corrupt(CORRUPT_CODE));
                }
                seen.base = Some(base);
            }
            let at = (slot - base) as usize * ENTRY;
            let held = get_u64(seen.bytes.as_slice(), at);
            if held == 0 || (held == tag && get_u64(seen.bytes.as_slice(), at + 8) == offset) {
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
            let bytes = &mut chunk[0..count * ENTRY];
            if read_full(self.fd, bytes, HEADER as u64 + slot * ENTRY as u64)? != count * ENTRY {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let mut at = 0usize;
            while at < count {
                let tag = get_u64(bytes, at * ENTRY);
                if tag != 0 {
                    visit(tag, get_u64(bytes, at * ENTRY + 8));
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
        let slots = slots_for(table.len() as u64);
        let mut bytes = Vec::new();
        bytes.resize(HEADER + slots as usize * ENTRY, 0u8);
        let mask = slots - 1;
        let mut index = 0usize;
        while index < table.len() {
            let (tag, offset) = table[index];
            let mut slot = tag & mask;
            while get_u64(bytes.as_slice(), HEADER + slot as usize * ENTRY) != 0 {
                slot = (slot + 1) & mask;
            }
            put_u64(bytes.as_mut_slice(), HEADER + slot as usize * ENTRY, tag);
            put_u64(bytes.as_mut_slice(), HEADER + slot as usize * ENTRY + 8, offset);
            index += 1;
        }
        io(sys::file::ftruncate(self.fd, 0))?;
        write_all(self.fd, &bytes[HEADER..bytes.len()], HEADER as u64)?;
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
        } else if (self.count + entries.len() as u64) * 2 + 2 > self.slots {
            self.rewrite(first, entries, true)?;
        } else if entries.len() > 0 {
            let mut seen = Window { base: None, bytes: [0u8; WINDOW_SLOTS * ENTRY] };
            let mut index = 0usize;
            while index < entries.len() {
                let (tag, offset) = entries[index];
                let slot = self.place(tag, offset, &mut seen)?;
                let mut pair = [0u8; ENTRY];
                put_u64(pair.as_mut_slice(), 0, tag);
                put_u64(pair.as_mut_slice(), 8, offset);
                write_all(self.fd, pair.as_slice(), HEADER as u64 + slot * ENTRY as u64)?;
                seen.bytes[(slot % WINDOW_SLOTS as u64) as usize * ENTRY..][..ENTRY].copy_from_slice(pair.as_slice());
                index += 1;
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
