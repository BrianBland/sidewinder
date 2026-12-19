use crate::codec::{checksum, get_u32, get_u64, put_u32, put_u64};
use crate::io::{CORRUPT_CODE, Error, io, read_full, write_all};

const ENTRY_HEADER: usize = 48;
const EMPTY: u64 = 0xffff_ffff_ffff_ffff;
pub const MAX_CODE: usize = 1 << 24;

#[derive(Clone, Copy)]
struct Slot {
    hash: [u8; 32],
    offset: u64,
    len: u32,
}

pub struct CodeStore {
    fd: i32,
    base: i32,
    base_len: u64,
    len: u64,
    table: Vec<Slot>,
    count: usize,
    scratch: Vec<u8>,
}

fn blank() -> Slot {
    Slot { hash: [0u8; 32], offset: EMPTY, len: 0 }
}

fn padded(len: usize) -> u64 {
    ((ENTRY_HEADER + len + 7) & !7) as u64
}

impl CodeStore {
    pub fn open(fd: i32, durable_len: u64) -> Result<CodeStore, Error> {
        CodeStore::open_layered(fd, durable_len, -1, 0)
    }

    pub fn open_layered(fd: i32, durable_len: u64, base: i32, base_len: u64) -> Result<CodeStore, Error> {
        let mut store = CodeStore { fd, base, base_len, len: 0, table: Vec::new(), count: 0, scratch: Vec::new() };
        if base < 0 {
            store.base_len = 0;
        }
        if durable_len < store.base_len {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        store.table.resize(1024, blank());
        io(sys::file::ftruncate(fd, durable_len))?;
        let mut header = [0u8; ENTRY_HEADER];
        while store.len < durable_len {
            if read_full(store.source(store.len), header.as_mut_slice(), store.len)? != ENTRY_HEADER {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let len = get_u32(header.as_slice(), 32) as usize;
            if len > MAX_CODE || get_u64(header.as_slice(), 40) != checksum(&header[0..36]) {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&header[0..32]);
            store.index(&hash, store.len, len as u32);
            store.len += padded(len);
        }
        if store.len != durable_len {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        Ok(store)
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    fn source(&self, offset: u64) -> i32 {
        if offset < self.base_len { self.base } else { self.fd }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn count(&self) -> usize {
        self.count
    }

    fn home(&self, hash: &[u8; 32]) -> usize {
        get_u64(hash.as_slice(), 0) as usize & (self.table.len() - 1)
    }

    fn lookup(&self, hash: &[u8; 32]) -> Option<(u64, u32)> {
        let mut at = self.home(hash);
        loop {
            let slot = &self.table[at];
            if slot.offset == EMPTY {
                return None;
            }
            if slot.hash == *hash {
                return Some((slot.offset, slot.len));
            }
            at = (at + 1) & (self.table.len() - 1);
        }
    }

    fn place(&mut self, slot: Slot) {
        let mut at = self.home(&slot.hash);
        while self.table[at].offset != EMPTY {
            at = (at + 1) & (self.table.len() - 1);
        }
        self.table[at] = slot;
    }

    fn index(&mut self, hash: &[u8; 32], offset: u64, len: u32) {
        if self.lookup(hash).is_some() {
            return;
        }
        if (self.count + 1) * 2 > self.table.len() {
            let mut larger = Vec::new();
            larger.resize(self.table.len() * 2, blank());
            let old = std::mem::replace(&mut self.table, larger);
            let mut i = 0usize;
            while i < old.len() {
                if old[i].offset != EMPTY {
                    self.place(old[i]);
                }
                i += 1;
            }
        }
        self.place(Slot { hash: *hash, offset, len });
        self.count += 1;
    }

    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.lookup(hash).is_some()
    }

    pub fn code_len(&self, hash: &[u8; 32]) -> Option<usize> {
        match self.lookup(hash) {
            Some((_, len)) => Some(len as usize),
            None => None,
        }
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<bool, Error> {
        if code.len() > MAX_CODE {
            return Err(Error::TooLarge);
        }
        if self.lookup(hash).is_some() {
            return Ok(false);
        }
        let total = padded(code.len()) as usize;
        self.scratch.clear();
        self.scratch.resize(total, 0);
        self.scratch[0..32].copy_from_slice(hash.as_slice());
        put_u32(self.scratch.as_mut_slice(), 32, code.len() as u32);
        let sum = checksum(&self.scratch[0..36]);
        put_u64(self.scratch.as_mut_slice(), 40, sum);
        self.scratch[ENTRY_HEADER..ENTRY_HEADER + code.len()].copy_from_slice(code);
        write_all(self.fd, self.scratch.as_slice(), self.len)?;
        let offset = self.len;
        self.len += total as u64;
        self.index(hash, offset, code.len() as u32);
        Ok(true)
    }

    pub fn get(&self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        out.clear();
        match self.lookup(hash) {
            Some((offset, len)) => {
                out.resize(len as usize, 0);
                if read_full(self.source(offset), out.as_mut_slice(), offset + ENTRY_HEADER as u64)? != len as usize {
                    return Err(Error::Corrupt(CORRUPT_CODE));
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }
}
