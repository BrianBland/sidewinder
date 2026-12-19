use crate::codec::{checksum, get_u32, get_u64, put_u32, put_u64};
use crate::cidx::{IndexFile, tag_of};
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
    own: Option<IndexFile>,
    shared: Option<IndexFile>,
}

fn blank() -> Slot {
    Slot { hash: [0u8; 32], offset: EMPTY, len: 0 }
}

fn padded(len: usize) -> u64 {
    ((ENTRY_HEADER + len + 7) & !7) as u64
}

impl CodeStore {
    pub fn open(fd: i32, durable_len: u64) -> Result<CodeStore, Error> {
        CodeStore::open_layered(fd, durable_len, -1, 0, None, None)
    }

    pub fn open_layered(
        fd: i32,
        durable_len: u64,
        base: i32,
        base_len: u64,
        own_index: Option<&[u8]>,
        base_index: Option<&[u8]>,
    ) -> Result<CodeStore, Error> {
        let mut store = CodeStore {
            fd,
            base,
            base_len,
            len: 0,
            table: Vec::new(),
            count: 0,
            scratch: Vec::new(),
            own: None,
            shared: None,
        };
        if base < 0 {
            store.base_len = 0;
        }
        if durable_len < store.base_len {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        store.table.resize(1024, blank());
        io(sys::file::ftruncate(fd, durable_len))?;
        let region = store.base_len;
        if let Some(path) = own_index {
            store.own = IndexFile::open(path, true)?;
        }
        let mut own_covered = region;
        if let Some(index) = &store.own {
            if index.valid() && index.first == region && index.covered > region {
                own_covered = if index.covered < durable_len { index.covered } else { durable_len };
            }
        }
        let mut base_covered = 0u64;
        if base >= 0 {
            if let Some(path) = base_index {
                if let Some(index) = IndexFile::open(path, false)? {
                    if index.first == 0 {
                        base_covered = if index.covered < region { index.covered } else { region };
                        store.shared = Some(index);
                    }
                }
            }
        }
        store.scan(base_covered, region)?;
        store.scan(own_covered, durable_len)?;
        store.len = durable_len;
        Ok(store)
    }

    fn scan(&mut self, from: u64, to: u64) -> Result<(), Error> {
        let mut at = from;
        let mut header = [0u8; ENTRY_HEADER];
        while at < to {
            if read_full(self.source(at), header.as_mut_slice(), at)? != ENTRY_HEADER {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let len = get_u32(header.as_slice(), 32) as usize;
            if len > MAX_CODE || get_u64(header.as_slice(), 40) != checksum(&header[0..36]) {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&header[0..32]);
            self.index(&hash, at, len as u32);
            at += padded(len);
        }
        if at != to {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        Ok(())
    }

    fn verify(&self, hash: &[u8; 32], offset: u64) -> Option<u32> {
        if offset >= self.len {
            return None;
        }
        let mut header = [0u8; ENTRY_HEADER];
        match read_full(self.source(offset), header.as_mut_slice(), offset) {
            Ok(got) => {
                if got != ENTRY_HEADER || header[0..32] != hash[0..32] || get_u64(header.as_slice(), 40) != checksum(&header[0..36]) {
                    return None;
                }
                let len = get_u32(header.as_slice(), 32);
                if len as usize > MAX_CODE || offset + padded(len as usize) > self.len {
                    return None;
                }
                Some(len)
            }
            Err(_) => None,
        }
    }

    fn find(&self, hash: &[u8; 32]) -> Option<(u64, u32)> {
        if let Some(found) = self.lookup(hash) {
            return Some(found);
        }
        let mut found: Option<(u64, u32)> = None;
        if let Some(index) = &self.own {
            index.candidates(hash, |offset| match self.verify(hash, offset) {
                Some(len) => {
                    found = Some((offset, len));
                    true
                }
                None => false,
            });
        }
        if found.is_some() {
            return found;
        }
        if let Some(index) = &self.shared {
            index.candidates(hash, |offset| {
                if offset >= self.base_len {
                    return false;
                }
                match self.verify(hash, offset) {
                    Some(len) => {
                        found = Some((offset, len));
                        true
                    }
                    None => false,
                }
            });
        }
        found
    }

    pub fn persist_index(&mut self) -> Result<(), Error> {
        let region = self.base_len;
        let covered = self.len;
        let mut entries: Vec<(u64, u64)> = Vec::new();
        let mut keep: Vec<Slot> = Vec::new();
        let mut at = 0usize;
        while at < self.table.len() {
            let slot = self.table[at];
            if slot.offset != EMPTY {
                if slot.offset >= region {
                    entries.push((tag_of(&slot.hash), slot.offset));
                } else {
                    keep.push(slot);
                }
            }
            at += 1;
        }
        let index = match &mut self.own {
            Some(index) => index,
            None => return Ok(()),
        };
        index.persist(region, covered, entries.as_slice())?;
        self.table.clear();
        self.table.resize(1024, blank());
        self.count = 0;
        let mut index = 0usize;
        while index < keep.len() {
            let slot = keep[index];
            self.index(&slot.hash, slot.offset, slot.len);
            index += 1;
        }
        Ok(())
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

    pub fn layers(&self) -> (usize, u64, u64) {
        let own = match &self.own {
            Some(index) => index.count,
            None => 0,
        };
        let shared = match &self.shared {
            Some(index) => index.count,
            None => 0,
        };
        (self.count, own, shared)
    }

    pub fn count(&self) -> usize {
        let mut total = self.count as u64;
        if let Some(index) = &self.own {
            total += index.count;
        }
        if let Some(index) = &self.shared {
            total += index.count;
        }
        total as usize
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
        self.find(hash).is_some()
    }

    pub fn code_len(&self, hash: &[u8; 32]) -> Option<usize> {
        match self.find(hash) {
            Some((_, len)) => Some(len as usize),
            None => None,
        }
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<bool, Error> {
        if code.len() > MAX_CODE {
            return Err(Error::TooLarge);
        }
        if self.find(hash).is_some() {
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
        match self.find(hash) {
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

pub fn index_file(fd: i32, code_len: u64, index_path: &[u8]) -> Result<u64, Error> {
    let mut entries: Vec<(u64, u64)> = Vec::new();
    let mut at = 0u64;
    let mut header = [0u8; ENTRY_HEADER];
    while at < code_len {
        if read_full(fd, header.as_mut_slice(), at)? != ENTRY_HEADER {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        let len = get_u32(header.as_slice(), 32) as usize;
        if len > MAX_CODE || get_u64(header.as_slice(), 40) != checksum(&header[0..36]) {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&header[0..32]);
        entries.push((tag_of(&hash), at));
        at += padded(len);
    }
    if at != code_len {
        return Err(Error::Corrupt(CORRUPT_CODE));
    }
    let mut index = match IndexFile::open(index_path, true)? {
        Some(index) => index,
        None => return Err(Error::Missing),
    };
    index.clear();
    index.persist(0, code_len, entries.as_slice())?;
    Ok(entries.len() as u64)
}
