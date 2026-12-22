use crate::codec::{checksum, get_u32, get_u64, put_u32, put_u64};
use crate::cidx::{IndexFile, tag_of};
use crate::directory::Directory;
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
    directory: Directory,
    own: Option<IndexFile>,
    shared: Option<IndexFile>,
    own_indexed: bool,
}

fn blank() -> Slot {
    Slot { hash: [0u8; 32], offset: EMPTY, len: 0 }
}

fn padded(len: usize) -> u64 {
    ((ENTRY_HEADER + len + 7) & !7) as u64
}

pub struct IndexUpdate {
    file: IndexFile,
    first: u64,
    covered: u64,
    entries: Vec<(u64, u64)>,
}

impl IndexUpdate {
    pub fn write(&mut self) -> Result<(), Error> {
        self.file.persist(self.first, self.covered, self.entries.as_slice())
    }
}

impl CodeStore {
    pub fn open(fd: i32, durable_len: u64) -> Result<CodeStore, Error> {
        CodeStore::open_layered(fd, durable_len, -1, 0, None, None)
    }

    pub fn empty() -> CodeStore {
        CodeStore {
            fd: -1,
            base: -1,
            base_len: 0,
            len: 0,
            table: Vec::new(),
            count: 0,
            scratch: Vec::new(),
            directory: Directory::sized(0),
            own: None,
            shared: None,
            own_indexed: false,
        }
    }

    pub fn open_readonly(
        fd: i32,
        durable_len: u64,
        base: i32,
        base_len: u64,
        own_index: Option<&[u8]>,
        base_index: Option<&[u8]>,
    ) -> Result<CodeStore, Error> {
        let mut store = CodeStore::empty();
        store.fd = fd;
        store.base = base;
        store.base_len = base_len;
        if base < 0 {
            store.base_len = 0;
        }
        if durable_len < store.base_len {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        store.table.resize(1024, blank());
        let region = store.base_len;
        if let Some(path) = own_index {
            store.own = IndexFile::open(path, false)?;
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
        store.own_indexed = own_covered > region;
        store.fill_directory()?;
        store.own = None;
        store.shared = None;
        Ok(store)
    }

    pub fn advance_readonly(&mut self, new_len: u64) -> Result<(), Error> {
        if new_len <= self.len {
            return Ok(());
        }
        let old = self.len;
        self.scan(old, new_len)?;
        self.len = new_len;
        Ok(())
    }

    pub fn base_len(&self) -> u64 {
        self.base_len
    }

    pub fn open_layered(
        fd: i32,
        durable_len: u64,
        base: i32,
        base_len: u64,
        own_index: Option<&[u8]>,
        base_index: Option<&[u8]>,
    ) -> Result<CodeStore, Error> {
        let mut store = CodeStore::empty();
        store.fd = fd;
        store.base = base;
        store.base_len = base_len;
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
        store.own_indexed = own_covered > region;
        store.fill_directory()?;
        let _ = sysraw::file::expect_random(fd);
        if base >= 0 {
            let _ = sysraw::file::expect_random(base);
        }
        Ok(store)
    }

    fn fill_directory(&mut self) -> Result<(), Error> {
        let mut entries = 0u64;
        if let Some(index) = &self.shared {
            entries += index.count;
        }
        if let Some(index) = &self.own {
            entries += index.count;
        }
        loop {
            let mut directory = Directory::sized(entries);
            let mut fits = true;
            if let Some(index) = &self.shared {
                fits = directory.load(index, 0, self.base_len)?;
            }
            if self.own_indexed {
                if let Some(index) = &self.own {
                    fits = fits && directory.load(index, self.base_len, self.len)?;
                }
            }
            if fits {
                self.directory = directory;
                return Ok(());
            }
            entries = entries * 2 + 1;
        }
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

    fn entry_len(&self, offset: u64, header: &[u8]) -> Option<u32> {
        let len = get_u32(header, 32);
        if get_u64(header, 40) != checksum(&header[0..36]) || len as usize > MAX_CODE || offset + padded(len as usize) > self.len {
            return None;
        }
        Some(len)
    }

    pub fn accept(&self, hash: &[u8; 32], offset: u64, landed: &[u8], out: &mut Vec<u8>) -> bool {
        if landed.len() < ENTRY_HEADER || landed[0..32] != hash[0..32] {
            return false;
        }
        match self.entry_len(offset, &landed[0..ENTRY_HEADER]) {
            Some(len) if ENTRY_HEADER + len as usize <= landed.len() => {
                out.clear();
                out.extend_from_slice(&landed[ENTRY_HEADER..ENTRY_HEADER + len as usize]);
                true
            }
            _ => false,
        }
    }

    pub fn locate(&self, hash: &[u8; 32]) -> Option<u64> {
        if let Some((offset, _)) = self.lookup(hash) {
            return Some(offset);
        }
        let mut found: Option<u64> = None;
        self.directory.candidates(hash, |offset| {
            found = Some(offset);
            true
        });
        found
    }

    fn verify(&self, hash: &[u8; 32], offset: u64) -> Result<Option<(u64, u32)>, Error> {
        if offset + ENTRY_HEADER as u64 > self.len {
            return Ok(None);
        }
        let mut header = [0u8; ENTRY_HEADER];
        if read_full(self.source(offset), header.as_mut_slice(), offset)? != ENTRY_HEADER {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        if header[0..32] != hash[0..32] {
            return Ok(None);
        }
        match self.entry_len(offset, header.as_slice()) {
            Some(len) => Ok(Some((offset, len))),
            None => Err(Error::Corrupt(CORRUPT_CODE)),
        }
    }

    fn find(&self, hash: &[u8; 32]) -> Result<Option<(u64, u32)>, Error> {
        if let Some(found) = self.lookup(hash) {
            return Ok(Some(found));
        }
        let mut outcome: Result<Option<(u64, u32)>, Error> = Ok(None);
        self.directory.candidates(hash, |offset| {
            outcome = self.verify(hash, offset);
            match &outcome {
                Ok(None) => false,
                _ => true,
            }
        });
        outcome
    }

    pub fn persist_index(&mut self) -> Result<(), Error> {
        match self.take_index() {
            Some(mut update) => {
                let written = update.write();
                self.return_index(update, written)
            }
            None => Ok(()),
        }
    }

    pub fn take_index(&mut self) -> Option<IndexUpdate> {
        let file = self.own.take()?;
        let mut entries: Vec<(u64, u64)> = Vec::new();
        for slot in self.table.iter() {
            if slot.offset != EMPTY && slot.offset >= self.base_len {
                entries.push((tag_of(&slot.hash), slot.offset));
            }
        }
        Some(IndexUpdate { file, first: self.base_len, covered: self.len, entries })
    }

    pub fn return_index(&mut self, update: IndexUpdate, written: Result<(), Error>) -> Result<(), Error> {
        let IndexUpdate { file, first, covered, entries } = update;
        self.own = Some(file);
        written?;
        let mut keep: Vec<Slot> = Vec::new();
        for slot in self.table.iter() {
            if slot.offset != EMPTY && (slot.offset < first || slot.offset >= covered) {
                keep.push(*slot);
            }
        }
        self.own_indexed = true;
        let mut fits = self.directory.has_room(entries.len());
        for (tag, offset) in entries.iter() {
            fits = fits && self.directory.insert(*tag, *offset);
        }
        if !fits {
            self.fill_directory()?;
        }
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

    pub fn source(&self, offset: u64) -> i32 {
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

    pub fn contains(&self, hash: &[u8; 32]) -> Result<bool, Error> {
        Ok(self.find(hash)?.is_some())
    }

    pub fn code_len(&self, hash: &[u8; 32]) -> Result<Option<usize>, Error> {
        match self.find(hash)? {
            Some((_, len)) => Ok(Some(len as usize)),
            None => Ok(None),
        }
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<bool, Error> {
        if code.len() > MAX_CODE {
            return Err(Error::TooLarge);
        }
        if self.contains(hash)? {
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
        match self.find(hash)? {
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
