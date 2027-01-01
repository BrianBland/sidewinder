use ::record::code::{self, ENTRY_HEADER};
pub use ::record::code::MAX_CODE;
use crate::cidx::{IndexFile, tag_of};
use crate::io::{CORRUPT_CODE, Error, WRITE, io, read_full, write_all};
use ::record::directory::Directory;
use keyed::HashMap;

pub struct CodeStore {
    fd: i32,
    base: i32,
    base_len: u64,
    len: u64,
    fresh: HashMap<[u8; 32], (u64, u32)>,
    scratch: Vec<u8>,
    directory: Directory,
    own: Option<IndexFile>,
    shared: Option<IndexFile>,
    own_indexed: bool,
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

pub struct CodeBase {
    pub fd: i32,
    pub len: u64,
    pub index: Option<IndexFile>,
}

impl CodeStore {
    pub fn open(fd: i32, durable_len: u64) -> Result<CodeStore, Error> {
        CodeStore::open_to_append(fd, durable_len, None, None)
    }

    pub fn empty() -> CodeStore {
        CodeStore {
            fd: -1,
            base: -1,
            base_len: 0,
            len: 0,
            fresh: HashMap::default(),
            scratch: Vec::new(),
            directory: Directory::empty(),
            own: None,
            shared: None,
            own_indexed: false,
        }
    }

    pub fn advance_readonly(&mut self, new_len: u64) -> Result<(), Error> {
        if new_len > self.len {
            self.scan(self.len, new_len)?;
            self.len = new_len;
        }
        Ok(())
    }

    pub fn open_to_append(fd: i32, durable_len: u64, own: Option<IndexFile>, base: Option<CodeBase>) -> Result<CodeStore, Error> {
        let store = CodeStore::open_over(fd, durable_len, own, base)?;
        io(sys::file::ftruncate(fd, durable_len))?;
        let _ = sysraw::file::expect_random(fd);
        if store.base >= 0 {
            let _ = sysraw::file::expect_random(store.base);
        }
        Ok(store)
    }

    pub fn close_indexes(&mut self) {
        self.own = None;
        self.shared = None;
    }

    pub fn open_over(fd: i32, durable_len: u64, own: Option<IndexFile>, base: Option<CodeBase>) -> Result<CodeStore, Error> {
        let mut store = CodeStore::empty();
        (store.fd, store.len) = (fd, durable_len);
        let mut base_covered = 0u64;
        if let Some(base) = base {
            (store.base, store.base_len) = (base.fd, base.len);
            if let Some(index) = base.index.filter(|index| index.first == 0) {
                base_covered = index.covered.min(base.len);
                store.shared = Some(index);
            }
        }
        let region = store.base_len;
        if durable_len < region {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        let own_covered = own.as_ref().filter(|index| index.valid() && index.first == region && index.covered > region).map_or(region, |index| index.covered.min(durable_len));
        store.own = own;
        store.own_indexed = own_covered > region;
        store.scan(base_covered, region)?;
        store.scan(own_covered, durable_len)?;
        store.fill_directory()?;
        Ok(store)
    }

    fn fill_directory(&mut self) -> Result<(), Error> {
        let own = self.own.iter().filter(|_| self.own_indexed).map(|index| (index, self.base_len, self.len));
        let layers: Vec<(&IndexFile, u64, u64)> = self.shared.iter().map(|index| (index, 0, self.base_len)).chain(own).collect();
        let mut entries = layers.iter().try_fold(0u64, |sum, (index, _, _)| sum.checked_add(index.count)).ok_or(Error::Corrupt(CORRUPT_CODE))?;
        loop {
            let mut directory = Directory::sized(entries).ok_or(Error::Corrupt(CORRUPT_CODE))?;
            let mut fits = true;
            for (index, first, end) in layers.iter() {
                index.each(|tag, offset| fits = fits && (!(*first..*end).contains(&offset) || directory.insert(tag, offset)))?;
            }
            if fits {
                self.directory = directory;
                return Ok(());
            }
            entries = entries.checked_mul(2).and_then(|n| n.checked_add(1)).ok_or(Error::TooLarge)?;
        }
    }

    fn scan(&mut self, from: u64, to: u64) -> Result<(), Error> {
        let mut at = from;
        let mut header = [0u8; ENTRY_HEADER];
        while at < to {
            if read_full(self.source(at), header.as_mut_slice(), at)? != ENTRY_HEADER {
                return Err(Error::Corrupt(CORRUPT_CODE));
            }
            let (hash, len, next) = code::entry(&header, at, to).ok_or(Error::Corrupt(CORRUPT_CODE))?;
            self.fresh.entry(hash).or_insert((at, len));
            at = next;
        }
        if at != to {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        Ok(())
    }

    pub fn accept(&self, hash: &[u8; 32], offset: u64, landed: &[u8], out: &mut Vec<u8>) -> bool {
        let Some(bytes) = code::accept(hash, offset, self.len, landed) else {
            return false;
        };
        out.clear();
        out.extend_from_slice(bytes);
        true
    }

    pub fn locate(&self, hash: &[u8; 32]) -> Option<u64> {
        let mut found = self.fresh.get(hash).map(|(offset, _)| *offset);
        if found.is_none() {
            self.directory.candidates(hash, |offset| {
                found = Some(offset);
                true
            });
        }
        found
    }

    fn verify(&self, hash: &[u8; 32], offset: u64) -> Result<Option<(u64, u32)>, Error> {
        if self.len.saturating_sub(offset) < ENTRY_HEADER as u64 {
            return Ok(None);
        }
        let mut header = [0u8; ENTRY_HEADER];
        if read_full(self.source(offset), header.as_mut_slice(), offset)? != ENTRY_HEADER {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        if header[0..32] != hash[0..32] {
            return Ok(None);
        }
        match code::entry(&header, offset, self.len) {
            Some((_, len, _)) => Ok(Some((offset, len))),
            None => Err(Error::Corrupt(CORRUPT_CODE)),
        }
    }

    fn find(&self, hash: &[u8; 32]) -> Result<Option<(u64, u32)>, Error> {
        if let Some(found) = self.fresh.get(hash) {
            return Ok(Some(*found));
        }
        let mut outcome: Result<Option<(u64, u32)>, Error> = Ok(None);
        self.directory.candidates(hash, |offset| {
            outcome = self.verify(hash, offset);
            outcome != Ok(None)
        });
        outcome
    }

    pub fn take_index(&mut self) -> Option<IndexUpdate> {
        let file = self.own.take()?;
        let entries = self.fresh.iter().filter(|(_, (offset, _))| *offset >= self.base_len).map(|(hash, (offset, _))| (tag_of(hash), *offset)).collect();
        Some(IndexUpdate { file, first: self.base_len, covered: self.len, entries })
    }

    pub fn return_index(&mut self, update: IndexUpdate, written: Result<(), Error>) -> Result<(), Error> {
        let IndexUpdate { file, first, covered, entries } = update;
        self.own = Some(file);
        written?;
        self.own_indexed = true;
        if !self.directory.has_room(entries.len()) || !entries.iter().all(|(tag, offset)| self.directory.insert(*tag, *offset)) {
            self.fill_directory()?;
        }
        self.fresh.retain(|_, (offset, _)| !(first..covered).contains(offset));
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
        let count = |index: &Option<IndexFile>| index.as_ref().map_or(0, |index| index.count);
        (self.fresh.len(), count(&self.own), count(&self.shared))
    }

    pub fn contains(&self, hash: &[u8; 32]) -> Result<bool, Error> {
        Ok(self.find(hash)?.is_some())
    }

    pub fn code_len(&self, hash: &[u8; 32]) -> Result<Option<usize>, Error> {
        Ok(self.find(hash)?.map(|(_, len)| len as usize))
    }

    pub fn put(&mut self, hash: &[u8; 32], code: &[u8]) -> Result<bool, Error> {
        if code.len() > MAX_CODE {
            return Err(Error::TooLarge);
        }
        if self.contains(hash)? {
            return Ok(false);
        }
        code::encode(hash, code, &mut self.scratch).ok_or(Error::TooLarge)?;
        let end = self.len.checked_add(self.scratch.len() as u64).ok_or(Error::Full)?;
        write_all(self.fd, self.scratch.as_slice(), self.len)?;
        let offset = self.len;
        self.len = end;
        self.fresh.entry(*hash).or_insert((offset, code.len() as u32));
        Ok(true)
    }

    pub fn get(&self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        out.clear();
        let Some((offset, len)) = self.find(hash)? else { return Ok(false) };
        out.resize(len as usize, 0);
        if read_full(self.source(offset), out.as_mut_slice(), offset + ENTRY_HEADER as u64)? != len as usize {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        Ok(true)
    }
}

pub fn index_file(fd: i32, code_len: u64, prefix: &[u8]) -> Result<u64, Error> {
    let mut entries: Vec<(u64, u64)> = Vec::new();
    let mut at = 0u64;
    let mut header = [0u8; ENTRY_HEADER];
    while at < code_len {
        if read_full(fd, header.as_mut_slice(), at)? != ENTRY_HEADER {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        let (hash, _, next) = code::entry(&header, at, code_len).ok_or(Error::Corrupt(CORRUPT_CODE))?;
        entries.push((tag_of(&hash), at));
        at = next;
    }
    if at != code_len {
        return Err(Error::Corrupt(CORRUPT_CODE));
    }
    let mut index = IndexFile::open(prefix, WRITE)?.ok_or(Error::Missing)?;
    index.clear();
    index.persist(0, code_len, entries.as_slice())?;
    Ok(entries.len() as u64)
}
