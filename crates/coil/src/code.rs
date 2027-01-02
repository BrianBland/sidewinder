use std::sync::{Arc, Mutex};

use ::record::code::{self, Body, DICTIONARY_HASH, ENTRY_HEADER, Entry};
pub use ::record::code::MAX_CODE;
use ::record::directory::Directory;
use keyed::{HashMap, HashSet};
use zstd::{Dictionary, Past};

use crate::cidx::{IndexFile, tag_of};
use crate::io::{CORRUPT_CODE, Error, WRITE, io, locked, read_full, write_all};
use crate::packer::{self, Code, Pace, Packer};

const FIRST_READ: usize = 4096;

type Dictionaries = HashMap<u64, Arc<Dictionary>>;

pub struct CodeStore {
    fd: i32,
    base: i32,
    base_len: u64,
    len: u64,
    fresh: HashMap<[u8; 32], u64>,
    dictionaries: Mutex<Dictionaries>,
    packer: Packer,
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
    pub fn empty() -> CodeStore {
        CodeStore {
            fd: -1,
            base: -1,
            base_len: 0,
            len: 0,
            fresh: HashMap::default(),
            dictionaries: Mutex::default(),
            packer: Packer::new(Pace::Live, packer::SAMPLE, None),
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

    pub fn open_to_append(fd: i32, durable_len: u64, mut own: Option<IndexFile>, base: Option<CodeBase>, sample: usize) -> Result<CodeStore, Error> {
        if let Some(index) = own.as_mut().filter(|index| index.valid()) {
            index.cut(durable_len)?;
        }
        let mut store = CodeStore::open_over(fd, durable_len, own, base)?;
        store.packer = Packer::new(Pace::Live, sample, store.newest_dictionary()?);
        store.recall()?;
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

    fn entry(&self, offset: u64, end: u64) -> Result<Entry, Error> {
        let mut header = [0u8; ENTRY_HEADER];
        if read_full(self.source(offset), header.as_mut_slice(), offset)? != ENTRY_HEADER {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        code::entry(&header, offset, end).ok_or(Error::Corrupt(CORRUPT_CODE))
    }

    fn read(&self, offset: u64) -> Result<(Entry, Vec<u8>), Error> {
        let mut bytes = vec![0u8; FIRST_READ];
        let got = read_full(self.source(offset), &mut bytes, offset)?;
        bytes.truncate(got);
        let entry = code::entry(&bytes, offset, self.len).ok_or(Error::Corrupt(CORRUPT_CODE))?;
        let end = ENTRY_HEADER + entry.len as usize;
        let mut rest = vec![0u8; end.saturating_sub(got)];
        if read_full(self.source(offset), &mut rest, offset.saturating_add(got as u64))? != rest.len() {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        bytes.append(&mut rest);
        let body = bytes.get(ENTRY_HEADER..end).ok_or(Error::Corrupt(CORRUPT_CODE))?;
        Ok((entry, body.to_vec()))
    }

    fn recall(&mut self) -> Result<(), Error> {
        let Some(due) = self.packer.missed(self.len) else { return Ok(()) };
        let mut places: Vec<u64> = self.fresh.values().copied().collect();
        for index in self.own.iter().filter(|_| self.own_indexed).chain(&self.shared) {
            index.each(|_, offset| places.push(offset))?;
        }
        places.retain(|place| (due..self.len).contains(place));
        places.sort_unstable();
        places.dedup();
        for place in places {
            if !self.relearn(place)? {
                break;
            }
        }
        Ok(())
    }

    fn relearn(&mut self, place: u64) -> Result<bool, Error> {
        let (entry, bytes) = self.read(place)?;
        if entry.body == Body::Dictionary {
            return Ok(true);
        }
        let mut code = Vec::new();
        self.unpack(entry.body, &bytes, &mut code)?;
        Ok(self.packer.recall((entry.hash, &code), self.len))
    }

    fn newest_dictionary(&self) -> Result<Option<(u64, Past)>, Error> {
        let mut places: Vec<u64> = self.fresh.get(&DICTIONARY_HASH).copied().into_iter().collect();
        self.directory.candidates(&DICTIONARY_HASH, |offset| {
            places.push(offset);
            false
        });
        places.sort_unstable();
        for place in places.into_iter().rev() {
            if self.entry(place, self.len)?.body == Body::Dictionary {
                return Ok(Past::parse(&self.read(place)?.1).map(|past| (place, past)));
            }
        }
        Ok(None)
    }

    fn dictionary(&self, place: u64) -> Result<Arc<Dictionary>, Error> {
        let mut known = locked(self.dictionaries.lock());
        if let Some(dictionary) = known.get(&place) {
            return Ok(Arc::clone(dictionary));
        }
        let (entry, bytes) = self.read(place)?;
        let dictionary = Dictionary::parse(&bytes).ok().filter(|_| entry.body == Body::Dictionary).ok_or(Error::Corrupt(CORRUPT_CODE))?;
        Ok(Arc::clone(known.entry(place).or_insert(Arc::new(dictionary))))
    }

    fn unpack(&self, body: Body, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        out.clear();
        match body {
            Body::Plain => {
                out.extend_from_slice(bytes);
                Ok(())
            }
            Body::Packed { dictionary } => zstd::decompress(bytes, Some(&*self.dictionary(dictionary)?), MAX_CODE, out).ok().ok_or(Error::Corrupt(CORRUPT_CODE)),
            Body::Dictionary => Err(Error::Corrupt(CORRUPT_CODE)),
        }
    }

    fn scan(&mut self, from: u64, to: u64) -> Result<(), Error> {
        let mut at = from;
        while at < to {
            let entry = self.entry(at, to)?;
            self.fresh.insert(entry.hash, at);
            at = entry.next;
        }
        if at != to {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        Ok(())
    }

    pub fn accept(&self, hash: &[u8; 32], offset: u64, landed: &[u8], out: &mut Vec<u8>) -> Result<bool, Error> {
        match code::accept(hash, offset, self.len, landed) {
            Some((body, bytes)) => self.unpack(body, bytes, out).map(|()| true),
            None => self.get(hash, out),
        }
    }

    pub fn locate(&self, hash: &[u8; 32]) -> Option<u64> {
        let mut found = self.fresh.get(hash).copied();
        if found.is_none() {
            self.directory.candidates(hash, |offset| {
                found = Some(offset);
                true
            });
        }
        found
    }

    fn search<T>(&self, hash: &[u8; 32], look: impl Fn(u64) -> Result<Option<T>, Error>) -> Result<Option<T>, Error> {
        if let Some(offset) = self.fresh.get(hash) {
            return look(*offset);
        }
        let mut found = Ok(None);
        self.directory.candidates(hash, |offset| {
            found = look(offset);
            !matches!(found, Ok(None))
        });
        found
    }

    pub fn take_index(&mut self) -> Option<IndexUpdate> {
        let file = self.own.take()?;
        let entries = self.fresh.iter().filter(|(_, offset)| **offset >= self.base_len).map(|(hash, offset)| (tag_of(hash), *offset)).collect();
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
        self.fresh.retain(|_, offset| !(first..covered).contains(offset));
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
        Ok(self.search(hash, |offset| Ok(self.entry(offset, self.len)?.code_of(hash).map(|_| ())))?.is_some())
    }

    pub fn put(&mut self, hands: usize, codes: &[Code<'_>]) -> Result<u64, Error> {
        let (mut new, mut seen): (Vec<Code<'_>>, HashSet<[u8; 32]>) = (Vec::new(), HashSet::default());
        for (hash, code) in codes {
            if !self.contains(hash)? && seen.insert(*hash) {
                new.push((*hash, *code));
            }
        }
        if new.is_empty() {
            return Ok(0);
        }
        let packed = self.packer.pack(hands, &new, self.len)?;
        write_all(self.fd, packed.bytes.as_slice(), self.len)?;
        self.len = self.len.checked_add(packed.bytes.len() as u64).ok_or(Error::Full)?;
        self.fresh.extend(packed.places);
        Ok(new.len() as u64)
    }

    pub fn get(&self, hash: &[u8; 32], out: &mut Vec<u8>) -> Result<bool, Error> {
        out.clear();
        match self.search(hash, |offset| self.read(offset).map(|(entry, bytes)| entry.code_of(hash).map(|body| (body, bytes))))? {
            Some((body, bytes)) => self.unpack(body, &bytes, out).map(|()| true),
            None => Ok(false),
        }
    }
}

fn walk(fd: i32, code_len: u64, mut visit: impl FnMut(Entry, u64)) -> Result<(), Error> {
    let mut at = 0u64;
    let mut header = [0u8; ENTRY_HEADER];
    while at < code_len {
        if read_full(fd, header.as_mut_slice(), at)? != ENTRY_HEADER {
            return Err(Error::Corrupt(CORRUPT_CODE));
        }
        let entry = code::entry(&header, at, code_len).ok_or(Error::Corrupt(CORRUPT_CODE))?;
        visit(entry, at);
        at = entry.next;
    }
    if at == code_len { Ok(()) } else { Err(Error::Corrupt(CORRUPT_CODE)) }
}

pub fn last_dictionary(fd: i32, code_len: u64) -> Result<Option<(u64, Past)>, Error> {
    let mut last = None;
    walk(fd, code_len, |entry, at| last = Some((entry, at)).filter(|(entry, _)| entry.body == Body::Dictionary).or(last))?;
    let Some((entry, at)) = last else { return Ok(None) };
    let mut bytes = vec![0u8; entry.len as usize];
    if read_full(fd, &mut bytes, at + ENTRY_HEADER as u64)? != bytes.len() {
        return Err(Error::Corrupt(CORRUPT_CODE));
    }
    Ok(Past::parse(&bytes).map(|past| (at, past)))
}

pub fn index_file(fd: i32, code_len: u64, prefix: &[u8]) -> Result<u64, Error> {
    let mut entries: Vec<(u64, u64)> = Vec::new();
    walk(fd, code_len, |entry, at| entries.push((tag_of(&entry.hash), at)))?;
    let mut index = IndexFile::open(prefix, WRITE)?.ok_or(Error::Missing)?;
    index.clear();
    index.persist(0, code_len, entries.as_slice())?;
    Ok(entries.len() as u64)
}
