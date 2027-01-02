use crate::Error;
use crate::arena::{Arena, Pages};
use crate::writer::{Filler, Out, Range, Sizes};
use coil::AccountValue;
use coil::codec::{ENTRY_MAX, Home, encode_entry, packs};
use coil::page::{KIND_ACCOUNT, KIND_SLOT};
use coil::roster::{ACCOUNTS, Group};
use coil::store::coded_push;

enum Storage {
    Closed,
    Packed,
    Spread,
    Part,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Totals {
    pub accounts: u64,
    pub slots: u64,
}

impl Totals {
    pub fn add(&mut self, other: &Totals) {
        self.accounts += other.accounts;
        self.slots += other.slots;
    }
}

pub struct Importer<'a> {
    out: Out<'a>,
    accounts: Filler,
    slots: Filler,
    shard_open: bool,
    storage: Storage,
    coded: Vec<u8>,
    pub totals: Totals,
}

fn trimmed(word: &[u8; 32]) -> &[u8] {
    let mut slice = word.as_slice();
    while let Some((&0, rest)) = slice.split_first() {
        slice = rest;
    }
    slice
}

impl<'a> Importer<'a> {
    pub fn new(arena: &'a Arena, pages: &'a Pages, sizes: Sizes) -> Result<Importer<'a>, Error> {
        Ok(Importer {
            out: Out::new(arena, pages, sizes)?,
            accounts: Filler::new(KIND_ACCOUNT),
            slots: Filler::new(KIND_SLOT),
            shard_open: false,
            storage: Storage::Closed,
            coded: Vec::new(),
            totals: Totals::default(),
        })
    }

    fn is_writing(&self) -> bool {
        !matches!(self.storage, Storage::Closed)
    }

    pub fn begin_shard(&mut self, range: Range) -> Result<(), Error> {
        if self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        self.accounts.start(ACCOUNTS, range);
        self.shard_open = true;
        Ok(())
    }

    pub fn finish_shard(&mut self) -> Result<(), Error> {
        if !self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        self.accounts.finish(&mut self.out)?;
        self.shard_open = false;
        self.out.flush()
    }

    pub fn begin_storage(&mut self) -> Result<(), Error> {
        if !self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        self.slots.start(0, Range::WHOLE);
        self.coded.clear();
        self.storage = Storage::Packed;
        Ok(())
    }

    fn spread(&mut self) {
        self.slots.storage = self.out.arena.storage();
        self.coded.clear();
        self.storage = Storage::Spread;
    }

    pub fn slot(&mut self, slot_key: &[u8; 32], value: &[u8; 32]) -> Result<(), Error> {
        if !self.is_writing() {
            return Err(Error::State);
        }
        let word = trimmed(value);
        if word.is_empty() {
            return Ok(());
        }
        if let Storage::Packed = self.storage {
            coded_push(&mut self.coded, slot_key.as_slice(), word);
            if !packs(self.slots.entries as usize + 1, self.coded.len()) {
                self.spread();
            }
        }
        self.slots.push(&mut self.out, slot_key, word)
    }

    pub fn account(&mut self, key: &[u8; 32], value: &AccountValue) -> Result<(), Error> {
        match self.storage {
            Storage::Part => return Err(Error::State),
            Storage::Packed if self.accounts.ends_beside(key) && !self.coded.is_empty() => self.spread(),
            Storage::Closed | Storage::Packed | Storage::Spread => {}
        }
        let home = match std::mem::replace(&mut self.storage, Storage::Closed) {
            Storage::Packed if !self.coded.is_empty() => Home::Inline,
            Storage::Spread => {
                self.slots.finish(&mut self.out)?;
                Home::Stored(self.slots.storage)
            }
            Storage::Closed | Storage::Packed | Storage::Part => Home::Empty,
        };
        self.totals.slots += if home == Home::Empty { 0 } else { self.slots.entries };
        self.account_at(key, value, home)
    }

    pub fn account_at(&mut self, key: &[u8; 32], value: &AccountValue, home: Home) -> Result<(), Error> {
        if !self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        let mut encoded = [0u8; ENTRY_MAX];
        let len = encode_entry(value, home, self.coded.as_slice(), &mut encoded).ok_or(Error::State)?;
        self.coded.clear();
        self.accounts.push(&mut self.out, key, encoded.get(..len).ok_or(Error::State)?)?;
        self.totals.accounts += 1;
        Ok(())
    }

    pub fn begin_part(&mut self, storage: u32, range: Range) -> Result<(), Error> {
        if self.is_writing() || storage == ACCOUNTS {
            return Err(Error::State);
        }
        self.slots.start(storage, range);
        self.storage = Storage::Part;
        Ok(())
    }

    pub fn finish_part(&mut self) -> Result<(), Error> {
        let Storage::Part = self.storage else { return Err(Error::State) };
        self.storage = Storage::Closed;
        self.slots.finish(&mut self.out)?;
        self.totals.slots += self.slots.entries;
        self.out.flush()
    }

    pub fn take_groups(&mut self) -> Result<Vec<(u32, Group)>, Error> {
        if self.shard_open || self.is_writing() {
            return Err(Error::State);
        }
        Ok(std::mem::take(&mut self.out.groups))
    }

    pub fn written_pages(&self) -> u64 {
        self.out.written
    }
}
