use sys::numbers::AT_FDCWD;

use crate::codec::{ACCOUNT_MAX, AccountValue, LOCATOR_INLINE, Locator, decode_account, encode_account, get_u64, key32, wide_sum};
use crate::hot::{HotAccount, HotCache};
use crate::io::{CORRUPT_RECORD, Error, File, READ, io, path, read_full, write_all};
use u256::U256;

const NAME: &[u8] = b".values";
const STAMP: usize = 64;
const HEAD: usize = STAMP + 32;
const ACCOUNT: usize = 53 + ACCOUNT_MAX;
const SLOT: usize = 84;
const BATCH: usize = 1 << 13;

pub(crate) type Stamp = [u8; STAMP];

struct Sheet {
    file: File,
    at: u64,
    sum: u64,
    bytes: Vec<u8>,
}

impl Sheet {
    fn new(file: File) -> Sheet {
        Sheet { file, at: 0, sum: 0, bytes: Vec::new() }
    }

    fn pass(&mut self) {
        self.sum = self.sum.rotate_left(1) ^ wide_sum(self.bytes.as_slice());
        self.at += self.bytes.len() as u64;
    }

    fn write(&mut self) -> Result<(), Error> {
        write_all(self.file.0, self.bytes.as_slice(), self.at)?;
        self.pass();
        self.bytes.clear();
        Ok(())
    }

    fn write_lines<T>(&mut self, size: usize, lines: impl Iterator<Item = T>, encode: impl Fn(T, &mut Vec<u8>)) -> Result<(), Error> {
        for line in lines {
            encode(line, &mut self.bytes);
            if self.bytes.len() == BATCH * size {
                self.write()?;
            }
        }
        self.write()
    }

    fn read(&mut self, size: usize) -> Result<&[u8], Error> {
        self.bytes.resize(size, 0);
        if read_full(self.file.0, self.bytes.as_mut_slice(), self.at)? != size {
            return Err(Error::Corrupt(CORRUPT_RECORD));
        }
        self.pass();
        Ok(self.bytes.as_slice())
    }

    fn read_lines(&mut self, size: usize, count: u64, mut put: impl FnMut(&[u8]) -> Option<()>) -> Result<(), Error> {
        for _ in 0..count / BATCH as u64 {
            self.read(BATCH * size)?.chunks_exact(size).try_for_each(&mut put).ok_or(Error::Corrupt(CORRUPT_RECORD))?;
        }
        self.read((count % BATCH as u64) as usize * size)?.chunks_exact(size).try_for_each(&mut put).ok_or(Error::Corrupt(CORRUPT_RECORD))
    }
}

fn encode_line((address, key, stored): (&[u8; 20], &[u8; 32], Option<(AccountValue, Locator)>), out: &mut Vec<u8>) {
    let mut entry = [0u8; ACCOUNT_MAX];
    let length = stored.map_or(0, |(value, locator)| encode_account(&value, &locator, &mut entry) + (locator.kind == LOCATOR_INLINE) as usize);
    out.extend_from_slice(address.as_slice());
    out.extend_from_slice(key.as_slice());
    out.push(length as u8);
    out.extend_from_slice(entry.as_slice());
}

fn decode_line(line: &[u8]) -> Option<([u8; 20], HotAccount)> {
    let (address, rest) = line.split_first_chunk::<20>()?;
    let (key, rest) = rest.split_first_chunk::<32>()?;
    let (length, entry) = rest.split_first()?;
    let (value, locator) = match *length {
        0 => (None, Locator::none()),
        length => decode_account(entry.get(..length as usize)?).map(|(value, locator)| (Some(value), locator))?,
    };
    Some((*address, HotAccount { key: *key, value, locator: Some(locator) }))
}

pub(crate) fn save(prefix: &[u8], stamp: &Stamp, hot: &HotCache) -> Result<u64, Error> {
    let mut sheet = Sheet::new(File::made(prefix, NAME)?);
    io(sys::file::ftruncate(sheet.file.0, 0))?;
    let (accounts, slots) = (hot.accounts().count() as u64, hot.slots().count() as u64);
    sheet.bytes.extend_from_slice(stamp.as_slice());
    for word in [hot.seed[0], hot.seed[1], accounts, slots] {
        sheet.bytes.extend_from_slice(word.to_le_bytes().as_slice());
    }
    sheet.write()?;
    sheet.write_lines(ACCOUNT, hot.accounts(), encode_line)?;
    sheet.write_lines(SLOT, hot.slots(), |((address, slot), value), out| {
        out.extend_from_slice(address.as_slice());
        out.extend_from_slice(slot.as_slice());
        out.extend_from_slice(value.to_be_bytes().as_slice());
    })?;
    sheet.bytes.extend_from_slice(sheet.sum.to_le_bytes().as_slice());
    sheet.write()?;
    Ok(accounts + slots)
}

pub(crate) fn remove(prefix: &[u8]) {
    let _ = sys::file::unlinkat(AT_FDCWD, path(prefix, NAME).as_slice(), 0);
}

pub(crate) fn take(prefix: &[u8]) -> Result<Option<File>, Error> {
    let file = File::open(prefix, NAME, READ)?;
    remove(prefix);
    Ok(file)
}

pub(crate) fn load(file: File, stamp: &Stamp, sets: (usize, usize)) -> Result<(HotCache, u64), Error> {
    let mut sheet = Sheet::new(file);
    let head = sheet.read(HEAD)?;
    if !head.starts_with(stamp.as_slice()) {
        return Err(Error::Corrupt(CORRUPT_RECORD));
    }
    let [state, key, accounts, slots] = [0, 8, 16, 24].map(|at| get_u64(head, STAMP + at));
    let mut hot = HotCache::seeded(sets.0, sets.1, [state, key]);
    sheet.read_lines(ACCOUNT, accounts, |line| decode_line(line).map(|(address, account)| hot.put_account(&address, account)))?;
    sheet.read_lines(SLOT, slots, |line| {
        let (address, rest) = line.split_first_chunk::<20>()?;
        let (slot, value) = rest.split_first_chunk::<32>()?;
        hot.put_slot(address, slot, U256::from_be_bytes(&key32(value)));
        Some(())
    })?;
    let sum = sheet.sum;
    if sheet.read(8)? != sum.to_le_bytes() {
        return Err(Error::Corrupt(CORRUPT_RECORD));
    }
    Ok((hot, accounts + slots))
}
