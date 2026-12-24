use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU8, Ordering};

use keyed::Keyed;
use u256::U256;

use crate::approach::{GROUP, touch};
use crate::changes::SlotChange;
use crate::codec::{AccountValue, Locator, get_u64, key32, put_u64, wide_sum};
use crate::hands::share;
use crate::lens::Find;
use crate::io::{Error, io, path, read_full, write_all};
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_RDWR};

pub const WAYS: usize = 8;
const IMAGE_MAGIC: u64 = 0x3245_554c_4156_4c43;
const IMAGE_FIXED: usize = 80;
const ACCOUNT_RECORD: usize = 192;
const SLOT_RECORD: usize = 84;
const CHUNK_RECORDS: usize = 1 << 15;
const HAS_VALUE: u8 = 1;
const HAS_LOCATOR: u8 = 2;
const LOW: u64 = 0x0101_0101_0101_0101;
const HIGH: u64 = 0x8080_8080_8080_8080;

struct Head {
    tags: u64,
    generation: u32,
    referenced: AtomicU8,
    hand: u8,
}

struct Table<K: Copy + Eq, V: Copy> {
    heads: Vec<Head>,
    entries: Vec<(K, V)>,
    generation: u32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HotAccount {
    pub key: [u8; 32],
    pub value: Option<AccountValue>,
    pub locator: Option<Locator>,
}

pub type SlotKey = ([u8; 20], [u8; 32]);

pub struct HotCache {
    accounts: Table<[u8; 20], HotAccount>,
    slots: Table<SlotKey, U256>,
    keyed: Keyed,
}

pub fn zero_bytes(word: u64) -> u64 {
    !(((word & !HIGH) + !HIGH) | word) & HIGH
}

fn account_hash(keyed: &Keyed, address: &[u8; 20]) -> u64 {
    let mut hasher = keyed.build_hasher();
    hasher.write(address.as_slice());
    hasher.finish()
}

fn slot_hash(keyed: &Keyed, address: &[u8; 20], slot: &[u8; 32]) -> u64 {
    let mut hasher = keyed.build_hasher();
    hasher.write(address.as_slice());
    hasher.write(slot.as_slice());
    hasher.finish()
}

fn tag_of(hash: u64) -> u8 {
    let tag = hash as u8;
    if tag == 0 { 1 } else { tag }
}

impl Head {
    fn new(generation: u32) -> Head {
        Head { tags: 0, generation, referenced: AtomicU8::new(0), hand: 0 }
    }

    fn refer(&self, way: usize) {
        if self.referenced.load(Ordering::Relaxed) >> way & 1 == 0 {
            self.referenced.fetch_or(1 << way, Ordering::Relaxed);
        }
    }

    fn tag(&mut self, way: usize, tag: u8) {
        let shift = way as u32 * 8;
        self.tags = (self.tags & !(0xffu64 << shift)) | ((tag as u64) << shift);
    }

    fn victim(&mut self) -> usize {
        let empty = zero_bytes(self.tags);
        if empty != 0 {
            return (empty.trailing_zeros() / 8) as usize;
        }
        let referenced = self.referenced.get_mut();
        if *referenced == 0xff {
            *referenced = 0;
        }
        let ahead = (!*referenced).rotate_right(self.hand as u32);
        let way = (self.hand as usize + ahead.trailing_zeros() as usize) % WAYS;
        self.hand = ((way + 1) % WAYS) as u8;
        way
    }
}

impl<K: Copy + Eq, V: Copy> Table<K, V> {
    fn new(sets: usize, key: K, value: V) -> Table<K, V> {
        let sets = if sets < 1 { 1 } else { sets };
        let mut heads = Vec::with_capacity(sets);
        while heads.len() < sets {
            heads.push(Head::new(0));
        }
        let mut entries = Vec::new();
        entries.resize(sets * WAYS, (key, value));
        Table { heads, entries, generation: 1 }
    }

    fn set_of(&self, hash: u64) -> usize {
        ((hash as u128 * self.heads.len() as u128) >> 64) as usize
    }

    fn find(&self, hash: u64, key: &K) -> Option<(usize, usize)> {
        let set = self.set_of(hash);
        let head = &self.heads[set];
        if head.generation != self.generation {
            return None;
        }
        let mut same = zero_bytes(head.tags ^ (tag_of(hash) as u64).wrapping_mul(LOW));
        while same != 0 {
            let way = (same.trailing_zeros() / 8) as usize;
            if self.entries[set * WAYS + way].0 == *key {
                return Some((set, way));
            }
            same &= same - 1;
        }
        None
    }

    fn save(&self, file: &mut ImageFile, record: usize, encode: impl Fn(&K, &V, &mut [u8])) -> Result<u64, Error> {
        let mut chunk: Vec<u8> = Vec::with_capacity(CHUNK_RECORDS * record + 8);
        let mut count = 0u64;
        for (set, head) in self.heads.iter().enumerate() {
            if head.generation != self.generation {
                continue;
            }
            for way in 0..WAYS {
                if (head.tags >> (way * 8)) as u8 == 0 {
                    continue;
                }
                let (key, value) = &self.entries[set * WAYS + way];
                let at = chunk.len();
                chunk.resize(at + record, 0);
                encode(key, value, &mut chunk[at..at + record]);
                count += 1;
                if chunk.len() == CHUNK_RECORDS * record {
                    file.write_chunk(&mut chunk)?;
                }
            }
        }
        if chunk.len() > 0 {
            file.write_chunk(&mut chunk)?;
        }
        Ok(count)
    }

    fn call(&self, hash: u64) {
        touch(&self.heads[self.set_of(hash)]);
    }

    fn usher(&self, hash: u64) {
        let set = self.set_of(hash);
        let head = &self.heads[set];
        let same = zero_bytes(head.tags ^ (tag_of(hash) as u64).wrapping_mul(LOW));
        if same != 0 && head.generation == self.generation {
            let entry = &self.entries[set * WAYS + (same.trailing_zeros() / 8) as usize];
            touch(&entry.0);
            touch(&entry.1);
        }
    }

    fn get(&self, hash: u64, key: &K) -> Option<V> {
        match self.find(hash, key) {
            Some((set, way)) => {
                self.heads[set].refer(way);
                Some(self.entries[set * WAYS + way].1)
            }
            None => None,
        }
    }

    fn put(&mut self, hash: u64, key: &K, value: V) {
        self.parts(1)[0].put(hash, key, value);
    }

    fn parts(&mut self, count: usize) -> Vec<Part<'_, K, V>> {
        let sets = self.heads.len();
        let (mut heads, mut entries) = (self.heads.as_mut_slice(), self.entries.as_mut_slice());
        let mut parts = Vec::with_capacity(count);
        let mut first = 0usize;
        for part in 1..=count {
            let own = sets * part / count - first;
            let (mine, others) = std::mem::take(&mut heads).split_at_mut(own);
            let (held, rest) = std::mem::take(&mut entries).split_at_mut(own * WAYS);
            parts.push(Part { sets, first, heads: mine, entries: held, generation: self.generation });
            (heads, entries) = (others, rest);
            first += own;
        }
        parts
    }
}

struct Part<'a, K: Copy + Eq, V: Copy> {
    sets: usize,
    first: usize,
    heads: &'a mut [Head],
    entries: &'a mut [(K, V)],
    generation: u32,
}

impl<'a, K: Copy + Eq, V: Copy> Part<'a, K, V> {
    fn put(&mut self, hash: u64, key: &K, value: V) {
        let set = (((hash as u128 * self.sets as u128) >> 64) as usize).wrapping_sub(self.first);
        if set >= self.heads.len() {
            return;
        }
        let head = &mut self.heads[set];
        let entries = &mut self.entries[set * WAYS..(set + 1) * WAYS];
        if head.generation != self.generation {
            *head = Head::new(self.generation);
        }
        let mut same = zero_bytes(head.tags ^ (tag_of(hash) as u64).wrapping_mul(LOW));
        while same != 0 {
            let way = (same.trailing_zeros() / 8) as usize;
            if entries[way].0 == *key {
                head.refer(way);
                entries[way].1 = value;
                return;
            }
            same &= same - 1;
        }
        let way = head.victim();
        head.tag(way, tag_of(hash));
        *head.referenced.get_mut() &= !(1 << way);
        entries[way] = (*key, value);
    }
}

struct ImageFile {
    fd: i32,
    offset: u64,
}

impl Drop for ImageFile {
    fn drop(&mut self) {
        let _ = sys::file::close(self.fd);
    }
}

impl ImageFile {
    fn write_chunk(&mut self, chunk: &mut Vec<u8>) -> Result<(), Error> {
        let sum = wide_sum(chunk.as_slice()) ^ self.offset;
        chunk.extend_from_slice(&sum.to_le_bytes());
        write_all(self.fd, chunk.as_slice(), self.offset)?;
        self.offset += chunk.len() as u64;
        chunk.clear();
        Ok(())
    }

    fn read_records(&mut self, count: u64, record: usize, mut each: impl FnMut(&[u8])) -> Result<u64, Error> {
        let mut chunk = vec![0u8; CHUNK_RECORDS * record + 8];
        let mut done = 0u64;
        while done < count {
            let records = if count - done < CHUNK_RECORDS as u64 { (count - done) as usize } else { CHUNK_RECORDS };
            let bytes = records * record;
            if read_full(self.fd, &mut chunk[0..bytes + 8], self.offset)? != bytes + 8 || wide_sum(&chunk[0..bytes]) ^ self.offset != get_u64(&chunk, bytes) {
                return Ok(done);
            }
            for index in 0..records {
                each(&chunk[index * record..(index + 1) * record]);
            }
            self.offset += bytes as u64 + 8;
            done += records as u64;
        }
        Ok(done)
    }
}

fn address20(bytes: &[u8]) -> [u8; 20] {
    let mut address = [0u8; 20];
    address.copy_from_slice(&bytes[0..20]);
    address
}

fn encode_account_record(address: &[u8; 20], account: &HotAccount, out: &mut [u8]) {
    out[0..20].copy_from_slice(address.as_slice());
    out[20..52].copy_from_slice(account.key.as_slice());
    if let Some(value) = &account.value {
        out[52] |= HAS_VALUE;
        put_u64(out, 56, value.nonce);
        out[64..96].copy_from_slice(value.balance.to_be_bytes().as_slice());
        out[96..128].copy_from_slice(value.code_hash.as_slice());
        out[128..160].copy_from_slice(value.storage_root.as_slice());
    }
    if let Some(locator) = &account.locator {
        out[52] |= HAS_LOCATOR;
        out[53] = locator.kind;
        out[54] = locator.size;
        out[55] = locator.room;
        put_u64(out, 160, locator.base);
        put_u64(out, 168, locator.bytes);
        put_u64(out, 176, locator.front);
        put_u64(out, 184, locator.from_base | (locator.from_size as u64) << 48 | (locator.from_room as u64) << 56);
    }
}

fn decode_account_record(bytes: &[u8]) -> ([u8; 20], HotAccount) {
    let value = AccountValue {
        nonce: get_u64(bytes, 56),
        balance: U256::from_be_bytes(&key32(&bytes[64..96])),
        code_hash: key32(&bytes[96..128]),
        storage_root: key32(&bytes[128..160]),
    };
    let from = get_u64(bytes, 184);
    let locator = Locator {
        kind: bytes[53],
        size: bytes[54],
        room: bytes[55],
        from_size: (from >> 48) as u8,
        from_room: (from >> 56) as u8,
        base: get_u64(bytes, 160),
        bytes: get_u64(bytes, 168),
        front: get_u64(bytes, 176),
        from_base: from & 0xffff_ffff_ffff,
    };
    let account = HotAccount {
        key: key32(&bytes[20..52]),
        value: if bytes[52] & HAS_VALUE != 0 { Some(value) } else { None },
        locator: if bytes[52] & HAS_LOCATOR != 0 { Some(locator) } else { None },
    };
    (address20(bytes), account)
}

impl HotCache {
    pub fn save(&self, prefix: &[u8], lsn: u64, head: &[u8; 32]) -> Result<(u64, u64), Error> {
        let name = path(prefix, b".values".as_slice());
        let fd = io(sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CREAT | O_CLOEXEC, 0o644))?;
        let mut file = ImageFile { fd, offset: IMAGE_FIXED as u64 };
        io(sys::file::ftruncate(fd, 0))?;
        let accounts = self.accounts.save(&mut file, ACCOUNT_RECORD, encode_account_record)?;
        let slots = self.slots.save(&mut file, SLOT_RECORD, |(address, slot), value, out| {
            out[0..20].copy_from_slice(address.as_slice());
            out[20..52].copy_from_slice(slot.as_slice());
            out[52..84].copy_from_slice(value.to_be_bytes().as_slice());
        })?;
        io(sys::file::fsync(fd))?;
        let mut fixed = [0u8; IMAGE_FIXED];
        put_u64(&mut fixed, 0, IMAGE_MAGIC);
        put_u64(&mut fixed, 8, lsn);
        fixed[16..48].copy_from_slice(head.as_slice());
        put_u64(&mut fixed, 48, accounts);
        put_u64(&mut fixed, 56, slots);
        let sum = wide_sum(&fixed[0..64]);
        put_u64(&mut fixed, 64, sum);
        write_all(fd, fixed.as_slice(), 0)?;
        io(sys::file::fsync(fd))?;
        Ok((accounts, slots))
    }

    pub fn restore(&mut self, prefix: &[u8], lsn: u64, head: &[u8; 32]) -> Result<(u64, u64), Error> {
        let name = path(prefix, b".values".as_slice());
        let fd = match sys::file::openat(AT_FDCWD, name.as_slice(), O_RDWR | O_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(errno) if errno.0 == ENOENT => return Ok((0, 0)),
            Err(errno) => return Err(Error::Io(errno.0)),
        };
        let mut file = ImageFile { fd, offset: IMAGE_FIXED as u64 };
        let mut fixed = [0u8; IMAGE_FIXED];
        let whole = read_full(fd, fixed.as_mut_slice(), 0)? == IMAGE_FIXED && get_u64(&fixed, 0) == IMAGE_MAGIC && wide_sum(&fixed[0..64]) == get_u64(&fixed, 64);
        let mut restored = (0u64, 0u64);
        if whole && get_u64(&fixed, 8) == lsn && fixed[16..48] == head[0..32] {
            let (accounts, slots) = (get_u64(&fixed, 48), get_u64(&fixed, 56));
            restored.0 = file.read_records(accounts, ACCOUNT_RECORD, |record| {
                let (address, account) = decode_account_record(record);
                self.put_account(&address, account);
            })?;
            if restored.0 == accounts {
                restored.1 = file.read_records(slots, SLOT_RECORD, |record| {
                    self.put_slot(&address20(record), &key32(&record[20..52]), U256::from_be_bytes(&key32(&record[52..84])));
                })?;
            }
        }
        io(sys::file::ftruncate(fd, 0))?;
        io(sys::file::fsync(fd))?;
        Ok(restored)
    }

    pub fn sets_within(bytes: usize) -> (usize, usize) {
        let head = std::mem::size_of::<Head>();
        let account_set = head + WAYS * std::mem::size_of::<([u8; 20], HotAccount)>();
        let slot_set = head + WAYS * std::mem::size_of::<(SlotKey, U256)>();
        (bytes / 4 / account_set, bytes / 4 * 3 / slot_set)
    }

    pub fn new(account_sets: usize, slot_sets: usize) -> HotCache {
        HotCache {
            accounts: Table::new(account_sets, [0u8; 20], HotAccount { key: [0u8; 32], value: None, locator: None }),
            slots: Table::new(slot_sets, ([0u8; 20], [0u8; 32]), U256::ZERO),
            keyed: Keyed::default(),
        }
    }

    pub fn clear(&mut self) {
        self.accounts.generation += 1;
        self.slots.generation += 1;
    }

    fn account_hash(&self, address: &[u8; 20]) -> u64 {
        account_hash(&self.keyed, address)
    }

    fn slot_hash(&self, address: &[u8; 20], slot: &[u8; 32]) -> u64 {
        slot_hash(&self.keyed, address, slot)
    }

    pub fn account(&self, address: &[u8; 20]) -> Option<HotAccount> {
        let hash = self.account_hash(address);
        self.accounts.get(hash, address)
    }

    pub fn put_account(&mut self, address: &[u8; 20], account: HotAccount) {
        let hash = self.account_hash(address);
        self.accounts.put(hash, address, account);
    }

    pub fn approach_slots(&self, changes: &[SlotChange]) {
        let mut hashes = [0u64; GROUP];
        for group in changes.chunks(GROUP) {
            for (hash, change) in hashes.iter_mut().zip(group.iter()) {
                *hash = self.slot_hash(&change.address, &change.slot);
                self.slots.call(*hash);
            }
            for hash in hashes[..group.len()].iter() {
                self.slots.usher(*hash);
            }
        }
    }

    pub fn slot(&self, address: &[u8; 20], slot: &[u8; 32]) -> Option<U256> {
        let hash = self.slot_hash(address, slot);
        self.slots.get(hash, &(*address, *slot))
    }

    pub fn put_slot(&mut self, address: &[u8; 20], slot: &[u8; 32], value: U256) {
        let hash = self.slot_hash(address, slot);
        self.slots.put(hash, &(*address, *slot), value);
    }

    pub fn put_changes(&mut self, hands: usize, accounts: &[([u8; 20], HotAccount)], slots: &[SlotChange]) {
        let keyed = &self.keyed;
        let parts: Vec<_> = self.accounts.parts(hands).into_iter().zip(self.slots.parts(hands)).collect();
        share(hands, parts, |(mut held, mut values)| {
            for (address, account) in accounts {
                held.put(account_hash(keyed, address), address, *account);
            }
            for change in slots {
                values.put(slot_hash(keyed, &change.address, &change.slot), &(change.address, change.slot), change.value);
            }
        });
    }

    pub(crate) fn put_finds(&mut self, hands: usize, finds: &[Find]) {
        let keyed = &self.keyed;
        let parts: Vec<_> = self.accounts.parts(hands).into_iter().zip(self.slots.parts(hands)).collect();
        share(hands, parts, |(mut held, mut values)| {
            for find in finds {
                match find {
                    Find::Account { address, account } => held.put(account_hash(keyed, address), address, *account),
                    Find::Slot { address, slot, value, .. } => values.put(slot_hash(keyed, address, slot), &(*address, *slot), *value),
                }
            }
        });
    }
}
