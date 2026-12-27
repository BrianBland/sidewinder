use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

pub const BLOB: usize = 131_072;
pub const SLOTS_KEPT: u64 = 4096 * 32;
const SLOTS_OF_A_DAY: u64 = 7_200;
const MAGIC: &[u8; 8] = b"SWBLOB01";
const HEAD: usize = 8 + 8 + 32 + 4;
const ROW: usize = 32 + 32 + 4;
const SUM: usize = 32;
const NOT_HELD: u32 = u32::MAX;
const MOST_ROWS: usize = 4096;

pub type Hash = [u8; 32];

#[derive(Default)]
struct Index {
    slots: BTreeMap<u64, u64>,
    bytes: u64,
}

pub struct BlobStore {
    directory: PathBuf,
    budget: u64,
    index: Mutex<Index>,
}

#[derive(PartialEq, Eq, Debug)]
pub enum Kept {
    Whole(Vec<Vec<u8>>),
    Partly,
    Nothing,
}

struct Row {
    hash: Hash,
    sum: Hash,
    place: u32,
}

struct Table {
    root: Hash,
    rows: Vec<Row>,
}

fn unique(hashes: &[Hash]) -> Vec<Hash> {
    let mut found: Vec<Hash> = Vec::with_capacity(hashes.len());
    for hash in hashes {
        if !found.contains(hash) {
            found.push(*hash);
        }
    }
    found
}

fn split_row(row: &[u8]) -> Option<Row> {
    let (hash, rest) = row.split_first_chunk::<32>()?;
    let (sum, rest) = rest.split_first_chunk::<32>()?;
    Some(Row { hash: *hash, sum: *sum, place: u32::from_le_bytes(*rest.first_chunk()?) })
}

impl Table {
    fn len(&self) -> usize {
        HEAD + self.rows.len() * ROW + SUM
    }

    fn encode(&self, slot: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&(self.rows.len() as u32).to_le_bytes());
        for row in self.rows.iter() {
            out.extend_from_slice(&row.hash);
            out.extend_from_slice(&row.sum);
            out.extend_from_slice(&row.place.to_le_bytes());
        }
        let sum = keccak::keccak256(&out);
        out.extend_from_slice(&sum);
        out
    }

    fn read(file: &File, slot: u64) -> Option<Table> {
        let mut head = [0u8; HEAD];
        file.read_exact_at(&mut head, 0).ok()?;
        let (magic, rest) = head.split_first_chunk::<8>()?;
        let (of_slot, rest) = rest.split_first_chunk::<8>()?;
        let (root, rest) = rest.split_first_chunk::<32>()?;
        let count = u32::from_le_bytes(*rest.first_chunk()?) as usize;
        if magic != MAGIC || *of_slot != slot.to_le_bytes() || count > MOST_ROWS {
            return None;
        }
        let mut whole = vec![0u8; HEAD + count * ROW + SUM];
        file.read_exact_at(&mut whole, 0).ok()?;
        let (table, sum) = whole.split_last_chunk::<SUM>()?;
        if keccak::keccak256(table) != *sum {
            return None;
        }
        let rows = table.get(HEAD..)?.chunks_exact(ROW).map(split_row).collect::<Option<Vec<Row>>>()?;
        Some(Table { root: *root, rows })
    }

    fn blob(&self, file: &File, row: &Row) -> Option<Vec<u8>> {
        if row.place == NOT_HELD {
            return None;
        }
        let mut blob = vec![0u8; BLOB];
        file.read_exact_at(&mut blob, (self.len() + row.place as usize * BLOB) as u64).ok()?;
        if keccak::keccak256(&blob) == row.sum { Some(blob) } else { None }
    }
}

fn slot_of(path: &Path) -> Option<u64> {
    if path.extension()? != "blobs" {
        return None;
    }
    path.file_stem()?.to_str()?.parse().ok()
}

impl BlobStore {
    pub fn open(directory: &str, budget: u64) -> Result<BlobStore, String> {
        let fail = |error: std::io::Error| format!("{}: {}", directory, error);
        let root = PathBuf::from(directory);
        fs::create_dir_all(&root).map_err(fail)?;
        let mut index = Index::default();
        for day in fs::read_dir(&root).map_err(fail)? {
            let day = day.map_err(fail)?.path();
            if !day.is_dir() || day.file_name().and_then(|name| name.to_str()).is_none_or(|name| name.parse::<u64>().is_err()) {
                continue;
            }
            for entry in fs::read_dir(&day).map_err(fail)? {
                let entry = entry.map_err(fail)?;
                let path = entry.path();
                if path.extension().is_some_and(|kind| kind == "part") {
                    let _ = fs::remove_file(&path);
                } else if let Some(slot) = slot_of(&path) {
                    let bytes = entry.metadata().map_err(fail)?.len();
                    index.slots.insert(slot, bytes);
                    index.bytes += bytes;
                }
            }
        }
        Ok(BlobStore { directory: root, budget, index: Mutex::new(index) })
    }

    fn hold(&self) -> MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn path(&self, slot: u64) -> PathBuf {
        self.directory.join((slot / SLOTS_OF_A_DAY).to_string()).join(format!("{}.blobs", slot))
    }

    pub fn bytes(&self) -> u64 {
        self.hold().bytes
    }

    pub fn slots(&self) -> usize {
        self.hold().slots.len()
    }

    fn open_slot(&self, slot: u64) -> Option<(File, Table)> {
        if !self.hold().slots.contains_key(&slot) {
            return None;
        }
        let file = File::open(self.path(slot)).ok()?;
        let table = Table::read(&file, slot);
        if table.is_none() {
            self.drop_slot(&mut self.hold(), slot);
        }
        Some((file, table?))
    }

    pub fn find(&self, slot: u64, wanted: &[Hash]) -> Kept {
        let Some((file, table)) = self.open_slot(slot) else { return Kept::Nothing };
        let mut blobs = Vec::new();
        for row in table.rows.iter().filter(|row| wanted.is_empty() || wanted.contains(&row.hash)) {
            match table.blob(&file, row) {
                Some(blob) => blobs.push(blob),
                None => return Kept::Partly,
            }
        }
        Kept::Whole(blobs)
    }

    pub fn has(&self, slot: u64, root: &Hash, wanted: &[Hash]) -> bool {
        self.open_slot(slot).is_some_and(|(_, table)| table.root == *root && wanted.iter().all(|hash| table.rows.iter().any(|row| row.hash == *hash && row.place != NOT_HELD)))
    }

    pub fn keep(&self, slot: u64, root: &Hash, of_block: &[Hash], blobs: &[(Hash, Vec<u8>)]) -> Result<(), String> {
        if blobs.iter().any(|(_, blob)| blob.len() != BLOB) {
            return Err(String::from("a blob has the wrong size"));
        }
        let older = self.open_slot(slot).filter(|(_, table)| table.root == *root);
        let mut contents: Vec<Vec<u8>> = Vec::new();
        let mut rows = Vec::new();
        for hash in unique(of_block) {
            let new = blobs.iter().find(|(name, _)| *name == hash).map(|(_, blob)| blob.clone());
            let found = new.or_else(|| older.as_ref().and_then(|(file, table)| table.rows.iter().find(|row| row.hash == hash).and_then(|row| table.blob(file, row))));
            rows.push(match found {
                Some(blob) => {
                    let row = Row { hash, sum: keccak::keccak256(&blob), place: contents.len() as u32 };
                    contents.push(blob);
                    row
                }
                None => Row { hash, sum: [0; 32], place: NOT_HELD },
            });
        }
        let head = Table { root: *root, rows }.encode(slot);
        let bytes = (head.len() + contents.len() * BLOB) as u64;
        let mut index = self.hold();
        self.make_room(&mut index, slot, bytes);
        let path = self.path(slot);
        let part = path.with_extension("part");
        let write = || -> std::io::Result<()> {
            fs::create_dir_all(path.parent().unwrap_or(&self.directory))?;
            let mut file = File::create(&part)?;
            file.write_all(&head)?;
            for blob in contents.iter() {
                file.write_all(blob)?;
            }
            fs::rename(&part, &path)
        };
        if let Err(error) = write() {
            let _ = fs::remove_file(&part);
            return Err(format!("{}: {}", path.display(), error));
        }
        let old = index.slots.insert(slot, bytes).unwrap_or(0);
        index.bytes = index.bytes + bytes - old;
        Ok(())
    }

    fn drop_slot(&self, index: &mut Index, slot: u64) {
        if let Some(bytes) = index.slots.remove(&slot) {
            index.bytes -= bytes;
            let path = self.path(slot);
            let _ = fs::remove_file(&path);
            if let Some(day) = path.parent().filter(|_| index.slots.range(slot / SLOTS_OF_A_DAY * SLOTS_OF_A_DAY..).next().is_none_or(|(next, _)| next / SLOTS_OF_A_DAY != slot / SLOTS_OF_A_DAY)) {
                let _ = fs::remove_dir(day);
            }
        }
    }

    fn make_room(&self, index: &mut Index, coming: u64, bytes: u64) {
        while index.bytes + bytes > self.budget {
            match index.slots.keys().next().copied() {
                Some(oldest) if oldest < coming => self.drop_slot(index, oldest),
                _ => return,
            }
        }
    }

    pub fn forget_before(&self, slot: u64) {
        let mut index = self.hold();
        while let Some(oldest) = index.slots.keys().next().copied().filter(|oldest| *oldest < slot) {
            self.drop_slot(&mut index, oldest);
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn room(name: &str) -> String {
        let path = std::env::temp_dir().join(format!("sw-blobs-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&path);
        path.to_str().unwrap().to_string()
    }

    pub fn blob(seed: u8) -> (Hash, Vec<u8>) {
        ([seed; 32], (0..BLOB).map(|at| (at as u8).wrapping_mul(31) ^ seed).collect())
    }

    #[test]
    fn blobs_come_back_in_the_order_of_the_block() {
        let place = room("order");
        let store = BlobStore::open(&place, 1 << 30).unwrap();
        let (a, b, c) = (blob(1), blob(2), blob(3));
        let block = [a.0, b.0, a.0, c.0];
        store.keep(100, &[9; 32], &block, &[c.clone(), a.clone()]).unwrap();
        assert_eq!(store.find(100, &[c.0, a.0]), Kept::Whole(vec![a.1.clone(), c.1.clone()]));
        assert_eq!(store.find(100, &[b.0]), Kept::Partly);
        assert_eq!(store.find(100, &[]), Kept::Partly);
        assert_eq!(store.find(101, &[a.0]), Kept::Nothing);
        assert_eq!(store.find(100, &[[7; 32]]), Kept::Whole(Vec::new()));
        store.keep(100, &[9; 32], &block, &[b.clone()]).unwrap();
        drop(store);
        let store = BlobStore::open(&place, 1 << 30).unwrap();
        assert_eq!(store.find(100, &[]), Kept::Whole(vec![a.1.clone(), b.1.clone(), c.1.clone()]));
        assert!(store.has(100, &[9; 32], &[b.0]) && !store.has(100, &[8; 32], &[b.0]));
        store.keep(100, &[8; 32], &[b.0, c.0], &[b.clone()]).unwrap();
        assert_eq!(store.find(100, &[c.0]), Kept::Partly);
        let _ = fs::remove_dir_all(&place);
    }

    #[test]
    fn a_damaged_file_is_not_served() {
        let place = room("damage");
        let store = BlobStore::open(&place, 1 << 30).unwrap();
        let a = blob(4);
        for at in [3usize, 20, 60, 90, 130, 5000, 131_000] {
            store.keep(7300, &[9; 32], &[a.0], &[a.clone()]).unwrap();
            assert_eq!(store.find(7300, &[a.0]), Kept::Whole(vec![a.1.clone()]));
            let path = store.path(7300);
            let mut bytes = Vec::new();
            File::open(&path).unwrap().read_to_end(&mut bytes).unwrap();
            bytes[at] ^= 1;
            fs::write(&path, &bytes).unwrap();
            assert!(!matches!(store.find(7300, &[a.0]), Kept::Whole(blobs) if !blobs.is_empty()), "byte {}", at);
            bytes[at] ^= 1;
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
            assert!(!matches!(store.find(7300, &[a.0]), Kept::Whole(blobs) if !blobs.is_empty()));
        }
        let _ = fs::remove_dir_all(&place);
    }

    #[test]
    fn the_oldest_slots_make_room() {
        let place = room("budget");
        let each = (HEAD + ROW + SUM + BLOB) as u64;
        let store = BlobStore::open(&place, 3 * each).unwrap();
        let a = blob(5);
        for slot in [7199, 7200, 7201, 14400, 14401] {
            store.keep(slot, &[9; 32], &[a.0], &[a.clone()]).unwrap();
        }
        assert_eq!((store.slots(), store.bytes()), (3, 3 * each));
        assert_eq!(store.find(7200, &[]), Kept::Nothing);
        assert!(!Path::new(&place).join("0").exists() && Path::new(&place).join("1").exists());
        store.forget_before(14401);
        assert_eq!((store.slots(), store.bytes()), (1, each));
        fs::write(store.path(14401).with_extension("part"), b"half").unwrap();
        let again = BlobStore::open(&place, 3 * each).unwrap();
        assert_eq!((again.slots(), again.bytes()), (1, each));
        assert!(!store.path(14401).with_extension("part").exists());
        let _ = fs::remove_dir_all(&place);
    }
}
