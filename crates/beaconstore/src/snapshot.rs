use ledger::Error;
use ledger::bytes::get_u64;
use ledger::bytes::put_u64;
use ledger::bytes::sum;
use ledger::bytes::word32;
use ledger::file::named;
use ledger::file::open;
use ledger::file::sync_directory;
use sys::numbers::AT_FDCWD;
use sys::numbers::EINVAL;
use sys::numbers::O_CREAT;
use sys::numbers::O_RDONLY;
use sys::numbers::O_RDWR;
use sys::numbers::O_TRUNC;

pub const SUFFIX: &[u8] = b".state";
const HEAD: usize = 80;
const PIECE: usize = 1 << 22;
const MARK: u64 = 0x3130_6574_6174_7362;
const MOST: u64 = 1 << 33;

pub struct Snapshot {
    pub slot: u64,
    pub root: [u8; 32],
    pub bytes: Vec<u8>,
}

fn seal(seed: u64, before: u64, piece: &[u8]) -> u64 {
    sum(seed ^ before, piece)
}

fn head_of(chain: u64, slot: u64, root: &[u8; 32], len: u64, body: u64) -> [u8; HEAD] {
    let mut out = [0u8; HEAD];
    let bytes = &mut out[..];
    put_u64(bytes, 0, MARK);
    put_u64(bytes, 8, slot);
    bytes[16..48].copy_from_slice(root);
    put_u64(bytes, 48, len);
    put_u64(bytes, 56, body);
    put_u64(bytes, 64, chain);
    let own = sum(MARK, &bytes[..72]);
    put_u64(bytes, 72, own);
    out
}

pub fn write(prefix: &[u8], chain: u64, slot: u64, root: &[u8; 32], bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() as u64 > MOST {
        return Err(Error::Io(EINVAL));
    }
    let file = open(named(prefix, slot, SUFFIX).as_slice(), O_RDWR | O_CREAT | O_TRUNC)?;
    let mut at: usize = 0;
    let mut body: u64 = 0;
    while at < bytes.len() {
        let end = if bytes.len() - at > PIECE { at + PIECE } else { bytes.len() };
        file.write_all(&bytes[at..end], HEAD as u64 + at as u64)?;
        body = seal(chain, body, &bytes[at..end]);
        at = end;
    }
    file.sync()?;
    file.write_all(head_of(chain, slot, root, bytes.len() as u64, body).as_slice(), 0)?;
    file.sync()?;
    sync_directory(prefix)
}

pub fn read(prefix: &[u8], chain: u64, slot: u64) -> Result<Snapshot, Error> {
    let file = open(named(prefix, slot, SUFFIX).as_slice(), O_RDONLY)?;
    let mut head = [0u8; HEAD];
    file.read_exact(&mut head, 0)?;
    let bytes = &head[..];
    let len = get_u64(bytes, 48);
    let right = head_of(chain, slot, &word32(&bytes[16..48]), len, get_u64(bytes, 56));
    if right != head || len > MOST {
        return Err(Error::Damaged);
    }
    let mut out: Vec<u8> = Vec::new();
    let mut piece = vec![0u8; PIECE];
    let mut body: u64 = 0;
    while (out.len() as u64) < len {
        let left = len - out.len() as u64;
        let take = if left > PIECE as u64 { PIECE } else { left as usize };
        file.read_exact(&mut piece[..take], HEAD as u64 + out.len() as u64)?;
        body = seal(chain, body, &piece[..take]);
        out.extend_from_slice(&piece[..take]);
    }
    if body != get_u64(bytes, 56) {
        return Err(Error::Damaged);
    }
    Ok(Snapshot { slot: slot, root: word32(&bytes[16..48]), bytes: out })
}

pub fn root(prefix: &[u8], chain: u64, slot: u64) -> Result<[u8; 32], Error> {
    let file = open(named(prefix, slot, SUFFIX).as_slice(), O_RDONLY)?;
    let mut head = [0u8; HEAD];
    file.read_exact(&mut head, 0)?;
    let bytes = &head[..];
    let root = word32(&bytes[16..48]);
    if head_of(chain, slot, &root, get_u64(bytes, 48), get_u64(bytes, 56)) != head {
        return Err(Error::Damaged);
    }
    Ok(root)
}

pub fn remove(prefix: &[u8], slot: u64) {
    let _ = sys::file::unlinkat(AT_FDCWD, named(prefix, slot, SUFFIX).as_slice(), 0);
}
