use crate::codec::{get_u64, put_u64};
use crate::io::{Error, io, read_full, write_all};
use crate::record;
use sys::numbers::{AT_FDCWD, ENOENT, O_CLOEXEC, O_CREAT, O_RDWR, O_TRUNC};

pub const SEGMENT_MAGIC: u64 = 0x314c_4157_4c49_4f43;
pub const SEGMENT_HEADER: u64 = 16;

pub struct Wal {
    prefix: Vec<u8>,
    seq: u64,
    fd: i32,
    offset: u64,
    limit: u64,
}

pub fn segment_path(prefix: &[u8], seq: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(prefix);
    out.extend_from_slice(b".wal.".as_slice());
    let digits = b"0123456789abcdef";
    let mut shift = 64u32;
    while shift > 0 {
        shift -= 4;
        out.push(digits[((seq >> shift) & 15) as usize]);
    }
    out.push(0);
    out
}

pub fn open_segment(prefix: &[u8], seq: u64) -> Result<Option<i32>, Error> {
    open_segment_with(prefix, seq, O_RDWR)
}

pub fn open_segment_with(prefix: &[u8], seq: u64, access: i64) -> Result<Option<i32>, Error> {
    let path = segment_path(prefix, seq);
    match sys::file::openat(AT_FDCWD, path.as_slice(), access | O_CLOEXEC, 0) {
        Ok(fd) => {
            let mut header = [0u8; 16];
            let got = read_full(fd, header.as_mut_slice(), 0)?;
            if got == 16 && get_u64(header.as_slice(), 0) == SEGMENT_MAGIC && get_u64(header.as_slice(), 8) == seq {
                Ok(Some(fd))
            } else {
                let _ = sys::file::close(fd);
                Ok(None)
            }
        }
        Err(errno) => {
            if errno.0 == ENOENT {
                Ok(None)
            } else {
                Err(Error::Io(errno.0))
            }
        }
    }
}

pub fn remove_segment(prefix: &[u8], seq: u64) -> bool {
    let path = segment_path(prefix, seq);
    sys::file::unlinkat(AT_FDCWD, path.as_slice(), 0).is_ok()
}

pub fn read_record(fd: i32, offset: u64, out: &mut Vec<u8>) -> Result<bool, Error> {
    out.clear();
    out.resize(record::RECORD_HEADER, 0);
    if read_full(fd, out.as_mut_slice(), offset)? != record::RECORD_HEADER {
        return Ok(false);
    }
    let body_len = match record::header_body_len(out.as_slice()) {
        Some(body_len) => body_len,
        None => return Ok(false),
    };
    let total = record::padded_len(body_len);
    out.resize(total, 0);
    let rest = read_full(fd, &mut out[record::RECORD_HEADER..total], offset + record::RECORD_HEADER as u64)?;
    if rest != total - record::RECORD_HEADER {
        return Ok(false);
    }
    Ok(record::valid(out.as_slice()))
}

fn create_segment(prefix: &[u8], seq: u64) -> Result<i32, Error> {
    let path = segment_path(prefix, seq);
    let fd = io(sys::file::openat(AT_FDCWD, path.as_slice(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0o644))?;
    let mut header = [0u8; 16];
    put_u64(header.as_mut_slice(), 0, SEGMENT_MAGIC);
    put_u64(header.as_mut_slice(), 8, seq);
    write_all(fd, header.as_slice(), 0)?;
    io(sys::file::fsync(fd))?;
    Ok(fd)
}

impl Wal {
    pub fn create(prefix: &[u8], seq: u64, limit: u64) -> Result<Wal, Error> {
        let fd = create_segment(prefix, seq)?;
        let mut owned = Vec::new();
        owned.extend_from_slice(prefix);
        Ok(Wal { prefix: owned, seq, fd, offset: SEGMENT_HEADER, limit })
    }

    pub fn open(prefix: &[u8], seq: u64, limit: u64) -> Result<Wal, Error> {
        let fd = match open_segment(prefix, seq)? {
            Some(fd) => fd,
            None => return Wal::create(prefix, seq, limit),
        };
        let mut owned = Vec::new();
        owned.extend_from_slice(prefix);
        Ok(Wal { prefix: owned, seq, fd, offset: SEGMENT_HEADER, limit })
    }

    pub fn settle(&mut self, seq: u64, offset: u64) -> Result<(), Error> {
        if seq != self.seq {
            let fd = match open_segment(self.prefix.as_slice(), seq)? {
                Some(fd) => fd,
                None => create_segment(self.prefix.as_slice(), seq)?,
            };
            let _ = sys::file::close(self.fd);
            self.fd = fd;
            self.seq = seq;
        }
        io(sys::file::ftruncate(self.fd, offset))?;
        self.offset = offset;
        Ok(())
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn append(&mut self, bytes: &[u8]) -> Result<(u64, u64), Error> {
        if self.offset >= self.limit {
            io(sys::file::fsync(self.fd))?;
            let fd = create_segment(self.prefix.as_slice(), self.seq + 1)?;
            let _ = sys::file::close(self.fd);
            self.fd = fd;
            self.seq += 1;
            self.offset = SEGMENT_HEADER;
        }
        let at = self.offset;
        write_all(self.fd, bytes, at)?;
        self.offset += bytes.len() as u64;
        Ok((self.seq, at))
    }

    pub fn read(&self, seq: u64, offset: u64, out: &mut Vec<u8>) -> Result<bool, Error> {
        if seq == self.seq {
            return read_record(self.fd, offset, out);
        }
        match open_segment(self.prefix.as_slice(), seq)? {
            Some(fd) => {
                let result = read_record(fd, offset, out);
                let _ = sys::file::close(fd);
                result
            }
            None => Ok(false),
        }
    }
}

impl Drop for Wal {
    fn drop(&mut self) {
        let _ = sys::file::close(self.fd);
    }
}
