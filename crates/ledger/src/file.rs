use sys::numbers::{AT_FDCWD, EINTR, ENOENT, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_RDONLY, O_RDWR};

use crate::error::Error;

const DIGITS: usize = 10;
const SUFFIX: &[u8] = b".blocks";

pub struct File {
    fd: i32,
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = sys::file::close(self.fd);
    }
}

pub fn path_of(prefix: &[u8], seq: u64) -> Vec<u8> {
    named(prefix, seq, SUFFIX)
}

pub fn named(prefix: &[u8], seq: u64, suffix: &[u8]) -> Vec<u8> {
    let mut digits = [b'0'; DIGITS];
    let mut left = seq;
    let mut at = DIGITS;
    while at > 0 {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
    }
    let mut path = Vec::with_capacity(prefix.len() + DIGITS + suffix.len() + 1);
    path.extend_from_slice(prefix);
    path.extend_from_slice(digits.as_slice());
    path.extend_from_slice(suffix);
    path.push(0);
    path
}

pub fn open(path: &[u8], flags: i64) -> Result<File, Error> {
    match sys::file::openat(AT_FDCWD, path, flags | O_CLOEXEC, 0o644) {
        Ok(fd) => Ok(File { fd }),
        Err(errno) => Err(if errno.0 == ENOENT { Error::Gone } else { Error::Io(errno.0) }),
    }
}

pub fn sync_directory(prefix: &[u8]) -> Result<(), Error> {
    let mut end = prefix.len();
    while end > 0 && prefix[end - 1] != b'/' {
        end -= 1;
    }
    let mut path = Vec::with_capacity(end + 2);
    path.extend_from_slice(&prefix[..end]);
    path.push(b'.');
    path.push(0);
    open(path.as_slice(), O_RDONLY | O_DIRECTORY)?.sync()
}

pub fn remove(prefix: &[u8], seq: u64) {
    let _ = sys::file::unlinkat(AT_FDCWD, path_of(prefix, seq).as_slice(), 0);
}

impl File {
    pub fn to_read(prefix: &[u8], seq: u64) -> Result<File, Error> {
        open(path_of(prefix, seq).as_slice(), O_RDONLY)
    }

    pub fn to_write(prefix: &[u8], seq: u64) -> Result<File, Error> {
        open(path_of(prefix, seq).as_slice(), O_RDWR)
    }

    pub fn create(prefix: &[u8], seq: u64) -> Result<File, Error> {
        open(path_of(prefix, seq).as_slice(), O_RDWR | O_CREAT | O_EXCL)
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn read_some(&self, buffer: &mut [u8], offset: u64) -> Result<usize, Error> {
        let len = buffer.len();
        let mut done = 0;
        while done < len {
            match sys::file::pread(self.fd, &mut buffer[done..len], offset + done as u64) {
                Ok(0) => return Ok(done),
                Ok(count) => done += count,
                Err(errno) => {
                    if errno.0 != EINTR {
                        return Err(Error::Io(errno.0));
                    }
                }
            }
        }
        Ok(done)
    }

    pub fn read_exact(&self, buffer: &mut [u8], offset: u64) -> Result<(), Error> {
        let len = buffer.len();
        if self.read_some(buffer, offset)? == len { Ok(()) } else { Err(Error::Damaged) }
    }

    pub fn write_all(&self, bytes: &[u8], offset: u64) -> Result<(), Error> {
        let len = bytes.len();
        let mut done = 0;
        while done < len {
            match sys::file::pwrite(self.fd, &bytes[done..len], offset + done as u64) {
                Ok(count) => done += count,
                Err(errno) => {
                    if errno.0 != EINTR {
                        return Err(Error::Io(errno.0));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn truncate(&self, len: u64) -> Result<(), Error> {
        match sys::file::ftruncate(self.fd, len) {
            Ok(()) => Ok(()),
            Err(errno) => Err(Error::Io(errno.0)),
        }
    }

    pub fn sync(&self) -> Result<(), Error> {
        match sys::file::fsync(self.fd) {
            Ok(()) => Ok(()),
            Err(errno) => Err(Error::Io(errno.0)),
        }
    }
}
