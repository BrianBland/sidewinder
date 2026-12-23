use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub fn openat(directory_fd: i32, path_with_nul: &[u8], flags: i64, mode: u32) -> Result<i32, Errno> {
    if path_with_nul.len() == 0 || path_with_nul[path_with_nul.len() - 1] != 0 {
        return Err(Errno(EINVAL));
    }
    let result = unsafe {
        raw::syscall4(SYS_OPENAT, directory_fd as i64, path_with_nul.as_ptr() as usize as i64, flags, mode as i64)
    };
    match check(result) {
        Ok(fd) => Ok(fd as i32),
        Err(errno) => Err(errno),
    }
}

fn lseek(fd: i32, offset: u64, whence: i64) -> Result<u64, Errno> {
    let result = unsafe { raw::syscall3(SYS_LSEEK, fd as i64, offset as i64, whence) };
    match check(result) {
        Ok(position) => Ok(position as u64),
        Err(errno) => Err(errno),
    }
}

pub fn seek_data(fd: i32, offset: u64) -> Result<Option<u64>, Errno> {
    match lseek(fd, offset, SEEK_DATA) {
        Ok(position) => Ok(Some(position)),
        Err(errno) => {
            if errno.0 == ENXIO {
                Ok(None)
            } else {
                Err(errno)
            }
        }
    }
}

pub fn seek_hole(fd: i32, offset: u64) -> Result<u64, Errno> {
    lseek(fd, offset, SEEK_HOLE)
}

pub fn size(fd: i32) -> Result<u64, Errno> {
    lseek(fd, 0, SEEK_END)
}

pub fn expect_random(fd: i32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall4(SYS_FADVISE64, fd as i64, 0, 0, FADV_RANDOM) })
}

pub fn write_out(fd: i32, offset: u64, len: u64) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall4(SYS_SYNC_FILE_RANGE, fd as i64, offset as i64, len as i64, SYNC_FILE_RANGE_ALL) })
}

const STATFS_WORDS: usize = 15;
const STATFS_BLOCK_SIZE: usize = 1;
const STATFS_AVAILABLE: usize = 4;

pub fn free_bytes(fd: i32) -> Result<u64, Errno> {
    let mut words = [0u64; STATFS_WORDS];
    check_unit(unsafe { raw::syscall2(SYS_FSTATFS, fd as i64, words.as_mut_ptr() as usize as i64) })?;
    Ok(words[STATFS_AVAILABLE].saturating_mul(words[STATFS_BLOCK_SIZE]))
}

pub fn fchmod(fd: i32, mode: u32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_FCHMOD, fd as i64, mode as i64) })
}

pub fn lock_alone(fd: i32) -> Result<bool, Errno> {
    match check_unit(unsafe { raw::syscall2(SYS_FLOCK, fd as i64, LOCK_EX | LOCK_NB) }) {
        Ok(()) => Ok(true),
        Err(errno) => {
            if errno.0 == EAGAIN {
                Ok(false)
            } else {
                Err(errno)
            }
        }
    }
}

const FIEMAP_HEADER: usize = 32;
const FIEMAP_EXTENT: usize = 56;
const FIEMAP_BATCH: usize = 1024;

pub fn fiemap(fd: i32, start: u64, length: u64, flags: u32, out: &mut Vec<(u64, u64, u32)>) -> Result<(), Errno> {
    let mut buffer: Vec<u64> = Vec::new();
    buffer.resize((FIEMAP_HEADER + FIEMAP_EXTENT * FIEMAP_BATCH) / 8, 0);
    let end = start.saturating_add(length);
    let mut at = start;
    while at < end {
        for word in buffer.iter_mut() {
            *word = 0;
        }
        buffer[0] = at;
        buffer[1] = end - at;
        buffer[2] = flags as u64;
        buffer[3] = FIEMAP_BATCH as u64;
        let pointer = buffer.as_mut_ptr() as usize as i64;
        check_unit(unsafe { raw::syscall3(SYS_IOCTL, fd as i64, FS_IOC_FIEMAP, pointer) })?;
        let mapped = (buffer[2] >> 32) as usize;
        if mapped == 0 {
            return Ok(());
        }
        let mut last = false;
        let mut next = at;
        for index in 0..mapped {
            let base = (FIEMAP_HEADER + index * FIEMAP_EXTENT) / 8;
            let logical = buffer[base];
            let extent_length = buffer[base + 2];
            let extent_flags = buffer[base + 5] as u32;
            out.push((logical, extent_length, extent_flags));
            next = logical + extent_length;
            last = extent_flags & FIEMAP_EXTENT_LAST != 0;
        }
        if last || next <= at {
            return Ok(());
        }
        at = next;
    }
    Ok(())
}
