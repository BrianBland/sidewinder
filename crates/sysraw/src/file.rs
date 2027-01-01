use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub fn openat(directory_fd: i32, path_with_nul: &[u8], flags: i64, mode: u32) -> Result<i32, Errno> {
    if path_with_nul.last() != Some(&0) {
        return Err(Errno(EINVAL));
    }
    let result = unsafe {
        raw::syscall4(SYS_OPENAT, directory_fd as i64, path_with_nul.as_ptr() as usize as i64, flags, mode as i64)
    };
    check(result).map(|fd| fd as i32)
}

pub fn size(fd: i32) -> Result<u64, Errno> {
    check(unsafe { raw::syscall3(SYS_LSEEK, fd as i64, 0, SEEK_END) }).map(|end| end as u64)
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
        Err(Errno(EAGAIN)) => Ok(false),
        locked => locked.map(|()| true),
    }
}

pub fn load_extents(fd: i32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_IOCTL, fd as i64, EXT4_IOC_PRECACHE_EXTENTS) })
}

pub fn count_extents(fd: i32, start: u64, length: u64) -> Result<u64, Errno> {
    let mut words = [start, length, 0, 0];
    let pointer = words.as_mut_ptr() as usize as i64;
    check_unit(unsafe { raw::syscall3(SYS_IOCTL, fd as i64, FS_IOC_FIEMAP, pointer) })?;
    Ok(words[2] >> 32)
}
