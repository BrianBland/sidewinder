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

pub fn fchmod(fd: i32, mode: u32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_FCHMOD, fd as i64, mode as i64) })
}
