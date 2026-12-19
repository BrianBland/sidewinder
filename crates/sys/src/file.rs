use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

fn ends_with_nul(text: &[u8]) -> bool {
    text.len() > 0 && text[text.len() - 1] == 0
}

fn as_fd(result: i64) -> Result<i32, Errno> {
    match check(result) {
        Ok(fd) => Ok(fd as i32),
        Err(errno) => Err(errno),
    }
}

fn as_count(result: i64) -> Result<usize, Errno> {
    match check(result) {
        Ok(count) => Ok(count as usize),
        Err(errno) => Err(errno),
    }
}

pub fn memfd_create(name_with_nul: &[u8], flags: i64) -> Result<i32, Errno> {
    if !ends_with_nul(name_with_nul) {
        return Err(Errno(EINVAL));
    }
    as_fd(unsafe { raw::syscall2(SYS_MEMFD_CREATE, name_with_nul.as_ptr() as usize as i64, flags) })
}

pub fn openat(directory_fd: i32, path_with_nul: &[u8], flags: i64, mode: u32) -> Result<i32, Errno> {
    if !ends_with_nul(path_with_nul) {
        return Err(Errno(EINVAL));
    }
    as_fd(unsafe {
        raw::syscall4(SYS_OPENAT, directory_fd as i64, path_with_nul.as_ptr() as usize as i64, flags, mode as i64)
    })
}

pub fn unlinkat(directory_fd: i32, path_with_nul: &[u8], flags: i64) -> Result<(), Errno> {
    if !ends_with_nul(path_with_nul) {
        return Err(Errno(EINVAL));
    }
    check_unit(unsafe {
        raw::syscall3(SYS_UNLINKAT, directory_fd as i64, path_with_nul.as_ptr() as usize as i64, flags)
    })
}

pub fn close(fd: i32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall1(SYS_CLOSE, fd as i64) })
}

pub fn ftruncate(fd: i32, len: u64) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_FTRUNCATE, fd as i64, len as i64) })
}

pub fn fsync(fd: i32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall1(SYS_FSYNC, fd as i64) })
}

pub fn read(fd: i32, buffer: &mut [u8]) -> Result<usize, Errno> {
    let len = buffer.len();
    as_count(unsafe { raw::syscall3(SYS_READ, fd as i64, buffer.as_mut_ptr() as usize as i64, len as i64) })
}

pub fn write(fd: i32, data: &[u8]) -> Result<usize, Errno> {
    as_count(unsafe { raw::syscall3(SYS_WRITE, fd as i64, data.as_ptr() as usize as i64, data.len() as i64) })
}

pub fn pread(fd: i32, buffer: &mut [u8], offset: u64) -> Result<usize, Errno> {
    let len = buffer.len();
    as_count(unsafe {
        raw::syscall4(SYS_PREAD64, fd as i64, buffer.as_mut_ptr() as usize as i64, len as i64, offset as i64)
    })
}

pub fn pwrite(fd: i32, data: &[u8], offset: u64) -> Result<usize, Errno> {
    as_count(unsafe {
        raw::syscall4(SYS_PWRITE64, fd as i64, data.as_ptr() as usize as i64, data.len() as i64, offset as i64)
    })
}

pub fn eventfd2(initial: u32, flags: i64) -> Result<i32, Errno> {
    as_fd(unsafe { raw::syscall2(SYS_EVENTFD2, initial as i64, flags) })
}

pub fn getrandom(buffer: &mut [u8], flags: i64) -> Result<usize, Errno> {
    let len = buffer.len();
    as_count(unsafe { raw::syscall3(SYS_GETRANDOM, buffer.as_mut_ptr() as usize as i64, len as i64, flags) })
}

pub fn fill_random(buffer: &mut [u8]) -> Result<(), Errno> {
    let mut filled = 0;
    while filled < buffer.len() {
        let len = buffer.len();
        match getrandom(&mut buffer[filled..len], 0) {
            Ok(count) => filled += count,
            Err(errno) => {
                if errno.0 != EINTR {
                    return Err(errno);
                }
            }
        }
    }
    Ok(())
}
