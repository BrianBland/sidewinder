use crate::errno::{Errno, count, descriptor, refusal, unit};
use crate::kernel;
use crate::numbers::*;

const PATH_LIMIT: usize = 4096;

enum PathCall {
    Open(i32, u32, u32),
    Unlink(i32, u32),
    Memfd(u32),
}

fn path_call(path_with_nul: &[u8], call: PathCall) -> isize {
    let len = path_with_nul.len();
    if len == 0 || len > PATH_LIMIT {
        return refusal(EINVAL);
    }
    if path_with_nul[len - 1] != 0 {
        return refusal(EINVAL);
    }
    let text = &path_with_nul[0..len - 1];
    let mut string = Vec::new();
    for &byte in text {
        if byte == 0 {
            return refusal(EINVAL);
        }
        string.push(byte);
    }
    if string.len() >= PATH_LIMIT {
        return refusal(EINVAL);
    }
    string.push(0);
    match call {
        PathCall::Open(directory, wanted, wanted_mode) => {
            let flags = wanted | 0x100;
            let creates = flags / 0x40 % 2 == 1 || flags / 0x40_0000 % 2 == 1;
            let mode = if creates { wanted_mode } else { 0 };
            if flags / 0x100 % 2 == 1 && flags / 0x2000 % 2 != 1 && flags / 0x4000 % 2 != 1 {
                kernel::openat(directory as u32, string.as_slice(), flags, mode)
            } else {
                refusal(EINVAL)
            }
        }
        PathCall::Unlink(directory, flags) => kernel::unlinkat(directory as u32, string.as_slice(), flags),
        PathCall::Memfd(flags) => {
            if flags & 0xffff_ffe4 == 0 {
                kernel::memfd_create(string.as_slice(), flags)
            } else {
                refusal(EINVAL)
            }
        }
    }
}

pub fn memfd_create(name_with_nul: &[u8], flags: i64) -> Result<i32, Errno> {
    descriptor(path_call(name_with_nul, PathCall::Memfd(flags as u32)))
}

pub fn openat(directory_fd: i32, path_with_nul: &[u8], flags: i64, mode: u32) -> Result<i32, Errno> {
    descriptor(path_call(path_with_nul, PathCall::Open(directory_fd, flags as u32, mode)))
}

pub fn unlinkat(directory_fd: i32, path_with_nul: &[u8], flags: i64) -> Result<(), Errno> {
    unit(path_call(path_with_nul, PathCall::Unlink(directory_fd, flags as u32)))
}

pub fn close(fd: i32) -> Result<(), Errno> {
    unit(unsafe { kernel::close(fd as u32) })
}

pub fn ftruncate(fd: i32, len: u64) -> Result<(), Errno> {
    unit(kernel::ftruncate(fd as u32, len as usize))
}

pub fn fsync(fd: i32) -> Result<(), Errno> {
    unit(kernel::fsync(fd as u32))
}

pub fn read(fd: i32, buffer: &mut [u8]) -> Result<usize, Errno> {
    count(kernel::read(fd as u32, buffer))
}

pub fn write(fd: i32, data: &[u8]) -> Result<usize, Errno> {
    count(kernel::write(fd as u32, data))
}

pub fn pread(fd: i32, buffer: &mut [u8], offset: u64) -> Result<usize, Errno> {
    count(kernel::pread64(fd as u32, buffer, offset as usize))
}

pub fn pwrite(fd: i32, data: &[u8], offset: u64) -> Result<usize, Errno> {
    count(kernel::pwrite64(fd as u32, data, offset as usize))
}

pub fn eventfd2(initial: u32, flags: i64) -> Result<i32, Errno> {
    descriptor(kernel::eventfd2(initial, flags as u32))
}

pub fn getrandom(buffer: &mut [u8], flags: i64) -> Result<usize, Errno> {
    if buffer.len() == 0 {
        return Ok(0);
    }
    count(kernel::getrandom(buffer, flags as u32))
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
