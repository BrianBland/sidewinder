use crate::errno::{Errno, check};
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
