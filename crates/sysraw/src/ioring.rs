use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub unsafe fn io_uring_setup(entries: u32, params: usize) -> Result<i32, Errno> {
    check(unsafe { raw::syscall2(SYS_IO_URING_SETUP, entries as i64, params as i64) }).map(|fd| fd as i32)
}

pub unsafe fn io_uring_enter(fd: i32, to_submit: u32, min_complete: u32, flags: u32) -> Result<u32, Errno> {
    check(unsafe { raw::syscall6(SYS_IO_URING_ENTER, fd as i64, to_submit as i64, min_complete as i64, flags as i64, 0, 0) }).map(|consumed| consumed as u32)
}

pub unsafe fn io_uring_register(fd: i32, opcode: u32, argument: usize, count: u32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall4(SYS_IO_URING_REGISTER, fd as i64, opcode as i64, argument as i64, count as i64) })
}
