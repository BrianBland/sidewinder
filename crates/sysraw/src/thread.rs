use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub fn gettid() -> i32 {
    unsafe { raw::syscall0(SYS_GETTID) as i32 }
}

pub fn sched_setaffinity(tid: i32, cpu_mask: &[u64]) -> Result<(), Errno> {
    let bytes = cpu_mask.len() * 8;
    check_unit(unsafe {
        raw::syscall3(SYS_SCHED_SETAFFINITY, tid as i64, bytes as i64, cpu_mask.as_ptr() as usize as i64)
    })
}

pub fn sched_getaffinity(tid: i32, cpu_mask: &mut [u64]) -> Result<usize, Errno> {
    let bytes = cpu_mask.len() * 8;
    let result = unsafe {
        raw::syscall3(SYS_SCHED_GETAFFINITY, tid as i64, bytes as i64, cpu_mask.as_mut_ptr() as usize as i64)
    };
    check(result).map(|written| written as usize)
}

const SCHED_ATTR_SIZE: usize = 56;

pub(crate) fn sched_attr(tid: i32) -> Result<[u64; SCHED_ATTR_SIZE / 8], Errno> {
    let mut attr = [0u64; SCHED_ATTR_SIZE / 8];
    check_unit(unsafe {
        raw::syscall4(SYS_SCHED_GETATTR, tid as i64, attr.as_mut_ptr() as usize as i64, SCHED_ATTR_SIZE as i64, 0)
    })?;
    Ok(attr)
}

pub fn set_nice(tid: i32, nice: i32) -> Result<(), Errno> {
    let mut attr = sched_attr(tid)?;
    attr[0] = (attr[0] & !0xffff_ffff) | SCHED_ATTR_SIZE as u64;
    attr[1] = 0;
    attr[2] = (attr[2] & !0xffff_ffff) | nice as u32 as u64;
    check_unit(unsafe { raw::syscall3(SYS_SCHED_SETATTR, tid as i64, attr.as_ptr() as usize as i64, 0) })
}

pub fn nice(tid: i32) -> Result<i32, Errno> {
    Ok(sched_attr(tid)?[2] as u32 as i32)
}
