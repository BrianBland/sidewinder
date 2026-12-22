use std::sync::atomic::AtomicU32;

use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub const THREAD_NAME_LIMIT: usize = 15;

pub fn gettid() -> i32 {
    unsafe { raw::syscall0(SYS_GETTID) as i32 }
}

pub fn getpid() -> i32 {
    unsafe { raw::syscall0(SYS_GETPID) as i32 }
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
    match check(result) {
        Ok(written) => Ok(written as usize),
        Err(errno) => Err(errno),
    }
}

const SCHED_ATTR_SIZE: usize = 56;

fn sched_attr(tid: i32) -> Result<[u64; SCHED_ATTR_SIZE / 8], Errno> {
    let mut attr = [0u64; SCHED_ATTR_SIZE / 8];
    check_unit(unsafe {
        raw::syscall4(SYS_SCHED_GETATTR, tid as i64, attr.as_mut_ptr() as usize as i64, SCHED_ATTR_SIZE as i64, 0)
    })?;
    Ok(attr)
}

pub fn sched_policy(tid: i32) -> Result<u32, Errno> {
    Ok((sched_attr(tid)?[0] >> 32) as u32)
}

pub fn sched_slice(tid: i32) -> Result<u64, Errno> {
    Ok(sched_attr(tid)?[3])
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

pub fn set_sched_slice(tid: i32, nanos: u64) -> Result<(), Errno> {
    let mut attr = sched_attr(tid)?;
    attr[0] = (attr[0] & !0xffff_ffff) | SCHED_ATTR_SIZE as u64;
    attr[1] = 0;
    attr[2] &= 0xffff_ffff;
    attr[3] = nanos;
    check_unit(unsafe { raw::syscall3(SYS_SCHED_SETATTR, tid as i64, attr.as_ptr() as usize as i64, 0) })
}

pub fn pin_to_cpu(cpu: usize) -> Result<(), Errno> {
    let mut mask = [0u64; 16];
    if cpu >= 1024 {
        return Err(Errno(EINVAL));
    }
    mask[cpu / 64] = 1u64 << (cpu % 64);
    sched_setaffinity(0, &mask)
}

pub fn getcpu() -> Result<(u32, u32), Errno> {
    let mut place = [0u32; 2];
    let cpu = place.as_mut_slice().as_mut_ptr() as usize;
    let result = unsafe { raw::syscall3(SYS_GETCPU, cpu as i64, (cpu + 4) as i64, 0) };
    match check_unit(result) {
        Ok(()) => Ok((place[0], place[1])),
        Err(errno) => Err(errno),
    }
}

pub fn set_thread_name(name: &[u8]) -> Result<(), Errno> {
    let mut buffer = [0u8; 16];
    let mut i = 0;
    while i < name.len() && i < THREAD_NAME_LIMIT {
        buffer[i] = name[i];
        i += 1;
    }
    check_unit(unsafe { raw::syscall2(SYS_PRCTL, PR_SET_NAME, buffer.as_mut_slice().as_mut_ptr() as usize as i64) })
}

pub fn thread_name() -> Result<[u8; 16], Errno> {
    let mut buffer = [0u8; 16];
    let result = unsafe { raw::syscall2(SYS_PRCTL, PR_GET_NAME, buffer.as_mut_slice().as_mut_ptr() as usize as i64) };
    match check_unit(result) {
        Ok(()) => Ok(buffer),
        Err(errno) => Err(errno),
    }
}

pub fn futex_wait(word: &AtomicU32, expected: u32, timeout: Option<(i64, i64)>) -> Result<(), Errno> {
    let address = word as *const AtomicU32 as usize;
    let mut timespec = [0i64; 2];
    let mut timeout_address = 0usize;
    if let Some((seconds, nanos)) = timeout {
        timespec[0] = seconds;
        timespec[1] = nanos;
        timeout_address = timespec.as_mut_slice().as_mut_ptr() as usize;
    }
    check_unit(unsafe {
        raw::syscall4(
            SYS_FUTEX,
            address as i64,
            FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
            expected as i64,
            timeout_address as i64,
        )
    })
}

pub fn futex_wake(word: &AtomicU32, count: u32) -> Result<u32, Errno> {
    let address = word as *const AtomicU32 as usize;
    let result = unsafe { raw::syscall3(SYS_FUTEX, address as i64, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, count as i64) };
    match check(result) {
        Ok(woken) => Ok(woken as u32),
        Err(errno) => Err(errno),
    }
}
