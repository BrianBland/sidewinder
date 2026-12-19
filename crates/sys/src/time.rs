use crate::errno::{Errno, check_unit};
use crate::numbers::*;
use crate::raw;

pub const NANOS_PER_SECOND: i64 = 1_000_000_000;

pub fn clock_gettime(clock: i64) -> Result<(i64, i64), Errno> {
    let mut timespec = [0i64; 2];
    let result = unsafe { raw::syscall2(SYS_CLOCK_GETTIME, clock, timespec.as_mut_slice().as_mut_ptr() as usize as i64) };
    match check_unit(result) {
        Ok(()) => Ok((timespec[0], timespec[1])),
        Err(errno) => Err(errno),
    }
}

pub fn clock_nanos(clock: i64) -> Result<u64, Errno> {
    match clock_gettime(clock) {
        Ok((seconds, nanos)) => Ok((seconds as u64).wrapping_mul(NANOS_PER_SECOND as u64).wrapping_add(nanos as u64)),
        Err(errno) => Err(errno),
    }
}

pub fn monotonic_nanos() -> u64 {
    match clock_nanos(CLOCK_MONOTONIC) {
        Ok(nanos) => nanos,
        Err(_) => 0,
    }
}

pub fn monotonic_raw_nanos() -> u64 {
    match clock_nanos(CLOCK_MONOTONIC_RAW) {
        Ok(nanos) => nanos,
        Err(_) => 0,
    }
}

pub fn realtime_nanos() -> u64 {
    match clock_nanos(CLOCK_REALTIME) {
        Ok(nanos) => nanos,
        Err(_) => 0,
    }
}

pub fn nanosleep(seconds: i64, nanos: i64) -> Result<(), Errno> {
    let mut wanted = [seconds, nanos];
    loop {
        let mut left = [0i64; 2];
        let result = unsafe {
            raw::syscall2(SYS_NANOSLEEP, wanted.as_mut_slice().as_mut_ptr() as usize as i64, left.as_mut_slice().as_mut_ptr() as usize as i64)
        };
        match check_unit(result) {
            Ok(()) => return Ok(()),
            Err(errno) => {
                if errno.0 != EINTR {
                    return Err(errno);
                }
                wanted = left;
            }
        }
    }
}
