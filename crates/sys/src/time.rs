use crate::errno::{Errno, unit};
use crate::kernel;
use crate::numbers::*;

pub const NANOS_PER_SECOND: i64 = 1_000_000_000;

fn word(bytes: &[u8; 16], at: usize) -> i64 {
    let mut value = [0u8; 8];
    let mut i = 0;
    while i < 8 {
        value[i] = bytes[at + i];
        i += 1;
    }
    i64::from_ne_bytes(value)
}

fn timespec(seconds: i64, nanos: i64) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    let first = seconds.to_ne_bytes();
    let second = nanos.to_ne_bytes();
    let mut i = 0;
    while i < 8 {
        bytes[TIMESPEC_SECONDS + i] = first[i];
        bytes[TIMESPEC_NANOSECONDS + i] = second[i];
        i += 1;
    }
    bytes
}

pub fn clock_gettime(clock: i64) -> Result<(i64, i64), Errno> {
    if clock < 0 || clock > 7 {
        return Err(Errno(EINVAL));
    }
    let id = clock as u32;
    if id & 0xffff_fff8 != 0 {
        return Err(Errno(EINVAL));
    }
    let mut bytes = [0u8; 16];
    match unit(kernel::clock_gettime(id, &mut bytes)) {
        Ok(()) => Ok((word(&bytes, TIMESPEC_SECONDS), word(&bytes, TIMESPEC_NANOSECONDS))),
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
    let mut wanted = timespec(seconds, nanos);
    loop {
        let mut left = [0u8; 16];
        match unit(kernel::nanosleep(Some(wanted.as_slice()), Some(left.as_mut_slice()))) {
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
