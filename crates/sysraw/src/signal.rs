use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub const SIGINT: u32 = 2;
pub const SIGUSR1: u32 = 10;
pub const SIGTERM: u32 = 15;

fn set_of(signals: &[u32]) -> Result<[u64; 1], Errno> {
    let mut set = 0u64;
    let mut index = 0;
    while index < signals.len() {
        if signals[index] == 0 || signals[index] > 64 {
            return Err(Errno(EINVAL));
        }
        set |= 1u64 << (signals[index] - 1);
        index += 1;
    }
    Ok([set])
}

pub fn block(signals: &[u32]) -> Result<(), Errno> {
    let set = set_of(signals)?;
    check_unit(unsafe { raw::syscall4(SYS_RT_SIGPROCMASK, SIG_BLOCK, set.as_ptr() as usize as i64, 0, 8) })
}

pub fn take(signals: &[u32]) -> Result<Option<u32>, Errno> {
    let set = set_of(signals)?;
    let wait = [0i64; 2];
    let result = unsafe { raw::syscall4(SYS_RT_SIGTIMEDWAIT, set.as_ptr() as usize as i64, 0, wait.as_ptr() as usize as i64, 8) };
    match check(result) {
        Ok(signal) => Ok(Some(signal as u32)),
        Err(errno) => {
            if errno.0 == EAGAIN {
                Ok(None)
            } else {
                Err(errno)
            }
        }
    }
}

pub fn send_to_thread(tid: i32, signal: u32) -> Result<(), Errno> {
    let pid = unsafe { raw::syscall0(SYS_GETPID) };
    check_unit(unsafe { raw::syscall3(SYS_TGKILL, pid, tid as i64, signal as i64) })
}
