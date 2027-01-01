use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub const SIGINT: u32 = 2;
pub const SIGTERM: u32 = 15;

fn set_of(signals: &[u32]) -> Result<[u64; 1], Errno> {
    let mut set = 0u64;
    for &signal in signals.iter() {
        if signal == 0 || signal > 64 {
            return Err(Errno(EINVAL));
        }
        set |= 1u64 << (signal - 1);
    }
    Ok([set])
}

fn mask(how: i64, signals: &[u32]) -> Result<(), Errno> {
    let set = set_of(signals)?;
    check_unit(unsafe { raw::syscall4(SYS_RT_SIGPROCMASK, how, set.as_ptr() as usize as i64, 0, 8) })
}

pub fn block(signals: &[u32]) -> Result<(), Errno> {
    mask(SIG_BLOCK, signals)
}

pub fn unblock(signals: &[u32]) -> Result<(), Errno> {
    mask(SIG_UNBLOCK, signals)
}

pub fn take(signals: &[u32]) -> Result<Option<u32>, Errno> {
    let set = set_of(signals)?;
    let wait = [0i64; 2];
    match check(unsafe { raw::syscall4(SYS_RT_SIGTIMEDWAIT, set.as_ptr() as usize as i64, 0, wait.as_ptr() as usize as i64, 8) }) {
        Err(Errno(EAGAIN)) => Ok(None),
        taken => taken.map(|signal| Some(signal as u32)),
    }
}
