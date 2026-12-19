use sys::errno::check;
use sys::Errno;

const SYS_POLL: i64 = 7;
const SYS_SENDTO: i64 = 44;

pub const POLLIN: u64 = 0x001;
pub const POLLOUT: u64 = 0x004;
pub const POLLERR: u64 = 0x008;
pub const POLLHUP: u64 = 0x010;
pub const POLLNVAL: u64 = 0x020;

pub fn poll_entry(fd: i32, events: u64) -> u64 {
    ((fd as u32) as u64) | (events << 32)
}

pub fn returned_events(entry: u64) -> u64 {
    entry >> 48
}

pub fn poll(entries: &mut [u64], timeout_millis: i32) -> Result<usize, Errno> {
    let result = unsafe {
        sys::raw::syscall3(SYS_POLL, entries.as_mut_ptr() as usize as i64, entries.len() as i64, timeout_millis as i64)
    };
    match check(result) {
        Ok(ready) => Ok(ready as usize),
        Err(errno) => Err(errno),
    }
}

pub fn send(fd: i32, data: &[u8]) -> Result<usize, Errno> {
    let flags = sys::numbers::MSG_NOSIGNAL | sys::numbers::MSG_DONTWAIT;
    let result = unsafe {
        sys::raw::syscall6(SYS_SENDTO, fd as i64, data.as_ptr() as usize as i64, data.len() as i64, flags, 0, 0)
    };
    match check(result) {
        Ok(count) => Ok(count as usize),
        Err(errno) => Err(errno),
    }
}
