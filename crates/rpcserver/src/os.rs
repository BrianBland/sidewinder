use sys::Errno;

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
    let mut encoded = Vec::with_capacity(entries.len());
    let mut i = 0;
    while i < entries.len() {
        encoded.push(entries[i].to_le_bytes());
        i += 1;
    }
    match sys::net::poll(encoded.as_mut_slice(), timeout_millis) {
        Ok(ready) => {
            let mut j = 0;
            while j < entries.len() {
                match encoded.get(j) {
                    Some(bytes) => entries[j] = u64::from_le_bytes(*bytes),
                    None => {}
                }
                j += 1;
            }
            Ok(ready)
        }
        Err(errno) => Err(errno),
    }
}

pub fn send(fd: i32, data: &[u8]) -> Result<usize, Errno> {
    sys::net::send(fd, data, sys::numbers::MSG_NOSIGNAL | sys::numbers::MSG_DONTWAIT)
}
