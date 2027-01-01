use crate::errno::{Errno, count, descriptor, unit};
use crate::kernel::calls as kernel;
use crate::numbers::*;
use crate::time;

const NAME_ROOM: usize = 128;
const NAME_LEN: [u8; 4] = [128, 0, 0, 0];
const ADDRESS_LEN: u32 = 16;
const POLL_LIMIT: usize = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Endpoint {
    pub ip: [u8; 4],
    pub port: u16,
}

impl Endpoint {
    pub fn to_bytes(self) -> [u8; 16] {
        let [a, b, c, d] = self.ip;
        let [high, low] = self.port.to_be_bytes();
        [AF_INET as u8, 0, high, low, a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0]
    }

    pub fn from_bytes(name: &[u8]) -> Result<Endpoint, Errno> {
        match name {
            [2, 0, high, low, a, b, c, d, ..] => Ok(Endpoint { ip: [*a, *b, *c, *d], port: u16::from_be_bytes([*high, *low]) }),
            _ => Err(Errno(EINVAL)),
        }
    }
}

pub fn socket(kind: i64) -> Result<i32, Errno> {
    let kind = kind as u32;
    if kind % 16 == 1 || kind % 16 == 2 {
        descriptor(kernel::socket(AF_INET as u32, kind, 0))
    } else {
        Err(Errno(EINVAL))
    }
}

pub fn bind(fd: i32, at: Endpoint) -> Result<(), Errno> {
    unit(kernel::bind(fd as u32, Some(at.to_bytes().as_slice()), ADDRESS_LEN))
}

pub fn connect(fd: i32, to: Endpoint) -> Result<(), Errno> {
    unit(kernel::connect(fd as u32, Some(to.to_bytes().as_slice()), ADDRESS_LEN))
}

pub fn listen(fd: i32, backlog: u32) -> Result<(), Errno> {
    unit(kernel::listen(fd as u32, backlog))
}

pub fn accept4(fd: i32, flags: i64) -> Result<(i32, Endpoint), Errno> {
    let mut name = [0u8; NAME_ROOM];
    let accepted = descriptor(kernel::accept4(fd as u32, &mut name, &mut { NAME_LEN }, flags as u32))?;
    let from = Endpoint::from_bytes(name.as_slice());
    if from.is_err() {
        let _ = crate::file::close(accepted);
    }
    Ok((accepted, from?))
}

pub fn getsockname(fd: i32) -> Result<Endpoint, Errno> {
    let mut name = [0u8; NAME_ROOM];
    unit(kernel::getsockname(fd as u32, &mut name, &mut { NAME_LEN }))?;
    Endpoint::from_bytes(name.as_slice())
}

pub enum Setting {
    ReuseAddress,
    NoDelay,
    ReceiveRoom(i32),
}

pub fn set(fd: i32, setting: Setting) -> Result<(), Errno> {
    let fd = fd as u32;
    let on = 1i32.to_ne_bytes();
    unit(match setting {
        Setting::ReuseAddress => kernel::setsockopt_reuseaddr(fd, 1, 2, Some(on.as_slice()), 4),
        Setting::NoDelay => kernel::setsockopt_nodelay(fd, 6, 1, Some(on.as_slice()), 4),
        Setting::ReceiveRoom(bytes) => kernel::setsockopt_rcvbuf(fd, 1, 8, Some(bytes.to_ne_bytes().as_slice()), 4),
    })
}

pub fn connected(fd: i32) -> Result<(), Errno> {
    let mut value = [0u8; NAME_ROOM];
    unit(kernel::getsockopt_error(fd as u32, 1, 4, &mut value, &mut { NAME_LEN }))?;
    match value {
        [0, 0, 0, 0, ..] => Ok(()),
        [a, b, c, d, ..] => Err(Errno(i32::from_ne_bytes([a, b, c, d]))),
    }
}

pub fn shutdown(fd: i32, how: i64) -> Result<(), Errno> {
    unit(kernel::shutdown(fd as u32, how as u32))
}

pub const POLLFD_SIZE: usize = 8;

pub fn pollfd(fd: i32, events: i64) -> [u8; POLLFD_SIZE] {
    let [a, b, c, d] = fd.to_le_bytes();
    let [low, high] = (events as u16).to_le_bytes();
    [a, b, c, d, low, high, 0, 0]
}

pub fn pollfd_revents(entry: &[u8; POLLFD_SIZE]) -> i64 {
    (entry[6] as i64) | ((entry[7] as i64) << 8)
}

pub fn poll(entries: &mut [[u8; POLLFD_SIZE]], timeout_ms: i32) -> Result<usize, Errno> {
    let entry_count = entries.len();
    if entry_count == 0 {
        if timeout_ms < 0 {
            return Err(Errno(EINVAL));
        }
        let millis = timeout_ms as i64;
        return time::nanosleep(millis / 1000, (millis % 1000) * 1_000_000).map(|()| 0);
    }
    if entry_count > POLL_LIMIT {
        return Err(Errno(EINVAL));
    }
    let mut buffer = Vec::new();
    for entry in entries.iter() {
        buffer.push(entry[0]);
        buffer.push(entry[1]);
        buffer.push(entry[2]);
        buffer.push(entry[3]);
        buffer.push(entry[4]);
        buffer.push(entry[5]);
        buffer.push(0);
        buffer.push(0);
    }
    let asked = entry_count as u32;
    if buffer.len() != entry_count * POLLFD_SIZE || asked == 0 {
        return Err(Errno(EINVAL));
    }
    let ready = count(kernel::poll(buffer.as_mut_slice(), asked, timeout_ms as u32))?;
    for (entry, seen) in entries.iter_mut().zip(buffer.chunks(POLLFD_SIZE)) {
        if let [.., low, high] = seen {
            entry[6] = *low;
            entry[7] = *high;
        }
    }
    Ok(ready)
}

pub fn send(fd: i32, data: &[u8], flags: i64) -> Result<usize, Errno> {
    let flags = flags as u32;
    if flags & 0x8400_0010 != 0 || flags / 0x2000_0000 % 2 == 1 {
        return Err(Errno(EINVAL));
    }
    count(kernel::sendto(fd as u32, data, flags, None, 0))
}

pub fn recv(fd: i32, buffer: &mut [u8], flags: i64) -> Result<usize, Errno> {
    let flags = flags as u32;
    if flags & 0x8200_0021 != 0 {
        return Err(Errno(EINVAL));
    }
    count(kernel::recvfrom_no_address(fd as u32, buffer, flags, 0))
}

pub fn sendto(fd: i32, data: &[u8], flags: i64, to: Endpoint) -> Result<usize, Errno> {
    let flags = flags as u32;
    if flags & 0x8400_0010 != 0 || flags / 0x2000_0000 % 2 == 1 {
        return Err(Errno(EINVAL));
    }
    count(kernel::sendto(fd as u32, data, flags, Some(to.to_bytes().as_slice()), ADDRESS_LEN))
}

pub fn recvfrom(fd: i32, buffer: &mut [u8], flags: i64) -> Result<(usize, Endpoint), Errno> {
    let flags = flags as u32;
    if flags & 0x8200_0021 != 0 {
        return Err(Errno(EINVAL));
    }
    let mut name = [0u8; NAME_ROOM];
    let received = count(kernel::recvfrom(fd as u32, buffer, flags, &mut name, &mut { NAME_LEN }))?;
    Ok((received, Endpoint::from_bytes(name.as_slice())?))
}
