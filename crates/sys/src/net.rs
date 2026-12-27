use crate::errno::{Errno, count, descriptor, refusal, unit};
use crate::kernel::calls as kernel;
use crate::numbers::*;
use crate::time;

const NAME_ROOM: usize = 128;
const ADDRESS_LIMIT: usize = 128;
const POLL_LIMIT: usize = 1 << 20;

pub fn socket(domain: i64, kind: i64, protocol: i64) -> Result<i32, Errno> {
    let domain = domain as u32;
    let kind = kind as u32;
    let protocol = protocol as u32;
    let family_known = domain == 1 || domain == 2 || domain == 10;
    let stream = kind % 16 == 1 && (protocol == 0 || protocol == 6);
    let datagram = kind % 16 == 2 && (protocol == 0 || protocol == 17);
    if family_known && (stream || datagram) {
        descriptor(kernel::socket(domain, kind, protocol))
    } else {
        Err(Errno(EINVAL))
    }
}

pub fn bind(fd: i32, address: &[u8]) -> Result<(), Errno> {
    let len = address.len();
    if len == 0 || len > ADDRESS_LIMIT {
        return Err(Errno(EINVAL));
    }
    unit(kernel::bind(fd as u32, Some(address), len as u32))
}

pub fn connect(fd: i32, address: &[u8]) -> Result<(), Errno> {
    let len = address.len();
    if len == 0 || len > ADDRESS_LIMIT {
        return Err(Errno(EINVAL));
    }
    unit(kernel::connect(fd as u32, Some(address), len as u32))
}

pub fn listen(fd: i32, backlog: u32) -> Result<(), Errno> {
    unit(kernel::listen(fd as u32, backlog))
}

fn name_len(room: &[u8; 4]) -> usize {
    u32::from_ne_bytes(*room) as usize
}

fn copy_name(name: &[u8; NAME_ROOM], written: usize, out: &mut [u8]) {
    let mut i = 0;
    while i < written && i < NAME_ROOM && i < out.len() {
        out[i] = name[i];
        i += 1;
    }
}

pub fn accept4(fd: i32, peer: &mut [u8], flags: i64) -> Result<(i32, usize), Errno> {
    let mut name = [0u8; NAME_ROOM];
    let mut room = [128u8, 0, 0, 0];
    match descriptor(kernel::accept4(fd as u32, &mut name, &mut room, flags as u32)) {
        Ok(accepted) => {
            let written = name_len(&room);
            copy_name(&name, written, peer);
            Ok((accepted, written))
        }
        Err(errno) => Err(errno),
    }
}

pub fn getsockname(fd: i32, address: &mut [u8]) -> Result<usize, Errno> {
    let mut name = [0u8; NAME_ROOM];
    let mut room = [128u8, 0, 0, 0];
    match unit(kernel::getsockname(fd as u32, &mut name, &mut room)) {
        Ok(()) => {
            let written = name_len(&room);
            copy_name(&name, written, address);
            Ok(written)
        }
        Err(errno) => Err(errno),
    }
}

pub fn setsockopt_i32(fd: i32, level: i64, name: i64, value: i32) -> Result<(), Errno> {
    let bytes = value.to_ne_bytes();
    let fd = fd as u32;
    let answer = if level == SOL_SOCKET && name == SO_REUSEADDR {
        kernel::setsockopt_reuseaddr(fd, 1, 2, Some(bytes.as_slice()), 4)
    } else if level == SOL_SOCKET && name == SO_REUSEPORT {
        kernel::setsockopt_reuseport(fd, 1, 15, Some(bytes.as_slice()), 4)
    } else if level == SOL_SOCKET && name == SO_KEEPALIVE {
        kernel::setsockopt_keepalive(fd, 1, 9, Some(bytes.as_slice()), 4)
    } else if level == SOL_SOCKET && name == SO_RCVBUF {
        kernel::setsockopt_rcvbuf(fd, 1, 8, Some(bytes.as_slice()), 4)
    } else if level == SOL_SOCKET && name == SO_SNDBUF {
        kernel::setsockopt_sndbuf(fd, 1, 7, Some(bytes.as_slice()), 4)
    } else if level == IPPROTO_TCP && name == TCP_NODELAY {
        kernel::setsockopt_nodelay(fd, 6, 1, Some(bytes.as_slice()), 4)
    } else if level == IPPROTO_TCP && name == TCP_QUICKACK {
        kernel::setsockopt_quickack(fd, 6, 12, Some(bytes.as_slice()), 4)
    } else if level == IPPROTO_IPV6 && name == IPV6_V6ONLY {
        kernel::setsockopt_ipv6_v6only(fd, 41, 26, Some(bytes.as_slice()), 4)
    } else {
        refusal(ENOPROTOOPT)
    };
    unit(answer)
}

pub fn getsockopt_i32(fd: i32, level: i64, name: i64) -> Result<i32, Errno> {
    let mut value = [0u8; NAME_ROOM];
    let mut room = [128u8, 0, 0, 0];
    let fd = fd as u32;
    let answer = if level == SOL_SOCKET && name == SO_ERROR {
        kernel::getsockopt_error(fd, 1, 4, &mut value, &mut room)
    } else if level == SOL_SOCKET && name == SO_REUSEADDR {
        kernel::getsockopt_reuseaddr(fd, 1, 2, &mut value, &mut room)
    } else if level == SOL_SOCKET && name == SO_RCVBUF {
        kernel::getsockopt_rcvbuf(fd, 1, 8, &mut value, &mut room)
    } else if level == SOL_SOCKET && name == SO_SNDBUF {
        kernel::getsockopt_sndbuf(fd, 1, 7, &mut value, &mut room)
    } else if level == IPPROTO_TCP && name == TCP_NODELAY {
        kernel::getsockopt_nodelay(fd, 6, 1, &mut value, &mut room)
    } else {
        refusal(ENOPROTOOPT)
    };
    match unit(answer) {
        Ok(()) => Ok(i32::from_ne_bytes([value[0], value[1], value[2], value[3]])),
        Err(errno) => Err(errno),
    }
}

pub fn shutdown(fd: i32, how: i64) -> Result<(), Errno> {
    unit(kernel::shutdown(fd as u32, how as u32))
}

pub fn sockaddr_in(ip: [u8; 4], port: u16) -> [u8; SOCKADDR_IN_SIZE] {
    let mut address = [0u8; SOCKADDR_IN_SIZE];
    let family = (AF_INET as u16).to_ne_bytes();
    let port_bytes = port.to_be_bytes();
    address[SOCKADDR_IN_FAMILY] = family[0];
    address[SOCKADDR_IN_FAMILY + 1] = family[1];
    address[SOCKADDR_IN_PORT] = port_bytes[0];
    address[SOCKADDR_IN_PORT + 1] = port_bytes[1];
    let mut i = 0;
    while i < 4 {
        address[SOCKADDR_IN_ADDRESS + i] = ip[i];
        i += 1;
    }
    address
}

pub fn sockaddr_in6(ip: [u8; 16], port: u16, scope: u32) -> [u8; SOCKADDR_IN6_SIZE] {
    let mut address = [0u8; SOCKADDR_IN6_SIZE];
    let family = (AF_INET6 as u16).to_ne_bytes();
    let port_bytes = port.to_be_bytes();
    let scope_bytes = scope.to_ne_bytes();
    address[SOCKADDR_IN6_FAMILY] = family[0];
    address[SOCKADDR_IN6_FAMILY + 1] = family[1];
    address[SOCKADDR_IN6_PORT] = port_bytes[0];
    address[SOCKADDR_IN6_PORT + 1] = port_bytes[1];
    let mut i = 0;
    while i < 16 {
        address[SOCKADDR_IN6_ADDRESS + i] = ip[i];
        i += 1;
    }
    let mut j = 0;
    while j < 4 {
        address[SOCKADDR_IN6_SCOPE + j] = scope_bytes[j];
        j += 1;
    }
    address
}

pub fn sockaddr_port(address: &[u8]) -> Option<u16> {
    if address.len() < SOCKADDR_IN_PORT + 2 {
        return None;
    }
    Some(u16::from_be_bytes([address[SOCKADDR_IN_PORT], address[SOCKADDR_IN_PORT + 1]]))
}

pub const POLLFD_SIZE: usize = 8;

pub fn pollfd(fd: i32, events: i64) -> [u8; POLLFD_SIZE] {
    let mut entry = [0u8; POLLFD_SIZE];
    let fd_bytes = fd.to_le_bytes();
    let event_bytes = (events as u16).to_le_bytes();
    entry[0] = fd_bytes[0];
    entry[1] = fd_bytes[1];
    entry[2] = fd_bytes[2];
    entry[3] = fd_bytes[3];
    entry[4] = event_bytes[0];
    entry[5] = event_bytes[1];
    entry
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
        return match time::nanosleep(millis / 1000, (millis % 1000) * 1_000_000) {
            Ok(()) => Ok(0),
            Err(errno) => Err(errno),
        };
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
    let answer = kernel::poll(buffer.as_mut_slice(), asked, timeout_ms as u32);
    match count(answer) {
        Ok(ready) => {
            let mut i = 0;
            while i < entry_count {
                entries[i][6] = buffer[i * POLLFD_SIZE + 6];
                entries[i][7] = buffer[i * POLLFD_SIZE + 7];
                i += 1;
            }
            Ok(ready)
        }
        Err(errno) => Err(errno),
    }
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

pub fn sendto(fd: i32, data: &[u8], flags: i64, address: &[u8]) -> Result<usize, Errno> {
    let flags = flags as u32;
    let len = address.len();
    if flags & 0x8400_0010 != 0 || flags / 0x2000_0000 % 2 == 1 || len == 0 || len > ADDRESS_LIMIT {
        return Err(Errno(EINVAL));
    }
    count(kernel::sendto(fd as u32, data, flags, Some(address), len as u32))
}

pub fn recvfrom(fd: i32, buffer: &mut [u8], flags: i64, address: &mut [u8]) -> Result<(usize, usize), Errno> {
    let flags = flags as u32;
    if flags & 0x8200_0021 != 0 {
        return Err(Errno(EINVAL));
    }
    let mut name = [0u8; NAME_ROOM];
    let mut room = [128u8, 0, 0, 0];
    match count(kernel::recvfrom(fd as u32, buffer, flags, &mut name, &mut room)) {
        Ok(received) => {
            let written = name_len(&room);
            copy_name(&name, written, address);
            Ok((received, written))
        }
        Err(errno) => Err(errno),
    }
}
