use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;

pub fn socket(domain: i64, kind: i64, protocol: i64) -> Result<i32, Errno> {
    match check(unsafe { raw::syscall3(SYS_SOCKET, domain, kind, protocol) }) {
        Ok(fd) => Ok(fd as i32),
        Err(errno) => Err(errno),
    }
}

pub fn bind(fd: i32, address: &[u8]) -> Result<(), Errno> {
    check_unit(unsafe {
        raw::syscall3(SYS_BIND, fd as i64, address.as_ptr() as usize as i64, address.len() as i64)
    })
}

pub fn connect(fd: i32, address: &[u8]) -> Result<(), Errno> {
    check_unit(unsafe {
        raw::syscall3(SYS_CONNECT, fd as i64, address.as_ptr() as usize as i64, address.len() as i64)
    })
}

pub fn listen(fd: i32, backlog: u32) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_LISTEN, fd as i64, backlog as i64) })
}

pub fn accept4(fd: i32, peer: &mut [u8], flags: i64) -> Result<(i32, usize), Errno> {
    let mut len = [peer.len() as u32; 1];
    let result = unsafe {
        raw::syscall4(
            SYS_ACCEPT4,
            fd as i64,
            peer.as_mut_ptr() as usize as i64,
            len.as_mut_slice().as_mut_ptr() as usize as i64,
            flags,
        )
    };
    match check(result) {
        Ok(accepted) => Ok((accepted as i32, len[0] as usize)),
        Err(errno) => Err(errno),
    }
}

pub fn getsockname(fd: i32, address: &mut [u8]) -> Result<usize, Errno> {
    let mut len = [address.len() as u32; 1];
    let result = unsafe {
        raw::syscall3(
            SYS_GETSOCKNAME,
            fd as i64,
            address.as_mut_ptr() as usize as i64,
            len.as_mut_slice().as_mut_ptr() as usize as i64,
        )
    };
    match check_unit(result) {
        Ok(()) => Ok(len[0] as usize),
        Err(errno) => Err(errno),
    }
}

pub fn setsockopt(fd: i32, level: i64, name: i64, value: &[u8]) -> Result<(), Errno> {
    check_unit(unsafe {
        raw::syscall5(SYS_SETSOCKOPT, fd as i64, level, name, value.as_ptr() as usize as i64, value.len() as i64)
    })
}

pub fn setsockopt_i32(fd: i32, level: i64, name: i64, value: i32) -> Result<(), Errno> {
    setsockopt(fd, level, name, &value.to_ne_bytes())
}

pub fn getsockopt(fd: i32, level: i64, name: i64, value: &mut [u8]) -> Result<usize, Errno> {
    let mut len = [value.len() as u32; 1];
    let result = unsafe {
        raw::syscall5(
            SYS_GETSOCKOPT,
            fd as i64,
            level,
            name,
            value.as_mut_ptr() as usize as i64,
            len.as_mut_slice().as_mut_ptr() as usize as i64,
        )
    };
    match check_unit(result) {
        Ok(()) => Ok(len[0] as usize),
        Err(errno) => Err(errno),
    }
}

pub fn getsockopt_i32(fd: i32, level: i64, name: i64) -> Result<i32, Errno> {
    let mut value = [0u8; 4];
    match getsockopt(fd, level, name, &mut value) {
        Ok(_) => Ok(i32::from_ne_bytes(value)),
        Err(errno) => Err(errno),
    }
}

pub fn shutdown(fd: i32, how: i64) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_SHUTDOWN, fd as i64, how) })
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
    let pointer = if entries.len() == 0 { 0 } else { entries[0].as_mut_slice().as_mut_ptr() as usize as i64 };
    match check(unsafe { raw::syscall3(SYS_POLL, pointer, entries.len() as i64, timeout_ms as i64) }) {
        Ok(ready) => Ok(ready as usize),
        Err(errno) => Err(errno),
    }
}

pub fn send(fd: i32, data: &[u8], flags: i64) -> Result<usize, Errno> {
    match check(unsafe {
        raw::syscall6(SYS_SENDTO, fd as i64, data.as_ptr() as usize as i64, data.len() as i64, flags, 0, 0)
    }) {
        Ok(count) => Ok(count as usize),
        Err(errno) => Err(errno),
    }
}

pub fn recv(fd: i32, buffer: &mut [u8], flags: i64) -> Result<usize, Errno> {
    match check(unsafe {
        raw::syscall6(SYS_RECVFROM, fd as i64, buffer.as_mut_ptr() as usize as i64, buffer.len() as i64, flags, 0, 0)
    }) {
        Ok(count) => Ok(count as usize),
        Err(errno) => Err(errno),
    }
}

pub fn sendto(fd: i32, data: &[u8], flags: i64, address: &[u8]) -> Result<usize, Errno> {
    match check(unsafe {
        raw::syscall6(
            SYS_SENDTO,
            fd as i64,
            data.as_ptr() as usize as i64,
            data.len() as i64,
            flags,
            address.as_ptr() as usize as i64,
            address.len() as i64,
        )
    }) {
        Ok(count) => Ok(count as usize),
        Err(errno) => Err(errno),
    }
}

pub fn recvfrom(fd: i32, buffer: &mut [u8], flags: i64, address: &mut [u8]) -> Result<(usize, usize), Errno> {
    let mut len = [address.len() as u32; 1];
    let result = unsafe {
        raw::syscall6(
            SYS_RECVFROM,
            fd as i64,
            buffer.as_mut_ptr() as usize as i64,
            buffer.len() as i64,
            flags,
            address.as_mut_ptr() as usize as i64,
            len.as_mut_slice().as_mut_ptr() as usize as i64,
        )
    };
    match check(result) {
        Ok(count) => Ok((count as usize, len[0] as usize)),
        Err(errno) => Err(errno),
    }
}
