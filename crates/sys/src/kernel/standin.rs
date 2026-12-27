use std::ffi::{c_int, c_long};

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn __errno_location() -> *mut c_int;
    #[link_name = "clock_gettime"]
    fn mapped_clock(clock: c_int, timespec: *mut [i64; 2]) -> c_int;
}

fn answer(result: c_long) -> isize {
    if result == -1 {
        0 - (unsafe { *__errno_location() } as isize)
    } else {
        result as isize
    }
}

fn int(number: u32) -> c_long {
    number as i32 as c_long
}

fn start(bytes: &[u8]) -> c_long {
    bytes.as_ptr() as usize as c_long
}

fn start_mut(bytes: &mut [u8]) -> c_long {
    bytes.as_mut_ptr() as usize as c_long
}

fn optional(bytes: Option<&[u8]>) -> c_long {
    match bytes {
        Some(bytes) => start(bytes),
        None => 0,
    }
}

fn optional_mut(bytes: Option<&mut [u8]>) -> c_long {
    match bytes {
        Some(bytes) => start_mut(bytes),
        None => 0,
    }
}

pub fn read(fd: u32, buffer: &mut [u8]) -> isize {
    answer(unsafe { syscall(0, int(fd), start_mut(buffer), buffer.len() as c_long) })
}

pub fn write(fd: u32, bytes: &[u8]) -> isize {
    answer(unsafe { syscall(1, int(fd), start(bytes), bytes.len() as c_long) })
}

pub unsafe fn close(fd: u32) -> isize {
    answer(unsafe { syscall(3, int(fd)) })
}

pub fn poll(entries: &mut [u8], count: u32, timeout: u32) -> isize {
    answer(unsafe { syscall(7, start_mut(entries), count as c_long, int(timeout)) })
}

pub fn pread64(fd: u32, buffer: &mut [u8], offset: usize) -> isize {
    answer(unsafe { syscall(17, int(fd), start_mut(buffer), buffer.len() as c_long, offset as c_long) })
}

pub fn pwrite64(fd: u32, bytes: &[u8], offset: usize) -> isize {
    answer(unsafe { syscall(18, int(fd), start(bytes), bytes.len() as c_long, offset as c_long) })
}

pub fn nanosleep(wanted: Option<&[u8]>, left: Option<&mut [u8]>) -> isize {
    answer(unsafe { syscall(35, optional(wanted), optional_mut(left)) })
}

pub fn getpid() -> isize {
    answer(unsafe { syscall(39) })
}

pub fn socket(domain: u32, kind: u32, protocol: u32) -> isize {
    answer(unsafe { syscall(41, int(domain), int(kind), int(protocol)) })
}

pub fn connect(fd: u32, address: Option<&[u8]>, len: u32) -> isize {
    answer(unsafe { syscall(42, int(fd), optional(address), len as c_long) })
}

pub fn sendto(fd: u32, bytes: &[u8], flags: u32, address: Option<&[u8]>, len: u32) -> isize {
    answer(unsafe { syscall(44, int(fd), start(bytes), bytes.len() as c_long, int(flags), optional(address), len as c_long) })
}

pub fn recvfrom(fd: u32, buffer: &mut [u8], flags: u32, name: &mut [u8], room: &mut [u8]) -> isize {
    answer(unsafe { syscall(45, int(fd), start_mut(buffer), buffer.len() as c_long, int(flags), start_mut(name), start_mut(room)) })
}

pub fn recvfrom_no_address(fd: u32, buffer: &mut [u8], flags: u32, room: usize) -> isize {
    answer(unsafe { syscall(45, int(fd), start_mut(buffer), buffer.len() as c_long, int(flags), 0 as c_long, room as c_long) })
}

pub fn shutdown(fd: u32, how: u32) -> isize {
    answer(unsafe { syscall(48, int(fd), int(how)) })
}

pub fn bind(fd: u32, address: Option<&[u8]>, len: u32) -> isize {
    answer(unsafe { syscall(49, int(fd), optional(address), len as c_long) })
}

pub fn listen(fd: u32, backlog: u32) -> isize {
    answer(unsafe { syscall(50, int(fd), int(backlog)) })
}

pub fn getsockname(fd: u32, name: &mut [u8], room: &mut [u8]) -> isize {
    answer(unsafe { syscall(51, int(fd), start_mut(name), start_mut(room)) })
}

fn setsockopt(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    answer(unsafe { syscall(54, int(fd), int(level), int(name), optional(value), len as c_long) })
}

fn getsockopt(fd: u32, level: u32, name: u32, value: &mut [u8], room: &mut [u8]) -> isize {
    answer(unsafe { syscall(55, int(fd), int(level), int(name), start_mut(value), start_mut(room)) })
}

pub fn fsync(fd: u32) -> isize {
    answer(unsafe { syscall(74, int(fd)) })
}

pub fn ftruncate(fd: u32, len: usize) -> isize {
    answer(unsafe { syscall(77, int(fd), len as c_long) })
}

pub fn gettid() -> isize {
    answer(unsafe { syscall(186) })
}

pub fn setpriority(which: u32, who: u32, priority: u32) -> isize {
    answer(unsafe { syscall(141, int(which), int(who), int(priority)) })
}

pub fn clock_gettime(clock: u32, timespec: &mut [u8]) -> isize {
    let mut time = [0i64; 2];
    let result = unsafe { mapped_clock(clock as c_int, &mut time) };
    for (bytes, part) in timespec.chunks_exact_mut(8).zip(time) {
        bytes.copy_from_slice(&part.to_ne_bytes());
    }
    answer(result as c_long)
}

pub fn openat(directory: u32, path: &[u8], flags: u32, mode: u32) -> isize {
    answer(unsafe { syscall(257, int(directory), start(path), int(flags), int(mode)) })
}

pub fn unlinkat(directory: u32, path: &[u8], flags: u32) -> isize {
    answer(unsafe { syscall(263, int(directory), start(path), int(flags)) })
}

pub fn accept4(fd: u32, name: &mut [u8], room: &mut [u8], flags: u32) -> isize {
    answer(unsafe { syscall(288, int(fd), start_mut(name), start_mut(room), int(flags)) })
}

pub fn eventfd2(initial: u32, flags: u32) -> isize {
    answer(unsafe { syscall(290, initial as c_long, int(flags)) })
}

pub fn getrandom(buffer: &mut [u8], flags: u32) -> isize {
    answer(unsafe { syscall(318, start_mut(buffer), buffer.len() as c_long, int(flags)) })
}

pub fn memfd_create(name: &[u8], flags: u32) -> isize {
    answer(unsafe { syscall(319, start(name), int(flags)) })
}

pub fn setsockopt_reuseaddr(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_reuseport(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_keepalive(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_rcvbuf(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_sndbuf(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_nodelay(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_quickack(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn setsockopt_ipv6_v6only(fd: u32, level: u32, name: u32, value: Option<&[u8]>, len: u32) -> isize {
    setsockopt(fd, level, name, value, len)
}

pub fn getsockopt_error(fd: u32, level: u32, name: u32, value: &mut [u8], room: &mut [u8]) -> isize {
    getsockopt(fd, level, name, value, room)
}

pub fn getsockopt_reuseaddr(fd: u32, level: u32, name: u32, value: &mut [u8], room: &mut [u8]) -> isize {
    getsockopt(fd, level, name, value, room)
}

pub fn getsockopt_rcvbuf(fd: u32, level: u32, name: u32, value: &mut [u8], room: &mut [u8]) -> isize {
    getsockopt(fd, level, name, value, room)
}

pub fn getsockopt_sndbuf(fd: u32, level: u32, name: u32, value: &mut [u8], room: &mut [u8]) -> isize {
    getsockopt(fd, level, name, value, room)
}

pub fn getsockopt_nodelay(fd: u32, level: u32, name: u32, value: &mut [u8], room: &mut [u8]) -> isize {
    getsockopt(fd, level, name, value, room)
}
