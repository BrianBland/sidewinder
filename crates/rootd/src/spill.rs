use crate::state::Error;
use coil::frontier::PAGE;
use coil::io::write_all;
use coil::Lull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use sys::numbers::{EINVAL, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR, AT_FDCWD};
use sysraw::memory::Mapping;

const RUN_PAGES: usize = 256;
const SLACK_NANOS: u64 = 1_000_000;
const NAP_NANOS: u64 = 5_000_000;

pub struct Spill<'a> {
    staging: Mapping,
    bytes_per_second: u64,
    hurry: &'a AtomicBool,
    pressed: &'a AtomicBool,
    lull: &'a Lull,
    began: u64,
    written: u64,
}

fn failed(errno: sys::Errno) -> Error {
    Error::Store(coil::Error::Io(errno.0))
}

pub fn open_direct(name: &[u8]) -> Result<i32, Error> {
    let flags = O_RDWR | O_CREAT | O_CLOEXEC;
    match sysraw::file::openat(AT_FDCWD, name, flags | O_DIRECT, 0o644) {
        Ok(fd) => Ok(fd),
        Err(errno) if errno.0 == EINVAL => sys::file::openat(AT_FDCWD, name, flags, 0o644).map_err(failed),
        Err(errno) => Err(failed(errno)),
    }
}

impl<'a> Spill<'a> {
    pub fn new(bytes_per_second: u64, hurry: &'a AtomicBool, lull: &'a Lull) -> Result<Spill<'a>, Error> {
        let staging = Mapping::anonymous(RUN_PAGES * PAGE, 0).map_err(failed)?;
        Ok(Spill { staging, bytes_per_second, hurry, pressed: hurry, lull, began: sys::time::monotonic_nanos(), written: 0 })
    }

    pub fn pressed_by(mut self, pressed: &'a AtomicBool) -> Spill<'a> {
        self.pressed = pressed;
        self
    }

    fn charge(&mut self, bytes: usize) {
        self.written += bytes as u64;
        if self.bytes_per_second == 0 {
            return;
        }
        let due = (self.written as u128 * 1_000_000_000 / self.bytes_per_second as u128) as u64;
        while !self.hurry.load(Ordering::Acquire) && !self.pressed.load(Ordering::Acquire) {
            let ahead = due.saturating_sub(sys::time::monotonic_nanos() - self.began);
            if ahead < SLACK_NANOS {
                return;
            }
            std::thread::sleep(Duration::from_nanos(ahead.min(NAP_NANOS)));
        }
    }

    fn put(&mut self, fd: i32, data: &[u8], at: u64) -> Result<(), Error> {
        let padded = (data.len() + PAGE - 1) / PAGE * PAGE;
        let staging = unsafe { self.staging.as_mut_slice() };
        staging[..data.len()].copy_from_slice(data);
        staging[data.len()..padded].fill(0u8);
        self.lull.wait_either(self.hurry, self.pressed);
        write_all(fd, &staging[..padded], at).map_err(Error::Store)?;
        self.charge(padded);
        Ok(())
    }

    pub fn settle(&self, fd: i32) -> Result<(), Error> {
        self.lull.wait(self.hurry);
        sys::file::fsync(fd).map_err(failed)
    }

    pub fn block(&mut self, fd: i32, data: &[u8], at: u64) -> Result<usize, Error> {
        self.put(fd, data, at)?;
        Ok(data.len().div_ceil(PAGE) * PAGE)
    }

    pub fn stream(&mut self, fd: i32, data: &[u8], from: usize) -> Result<(), Error> {
        let mut at = from;
        while at < data.len() {
            let end = data.len().min(at + RUN_PAGES * PAGE);
            self.put(fd, &data[at..end], at as u64)?;
            at = end;
        }
        Ok(())
    }

    pub fn runs(&mut self, fds: [i32; 2], data: &[u8], pages: &[u32], targets: &[u8]) -> Result<(), Error> {
        let mut start = 0usize;
        while start < pages.len() {
            let first = pages[start] as usize;
            let mut end = start + 1;
            while end < pages.len() && end - start < RUN_PAGES && pages[end] as usize == first + end - start && targets[end] == targets[start] {
                end += 1;
            }
            self.put(fds[targets[start] as usize], &data[start * PAGE..end * PAGE], (first * PAGE) as u64)?;
            start = end;
        }
        Ok(())
    }

    pub fn scatter(&mut self, fd: i32, data: &[u8], page_at: impl Fn(usize) -> usize) -> Result<(), Error> {
        let count = data.len() / PAGE;
        let mut start = 0usize;
        while start < count {
            let first = page_at(start);
            let mut end = start + 1;
            while end < count && end - start < RUN_PAGES && page_at(end) == first + end - start {
                end += 1;
            }
            self.put(fd, &data[start * PAGE..end * PAGE], (first * PAGE) as u64)?;
            start = end;
        }
        Ok(())
    }
}
