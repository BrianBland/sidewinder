use crate::state::Error;
use coil::frontier::PAGE;
use coil::io::write_all;
use coil::Lull;
use roots::spill::{NAP_NANOS, RUN_PAGES, SLACK_NANOS, due_nanos, next_run, next_scatter, next_stream, padded_len};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use sys::numbers::{AT_FDCWD, EINVAL, O_CLOEXEC, O_CREAT, O_DIRECT, O_RDWR};
use sysraw::memory::Mapping;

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
        self.written = self.written.saturating_add(bytes as u64);
        let Some(due) = due_nanos(self.written, self.bytes_per_second) else {
            return;
        };
        while !self.hurry.load(Ordering::Acquire) && !self.pressed.load(Ordering::Acquire) {
            let elapsed = sys::time::monotonic_nanos().saturating_sub(self.began);
            let ahead = due.saturating_sub(elapsed);
            if ahead < SLACK_NANOS {
                return;
            }
            std::thread::sleep(Duration::from_nanos(ahead.min(NAP_NANOS)));
        }
    }

    fn put(&mut self, fd: i32, data: &[u8], at: u64) -> Result<(), Error> {
        let padded = padded_len(data.len(), PAGE).ok_or(Error::Corrupt)?;
        let staging = unsafe { self.staging.as_mut_slice() };
        let dst = staging.get_mut(..data.len()).ok_or(Error::Corrupt)?;
        for (to, from) in dst.iter_mut().zip(data.iter()) {
            *to = *from;
        }
        let pad = staging.get_mut(data.len()..padded).ok_or(Error::Corrupt)?;
        pad.fill(0u8);
        let out = staging.get(..padded).ok_or(Error::Corrupt)?;
        self.lull.wait_either(self.hurry, self.pressed);
        write_all(fd, out, at).map_err(Error::Store)?;
        self.charge(padded);
        Ok(())
    }

    pub fn settle(&self, fd: i32) -> Result<(), Error> {
        self.lull.wait(self.hurry);
        sys::file::fsync(fd).map_err(failed)
    }

    pub fn block(&mut self, fd: i32, data: &[u8], at: u64) -> Result<usize, Error> {
        let padded = padded_len(data.len(), PAGE).ok_or(Error::Corrupt)?;
        self.put(fd, data, at)?;
        Ok(padded)
    }

    pub fn stream(&mut self, fd: i32, data: &[u8], from: usize) -> Result<(), Error> {
        let mut at = from;
        while let Some((start, end)) = next_stream(at, data.len(), PAGE) {
            let chunk = data.get(start..end).ok_or(Error::Corrupt)?;
            self.put(fd, chunk, start as u64)?;
            at = end;
        }
        Ok(())
    }

    pub fn runs(&mut self, fds: [i32; 2], data: &[u8], pages: &[u32], targets: &[u8]) -> Result<(), Error> {
        if pages.len() != targets.len() {
            return Err(Error::Corrupt);
        }
        let mut start = 0usize;
        while let Some((from, end, first, target)) = next_run(pages, targets, start) {
            let fd = *fds.get(target as usize).ok_or(Error::Corrupt)?;
            let lo = from.checked_mul(PAGE).ok_or(Error::Corrupt)?;
            let hi = end.checked_mul(PAGE).ok_or(Error::Corrupt)?;
            let chunk = data.get(lo..hi).ok_or(Error::Corrupt)?;
            let at = (first as u64).checked_mul(PAGE as u64).ok_or(Error::Corrupt)?;
            self.put(fd, chunk, at)?;
            start = end;
        }
        Ok(())
    }

    pub fn scatter(&mut self, fd: i32, data: &[u8], page_at: impl Fn(usize) -> usize) -> Result<(), Error> {
        let count = data.len() / PAGE;
        let mut start = 0usize;
        while let Some((from, end, first)) = next_scatter(count, start, &page_at) {
            let lo = from.checked_mul(PAGE).ok_or(Error::Corrupt)?;
            let hi = end.checked_mul(PAGE).ok_or(Error::Corrupt)?;
            let chunk = data.get(lo..hi).ok_or(Error::Corrupt)?;
            let at = (first as u64).checked_mul(PAGE as u64).ok_or(Error::Corrupt)?;
            self.put(fd, chunk, at)?;
            start = end;
        }
        Ok(())
    }
}
