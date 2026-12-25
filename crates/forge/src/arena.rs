use sysraw::memory::PAGE_2M;
use sysraw::numbers::{MADV_COLLAPSE, MADV_HUGEPAGE, MAP_SHARED, PROT_EXEC, PROT_READ, PROT_WRITE, SYS_MEMFD_CREATE};

pub struct Arena {
    write: usize,
    run: usize,
    len: usize,
}

impl Arena {
    pub fn new(len: usize) -> Option<Arena> {
        let name = b"native\0";
        let fd = sysraw::errno::check(unsafe { sysraw::raw::syscall2(SYS_MEMFD_CREATE, name.as_ptr() as i64, 1) }).ok()? as i32;
        let sized = sysraw::errno::check(unsafe { sysraw::raw::syscall2(sysraw::numbers::SYS_FTRUNCATE, fd as i64, len as i64) });
        let write = unsafe { sysraw::memory::mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) };
        let run = unsafe { sysraw::memory::mmap(0, len, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0) };
        let _ = sysraw::errno::check(unsafe { sysraw::raw::syscall1(sysraw::numbers::SYS_CLOSE, fd as i64) });
        match (sized, write, run) {
            (Ok(_), Ok(write), Ok(run)) => {
                for side in [write, run] {
                    let _ = unsafe { sysraw::memory::madvise(side, len, MADV_HUGEPAGE) };
                }
                Some(Arena { write, run, len })
            }
            _ => None,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn write(&self, at: usize, bytes: &[u8]) {
        assert!(at + bytes.len() <= self.len);
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), (self.write + at) as *mut u8, bytes.len()) }
    }

    pub fn widen(&self, from: usize, to: usize) {
        for at in (from / PAGE_2M..to / PAGE_2M).map(|page| page * PAGE_2M) {
            let _ = unsafe { sysraw::memory::madvise(self.run + at, PAGE_2M, MADV_COLLAPSE) };
        }
    }

    pub fn address(&self, at: usize) -> u64 {
        (self.run + at) as u64
    }

    pub fn cell(&self, at: usize) -> &core::sync::atomic::AtomicU64 {
        assert!(at + 8 <= self.len && at % 8 == 0);
        unsafe { &*((self.write + at) as *const core::sync::atomic::AtomicU64) }
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        let _ = unsafe { sysraw::memory::munmap(self.write, self.len) };
        let _ = unsafe { sysraw::memory::munmap(self.run, self.len) };
    }
}
