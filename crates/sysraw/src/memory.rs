use crate::errno::{Errno, check, check_unit};
use crate::numbers::*;
use crate::raw;
use std::sync::atomic::AtomicU64;

pub const PAGE_4K: usize = 1 << 12;
pub const PAGE_2M: usize = 1 << 21;
pub const LARGEST_ARENA: usize = 1 << 46;

const FIRST_ORDER_COLUMN: usize = 4;
const LARGE_ORDER: usize = 9;
const LARGEST_ORDER: usize = 10;
const ENOUGH_ATTEMPTS: u64 = 1000;

pub unsafe fn mmap(address: usize, len: usize, protection: i64, flags: i64, fd: i32, offset: u64) -> Result<usize, Errno> {
    let result = unsafe {
        raw::syscall6(SYS_MMAP, address as i64, len as i64, protection, flags, fd as i64, offset as i64)
    };
    check(result).map(|mapped| mapped as usize)
}

pub unsafe fn munmap(address: usize, len: usize) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall2(SYS_MUNMAP, address as i64, len as i64) })
}

pub unsafe fn madvise(address: usize, len: usize, advice: i64) -> Result<(), Errno> {
    check_unit(unsafe { raw::syscall3(SYS_MADVISE, address as i64, len as i64, advice) })
}

pub struct Mapping {
    address: usize,
    len: usize,
}

impl Mapping {
    pub fn anonymous(len: usize, extra_flags: i64) -> Result<Mapping, Errno> {
        let flags = MAP_PRIVATE | MAP_ANONYMOUS | extra_flags;
        match unsafe { mmap(0, len, PROT_READ | PROT_WRITE, flags, -1, 0) } {
            Ok(address) => Ok(Mapping { address, len }),
            Err(errno) => Err(errno),
        }
    }

    pub fn shared_file(fd: i32, offset: u64, len: usize, extra_flags: i64) -> Result<Mapping, Errno> {
        let flags = MAP_SHARED | extra_flags;
        match unsafe { mmap(0, len, PROT_READ | PROT_WRITE, flags, fd, offset) } {
            Ok(address) => Ok(Mapping { address, len }),
            Err(errno) => Err(errno),
        }
    }

    pub fn address(&self) -> usize {
        self.address
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.address as *mut u8
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub unsafe fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.address as *const u8, self.len) }
    }

    pub unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.address as *mut u8, self.len) }
    }

    pub fn advise(&self, advice: i64) -> Result<(), Errno> {
        unsafe { madvise(self.address, self.len, advice) }
    }

    fn trim(&mut self, head: usize, tail: usize) {
        if head > 0 {
            let _ = unsafe { munmap(self.address, head) };
        }
        if tail > 0 {
            let _ = unsafe { munmap(self.address + self.len - tail, tail) };
        }
        self.address += head;
        self.len -= head + tail;
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        if self.len > 0 {
            let _ = unsafe { munmap(self.address, self.len) };
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageBacking {
    Transparent,
    Base,
}

pub struct HugeArena {
    mapping: Mapping,
}

fn round_up(len: usize, page: usize) -> usize {
    (len + page - 1) & !(page - 1)
}

pub fn free_large_bytes(buddyinfo: &str) -> usize {
    let blocks = |line: &str, order: usize| line.split_whitespace().nth(FIRST_ORDER_COLUMN + order).and_then(|count| count.parse::<usize>().ok()).unwrap_or(0);
    let of_zone = |line: &str| (LARGE_ORDER..=LARGEST_ORDER).map(|order| blocks(line, order) * (PAGE_4K << order)).sum::<usize>();
    buddyinfo.lines().map(of_zone).sum()
}

pub fn rarely_makes_large_pages(vmstat: &str) -> bool {
    let count = |name: &str| vmstat.lines().find_map(|line| line.strip_prefix(name)?.trim().parse::<u64>().ok()).unwrap_or(0);
    let (made, failed) = (count("compact_success "), count("compact_fail "));
    made + failed >= ENOUGH_ATTEMPTS && made * 4 < made + failed
}

fn has_large_pages_for(len: usize) -> bool {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    free_large_bytes(&read("/proc/buddyinfo")) >= len || !rarely_makes_large_pages(&read("/proc/vmstat"))
}

impl HugeArena {
    pub fn starting_at(min_len: usize, backing: PageBacking) -> Result<HugeArena, Errno> {
        if min_len == 0 || min_len > LARGEST_ARENA {
            return Err(Errno(EINVAL));
        }
        match backing {
            PageBacking::Base => Ok(HugeArena { mapping: Mapping::anonymous(round_up(min_len, PAGE_4K), 0)? }),
            PageBacking::Transparent => {
                let len = round_up(min_len, PAGE_2M);
                let mut mapping = Mapping::anonymous(len + PAGE_2M, 0)?;
                let head = round_up(mapping.address, PAGE_2M) - mapping.address;
                mapping.trim(head, PAGE_2M - head);
                if has_large_pages_for(len) {
                    let _ = mapping.advise(MADV_HUGEPAGE);
                }
                Ok(HugeArena { mapping })
            }
        }
    }

    pub fn mapping(&self) -> &Mapping {
        &self.mapping
    }

    pub fn as_ptr(&self) -> *mut u8 {
        self.mapping.as_ptr()
    }

    pub fn len(&self) -> usize {
        self.mapping.len()
    }

    pub unsafe fn as_slice(&self) -> &[u8] {
        unsafe { self.mapping.as_slice() }
    }

    pub unsafe fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { self.mapping.as_mut_slice() }
    }

    pub unsafe fn words(&self) -> &[AtomicU64] {
        unsafe { std::slice::from_raw_parts(self.mapping.address as *const AtomicU64, self.mapping.len / 8) }
    }

    pub fn collapse(&self, at: usize) -> Result<(), Errno> {
        if at % PAGE_2M != 0 || at + PAGE_2M > self.mapping.len {
            return Err(Errno(EINVAL));
        }
        unsafe { madvise(self.mapping.address + at, PAGE_2M, MADV_COLLAPSE) }
    }
}
