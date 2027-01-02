use std::sync::atomic::{AtomicU32, Ordering, fence};

use sys::errno::Errno;
use sysraw::ioring::{io_uring_enter, io_uring_register, io_uring_setup};
use sysraw::memory::Mapping;
use sysraw::numbers::{EINTR, ENOSYS, MAP_POPULATE};

#[cfg(test)]
mod tests;

type Params = [u32; 30];

const SETUP_FLAGS: usize = 2;
const SQ_THREAD_IDLE: usize = 4;
const FEATURES: usize = 5;
const SQ_ENTRIES: usize = 0;
const SQ_HEAD: usize = 10;
const SQ_TAIL: usize = 11;
const SQ_FLAGS: usize = 14;
const SQ_ARRAY: usize = 16;
const CQ_ENTRIES: usize = 1;
const CQ_HEAD: usize = 20;
const CQ_TAIL: usize = 21;
const CQ_CQES: usize = 25;

const FEAT_SINGLE_MMAP: u32 = 1;
const OFF_RINGS: u64 = 0;
const OFF_SQES: u64 = 0x1000_0000;
const SETUP_SQPOLL: u32 = 2;
const SQ_NEED_WAKEUP: u32 = 1;
const SQ_CQ_OVERFLOW: u32 = 2;
const ENTER_GETEVENTS: u32 = 1;
const ENTER_SQ_WAKEUP: u32 = 2;
const REGISTER_IOWQ_MAX_WORKERS: u32 = 19;

const OP_READ: u8 = 22;
const OP_WRITE: u8 = 23;

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Sqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
    fd: i32,
    offset: u64,
    address: u64,
    len: u32,
    op_flags: u32,
    user_data: u64,
    buf_index: u16,
    personality: u16,
    file_index: u32,
    rest: [u64; 2],
}

impl Sqe {
    fn transfer(opcode: u8, fd: i32, address: usize, len: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe { opcode, flags: 0, ioprio: 0, fd, offset, address: address as u64, len, op_flags: 0, user_data, buf_index: 0, personality: 0, file_index: 0, rest: [0; 2] }
    }

    pub fn read(fd: i32, buffer: *mut u8, len: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe::transfer(OP_READ, fd, buffer as usize, len, offset, user_data)
    }

    pub fn write(fd: i32, buffer: *const u8, len: u32, offset: u64, user_data: u64) -> Sqe {
        Sqe::transfer(OP_WRITE, fd, buffer as usize, len, offset, user_data)
    }

}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct Cqe {
    pub user_data: u64,
    pub result: i32,
    flags: u32,
}

struct Descriptor(i32);

impl Drop for Descriptor {
    fn drop(&mut self) {
        let _ = sys::file::close(self.0);
    }
}

pub struct Ring {
    params: Params,
    tail: u32,
    sqes: Mapping,
    rings: Mapping,
    fd: Descriptor,
}

impl Ring {
    pub fn new(entries: u32) -> Result<Ring, Errno> {
        Ring::with(entries, [0; 30])
    }

    pub fn polled(entries: u32, idle_ms: u32) -> Result<Ring, Errno> {
        let mut params: Params = [0; 30];
        params[SETUP_FLAGS] = SETUP_SQPOLL;
        params[SQ_THREAD_IDLE] = idle_ms;
        Ring::with(entries, params)
    }

    fn with(entries: u32, mut params: Params) -> Result<Ring, Errno> {
        let fd = Descriptor(unsafe { io_uring_setup(entries, params.as_mut_ptr() as usize) }?);
        if params[FEATURES] & FEAT_SINGLE_MMAP == 0 {
            return Err(Errno(ENOSYS));
        }
        let (sq_entries, cq_entries) = (params[SQ_ENTRIES] as usize, params[CQ_ENTRIES] as usize);
        let sq_end = params[SQ_ARRAY] as usize + sq_entries * size_of::<u32>();
        let cq_end = params[CQ_CQES] as usize + cq_entries * size_of::<Cqe>();
        let rings = Mapping::shared_file(fd.0, OFF_RINGS, sq_end.max(cq_end), MAP_POPULATE)?;
        let sqes = Mapping::shared_file(fd.0, OFF_SQES, sq_entries * size_of::<Sqe>(), MAP_POPULATE)?;
        let mut ring = Ring { params, tail: 0, sqes, rings, fd };
        ring.tail = ring.word(SQ_TAIL).load(Ordering::Acquire);
        Ok(ring)
    }

    fn word(&self, field: usize) -> &AtomicU32 {
        unsafe { &*((self.rings.address() + self.params[field] as usize) as *const AtomicU32) }
    }

    pub fn sq_entries(&self) -> u32 {
        self.params[SQ_ENTRIES]
    }

    pub fn cq_entries(&self) -> u32 {
        self.params[CQ_ENTRIES]
    }

    pub fn sq_space(&self) -> u32 {
        self.sq_entries() - self.unsent()
    }

    fn unsent(&self) -> u32 {
        self.tail.wrapping_sub(self.word(SQ_HEAD).load(Ordering::Acquire))
    }

    pub unsafe fn push(&mut self, sqe: &Sqe) -> bool {
        if self.sq_space() == 0 {
            return false;
        }
        let index = self.tail & (self.sq_entries() - 1);
        let array = self.rings.address() + self.params[SQ_ARRAY] as usize;
        unsafe {
            ((self.sqes.address() + index as usize * size_of::<Sqe>()) as *mut Sqe).write(*sqe);
            ((array + index as usize * size_of::<u32>()) as *mut u32).write(index);
        }
        self.tail = self.tail.wrapping_add(1);
        true
    }

    pub fn wake(&self) -> Result<(), Errno> {
        if self.params[SETUP_FLAGS] & SETUP_SQPOLL == 0 || self.word(SQ_FLAGS).load(Ordering::SeqCst) & SQ_NEED_WAKEUP == 0 {
            return Ok(());
        }
        unsafe { io_uring_enter(self.fd.0, 0, 0, ENTER_SQ_WAKEUP) }.map(|_| ())
    }

    pub fn submit_and_wait(&mut self, wait_for: u32) -> Result<u32, Errno> {
        self.word(SQ_TAIL).store(self.tail, Ordering::Release);
        let polled = self.params[SETUP_FLAGS] & SETUP_SQPOLL != 0;
        if polled {
            fence(Ordering::SeqCst);
        }
        loop {
            let unsent = self.unsent();
            let state = self.word(SQ_FLAGS).load(Ordering::SeqCst);
            let collect = if wait_for > 0 || state & SQ_CQ_OVERFLOW != 0 { ENTER_GETEVENTS } else { 0 };
            let wake = if polled && unsent > 0 && state & SQ_NEED_WAKEUP != 0 { ENTER_SQ_WAKEUP } else { 0 };
            let to_submit = if polled { 0 } else { unsent };
            let flags = collect | wake;
            if to_submit == 0 && flags == 0 {
                return Ok(0);
            }
            match unsafe { io_uring_enter(self.fd.0, to_submit, wait_for, flags) } {
                Err(Errno(EINTR)) => {}
                entered => return entered,
            }
        }
    }

    pub fn pop(&mut self) -> Option<Cqe> {
        let head = self.word(CQ_HEAD).load(Ordering::Relaxed);
        if head == self.word(CQ_TAIL).load(Ordering::Acquire) {
            return None;
        }
        let index = (head & (self.cq_entries() - 1)) as usize;
        let entry = self.rings.address() + self.params[CQ_CQES] as usize + index * size_of::<Cqe>();
        let cqe = unsafe { (entry as *const Cqe).read() };
        self.word(CQ_HEAD).store(head.wrapping_add(1), Ordering::Release);
        Some(cqe)
    }

    pub fn most_workers(&self, bounded: u32, unbounded: u32) -> Result<(u32, u32), Errno> {
        let mut most = [bounded, unbounded];
        unsafe { io_uring_register(self.fd.0, REGISTER_IOWQ_MAX_WORKERS, most.as_mut_ptr() as usize, 2) }?;
        Ok((most[0], most[1]))
    }
}
