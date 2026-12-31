use std::sync::atomic::{AtomicU32, Ordering};

use sys::errno::Errno;
use sysraw::memory::Mapping;
use sysraw::numbers::{EINTR, EINVAL, MAP_POPULATE};

use crate::layout::*;
use crate::sqe::{IoVec, Sqe};

#[derive(Clone, Copy)]
pub struct Config {
    pub entries: u32,
    pub cq_entries: u32,
    pub flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
}

impl Config {
    pub fn new(entries: u32) -> Config {
        Config { entries, cq_entries: 0, flags: 0, sq_thread_cpu: 0, sq_thread_idle: 0 }
    }

    pub fn cq_entries(self, cq_entries: u32) -> Config {
        let mut config = self;
        config.cq_entries = cq_entries;
        config.flags = config.flags | IORING_SETUP_CQSIZE;
        config
    }

    pub fn sqpoll(self, idle_millis: u32) -> Config {
        let mut config = self;
        config.sq_thread_idle = idle_millis;
        config.flags = config.flags | IORING_SETUP_SQPOLL;
        config
    }

    pub fn sqpoll_cpu(self, cpu: u32) -> Config {
        let mut config = self;
        config.sq_thread_cpu = cpu;
        config.flags = config.flags | IORING_SETUP_SQ_AFF;
        config
    }

    pub fn with_flags(self, flags: u32) -> Config {
        let mut config = self;
        config.flags = config.flags | flags;
        config
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cqe {
    pub user_data: u64,
    pub result: i32,
    pub flags: u32,
}

pub struct Ring {
    fd: i32,
    flags: u32,
    features: u32,
    sq_head: usize,
    sq_tail: usize,
    sq_flags: usize,
    sq_dropped: usize,
    sq_array: usize,
    sq_mask: u32,
    sq_entries: u32,
    cq_head: usize,
    cq_tail: usize,
    cq_overflow: usize,
    cq_cqes: usize,
    cq_mask: u32,
    cq_entries: u32,
    local_tail: u32,
    sqes: Mapping,
    sq_ring: Mapping,
    cq_ring: Option<Mapping>,
}

fn put_u32(params: &mut [u8; PARAMS_SIZE], at: usize, value: u32) -> Result<(), Errno> {
    let dst = params.get_mut(at..).and_then(|s| s.first_chunk_mut::<4>()).ok_or(Errno(EINVAL))?;
    *dst = value.to_ne_bytes();
    Ok(())
}

fn get_u32(params: &[u8; PARAMS_SIZE], at: usize) -> Result<u32, Errno> {
    let src = params.get(at..).and_then(|s| s.first_chunk::<4>()).ok_or(Errno(EINVAL))?;
    Ok(u32::from_ne_bytes(*src))
}

fn load(address: usize, order: Ordering) -> u32 {
    let word = address as *const AtomicU32;
    unsafe { (&*word).load(order) }
}

fn store(address: usize, value: u32, order: Ordering) {
    let word = address as *const AtomicU32;
    unsafe { (&*word).store(value, order) }
}

fn read_u32(address: usize) -> u32 {
    let word = address as *const u32;
    unsafe { word.read() }
}

fn read_u64(address: usize) -> u64 {
    let word = address as *const u64;
    unsafe { word.read() }
}

fn write_u32(address: usize, value: u32) {
    let word = address as *mut u32;
    unsafe { word.write(value) }
}

fn map_ring(fd: i32, offset: u64, len: usize) -> Result<Mapping, Errno> {
    match Mapping::shared_file(fd, offset, len, MAP_POPULATE) {
        Ok(mapping) => Ok(mapping),
        Err(errno) => {
            let _ = sys::file::close(fd);
            Err(errno)
        }
    }
}

impl Ring {
    pub fn new(config: Config) -> Result<Ring, Errno> {
        let mut params = [0u8; PARAMS_SIZE];
        put_u32(&mut params, PARAMS_CQ_ENTRIES, config.cq_entries)?;
        put_u32(&mut params, PARAMS_FLAGS, config.flags)?;
        put_u32(&mut params, PARAMS_SQ_THREAD_CPU, config.sq_thread_cpu)?;
        put_u32(&mut params, PARAMS_SQ_THREAD_IDLE, config.sq_thread_idle)?;
        let params_address = params.as_mut_slice().as_mut_ptr() as usize;
        let fd = match unsafe { sysraw::ioring::io_uring_setup(config.entries, params_address) } {
            Ok(fd) => fd,
            Err(errno) => return Err(errno),
        };
        let sq_entries = get_u32(&params, PARAMS_SQ_ENTRIES)?;
        let cq_entries = get_u32(&params, PARAMS_CQ_ENTRIES)?;
        let features = get_u32(&params, PARAMS_FEATURES)?;
        let flags = get_u32(&params, PARAMS_FLAGS)?;
        let sq_len = get_u32(&params, PARAMS_SQ_ARRAY)? as usize + sq_entries as usize * 4;
        let cq_len = get_u32(&params, PARAMS_CQ_CQES)? as usize + cq_entries as usize * CQE_SIZE;
        let single = features & IORING_FEAT_SINGLE_MMAP != 0;
        let first_len = if single && cq_len > sq_len { cq_len } else { sq_len };
        let sq_ring = match map_ring(fd, IORING_OFF_SQ_RING, first_len) {
            Ok(mapping) => mapping,
            Err(errno) => return Err(errno),
        };
        let mut cq_ring = None;
        let mut cq_base = sq_ring.address();
        if !single {
            let mapping = match map_ring(fd, IORING_OFF_CQ_RING, cq_len) {
                Ok(mapping) => mapping,
                Err(errno) => return Err(errno),
            };
            cq_base = mapping.address();
            cq_ring = Some(mapping);
        }
        let sqes = match map_ring(fd, IORING_OFF_SQES, sq_entries as usize * SQE_SIZE) {
            Ok(mapping) => mapping,
            Err(errno) => return Err(errno),
        };
        let sq_base = sq_ring.address();
        let sq_tail = sq_base + get_u32(&params, PARAMS_SQ_TAIL)? as usize;
        Ok(Ring {
            fd,
            flags,
            features,
            sq_head: sq_base + get_u32(&params, PARAMS_SQ_HEAD)? as usize,
            sq_tail,
            sq_flags: sq_base + get_u32(&params, PARAMS_SQ_FLAGS)? as usize,
            sq_dropped: sq_base + get_u32(&params, PARAMS_SQ_DROPPED)? as usize,
            sq_array: sq_base + get_u32(&params, PARAMS_SQ_ARRAY)? as usize,
            sq_mask: read_u32(sq_base + get_u32(&params, PARAMS_SQ_RING_MASK)? as usize),
            sq_entries: read_u32(sq_base + get_u32(&params, PARAMS_SQ_RING_ENTRIES)? as usize),
            cq_head: cq_base + get_u32(&params, PARAMS_CQ_HEAD)? as usize,
            cq_tail: cq_base + get_u32(&params, PARAMS_CQ_TAIL)? as usize,
            cq_overflow: cq_base + get_u32(&params, PARAMS_CQ_OVERFLOW)? as usize,
            cq_cqes: cq_base + get_u32(&params, PARAMS_CQ_CQES)? as usize,
            cq_mask: read_u32(cq_base + get_u32(&params, PARAMS_CQ_RING_MASK)? as usize),
            cq_entries: read_u32(cq_base + get_u32(&params, PARAMS_CQ_RING_ENTRIES)? as usize),
            local_tail: load(sq_tail, Ordering::Acquire),
            sqes,
            sq_ring,
            cq_ring,
        })
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    pub fn features(&self) -> u32 {
        self.features
    }

    pub fn setup_flags(&self) -> u32 {
        self.flags
    }

    pub fn sq_entries(&self) -> u32 {
        self.sq_entries
    }

    pub fn cq_entries(&self) -> u32 {
        self.cq_entries
    }

    pub fn single_mapping(&self) -> bool {
        self.cq_ring.is_none()
    }

    pub fn mapped_bytes(&self) -> usize {
        let cq_len = match &self.cq_ring {
            Some(mapping) => mapping.len(),
            None => 0,
        };
        self.sq_ring.len() + self.sqes.len() + cq_len
    }

    pub fn sq_space(&self) -> u32 {
        let used = self.local_tail.wrapping_sub(load(self.sq_head, Ordering::Acquire));
        self.sq_entries - used
    }

    pub fn sq_dropped(&self) -> u32 {
        load(self.sq_dropped, Ordering::Acquire)
    }

    pub fn cq_overflow(&self) -> u32 {
        load(self.cq_overflow, Ordering::Acquire)
    }

    pub fn cq_ready(&self) -> u32 {
        load(self.cq_tail, Ordering::Acquire).wrapping_sub(load(self.cq_head, Ordering::Relaxed))
    }

    pub unsafe fn push(&mut self, sqe: &Sqe) -> bool {
        let head = load(self.sq_head, Ordering::Acquire);
        if self.local_tail.wrapping_sub(head) >= self.sq_entries {
            return false;
        }
        let index = self.local_tail & self.sq_mask;
        let slot = (self.sqes.address() + index as usize * SQE_SIZE) as *mut u8;
        unsafe { std::ptr::copy_nonoverlapping(sqe.as_bytes().as_slice().as_ptr(), slot, SQE_SIZE) };
        write_u32(self.sq_array + index as usize * 4, index);
        self.local_tail = self.local_tail.wrapping_add(1);
        true
    }

    pub fn submit(&mut self) -> Result<u32, Errno> {
        self.submit_and_wait(0)
    }

    pub fn submit_and_wait(&mut self, wait_for: u32) -> Result<u32, Errno> {
        let sqpoll = self.flags & IORING_SETUP_SQPOLL != 0;
        let order = if sqpoll { Ordering::SeqCst } else { Ordering::Release };
        store(self.sq_tail, self.local_tail, order);
        loop {
            let to_submit = self.local_tail.wrapping_sub(load(self.sq_head, Ordering::Acquire));
            let ring_flags = load(self.sq_flags, Ordering::SeqCst);
            let mut enter_flags = 0u32;
            let mut enter = false;
            if sqpoll {
                if ring_flags & IORING_SQ_NEED_WAKEUP != 0 {
                    enter_flags = enter_flags | IORING_ENTER_SQ_WAKEUP;
                    enter = true;
                }
            } else if to_submit > 0 {
                enter = true;
            }
            if wait_for > 0 || ring_flags & IORING_SQ_CQ_OVERFLOW != 0 {
                enter_flags = enter_flags | IORING_ENTER_GETEVENTS;
                enter = true;
            }
            if !enter {
                return Ok(to_submit);
            }
            match unsafe { sysraw::ioring::io_uring_enter(self.fd, to_submit, wait_for, enter_flags, 0, 0) } {
                Ok(consumed) => return Ok(consumed),
                Err(errno) => {
                    if errno.0 != EINTR {
                        return Err(errno);
                    }
                }
            }
        }
    }

    pub fn pop(&mut self) -> Option<Cqe> {
        let head = load(self.cq_head, Ordering::Relaxed);
        let tail = load(self.cq_tail, Ordering::Acquire);
        if head == tail {
            return None;
        }
        let entry = self.cq_cqes + (head & self.cq_mask) as usize * CQE_SIZE;
        let cqe = Cqe {
            user_data: read_u64(entry + CQE_USER_DATA),
            result: read_u32(entry + CQE_RES) as i32,
            flags: read_u32(entry + CQE_FLAGS),
        };
        store(self.cq_head, head.wrapping_add(1), Ordering::Release);
        Some(cqe)
    }

    pub fn poll<F: FnMut(&mut Ring, Cqe)>(&mut self, wait_for: u32, mut handler: F) -> Result<u32, Errno> {
        match self.submit_and_wait(wait_for) {
            Ok(_) => {}
            Err(errno) => return Err(errno),
        }
        let mut handled = 0u32;
        loop {
            match self.pop() {
                Some(cqe) => {
                    handler(self, cqe);
                    handled += 1;
                }
                None => return Ok(handled),
            }
        }
    }

    pub unsafe fn register_buffers(&self, iovecs: &[IoVec]) -> Result<(), Errno> {
        let count = iovecs.len() as u32;
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_REGISTER_BUFFERS, iovecs.as_ptr() as usize, count) }
    }

    pub fn unregister_buffers(&self) -> Result<(), Errno> {
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_UNREGISTER_BUFFERS, 0, 0) }
    }

    pub fn register_files(&self, fds: &[i32]) -> Result<(), Errno> {
        let count = fds.len() as u32;
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_REGISTER_FILES, fds.as_ptr() as usize, count) }
    }

    pub fn unregister_files(&self) -> Result<(), Errno> {
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_UNREGISTER_FILES, 0, 0) }
    }

    pub fn register_eventfd(&self, eventfd: i32) -> Result<(), Errno> {
        let fds = [eventfd; 1];
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_REGISTER_EVENTFD, fds.as_slice().as_ptr() as usize, 1) }
    }

    pub fn unregister_eventfd(&self) -> Result<(), Errno> {
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_UNREGISTER_EVENTFD, 0, 0) }
    }

    pub fn most_workers(&self, bounded: u32, unbounded: u32) -> Result<(u32, u32), Errno> {
        let mut most = [bounded, unbounded];
        unsafe { sysraw::ioring::io_uring_register(self.fd, IORING_REGISTER_IOWQ_MAX_WORKERS, most.as_mut_ptr() as usize, 2) }?;
        Ok((most[0], most[1]))
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        let _ = sys::file::close(self.fd);
    }
}
