use crate::class::{bytes_of, class_of, CLASSES, LARGEST_LOT, LOTS};
use crate::depot::lock;
use std::cell::UnsafeCell;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const HUGE_PAGE: usize = 1 << 21;
const FIELD: usize = 1 << 25;
const SLOTS: usize = 1 << 22;
const HANDFUL: usize = 64;

const READ_WRITE: i32 = 3;
const PRIVATE_ANONYMOUS_LAZY: i32 = 0x4022;
const DROP_PAGES: i32 = 4;
const SMALL_PAGES: i32 = 15;
const MAY_MOVE: i32 = 1;

unsafe extern "C" {
    fn mmap(at: *mut u8, len: usize, protection: i32, flags: i32, file: i32, offset: i64) -> *mut u8;
    fn munmap(at: *mut u8, len: usize) -> i32;
    fn mremap(at: *mut u8, len: usize, wanted: usize, flags: i32) -> *mut u8;
    fn madvise(at: *mut u8, len: usize, advice: i32) -> i32;
}

struct Piles {
    slots: *mut *mut u8,
    warm: usize,
    least: usize,
    cold: usize,
    carved: usize,
    at: *mut u8,
    left: usize,
}

#[repr(align(64))]
struct Lot {
    locked: AtomicBool,
    piles: UnsafeCell<Piles>,
}

unsafe impl Sync for Lot {}

static YARD: [Lot; LOTS] = [const { Lot { locked: AtomicBool::new(false), piles: UnsafeCell::new(Piles { slots: null_mut(), warm: 0, least: 0, cold: 0, carved: 0, at: null_mut(), left: 0 }) } }; LOTS];
static HELD: AtomicUsize = AtomicUsize::new(0);
static IDLE: AtomicUsize = AtomicUsize::new(0);
static RETURNED: AtomicUsize = AtomicUsize::new(0);
static ALLOWED: AtomicUsize = AtomicUsize::new(1 << 29);

pub fn held_bytes() -> usize {
    HELD.load(Ordering::Relaxed)
}

pub fn idle_bytes() -> usize {
    IDLE.load(Ordering::Relaxed)
}

pub fn returned_bytes() -> usize {
    RETURNED.load(Ordering::Relaxed)
}

pub fn allow_idle(bytes: usize) {
    ALLOWED.store(bytes, Ordering::Relaxed);
}

fn map(len: usize) -> *mut u8 {
    let at = unsafe { mmap(null_mut(), len, READ_WRITE, PRIVATE_ANONYMOUS_LAZY, -1, 0) };
    if at as isize == -1 { null_mut() } else { at }
}

pub fn map_aligned(len: usize) -> *mut u8 {
    let whole = map(len + HUGE_PAGE);
    if whole.is_null() {
        return whole;
    }
    let head = (whole as usize).wrapping_neg() % HUGE_PAGE;
    let at = unsafe { whole.add(head) };
    unsafe {
        if head > 0 {
            munmap(whole, head);
        }
        munmap(at.add(len), HUGE_PAGE - head);
    }
    at
}

fn stride_of(bytes: usize) -> usize {
    if bytes < HUGE_PAGE { bytes } else { bytes.next_multiple_of(HUGE_PAGE) }
}

fn enter(lot: usize) -> Option<&'static mut Piles> {
    let slot = YARD.get(lot)?;
    lock(&slot.locked);
    Some(unsafe { &mut *slot.piles.get() })
}

fn leave(lot: usize) {
    if let Some(slot) = YARD.get(lot) {
        slot.locked.store(false, Ordering::Release);
    }
}

impl Piles {
    fn pop_warm(&mut self) -> *mut u8 {
        if self.warm == 0 {
            return null_mut();
        }
        self.warm -= 1;
        self.least = self.least.min(self.warm);
        unsafe { *self.slots.add(self.warm) }
    }

    fn pop_cold(&mut self) -> *mut u8 {
        if self.cold == 0 {
            return null_mut();
        }
        self.cold -= 1;
        unsafe { *self.slots.add(SLOTS - 1 - self.cold) }
    }

    fn push_warm(&mut self, block: *mut u8) {
        unsafe { *self.slots.add(self.warm) = block };
        self.warm += 1;
    }

    fn push_cold(&mut self, block: *mut u8) {
        unsafe { *self.slots.add(SLOTS - 1 - self.cold) = block };
        self.cold += 1;
    }

    fn carve(&mut self, bytes: usize) -> *mut u8 {
        if self.slots.is_null() {
            self.slots = map(SLOTS * size_of::<*mut u8>()).cast();
        }
        if self.slots.is_null() || self.carved == SLOTS {
            return null_mut();
        }
        let stride = stride_of(bytes);
        if self.left == 0 {
            let count = (FIELD / stride).max(1);
            self.at = map_aligned((count * stride).next_multiple_of(HUGE_PAGE));
            if self.at.is_null() {
                return null_mut();
            }
            if stride < HUGE_PAGE {
                unsafe { madvise(self.at, (count * stride).next_multiple_of(HUGE_PAGE), SMALL_PAGES) };
            }
            self.left = count;
        }
        let block = self.at;
        self.left -= 1;
        self.at = unsafe { block.add(stride) };
        self.carved += 1;
        block
    }

    fn unwanted(&mut self, into: &mut [*mut u8; HANDFUL]) -> usize {
        let count = self.least.min(HANDFUL);
        if count > 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(self.slots, into.as_mut_ptr(), count);
                std::ptr::copy(self.slots.add(count), self.slots, self.warm - count);
            }
            self.warm -= count;
            self.least -= count;
        }
        count
    }
}

pub fn take(size: usize) -> (*mut u8, bool) {
    if size > LARGEST_LOT {
        let len = size.next_multiple_of(HUGE_PAGE);
        let at = map_aligned(len);
        if !at.is_null() {
            HELD.fetch_add(len, Ordering::Relaxed);
        }
        return (at, true);
    }
    let class = class_of(size);
    let (lot, bytes) = (class - CLASSES, bytes_of(class));
    let (block, warm) = if let Some(piles) = enter(lot) {
        let warm = piles.pop_warm();
        let block = if !warm.is_null() {
            warm
        } else {
            let cold = piles.pop_cold();
            if cold.is_null() { piles.carve(bytes) } else { cold }
        };
        leave(lot);
        (block, warm)
    } else {
        (null_mut(), null_mut())
    };
    if !warm.is_null() {
        IDLE.fetch_sub(bytes, Ordering::Relaxed);
    } else if !block.is_null() {
        HELD.fetch_add(bytes, Ordering::Relaxed);
    }
    (block, warm.is_null())
}

fn chill(block: *mut u8, lot: usize, bytes: usize) -> bool {
    let dropped = unsafe { madvise(block, bytes, DROP_PAGES) } == 0;
    if let Some(piles) = enter(lot) {
        if dropped {
            piles.push_cold(block);
        } else {
            piles.push_warm(block);
        }
        leave(lot);
    } else {
        unsafe { munmap(block, bytes) };
        HELD.fetch_sub(bytes, Ordering::Relaxed);
        return true;
    }
    if dropped {
        HELD.fetch_sub(bytes, Ordering::Relaxed);
        RETURNED.fetch_add(bytes, Ordering::Relaxed);
    }
    dropped
}

pub fn give(block: *mut u8, size: usize) {
    if size > LARGEST_LOT {
        let len = size.next_multiple_of(HUGE_PAGE);
        unsafe { munmap(block, len) };
        HELD.fetch_sub(len, Ordering::Relaxed);
        return;
    }
    let class = class_of(size);
    let (lot, bytes) = (class - CLASSES, bytes_of(class));
    if IDLE.fetch_add(bytes, Ordering::Relaxed) + bytes > ALLOWED.load(Ordering::Relaxed) {
        if chill(block, lot, bytes) {
            IDLE.fetch_sub(bytes, Ordering::Relaxed);
        }
        return;
    }
    if let Some(piles) = enter(lot) {
        piles.push_warm(block);
        leave(lot);
    } else {
        IDLE.fetch_sub(bytes, Ordering::Relaxed);
        unsafe { munmap(block, bytes) };
        HELD.fetch_sub(bytes, Ordering::Relaxed);
    }
}

pub fn resize(block: *mut u8, size: usize, wanted: usize) -> *mut u8 {
    let (old, new) = (size.next_multiple_of(HUGE_PAGE), wanted.next_multiple_of(HUGE_PAGE));
    if old == new {
        return block;
    }
    let at = unsafe { mremap(block, old, new, MAY_MOVE) };
    if at as isize == -1 {
        return null_mut();
    }
    HELD.fetch_add(new, Ordering::Relaxed);
    HELD.fetch_sub(old, Ordering::Relaxed);
    at
}

pub fn tidy() -> usize {
    let mut returned: usize = 0;
    let mut blocks = [null_mut(); HANDFUL];
    for (lot, slot) in YARD.iter().enumerate() {
        let bytes = bytes_of(CLASSES + lot);
        loop {
            lock(&slot.locked);
            let piles = unsafe { &mut *slot.piles.get() };
            let count = piles.unwanted(&mut blocks);
            if count == 0 {
                piles.least = piles.warm;
            }
            slot.locked.store(false, Ordering::Release);
            if count == 0 {
                break;
            }
            for block in blocks.iter().take(count) {
                if chill(*block, lot, bytes) {
                    IDLE.fetch_sub(bytes, Ordering::Relaxed);
                    returned += bytes;
                }
            }
        }
    }
    returned
}
