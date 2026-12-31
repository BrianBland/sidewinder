use crate::class::{piece_of, CLASSES};
use crate::yard::map_aligned;
use std::cell::UnsafeCell;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

const CHUNK: usize = 1 << 24;
const PIECE_SIZES: usize = 5;
const SPINS: u32 = 64;

pub struct Node {
    pub next: *mut Node,
    pub below: *mut Node,
}

#[repr(align(64))]
pub struct Stack {
    locked: AtomicBool,
    top: AtomicPtr<Node>,
}

impl Stack {
    pub const fn new() -> Stack {
        Stack { locked: AtomicBool::new(false), top: AtomicPtr::new(null_mut()) }
    }

    pub fn push(&self, chain: *mut Node) {
        lock(&self.locked);
        unsafe { (*chain).below = self.top.load(Ordering::Relaxed) };
        self.top.store(chain, Ordering::Relaxed);
        self.locked.store(false, Ordering::Release);
    }

    pub fn pop(&self) -> *mut Node {
        if self.top.load(Ordering::Relaxed).is_null() {
            return null_mut();
        }
        lock(&self.locked);
        let chain = self.top.load(Ordering::Relaxed);
        if !chain.is_null() {
            self.top.store(unsafe { (*chain).below }, Ordering::Relaxed);
        }
        self.locked.store(false, Ordering::Release);
        chain
    }
}

pub fn lock(flag: &AtomicBool) {
    let mut spins: u32 = 0;
    while flag.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        while flag.load(Ordering::Relaxed) {
            spins += 1;
            if spins % SPINS == 0 {
                std::thread::yield_now();
            } else {
                std::hint::spin_loop();
            }
        }
    }
}

struct Ground {
    at: *mut u8,
    left: usize,
}

struct Quarry {
    locked: AtomicBool,
    grounds: UnsafeCell<[Ground; PIECE_SIZES]>,
}

unsafe impl Sync for Quarry {}

static DEPOTS: [Stack; CLASSES] = [const { Stack::new() }; CLASSES];
static QUARRY: Quarry = Quarry { locked: AtomicBool::new(false), grounds: UnsafeCell::new([const { Ground { at: null_mut(), left: 0 } }; PIECE_SIZES]) };
static RESERVED: AtomicUsize = AtomicUsize::new(0);

pub fn reserved_bytes() -> usize {
    RESERVED.load(Ordering::Relaxed)
}

pub fn store(class: usize, chain: *mut Node) {
    if let Some(depot) = DEPOTS.get(class) {
        depot.push(chain);
    }
}

pub fn fetch(class: usize) -> *mut Node {
    if let Some(depot) = DEPOTS.get(class) {
        depot.pop()
    } else {
        null_mut()
    }
}

pub fn piece(class: usize) -> *mut u8 {
    let bytes = piece_of(class);
    let size = (bytes / piece_of(0)).ilog2() as usize;
    lock(&QUARRY.locked);
    let taken = if let Some(ground) = unsafe { (*QUARRY.grounds.get()).get_mut(size) } {
        if ground.left < bytes {
            ground.at = map_aligned(CHUNK);
            ground.left = if ground.at.is_null() { 0 } else { CHUNK };
            RESERVED.fetch_add(ground.left, Ordering::Relaxed);
        }
        let at = ground.at;
        if !at.is_null() {
            ground.at = unsafe { at.add(bytes) };
            ground.left -= bytes;
        }
        at
    } else {
        null_mut()
    };
    QUARRY.locked.store(false, Ordering::Release);
    taken
}
