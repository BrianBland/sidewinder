use crate::class::{batch_of, bytes_of, class_of, need, piece_of, CLASSES, LARGEST, LARGEST_LOT};
use crate::depot::{fetch, piece, store, Node, Stack};
use crate::yard;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;

struct Shelf {
    free: *mut Node,
    count: u32,
    batch: u32,
    spare: *mut Node,
    fresh: *mut u8,
    end: *mut u8,
}

#[repr(C)]
struct Cache {
    parked: Node,
    shelves: [Shelf; CLASSES],
}

struct Leave;

impl Drop for Leave {
    fn drop(&mut self) {
        let cache = MINE.replace(null_mut());
        if !cache.is_null() {
            PARKED.push(cache.cast());
        }
    }
}

thread_local! {
    static MINE: Cell<*mut Cache> = const { Cell::new(null_mut()) };
    static LEAVE: Leave = const { Leave };
}

static PARKED: Stack = Stack::new();

pub struct Heap;

fn furnished() -> *mut Cache {
    let parked: *mut Cache = PARKED.pop().cast();
    if !parked.is_null() {
        return parked;
    }
    let cache: *mut Cache = unsafe { System.alloc_zeroed(Layout::new::<Cache>()) }.cast();
    if !cache.is_null() {
        for (class, shelf) in unsafe { (*cache).shelves.iter_mut().enumerate() } {
            shelf.batch = batch_of(class);
        }
    }
    cache
}

#[cold]
#[inline(never)]
fn first(class: usize, given: *mut Node) -> *mut u8 {
    let cache = furnished();
    if cache.is_null() {
        if !given.is_null() {
            unsafe { (*given).next = null_mut() };
            store(class, given);
        }
        return null_mut();
    }
    MINE.set(cache);
    let staying = LEAVE.try_with(|_| ()).is_ok();
    let taken = if given.is_null() { take(class) } else { give(given.cast(), class) };
    if !staying {
        PARKED.push(MINE.replace(null_mut()).cast());
    }
    taken
}

#[cold]
#[inline(never)]
fn restock(shelf: &mut Shelf, class: usize) -> *mut u8 {
    let mut chain = std::mem::replace(&mut shelf.spare, null_mut());
    if chain.is_null() {
        chain = fetch(class);
    }
    if !chain.is_null() {
        shelf.free = unsafe { (*chain).next };
        shelf.count = shelf.batch - 1;
        return chain.cast();
    }
    let bytes = bytes_of(class);
    if (shelf.end as usize) - (shelf.fresh as usize) < bytes {
        shelf.fresh = piece(class);
        if shelf.fresh.is_null() {
            shelf.end = null_mut();
            return null_mut();
        }
        shelf.end = unsafe { shelf.fresh.add(piece_of(class)) };
    }
    let taken = shelf.fresh;
    shelf.fresh = unsafe { taken.add(bytes) };
    shelf.count = 0;
    taken
}

#[cold]
#[inline(never)]
fn unload(shelf: &mut Shelf, class: usize) {
    let full = std::mem::replace(&mut shelf.spare, shelf.free);
    if !full.is_null() {
        store(class, full);
    }
    shelf.free = null_mut();
    shelf.count = 0;
}

#[inline(always)]
fn take(class: usize) -> *mut u8 {
    let cache = MINE.get();
    if cache.is_null() {
        return first(class, null_mut());
    }
    if let Some(shelf) = unsafe { (*cache).shelves.get_mut(class) } {
        let node = shelf.free;
        if node.is_null() {
            return restock(shelf, class);
        }
        shelf.free = unsafe { (*node).next };
        shelf.count -= 1;
        node.cast()
    } else {
        null_mut()
    }
}

#[inline(always)]
fn give(at: *mut u8, class: usize) -> *mut u8 {
    let cache = MINE.get();
    let node: *mut Node = at.cast();
    if cache.is_null() {
        return first(class, node);
    }
    if let Some(shelf) = unsafe { (*cache).shelves.get_mut(class) } {
        if shelf.count >= shelf.batch {
            unload(shelf, class);
        }
        unsafe { (*node).next = shelf.free };
        shelf.free = node;
        shelf.count += 1;
    }
    null_mut()
}

const PAGE: usize = 1 << 12;
const WIDEST: usize = 1 << 21;

fn span(layout: Layout) -> usize {
    if layout.size() > LARGEST_LOT { layout.size() } else { need(layout.size(), layout.align()) }
}

#[cold]
#[inline(never)]
fn large(layout: Layout) -> (*mut u8, bool) {
    if layout.align() > WIDEST {
        return (unsafe { System.alloc_zeroed(layout) }, true);
    }
    yard::take(span(layout))
}

#[cold]
#[inline(never)]
fn drop_large(at: *mut u8, layout: Layout) {
    if layout.align() > WIDEST {
        return unsafe { System.dealloc(at, layout) };
    }
    yard::give(at, span(layout));
}

unsafe impl GlobalAlloc for Heap {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let need = need(layout.size(), layout.align());
        if need > LARGEST {
            return large(layout).0;
        }
        take(class_of(need))
    }

    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        let need = need(layout.size(), layout.align());
        if need > LARGEST {
            return drop_large(at, layout);
        }
        give(at, class_of(need));
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let need = need(layout.size(), layout.align());
        let (at, clean) = if need > LARGEST { large(layout) } else { (take(class_of(need)), false) };
        if !at.is_null() && !clean {
            unsafe { at.write_bytes(0, layout.size()) };
        }
        at
    }

    unsafe fn realloc(&self, at: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let wanted = unsafe { Layout::from_size_align_unchecked(size, layout.align()) };
        if layout.align() <= WIDEST {
            let (old, new) = (span(layout), span(wanted));
            if old <= LARGEST_LOT && new <= LARGEST_LOT && class_of(old) == class_of(new) {
                return at;
            }
            if old > LARGEST_LOT && new > LARGEST_LOT && layout.align() <= PAGE {
                return yard::resize(at, old, new);
            }
        }
        let to = unsafe { self.alloc(wanted) };
        if !to.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(at, to, layout.size().min(size));
                self.dealloc(at, layout);
            }
        }
        to
    }
}
