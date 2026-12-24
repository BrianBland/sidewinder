use crate::{allow_idle, held_bytes, idle_bytes, reserved_bytes, returned_bytes, tidy, Heap, LARGEST};
use crate::class::LARGEST_LOT;
use std::alloc::{GlobalAlloc, Layout};
use std::cell::RefCell;
use std::sync::{mpsc, Mutex, PoisonError};

static ALONE: Mutex<()> = Mutex::new(());

struct Held {
    at: *mut u8,
    layout: Layout,
    mark: u8,
}

unsafe impl Send for Held {}

struct Dice(u64);

impl Dice {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % limit
    }

    fn layout(&mut self) -> Layout {
        let size = match self.below(8) {
            0 => 1 + self.below(8 * LARGEST as u64),
            1 | 2 => 1 + self.below(4096),
            _ => 1 + self.below(200),
        };
        let align = if self.below(4) == 0 { 1 << self.below(13) } else { 1 << self.below(5) };
        Layout::from_size_align(size as usize, align).unwrap()
    }
}

fn whole(held: &Held, bytes: usize) -> bool {
    unsafe { std::slice::from_raw_parts(held.at, bytes) }.iter().all(|byte| *byte == held.mark)
}

fn take(dice: &mut Dice) -> Held {
    let layout = dice.layout();
    let mark = 1 + dice.below(255) as u8;
    let zeroed = dice.below(4) == 0;
    let at = unsafe { if zeroed { Heap.alloc_zeroed(layout) } else { Heap.alloc(layout) } };
    assert!(!at.is_null());
    assert_eq!(at as usize % layout.align(), 0);
    if zeroed {
        assert!(whole(&Held { at, layout, mark: 0 }, layout.size()));
    }
    unsafe { at.write_bytes(mark, layout.size()) };
    Held { at, layout, mark }
}

fn give(held: Held) {
    assert!(whole(&held, held.layout.size()));
    unsafe { Heap.dealloc(held.at, held.layout) };
}

fn resize(dice: &mut Dice, held: Held) -> Held {
    let size = if dice.below(2) == 0 { 2 * held.layout.size() } else { 1 + dice.below(2 * held.layout.size() as u64) as usize };
    let at = unsafe { Heap.realloc(held.at, held.layout, size) };
    let layout = Layout::from_size_align(size, held.layout.align()).unwrap();
    assert_eq!(at as usize % layout.align(), 0);
    let moved = Held { at, layout, mark: held.mark };
    assert!(whole(&moved, size.min(held.layout.size())));
    unsafe { at.write_bytes(held.mark, size) };
    moved
}

#[test]
fn blocks_keep_their_bytes_while_threads_pass_them_around() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    const THREADS: usize = 6;
    let (senders, receivers): (Vec<_>, Vec<_>) = (0..THREADS).map(|_| mpsc::channel::<Held>()).unzip();
    std::thread::scope(|scope| {
        for (index, receiver) in receivers.into_iter().enumerate() {
            let senders = senders.clone();
            scope.spawn(move || {
                let mut dice = Dice(0x9e37_79b9 + 77 * index as u64);
                let mut held: Vec<Held> = Vec::new();
                for _ in 0..15_000 {
                    match dice.below(10) {
                        0..=3 => held.push(take(&mut dice)),
                        4 | 5 if !held.is_empty() => {
                            let at = dice.below(held.len() as u64) as usize;
                            give(held.swap_remove(at));
                        }
                        6 if !held.is_empty() => {
                            let at = dice.below(held.len() as u64) as usize;
                            let old = held.swap_remove(at);
                            if old.layout.size() < 16 * LARGEST {
                                held.push(resize(&mut dice, old));
                            } else {
                                give(old);
                            }
                        }
                        7 | 8 if !held.is_empty() => {
                            let _ = senders[dice.below(THREADS as u64) as usize].send(held.pop().unwrap());
                        }
                        _ => receiver.try_iter().take(4).for_each(give),
                    }
                    if held.len() > 400 {
                        held.drain(..200).for_each(give);
                    }
                }
                drop(senders);
                held.into_iter().for_each(give);
                receiver.into_iter().for_each(give);
            });
        }
        drop(senders);
    });
}

struct Late(Vec<Held>);

impl Drop for Late {
    fn drop(&mut self) {
        self.0.drain(..).for_each(give);
    }
}

thread_local! {
    static LATE: RefCell<Late> = const { RefCell::new(Late(Vec::new())) };
}

#[test]
fn threads_that_come_and_go_use_the_same_memory() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let round = || {
        std::thread::scope(|scope| {
            let passing = scope.spawn(|| {
                LATE.with_borrow_mut(|late| late.0.reserve(300));
                let mut dice = Dice(5);
                let mut held: Vec<Held> = (0..300).map(|_| take(&mut dice)).collect();
                held.drain(..100).for_each(give);
                LATE.with_borrow_mut(|late| late.0.append(&mut held));
            });
            passing.join().unwrap();
        });
    };
    for _ in 0..3 {
        round();
    }
    let before = reserved_bytes();
    for _ in 0..400 {
        round();
    }
    assert!(reserved_bytes() - before <= 1 << 25);
}

#[test]
fn large_blocks_give_their_pages_back_and_come_back_clean() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let settle = || (tidy(), tidy());
    settle();
    assert_eq!(idle_bytes(), 0);
    let before = held_bytes();
    let layout = |size: usize| Layout::from_size_align(size, 8).unwrap();
    let fill = |at: *mut u8, size: usize| unsafe { at.write_bytes(7, size) };
    let clean = |at: *mut u8, size: usize| unsafe { std::slice::from_raw_parts(at, size) }.iter().all(|byte| *byte == 0);
    let sizes = [LARGEST + 1, 90_000, 3 << 20, 5 << 20, LARGEST_LOT, LARGEST_LOT + 1, 200 << 20];
    for round in 0..3 {
        let blocks: Vec<*mut u8> = sizes.iter().map(|size| unsafe { Heap.alloc_zeroed(layout(*size)) }).collect();
        for (at, size) in blocks.iter().zip(sizes) {
            assert!(clean(*at, size));
            fill(*at, size);
        }
        for (at, size) in blocks.iter().zip(sizes) {
            unsafe { Heap.dealloc(*at, layout(size)) };
        }
        let idle = idle_bytes();
        assert!(idle == held_bytes() - before && idle >= sizes[..5].iter().sum());
        if round == 1 {
            let earlier = returned_bytes();
            let returned = settle();
            assert!(returned.0 + returned.1 == idle && returned_bytes() - earlier == idle && idle_bytes() == 0 && held_bytes() == before);
        }
    }
    settle();
    allow_idle(8 << 20);
    let blocks: Vec<*mut u8> = (0..40).map(|_| unsafe { Heap.alloc(layout(1 << 20)) }).collect();
    assert_eq!(held_bytes(), before + (40 << 20));
    blocks.into_iter().for_each(|at| unsafe { Heap.dealloc(at, layout(1 << 20)) });
    assert_eq!((idle_bytes(), held_bytes()), (8 << 20, before + (8 << 20)));
    allow_idle(1 << 29);
    let start = unsafe { Heap.alloc(layout(1000)) };
    fill(start, 1000);
    let (mut at, mut size) = (start, 1000usize);
    for wanted in [40_000usize, 41_000, 9 << 20, 100 << 20, 300 << 20, 70 << 20, 50_000, 500] {
        at = unsafe { Heap.realloc(at, layout(size), wanted) };
        let kept = unsafe { std::slice::from_raw_parts(at, size.min(wanted)) };
        assert!(kept.iter().all(|byte| *byte == 7));
        fill(at, wanted);
        size = wanted;
    }
    unsafe { Heap.dealloc(at, layout(size)) };
    settle();
    assert_eq!((idle_bytes(), held_bytes()), (0, before));
}
