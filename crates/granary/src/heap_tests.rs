use crate::{reserved_bytes, Heap, LARGEST};
use std::alloc::{GlobalAlloc, Layout};
use std::cell::RefCell;
use std::sync::mpsc;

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
            0 => 1 + self.below(4 * LARGEST as u64),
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
                            if old.layout.size() < 8 * LARGEST {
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
    let round = || {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                LATE.with_borrow_mut(|late| late.0.reserve(300));
                let mut dice = Dice(5);
                let mut held: Vec<Held> = (0..300).map(|_| take(&mut dice)).collect();
                held.drain(..100).for_each(give);
                LATE.with_borrow_mut(|late| late.0.append(&mut held));
            });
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
