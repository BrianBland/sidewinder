use std::cell::RefCell;

use forge::Engine;

#[path = "../../crates/forge/src/tests/weave.rs"]
mod weave;

const RUNS_PER_ENGINE: u32 = 400;

struct Script<'a> {
    rest: &'a [u8],
    after: weave::Dice,
}

impl<'a> weave::Choice for Script<'a> {
    fn pick(&mut self, below: u32) -> u32 {
        let width = if below <= 1 << 8 { 1 } else if below <= 1 << 16 { 2 } else { 4 };
        if self.rest.len() < width {
            return weave::Choice::pick(&mut self.after, below);
        }
        let (piece, rest) = self.rest.split_at(width);
        self.rest = rest;
        piece.iter().fold(0u32, |value, byte| value << 8 | *byte as u32) % below
    }
}

struct Workshop {
    engine: *mut Engine,
    runs: u32,
}

impl Workshop {
    fn engine(&mut self, threshold: u16) -> &'static Engine {
        if self.runs % RUNS_PER_ENGINE == 0 {
            if !self.engine.is_null() {
                drop(unsafe { Box::from_raw(self.engine) });
            }
            self.engine = Box::into_raw(Box::new(Engine::new(128 << 20, threshold).unwrap()));
        }
        self.runs += 1;
        unsafe { &*self.engine }
    }
}

thread_local! {
    static WORKSHOPS: RefCell<[Workshop; 2]> = const { RefCell::new([Workshop { engine: std::ptr::null_mut(), runs: 0 }, Workshop { engine: std::ptr::null_mut(), runs: 0 }]) };
}

pub fn programs(input: &[u8]) -> u64 {
    let Some((mode, rest)) = input.split_first() else { return 0 };
    let warm = (mode & 1) as usize;
    let engine = WORKSHOPS.with(|shops| shops.borrow_mut()[warm].engine(if warm == 1 { 3 } else { 1 }));
    let seed = rest.iter().fold(rest.len() as u64, |mixed, byte| (mixed ^ *byte as u64).wrapping_mul(0x100_0000_01b3));
    weave::agree(&mut Script { rest, after: weave::Dice(seed) }, engine)
}

pub fn program_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for seed in 0..64u64 {
        let mut dice = weave::Dice(seed);
        seeds.push((0..200).map(|_| weave::Choice::pick(&mut dice, 256) as u8).collect());
    }
    seeds
}
