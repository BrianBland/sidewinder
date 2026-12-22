use std::sync::OnceLock;

use crate::arena::Arena;
use crate::probe::PROBE;

pub const MOVBE: u32 = 1 << 22;
pub const POPCNT: u32 = 1 << 23;
pub const OSXSAVE: u32 = 1 << 27;
pub const AVX: u32 = 1 << 28;
pub const BMI2: u32 = 1 << 8;
pub const VECTOR_STATE: u32 = 6;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cpu {
    pub basic: u32,
    pub extended: u32,
    pub enabled_state: u32,
    pub leaves: u32,
}

impl Cpu {
    pub fn read() -> Option<Cpu> {
        let arena = Arena::new(4096)?;
        arena.write(0, &PROBE);
        let mut words = [0u32; 4];
        let probe: extern "C" fn(*mut u32) = unsafe { core::mem::transmute(arena.address(0) as usize) };
        probe(words.as_mut_ptr());
        Some(Cpu { basic: words[0], extended: words[1], enabled_state: words[2], leaves: words[3] })
    }

    pub fn runs_compiled_code(&self) -> bool {
        let basic = MOVBE | POPCNT | OSXSAVE | AVX;
        self.basic & basic == basic && self.enabled_state & VECTOR_STATE == VECTOR_STATE && self.leaves >= 7 && self.extended & BMI2 != 0
    }
}

static ANSWER: OnceLock<bool> = OnceLock::new();

pub fn runs_compiled_code() -> bool {
    *ANSWER.get_or_init(|| match Cpu::read() {
        Some(cpu) => cpu.runs_compiled_code(),
        None => false,
    })
}
