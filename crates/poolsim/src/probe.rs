use std::cell::Cell;
use std::rc::Rc;

use builder::CommitGate;
use builder::RejectReason;
use evm::Address;
use evm::Database;
use evm::Env;
use evm::Journal;
use evm::NativeCall;
use evm::NativeSet;
use evm::PrecompileResult;
use evm::PrecompileStatus;
use evm::Spec;

pub fn is_native_address(address: &Address) -> bool {
    let mut index: usize = 1;
    let mut token = address[0] == 0xb2;
    while index < 10 {
        if address[index] != 0 {
            token = false;
        }
        index += 1;
    }
    if token {
        return true;
    }
    let reserved = (address[0] == 0xb2 && address[1] == 0x0f)
        || (address[0] == 0x84 && address[1] == 0x53)
        || (address[0] == 0x81 && address[1] == 0x30);
    if !reserved {
        return false;
    }
    index = 2;
    while index < 18 {
        if address[index] != 0 {
            return false;
        }
        index += 1;
    }
    true
}

pub struct SimProbe {
    native_touches: Cell<u32>,
    native_touches_total: Cell<u32>,
    misses: Rc<Cell<u32>>,
    misses_at_begin: Cell<u32>,
}

impl SimProbe {
    pub fn new(misses: Rc<Cell<u32>>) -> SimProbe {
        SimProbe {
            native_touches: Cell::new(0),
            native_touches_total: Cell::new(0),
            misses,
            misses_at_begin: Cell::new(0),
        }
    }

    pub fn reset(&self) {
        self.native_touches.set(0);
        self.native_touches_total.set(0);
        self.misses.set(0);
        self.misses_at_begin.set(0);
    }

    pub fn misses(&self) -> u32 {
        self.misses.get()
    }

    pub fn native_touches(&self) -> u32 {
        self.native_touches_total.get()
    }
}

impl NativeSet for SimProbe {
    fn contains(&self, address: &Address) -> bool {
        if is_native_address(address) {
            self.native_touches.set(self.native_touches.get() + 1);
            self.native_touches_total.set(self.native_touches_total.get() + 1);
        }
        false
    }

    fn run<D: Database>(
        &self,
        _journal: &mut Journal<D>,
        _env: &Env,
        _spec: &Spec,
        _call: &NativeCall,
        _input: &[u8],
    ) -> PrecompileResult {
        PrecompileResult { status: PrecompileStatus::Failure, gas_used: 0, output: Vec::new() }
    }
}

impl CommitGate for SimProbe {
    fn begin(&self) {
        self.native_touches.set(0);
        self.misses_at_begin.set(self.misses.get());
    }

    fn veto(&self) -> Option<RejectReason> {
        if self.native_touches.get() != 0 {
            return Some(RejectReason::NativeUnsupported);
        }
        if self.misses.get() != self.misses_at_begin.get() {
            return Some(RejectReason::StateUnavailable);
        }
        None
    }
}

impl sched::Lane for SimProbe {
    fn begin(&self) {
        self.native_touches.set(0);
    }

    fn tainted(&self) -> bool {
        self.native_touches.get() != 0
    }
}

pub struct ProbeLanes;

impl sched::Lanes for ProbeLanes {
    type Lane = SimProbe;

    fn open(&self) -> SimProbe {
        SimProbe::new(Rc::new(Cell::new(0)))
    }
}
