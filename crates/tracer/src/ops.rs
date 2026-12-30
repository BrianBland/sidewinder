use evm::moves_of;
use evm::Entered;
use evm::Fault;
use evm::FrameKind;
use evm::Left;
use evm::Sight;
use evm::Stepped;
use u256::U256;

use crate::texts::put_name;
use crate::words::put_decimal;
use crate::words::put_quantity;
use crate::words::put_signed;

struct Waiting {
    pc: usize,
    op: u8,
    cost: u64,
    state_cost: i64,
    base: usize,
    offset: u64,
    size: u64,
    store: Option<(U256, U256)>,
    told: bool,
    entered: bool,
}

struct Seen {
    waiting: Waiting,
    gas: u64,
    reservoir: u64,
    inside: bool,
}

struct Scope {
    may_end_itself: bool,
    opened: bool,
    count: u64,
    waiting: Option<Waiting>,
}

pub struct Ops {
    pub text: Vec<u8>,
    pub full: bool,
    most_bytes: usize,
    scopes: Vec<Scope>,
    seen: Option<Seen>,
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> bool {
    if bytes.len().checked_mul(2).and_then(|n| n.checked_add(3)).and_then(|n| out.len().checked_add(n)).is_none() {
        return false;
    }
    out.push(b'"');
    hex::encode_prefixed(bytes, out);
    out.push(b'"');
    true
}

fn inputs(sight: &Sight) -> usize {
    if !matches!(sight.op, 0xe6..=0xe8) {
        return sight.pops;
    }
    let operand = sight.pc.checked_add(1).and_then(|next| sight.code.get(next)).copied().unwrap_or(0);
    match moves_of(sight.op, operand, sight.stack.len()) {
        Ok((_, lower)) => lower.saturating_add((sight.op != 0xe6) as usize),
        Err(_) => 0,
    }
}

fn low(sight: &Sight, place: usize) -> u64 {
    let height = sight.stack.len();
    if height <= place { 0 } else { sight.stack[height - 1 - place].low_u64() }
}

fn region(sight: &Sight) -> (u64, u64) {
    match sight.op {
        0x51 | 0x52 => (low(sight, 0), 32),
        0x53 => (low(sight, 0), 1),
        0x37 | 0x39 | 0x3e | 0x5e => (low(sight, 0), low(sight, 2)),
        0x3c => (low(sight, 1), low(sight, 3)),
        0xf1 | 0xf2 => (low(sight, 5), low(sight, 6)),
        0xf4 | 0xfa => (low(sight, 4), low(sight, 5)),
        _ => (0, 0),
    }
}

impl Ops {
    pub fn new(most_bytes: usize) -> Ops {
        Ops { text: Vec::new(), full: false, most_bytes, scopes: Vec::new(), seen: None }
    }

    fn room(&mut self, size: usize) -> bool {
        if self.text.len().saturating_add(size) > self.most_bytes {
            self.full = true;
        }
        !self.full
    }

    fn tell(&mut self, waiting: &mut Waiting) {
        let Some(scope) = self.scopes.last_mut() else {
            return;
        };
        let text = &mut self.text;
        if scope.count > 0 {
            text.push(b',');
        }
        scope.count = scope.count.saturating_add(1);
        waiting.told = true;
        text.extend_from_slice(b"{\"pc\":");
        put_decimal(text, waiting.pc as u64);
        text.extend_from_slice(b",\"op\":\"");
        put_name(text, waiting.op);
        text.extend_from_slice(b"\",\"cost\":");
        put_decimal(text, waiting.cost);
        if waiting.state_cost != 0 {
            text.extend_from_slice(b",\"stateGasCost\":");
            put_signed(text, waiting.state_cost);
        }
    }

    fn put_used(&mut self, gas: u64, reservoir: u64) {
        let text = &mut self.text;
        text.extend_from_slice(b",\"ex\":{\"used\":");
        put_decimal(text, gas);
        if reservoir != 0 {
            text.extend_from_slice(b",\"stateUsed\":");
            put_decimal(text, reservoir);
        }
    }

    fn finish(&mut self, mut waiting: Waiting, sight: &Sight) {
        if !waiting.told {
            self.tell(&mut waiting);
        }
        if !waiting.entered {
            self.text.extend_from_slice(b",\"sub\":null");
        }
        self.put_used(sight.gas, sight.state_gas);
        let text = &mut self.text;
        text.extend_from_slice(b",\"push\":[");
        let mut at = waiting.base;
        while at < sight.stack.len() {
            if at > waiting.base {
                text.push(b',');
            }
            put_quantity(text, &sight.stack[at]);
            at += 1;
        }
        text.extend_from_slice(b"],\"mem\":");
        let held = sight.memory.len() as u64;
        if waiting.size > 0 && waiting.offset <= held && waiting.size <= held - waiting.offset {
            let need = usize::try_from(waiting.size).map_or(usize::MAX, |size| size.saturating_mul(2));
            if !self.room(need) {
                return;
            }
            let start = waiting.offset as usize;
            let end = start.saturating_add(waiting.size as usize);
            if let Some(slice) = sight.memory.get(start..end) {
                let text = &mut self.text;
                text.extend_from_slice(b"{\"off\":");
                put_decimal(text, waiting.offset);
                text.extend_from_slice(b",\"data\":");
                if !put_bytes(text, slice) {
                    self.full = true;
                    return;
                }
                text.push(b'}');
            } else {
                self.text.extend_from_slice(b"null");
            }
        } else {
            text.extend_from_slice(b"null");
        }
        let text = &mut self.text;
        match &waiting.store {
            Some((key, value)) => {
                text.extend_from_slice(b",\"store\":{\"key\":");
                put_quantity(text, key);
                text.extend_from_slice(b",\"val\":");
                put_quantity(text, value);
                text.extend_from_slice(b"}}}");
            }
            None => text.extend_from_slice(b",\"store\":null}}"),
        }
    }

    fn open(&mut self, code: &[u8]) {
        if !self.room(code.len().saturating_mul(2).saturating_add(32)) {
            return;
        }
        let depth = self.scopes.len();
        if depth == 0 {
            return;
        }
        if depth >= 2 {
            let Some(waiting) = &mut self.scopes[depth - 2].waiting else {
                return;
            };
            waiting.entered = true;
            self.text.extend_from_slice(b",\"sub\":");
        }
        self.scopes[depth - 1].opened = true;
        self.text.extend_from_slice(b"{\"code\":");
        if !put_bytes(&mut self.text, code) {
            self.full = true;
            return;
        }
        self.text.extend_from_slice(b",\"ops\":[");
    }

    pub fn enter(&mut self, entered: &Entered) {
        if self.full {
            return;
        }
        let creates = matches!(entered.kind, FrameKind::Create | FrameKind::Create2);
        let may_end_itself = entered.kind == FrameKind::SelfDestruct;
        if !may_end_itself {
            if let Some(scope) = self.scopes.last_mut() {
                if let Some(mut waiting) = scope.waiting.take() {
                    if creates {
                        waiting.cost = waiting.cost.saturating_add(entered.gas);
                    }
                    self.tell(&mut waiting);
                    if let Some(scope) = self.scopes.last_mut() {
                        scope.waiting = Some(waiting);
                    }
                }
            }
        }
        self.scopes.push(Scope { may_end_itself, opened: false, count: 0, waiting: None });
    }

    pub fn leave(&mut self, left: &Left) {
        if self.full {
            return;
        }
        self.seen = None;
        let Some(scope) = self.scopes.last() else {
            return;
        };
        let refused = matches!(left.fault, Some(Fault::CallDepth | Fault::InsufficientBalance | Fault::NonceOverflow));
        if !scope.opened && !scope.may_end_itself && !refused {
            self.open(&[]);
        }
        if let Some(scope) = self.scopes.pop() {
            if scope.opened && !self.full {
                self.text.extend_from_slice(b"]}");
            }
        }
    }

    pub fn step(&mut self, sight: &Sight) -> bool {
        if self.full {
            return false;
        }
        let Some(scope) = self.scopes.last_mut() else {
            return true;
        };
        let opened = scope.opened;
        if let Some(waiting) = scope.waiting.take() {
            self.finish(waiting, sight);
        }
        if !opened {
            self.open(sight.code);
        }
        if !self.room(0) {
            return false;
        }
        let height = sight.stack.len();
        let (offset, size) = region(sight);
        let store = if sight.op == 0x55 && height >= 2 { Some((sight.stack[height - 1], sight.stack[height - 2])) } else { None };
        let base = height.saturating_sub(inputs(sight));
        let waiting = Waiting { pc: sight.pc, op: sight.op, cost: 0, state_cost: 0, base, offset, size, store, told: false, entered: false };
        self.seen = Some(Seen { waiting, gas: sight.gas, reservoir: sight.state_gas, inside: sight.pc < sight.code.len() });
        true
    }

    pub fn stepped(&mut self, stepped: &Stepped) {
        let Some(seen) = self.seen.take() else {
            return;
        };
        let mut waiting = seen.waiting;
        if !seen.inside {
            return;
        }
        waiting.cost = stepped.cost;
        waiting.state_cost = stepped.state_cost;
        match &stepped.fault {
            Some(Fault::Undefined { .. } | Fault::StackUnderflow { .. } | Fault::StackOverflow { .. }) => {}
            Some(_) => {
                self.tell(&mut waiting);
                self.text.extend_from_slice(b",\"sub\":null,\"ex\":null}");
            }
            None if matches!(waiting.op, 0x00 | 0xf3 | 0xfd | 0xff) => {
                self.tell(&mut waiting);
                let owed = stepped.state_cost.max(0) as u64;
                let banked = owed.min(seen.reservoir);
                self.text.extend_from_slice(b",\"sub\":null");
                self.put_used(seen.gas.saturating_sub(stepped.cost).saturating_sub(owed - banked), seen.reservoir - banked);
                self.text.extend_from_slice(b",\"push\":[],\"mem\":null,\"store\":null}}");
            }
            None => {
                if let Some(scope) = self.scopes.last_mut() {
                    scope.waiting = Some(waiting);
                }
            }
        }
    }
}
