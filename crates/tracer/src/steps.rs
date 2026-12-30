use evm::Address;
use evm::Database;
use evm::ExitStatus;
use evm::Fault;
use evm::Journal;
use evm::Left;
use evm::Sight;
use evm::Stepped;
use keyed::lawful::HashMap;
use u256::U256;

use crate::run::Settled;
use crate::texts::put_fault;
use crate::texts::put_name;
use crate::texts::put_undefined;
use crate::words::put_decimal;
use crate::words::put_quantity;
use crate::words::put_signed;
use crate::words::put_word;

const SLOAD: u8 = 0x54;
const SSTORE: u8 = 0x55;
const OPENING: &[u8] = b"{\"structLogs\":[";

#[derive(Clone, Copy, Default)]
pub struct StepOptions {
    pub disable_stack: bool,
    pub disable_storage: bool,
    pub enable_memory: bool,
    pub enable_return_data: bool,
    pub limit: u64,
}

struct Pending {
    pc: usize,
    op: u8,
    gas: u64,
    reservoir: u64,
    depth: usize,
    refund: u64,
    account: usize,
    touches: Option<(Address, U256, Option<U256>)>,
}

pub struct Steps {
    pub options: StepOptions,
    text: Vec<u8>,
    pub full: bool,
    most_bytes: usize,
    granted: i64,
    body: Vec<u8>,
    pending: Option<Pending>,
    storage: HashMap<Address, Vec<(U256, U256)>>,
    shown: u64,
    count: u64,
    output: Vec<u8>,
    failed: bool,
}

fn put_blob(out: &mut Vec<u8>, bytes: &[u8]) -> bool {
    if bytes.len().checked_mul(2).and_then(|n| n.checked_add(3)).and_then(|n| out.len().checked_add(n)).is_none() {
        return false;
    }
    out.push(b'"');
    hex::encode_prefixed(bytes, out);
    out.push(b'"');
    true
}

fn put_memory(out: &mut Vec<u8>, memory: &[u8]) -> bool {
    out.reserve((memory.len() / 32).saturating_mul(69).saturating_add(80));
    let mut at = 0;
    while at < memory.len() {
        if at > 0 {
            out.push(b',');
        }
        let end = memory.len().min(at.saturating_add(32));
        if end - at == 32 {
            if !put_blob(out, &memory[at..end]) {
                return false;
            }
        } else {
            let mut word = [0u8; 32];
            word[..end - at].copy_from_slice(&memory[at..end]);
            if !put_blob(out, &word) {
                return false;
            }
        }
        at = end;
    }
    true
}

fn remember(slots: &mut Vec<(U256, U256)>, key: U256, value: U256) {
    let place = slots.partition_point(|(held, _)| (*held).lt(key));
    if place < slots.len() && slots[place].0 == key {
        slots[place].1 = value;
    } else {
        slots.insert(place, (key, value));
    }
}

impl Steps {
    pub fn new(options: StepOptions, most_bytes: usize) -> Steps {
        Steps {
            options,
            text: OPENING.to_vec(),
            full: false,
            most_bytes,
            granted: 0,
            body: Vec::new(),
            pending: None,
            storage: HashMap::default(),
            shown: 0,
            count: 0,
            output: Vec::new(),
            failed: false,
        }
    }

    pub fn granted(&mut self, refund: i64) {
        self.granted = refund;
    }

    pub fn step(&mut self, sight: &Sight) -> bool {
        self.pending = None;
        if self.full {
            return false;
        }
        if self.options.limit != 0 && self.shown > self.options.limit {
            return true;
        }
        let ahead = (sight.memory.len() / 32).saturating_mul(69);
        if self.options.enable_memory && self.text.len().saturating_add(ahead) > self.most_bytes {
            self.full = true;
            return false;
        }
        let body = &mut self.body;
        body.clear();
        if !self.options.disable_stack {
            body.extend_from_slice(b",\"stack\":[");
            for (at, word) in sight.stack.iter().enumerate() {
                if at > 0 {
                    body.push(b',');
                }
                put_quantity(body, word);
            }
            body.push(b']');
        }
        if self.options.enable_return_data && !sight.return_data.is_empty() {
            if self.text.len().saturating_add(sight.return_data.len().saturating_mul(2)) > self.most_bytes {
                self.full = true;
                return false;
            }
            body.extend_from_slice(b",\"returnData\":");
            if !put_blob(body, sight.return_data) {
                self.full = true;
                return false;
            }
        }
        if self.options.enable_memory && !sight.memory.is_empty() {
            body.extend_from_slice(b",\"memory\":[");
            if !put_memory(body, sight.memory) {
                self.full = true;
                return false;
            }
            body.push(b']');
        }
        let height = sight.stack.len();
        let mut touches = None;
        if !self.options.disable_storage {
            if sight.op == SLOAD && height >= 1 {
                touches = Some((*sight.address, sight.stack[height - 1], None));
            } else if sight.op == SSTORE && height >= 2 {
                touches = Some((*sight.address, sight.stack[height - 1], Some(sight.stack[height - 2])));
            }
        }
        self.pending = Some(Pending {
            pc: sight.pc,
            op: sight.op,
            gas: sight.gas,
            reservoir: sight.state_gas,
            depth: sight.depth,
            refund: sight.refund.saturating_add(self.granted).max(0) as u64,
            account: sight.account,
            touches,
        });
        true
    }

    pub fn stepped<D: Database>(&mut self, journal: &mut Journal<D>, stepped: &Stepped) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let text = &mut self.text;
        if self.count > 0 {
            text.push(b',');
        }
        let start = text.len();
        text.extend_from_slice(b"{\"pc\":");
        put_decimal(text, pending.pc as u64);
        text.extend_from_slice(b",\"op\":\"");
        match &stepped.fault {
            Some(Fault::Undefined { op, operand: None }) if *op != 0xfe => put_undefined(text, *op),
            _ => put_name(text, pending.op),
        }
        text.extend_from_slice(b"\",\"gas\":");
        put_decimal(text, pending.gas);
        text.extend_from_slice(b",\"gasCost\":");
        put_decimal(text, stepped.cost);
        if stepped.state_cost != 0 {
            text.extend_from_slice(b",\"stateGasCost\":");
            put_signed(text, stepped.state_cost);
        }
        if pending.reservoir != 0 {
            text.extend_from_slice(b",\"stateGasReservoir\":");
            put_decimal(text, pending.reservoir);
        }
        text.extend_from_slice(b",\"depth\":");
        put_decimal(text, pending.depth as u64);
        if let Some(fault) = &stepped.fault {
            text.extend_from_slice(b",\"error\":\"");
            put_fault(text, fault);
            text.push(b'"');
        }
        text.extend_from_slice(self.body.as_slice());
        if let (Some((address, key, value)), None) = (pending.touches, &stepped.fault) {
            let value = match value {
                Some(value) => value,
                None => {
                    if pending.account >= journal.account_count() || journal.slot_count(pending.account) >= u32::MAX as usize {
                        self.full = true;
                        return;
                    }
                    journal.sload(pending.account, key).0
                }
            };
            let slots = self.storage.entry(address).or_default();
            remember(slots, key, value);
            text.extend_from_slice(b",\"storage\":{");
            for (at, (key, value)) in slots.iter().enumerate() {
                if at > 0 {
                    text.push(b',');
                }
                put_word(text, key);
                text.push(b':');
                put_word(text, value);
            }
            text.push(b'}');
        }
        if pending.refund != 0 {
            text.extend_from_slice(b",\"refund\":");
            put_decimal(text, pending.refund);
        }
        text.push(b'}');
        self.count = self.count.saturating_add(1);
        self.shown = self.shown.saturating_add(text.len().saturating_sub(start) as u64);
        if text.len() > self.most_bytes {
            self.full = true;
        }
    }

    pub fn leave(&mut self, left: &Left) {
        if left.depth == 0 {
            self.failed = left.status != ExitStatus::Success;
            self.output.clear();
            if !matches!(left.status, ExitStatus::Halt(_)) {
                self.output.extend_from_slice(left.output);
            }
        }
    }

    pub fn finish(self, settled: &Settled) -> Vec<u8> {
        let mut text = self.text;
        text.extend_from_slice(b"],\"gas\":");
        put_decimal(&mut text, settled.gas_used);
        text.extend_from_slice(if self.failed { b",\"failed\":true" } else { b",\"failed\":false" });
        text.extend_from_slice(b",\"returnValue\":");
        let _ = put_blob(&mut text, self.output.as_slice());
        if settled.amsterdam {
            text.extend_from_slice(b",\"regularGasUsed\":");
            put_decimal(&mut text, settled.block_execution);
            text.extend_from_slice(b",\"stateGasUsed\":");
            put_decimal(&mut text, settled.block_state);
            text.extend_from_slice(b",\"gasRefund\":");
            put_decimal(&mut text, settled.refund);
        }
        text.push(b'}');
        text
    }
}
