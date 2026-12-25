use std::fmt::Write as _;
use std::io::Write as _;

use evm::{Database, Journal, Sight, Stepped, Watch, B256};

pub struct Steps {
    text: String,
    open: bool,
}

impl Steps {
    pub fn new() -> Steps {
        Steps { text: String::new(), open: false }
    }

    pub fn append(&self, path: &str, root: &B256) {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path).expect("the file for the steps");
        let mut tail = String::from("{\"stateRoot\":\"0x");
        for byte in root {
            let _ = write!(tail, "{byte:02x}");
        }
        tail.push_str("\"}\n");
        file.write_all(self.text.as_bytes()).expect("written steps");
        file.write_all(tail.as_bytes()).expect("written steps");
    }
}

impl Watch for Steps {
    const FRAMES: bool = true;
    const STEPS: bool = true;

    fn step<D: Database>(&mut self, _journal: &mut Journal<D>, sight: &Sight) -> bool {
        let _ = write!(self.text, "{{\"pc\":{},\"op\":{},\"gas\":\"{:#x}\",\"stateGas\":\"{:#x}\",\"depth\":{},\"refund\":{},\"memSize\":{},\"stack\":[", sight.pc, sight.op, sight.gas, sight.state_gas, sight.depth + 1, sight.refund, sight.memory.len());
        for (at, word) in sight.stack.iter().enumerate() {
            let [low, second, third, high] = word.0;
            let comma = if at == 0 { "" } else { "," };
            let _ = match (high, third, second) {
                (0, 0, 0) => write!(self.text, "{comma}\"{low:#x}\""),
                (0, 0, _) => write!(self.text, "{comma}\"{second:#x}{low:016x}\""),
                (0, _, _) => write!(self.text, "{comma}\"{third:#x}{second:016x}{low:016x}\""),
                _ => write!(self.text, "{comma}\"{high:#x}{third:016x}{second:016x}{low:016x}\""),
            };
        }
        self.text.push(']');
        self.open = true;
        true
    }

    fn stepped<D: Database>(&mut self, _journal: &mut Journal<D>, stepped: &Stepped) {
        if self.open {
            let _ = write!(self.text, ",\"gasCost\":\"{:#x}\",\"stateGasCost\":{}", stepped.cost, stepped.state_cost);
            if stepped.fault.is_some() {
                self.text.push_str(",\"error\":true");
            }
            self.text.push_str("}\n");
            self.open = false;
        }
    }
}
