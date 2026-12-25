use std::cell::RefCell;

use evm::Address;
use evm::NativeSet;
use evm::B256;
use executor::AccountWrite;
use executor::BlockInput;
use executor::BlockOutput;
use sched::StateReader;
use tracer::Bench;
use tracer::Chain;
use tracer::Families;
use tracer::Job;
use tracer::Plan;
use tracer::Prestate;
use tracer::Readers;
use tracer::Steady;
use tracer::StepOptions;
use tracer::Tracer;
use tracer::Versions;
use u256::U256;

use crate::SharedState;

const MOST_BYTES: usize = 1 << 30;

struct Whole<'s> {
    state: &'s SharedState,
}

struct Handle<'s> {
    state: &'s SharedState,
    unknown: RefCell<Vec<String>>,
}

impl<'s> Handle<'s> {
    fn new(state: &'s SharedState) -> Handle<'s> {
        Handle { state, unknown: RefCell::new(Vec::new()) }
    }

    fn note<T>(&self, found: Option<T>, what: impl FnOnce() -> String) -> Option<T> {
        if found.is_none() {
            self.unknown.borrow_mut().push(what());
        }
        found
    }
}

impl StateReader for Handle<'_> {
    fn account(&self, address: &Address) -> Option<Option<evm::AccountInfo>> {
        self.note(self.state.account(address), || format!("account {}", crate::hex(address))).or(Some(None))
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        match self.state.storage(address, slot) {
            None if self.state.account(address) == Some(None) => Some(U256::ZERO),
            found => self.note(found, || format!("slot {} of {}", crate::word_hex(*slot), crate::hex(address))),
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.note(self.state.code(code_hash), || format!("code {}", crate::hex(code_hash)))
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.state.block_hash(number)
    }
}

impl<'s> Readers for Whole<'s> {
    type Reader = Handle<'s>;

    fn reader(&self) -> Option<Handle<'s>> {
        Some(Handle::new(self.state))
    }
}

pub struct Timing {
    pub name: &'static str,
    pub nanos: u128,
    pub bytes: usize,
}

fn tracers() -> Vec<(&'static str, Tracer)> {
    let plain = StepOptions { disable_stack: false, disable_storage: false, enable_memory: false, enable_return_data: false, limit: 0 };
    let calls = Tracer::Calls { top_only: false, with_log: true };
    let several = vec![(b"callTracer".to_vec(), calls.clone()), (b"4byteTracer".to_vec(), Tracer::Selectors), (b"noopTracer".to_vec(), Tracer::Noop)];
    vec![
        ("calls", Tracer::Calls { top_only: false, with_log: false }),
        ("logs", calls),
        ("top", Tracer::Calls { top_only: true, with_log: false }),
        ("steps", Tracer::Steps(plain)),
        ("memory", Tracer::Steps(StepOptions { enable_memory: true, enable_return_data: true, limit: 2_000_000, ..plain })),
        ("before", Tracer::Prestate(Prestate::default())),
        ("diff", Tracer::Prestate(Prestate { diff: true, ..Prestate::default() })),
        ("flat", Tracer::Flat { natives: true, convert: true }),
        ("parity", Tracer::Parity(Families { trace: true, state_diff: true, vm_trace: true })),
        ("several", Tracer::Mux(several)),
    ]
}

fn ends_alike(state: &SharedState, versions: &Versions, writes: &[AccountWrite], output: &BlockOutput) -> Result<(), String> {
    let base = Handle::new(state);
    let last = versions.at(u32::MAX, &base);
    for account in output.state.accounts.iter() {
        let found = last.account(&account.address).flatten().unwrap_or(evm::AccountInfo::EMPTY);
        if found != account.info {
            return Err(format!("account {:02x?}: {:?}, not {:?}", account.address, found, account.info));
        }
        for (slot, value) in account.storage.iter() {
            if last.storage(&account.address, slot) != Some(*value) {
                return Err(format!("slot {:?} of {:02x?}", slot, account.address));
            }
        }
    }
    for address in output.state.destroyed.iter() {
        if last.account(address) != Some(None) {
            return Err(format!("{:02x?} is not gone", address));
        }
    }
    for write in writes.iter() {
        let changed = output.state.accounts.iter().find(|account| account.address == write.address);
        if changed.is_none() && !output.state.destroyed.contains(&write.address) && last.account(&write.address) != base.account(&write.address) {
            return Err(format!("{:02x?} changed only when traced", write.address));
        }
        for slot in write.storage.iter() {
            if changed.is_some_and(|account| account.storage.iter().any(|(key, _)| *key == slot.key)) {
                continue;
            }
            let start = base.storage(&write.address, &slot.key);
            if start.is_some() && last.storage(&write.address, &slot.key) != start && !output.state.destroyed.contains(&write.address) {
                return Err(format!("slot {:?} of {:02x?} changed only when traced", slot.key, write.address));
            }
        }
    }
    Ok(())
}

pub fn check<N: NativeSet + Sync>(
    config: &chainspec::ChainConfig,
    state: &SharedState,
    natives: &N,
    input: &BlockInput,
    senders: &[Address],
    serial: &BlockOutput,
) -> Result<Vec<Timing>, String> {
    let plan = Plan::new(Chain::Base { config, input }, None, senders).map_err(|trouble| format!("plan {:?}", trouble))?;
    let readers = Whole { state };
    let job = Job { readers: &readers, natives, pulse: &Steady, most_bytes: MOST_BYTES, workers: 1 };
    let started = std::time::Instant::now();
    let ledger = tracer::build(&plan, &job, plan.units.len()).map_err(|trouble| format!("first run {:?}", trouble))?;
    let mut timings = vec![Timing { name: "first", nanos: started.elapsed().as_nanos(), bytes: 0 }];
    let mut writes: Vec<AccountWrite> = Vec::new();
    let base = Handle::new(state);
    let mut unrecorded = 0;
    for (name, tracer) in tracers() {
        let started = std::time::Instant::now();
        let mut bytes = 0;
        let mut bench = Bench::new(&plan.context, natives, &Steady, MOST_BYTES);
        for (at, unit) in plan.units.iter().enumerate() {
            let past = ledger.versions.at(at as u32 + 1, &base);
            let (ran, text) = bench
                .trace(&past, unit, &tracer, ledger.first_log(at), &plan.location(at))
                .map_err(|trouble| format!("{} of {}: {:?} {:?}", name, at, trouble, base.unknown.borrow()))?;
            bytes += text.len();
            let receipt = &serial.receipts[at];
            if ran.gas_used != receipt.gas_used || ran.success != receipt.success || ran.logs != receipt.logs {
                return Err(format!("{} of {}: gas {} success {} logs {}, not {} {} {}", name, at, ran.gas_used, ran.success, ran.logs.len(), receipt.gas_used, receipt.success, receipt.logs.len()));
            }
            let after = ledger.versions.at(at as u32 + 2, &base);
            for write in ran.writes.iter() {
                let info = after.account(&write.address).flatten().unwrap_or(evm::AccountInfo::EMPTY);
                let same = write.balance.is_none_or(|balance| balance == info.balance)
                    && write.nonce.is_none_or(|nonce| nonce == info.nonce)
                    && write.storage.iter().all(|slot| after.storage(&write.address, &slot.key) == Some(slot.value));
                if !same {
                    return Err(format!("{} of {}: writes to {:02x?} differ", name, at, write.address));
                }
            }
            writes.extend(ran.writes);
        }
        let unknown = base.unknown.take();
        if !unknown.is_empty() && !matches!(name, "before" | "diff") {
            return Err(format!("{}: the block does not read {:?}", name, unknown));
        }
        unrecorded = unrecorded.max(unknown.len());
        timings.push(Timing { name, nanos: started.elapsed().as_nanos(), bytes });
    }
    timings.push(Timing { name: "unrecorded", nanos: 0, bytes: unrecorded });
    ends_alike(state, &ledger.versions, writes.as_slice(), serial)?;
    Ok(timings)
}

pub fn show<N: NativeSet + Sync>(
    config: &chainspec::ChainConfig,
    state: &SharedState,
    natives: &N,
    input: &BlockInput,
    senders: &[Address],
    options: &str,
) -> Result<Vec<String>, String> {
    let document = json::Document::parse(options.as_bytes()).map_err(|error| format!("{:?}", error))?;
    let plan = Plan::new(Chain::Base { config, input }, None, senders).map_err(|trouble| format!("plan {:?}", trouble))?;
    let readers = Whole { state };
    let job = Job { readers: &readers, natives, pulse: &Steady, most_bytes: MOST_BYTES, workers: 1 };
    let mut lines = Vec::new();
    let root = document.root();
    for place in 0..root.len() {
        let asked = root.index(place).unwrap();
        let done = if asked.is_null() {
            tracer::frames_of_all(&plan, &job, None, &[], &[], true)
        } else {
            let parsed = if asked.kind() == json::Kind::Array { Tracer::families(&asked).map(Tracer::Parity) } else { Tracer::parse(Some(&asked)) };
            let tracer = parsed.map_err(|text| String::from_utf8_lossy(&text).to_string())?;
            tracer::trace_all(&plan, &job, None, &tracer)
        };
        let (pieces, _) = done.map_err(|trouble| format!("tracer {}: {:?}", place, trouble))?;
        for (at, piece) in pieces.iter().enumerate() {
            lines.push(format!("trace {} {} {}", place, at, String::from_utf8_lossy(&piece.text)));
        }
    }
    Ok(lines)
}
