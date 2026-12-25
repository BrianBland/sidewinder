use ethereum::Codes;
use ethereum::UnitDb;
use evm::Address;
use evm::Database;
use evm::Fork;
use evm::Journal;
use evm::Log;
use evm::Machine;
use evm::NativeSet;
use evm::RecoverAuthority;
use evm::Unwatched;
use evm::B256;
use executor::run_unit;
use executor::written;
use executor::AccountWrite;
use executor::BlockContext;
use executor::Kept;
use executor::SignatureRecoverer;
use executor::Simulation;
use executor::Simulator;
use executor::TxError;
use json::Writer;
use sched::StateReader;
use types::Transaction;
use types::TxType;
use u256::U256;

use crate::after::write_prestate;
use crate::after::write_state_diff;
use crate::after::Outcome;
use crate::calls::write_calls;
use crate::calls::write_selectors;
use crate::flat::write_flat;
use crate::flat::write_frames;
use crate::flat::Location;
use crate::flat::Wanted;
use crate::frames::Frames;
use crate::lens::Lens;
use crate::lens::Parts;
use crate::lens::Pulse;
use crate::lookups::Lookups;
use crate::ops::Ops;
use crate::options::Families;
use crate::options::Tracer;
use crate::steps::Steps;

const HALF_ORDER: U256 = U256([0xdfe9_2f46_681b_20a0, 0x5d57_6e73_57a4_501d, 0xffff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff]);

const MOST_CODE_BYTES: usize = 8 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    Missing,
    Late,
    TooLarge,
    Refused(TxError),
}

pub struct Settled {
    pub gas_limit: u64,
    pub gas_used: u64,
    pub amsterdam: bool,
    pub block_execution: u64,
    pub block_state: u64,
    pub refund: u64,
    pub first_log: u64,
}

pub struct Unit<'a> {
    pub tx: Transaction<'a>,
    pub sender: Address,
    pub hash: B256,
}

pub struct Ran {
    pub writes: Vec<AccountWrite>,
    pub codes: Vec<(B256, Vec<u8>)>,
    pub logs: Vec<Log>,
    pub output: Vec<u8>,
    pub success: bool,
    pub gas_used: u64,
}

pub struct Bench<'b, N, P> {
    pub context: &'b BlockContext,
    pub natives: &'b N,
    pub pulse: &'b P,
    pub most_bytes: usize,
    machine: Machine,
    codes: Codes,
}

struct Shown<'s> {
    parts: Parts,
    settled: Settled,
    logs: &'s [Log],
    outcome: Outcome<'s>,
}

struct Needs {
    frames: bool,
    deep: bool,
    lookups: bool,
    storage: bool,
    ops: bool,
}

fn needs_of(tracer: &Tracer, needs: &mut Needs) {
    match tracer {
        Tracer::Calls { top_only, .. } => {
            needs.frames = true;
            needs.deep |= !top_only;
        }
        Tracer::Flat { .. } | Tracer::Selectors => {
            needs.frames = true;
            needs.deep = true;
        }
        Tracer::Parity(families) => {
            needs.frames = true;
            needs.deep |= families.trace;
            needs.ops |= families.vm_trace;
        }
        Tracer::Prestate(options) => {
            needs.lookups = true;
            needs.storage |= !options.disable_storage;
        }
        Tracer::Mux(parts) => {
            for (_, part) in parts.iter() {
                needs_of(part, needs);
            }
        }
        Tracer::Steps(_) | Tracer::Noop => {}
    }
}

fn parts_for(tracer: &Tracer, spares: bool, most_bytes: usize) -> Parts {
    let mut needs = Needs { frames: false, deep: false, lookups: false, storage: false, ops: false };
    needs_of(tracer, &mut needs);
    Parts {
        frames: if needs.frames { Some(Frames::new(most_bytes, !needs.deep)) } else { None },
        steps: if let Tracer::Steps(options) = tracer { Some(Steps::new(*options, most_bytes)) } else { None },
        lookups: if needs.lookups { Some(Lookups::new(spares, needs.storage, most_bytes)) } else { None },
        ops: if needs.ops { Some(Ops::new(most_bytes)) } else { None },
    }
}

fn spares(context: &BlockContext) -> bool {
    !matches!(context.spec.fork, Fork::Merge | Fork::Shanghai)
}

fn delegate_of<D: Database>(journal: &mut Journal<D>, address: &Address) -> Option<Address> {
    let account = journal.load_account(address);
    journal.code(account).delegation_target()
}

fn begin<D: Database>(lookups: &mut Lookups, journal: &mut Journal<D>, from: &Address, to: Option<Address>) {
    match to {
        Some(to) => {
            if let Some(target) = delegate_of(journal, &to) {
                lookups.account(&target);
            }
            lookups.account(&to);
        }
        None => {
            let account = journal.load_account(from);
            lookups.founded(&evm::create_address(from, journal.nonce(account)));
        }
    }
    lookups.account(from);
}

fn payees(lookups: &mut Lookups, context: &BlockContext, tx: &Transaction) {
    if tx.tx_type == TxType::Deposit {
        return;
    }
    lookups.account(&context.block.coinbase);
    if !context.ethereum {
        for vault in [&chainspec::BASE_FEE_VAULT, &chainspec::L1_FEE_VAULT, &chainspec::OPERATOR_FEE_VAULT] {
            lookups.account(vault);
        }
    }
}

fn authorities(lookups: &mut Lookups, tx: &Transaction) {
    let mut items = tx.authorizations();
    while let Some(item) = items.next() {
        if U256::from_be_bytes(&item.s).gt(HALF_ORDER) {
            continue;
        }
        let digest = evm::authorization_digest(item.chain_id, &item.address, item.nonce);
        if let Some(authority) = SignatureRecoverer.recover(&digest, item.y_parity, &U256::from_be_bytes(&item.r), &U256::from_be_bytes(&item.s)) {
            lookups.account(&authority);
        }
    }
}

fn parity<R: StateReader>(writer: &mut Writer, reader: &R, families: &Families, shown: &mut Shown, location: &Location, most: usize) -> bool {
    let mut known = true;
    if let Some((hash, _)) = &location.transaction {
        if location.block.is_none() {
            writer.key(b"transactionHash");
            writer.hex_bytes(hash);
        }
    }
    writer.key(b"output");
    let nowhere = Location { block: None, transaction: None };
    if let Some(frames) = &shown.parts.frames {
        match frames.all.first() {
            Some(root) => writer.hex_bytes(frames.slice(root.output)),
            None => writer.hex_bytes(&[]),
        }
    }
    writer.key(b"stateDiff");
    if families.state_diff {
        known = write_state_diff(writer, reader, &shown.outcome, most);
    } else {
        writer.null();
    }
    writer.key(b"trace");
    writer.begin_array();
    if let (true, Some(frames)) = (families.trace, &shown.parts.frames) {
        write_frames(writer, frames, &Wanted::all(), &shown.settled, &nowhere, &mut Vec::new());
    }
    writer.end_array();
    writer.key(b"vmTrace");
    match shown.parts.ops.take() {
        Some(ops) if !ops.text.is_empty() => writer.raw(ops.text.as_slice()),
        _ => writer.null(),
    }
    known
}

fn show<R: StateReader>(writer: &mut Writer, reader: &R, tracer: &Tracer, shown: &mut Shown, location: &Location, most: usize) -> bool {
    match tracer {
        Tracer::Calls { with_log, top_only } => {
            if let Some(frames) = &shown.parts.frames {
                write_calls(writer, frames, shown.logs, *with_log, *top_only, &shown.settled);
            }
        }
        Tracer::Flat { natives, convert } => {
            if let Some(frames) = &shown.parts.frames {
                write_flat(writer, frames, *natives, *convert, &shown.settled, location);
            }
        }
        Tracer::Selectors => {
            if let Some(frames) = &shown.parts.frames {
                write_selectors(writer, frames);
            }
        }
        Tracer::Prestate(options) => {
            if let Some(lookups) = &shown.parts.lookups {
                return write_prestate(writer, reader, &shown.outcome, lookups, options, most);
            }
        }
        Tracer::Parity(families) => {
            writer.begin_object();
            let known = parity(writer, reader, families, shown, location, most);
            writer.end_object();
            return known;
        }
        Tracer::Noop | Tracer::Steps(_) => {
            writer.begin_object();
            writer.end_object();
        }
        Tracer::Mux(parts) => {
            writer.begin_object();
            let mut known = true;
            for (name, part) in parts.iter() {
                writer.key(name.as_slice());
                known &= show(writer, reader, part, shown, location, most);
            }
            writer.end_object();
            return known;
        }
    }
    true
}

fn text_of<R: StateReader>(reader: &R, tracer: &Tracer, mut shown: Shown, location: &Location, most: usize) -> Result<Vec<u8>, Trouble> {
    if shown.parts.full() {
        return Err(Trouble::TooLarge);
    }
    let text = match (tracer, shown.parts.steps.take()) {
        (Tracer::Steps(_), Some(steps)) => steps.finish(&shown.settled),
        _ => {
            let mut writer = Writer::with_capacity(1024);
            if !show(&mut writer, reader, tracer, &mut shown, location, most) {
                return Err(Trouble::Missing);
            }
            writer.into_bytes()
        }
    };
    if text.len() > most { Err(Trouble::TooLarge) } else { Ok(text) }
}

fn coarse(parts: &Parts) -> bool {
    parts.frames.as_ref().is_some_and(|frames| frames.coarse)
}

pub struct Call<'a> {
    pub call: &'a Simulation,
    pub gas_limit: u64,
    pub list: &'a [(Address, Vec<U256>)],
}

impl<'b, N: NativeSet, P: Pulse> Bench<'b, N, P> {
    pub fn new(context: &'b BlockContext, natives: &'b N, pulse: &'b P, most_bytes: usize) -> Bench<'b, N, P> {
        Bench { context, natives, pulse, most_bytes, machine: Machine::new(context.spec), codes: Codes::new() }
    }

    fn run<R: StateReader, const STEPS: bool>(&mut self, reader: &R, unit: &Unit, parts: Parts) -> Result<(Ran, Parts, Settled), Trouble> {
        self.codes.trim(MOST_CODE_BYTES);
        let mut journal = Journal::new(UnitDb::new(reader, &mut self.codes));
        let mut parts = parts;
        if let Some(lookups) = &mut parts.lookups {
            begin(lookups, &mut journal, &unit.sender, unit.tx.to);
            payees(lookups, self.context, &unit.tx);
            authorities(lookups, &unit.tx);
        }
        let mut lens = Lens::<P, STEPS>::new(parts, self.pulse, unit.tx.gas_limit);
        let ran = run_unit(&mut self.machine, &mut journal, self.context, self.natives, &unit.tx, &unit.sender, &mut lens);
        if let Some(lookups) = &mut lens.parts.lookups {
            lookups.natives(&journal, self.natives);
        }
        if lens.late || !self.pulse.beat() {
            return Err(Trouble::Late);
        }
        if lens.parts.full() {
            return Err(Trouble::TooLarge);
        }
        let (writes, codes) = written(&journal);
        if journal.into_db().missing != 0 {
            return Err(Trouble::Missing);
        }
        let (outcome, gas) = ran.map_err(Trouble::Refused)?;
        let settled = Settled {
            gas_limit: unit.tx.gas_limit,
            gas_used: outcome.gas_used,
            amsterdam: self.context.spec.amsterdam,
            block_execution: gas.execution,
            block_state: gas.state,
            refund: lens.refund,
            first_log: 0,
        };
        let ran = Ran { writes, codes, logs: outcome.logs, output: outcome.output, success: outcome.success, gas_used: outcome.gas_used };
        Ok((ran, lens.parts, settled))
    }

    pub fn advance<R: StateReader>(&mut self, reader: &R, unit: &Unit) -> Result<Ran, Trouble> {
        self.codes.trim(MOST_CODE_BYTES);
        let mut journal = Journal::new(UnitDb::new(reader, &mut self.codes));
        let ran = run_unit(&mut self.machine, &mut journal, self.context, self.natives, &unit.tx, &unit.sender, &mut Unwatched);
        let (writes, codes) = written(&journal);
        if journal.into_db().missing != 0 {
            return Err(Trouble::Missing);
        }
        if !self.pulse.beat() {
            return Err(Trouble::Late);
        }
        let (outcome, _) = ran.map_err(Trouble::Refused)?;
        Ok(Ran { writes, codes, logs: outcome.logs, output: outcome.output, success: outcome.success, gas_used: outcome.gas_used })
    }

    fn watch<R: StateReader>(&mut self, reader: &R, unit: &Unit, tracer: &Tracer) -> Result<(Ran, Parts, Settled), Trouble> {
        if !tracer.steps() {
            let first = parts_for(tracer, spares(self.context), self.most_bytes);
            let done = self.run::<R, false>(reader, unit, first)?;
            if !coarse(&done.1) {
                return Ok(done);
            }
        }
        let parts = parts_for(tracer, spares(self.context), self.most_bytes);
        self.run::<R, true>(reader, unit, parts)
    }

    pub fn trace<R: StateReader>(&mut self, reader: &R, unit: &Unit, tracer: &Tracer, first_log: u64, location: &Location) -> Result<(Ran, Vec<u8>), Trouble> {
        let (ran, parts, mut settled) = self.watch(reader, unit, tracer)?;
        settled.first_log = first_log;
        let outcome = Outcome { writes: ran.writes.as_slice(), codes: ran.codes.as_slice() };
        let shown = Shown { parts, settled, logs: ran.logs.as_slice(), outcome };
        let text = text_of(reader, tracer, shown, location, self.most_bytes)?;
        Ok((ran, text))
    }

    pub fn frames<R: StateReader>(&mut self, reader: &R, unit: &Unit, wanted: &Wanted, location: &Location, ends: &mut Vec<usize>) -> Result<(Ran, Vec<u8>), Trouble> {
        let tracer = Tracer::Parity(Families { trace: true, state_diff: false, vm_trace: false });
        let (ran, parts, settled) = self.watch(reader, unit, &tracer)?;
        let mut writer = Writer::new();
        if let Some(frames) = &parts.frames {
            write_frames(&mut writer, frames, wanted, &settled, location, ends);
        }
        if writer.buf.len() > self.most_bytes { Err(Trouble::TooLarge) } else { Ok((ran, writer.into_bytes())) }
    }

    fn simulate<R: StateReader, const STEPS: bool>(&mut self, reader: &R, call: &Call, parts: Parts) -> Result<(Ran, Parts, Settled), Trouble> {
        self.codes.trim(MOST_CODE_BYTES);
        let db = UnitDb::new(reader, &mut self.codes);
        let mut simulator = Simulator::over(self.context.clone(), db, self.natives).without_memo();
        let mut parts = parts;
        if let Some(lookups) = &mut parts.lookups {
            begin(lookups, simulator.journal(), &call.call.from, call.call.to);
            lookups.account(&self.context.block.coinbase);
        }
        let mut lens = Lens::<P, STEPS>::new(parts, self.pulse, call.gas_limit);
        let kept = simulator.run_kept(call.call, call.gas_limit, call.list, &mut lens);
        if let Some(lookups) = &mut lens.parts.lookups {
            lookups.natives(simulator.journal(), self.natives);
        }
        if lens.late || !self.pulse.beat() {
            return Err(Trouble::Late);
        }
        if lens.parts.full() {
            return Err(Trouble::TooLarge);
        }
        if simulator.into_db().missing != 0 {
            return Err(Trouble::Missing);
        }
        let Kept { success, gas, output, logs, writes, codes } = kept.map_err(Trouble::Refused)?;
        let settled = Settled {
            gas_limit: call.gas_limit,
            gas_used: gas.charged,
            amsterdam: self.context.spec.amsterdam,
            block_execution: gas.execution,
            block_state: gas.state,
            refund: lens.refund,
            first_log: 0,
        };
        Ok((Ran { writes, codes, logs, output, success, gas_used: gas.charged }, lens.parts, settled))
    }

    pub fn trace_call<R: StateReader>(&mut self, reader: &R, call: &Call, tracer: &Tracer, location: &Location) -> Result<(Ran, Vec<u8>), Trouble> {
        let mut done = None;
        if !tracer.steps() {
            let parts = parts_for(tracer, spares(self.context), self.most_bytes);
            let first = self.simulate::<R, false>(reader, call, parts)?;
            if !coarse(&first.1) {
                done = Some(first);
            }
        }
        let (ran, parts, settled) = match done {
            Some(done) => done,
            None => {
                let parts = parts_for(tracer, spares(self.context), self.most_bytes);
                self.simulate::<R, true>(reader, call, parts)?
            }
        };
        let outcome = Outcome { writes: ran.writes.as_slice(), codes: ran.codes.as_slice() };
        let shown = Shown { parts, settled, logs: ran.logs.as_slice(), outcome };
        let text = text_of(reader, tracer, shown, location, self.most_bytes)?;
        Ok((ran, text))
    }
}
