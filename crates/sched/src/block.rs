use chainspec::ChainConfig;
use evm::Address;
use evm::Bytecode;
use evm::Database;
use evm::Machine;
use evm::NativeSet;
use evm::B256;
use evm::KECCAK_EMPTY;
use executor::AccountWrite;
use executor::BlockContext;
use executor::BlockError;
use executor::BlockExecutor;
use executor::BlockInput;
use executor::BlockOutput;
use executor::Changes;
use executor::Senders;
use executor::Speculation;
use executor::TxError;
use l1fee::L1BlockInfo;

use keyed::HashMap;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use crate::crew::Crew;
use crate::engine::speculate_served;
use crate::engine::Direct;
use crate::engine::Report;
use crate::engine::Serve;
use crate::engine::Settler;
use crate::engine::Unserved;
use crate::memory::Location;
use crate::park::Glance;
use crate::park::Key;
use crate::park::Parked;
use crate::park::Server;
use crate::park::Source;
use crate::park::Value;
use crate::shared::Memory;
use crate::shared::View;
use crate::state::publish_codes;
use crate::state::Lane;
use crate::state::Lanes;
use crate::state::ReaderDb;
use crate::state::StateReader;

pub trait Frame {
    fn open<'n, D: Database, N: NativeSet>(&mut self, db: D, natives: &'n N) -> Result<BlockExecutor<'n, D, N>, TxError>;

    fn close<D: Database, N: NativeSet>(&mut self, _executor: &mut BlockExecutor<'_, D, N>) -> Result<(), TxError> {
        Ok(())
    }

    fn missed(&mut self, _missing: u32) {}
}

struct BaseFrame<'f> {
    config: &'f ChainConfig,
    block: &'f BlockInput<'f>,
}

impl Frame for BaseFrame<'_> {
    fn open<'n, D: Database, N: NativeSet>(&mut self, db: D, natives: &'n N) -> Result<BlockExecutor<'n, D, N>, TxError> {
        BlockExecutor::new(self.config, db, natives, self.block, l1_info_of(self.block.transactions))
    }
}

const LEAD_GAS: u64 = 3_000_000;
const TRANSFER_GAS: u64 = 21_000;
const SCOUT_WINDOW: usize = 128;
const SCOUT_PAUSE: usize = 896;

fn is_transfer(raw: &[u8]) -> bool {
    types::gas_limit_of(raw).is_some_and(|gas| gas <= TRANSFER_GAS)
}

fn recipient(raw: &[u8]) -> Option<Address> {
    match types::transfer_of(raw) {
        Some(transfer) => Some(transfer.to),
        None => types::decode(raw).ok()?.to,
    }
}

fn busy_end(block: &BlockInput) -> usize {
    match block.senders {
        Senders::Unknown => block.transactions.len(),
        Senders::Arriving(roll) => roll.busy_end(),
        Senders::Known(_) => block.transactions.iter().rposition(|raw| !is_transfer(raw)).map_or(0, |last| last + 1),
    }
}

fn scout<C: StateReader>(serial: &C, block: &BlockInput, from: usize, to: usize) -> bool {
    let mut away = false;
    for index in from..to {
        if let Some(sender) = block.senders.get(index) {
            away |= serial.hint(&sender);
        }
        let known = block.senders.prepared(index).and_then(|prepared| prepared.transfer);
        if let Some(to) = known.map_or_else(|| recipient(block.transactions[index]), |transfer| Some(transfer.to)) {
            away |= serial.hint(&to);
        }
    }
    away
}

fn l1_info_of(transactions: &[&[u8]]) -> Option<L1BlockInfo> {
    if transactions.len() == 0 {
        return None;
    }
    let first = match types::decode(transactions[0]) {
        Ok(first) => first,
        Err(_) => return None,
    };
    if !first.is_deposit() {
        return None;
    }
    match l1fee::parse_l1_info(first.input()) {
        Ok(info) => Some(info),
        Err(_) => None,
    }
}

pub fn serial_prefix(transactions: &[&[u8]]) -> usize {
    let mut count: usize = 0;
    while count < transactions.len() {
        let raw = transactions[count];
        if raw.len() == 0 || raw[0] != types::DEPOSIT_TX_TYPE {
            break;
        }
        count += 1;
    }
    count
}

pub fn execute_block<S: StateReader + Sync, N: NativeSet, L: Lanes + Sync>(
    config: &ChainConfig,
    base: &S,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
) -> Result<(BlockOutput, Report), BlockError> {
    execute_framed(&mut BaseFrame { config, block }, base, natives, lanes, block, workers)
}

pub fn execute_framed<F: Frame, S: StateReader + Sync, N: NativeSet, L: Lanes + Sync>(
    frame: &mut F,
    base: &S,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
) -> Result<(BlockOutput, Report), BlockError> {
    run(frame, base, natives, block, 0, |context, overlay, codes, rest, senders, _, _| {
        let (speculations, report) =
            speculate_served::<S, L, Unserved>(context, base, lanes, overlay, codes, rest, senders, Vec::new(), 0, workers, None, None);
        (speculations, report, 0)
    })
}

pub fn execute_block_served<S: Source, N: NativeSet, L: Lanes + Sync>(
    config: &ChainConfig,
    parked: &Parked,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockOutput, Report), BlockError> {
    execute_framed_served(&mut BaseFrame { config, block }, parked, source, natives, lanes, block, workers, probe_rounds)
}

pub fn execute_framed_served<F: Frame, S: Source, N: NativeSet, L: Lanes + Sync>(
    frame: &mut F,
    parked: &Parked,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockOutput, Report), BlockError> {
    let busy = busy_end(block);
    parked.expect(source, &block.transactions[..busy], block.senders);
    let settled = parked.settled(source);
    let mut server = Server { parked, source };
    run(frame, &settled, natives, block, probe_rounds, |context, overlay, codes, rest, senders, probing, settler| {
        server.probe(probing);
        server.report(overlay);
        let mut front = Front::over(settler, parked, source, lanes, context, rest, senders);
        let (speculations, report) =
            speculate_served(context, parked, lanes, overlay, codes, rest, senders, Vec::new(), 0, workers, Some(&mut server), if probing { None } else { Some(&mut front) });
        publish_codes(&front.glance, &front.codes);
        let missed = server.missed();
        if !probing || missed == 0 {
            server.probe(false);
        }
        (speculations, report, missed)
    })
}

struct Front<'e, S: Source, L: Lanes> {
    executor: &'e mut dyn Settler,
    glance: Glance<'e, S>,
    lane: L::Lane,
    machine: Machine,
    codes: HashMap<B256, Rc<Bytecode>>,
    context: &'e BlockContext,
    transactions: &'e [&'e [u8]],
    senders: Option<&'e [Address]>,
    scouted: usize,
}

#[derive(Clone, Copy)]
enum Lookup {
    Held,
    Asked,
    Lost,
}

impl<'e, S: Source, L: Lanes> Front<'e, S, L> {
    fn over(
        executor: &'e mut dyn Settler,
        parked: &'e Parked,
        source: &'e RefCell<S>,
        lanes: &L,
        context: &'e BlockContext,
        transactions: &'e [&'e [u8]],
        senders: Option<&'e [Address]>,
    ) -> Front<'e, S, L> {
        Front {
            executor,
            glance: parked.glance(source),
            lane: lanes.open(),
            machine: Machine::new(context.spec),
            codes: HashMap::default(),
            context,
            transactions,
            senders,
            scouted: 0,
        }
    }

    fn lookup(&self, address: &Address) -> Lookup {
        let info = match self.glance.get(Key::Account(*address)) {
            Some(Value::Account(Some(Some(info)))) => info,
            Some(Value::Account(Some(None))) => return Lookup::Held,
            Some(_) => return Lookup::Lost,
            None => return Lookup::Asked,
        };
        if info.code_hash == KECCAK_EMPTY || info.code_hash == [0u8; 32] {
            return Lookup::Held;
        }
        match self.glance.get(Key::Code(info.code_hash)) {
            Some(Value::Code(Some(_))) => Lookup::Held,
            Some(_) => Lookup::Lost,
            None => Lookup::Asked,
        }
    }

    fn scout(&mut self, tx: u32) {
        let end = self.transactions.len().min(tx as usize + SCOUT_WINDOW);
        self.scouted = self.scouted.max(tx as usize + 1);
        while self.scouted < end {
            let index = self.scouted;
            self.scouted += 1;
            if !self.keeps(index) {
                continue;
            }
            if let Some(senders) = self.senders {
                let _ = self.glance.account(&senders[index]);
            }
            if let Some(to) = recipient(self.transactions[index]) {
                let _ = self.glance.account(&to);
            }
        }
    }
}

impl<S: Source, L: Lanes> Settler for Front<'_, S, L> {
    fn gas(&self) -> u64 {
        self.executor.gas()
    }

    fn holds(&mut self, speculation: &Speculation) -> bool {
        self.executor.holds(speculation)
    }

    fn holds_same_base(&mut self, speculation: &Speculation) -> bool {
        self.executor.holds_same_base(speculation)
    }

    fn apply(&mut self, speculation: Speculation) {
        self.executor.apply(speculation);
    }

    fn apply_same_base(&mut self, speculation: Speculation) {
        self.executor.apply_same_base(speculation);
    }

    fn keeps(&self, tx: usize) -> bool {
        is_transfer(self.transactions[tx])
    }

    fn direct(&mut self, tx: u32, sender: &Address, memory: Option<&Memory>) -> Direct {
        let raw = self.transactions[tx as usize];
        let Some(to) = recipient(raw) else {
            return Direct::Refused;
        };
        match (self.lookup(sender), self.lookup(&to)) {
            (Lookup::Held, Lookup::Held) => {}
            (Lookup::Lost, _) | (_, Lookup::Lost) => return Direct::Refused,
            _ => {
                self.scout(tx);
                return Direct::Away;
            }
        }
        let changes = match self.executor.carry_out(raw, Some(sender), memory.is_some()) {
            Some(changes) => changes,
            None => return Direct::Refused,
        };
        if let Some(memory) = memory {
            let mut locations: Vec<Location> = Vec::new();
            memory.record(tx + 1, 0, changes.writes.as_slice(), &[], changes.credits.as_slice(), &[], &mut locations);
        }
        self.glance.report(&changes);
        Direct::Done
    }

    fn perform(&mut self, tx: u32, sender: Option<&Address>) -> Option<Changes> {
        let changes = self.executor.carry_out(self.transactions[tx as usize], sender, true)?;
        self.glance.report(&changes);
        Some(changes)
    }

    fn leads(&mut self, tx: u32) -> bool {
        types::gas_limit_of(self.transactions[tx as usize]).is_some_and(|gas| gas <= LEAD_GAS)
    }

    fn rests(&self) -> bool {
        true
    }

    fn run(&mut self, memory: &Memory, tx: u32, sender: Option<&Address>) -> Option<Speculation> {
        let raw = self.transactions[tx as usize];
        self.lane.begin();
        let mut view = View::new(memory, &self.glance);
        view.swap_codes(&mut self.codes);
        view.begin(tx + 1);
        let (speculation, mut view) = executor::speculate(&mut self.machine, self.context, &self.lane, view, raw, sender);
        view.swap_codes(&mut self.codes);
        let whole = view.missing == 0 && !self.lane.tainted() && view.blocker(&speculation.reads).is_none();
        if whole {
            self.glance.wrote(&speculation);
        }
        whole.then_some(speculation)
    }
}

pub fn execute_block_crewed<S: Source, N: NativeSet, L: Lanes + Clone + Send + Sync + 'static>(
    config: &ChainConfig,
    crew: &Crew<Parked, L>,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockOutput, Report), BlockError> {
    execute_framed_crewed(&mut BaseFrame { config, block }, crew, source, natives, lanes, block, workers, probe_rounds)
}

pub fn execute_framed_crewed<F: Frame, S: Source, N: NativeSet, L: Lanes + Clone + Send + Sync + 'static>(
    frame: &mut F,
    crew: &Crew<Parked, L>,
    source: &RefCell<S>,
    natives: &N,
    lanes: &L,
    block: &BlockInput,
    workers: usize,
    probe_rounds: u32,
) -> Result<(BlockOutput, Report), BlockError> {
    let parked = crew.base();
    let busy = busy_end(block);
    parked.expect(source, &block.transactions[..busy], block.senders);
    let settled = parked.settled(source);
    let mut server = Server { parked, source };
    let mut bodies: Option<Arc<Vec<Vec<u8>>>> = None;
    run(frame, &settled, natives, block, probe_rounds, |context, overlay, codes, rest, senders, probing, settler| {
        if bodies.is_none() {
            bodies = Some(Arc::new(rest.iter().map(|body| body.to_vec()).collect()));
        }
        let shared_bodies = match &bodies {
            Some(shared_bodies) => shared_bodies.clone(),
            None => Arc::new(Vec::new()),
        };
        server.probe(probing);
        server.report(overlay);
        let mut front = Front::over(settler, parked, source, lanes, context, rest, senders);
        let (speculations, report) =
            crew.speculate(context, lanes.clone(), overlay, codes, &shared_bodies, senders, Vec::new(), 0, workers, &mut server, if probing { None } else { Some(&mut front) });
        publish_codes(&front.glance, &front.codes);
        let missed = server.missed();
        if !probing || missed == 0 {
            server.probe(false);
        }
        (speculations, report, missed)
    })
}

fn run<R: Frame, C: StateReader, N: NativeSet, F>(
    frame: &mut R,
    serial: &C,
    natives: &N,
    block: &BlockInput,
    probe_rounds: u32,
    mut step: F,
) -> Result<(BlockOutput, Report), BlockError>
where
    F: FnMut(&BlockContext, &[AccountWrite], &[(B256, Vec<u8>)], &[&[u8]], Option<&[Address]>, bool, &mut dyn Settler) -> (Vec<Option<Speculation>>, Report, u64),
{
    let began = sys::time::monotonic_nanos();
    let db = ReaderDb::new(serial);
    let mut executor = match frame.open(db, natives) {
        Ok(executor) => executor,
        Err(error) => return Err(BlockError { transaction_index: 0, error }),
    };
    let total = block.transactions.len();
    let prefix = serial_prefix(block.transactions);
    let mut index: usize = 0;
    while index < prefix {
        match executor.execute(block.transactions[index], block.senders.get(index).as_ref()) {
            Ok(()) => {}
            Err(error) => {
                frame.missed(executor.base().missing);
                return Err(BlockError { transaction_index: index, error });
            }
        }
        index += 1;
    }
    let mut rest: Vec<&[u8]> = Vec::with_capacity(total - prefix);
    index = prefix;
    while index < total {
        rest.push(block.transactions[index]);
        index += 1;
    }
    let busy = busy_end(block).max(prefix) - prefix;
    let busy_senders: Option<Vec<Address>> = (prefix..prefix + busy).map(|index| block.senders.get(index)).collect();
    let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
    let overlay = executor.overlay(&mut codes);
    let context = executor.context().clone();
    let mut round: u32 = 0;
    let prepared = sys::time::monotonic_nanos();
    let (speculations, mut report) = loop {
        let probing = round < probe_rounds;
        let (speculations, mut report, missed) = step(
            &context,
            overlay.as_slice(),
            codes.as_slice(),
            &rest[..busy],
            busy_senders.as_deref(),
            probing,
            &mut executor,
        );
        if !probing || missed == 0 {
            report.probes = round;
            break (speculations, report);
        }
        round += 1;
    };
    let speculated = sys::time::monotonic_nanos();
    let mut position = report.settled as usize;
    let mut pending = speculations.into_iter().skip(position);
    let mut scouted = busy;
    while position < rest.len() {
        if position >= busy && position + SCOUT_WINDOW > scouted && scouted < rest.len() {
            let end = rest.len().min(scouted + if scouted == busy { 2 * SCOUT_WINDOW } else { SCOUT_WINDOW });
            let away = scout(serial, block, prefix + scouted, prefix + end);
            scouted = if away { end } else { end + SCOUT_PAUSE };
        }
        let speculation = match pending.next() {
            Some(speculation) => speculation,
            None => None,
        };
        let mut sender = block.senders.get(prefix + position);
        let committed = match speculation {
            Some(speculation) => {
                match speculation.sender {
                    Some(recovered) => {
                        sender = Some(recovered);
                    }
                    None => {}
                }
                executor.commit(speculation)
            }
            None => false,
        };
        if !committed {
            if position < busy {
                report.fallbacks += 1;
            } else {
                report.led += 1;
            }
            match executor.execute_prepared(rest[position], sender.as_ref(), block.senders.prepared(prefix + position)) {
                Ok(()) => {}
                Err(error) => {
                    frame.missed(executor.base().missing);
                    return Err(BlockError { transaction_index: prefix + position, error });
                }
            }
        }
        position += 1;
    }
    let committed = sys::time::monotonic_nanos();
    if let Err(error) = frame.close(&mut executor) {
        frame.missed(executor.base().missing);
        return Err(BlockError { transaction_index: total, error });
    }
    let (output, db) = executor.finish();
    frame.missed(db.missing);
    db.publish();
    report.phase_nanos = [prepared - began, speculated - prepared, committed - speculated, sys::time::monotonic_nanos() - committed];
    Ok((output, report))
}
