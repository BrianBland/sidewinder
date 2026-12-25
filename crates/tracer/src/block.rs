use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

use bal::Bal;
use chainspec::ChainConfig;
use ethereum::open_state;
use ethereum::Codes;
use ethereum::EthBlock;
use ethereum::Rules;
use ethereum::UnitDb;
use evm::Address;
use evm::Journal;
use evm::Machine;
use evm::NativeSet;
use evm::B256;
use executor::block_context;
use executor::l1_info_from_first_transaction;
use executor::open_base_block;
use executor::recover_senders;
use executor::written;
use executor::AccountWrite;
use executor::BlockContext;
use executor::BlockInput;
use executor::TxError;
use sched::StateReader;

use crate::flat::Location;
use crate::flat::Wanted;
use crate::lens::Pulse;
use crate::options::Tracer;
use crate::run::Bench;
use crate::run::Ran;
use crate::run::Trouble;
use crate::run::Unit;
use crate::seen::Seeing;
use crate::seen::Seen;
use crate::versions::Past;
use crate::versions::Versions;

pub enum Chain<'a> {
    Base { config: &'a ChainConfig, input: &'a BlockInput<'a> },
    Ethereum { rules: &'a Rules, block: &'a EthBlock<'a> },
}

pub struct Plan<'a> {
    pub chain: Chain<'a>,
    pub context: BlockContext,
    pub units: Vec<Unit<'a>>,
    pub hash: Option<B256>,
}

#[derive(Default)]
pub struct Ledger {
    pub versions: Versions,
    pub first_logs: Vec<u64>,
    pub done: usize,
    pub seen: Seen,
}

pub trait Readers {
    type Reader: StateReader;
    fn reader(&self) -> Option<Self::Reader>;
}

pub struct Job<'j, F, N, P> {
    pub readers: &'j F,
    pub natives: &'j N,
    pub pulse: &'j P,
    pub most_bytes: usize,
    pub workers: usize,
}

impl<'a> Plan<'a> {
    pub fn new(chain: Chain<'a>, hash: Option<B256>, senders: &[Address]) -> Result<Plan<'a>, Trouble> {
        let (raws, context) = match &chain {
            Chain::Base { config, input } => {
                let info = l1_info_from_first_transaction(input.transactions);
                (input.transactions, block_context(config, input, info).map_err(Trouble::Refused)?)
            }
            Chain::Ethereum { rules, block } => (block.transactions.as_slice(), rules.context(&block.header)),
        };
        let known: Vec<Option<Address>> = if senders.len() == raws.len() { senders.iter().map(|sender| Some(*sender)).collect() } else { recover_senders(raws) };
        let mut units = Vec::with_capacity(raws.len());
        for (at, raw) in raws.iter().enumerate() {
            let tx = types::decode(raw).map_err(|_| Trouble::Refused(TxError::Malformed))?;
            let sender = known[at].ok_or(Trouble::Refused(TxError::InvalidSignature))?;
            units.push(Unit { tx, sender, hash: keccak::keccak256(raw) });
        }
        Ok(Plan { chain, context, units, hash })
    }

    pub fn location(&self, at: usize) -> Location {
        Location { block: self.hash.map(|hash| (hash, self.context.block.number)), transaction: Some((self.units[at].hash, at as u64)) }
    }

    fn open<R: StateReader, N: NativeSet>(&self, reader: &R, natives: &N) -> Result<(Vec<AccountWrite>, Vec<(B256, Vec<u8>)>), Trouble> {
        match &self.chain {
            Chain::Base { config, input } => {
                let mut codes = Codes::new();
                let mut journal = Journal::new(UnitDb::new(reader, &mut codes));
                let mut machine = Machine::new(self.context.spec);
                open_base_block(&mut machine, &mut journal, &self.context, natives, config, input);
                let done = written(&journal);
                if journal.into_db().missing != 0 { Err(Trouble::Missing) } else { Ok(done) }
            }
            Chain::Ethereum { rules, block } => open_state(rules, reader, natives, block).map_err(|_| Trouble::Missing),
        }
    }
}

impl Ledger {
    pub fn of_list(list: &Bal, first_logs: Vec<u64>, units: usize) -> Ledger {
        Ledger { versions: Versions::of_list(list), first_logs, done: units, seen: Seen::default() }
    }

    pub fn first_log(&self, at: usize) -> u64 {
        if at < self.first_logs.len() { self.first_logs[at] } else { 0 }
    }

    pub fn size(&self) -> usize {
        self.versions.size() + self.seen.size() + self.first_logs.len() * 8
    }

    pub fn covers(&self, before: usize) -> bool {
        self.done >= before
    }
}

fn run_through<F, N, P, W>(plan: &Plan, job: &Job<F, N, P>, until: usize, mut work: W) -> Result<Ledger, Trouble>
where
    F: Readers,
    N: NativeSet,
    P: Pulse,
    W: FnMut(&mut Bench<N, P>, &Past<Seeing<F::Reader>>, usize, u64) -> Result<Ran, Trouble>,
{
    let nothing = Seen::default();
    let base = Seeing::keeping(&nothing, job.readers.reader().ok_or(Trouble::Missing)?);
    let mut ledger = Ledger::default();
    let (writes, codes) = plan.open(&base, job.natives)?;
    ledger.versions.record(0, writes.as_slice(), codes.as_slice());
    let mut bench = Bench::new(&plan.context, job.natives, job.pulse, job.most_bytes);
    let mut logs = 0u64;
    ledger.first_logs.push(logs);
    for at in 0..until {
        let past = ledger.versions.at(at as u32 + 1, &base);
        let ran = work(&mut bench, &past, at, logs)?;
        ledger.versions.record(at as u32 + 1, ran.writes.as_slice(), ran.codes.as_slice());
        logs += ran.logs.len() as u64;
        ledger.first_logs.push(logs);
        ledger.done = at + 1;
    }
    ledger.seen = base.into_fresh();
    Ok(ledger)
}

pub fn build<F, N, P>(plan: &Plan, job: &Job<F, N, P>, until: usize) -> Result<Ledger, Trouble>
where
    F: Readers,
    N: NativeSet,
    P: Pulse,
{
    run_through(plan, job, until, |bench, past, at, _| bench.advance(past, &plan.units[at]))
}

pub fn trace_one<F, N, P>(plan: &Plan, job: &Job<F, N, P>, ledger: &Ledger, at: usize, tracer: &Tracer, location: &Location) -> Result<Vec<u8>, Trouble>
where
    F: Readers,
    N: NativeSet,
    P: Pulse,
{
    let base = Seeing::through(&ledger.seen, job.readers.reader().ok_or(Trouble::Missing)?);
    let past = ledger.versions.at(at as u32 + 1, &base);
    let mut bench = Bench::new(&plan.context, job.natives, job.pulse, job.most_bytes);
    let (_, text) = bench.trace(&past, &plan.units[at], tracer, ledger.first_log(at), location)?;
    Ok(text)
}

#[derive(Default)]
pub struct Piece {
    pub text: Vec<u8>,
    pub ends: Vec<usize>,
}

struct Shared {
    next: AtomicUsize,
    size: AtomicUsize,
    stopped: AtomicBool,
}

fn each<F, N, P, W>(plan: &Plan, job: &Job<F, N, P>, ledger: &Ledger, work: &W) -> Result<Vec<Piece>, Trouble>
where
    F: Readers + Sync,
    N: NativeSet + Sync,
    P: Pulse + Sync,
    W: Fn(&mut Bench<N, P>, &Past<Seeing<F::Reader>>, usize) -> Result<Piece, Trouble> + Sync,
{
    let count = plan.units.len();
    let shared = Shared { next: AtomicUsize::new(0), size: AtomicUsize::new(0), stopped: AtomicBool::new(false) };
    let labour = || -> Result<Vec<(usize, Piece)>, Trouble> {
        let mut done = Vec::new();
        let base = Seeing::through(&ledger.seen, job.readers.reader().ok_or(Trouble::Missing)?);
        let mut bench = Bench::new(&plan.context, job.natives, job.pulse, job.most_bytes);
        while !shared.stopped.load(Ordering::Relaxed) {
            let at = shared.next.fetch_add(1, Ordering::Relaxed);
            if at >= count {
                break;
            }
            let past = ledger.versions.at(at as u32 + 1, &base);
            let piece = match work(&mut bench, &past, at) {
                Ok(piece) => piece,
                Err(trouble) => {
                    shared.stopped.store(true, Ordering::Relaxed);
                    return Err(trouble);
                }
            };
            if shared.size.fetch_add(piece.text.len(), Ordering::Relaxed) + piece.text.len() > job.most_bytes {
                shared.stopped.store(true, Ordering::Relaxed);
                return Err(Trouble::TooLarge);
            }
            done.push((at, piece));
        }
        Ok(done)
    };
    let helpers = job.workers.min(count).saturating_sub(1);
    let mut parts = Vec::with_capacity(helpers + 1);
    std::thread::scope(|scope| {
        let mut running = Vec::with_capacity(helpers);
        for _ in 0..helpers {
            running.push(scope.spawn(&labour));
        }
        parts.push(labour());
        for one in running {
            parts.push(one.join().unwrap_or(Err(Trouble::Missing)));
        }
    });
    let mut pieces: Vec<Piece> = Vec::new();
    pieces.resize_with(count, Piece::default);
    for part in parts {
        for (at, piece) in part? {
            pieces[at] = piece;
        }
    }
    Ok(pieces)
}

fn gather<F, N, P, W>(plan: &Plan, job: &Job<F, N, P>, held: Option<&Ledger>, quick: bool, work: &W) -> Result<(Vec<Piece>, Option<Ledger>), Trouble>
where
    F: Readers + Sync,
    N: NativeSet + Sync,
    P: Pulse + Sync,
    W: Fn(&mut Bench<N, P>, &Past<Seeing<F::Reader>>, usize, u64) -> Result<(Ran, Piece), Trouble> + Sync,
{
    let count = plan.units.len();
    if held.is_none() && quick {
        let mut pieces: Vec<Piece> = Vec::with_capacity(count);
        let mut size = 0;
        let ledger = run_through(plan, job, count, |bench, past, at, logs| {
            let (ran, piece) = work(bench, past, at, logs)?;
            size += piece.text.len();
            pieces.push(piece);
            if size > job.most_bytes { Err(Trouble::TooLarge) } else { Ok(ran) }
        })?;
        return Ok((pieces, Some(ledger)));
    }
    let built = match held {
        Some(_) => None,
        None => Some(build(plan, job, count.saturating_sub(1))?),
    };
    let ledger = match (held, &built) {
        (Some(ledger), _) | (None, Some(ledger)) => ledger,
        (None, None) => return Err(Trouble::Missing),
    };
    let pieces = each(plan, job, ledger, &|bench: &mut Bench<N, P>, past: &Past<Seeing<F::Reader>>, at: usize| {
        work(bench, past, at, ledger.first_log(at)).map(|(_, piece)| piece)
    })?;
    Ok((pieces, built))
}

pub fn trace_all<F, N, P>(plan: &Plan, job: &Job<F, N, P>, held: Option<&Ledger>, tracer: &Tracer) -> Result<(Vec<Piece>, Option<Ledger>), Trouble>
where
    F: Readers + Sync,
    N: NativeSet + Sync,
    P: Pulse + Sync,
{
    let replays = matches!(tracer, Tracer::Parity(_));
    gather(plan, job, held, !tracer.steps(), &|bench: &mut Bench<N, P>, past: &Past<Seeing<F::Reader>>, at: usize, logs: u64| {
        let mut location = plan.location(at);
        if replays {
            location.block = None;
        }
        bench.trace(past, &plan.units[at], tracer, logs, &location).map(|(ran, text)| (ran, Piece { text, ends: Vec::new() }))
    })
}

pub fn frames_of_all<F, N, P>(plan: &Plan, job: &Job<F, N, P>, held: Option<&Ledger>, from: &[Address], to: &[Address], both: bool) -> Result<(Vec<Piece>, Option<Ledger>), Trouble>
where
    F: Readers + Sync,
    N: NativeSet + Sync,
    P: Pulse + Sync,
{
    gather(plan, job, held, true, &|bench: &mut Bench<N, P>, past: &Past<Seeing<F::Reader>>, at: usize, _: u64| {
        let wanted = Wanted { from, to, both, ..Wanted::all() };
        let mut ends = Vec::new();
        bench.frames(past, &plan.units[at], &wanted, &plan.location(at), &mut ends).map(|(ran, text)| (ran, Piece { text, ends }))
    })
}

pub fn frames_of_one<F, N, P>(plan: &Plan, job: &Job<F, N, P>, ledger: &Ledger, at: usize, path: Option<&[u64]>) -> Result<Vec<u8>, Trouble>
where
    F: Readers,
    N: NativeSet,
    P: Pulse,
{
    let base = Seeing::through(&ledger.seen, job.readers.reader().ok_or(Trouble::Missing)?);
    let past = ledger.versions.at(at as u32 + 1, &base);
    let mut bench = Bench::new(&plan.context, job.natives, job.pulse, job.most_bytes);
    let wanted = Wanted { path, ..Wanted::all() };
    bench.frames(&past, &plan.units[at], &wanted, &plan.location(at), &mut Vec::new()).map(|(_, text)| text)
}
