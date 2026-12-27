use super::*;
use evm::{AccountDiff, StateDiff};
use executor::PendingReceipts;
use std::cell::{Cell, OnceCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::Scope;

const SEALERS: usize = 3;
const SOUND: u8 = 1;
const FLAWED: u8 = 2;

#[derive(Default)]
struct Account {
    info: Option<AccountInfo>,
    wiped: bool,
    slots: HashMap<[u64; 4], U256>,
}

#[derive(Default)]
pub struct Writes {
    accounts: HashMap<Address, Account>,
    hashes: HashMap<u64, B256>,
    code: HashMap<B256, Arc<Vec<u8>>>,
    pub below: Option<Arc<Writes>>,
}

pub struct Written {
    number: u64,
    hash: B256,
    accounts: Vec<AccountDiff>,
    destroyed: Vec<Address>,
    code: Vec<(B256, Arc<Vec<u8>>)>,
}

impl Written {
    pub fn new(number: u64, hash: B256, diff: StateDiff) -> Written {
        let code = diff.code.iter().map(|(hash, code)| (*hash, Arc::new(code.bytes().to_vec()))).collect();
        Written { number, hash, accounts: diff.accounts, destroyed: diff.destroyed, code }
    }

    pub fn weight(&self) -> usize {
        self.accounts.iter().map(|account| 1 + account.storage.len()).sum()
    }
}

impl Writes {
    pub fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        match self.accounts.get(address) {
            Some(account) => Some(account.info),
            None => self.below.as_ref()?.account(address),
        }
    }

    pub fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        if let Some(account) = self.accounts.get(address) {
            match account.slots.get(&slot.0) {
                Some(value) => return Some(*value),
                None if account.wiped => return Some(U256::ZERO),
                None => {}
            }
        }
        self.below.as_ref()?.storage(address, slot)
    }

    pub fn hash(&self, number: u64) -> Option<B256> {
        match self.hashes.get(&number) {
            Some(hash) => Some(*hash),
            None => self.below.as_ref()?.hash(number),
        }
    }

    pub fn code(&self, hash: &B256) -> Option<Vec<u8>> {
        match self.code.get(hash) {
            Some(code) => Some(code.to_vec()),
            None => self.below.as_ref()?.code(hash),
        }
    }

    pub fn put(&mut self, block: &Written) {
        self.hashes.insert(block.number, block.hash);
        self.code.extend(block.code.iter().map(|(hash, code)| (*hash, Arc::clone(code))));
        for address in &block.destroyed {
            self.accounts.insert(*address, Account { wiped: true, ..Account::default() });
        }
        for change in &block.accounts {
            let account = self.accounts.entry(change.address).or_default();
            account.info = Some(change.info);
            if change.storage_wiped {
                account.wiped = true;
                account.slots.clear();
            }
            account.slots.extend(change.storage.iter().map(|(key, value)| (key.0, *value)));
        }
    }

    pub fn diff(&self) -> StateDiff {
        let code = self.code.iter().map(|(hash, code)| (*hash, Rc::new(evm::Bytecode::new(code)))).collect();
        let mut diff = StateDiff { accounts: Vec::with_capacity(self.accounts.len()), destroyed: Vec::new(), code };
        for (address, account) in &self.accounts {
            match account.info {
                None => diff.destroyed.push(*address),
                Some(info) => diff.accounts.push(AccountDiff {
                    address: *address,
                    info,
                    storage_wiped: account.wiped,
                    storage: account.slots.iter().map(|(key, value)| (U256(*key), *value)).collect(),
                }),
            }
        }
        diff
    }
}

pub enum Diff<'a> {
    Ready(&'a StateDiff),
    Later(&'a Writes, OnceCell<StateDiff>),
}

impl Diff<'_> {
    pub fn get(&self) -> &StateDiff {
        match self {
            Diff::Ready(diff) => diff,
            Diff::Later(writes, diff) => diff.get_or_init(|| writes.diff()),
        }
    }
}

enum Note {
    Open(Option<Arc<Writes>>),
    Block(Written),
    Turn(Option<Sender<Writes>>),
}

fn keep_layer(notes: Receiver<Note>, fronts: Sender<Arc<Writes>>) {
    let mut below: Option<Arc<Writes>> = None;
    let mut back = Writes::default();
    let mut front = Arc::new(Writes::default());
    let mut lag: Vec<Written> = Vec::new();
    for note in notes {
        match note {
            Note::Open(under) => {
                below = under;
                back = Writes::default();
                front = Arc::new(Writes::default());
                lag.clear();
            }
            Note::Block(block) => {
                back.put(&block);
                lag.push(block);
            }
            Note::Turn(whole) => {
                back.below = below.clone();
                let fresh = Arc::new(std::mem::take(&mut back));
                let old = std::mem::replace(&mut front, if whole.is_some() { Arc::new(Writes::default()) } else { Arc::clone(&fresh) });
                if fronts.send(fresh).is_err() {
                    return;
                }
                back = Arc::try_unwrap(old).ok().or_stop("stride lens still in use");
                for block in lag.drain(..) {
                    back.put(&block);
                }
                if let Some(whole) = whole {
                    below = None;
                    back.below = None;
                    let _ = whole.send(std::mem::take(&mut back));
                }
            }
        }
    }
}

pub struct Input<'a> {
    pub header: ExecHeader,
    pub hash: B256,
    pub raw: &'a [u8],
    pub body: &'a [u8],
}

struct Draft<'a> {
    at: usize,
    transactions: Vec<Vec<&'a [u8]>>,
    senders: Vec<Option<Vec<Address>>>,
}

pub struct Group<'a> {
    pub at: usize,
    pub transactions: Vec<Vec<&'a [u8]>>,
    pub senders: Vec<Vec<Address>>,
    pub natives: Vec<Natives>,
    pub plan: sched::Plan<Natives>,
}

pub fn refused(error: sched::StrideError, inputs: &[Input]) -> Stop {
    match error {
        sched::StrideError::Shape => Stop::Block(String::from("stride context")),
        sched::StrideError::Block { index, .. } => Stop::Block(format!("execution at {}", inputs[index].header.number)),
    }
}

pub fn blocks_of<'b>(inputs: &[Input], transactions: &'b [Vec<&'b [u8]>], senders: &'b [Vec<Address>]) -> Vec<executor::BlockInput<'b>> {
    inputs.iter().zip(transactions).zip(senders).map(|((input, transactions), senders)| node::block_input(&input.header, transactions, Senders::Known(senders))).collect()
}

fn plan<'a>(chain: &chainspec::ChainConfig, parked: Option<&sched::Parked>, inputs: &[Input<'a>], draft: Draft<'a>) -> Result<Group<'a>, Stop> {
    let Draft { at, transactions, senders: known } = draft;
    let inputs = &inputs[at..at + transactions.len()];
    let mut senders = Vec::with_capacity(known.len());
    for ((input, transactions), known) in inputs.iter().zip(&transactions).zip(known) {
        senders.push(match known {
            Some(known) if known.len() == transactions.len() => known,
            _ => executor::recover_senders(transactions).into_iter().collect::<Option<Vec<_>>>().ok_or_else(|| Stop::Block(format!("sender recovery at {}", input.header.number)))?,
        });
    }
    let natives: Vec<Natives> = inputs.iter().map(|input| natives_for(chain, input.header.timestamp)).collect();
    let blocks = blocks_of(inputs, &transactions, &senders);
    let mut plan = sched::Plan::new(chain, &blocks, &natives).map_err(|error| refused(error, inputs))?;
    if let Some(parked) = parked {
        plan.foresee(parked, &blocks);
    }
    Ok(Group { at, transactions, senders, natives, plan })
}

enum Task {
    Seal { index: usize, receipts: PendingReceipts },
    Waste(Box<dyn Send>),
}

pub struct Bench {
    verdicts: Vec<AtomicU8>,
    tasks: Mutex<Receiver<Task>>,
}

pub struct Tasks(Sender<Task>);

struct Doubt<'a>(&'a AtomicU8);

impl Drop for Doubt<'_> {
    fn drop(&mut self) {
        let _ = self.0.compare_exchange(0, FLAWED, Ordering::Release, Ordering::Relaxed);
    }
}

impl Bench {
    pub fn new(count: usize) -> (Bench, Tasks) {
        let (tasks, waiting) = std::sync::mpsc::channel();
        (Bench { verdicts: (0..count).map(|_| AtomicU8::new(0)).collect(), tasks: Mutex::new(waiting) }, Tasks(tasks))
    }

    fn work(&self, inputs: &[Input], task: Task) {
        match task {
            Task::Seal { index, receipts } => {
                let _doubt = Doubt(&self.verdicts[index]);
                let output = receipts.finish(StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() });
                self.judge(index, node::proves(&inputs[index].header, &output));
            }
            Task::Waste(waste) => drop(waste),
        }
    }

    fn judge(&self, index: usize, sound: bool) {
        self.verdicts[index].store(if sound { SOUND } else { FLAWED }, Ordering::Release);
    }

    fn serve(&self, inputs: &[Input]) {
        loop {
            let next = match self.tasks.lock() {
                Ok(tasks) => tasks.recv().ok(),
                Err(_) => None,
            };
            let Some(task) = next else { return };
            self.work(inputs, task);
        }
    }

    fn help(&self, inputs: &[Input]) {
        let next = match self.tasks.try_lock() {
            Ok(tasks) => tasks.try_recv().ok(),
            Err(_) => None,
        };
        match next {
            Some(task) => self.work(inputs, task),
            None => std::hint::spin_loop(),
        }
    }
}

pub type Prepare<'a> = dyn FnMut(&mut CoilRun, usize, u64, &B256) -> Option<Vec<Address>> + 'a;

pub struct Aides<'a> {
    inputs: &'a [Input<'a>],
    bench: &'a Bench,
    tasks: Sender<Task>,
    notes: Sender<Note>,
    fronts: Receiver<Arc<Writes>>,
    drafts: Sender<Draft<'a>>,
    groups: Receiver<Result<Group<'a>, Stop>>,
    drafted: Cell<Option<(usize, usize)>>,
    handed: Cell<usize>,
}

fn aide<'scope>(scope: &'scope Scope<'scope, '_>, name: &str, work: impl FnOnce() + Send + 'scope) {
    std::thread::Builder::new().name(name.to_string()).spawn_scoped(scope, work).or_stop("a thread beside the stride");
}

impl<'a> Aides<'a> {
    pub fn start<'scope>(scope: &'scope Scope<'scope, 'a>, chain: &'a chainspec::ChainConfig, inputs: &'a [Input<'a>], bench: &'a Bench, Tasks(tasks): Tasks, parked: Arc<sched::Parked>, outriders: usize, head: Arc<AtomicU64>) -> Aides<'a> {
        for _ in 0..SEALERS {
            aide(scope, "seal", move || bench.serve(inputs));
        }
        let (notes, noted) = std::sync::mpsc::channel();
        let (shown, fronts) = std::sync::mpsc::channel();
        aide(scope, "layer", move || keep_layer(noted, shown));
        let (drafts, drawn) = std::sync::mpsc::channel::<Draft<'a>>();
        let (planned, groups) = std::sync::mpsc::channel();
        let (rides, saddled) = std::sync::mpsc::channel();
        let saddled = Arc::new(Mutex::new(saddled));
        for _ in 0..outriders {
            let (parked, head, saddled) = (Arc::clone(&parked), Arc::clone(&head), Arc::clone(&saddled));
            aide(scope, "outrider", move || sched::ride_out(&parked, &head, || saddled.lock().ok()?.recv().ok()));
        }
        aide(scope, "plan", move || {
            let mut ahead = None;
            for draft in drawn {
                let group = plan(chain, ahead, inputs, draft);
                if let (Some(parked), Ok(group)) = (ahead, group.as_ref()) {
                    if outriders > 0 {
                        group.plan.rides(parked).into_iter().for_each(|ride| drop(rides.send(ride)));
                    }
                }
                if planned.send(group).is_err() {
                    return;
                }
                ahead = Some(&*parked);
            }
        });
        Aides { inputs, bench, tasks, notes, fronts, drafts, groups, drafted: Cell::new(None), handed: Cell::new(0) }
    }

    pub fn open(&self, below: Option<Arc<Writes>>) -> Arc<Writes> {
        let _ = self.notes.send(Note::Open(below.clone()));
        Arc::new(Writes { below, ..Writes::default() })
    }

    pub fn note(&self, written: Written) {
        let _ = self.notes.send(Note::Block(written));
    }

    pub fn turn(&self, front: Arc<Writes>, whole: Option<Sender<Writes>>) -> Arc<Writes> {
        drop(front);
        let _ = self.notes.send(Note::Turn(whole));
        self.fronts.recv().or_stop("layer of a stride")
    }

    pub fn seal(&self, index: usize, receipts: PendingReceipts) {
        self.handed.set(index + 1);
        let _ = self.tasks.send(Task::Seal { index, receipts });
    }

    pub fn judge(&self, index: usize, sound: bool) {
        self.handed.set(index + 1);
        self.bench.judge(index, sound);
    }

    pub fn discard(&self, waste: impl Send + 'static) {
        let _ = self.tasks.send(Task::Waste(Box::new(waste)));
    }

    pub fn flawed(&self, from: usize, to: Option<usize>) -> Option<Stop> {
        (from..to.unwrap_or(self.handed.get())).find(|index| loop {
            match self.bench.verdicts[*index].load(Ordering::Acquire) {
                0 => self.bench.help(self.inputs),
                verdict => break verdict == FLAWED,
            }
        }).map(|index| Stop::Block(format!("verification mismatch at {}", self.inputs[index].header.number)))
    }

    fn draft(&self, run: &mut CoilRun, at: usize, prepare: &mut Prepare) {
        let count = match super::stride::batch(run, &self.inputs[at..]) {
            Some(transactions) => {
                let senders = self.inputs[at..at + transactions.len()].iter().enumerate().map(|(index, input)| prepare(run, at + index, input.header.number, &input.hash)).collect();
                let count = transactions.len();
                let _ = self.drafts.send(Draft { at, transactions, senders });
                count
            }
            None => 0,
        };
        self.drafted.set(Some((at, count)));
    }

    pub fn group(&self, run: &mut CoilRun, at: usize, prepare: &mut Prepare) -> Result<Option<Group<'a>>, Stop> {
        if self.drafted.get().is_none_or(|(drafted, _)| drafted != at) {
            self.draft(run, at, prepare);
        }
        let count = self.drafted.take().map_or(0, |(_, count)| count);
        if count == 0 {
            return Ok(None);
        }
        if at + count < self.inputs.len() {
            self.draft(run, at + count, prepare);
        }
        self.groups.recv().or_stop("plan of a stride").map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(address: Address, slots: &[(u64, u64)], wiped: bool) -> AccountDiff {
        AccountDiff {
            address,
            info: AccountInfo { nonce: 1, ..AccountInfo::empty() },
            storage: slots.iter().map(|(slot, value)| (U256::from_u64(*slot), U256::from_u64(*value))).collect(),
            storage_wiped: wiped,
        }
    }

    fn block(number: u64, accounts: Vec<AccountDiff>, destroyed: Vec<Address>) -> Written {
        Written::new(number, [number as u8; 32], StateDiff { accounts, destroyed, code: vec![([number as u8; 32], Rc::new(evm::Bytecode::new(&[number as u8])))] })
    }

    #[test]
    fn recreation_hides_both_stored_and_uncommitted_slots() {
        let address = [7; 20];
        let mut writes = Writes::default();
        writes.put(&block(1, vec![account(address, &[(0, 1)], false)], vec![]));
        writes.put(&block(2, vec![], vec![address]));
        assert_eq!(writes.account(&address), Some(None));
        writes.put(&block(3, vec![account(address, &[(1, 1)], false)], vec![]));
        assert_eq!(writes.storage(&address, &U256::ZERO), Some(U256::ZERO));
        assert_eq!(writes.storage(&address, &U256::from_u64(2)), Some(U256::ZERO));
        assert_eq!(writes.storage(&address, &U256::ONE), Some(U256::ONE));
        let diff = writes.diff();
        assert!(diff.destroyed.is_empty());
        assert!(diff.accounts[0].storage_wiped);
        assert_eq!(diff.accounts[0].storage, vec![(U256::ONE, U256::ONE)]);
    }

    fn seen(writes: &Writes) -> Vec<(Option<Option<u64>>, Vec<Option<U256>>)> {
        (0..4u8).map(|index| (writes.account(&[index; 20]).map(|info| info.map(|info| info.nonce)), (0..9).map(|slot| writes.storage(&[index; 20], &U256::from_u64(slot))).collect())).collect()
    }

    #[test]
    fn every_turn_shows_all_blocks_so_far_over_the_window_below() {
        let written = |number: u64| {
            let address = [(number % 3) as u8; 20];
            let destroyed = if number % 5 == 4 { vec![[((number + 1) % 3) as u8; 20]] } else { vec![] };
            block(number, vec![account(address, &[(number % 7, number), (8, number)], number % 11 == 10)], destroyed)
        };
        std::thread::scope(|scope| {
            let (bench, tasks) = Bench::new(0);
            let (bench, inputs) = (Box::leak(Box::new(bench)), Vec::leak(Vec::new()));
            let aides = Aides::start(scope, &chainspec::BASE_MAINNET, inputs, bench, tasks, Arc::new(sched::Parked::new()), 2, Arc::new(AtomicU64::new(0)));
            let mut number = 0;
            let mut below: Option<Arc<Writes>> = None;
            for groups in [1usize, 2, 5, 3] {
                let mut front = aides.open(below.clone());
                let mut expected = Writes { below: below.clone(), ..Writes::default() };
                let mut whole = None;
                for group in 0..groups {
                    for _ in 0..group * 3 + 1 {
                        number += 1;
                        aides.note(written(number));
                        expected.put(&written(number));
                    }
                    let (hand_over, received) = std::sync::mpsc::channel();
                    front = aides.turn(front, (group + 1 == groups).then_some(hand_over));
                    whole = Some(received);
                    assert_eq!(seen(&front), seen(&expected));
                    assert_eq!(front.hash(number), Some([number as u8; 32]));
                    assert_eq!(front.code(&[number as u8; 32]), Some(vec![number as u8]));
                }
                let whole = whole.unwrap().recv().unwrap();
                expected.below = None;
                assert_eq!(seen(&whole), seen(&expected));
                assert_eq!(whole.hash(number), Some([number as u8; 32]));
                assert!(Arc::get_mut(&mut front).is_some());
                Arc::get_mut(&mut front).unwrap().below = None;
                below = Some(front);
            }
        });
    }
}
