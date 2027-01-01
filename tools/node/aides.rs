use super::*;
use evm::{AccountDiff, StateDiff};
use executor::{ExecutedReceipt, PendingReceipts};
use follow::tail::BlockChanges;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::Scope;

const SEALERS: usize = 3;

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
    code: HashMap<B256, Vec<u8>>,
}

struct Written {
    number: u64,
    hash: B256,
    changes: Arc<BlockChanges>,
}

impl Writes {
    pub fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.accounts.get(address).map(|account| account.info)
    }

    pub fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        let account = self.accounts.get(address)?;
        account.slots.get(&slot.0).copied().or(account.wiped.then_some(U256::ZERO))
    }

    pub fn hash(&self, number: u64) -> Option<B256> {
        self.hashes.get(&number).copied()
    }

    pub fn code(&self, hash: &B256) -> Option<Vec<u8>> {
        self.code.get(hash).cloned()
    }

    fn put(&mut self, block: &Written) {
        self.hashes.insert(block.number, block.hash);
        self.code.extend(block.changes.code.iter().cloned());
        for address in &block.changes.destroyed {
            self.accounts.insert(*address, Account { wiped: true, ..Account::default() });
        }
        for change in &block.changes.accounts {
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

enum Note {
    Block(Written),
    Turn,
}

fn keep_layer(notes: Receiver<Note>, fronts: Sender<Arc<Writes>>) {
    let mut back = Writes::default();
    let mut front = Arc::new(Writes::default());
    let mut lag: Vec<Written> = Vec::new();
    for note in notes {
        match note {
            Note::Block(block) => {
                back.put(&block);
                lag.push(block);
            }
            Note::Turn => {
                let fresh = Arc::new(std::mem::take(&mut back));
                if fronts.send(Arc::clone(&fresh)).is_err() {
                    return;
                }
                back = Arc::try_unwrap(std::mem::replace(&mut front, fresh)).ok().or_stop("stride lens still in use");
                for block in lag.drain(..) {
                    back.put(&block);
                }
            }
        }
    }
}

pub struct Input<'a> {
    pub header: ExecHeader,
    pub block: &'a Item,
}

struct Draft<'a> {
    at: usize,
    transactions: Vec<Vec<&'a [u8]>>,
    senders: Vec<Option<Vec<Address>>>,
}

pub struct Group<'a> {
    pub transactions: Vec<Vec<&'a [u8]>>,
    pub senders: Vec<Vec<Address>>,
    pub natives: Vec<Natives>,
    pub plan: sched::Plan<Natives>,
}

pub fn refused(error: sched::StrideError, inputs: &[Input]) -> Refused {
    match error {
        sched::StrideError::Shape => Refused(String::from("stride context")),
        sched::StrideError::Block { index, .. } => Refused(format!("execution at {}", inputs[index].header.number)),
    }
}

pub fn blocks_of<'b>(inputs: &[Input], transactions: &'b [Vec<&'b [u8]>], senders: &'b [Vec<Address>]) -> Vec<executor::BlockInput<'b>> {
    inputs.iter().zip(transactions).zip(senders).map(|((input, transactions), senders)| node::block_input(&input.header, transactions, Senders::Known(senders))).collect()
}

fn plan<'a>(chain: &chainspec::ChainConfig, inputs: &[Input<'a>], draft: Draft<'a>) -> Result<Group<'a>, Refused> {
    let Draft { at, transactions, senders: known } = draft;
    let inputs = &inputs[at..at + transactions.len()];
    let mut senders = Vec::with_capacity(known.len());
    for ((input, transactions), known) in inputs.iter().zip(&transactions).zip(known) {
        senders.push(match known {
            Some(known) if known.len() == transactions.len() => known,
            _ => executor::recover_senders(transactions).into_iter().collect::<Option<Vec<_>>>().ok_or_else(|| Refused(format!("sender recovery at {}", input.header.number)))?,
        });
    }
    let natives: Vec<Natives> = inputs.iter().map(|input| natives_for(chain, input.header.timestamp)).collect();
    let blocks = blocks_of(inputs, &transactions, &senders);
    let plan = sched::plan_stride(chain, &blocks, &natives).map_err(|error| refused(error, inputs))?;
    Ok(Group { transactions, senders, natives, plan })
}

struct Task {
    index: usize,
    receipts: PendingReceipts,
}

pub struct Bench {
    proved: Vec<OnceLock<Vec<ExecutedReceipt>>>,
    tasks: Mutex<Receiver<Task>>,
}

pub struct Tasks(Sender<Task>);

impl Bench {
    pub fn new(count: usize) -> (Bench, Tasks) {
        let (tasks, waiting) = std::sync::mpsc::channel();
        (Bench { proved: (0..count).map(|_| OnceLock::new()).collect(), tasks: Mutex::new(waiting) }, Tasks(tasks))
    }

    fn serve(&self, inputs: &[Input]) {
        while let Some(Task { index, receipts }) = self.tasks.lock().ok().and_then(|tasks| tasks.recv().ok()) {
            let output = receipts.finish(StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() });
            if node::proves(&inputs[index].header, &output) {
                let _ = self.proved[index].set(output.receipts);
            }
        }
    }

    pub fn receipts(self) -> impl Iterator<Item = Option<Vec<ExecutedReceipt>>> {
        self.proved.into_iter().map(OnceLock::into_inner)
    }
}

pub struct Aides<'a> {
    inputs: &'a [Input<'a>],
    tasks: Sender<Task>,
    notes: Sender<Note>,
    fronts: Receiver<Arc<Writes>>,
    drafts: Sender<Draft<'a>>,
    groups: Receiver<Result<Group<'a>, Refused>>,
    drafted: Cell<Option<(usize, usize)>>,
}

fn aide<'scope>(scope: &'scope Scope<'scope, '_>, name: &str, work: impl FnOnce() + Send + 'scope) {
    std::thread::Builder::new().name(name.to_string()).spawn_scoped(scope, work).or_stop("a thread beside the stride");
}

impl<'a> Aides<'a> {
    pub fn start<'scope>(scope: &'scope Scope<'scope, 'a>, chain: &'a chainspec::ChainConfig, inputs: &'a [Input<'a>], bench: &'a Bench, Tasks(tasks): Tasks) -> Aides<'a> {
        for _ in 0..SEALERS {
            aide(scope, "seal", move || bench.serve(inputs));
        }
        let (notes, noted) = std::sync::mpsc::channel();
        let (shown, fronts) = std::sync::mpsc::channel();
        aide(scope, "layer", move || keep_layer(noted, shown));
        let (drafts, drawn) = std::sync::mpsc::channel::<Draft<'a>>();
        let (planned, groups) = std::sync::mpsc::channel();
        aide(scope, "plan", move || {
            for draft in drawn {
                let group = plan(chain, inputs, draft);
                if planned.send(group).is_err() {
                    return;
                }
            }
        });
        Aides { inputs, tasks, notes, fronts, drafts, groups, drafted: Cell::new(None) }
    }

    pub fn note(&self, index: usize, changes: Arc<BlockChanges>) {
        let Input { header, block } = &self.inputs[index];
        let _ = self.notes.send(Note::Block(Written { number: header.number, hash: block.hash, changes }));
    }

    pub fn turn(&self, front: Arc<Writes>) -> Arc<Writes> {
        drop(front);
        let _ = self.notes.send(Note::Turn);
        self.fronts.recv().or_stop("layer of a stride")
    }

    pub fn seal(&self, index: usize, receipts: PendingReceipts) {
        let _ = self.tasks.send(Task { index, receipts });
    }

    fn draft(&self, at: usize) {
        let transactions = super::stride::batch(&self.inputs[at..]);
        let senders = self.inputs[at..at + transactions.len()].iter().map(|input| input.block.senders()).collect();
        self.drafted.set(Some((at, transactions.len())));
        let _ = self.drafts.send(Draft { at, transactions, senders });
    }

    pub fn group(&self, at: usize) -> Result<Group<'a>, Refused> {
        let count = match self.drafted.take() {
            Some((drafted, count)) if drafted == at => count,
            Some(_) | None => {
                self.draft(at);
                self.drafted.take().or_stop("plan of a stride").1
            }
        };
        if at + count < self.inputs.len() {
            self.draft(at + count);
        }
        self.groups.recv().or_stop("plan of a stride")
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
        Written { number, hash: [number as u8; 32], changes: Arc::new(BlockChanges { accounts, destroyed, code: vec![([number as u8; 32], vec![number as u8])] }) }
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
    fn every_turn_shows_all_blocks_so_far() {
        let written = |number: u64| {
            let address = [(number % 3) as u8; 20];
            let destroyed = if number % 5 == 4 { vec![[((number + 1) % 3) as u8; 20]] } else { vec![] };
            block(number, vec![account(address, &[(number % 7, number), (8, number)], number % 11 == 10)], destroyed)
        };
        std::thread::scope(|scope| {
            let (notes, noted) = std::sync::mpsc::channel();
            let (shown, fronts) = std::sync::mpsc::channel();
            scope.spawn(move || keep_layer(noted, shown));
            let mut number = 0;
            let mut expected = Writes::default();
            for blocks in [1, 4, 7, 1, 10, 13] {
                for _ in 0..blocks {
                    number += 1;
                    notes.send(Note::Block(written(number))).unwrap();
                    expected.put(&written(number));
                }
                notes.send(Note::Turn).unwrap();
                let front = fronts.recv().unwrap();
                assert_eq!(seen(&front), seen(&expected));
                assert_eq!(front.hash(number), Some([number as u8; 32]));
                assert_eq!(front.code(&[number as u8; 32]), Some(vec![number as u8]));
            }
            drop(notes);
        });
    }
}
