use super::*;
use crate::aides::{blocks_of, refused, Aides, Bench, Group, Writes};
use evm::StateDiff;
use executor::{ExecutedReceipt, PendingReceipts};
use follow::tail::BlockChanges;
use sched::{Lens, Read, Source};
use std::cell::RefCell;
use std::sync::Arc;

pub use crate::aides::Input;

pub const LEAST_BLOCKS: usize = 32;
const MOST_BLOCKS: u64 = 512;
const MOST_SLOTS: usize = 1 << 18;
const MOST_BYTES: usize = 64 << 20;

struct Reads<'a, T> {
    base: T,
    writes: &'a Arc<Writes>,
}

struct View {
    base: Arc<dyn Lens>,
    writes: Arc<Writes>,
}

impl Lens for View {
    fn account(&self, stripe: usize, address: &Address) -> Option<Option<AccountInfo>> {
        self.writes.account(address).or_else(|| self.base.account(stripe, address))
    }

    fn storage(&self, stripe: usize, address: &Address, slot: &U256) -> Option<U256> {
        self.writes.storage(address, slot).or_else(|| self.base.storage(stripe, address, slot))
    }
}

impl<T: Source> Source for Reads<'_, T> {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        self.writes.account(address).map_or_else(|| self.base.account(address), Read::Ready)
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        self.writes.storage(address, slot).map_or_else(|| self.base.storage(address, slot), Read::Ready)
    }

    fn code(&mut self, hash: &B256) -> Read<Vec<u8>> {
        self.writes.code(hash).map_or_else(|| self.base.code(hash), Read::Ready)
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.writes.hash(number).or_else(|| self.base.block_hash(number))
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        Some(Arc::new(View { base: self.base.lend()?, writes: Arc::clone(self.writes) }))
    }

    fn recall(&mut self) {
        self.base.recall();
    }

    fn starving(&mut self) -> bool {
        self.base.starving()
    }

    fn progress(&mut self, wait: bool) -> bool {
        self.base.progress(wait)
    }

    fn chores(&mut self) -> bool {
        self.base.chores()
    }

    fn landed(&mut self, tokens: &mut Vec<u64>) -> bool {
        self.base.landed(tokens)
    }
}

pub struct Checked {
    pub header: ExecHeader,
    pub hash: B256,
    pub elapsed: u64,
    pub senders: Vec<Address>,
    pub changes: BlockChanges,
    pub receipts: Vec<ExecutedReceipt>,
}

fn candidate<'a>(pending: &'a Shelf, chain: &chainspec::ChainConfig, head: &Anchor, above: Option<&ExecHeader>) -> Option<Input<'a>> {
    let [block] = pending.at(head.number + 1) else { return None };
    let header = fitting(chain, head, above, block).ok()?;
    node::transactions_of(&block.body).filter(|list| list.len() <= sched::STRIDE_TRANSACTIONS)?;
    Some(Input { header, block })
}

pub fn candidates<'a>(pending: &'a Shelf, chain: &chainspec::ChainConfig, mut head: Anchor, above: Option<&ExecHeader>, end: u64) -> Vec<Input<'a>> {
    let end = end.min(head.number + MOST_BLOCKS);
    let mut inputs: Vec<Input> = Vec::new();
    let mut bytes = 0;
    while head.number < end && bytes < MOST_BYTES {
        let above = inputs.last().map(|input| &input.header).or(above);
        let Some(input) = candidate(pending, chain, &head, above) else { break };
        head = Anchor { number: input.header.number, hash: input.block.hash, time: input.header.timestamp };
        bytes += input.block.body.len();
        inputs.push(input);
    }
    inputs
}

pub fn batch<'a>(inputs: &[Input<'a>]) -> Vec<Vec<&'a [u8]>> {
    let mut room = sched::STRIDE_TRANSACTIONS;
    let blocks = inputs.iter().map_while(|input| node::transactions_of(&input.block.body));
    blocks.take_while(|block| block.len() <= room && { room -= block.len(); true }).collect()
}

struct Ran {
    bytes: usize,
    elapsed: u64,
    senders: Vec<Address>,
    changes: Arc<BlockChanges>,
}

fn run_group(run: &mut CoilRun, chain: &chainspec::ChainConfig, (at, inputs): (usize, &[Input]), group: Group, writes: &Arc<Writes>, aides: &Aides) -> Result<Vec<Ran>, Refused> {
    let began = now_ns();
    let Group { transactions, senders, natives, plan } = group;
    let inputs = &inputs[at..at + transactions.len()];
    let blocks = blocks_of(inputs, &transactions, &senders);
    begin_execution(run);
    let parallel = run.parallel;
    let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(CODE_CACHE));
    let mut changed = Vec::with_capacity(inputs.len());
    let executed = with_source(run, |crew, source| {
        let source = RefCell::new(Reads { base: source, writes });
        let overlay = Overlay::with_cache(follow::Beneath(crew.base().settled(&source)), cache);
        let carry = |overlay: &mut Overlay<_>, index: usize, diff: StateDiff, receipts: PendingReceipts| {
            overlay.apply(&diff);
            overlay.set_block_hash(blocks[index].number, &inputs[index].block.hash);
            let changes = Arc::new(BlockChanges::new(diff));
            let bytes = changes.bytes() + receipts.bytes();
            aides.seal(at + index, receipts);
            aides.note(at + index, Arc::clone(&changes));
            changed.push((changes, bytes));
        };
        let cache = sched::execute_stride(chain, crew, &source, &blocks, &natives, plan, parallel, overlay, carry).map(|mut stride| stride.db.take_cache());
        (cache, source.into_inner().base)
    });
    run.codes = executed.map_err(|error| refused(error, inputs))?;
    let elapsed = (now_ns() - began) / inputs.len() as u64;
    Ok(changed.into_iter().zip(senders).map(|((changes, bytes), senders)| Ran { bytes, elapsed, senders, changes }).collect())
}

fn run_all(run: &mut CoilRun, chain: &chainspec::ChainConfig, inputs: &[Input], aides: Aides) -> Result<(Vec<Ran>, Arc<Writes>), Refused> {
    let mut writes = Arc::new(Writes::default());
    let mut ran: Vec<Ran> = Vec::with_capacity(inputs.len());
    let (mut slots, mut bytes) = (0, 0);
    while ran.len() < inputs.len() && slots < MOST_SLOTS && bytes < MOST_BYTES {
        let group = aides.group(ran.len())?;
        let blocks = run_group(run, chain, (ran.len(), inputs), group, &writes, &aides)?;
        slots += blocks.iter().flat_map(|block| &block.changes.accounts).map(|account| 1 + account.storage.len()).sum::<usize>();
        bytes += blocks.iter().map(|block| block.bytes).sum::<usize>();
        ran.extend(blocks);
        writes = aides.turn(writes);
    }
    Ok((ran, writes))
}

fn prove_withdrawals(run: &mut CoilRun, chain: &chainspec::ChainConfig, checked: &[Checked]) -> Result<(), Refused> {
    let root = run.store.account(&MESSAGE_PASSER).or_stop("message passer").map_or(coil::EMPTY_STORAGE_ROOT, |value| value.storage_root);
    let untouched = checked.iter().take_while(|block| !block.changes.touched().contains(&MESSAGE_PASSER));
    let mut claims = untouched.filter(|block| chain.is_active(chainspec::Fork::Isthmus, block.header.timestamp)).filter_map(|block| Some((block.header.number, block.header.withdrawals_root?)));
    claims.find(|(_, claimed)| *claimed != root).map_or(Ok(()), |(number, _)| Err(Refused(format!("withdrawals root mismatch at {}", number))))
}

pub fn execute(run: &mut CoilRun, chain: &chainspec::ChainConfig, inputs: &[Input]) -> Result<Vec<Checked>, Refused> {
    let _reading = run.store.read_undisturbed();
    let began = now_ns();
    let (bench, tasks) = Bench::new(inputs.len());
    let (ran, writes) = std::thread::scope(|scope| {
        let aides = Aides::start(scope, chain, inputs, &bench, tasks);
        run_all(run, chain, inputs, aides)
    })?;
    let mut checked = Vec::with_capacity(ran.len());
    for ((Input { header, block }, ran), receipts) in inputs.iter().zip(ran).zip(bench.receipts()) {
        let receipts = receipts.ok_or_else(|| Refused(format!("verification mismatch at {}", header.number)))?;
        checked.push(Checked { header: header.clone(), hash: block.hash, elapsed: ran.elapsed, senders: ran.senders, changes: Arc::unwrap_or_clone(ran.changes), receipts });
    }
    prove_withdrawals(run, chain, &checked)?;
    let (last, earlier) = checked.split_last().or_stop("a stride has blocks");
    let parent = run.store.head();
    run.phase.execute = now_ns() - began;
    let changes = settle_root(run, chain, &last.header, &writes.diff(), parent.number)?;
    let last_input = &inputs[earlier.len()].block;
    run.keep(last_input.number, &last_input.header, Some(Body::new(&last_input.body, last.receipts.iter().map(|receipt| (receipt.deposit_nonce, receipt.deposit_receipt_version)))));
    let info = coil::BlockInfo { number: last.header.number, hash: last.hash, parent_hash: parent.hash };
    coil_store(run, &last.header, &last.hash, Matched { info, changes, prebuilt: false }, earlier);
    Ok(checked)
}
