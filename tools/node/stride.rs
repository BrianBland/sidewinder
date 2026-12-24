use super::*;
use evm::{AccountDiff, StateDiff};
use executor::PendingReceipts;
use sched::{Fetch, Lens, Sight, Source};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct Account {
    info: Option<AccountInfo>,
    wiped: bool,
    slots: HashMap<[u64; 4], U256>,
}

#[derive(Default)]
struct Writes {
    accounts: HashMap<Address, Account>,
    hashes: HashMap<u64, B256>,
}

impl Writes {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.accounts.get(address).map(|account| account.info)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        let account = self.accounts.get(address)?;
        account.slots.get(&slot.0).copied().or_else(|| account.wiped.then_some(U256::ZERO))
    }
}

#[derive(Default)]
pub struct Layer {
    writes: Arc<Writes>,
    code: HashMap<B256, Rc<evm::Bytecode>>,
    weight: usize,
}

impl Layer {
    fn push(&mut self, number: u64, hash: B256, diff: StateDiff) {
        let writes = Arc::get_mut(&mut self.writes).expect("stride lens still in use");
        writes.hashes.insert(number, hash);
        self.weight += diff.accounts.iter().map(|account| 1 + account.storage.len()).sum::<usize>();
        self.code.extend(diff.code);
        for address in diff.destroyed {
            writes.accounts.insert(address, Account { wiped: true, ..Account::default() });
        }
        for change in diff.accounts {
            let account = writes.accounts.entry(change.address).or_default();
            account.info = Some(change.info);
            if change.storage_wiped {
                account.wiped = true;
                account.slots.clear();
            }
            for (key, value) in change.storage {
                account.slots.insert(key.0, value);
            }
        }
    }

    fn finish(self) -> StateDiff {
        let writes = Arc::into_inner(self.writes).expect("stride lens still in use");
        let mut diff = StateDiff { accounts: Vec::with_capacity(writes.accounts.len()), destroyed: Vec::new(), code: self.code.into_iter().collect() };
        for (address, account) in writes.accounts {
            match account.info {
                None => diff.destroyed.push(address),
                Some(info) => diff.accounts.push(AccountDiff {
                    address,
                    info,
                    storage_wiped: account.wiped,
                    storage: account.slots.into_iter().map(|(key, value)| (U256(key), value)).collect(),
                }),
            }
        }
        diff
    }
}

pub struct Reads<'a, T> {
    pub base: T,
    pub layer: &'a Layer,
}

impl<T: Backing> Backing for Reads<'_, T> {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        self.layer.writes.account(address).unwrap_or_else(|| self.base.account(address))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.layer.writes.storage(address, slot).unwrap_or_else(|| self.base.storage(address, slot))
    }

    fn code(&mut self, hash: &B256) -> Vec<u8> {
        self.layer.code.get(hash).map_or_else(|| self.base.code(hash), |code| code.bytes().to_vec())
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        self.layer.writes.hashes.get(&number).copied().unwrap_or_else(|| self.base.block_hash(number))
    }
}

fn touches_passer(diff: &StateDiff) -> bool {
    diff.accounts.iter().any(|account| account.address == MESSAGE_PASSER) || diff.destroyed.contains(&MESSAGE_PASSER)
}

struct View {
    base: Arc<dyn Lens>,
    writes: Arc<Writes>,
}

impl Lens for View {
    fn account(&self, stripe: usize, address: &Address) -> Sight<Option<AccountInfo>> {
        self.writes.account(address).map_or_else(|| self.base.account(stripe, address), Sight::Held)
    }

    fn storage(&self, stripe: usize, address: &Address, slot: &U256) -> Sight<U256> {
        self.writes.storage(address, slot).map_or_else(|| self.base.storage(stripe, address, slot), Sight::Held)
    }
}

impl<T: Source> Source for Reads<'_, T> {
    fn account(&mut self, address: &Address) -> Fetch<Option<Option<AccountInfo>>> {
        self.layer.writes.account(address).map_or_else(|| self.base.account(address), |value| Fetch::Ready(Some(value)))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Fetch<Option<U256>> {
        self.layer.writes.storage(address, slot).map_or_else(|| self.base.storage(address, slot), |value| Fetch::Ready(Some(value)))
    }

    fn code(&mut self, hash: &B256) -> Fetch<Option<Vec<u8>>> {
        self.layer.code.get(hash).map_or_else(|| self.base.code(hash), |code| Fetch::Ready(Some(code.bytes().to_vec())))
    }

    fn block_hash(&mut self, number: u64) -> Option<B256> {
        self.layer.writes.hashes.get(&number).copied().or_else(|| self.base.block_hash(number))
    }

    fn lend(&mut self) -> Option<Arc<dyn Lens>> {
        Some(Arc::new(View { base: self.base.lend()?, writes: self.layer.writes.clone() }))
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

pub fn serial(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: node::Body, senders: Senders, layer: &Layer) -> Result<(BlockReport, StateDiff), Stop> {
    let unread = std::cell::Cell::new(None);
    let base = follow::CoilBacking::watched(&mut run.store, &run.hashes, &unread);
    let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(CODE_CACHE));
    let result = node::execute(chain, Overlay::with_cache(Reads { base, layer }, cache), natives, header, body, senders);
    if let Some(error) = unread.get() {
        return Err(Stop::Node(format!("store read failed {:?}", error)));
    }
    let (report, diff, mut overlay) = result.map_err(|failure| wrong(failure_label(failure)))?;
    run.codes = overlay.take_cache();
    let base = &overlay.backing().base;
    run.account_reads += base.account_reads;
    run.storage_reads += base.storage_reads;
    run.code_reads += base.code_reads;
    Ok((report, diff))
}

pub struct Checked {
    pub header: ExecHeader,
    pub hash: B256,
    pub transactions: usize,
    pub elapsed: u64,
}

pub struct Input<'a> {
    pub header: ExecHeader,
    pub hash: B256,
    pub body: &'a [u8],
}

pub fn candidates<'a>(pending: &'a Shelf, chain: &chainspec::ChainConfig, mut parent: B256, previous: Option<&ExecHeader>, next: u64, limit: u64) -> Vec<Input<'a>> {
    let mut inputs: Vec<Input> = Vec::new();
    for number in next..=limit {
        let block = match pending.at(number) {
            [] => break,
            [block] if block.vouched && block.received_ms == 0 && block.parent_hash == parent => block,
            _ => return Vec::new(),
        };
        let Some(header) = node::parse_header(&block.header) else { return Vec::new() };
        let prior = inputs.last().map(|input| &input.header).or(previous);
        if header.number != number || header.parent_hash != parent || prior.is_some_and(|above| node::header_fault(chain, above, &header, &block.header).is_some()) {
            return Vec::new();
        }
        parent = block.hash;
        inputs.push(Input { header, hash: block.hash, body: &block.body });
    }
    inputs
}

fn layer_weight() -> usize {
    static WEIGHT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *WEIGHT.get_or_init(|| std::env::var("SW_LAYER_WEIGHT").ok().and_then(|text| text.parse().ok()).unwrap_or(1 << 16))
}

fn batch<'a>(run: &CoilRun, inputs: &[Input<'a>]) -> Option<Vec<Vec<&'a [u8]>>> {
    if run.parallel == 0 || run.probe_rounds != 0 || run.parallel_alternate != 0 || run.parallel_toggle_s != 0 || run.patience_alternate || run.runahead_alternate || run.slice_alternate {
        return None;
    }
    let mut transactions = Vec::new();
    let mut count = 0;
    for input in inputs {
        let block = node::transactions_of(input.body)?;
        if block.len() > sched::STRIDE_TRANSACTIONS - count {
            break;
        }
        count += block.len();
        transactions.push(block);
    }
    if transactions.len() < 2 || count < transactions.len() * 2 || count < run.parallel {
        return None;
    }
    Some(transactions)
}

fn many(run: &mut CoilRun, chain: &chainspec::ChainConfig, inputs: &[Input], transactions: &[Vec<&[u8]>], layer: &Layer, prepare: &mut impl FnMut(&mut CoilRun, usize, u64, &B256) -> Option<Vec<Address>>) -> Result<Vec<(BlockReport, StateDiff)>, Stop> {
    let entered = now_ns();
    let mut senders = Vec::new();
    let mut natives = Vec::new();
    for (index, input) in inputs.iter().enumerate() {
        let recovered = match prepare(run, index, input.header.number, &input.hash) {
            Some(senders) if senders.len() == transactions[index].len() => senders,
            _ => executor::recover_senders(&transactions[index]).into_iter().collect::<Option<Vec<_>>>()
                .ok_or_else(|| Stop::Block(format!("sender recovery at {}", input.header.number)))?,
        };
        senders.push(recovered);
        natives.push(natives_for(chain, input.header.timestamp));
    }
    let mut blocks = Vec::new();
    for (index, input) in inputs.iter().enumerate() {
        blocks.push(node::block_input(&input.header, &transactions[index], Senders::Known(&senders[index])));
    }
    begin_execution(run, &inputs[0].header);
    let began = now_ns();
    run.exec_settle_mark = run.store.stats().settle_nanos;
    run.warm_head.store(inputs.last().unwrap().header.number, std::sync::atomic::Ordering::Release);
    run.parked.wake();
    run.parked.clear();
    let parked_before = run.parked.stats().park_nanos;
    let ahead_before = run.parked.ahead_stats();
    let parallel = run.parallel;
    let cache = std::mem::replace(&mut run.codes, node::CodeCache::new(CODE_CACHE));
    let sealed: Vec<Mutex<Option<PendingReceipts>>> = inputs.iter().map(|_| Mutex::new(None)).collect();
    let (hand_over, waiting) = std::sync::mpsc::channel::<(usize, PendingReceipts)>();
    let waiting = Mutex::new(waiting);
    let seal = || loop {
        let next = waiting.lock().unwrap().recv();
        let Ok((index, mut receipts)) = next else { return };
        receipts.seal();
        *sealed[index].lock().unwrap() = Some(receipts);
    };
    let (result, settled) = std::thread::scope(|scope| {
        for _ in 0..parallel.div_ceil(4) {
            scope.spawn(seal);
        }
        let result = with_source(run, |crew, source| {
            let source = std::cell::RefCell::new(Reads { base: source, layer });
            let result = {
                let overlay = Overlay::with_cache(follow::Beneath(crew.base().settled(&source)), cache);
                let carry = |overlay: &mut Overlay<_>, index: usize, diff: &StateDiff, receipts: PendingReceipts| {
                    overlay.apply(diff);
                    overlay.set_block_hash(blocks[index].number, &inputs[index].hash);
                    let _ = hand_over.send((index, receipts));
                };
                sched::execute_stride(chain, crew, &source, &blocks, &natives, parallel, overlay, carry)
                    .map(|mut stride| (stride.blocks, stride.db.take_cache(), stride.report))
            };
            (result, source.into_inner().base)
        });
        drop(hand_over);
        let settled = now_ns();
        seal();
        (result, settled)
    });
    let (states, cache, mut stats) = result?.map_err(|error| match error {
        sched::StrideError::Shape => Stop::Block(String::from("stride context")),
        sched::StrideError::Block { index, .. } => Stop::Block(format!("execution at {}", blocks[index].number)),
    })?;
    run.codes = cache;
    let mut results = Vec::new();
    for (index, (receipts, state)) in sealed.into_iter().zip(states).enumerate() {
        let output = receipts.into_inner().unwrap().expect("receipts of a settled block").finish(state);
        results.push((node::report_of(&inputs[index].header, transactions[index].len(), &output), output.state));
    }
    stats.rounds = 1;
    stats.phase_nanos = [began - entered, settled - began, now_ns() - settled, 0];
    for (total, nanos) in run.stride_phases.iter_mut().zip(stats.phase_nanos) {
        *total += nanos;
    }
    report_parallel(run, stats, inputs[0].header.number, results.len() as u64, began, parked_before, ahead_before);
    Ok(results)
}

pub fn execute(run: &mut CoilRun, chain: &chainspec::ChainConfig, inputs: Vec<Input>, mut prepare: impl FnMut(&mut CoilRun, usize, u64, &B256) -> Option<Vec<Address>>) -> Result<Vec<Checked>, Stop> {
    let mut layer = Layer::default();
    let mut checked: Vec<Checked> = Vec::with_capacity(inputs.len());
    let mut passer = None;
    let mut withdrawn = false;
    let mut entered = now_ns();
    let reading = run.store.read_undisturbed();
    while checked.len() < inputs.len() && layer.weight < layer_weight() {
        let at = checked.len();
        if at > 0 {
            run.exec_settle_nanos += run.store.stats().settle_nanos - run.exec_settle_mark;
        }
        entered = now_ns();
        let outputs = match batch(run, &inputs[at..]) {
            Some(transactions) => many(run, chain, &inputs[at..at + transactions.len()], &transactions, &layer, &mut |run, index, number, hash| prepare(run, at + index, number, hash))?,
            None => {
                let Input { header, hash, body } = &inputs[at];
                let senders = prepare(run, at, header.number, hash);
                let natives = natives_for(chain, header.timestamp);
                vec![coil_execute(run, chain, &natives, header, node::Body::Encoded(body), Senders::of(senders.as_deref()), Some(&layer))?]
            }
        };
        let elapsed = (now_ns() - entered) / outputs.len() as u64;
        for ((report, diff), Input { header, hash, .. }) in outputs.into_iter().zip(&inputs[at..]) {
            if !report.verified() {
                return Err(Stop::Block(format!("verification mismatch at {}", header.number)));
            }
            withdrawn |= touches_passer(&diff);
            if !withdrawn && chain.is_active(chainspec::Fork::Isthmus, header.timestamp) {
                if let Some(claimed) = header.withdrawals_root {
                    let root = match passer {
                        Some(root) => root,
                        None => run.store.account(&MESSAGE_PASSER).map_err(|error| Stop::Node(format!("message passer {:?}", error)))?.map_or(coil::EMPTY_STORAGE_ROOT, |value| value.storage_root),
                    };
                    if claimed != root {
                        return Err(Stop::Block(format!("withdrawals root mismatch at {}", header.number)));
                    }
                    passer = Some(root);
                }
            }
            layer.push(header.number, *hash, diff);
            checked.push(Checked { header: header.clone(), hash: *hash, transactions: report.transactions, elapsed });
        }
    }
    drop(reading);
    let diff = layer.finish();
    let (last, earlier) = checked.split_last_mut().expect("stride has blocks");
    let natives = natives_for(chain, last.header.timestamp);
    let executed = now_ns();
    coil_commit(run, chain, &natives, &last.header, &last.hash, node::Body::Listed(&[]), Senders::Unknown, &diff, false, entered, None, earlier)?;
    last.elapsed += now_ns() - executed;
    Ok(checked)
}

pub struct Replay {
    run: CoilRun,
    codes: keyed::HashSet<B256>,
    batches: usize,
    blocks: usize,
}

impl Replay {
    pub fn new(dir: &str, cfg: coil::Config, anchor: coil::BlockInfo, changes: &mut coil::ChangeSet, roots: &rootd::RootState, hashes: &HashMap<u64, B256>, parallel: usize) -> Replay {
        let base = format!("{}/base", dir);
        let overlay = format!("{}/stride", dir);
        let mut store = coil::Store::create(base.as_bytes(), cfg).expect("stride base");
        store.commit(&anchor, changes).expect("stride anchor");
        store.checkpoint().expect("stride snapshot");
        drop(store);
        roots.save(base.as_bytes()).expect("stride roots");
        let mut run = coil_open(&base, &overlay, &base, "", 256, 256, 0, true, 0, 16, 0, 65536, 2, coil::Pace { bytes_per_second: 0, depth: 1 }, 0);
        run.hashes = hashes.clone();
        run.parallel = parallel;
        run.runahead = parallel > 0;
        let codes = changes.codes.iter().map(|code| code.hash).collect();
        Replay { run, codes, batches: 0, blocks: 0 }
    }

    pub fn record(&mut self, diff: &StateDiff) {
        self.codes.extend(diff.code.iter().map(|(hash, _)| *hash));
    }

    #[cfg(test)]
    fn reject_each(&mut self, chain: &chainspec::ChainConfig, blocks: &[(B256, ExecHeader, Vec<u8>, Vec<Address>)]) {
        let head = self.run.store.head().hash;
        let root = self.run.roots.root();
        for bad in 0..blocks.len() {
            let mut inputs: Vec<_> = blocks.iter().map(|(hash, header, body, _)| Input { header: header.clone(), hash: *hash, body }).collect();
            assert_eq!(batch(&self.run, &inputs).unwrap().len(), blocks.len());
            let header = &mut inputs[bad].header;
            match bad % 3 {
                0 => header.gas_used ^= 1,
                1 => header.receipts_root[14] ^= 1,
                _ => header.logs_bloom[75] ^= 1,
            }
            match execute(&mut self.run, chain, inputs, |_, index, _, _| Some(blocks[index].3.clone())) {
                Err(Stop::Block(reason)) => assert_eq!(reason, format!("verification mismatch at {}", blocks[bad].1.number)),
                _ => panic!("bad header at position {}", bad),
            }
            assert_eq!(self.run.store.head().hash, head);
            assert_eq!(self.run.roots.root(), root);
        }
    }

    pub fn check(&mut self, chain: &chainspec::ChainConfig, blocks: &[(B256, ExecHeader, Vec<u8>, Vec<Address>)], width: usize) {
        #[cfg(test)]
        self.reject_each(chain, &blocks[..width]);
        let mut at = 0;
        while at < blocks.len() {
            let batch = &blocks[at..blocks.len().min(at + width)];
            let inputs = batch.iter().map(|(hash, header, body, _)| Input { header: header.clone(), hash: *hash, body }).collect();
            let count = if batch.len() > 1 {
                execute(&mut self.run, chain, inputs, |_, index, _, _| Some(batch[index].3.clone())).unwrap_or_else(|error| panic!("stride at {}: {}", batch[0].1.number, error.reason())).len()
            } else {
                0
            };
            if count == 0 {
                let (hash, header, body, senders) = &batch[0];
                let natives = natives_for(chain, header.timestamp);
                let (report, _) = coil_block(&mut self.run, chain, &natives, header, hash, node::Body::Encoded(body), Senders::Known(senders), false).unwrap_or_else(|error| panic!("{}", error.reason()));
                assert!(report.verified());
                at += 1;
            } else {
                at += count;
                self.batches += 1;
                self.blocks += count;
            }
            assert_eq!(self.run.roots.root(), blocks[at - 1].1.state_root);
            assert_eq!(self.run.store.head().hash, blocks[at - 1].0);
        }
    }

    pub fn compare(mut self, reference: &mut coil::Store, total: usize) {
        fn accounts(store: &mut coil::Store) -> std::collections::BTreeMap<B256, coil::AccountValue> {
            let mut found = std::collections::BTreeMap::new();
            store.scan_accounts(&[0; 32], None, |key, value| {
                found.insert(*key, *value);
                true
            }).unwrap();
            found
        }
        fn slots(store: &mut coil::Store, key: &B256) -> std::collections::BTreeMap<B256, U256> {
            let mut found = std::collections::BTreeMap::new();
            store.scan_storage(key, &[0; 32], None, |slot, value| {
                found.insert(*slot, value);
                true
            }).unwrap();
            found
        }
        let store = &mut self.run.store;
        assert!(self.batches > 0);
        let expected = accounts(reference);
        let actual = accounts(store);
        assert_eq!(actual.len(), expected.len());
        let mut count = 0;
        for (key, value) in &expected {
            assert_eq!(actual.get(key), Some(value), "account {:?}", key);
            let storage = slots(reference, key);
            count += storage.len();
            assert_eq!(slots(store, key), storage, "storage {:?}", key);
        }
        store.checkpoint_settle().expect("stride checkpoint");
        let (pending, own, shared) = store.code_layers();
        assert_eq!(pending as u64 + own + shared, self.codes.len() as u64);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        for hash in &self.codes {
            assert!(reference.code(hash, &mut a).unwrap());
            assert!(store.code(hash, &mut b).unwrap());
            assert!(a == b, "code {:?}", hash);
        }
        println!("F\tstride_check\treceipts={} strides={} strided={} accounts={} slots={} codes={} equal", total, self.batches, self.blocks, actual.len(), count, self.codes.len());
    }
}

#[cfg(test)]
#[test]
fn recreation_hides_both_stored_and_uncommitted_slots() {
    let address = [7; 20];
    let mut layer = Layer::default();
    let account = |slot| AccountDiff {
        address,
        info: AccountInfo { nonce: 1, ..AccountInfo::empty() },
        storage: vec![(slot, U256::ONE)],
        storage_wiped: false,
    };
    let first = StateDiff { accounts: vec![account(U256::ZERO)], destroyed: vec![], code: vec![] };
    layer.push(1, [1; 32], first);
    layer.push(2, [2; 32], StateDiff { accounts: vec![], destroyed: vec![address], code: vec![] });
    assert_eq!(layer.writes.account(&address), Some(None));
    layer.push(3, [3; 32], StateDiff { accounts: vec![account(U256::ONE)], destroyed: vec![], code: vec![] });
    assert_eq!(layer.writes.storage(&address, &U256::ZERO), Some(U256::ZERO));
    assert_eq!(layer.writes.storage(&address, &U256::from_u64(2)), Some(U256::ZERO));
    assert_eq!(layer.writes.storage(&address, &U256::ONE), Some(U256::ONE));
    let diff = layer.finish();
    assert!(diff.destroyed.is_empty());
    assert!(diff.accounts[0].storage_wiped);
    assert_eq!(diff.accounts[0].storage, vec![(U256::ONE, U256::ONE)]);
}

#[cfg(test)]
#[test]
#[ignore = "requires the offline mainnet chain in SW_REPLAY_CHAIN"]
fn a_bad_header_anywhere_discards_the_whole_stride() {
    let fixture = std::env::var("SW_REPLAY_CHAIN").expect("offline chain file");
    let dir = std::env::temp_dir().join(format!("stride-{}-{}", std::process::id(), now_ns()));
    std::fs::create_dir(&dir).unwrap();
    let drill = ReplayDrill { stride: 32, ..ReplayDrill::default() };
    run_replay_chain(&fixture, dir.to_str().unwrap(), 32, 8, None, &drill);
    std::fs::remove_dir_all(dir).unwrap();
}
