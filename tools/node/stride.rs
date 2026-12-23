use super::*;
use evm::{AccountDiff, StateDiff};
use sched::{Fetch, Lens, Sight, Source};
use std::rc::Rc;
use std::sync::Arc;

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
}

impl Layer {
    fn push(&mut self, number: u64, hash: B256, diff: StateDiff) {
        let writes = Arc::get_mut(&mut self.writes).expect("stride lens still in use");
        writes.hashes.insert(number, hash);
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

pub fn serial(run: &mut CoilRun, chain: &chainspec::ChainConfig, natives: &Natives, header: &ExecHeader, body: &[u8], senders: Option<&[Address]>, layer: &Layer) -> Result<(BlockReport, StateDiff), Stop> {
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

pub fn execute(run: &mut CoilRun, chain: &chainspec::ChainConfig, inputs: Vec<Input>, mut prepare: impl FnMut(&mut CoilRun, usize, u64, &B256) -> Option<Vec<Address>>) -> Result<Vec<Checked>, Stop> {
    let mut layer = Layer::default();
    let total = inputs.len();
    let mut checked = Vec::with_capacity(total);
    let mut entered = now_ns();
    let mut passer = None;
    let reading = run.store.read_undisturbed();
    for (at, input) in inputs.into_iter().enumerate() {
        let Input { header, hash, body } = input;
        let senders = prepare(run, at, header.number, &hash);
        let natives = natives_for(chain, header.timestamp);
        entered = now_ns();
        let (report, diff) = coil_execute(run, chain, &natives, &header, body, senders.as_deref(), Some(&layer))?;
        if !report.verified() {
            return Err(Stop::Block(format!("verification mismatch at {}", header.number)));
        }
        let changed = diff.accounts.iter().any(|account| account.address == MESSAGE_PASSER) || diff.destroyed.contains(&MESSAGE_PASSER);
        if changed && checked.is_empty() {
            return Ok(Vec::new());
        }
        if !changed && chain.is_active(chainspec::Fork::Isthmus, header.timestamp) {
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
        layer.push(header.number, hash, diff);
        checked.push(Checked { header, hash, transactions: report.transactions, elapsed: now_ns() - entered });
        if changed || at + 1 == total {
            break;
        }
        run.exec_settle_nanos += run.store.stats().settle_nanos - run.exec_settle_mark;
    }
    drop(reading);
    let diff = layer.finish();
    for account in &diff.accounts {
        if account.storage_wiped && run.store.account(&account.address).map_err(|error| Stop::Node(format!("renewed account {:?}", error)))?.is_some_and(|old| old.storage_root != coil::EMPTY_STORAGE_ROOT) {
            return Err(Stop::Block("recreated account with stored slots".into()));
        }
    }
    let (last, earlier) = checked.split_last_mut().expect("stride has blocks");
    let natives = natives_for(chain, last.header.timestamp);
    coil_commit(run, chain, &natives, &last.header, &last.hash, &[], None, &diff, false, entered, None, earlier)?;
    last.elapsed = now_ns() - entered;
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

    pub fn check(&mut self, chain: &chainspec::ChainConfig, blocks: &[(B256, ExecHeader, Vec<u8>, Vec<Address>)], width: usize) {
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
                let (report, _) = coil_block(&mut self.run, chain, &natives, header, hash, body, Some(senders), false).unwrap_or_else(|error| panic!("{}", error.reason()));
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
