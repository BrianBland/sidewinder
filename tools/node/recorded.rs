use super::*;
use follow::tail::{BlockChanges, UndoneChanges};
use rpc_service::{Commit, CommittedBlock, InitialBlock, Rewind, RpcConfig, RpcService};
use types::Header;

const PAGES: usize = 1 << 16;
const ROOT_ARENA: usize = 256 << 20;
const OMMERS: B256 = [0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47];

#[derive(Default)]
pub(super) struct ReplayDrill {
    pub(super) skip: usize,
    pub(super) wait_ms: u64,
    pub(super) linger_ms: u64,
    pub(super) pace_ms: u64,
    pub(super) rewind_every: usize,
    pub(super) rewind_depth: usize,
    pub(super) undo_blocks: Option<usize>,
    pub(super) safe_lag: u64,
}

struct Taped {
    header: Header<'static>,
    transactions: Vec<Vec<u8>>,
}

struct Tape {
    blocks: Vec<Taped>,
    hashes: HashMap<u64, B256>,
    before: coil::ChangeSet,
}

fn address(text: &str) -> Address {
    unhex(text).try_into().ok().or_stop("a recorded address")
}

fn number(text: &str) -> u64 {
    text.parse().or_stop("a recorded number")
}

fn encoded(header: &Header) -> (Vec<u8>, ExecHeader) {
    let mut raw = Vec::new();
    header.encode(&mut raw);
    let read = node::parse_header(&raw).or_stop("a recorded header");
    (raw, read)
}

impl Tape {
    fn read(path: &str, limit: usize) -> Tape {
        let text = std::fs::read_to_string(path).or_stop("replay chain file");
        let mut codes: Vec<(B256, Vec<u8>)> = Vec::new();
        let mut blocks: Vec<Taped> = Vec::new();
        let mut accounts: HashMap<Address, Option<coil::AccountValue>> = HashMap::default();
        let mut slots: HashMap<(Address, B256), U256> = HashMap::default();
        let mut hashes: HashMap<u64, B256> = HashMap::default();
        for line in text.lines() {
            match line.split(' ').collect::<Vec<&str>>().as_slice() {
                ["code", bytes, ..] => {
                    let bytes = unhex(bytes);
                    codes.push((keccak::keccak256(&bytes), bytes));
                }
                ["block", ..] if limit > 0 && blocks.len() == limit => break,
                ["block", at, timestamp, gas_limit, base_fee, coinbase, prevrandao, parent, beacon, ..] => blocks.push(Taped {
                    header: Header {
                        parent_hash: unhex32(parent), ommers_hash: OMMERS, beneficiary: address(coinbase),
                        state_root: [0; 32], transactions_root: [0; 32], receipts_root: [0; 32], logs_bloom: [0; 256],
                        difficulty: U256::ZERO, number: number(at), gas_limit: number(gas_limit), gas_used: 0, timestamp: number(timestamp),
                        extra_data: &[], mix_hash: unhex32(prevrandao), nonce: [0; 8],
                        base_fee: Some(U256::from_be_bytes(&unhex32(base_fee))),
                        withdrawals_root: Some(coil::EMPTY_STORAGE_ROOT), blob_gas_used: Some(0), excess_blob_gas: Some(0),
                        parent_beacon_block_root: Some(if *beacon == "-" { [0; 32] } else { unhex32(beacon) }),
                        requests_hash: None, block_access_list_hash: None, slot_number: None,
                    },
                    transactions: Vec::new(),
                }),
                ["tx", raw, ..] => blocks.last_mut().or_stop("a transaction before the first block").transactions.push(unhex(raw)),
                ["absent", owner, ..] => {
                    accounts.entry(address(owner)).or_insert(None);
                }
                ["account", owner, balance, nonce, code, ..] => {
                    accounts.entry(address(owner)).or_insert_with(|| Some(coil::AccountValue {
                        balance: U256::from_be_bytes(&unhex32(balance)),
                        nonce: number(nonce),
                        code_hash: code.strip_prefix('@').map_or(KECCAK_EMPTY, |at| codes.get(number(at) as usize).or_stop("a recorded code").0),
                        storage_root: coil::EMPTY_STORAGE_ROOT,
                    }));
                }
                ["storage", owner, slot, value, ..] => {
                    slots.entry((address(owner), unhex32(slot))).or_insert_with(|| U256::from_be_bytes(&unhex32(value)));
                }
                ["blockhash", at, hash, ..] => {
                    hashes.entry(number(at)).or_insert_with(|| unhex32(hash));
                }
                _ => {}
            }
        }
        let mut codes: HashMap<B256, Vec<u8>> = codes.into_iter().collect();
        let mut before = coil::ChangeSet::new();
        for (owner, value) in accounts.iter().filter_map(|(owner, value)| Some((owner, value.as_ref()?))) {
            before.set_account(owner, value);
            if let Some(code) = codes.remove(&value.code_hash) {
                before.add_code(&value.code_hash, &code);
            }
        }
        for ((owner, slot), value) in slots.iter().filter(|((owner, _), value)| !value.is_zero() && matches!(accounts.get(owner), Some(Some(_)))) {
            before.set_slot(owner, slot, *value);
        }
        Tape { blocks, hashes, before }
    }
}

struct Player<'a> {
    drill: &'a ReplayDrill,
    chain: &'static chainspec::ChainConfig,
    store: coil::Store,
    roots: rootd::RootState,
    parked: std::sync::Arc<sched::Parked>,
    crew: sched::Crew<Natives>,
    workers: usize,
    anchor: u64,
    hashes: HashMap<u64, B256>,
    heads: Vec<(B256, ExecHeader)>,
    rpc: Option<RpcService>,
}

impl<'a> Player<'a> {
    fn open(directory: &str, tape: &mut Tape, workers: usize, drill: &'a ReplayDrill) -> (Player<'a>, B256) {
        let first = &tape.blocks.first().or_stop("a replay chain without blocks").header;
        let (anchor, hash) = (first.number - 1, first.parent_hash);
        let _ = std::fs::remove_dir_all(directory);
        std::fs::create_dir_all(directory).or_stop("replay datadir");
        let mut config = coil::Config::new();
        config.pool_pages = PAGES;
        config.checkpoint_blocks = 64;
        config.backing = sysraw::PageBacking::Transparent;
        config.undo_blocks = drill.undo_blocks.unwrap_or(config.undo_blocks);
        let mut store = coil::Store::create(format!("{}/coil", directory).as_bytes(), config).or_stop("replay store");
        let mut roots = rootd::RootState::empty(rootd::Config { arena_bytes: ROOT_ARENA, backing: sysraw::PageBacking::Transparent, ..rootd::Config::new() }).or_stop("replay roots");
        let root = roots.apply(&mut store, &mut tape.before, anchor).or_stop("first root");
        store.commit(&coil::BlockInfo { number: anchor, hash, parent_hash: [0; 32] }, &mut tape.before).or_stop("first commit");
        roots.advance(&mut store, 0).or_stop("first tries");
        store.checkpoint().or_stop("first checkpoint");
        let mut hashes = std::mem::take(&mut tape.hashes);
        hashes.insert(anchor, hash);
        let parked = std::sync::Arc::new(sched::Parked::new());
        let crew = sched::Crew::new(std::sync::Arc::clone(&parked));
        (Player { drill, chain: chainspec::chain_config_by_id(8453).or_stop("base chain"), store, roots, parked, crew, workers, anchor, hashes, heads: Vec::new(), rpc: None }, root)
    }

    fn serve(&mut self, config: RpcConfig, header: Option<Header>) {
        let head = self.store.head();
        let (header_rlp, header) = header.as_ref().map(encoded).unzip();
        let shelves = archive::open_history(&config.history_directory, self.chain.chain_id, config.history_disk_bytes, &self.store, &self.hashes);
        let initial = InitialBlock { number: head.number, hash: head.hash, header_rlp, body: None, hashes: self.hashes.clone() };
        let service = RpcService::start(&mut self.store, self.roots.lookout(), network::Network::Base(self.chain), initial, config, shelves).or_stop("replay rpc");
        std::thread::sleep(std::time::Duration::from_millis(self.drill.wait_ms));
        self.rpc = Some(service);
    }

    fn rewind(&mut self, depth: usize) {
        self.heads.truncate(self.heads.len() - depth);
        let (hash, header) = self.heads.last().or_stop("a block to go back to").clone();
        let first_lsn = self.store.lsn() + 1;
        let (mut changes, mut undone) = (coil::ChangeSet::new(), UndoneChanges::new());
        self.store.undo_changes(depth, &mut changes).or_stop("replay undo");
        undone.add(&changes);
        self.roots.apply(&mut self.store, &mut changes, header.number).or_stop("replay undo root");
        for _ in 0..depth {
            self.store.unwind().or_stop("replay unwind");
        }
        self.hashes.retain(|number, _| *number <= header.number);
        if let Some(rpc) = &self.rpc {
            let version = self.roots.take_olds().version;
            rpc.rewind(Rewind { first_lsn, last_lsn: self.store.lsn(), hash, header, header_rlp: Vec::new(), undone, version, hashes: self.hashes.clone(), safe: None, finalized: None });
        }
    }

    fn play(&mut self, block: &Taped, next: Option<&Taped>) {
        let raws: Vec<&[u8]> = block.transactions.iter().map(Vec::as_slice).collect();
        let senders: Vec<Address> = executor::recover_senders(&raws).into_iter().map(|sender| sender.or_stop("a recorded signature")).collect();
        let body_rlp = engine::block_body(&raws);
        let mut header = Header { transactions_root: types::ordered_trie_root(&raws), ..block.header };
        let running = self.rpc.as_ref().map(RpcService::block_running);
        let began = now_ns();
        self.parked.wake();
        self.parked.clear();
        let source = std::cell::RefCell::new(follow::CoilSource::new(&mut self.store, &self.hashes));
        let (report, diff, _) = follow::execute_parallel(self.chain, &self.crew, &source, &natives_for(self.chain, header.timestamp), &encoded(&header).1, node::Body::Encoded(&body_rlp), Senders::Known(&senders), self.workers).or_stop("replay execution");
        finish_reads(source.into_inner());
        let executed = now_ns();
        let mut changes = coil::ChangeSet::new();
        follow::changes_from_diff(&diff, &mut changes);
        header.gas_used = report.gas_used;
        header.receipts_root = report.computed_receipts_root;
        for receipt in &report.receipts {
            types::bloom_union(&mut header.logs_bloom, &executor::bloom_of(&receipt.logs));
        }
        header.state_root = self.roots.apply(&mut self.store, &mut changes, header.number).or_stop("replay root");
        let rooted = now_ns();
        let (header_rlp, read) = encoded(&header);
        let hash = next.map_or_else(|| header.hash(), |next| next.header.parent_hash);
        self.store.commit(&coil::BlockInfo { number: header.number, hash, parent_hash: header.parent_hash }, &mut changes).or_stop("replay commit");
        self.roots.advance(&mut self.store, 0).or_stop("replay tries");
        self.hashes.insert(header.number, hash);
        self.heads.push((hash, read.clone()));
        metrics::committed(&read, [executed - began, rooted - executed, now_ns() - rooted], false, &self.store.stats());
        let lagging = |times: u64| (self.drill.safe_lag > 0).then(|| header.number.saturating_sub(times * self.drill.safe_lag).max(self.anchor));
        let Some(rpc) = &self.rpc else { return };
        drop(running);
        let committed = CommittedBlock {
            hash, header: read, header_rlp, body_rlp,
            access_list: Vec::new(),
            receipts: crate::chain::receipts_of(report.receipts),
            senders: Some(senders),
            changes: BlockChanges::new(diff),
        };
        rpc.commit(vec![committed], Commit {
            lsn: self.store.lsn(),
            record: if rpc.keeps_state() { self.store.last_record().to_vec() } else { Vec::new() },
            olds: self.roots.take_olds(),
            safe: lagging(1), finalized: lagging(2), syncing: None,
        });
    }
}

pub(super) fn run_replay_chain(path: &str, datadir: &str, limit: usize, workers: usize, mut serving: Option<RpcConfig>, drill: &ReplayDrill) {
    let mut tape = Tape::read(path, limit);
    let (mut player, root) = Player::open(&format!("{}/replay-chain", datadir), &mut tape, workers, drill);
    if let Some(config) = serving.take_if(|_| drill.skip == 0) {
        let first = &tape.blocks[0].header;
        player.serve(config, Some(Header { parent_hash: [0; 32], number: first.number - 1, timestamp: first.timestamp - 1, state_root: root, transactions_root: coil::EMPTY_STORAGE_ROOT, ..*first }));
    }
    let began = now_ns();
    let mut until_rewind = drill.rewind_every;
    while player.heads.len() < tape.blocks.len() {
        if drill.rewind_every > 0 && until_rewind == 0 && player.heads.len() > drill.rewind_depth {
            until_rewind = drill.rewind_every + drill.rewind_depth;
            player.rewind(drill.rewind_depth);
        }
        until_rewind = until_rewind.saturating_sub(1);
        std::thread::sleep(std::time::Duration::from_millis(drill.pace_ms));
        let at = player.heads.len();
        player.play(&tape.blocks[at], tape.blocks.get(at + 1));
        if let Some(config) = serving.take_if(|_| player.heads.len() == drill.skip) {
            player.serve(config, None);
        }
    }
    println!("F\treplay\tblocks={}\twall_ms={}", tape.blocks.len(), (now_ns() - began) / 1_000_000);
    std::thread::sleep(std::time::Duration::from_millis(drill.linger_ms));
    if let Some(rpc) = player.rpc {
        rpc.shutdown();
    }
}
