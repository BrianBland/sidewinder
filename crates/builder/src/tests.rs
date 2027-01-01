use std::cell::RefCell;
use std::ops::Range;
use std::sync::Arc;

use evm::AccountInfo;
use evm::Address;
use evm::Database;
use evm::StateDiff;
use evm::B256;
use executor::Speculation;
use keyed::HashMap;
use sched::Crew;
use sched::Parked;
use sched::Read;
use txpool::Account;
use txpool::Code;
use txpool::Law;
use txpool::Limits;
use txpool::Pool;
use txpool::Vetted;
use u256::U256;

use crate::build;
use crate::cursor::largest_that;
use crate::derive;
use crate::extend;
use crate::vectors;
use crate::vectors::BASE_FEE;
use crate::vectors::CANDIDATES;
use crate::vectors::TIP_ORDER;
use crate::vectors::USERS;
use crate::Block;
use crate::BuildStats;
use crate::Cumulative;
use crate::DataLimits;
use crate::ParentHeader;
use crate::PayloadAttributes;
use crate::Proposal;
use crate::Site;

fn unhex(text: &[u8]) -> Vec<u8> {
    hex::decode(text).unwrap()
}

fn address(text: &str) -> Address {
    unhex(text.as_bytes()).try_into().unwrap()
}

fn hash(text: &str) -> B256 {
    unhex(text.as_bytes()).try_into().unwrap()
}

fn word(text: &str) -> U256 {
    U256::from_be_bytes(&hash(text))
}

fn law() -> Law {
    Law { chain_id: 8453, spec: executor::evm_spec_for(chainspec::Fork::Jovian).unwrap(), most_blobs: 0, gas_limit: 400_000_000, base_fee: BASE_FEE as u128, blob_fee: 0, rollup: true }
}

fn limits(by_arrival: bool) -> Limits {
    Limits { count: usize::MAX, bytes: usize::MAX, blob_count: usize::MAX, blob_bytes: usize::MAX, least_tip: 0, lifetime: 0, keeps_ready: true, by_arrival }
}

fn vetted(index: usize) -> Arc<Vetted> {
    Arc::new(txpool::vet_rollup(unhex(CANDIDATES[index].0), None, &law()).unwrap())
}

fn first_nonce(index: usize) -> u64 {
    CANDIDATES.iter().filter(|vector| vector.1 == CANDIDATES[index].1).map(|vector| vector.3).min().unwrap()
}

fn filled(order: &[usize], by_arrival: bool) -> Pool {
    let mut pool = Pool::new(law(), limits(by_arrival));
    for index in order.iter() {
        let account = Account { nonce: first_nonce(*index), balance: U256::MAX, code: Code::Empty };
        assert!(pool.insert(vetted(*index), Some(account), false).is_ok());
    }
    pool
}

fn by_arrival() -> Vec<usize> {
    let mut order: Vec<usize> = (0..CANDIDATES.len()).collect();
    order.sort_by_key(|index| CANDIDATES[*index].6);
    order
}

fn pop_order(pool: &mut Pool) -> Vec<u32> {
    let mut order: Vec<u32> = Vec::new();
    while let Some(pick) = pool.best() {
        let hash = pool.tx(pick.entry).unwrap().hash;
        order.push(CANDIDATES.iter().position(|vector| self::hash(vector.2) == hash).unwrap() as u32);
        pool.take(pick.sender);
    }
    pool.rewind();
    order
}

#[test]
fn candidates_carry_the_fields_the_node_reports() {
    for (index, vector) in CANDIDATES.iter().enumerate() {
        let raw = unhex(vector.0);
        let tx = vetted(index);
        assert!(tx.sender == address(vector.1));
        assert!(tx.hash == hash(vector.2));
        assert!(tx.nonce == vector.3);
        assert!(tx.gas_limit == vector.4);
        assert!(txpool::pay(tx.tip, tx.fee, BASE_FEE as u128) == Some(vector.5));
        assert!(tx.raw == raw);
        assert!(tx.size == fastlz::flz_compress_len(raw.as_slice()));
        assert!(tx.transfer == types::transfer_of(raw.as_slice()));
        assert!(tx.leaf == Some(types::ordered_leaves(&[raw.as_slice()])[0]));
    }
}

#[test]
fn heads_leave_the_pool_by_tip_then_arrival_within_nonce_chains() {
    let mut pool = filled(by_arrival().as_slice(), false);
    assert!(pop_order(&mut pool).as_slice() == TIP_ORDER);
    assert!(pop_order(&mut pool).as_slice() == TIP_ORDER);
}

#[test]
fn insertion_order_reproduces_the_block_order() {
    let all: Vec<usize> = (0..CANDIDATES.len()).collect();
    let order = pop_order(&mut filled(all.as_slice(), true));
    assert!(order.iter().map(|index| *index as usize).eq(all));
}

#[test]
fn a_pool_filled_between_picks_orders_like_one_filled_at_once() {
    let order = by_arrival();
    for split in 1..CANDIDATES.len() {
        let mut pool = filled(&order[..split], false);
        for _ in 0..split / 2 {
            let pick = pool.best().unwrap();
            pool.take(pick.sender);
        }
        for index in order[split..].iter() {
            assert!(pool.insert(vetted(*index), Some(Account { nonce: first_nonce(*index), balance: U256::MAX, code: Code::Empty }), false).is_ok());
        }
        pool.rewind();
        assert!(pop_order(&mut pool).as_slice() == TIP_ORDER);
    }
}

#[test]
fn the_room_for_data_is_the_largest_size_that_still_fits() {
    assert_eq!(largest_that(|_| false), None);
    assert_eq!(largest_that(|size| size == 0), Some(0));
    assert_eq!(largest_that(|_| true), Some(u32::MAX));
    for most in [1u32, 2, 99, 100, 777, 65_536, u32::MAX - 1] {
        assert_eq!(largest_that(|size| size <= most), Some(most));
    }
}

#[derive(Default)]
struct Window {
    accounts: HashMap<Address, AccountInfo>,
    slots: HashMap<(Address, [u64; 4]), U256>,
    codes: HashMap<B256, Vec<u8>>,
}

fn window() -> Window {
    let mut window = Window::default();
    let hashes: Vec<B256> = vectors::CODES
        .iter()
        .map(|code| {
            let code = unhex(code);
            let hash = keccak::keccak256(&code);
            window.codes.insert(hash, code);
            hash
        })
        .collect();
    for (owner, balance, nonce, code) in vectors::ACCOUNTS {
        let code_hash = code.checked_sub(1).map_or(evm::KECCAK_EMPTY, |at| hashes[at]);
        window.accounts.insert(address(owner), AccountInfo { balance: word(balance), nonce: *nonce, code_hash });
    }
    window.slots.extend(vectors::STORAGE.iter().map(|(owner, slot, value)| ((address(owner), word(slot).0), word(value))));
    window
}

impl node::Backing for &Window {
    fn account(&mut self, address: &Address) -> Option<AccountInfo> {
        self.accounts.get(address).copied()
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> U256 {
        self.slots.get(&(*address, slot.0)).copied().unwrap_or(U256::ZERO)
    }

    fn code(&mut self, code_hash: &B256) -> Vec<u8> {
        self.codes[code_hash].clone()
    }

    fn block_hash(&mut self, number: u64) -> B256 {
        panic!("the hash of block {} is not known", number)
    }
}

impl sched::Source for &Window {
    fn account(&mut self, address: &Address) -> Read<Option<AccountInfo>> {
        Read::Ready(node::Backing::account(self, address))
    }

    fn storage(&mut self, address: &Address, slot: &U256) -> Read<U256> {
        Read::Ready(node::Backing::storage(self, address, slot))
    }

    fn code(&mut self, code_hash: &B256) -> Read<Vec<u8>> {
        Read::Ready(node::Backing::code(self, code_hash))
    }

    fn block_hash(&mut self, _number: u64) -> Option<B256> {
        None
    }

    fn progress(&mut self, _wait: bool) -> bool {
        false
    }
}

fn on_site<T>(transactions: &[Vec<u8>], gas_limit: Option<u64>, data: DataLimits, then: impl FnOnce(&Site) -> T) -> T {
    let (parent, anchor) = (unhex(vectors::PARENT), unhex(vectors::ANCHOR));
    let (parent, anchor) = (types::decode_header(&parent).unwrap(), types::decode_header(&anchor).unwrap());
    let params = chainspec::decode_jovian_extra_data(anchor.extra_data).ok().unwrap();
    let transactions: Vec<&[u8]> = transactions.iter().map(Vec::as_slice).collect();
    then(&Site {
        config: &chainspec::BASE_MAINNET,
        parent: &ParentHeader {
            hash: parent.hash(),
            number: parent.number,
            timestamp: parent.timestamp,
            gas_limit: parent.gas_limit,
            gas_used: parent.gas_used,
            base_fee: parent.base_fee.map(|fee| fee.low_u64()),
            blob_gas_used: parent.blob_gas_used,
            extra_data: parent.extra_data,
        },
        attributes: &PayloadAttributes {
            timestamp: anchor.timestamp,
            prev_randao: anchor.mix_hash,
            fee_recipient: anchor.beneficiary,
            gas_limit: gas_limit.unwrap_or(anchor.gas_limit),
            eip1559_denominator: params.denominator,
            eip1559_elasticity: params.elasticity,
            min_base_fee: params.min_base_fee.unwrap(),
            parent_beacon_block_root: anchor.parent_beacon_block_root,
            sequencer_transactions: &transactions,
        },
        data,
    })
}

fn deposits() -> Vec<Vec<u8>> {
    vectors::DEPOSITS.iter().map(|raw| unhex(raw)).collect()
}

fn user(index: usize) -> Vec<u8> {
    unhex(CANDIDATES[index].0)
}

fn derived(window: &Window) -> (Block, StateDiff) {
    let transactions: Vec<Vec<u8>> = deposits().into_iter().chain((0..USERS).map(user)).collect();
    let built = on_site(&transactions, None, DataLimits::default(), |site| derive(site, node::Overlay::new(window), &evm::NoNatives).ok().unwrap());
    (built.block, built.state)
}

fn assert_is_the_anchor(block: &Block) {
    let anchor = unhex(vectors::ANCHOR);
    let anchor = types::decode_header(&anchor).unwrap();
    let mut header = block.header;
    (header.state_root, header.withdrawals_root) = (anchor.state_root, anchor.withdrawals_root.unwrap());
    assert_eq!(header.transactions_root, anchor.transactions_root);
    assert_eq!(header.receipts_root, anchor.receipts_root);
    assert_eq!(header.hash(), hash(vectors::ANCHOR_HASH));
    assert!(block.receipts().iter().map(|receipt| receipt.gas_used).eq(vectors::GAS_USED.iter().copied()));
}

#[derive(Clone, Copy)]
enum Answer {
    Full,
    WithoutEvery(usize),
    EachAlone,
}

struct Sequencer<'w> {
    window: &'w Window,
    crew: Crew<evm::NoNatives>,
    pool: Pool,
    deposits: Vec<Vec<u8>>,
    gas_limit: Option<u64>,
    data: DataLimits,
    layer: node::Overlay<&'w Window>,
    state: Cumulative,
    block: Option<Block>,
}

fn nothing() -> Cumulative {
    Cumulative::new(StateDiff { accounts: Vec::new(), destroyed: Vec::new(), code: Vec::new() })
}

impl<'w> Sequencer<'w> {
    fn new(window: &'w Window, users: Range<usize>) -> Sequencer<'w> {
        let mut sequencer = Sequencer {
            window,
            crew: Crew::new(Arc::new(Parked::new())),
            pool: Pool::new(law(), limits(true)),
            deposits: deposits(),
            gas_limit: None,
            data: DataLimits::default(),
            layer: node::Overlay::new(window),
            state: nothing(),
            block: None,
        };
        sequencer.offer(users);
        sequencer
    }

    fn offer(&mut self, users: Range<usize>) {
        for index in users {
            let tx = vetted(index);
            let account = self.window.accounts[&tx.sender];
            let known = Account { nonce: account.nonce, balance: account.balance, code: Code::Empty };
            assert!(self.pool.insert(tx, Some(known), false).is_ok());
        }
    }

    fn restart(&mut self) {
        (self.layer, self.state, self.block) = (node::Overlay::new(self.window), nothing(), None);
    }

    fn grow(&mut self, answer: Answer) -> BuildStats {
        let (crew, source, earlier) = (&self.crew, RefCell::new(self.window), self.state.writes());
        let ask = |proposal: &Proposal, range: Range<usize>| {
            let beneath = (if earlier.is_empty() { proposal.writes } else { earlier }, proposal.codes);
            crew.speculate(proposal.context.clone(), evm::NoNatives, beneath, &proposal.transactions[range.clone()], &proposal.senders[range], &source, 4).0
        };
        let mut speculate = |proposal: &Proposal| -> Vec<Option<Speculation>> {
            let count = proposal.transactions.len();
            match answer {
                Answer::Full => ask(proposal, 0..count),
                Answer::WithoutEvery(step) => ask(proposal, 0..count).into_iter().enumerate().map(|(at, one)| one.filter(|_| (at + 1) % step != 0)).collect(),
                Answer::EachAlone => (0..count).flat_map(|at| ask(proposal, at..at + 1)).collect(),
            }
        };
        let (pool, block) = (&mut self.pool, self.block.take());
        let layer = std::mem::replace(&mut self.layer, node::Overlay::new(self.window));
        let built = on_site(&self.deposits, self.gas_limit, self.data, |site| match block {
            None => build(site, layer, &evm::NoNatives, pool, &mut speculate),
            Some(block) => extend(site, layer, &evm::NoNatives, block, pool, &mut speculate),
        });
        let built = built.ok().unwrap();
        self.layer = built.db;
        self.layer.apply(&built.state);
        assert!(self.state.absorb(built.state));
        self.block = Some(built.block);
        built.stats
    }

    fn block(&self) -> &Block {
        self.block.as_ref().unwrap()
    }

    fn users(&self) -> Vec<usize> {
        let place = |raw: &[u8]| (0..USERS).find(|index| user(*index) == raw).unwrap();
        self.block().body.transactions().skip(vectors::DEPOSITS.len()).map(place).collect()
    }

    fn assert_holds_each_user_once(&self) {
        let mut users = self.users();
        users.sort();
        assert!(users.into_iter().eq(0..USERS));
    }
}

#[test]
fn a_derived_block_is_the_block_of_the_chain() {
    assert_is_the_anchor(&derived(&window()).0);
}

#[test]
fn a_block_grown_from_the_pool_is_the_block_of_the_chain() {
    let window = window();
    let (_, whole) = derived(&window);
    for cuts in [vec![USERS], vec![USERS / 3, 2 * USERS / 3, USERS], vec![vectors::PAIR + 1, vectors::PAIR + 1, USERS]] {
        let mut sequencer = Sequencer::new(&window, 0..0);
        let mut from = 0;
        for to in cuts {
            sequencer.offer(from..to);
            let stats = sequencer.grow(Answer::Full);
            assert_eq!((stats.planned, stats.committed, stats.stale, stats.unfinished), ((to - from) as u32, (to - from) as u32, 0, 0));
            from = to;
        }
        assert_is_the_anchor(sequencer.block());
        assert_eq!(sequencer.block().priority_fees, U256::from_u128(vectors::PRIORITY_FEES));
        let (mut grown, mut plain, mut summed) = (sequencer.layer, node::Overlay::new(&window), node::Overlay::new(&window));
        plain.apply(&whole);
        summed.apply(sequencer.state.diff());
        for account in whole.accounts.iter().chain(&sequencer.state.diff().accounts) {
            let expected = plain.basic(&account.address);
            assert_eq!(grown.basic(&account.address), expected);
            assert_eq!(summed.basic(&account.address), expected);
            for (slot, _) in account.storage.iter() {
                let expected = plain.storage(&account.address, slot);
                assert_eq!(grown.storage(&account.address, slot), expected);
                assert_eq!(summed.storage(&account.address, slot), expected);
            }
        }
    }
}

#[test]
fn what_speculation_missed_waits_and_goes_in_next() {
    let window = window();
    let cut = USERS / 3;
    let mut sequencer = Sequencer::new(&window, 0..cut);
    sequencer.grow(Answer::Full);
    sequencer.offer(cut..USERS);
    let first = sequencer.grow(Answer::WithoutEvery(5));
    let deferred = sequencer.pool.deferred();
    assert!(first.unfinished > 0 && first.committed > 0 && deferred > 0);
    let second = sequencer.grow(Answer::WithoutEvery(1));
    assert_eq!((second.committed, sequencer.pool.deferred()), (0, deferred));
    sequencer.grow(Answer::Full);
    assert_eq!(sequencer.pool.deferred(), 0);
    sequencer.assert_holds_each_user_once();
}

#[test]
fn a_stale_speculation_waits_and_is_told_from_an_unfinished_one() {
    let window = window();
    let pair = vectors::PAIR;
    let mut sequencer = Sequencer::new(&window, 0..pair);
    sequencer.grow(Answer::Full);
    sequencer.offer(pair..pair + 2);
    let mut seen = Vec::new();
    for answer in [Answer::EachAlone, Answer::WithoutEvery(1), Answer::EachAlone] {
        let stats = sequencer.grow(answer);
        seen.push((stats.committed, stats.stale, stats.unfinished, sequencer.pool.deferred()));
    }
    assert_eq!(seen, [(1, 1, 0, 1), (0, 0, 1, 1), (1, 0, 0, 0)]);
}

#[test]
fn the_pool_gives_a_second_block_what_it_gave_the_first() {
    let window = window();
    let mut sequencer = Sequencer::new(&window, 0..USERS);
    for _ in 0..2 {
        sequencer.restart();
        sequencer.grow(Answer::Full);
        assert_is_the_anchor(sequencer.block());
    }
}

#[test]
fn a_transaction_that_can_never_run_leaves_the_pool() {
    let window = window();
    let mut sequencer = Sequencer::new(&window, 0..USERS);
    let model = vetted(0);
    let broken = Vetted { raw: vec![2, 0xc0], hash: [7; 32], sender: [9; 20], nonce: 0, cost: U256::from_u64(1), leaf: None, authorities: Vec::new(), sidecar: None, size: 2, transfer: None, ..Arc::into_inner(model).unwrap() };
    let rich = Account { nonce: 0, balance: U256::MAX, code: Code::Empty };
    assert!(sequencer.pool.insert(Arc::new(broken), Some(rich), false).is_ok());
    assert!(sequencer.pool.holds(&[7; 32]));
    let stats = sequencer.grow(Answer::Full);
    assert_eq!((stats.planned, stats.committed), (USERS as u32 + 1, USERS as u32));
    assert!(!sequencer.pool.holds(&[7; 32]));
    assert_is_the_anchor(sequencer.block());
}

#[test]
fn data_limits_keep_transactions_out_of_a_block_and_in_the_pool() {
    let window = window();
    let mut sequencer = Sequencer::new(&window, 0..USERS);
    sequencer.data.transaction = Some(1);
    sequencer.grow(Answer::Full);
    assert!(sequencer.users().is_empty());
    assert_eq!(sequencer.pool.len(), USERS);
    let mut sequencer = Sequencer::new(&window, 0..USERS);
    sequencer.data.block = Some(250);
    sequencer.grow(Answer::Full);
    assert!(!sequencer.users().is_empty() && sequencer.users().len() < USERS);
    assert_eq!(sequencer.pool.len(), USERS);
}

#[test]
fn a_full_block_passes_what_does_not_fit_and_takes_what_does() {
    let window = window();
    let mut sequencer = Sequencer::new(&window, 0..0);
    sequencer.grow(Answer::Full);
    sequencer.offer(0..USERS);
    sequencer.gas_limit = Some(vectors::SMALL_GAS_LIMIT);
    sequencer.grow(Answer::Full);
    assert_eq!(sequencer.users(), vectors::WITHIN_SMALL_GAS_LIMIT);
    assert_eq!(sequencer.block().header.gas_used, vectors::SMALL_GAS_USED);
}

#[test]
fn the_data_footprint_of_a_block_stays_within_its_gas_limit() {
    let window = window();
    let grown = |gas_limit: Option<u64>| {
        let mut sequencer = Sequencer::new(&window, 0..0);
        sequencer.deposits[0].last_chunk_mut::<2>().unwrap().copy_from_slice(&10_000u16.to_be_bytes());
        sequencer.grow(Answer::Full);
        sequencer.offer(0..USERS);
        sequencer.gas_limit = gas_limit;
        sequencer.grow(Answer::Full);
        assert_eq!(sequencer.pool.len(), USERS);
        (sequencer.users().len(), sequencer.block().header.blob_gas_used.unwrap())
    };
    let (_, whole) = grown(None);
    assert_eq!(grown(Some(whole)), (USERS, whole));
    let (users, used) = grown(Some(whole - 1));
    assert!(users == USERS - 1 && used < whole);
}

#[test]
fn a_transaction_that_cannot_pay_for_its_data_waits_with_its_whole_cost_known() {
    let mut window = window();
    let poor = vetted(0);
    window.accounts.get_mut(&poor.sender).unwrap().balance = poor.cost;
    let mut sequencer = Sequencer::new(&window, 0..USERS);
    let stats = sequencer.grow(Answer::Full);
    assert_eq!(stats.doubted, [poor.sender]);
    assert!(!sequencer.users().contains(&0) && sequencer.pool.holds(&poor.hash));
    sequencer.restart();
    let again = sequencer.grow(Answer::Full);
    assert_eq!((again.planned, again.doubted.len()), (stats.planned - 1, 0));
}
