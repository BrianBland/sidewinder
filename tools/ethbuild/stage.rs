use std::sync::Arc;
use std::time::{Duration, Instant};

use ethbuilder::{Climbed, Ground, Lost};
use ethmaker::{Built, Maker, Settings};
use ethereum::Intent;
use ethsim::{address_of, Chain, Crowd, Era, Mood, World};
use evm::{AccountInfo, Address, FrozenCode, NoNatives, B256};
use poolservice::Door;
use sched::StateReader;
use txpool::{Account, Accounts, Code, Law, Limits, Step};
use u256::U256;

pub const RECIPIENT: Address = [0xfe; 20];

pub struct Plot(pub Arc<World>);

impl StateReader for Plot {
    fn account(&self, address: &Address) -> Option<Option<AccountInfo>> {
        self.0.account(address)
    }

    fn storage(&self, address: &Address, slot: &U256) -> Option<U256> {
        self.0.storage(address, slot)
    }

    fn code(&self, code_hash: &B256) -> Option<Vec<u8>> {
        self.0.code(code_hash)
    }

    fn block_hash(&self, number: u64) -> Option<B256> {
        self.0.block_hash(number)
    }

    fn has_storage(&self, address: &Address) -> bool {
        self.0.has_storage(address)
    }

    fn image(&self, code_hash: &B256) -> Option<Arc<FrozenCode>> {
        self.0.image(code_hash)
    }

    fn publish(&self, code_hash: &B256, image: FrozenCode) {
        self.0.publish(code_hash, image);
    }
}

impl Ground for Plot {
    fn climb(&self, account: &B256, slots: &[B256]) -> Result<Climbed, Lost> {
        let path = self.0.climb(account, slots);
        Ok(Climbed { storage_root: path.storage_root, nodes: path.nodes, slots: path.slots })
    }
}

pub struct Ledger(pub Arc<World>);

impl Accounts for Ledger {
    fn account(&mut self, address: &Address) -> Option<Account> {
        let info = self.0.info(address).unwrap_or(AccountInfo::EMPTY);
        let code = match self.0.code_of(address) {
            None | Some([]) => Code::Empty,
            Some(code) if code.starts_with(&[0xef, 0x01, 0x00]) => Code::Delegated,
            Some(_) => Code::Contract,
        };
        Some(Account { nonce: info.nonce, balance: info.balance, code })
    }
}

fn law_after(chain: &Chain) -> Law {
    let (base_fee, blob_fee) = chain.next_fees().expect("fees");
    let rules = ethereum::Rules::at(chain.config, chain.timestamp + 12).expect("rules");
    let gas_limit = types::decode_header(&chain.header).expect("header").gas_limit;
    Law { chain_id: chain.config.chain_id, spec: rules.spec, most_blobs: rules.blobs.max as usize, cell_proofs: rules.fork >= chainspec::EthereumFork::Osaka, gas_limit, base_fee, blob_fee, rollup: false }
}

pub fn door_of(chain: &Chain) -> Door {
    let door = Door::new(law_after(chain), Limits::usual());
    door.set_follows(true);
    door
}

fn intent_after(chain: &Chain, era: Era, salt: u8) -> Intent {
    let parent = types::decode_header(&chain.header).expect("header");
    Intent {
        timestamp: chain.timestamp + 12,
        prev_randao: [salt; 32],
        fee_recipient: RECIPIENT,
        withdrawals: (0..16).map(|index| payload::Withdrawal { index: 100 * chain.number + index, validator_index: index, address: address_of(index as u32), amount: 9 + index }).collect(),
        parent_beacon_block_root: [salt ^ 1; 32],
        slot_number: (era == Era::Amsterdam).then(|| parent.slot_number.unwrap_or(0) + 1),
        gas_target: parent.gas_limit,
        extra_data: Vec::new(),
    }
}

pub struct Stage {
    pub era: Era,
    pub chain: Chain,
    pub crowd: Crowd,
    pub door: Door,
    pub maker: Maker<Plot, NoNatives>,
    turn: u64,
}

impl Stage {
    pub fn new(era: Era, mood: Mood, seed: u64, gas_limit: u64, people: u32, copies: u8, workers: usize) -> Stage {
        let chain = Chain::begin(era, gas_limit, Chain::people(people, copies));
        let mut crowd = Crowd::new(seed, people, copies, mood);
        crowd.with_cells = era != Era::Prague;
        let door = door_of(&chain);
        let settings = Settings { config: chain.config, workers, slot_seconds: 12, extra_data: b"sample".to_vec(), gas_target: None, least_tip: 0, worker_starts: || (), render: |_| Vec::new() };
        let maker = Maker::start(settings, door.clone(), NoNatives).expect("threads");
        let stage = Stage { era, chain, crowd, door, maker, turn: 0 };
        stage.follow(&World::default(), Vec::new());
        stage
    }

    fn follow(&self, before: &World, included: Vec<B256>) {
        let after = &self.chain.world;
        let mut touched: Vec<Address> = Vec::new();
        after.each(|address, info, _, _| touched.extend(Some(*address).filter(|_| before.info(address) != Some(*info))));
        before.each(|address, _, _, _| touched.extend(Some(*address).filter(|_| after.info(address).is_none())));
        let step = Step { law: law_after(&self.chain), height: self.chain.number, head: self.chain.hash, finalized: self.chain.number - 1, included, touched, returned: Vec::new() };
        self.door.follow(&mut Ledger(Arc::clone(after)), step);
    }

    pub fn fill(&mut self, count: usize) -> (usize, Duration) {
        let mut raws = Vec::with_capacity(count);
        let mut nonces: keyed::HashMap<u32, u64> = keyed::HashMap::default();
        for _ in 0..count {
            let who = self.crowd.someone();
            let address = address_of(who);
            let nonce = nonces.entry(who).or_insert_with(|| self.door.next_nonce(&address).unwrap_or_else(|| self.chain.world.info(&address).map_or(0, |info| info.nonce)));
            raws.push(self.crowd.draw(who, *nonce));
            *nonce += 1;
        }
        self.offer(raws)
    }

    pub fn offer(&self, raws: Vec<Vec<u8>>) -> (usize, Duration) {
        let mut ledger = Ledger(Arc::clone(&self.chain.world));
        let before = self.door.status().accepted;
        let began = Instant::now();
        for some in raws.chunks(2_048) {
            self.door.offer(some.iter().map(|raw| txpool::Arrival { peer: 1, raw: raw.clone(), cells: None }).collect());
            while self.door.serve_plain(&mut ledger, Duration::ZERO) + self.door.serve_blobs(&mut ledger, Duration::ZERO) > 0 {}
        }
        ((self.door.status().accepted - before) as usize, began.elapsed())
    }

    pub fn stand(&self) {
        self.maker.stand(Arc::new(Plot(Arc::clone(&self.chain.world))), self.chain.header.clone(), self.chain.hash);
    }

    pub fn intent(&self) -> Intent {
        intent_after(&self.chain, self.era, self.turn as u8)
    }

    pub fn order(&mut self) -> [u8; 8] {
        self.order_as(self.intent())
    }

    pub fn order_as(&mut self, intent: Intent) -> [u8; 8] {
        self.turn += 1;
        let id = self.turn.to_be_bytes();
        self.maker.order(id, self.chain.hash, intent);
        id
    }

    pub fn judge(&self, built: &Built, coinbase: &Address) -> ethsim::Verdict {
        let raws: Vec<&[u8]> = built.transactions.iter().map(|tx| tx.raw.as_slice()).collect();
        let senders: Vec<Address> = built.transactions.iter().map(|tx| tx.sender).collect();
        let verdict = self.chain.judge(&built.header, &raws, &senders, &built.withdrawals, built.list.as_deref(), coinbase).unwrap_or_else(|reason| panic!("a built block is refused: {reason}"));
        assert!((*coinbase != RECIPIENT || verdict.paid == built.value) && verdict.chain.hash == built.hash, "the value is not what the fee recipient got");
        verdict
    }

    pub fn go_on(&mut self, built: &Built, chain: Chain) {
        let before = std::mem::replace(&mut self.chain, chain).world;
        self.follow(&before, built.transactions.iter().map(|tx| tx.hash).collect());
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        self.maker.close();
    }
}

#[track_caller]
pub fn until(maker: &Maker<Plot, NoNatives>, id: &[u8; 8], enough: impl Fn(&Built) -> bool) -> (Arc<Built>, Duration) {
    within(maker, id, Duration::from_secs(20), enough).expect("no block came")
}

pub fn within(maker: &Maker<Plot, NoNatives>, id: &[u8; 8], most: Duration, enough: impl Fn(&Built) -> bool) -> Option<(Arc<Built>, Duration)> {
    let began = Instant::now();
    loop {
        if let Some(best) = maker.best(id).filter(|best| enough(best)) {
            return Some((best, began.elapsed()));
        }
        if began.elapsed() > most {
            return None;
        }
        std::thread::sleep(Duration::from_micros(50));
    }
}
