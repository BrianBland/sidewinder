use keyed::HashMap;

use builder::BuildResult;
use builder::BuildSettings;
use builder::BuiltBlock;
use builder::Clock;
use builder::Outcome;
use builder::ParentHeader;
use builder::PayloadAttributes;
use builder::PlanOrder;
use builder::Pool;
use builder::RejectReason;
use builder::RootHook;
use builder::SealRoots;
use chainspec::ChainConfig;
use evm::Address;
use evm::StateDiff;
use evm::B256;
use executor::BlockInput;
use executor::Senders;
use u256::U256;

use crate::arrival::arrival_ms;
use crate::arrival::ArrivalModel;
use crate::probe::SimProbe;
use crate::state::WindowDb;

pub struct ActualBlock<'a> {
    pub number: u64,
    pub hash: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
    pub timestamp_ms: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub base_fee: u64,
    pub blob_gas_used: Option<u64>,
    pub extra_data: &'a [u8],
    pub miner: Address,
    pub mix_hash: B256,
    pub parent_beacon_block_root: Option<B256>,
    pub state_root: B256,
    pub withdrawals_root: B256,
    pub receipts_root: B256,
    pub transactions_root: B256,
    pub transactions: &'a [&'a [u8]],
    pub senders: &'a [Address],
}

pub struct KnownRoots {
    pub roots: SealRoots,
}

impl RootHook for KnownRoots {
    fn roots(&mut self, _state: &StateDiff) -> Option<SealRoots> {
        Some(self.roots)
    }
}

pub fn sequencer_count(transactions: &[&[u8]]) -> usize {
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

pub fn parent_of<'a>(parent: &ActualBlock<'a>) -> ParentHeader<'a> {
    ParentHeader {
        hash: parent.hash,
        number: parent.number,
        timestamp: parent.timestamp,
        gas_limit: parent.gas_limit,
        gas_used: parent.gas_used,
        base_fee: Some(parent.base_fee),
        blob_gas_used: parent.blob_gas_used,
        extra_data: parent.extra_data,
    }
}

pub fn attributes_of<'a>(block: &ActualBlock<'a>) -> Option<PayloadAttributes<'a>> {
    let params = match chainspec::decode_jovian_extra_data(block.extra_data) {
        Ok(params) => params,
        Err(_) => return None,
    };
    let min_base_fee = match params.min_base_fee {
        Some(min_base_fee) => min_base_fee,
        None => 0,
    };
    let sequencer = sequencer_count(block.transactions);
    Some(PayloadAttributes {
        timestamp: block.timestamp,
        prev_randao: block.mix_hash,
        fee_recipient: block.miner,
        gas_limit: block.gas_limit,
        eip1559_denominator: params.denominator,
        eip1559_elasticity: params.elasticity,
        min_base_fee,
        parent_beacon_block_root: block.parent_beacon_block_root,
        sequencer_transactions: &block.transactions[0..sequencer],
        no_tx_pool: false,
    })
}

pub fn fill_pool(pool: &mut Pool, blocks: &[&ActualBlock], model: &ArrivalModel) -> usize {
    let mut inserted: usize = 0;
    let mut at: usize = 0;
    while at < blocks.len() {
        let block = blocks[at];
        let mut index = sequencer_count(block.transactions);
        while index < block.transactions.len() {
            let raw = block.transactions[index];
            let hash = keccak::keccak256(raw);
            let arrival = arrival_ms(model, block.timestamp_ms, &hash);
            match pool.insert_recovered(raw, &block.senders[index], arrival) {
                Ok(_) => {
                    inserted += 1;
                }
                Err(_) => {}
            }
            index += 1;
        }
        at += 1;
    }
    inserted
}

pub fn replay_settings() -> BuildSettings {
    BuildSettings {
        order: PlanOrder::Insertion,
        visible_until: 0xffff_ffff_ffff_ffff,
        gas_limit_cap: None,
        max_uncompressed_block_size: None,
        max_da_tx_size: None,
        max_da_block_size: None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reexecution {
    pub executed: bool,
    pub gas_used_matches: bool,
    pub receipts_root_matches: bool,
    pub logs_bloom_matches: bool,
    pub blob_gas_used_matches: bool,
    pub receipts_match: bool,
    pub state_matches: bool,
}

impl Reexecution {
    pub fn identical(&self) -> bool {
        self.executed
            && self.gas_used_matches
            && self.receipts_root_matches
            && self.logs_bloom_matches
            && self.blob_gas_used_matches
            && self.receipts_match
            && self.state_matches
    }
}

fn same_slots(left: &[(U256, U256)], right: &[(U256, U256)]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut known: HashMap<[u64; 4], [u64; 4]> = HashMap::default();
    let mut index: usize = 0;
    while index < right.len() {
        let (slot, value) = right[index];
        known.insert(slot.0, value.0);
        index += 1;
    }
    index = 0;
    while index < left.len() {
        let (slot, value) = left[index];
        match known.get(&slot.0) {
            Some(found) => {
                if *found != value.0 {
                    return false;
                }
            }
            None => return false,
        }
        index += 1;
    }
    true
}

fn same_state(left: &StateDiff, right: &StateDiff) -> bool {
    if left.accounts.len() != right.accounts.len() || left.destroyed.len() != right.destroyed.len() {
        return false;
    }
    let mut index: usize = 0;
    while index < left.destroyed.len() {
        let mut found = false;
        let mut at: usize = 0;
        while at < right.destroyed.len() {
            if left.destroyed[index] == right.destroyed[at] {
                found = true;
            }
            at += 1;
        }
        if !found {
            return false;
        }
        index += 1;
    }
    let mut positions: HashMap<Address, usize> = HashMap::default();
    index = 0;
    while index < right.accounts.len() {
        positions.insert(right.accounts[index].address, index);
        index += 1;
    }
    index = 0;
    while index < left.accounts.len() {
        let ours = &left.accounts[index];
        let theirs = match positions.get(&ours.address) {
            Some(position) => &right.accounts[*position],
            None => return false,
        };
        if ours.info != theirs.info || ours.storage_wiped != theirs.storage_wiped {
            return false;
        }
        if !same_slots(ours.storage.as_slice(), theirs.storage.as_slice()) {
            return false;
        }
        index += 1;
    }
    true
}

pub fn reexecute(
    config: &ChainConfig,
    db: WindowDb,
    probe: &SimProbe,
    built: &BuiltBlock,
) -> (Reexecution, Option<WindowDb>) {
    let mut transactions: Vec<&[u8]> = Vec::with_capacity(built.transaction_count());
    let mut index: usize = 0;
    while index < built.transaction_count() {
        transactions.push(built.transaction(index));
        index += 1;
    }
    let header = &built.header;
    let input = BlockInput {
        number: header.number,
        timestamp: header.timestamp,
        gas_limit: header.gas_limit,
        base_fee: U256::from_u64(header.base_fee),
        coinbase: header.beneficiary,
        prevrandao: header.mix_hash,
        parent_hash: header.parent_hash,
        parent_beacon_block_root: header.parent_beacon_block_root,
        transactions: transactions.as_slice(),
        senders: Senders::Unknown,
    };
    let (output, db) = match executor::execute_block(config, db, probe, &input) {
        Ok(done) => done,
        Err(_) => {
            return (
                Reexecution {
                    executed: false,
                    gas_used_matches: false,
                    receipts_root_matches: false,
                    logs_bloom_matches: false,
                    blob_gas_used_matches: false,
                    receipts_match: false,
                    state_matches: false,
                },
                None,
            );
        }
    };
    let mut receipts_match = output.receipts.len() == built.receipts.len();
    index = 0;
    while receipts_match && index < output.receipts.len() {
        let ours = &built.receipts[index];
        let theirs = &output.receipts[index];
        if ours.gas_used != theirs.gas_used
            || ours.success != theirs.success
            || ours.cumulative_gas_used != theirs.cumulative_gas_used
            || ours.logs.len() != theirs.logs.len()
        {
            receipts_match = false;
        }
        index += 1;
    }
    let mut logs_bloom_matches = true;
    index = 0;
    while index < 256 {
        if output.logs_bloom[index] != header.logs_bloom[index] {
            logs_bloom_matches = false;
        }
        index += 1;
    }
    let check = Reexecution {
        executed: true,
        gas_used_matches: output.gas_used == header.gas_used,
        receipts_root_matches: output.receipts_root == header.receipts_root,
        logs_bloom_matches,
        blob_gas_used_matches: output.blob_gas_used == header.blob_gas_used,
        receipts_match,
        state_matches: same_state(&built.state, &output.state),
    };
    (check, Some(db))
}

pub struct SimOutcome {
    pub result: BuildResult<WindowDb>,
    pub rounds: u32,
    pub vetoed_native: u32,
    pub vetoed_state: u32,
    pub state_misses: u32,
    pub reexecution: Option<Reexecution>,
}

pub fn simulate<R: RootHook, C: Clock, S: builder::Source>(
    config: &ChainConfig,
    db: WindowDb,
    probe: &SimProbe,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut S,
    settings: &BuildSettings,
) -> SimOutcome {
    simulate_with(config, db, probe, roots, clock, parent, attributes, pool, settings, &builder::NoSpeculation)
}

pub fn simulate_with<R: RootHook, C: Clock, P: builder::Speculator<WindowDb, SimProbe>, S: builder::Source>(
    config: &ChainConfig,
    db: WindowDb,
    probe: &SimProbe,
    roots: &mut R,
    clock: &C,
    parent: &ParentHeader,
    attributes: &PayloadAttributes,
    pool: &mut S,
    settings: &BuildSettings,
    speculator: &P,
) -> SimOutcome {
    let mut rounds: u32 = 0;
    let mut vetoed_native: u32 = 0;
    let mut vetoed_state: u32 = 0;
    let mut db = db;
    loop {
        rounds += 1;
        probe.reset();
        let result =
            builder::build_with(config, db, probe, probe, roots, clock, parent, attributes, pool, settings, speculator);
        let state_misses = probe.misses();
        match result.outcome {
            Outcome::Vetoed { candidate, reason } => {
                if reason == RejectReason::NativeUnsupported {
                    vetoed_native += 1;
                } else {
                    vetoed_state += 1;
                }
                match result.db {
                    Some(returned) => {
                        db = returned;
                    }
                    None => {
                        return SimOutcome {
                            result: BuildResult {
                                db: None,
                                outcome: Outcome::Vetoed { candidate, reason },
                                stats: result.stats,
                            },
                            rounds,
                            vetoed_native,
                            vetoed_state,
                            state_misses,
                            reexecution: None,
                        };
                    }
                }
            }
            Outcome::Failed(error) => {
                return SimOutcome {
                    result: BuildResult { db: result.db, outcome: Outcome::Failed(error), stats: result.stats },
                    rounds,
                    vetoed_native,
                    vetoed_state,
                    state_misses,
                    reexecution: None,
                };
            }
            Outcome::Sealed(built) => {
                let mut reexecution: Option<Reexecution> = None;
                let mut returned: Option<WindowDb> = None;
                match result.db {
                    Some(db) => {
                        let (check, db) = reexecute(config, db, probe, &built);
                        reexecution = Some(check);
                        returned = db;
                    }
                    None => {}
                }
                return SimOutcome {
                    result: BuildResult { db: returned, outcome: Outcome::Sealed(built), stats: result.stats },
                    rounds,
                    vetoed_native,
                    vetoed_state,
                    state_misses,
                    reexecution,
                };
            }
        }
    }
}
