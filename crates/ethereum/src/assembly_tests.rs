use chainspec::EthereumConfig;
use evm::AccountInfo;
use evm::Address;
use evm::Machine;
use evm::NoNatives;
use evm::B256;
use executor::speculate;
use executor::Senders;
use executor::TxError;
use sched::SharedNatives;
use sched::StateReader;
use types::Header;
use u256::U256;

use crate::draft_header;
use crate::execute_block;
use crate::groups::BUILDER_DEPOSITS_ADDRESS;
use crate::groups::BUILDER_EXITS_ADDRESS;
use crate::steer_gas_limit;
use crate::tests::plain_header;
use crate::tests::scene;
use crate::tests::signed;
use crate::tests::Scene;
use crate::tests::World;
use crate::tests::COINBASE;
use crate::tests::COUNTER;
use crate::Assembly;
use crate::BlockError;
use crate::EthBlock;
use crate::Intent;
use crate::Passed;
use crate::Rules;
use crate::StateDb;

const OSAKA: u64 = 1_770_000_024;
const AMSTERDAM: u64 = 1_900_000_000;

fn intent(scene: &Scene, timestamp: u64) -> Intent {
    Intent {
        timestamp,
        prev_randao: [3; 32],
        fee_recipient: COINBASE,
        withdrawals: scene.withdrawals.clone(),
        parent_beacon_block_root: [4; 32],
        slot_number: if timestamp == AMSTERDAM { Some(7) } else { None },
        gas_target: 60_000_000,
        extra_data: b"built".to_vec(),
    }
}

fn parent(timestamp: u64) -> Header<'static> {
    let mut parent = plain_header();
    parent.timestamp = timestamp - 12;
    parent.gas_used = 30_000_000;
    parent
}

fn scene_for(count: usize) -> Scene {
    let mut scene = scene(count);
    for target in [BUILDER_DEPOSITS_ADDRESS, BUILDER_EXITS_ADDRESS] {
        scene.world.deploy(target, &[0x00]);
    }
    scene
}

struct Shown<'w>(&'w World);

impl StateReader for Shown<'_> {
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
}

struct Built {
    encoded: Vec<u8>,
    list: Option<Vec<u8>>,
    taken: Vec<usize>,
}

fn build(scene: &Scene, timestamp: u64, ahead: bool, order: &[usize]) -> Result<Built, BlockError> {
    let config = EthereumConfig::mainnet();
    let intent = intent(scene, timestamp);
    let parent = parent(timestamp);
    let (rules, header) = draft_header(&config, &parent, &[1; 32], &intent)?;
    let mut machine = Machine::new(rules.spec);
    let mut assembly = Assembly::open(rules, header, &intent, StateDb::new(Shown(&scene.world)), &NoNatives);
    let context = assembly.context().clone();
    let mut taken: Vec<usize> = Vec::new();
    for at in order {
        let raw = scene.raws[*at].as_slice();
        let sender = &scene.senders[*at];
        let first = if ahead { speculate(&mut machine, &context, &NoNatives, StateDb::new(Shown(&scene.world)), raw, Some(sender)).0 } else { assembly.speculate(raw, Some(sender)) };
        let done = match assembly.commit(raw, None, &first) {
            Err(Passed::Stale) | Err(Passed::Refused(TxError::NonceMismatch)) if ahead => {
                let again = assembly.speculate(raw, Some(sender));
                assembly.commit(raw, None, &again)
            }
            done => done,
        };
        if done.is_ok() {
            taken.push(*at);
        }
    }
    let (assembled, db) = assembly.close(|index| scene.raws[taken[index]].as_slice())?;
    assert_eq!(db.missing, 0);
    let transactions: Vec<&[u8]> = taken.iter().map(|at| scene.raws[*at].as_slice()).collect();
    let block = EthBlock::assemble(assembled.header, transactions, scene.withdrawals.clone());
    let mut encoded: Vec<u8> = Vec::new();
    block.encode(&mut encoded);
    Ok(Built { encoded, list: assembled.list, taken })
}

fn judge(scene: &Scene, timestamp: u64, built: &Built) {
    let config = EthereumConfig::mainnet();
    let block = EthBlock::decode(built.encoded.as_slice()).unwrap();
    let rules = crate::check_header(&config, &parent(timestamp), &[1; 32], &block.header).unwrap();
    crate::check_body(&rules, &block).unwrap();
    let senders: Vec<[u8; 20]> = built.taken.iter().map(|at| scene.senders[*at]).collect();
    let list = built.list.as_ref().map(|raw| crate::read_list(&block, raw.as_slice()).unwrap());
    assert_eq!(list.is_some(), rules.has_list());
    for (list, workers) in [(list.as_ref(), 1), (list.as_ref(), 3), (None, 2)] {
        let output = execute_block(&rules, &scene.world, &NoNatives, &SharedNatives { natives: &NoNatives }, &block, list, Senders::Known(senders.as_slice()), workers).unwrap();
        assert_eq!(output.gas_used, block.header.gas_used);
    }
}

#[test]
fn an_assembled_block_passes_our_own_validation() {
    for timestamp in [OSAKA, AMSTERDAM] {
        for count in [0usize, 1, 5, 60] {
            let scene = scene_for(count);
            let order: Vec<usize> = (0..count).collect();
            let ahead = build(&scene, timestamp, true, order.as_slice()).unwrap();
            let within = build(&scene, timestamp, false, order.as_slice()).unwrap();
            assert_eq!(ahead.taken.len(), count);
            assert_eq!(ahead.encoded, within.encoded);
            assert_eq!(ahead.list, within.list);
            judge(&scene, timestamp, &ahead);
        }
    }
}

#[test]
fn a_transaction_that_does_not_fit_leaves_no_trace() {
    for timestamp in [OSAKA, AMSTERDAM] {
        let mut scene = scene_for(6);
        scene.raws[1] = signed(9, &COUNTER, 0, 200_000, &[]);
        scene.raws[3] = signed(0, &COUNTER, 0, 60_000_001, &[]);
        let built = build(&scene, timestamp, false, &[0, 1, 2, 3, 0, 2, 5]).unwrap();
        assert!(!built.taken.contains(&1) && !built.taken.contains(&3));
        assert_eq!(built.taken.iter().filter(|at| **at == 0).count(), 1);
        judge(&scene, timestamp, &built);
    }
}

#[test]
fn deploying_and_paying_in_one_block_is_listed_once() {
    let mut scene = scene_for(8);
    let maker: [u8; 20] = [0x99; 20];
    scene.world.deploy(maker, &[0x60, 0x01, 0x60, 0x02, 0x5f, 0x53, 0x60, 0x01, 0x5f, 0x5f, 0xf0, 0x5f, 0x55, 0x47, 0x5f, 0x5f, 0x5f, 0x5f, 0x84, 0x33, 0x5a, 0xf1]);
    for at in 0..4 {
        scene.raws[at] = signed(0, &maker, 3, 500_000, &[]);
    }
    for timestamp in [OSAKA, AMSTERDAM] {
        let order: Vec<usize> = (0..5).collect();
        let ahead = build(&scene, timestamp, true, order.as_slice()).unwrap();
        assert!(ahead.taken.len() >= 4);
        assert_eq!(ahead.encoded, build(&scene, timestamp, false, order.as_slice()).unwrap().encoded);
        judge(&scene, timestamp, &ahead);
    }
}

#[test]
fn the_gas_limit_moves_towards_its_target_as_far_as_allowed() {
    assert_eq!(steer_gas_limit(60_000_000, 60_000_000), 60_000_000);
    assert_eq!(steer_gas_limit(60_000_000, 60_000_100), 60_000_100);
    assert_eq!(steer_gas_limit(60_000_000, 200_000_000), 60_000_000 + 58_592);
    assert_eq!(steer_gas_limit(60_000_000, 1), 60_000_000 - 58_592);
    assert_eq!(steer_gas_limit(5_000, 1), 5_000);
}

#[test]
fn an_intent_of_the_wrong_shape_is_refused() {
    let scene = scene_for(0);
    let config = EthereumConfig::mainnet();
    let good = intent(&scene, OSAKA);
    let refused = |change: fn(&mut Intent)| {
        let mut intent = good.clone();
        change(&mut intent);
        draft_header(&config, &parent(OSAKA), &[1; 32], &intent).err()
    };
    assert_eq!(refused(|_| {}), None);
    assert_eq!(refused(|intent| intent.slot_number = Some(1)), Some(BlockError::Shape));
    assert_eq!(refused(|intent| intent.timestamp -= 12), Some(BlockError::Timestamp));
    assert_eq!(refused(|intent| intent.timestamp = AMSTERDAM), Some(BlockError::Shape));
    assert_eq!(refused(|intent| intent.extra_data = vec![0; 33]), Some(BlockError::Shape));
}
