use chainspec::ChainConfig;
use chainspec::BASE_MAINNET;
use derive::InboxData;
use derive::InboxKind;
use derive::L1BlockInput;
use derive::L1Epoch;
use derive::L1Header;
use derive::L2BlockRef;
use derive::PayloadAttributes;
use derive::SingleBatch;
use derive::SystemConfig;

use crate::*;

const L1_FIRST: u64 = 24_000_000;
const TWO_SECOND_BLOCK: u64 = 40_000_000;
const SUBSECOND_BLOCK: u64 = 60_000_000;
const BATCHER: [u8; 20] = [0xba; 20];

struct Scene {
    cfg: &'static ChainConfig,
    l1: Vec<L1BlockInput>,
    l2: Vec<Observed>,
    batches: Vec<SingleBatch>,
}

fn digest(tag: u8, number: u64) -> [u8; 32] {
    let mut hash = [tag; 32];
    hash[24..32].copy_from_slice(number.to_be_bytes().as_slice());
    hash
}

fn l1_block(tag: u8, index: u64, parent: [u8; 32], time: u64) -> L1BlockInput {
    let header = L1Header {
        number: L1_FIRST + index,
        hash: digest(tag, index),
        parent_hash: parent,
        timestamp: time,
        base_fee: 1_000_000_000,
        excess_blob_gas: Some(0),
        mix_hash: digest(0x3a, index),
        parent_beacon_block_root: Some(digest(0x3b, index)),
    };
    L1BlockInput { epoch: L1Epoch { header: header, deposits: Ok(Vec::new()), config_logs: Vec::new() }, inbox: Vec::new() }
}

fn seen(tag: u8, number: u64, parent: [u8; 32], attributes: &PayloadAttributes) -> Observed {
    let mut leaves: Vec<&[u8]> = Vec::new();
    let mut index: usize = 0;
    while index < attributes.transactions.len() {
        leaves.push(attributes.transactions[index].as_slice());
        index += 1;
    }
    let config = attributes.system_config;
    let extra = chainspec::encode_jovian_extra_data(
        config.eip1559_denominator.unwrap(),
        config.eip1559_elasticity.unwrap(),
        BASE_MAINNET.base_fee_params(attributes.timestamp),
        attributes.min_base_fee.unwrap(),
    );
    Observed {
        block: L2BlockRef {
            number: number,
            hash: digest(tag, number),
            parent_hash: parent,
            timestamp: attributes.timestamp,
            l1_origin_number: attributes.l1_origin_number,
            l1_origin_hash: attributes.l1_origin_hash,
            sequence_number: attributes.sequence_number,
        },
        config: config,
        prev_randao: attributes.prev_randao,
        fee_recipient: attributes.suggested_fee_recipient,
        gas_limit: attributes.gas_limit,
        parent_beacon_block_root: attributes.parent_beacon_block_root,
        transactions_root: types::ordered_trie_root(leaves.as_slice()),
        extra_data: extra.unwrap().to_vec(),
    }
}

fn channel(id: u8, batches: &[SingleBatch]) -> Vec<u8> {
    let mut plain: Vec<u8> = Vec::new();
    let mut index: usize = 0;
    while index < batches.len() {
        let mut batch: Vec<u8> = Vec::new();
        derive::encode_single_batch(&batches[index], &mut batch);
        rlp::encode_bytes(&mut plain, batch.as_slice());
        index += 1;
    }
    let mut packed: Vec<u8> = vec![0x78, 0x01];
    let (mut low, mut high) = (1u32, 0u32);
    index = 0;
    while index < plain.len() {
        low = (low + plain[index] as u32) % 65521;
        high = (high + low) % 65521;
        index += 1;
    }
    let mut at: usize = 0;
    while at < plain.len() {
        let count = if plain.len() - at < 65535 { plain.len() - at } else { 65535 };
        packed.push(if at + count == plain.len() { 1 } else { 0 });
        packed.extend_from_slice((count as u16).to_le_bytes().as_slice());
        packed.extend_from_slice((!(count as u16)).to_le_bytes().as_slice());
        packed.extend_from_slice(&plain[at..at + count]);
        at += count;
    }
    packed.extend_from_slice(((high << 16) | low).to_be_bytes().as_slice());
    let mut data: Vec<u8> = vec![0];
    data.extend_from_slice([id; 16].as_slice());
    data.extend_from_slice([0, 0].as_slice());
    data.extend_from_slice((packed.len() as u32).to_be_bytes().as_slice());
    data.extend_from_slice(packed.as_slice());
    data.push(1);
    data
}

impl Scene {
    fn new(first: u64, l1_count: u64) -> Scene {
        let cfg = &BASE_MAINNET;
        let time = derive::l2_block_timestamp(cfg, first);
        let mut l1: Vec<L1BlockInput> = Vec::new();
        let mut index: u64 = 0;
        while index < l1_count {
            let parent = if index == 0 { [0x10; 32] } else { l1[index as usize - 1].epoch.header.hash };
            l1.push(l1_block(0x11, index, parent, time - 12 * 60 + 12 * index));
            index += 1;
        }
        let origin = l1[60].epoch.header;
        let mut config = SystemConfig::genesis(cfg);
        config.batcher_address = BATCHER;
        config.gas_limit = 400_000_000;
        config.eip1559_denominator = Some(250);
        config.eip1559_elasticity = Some(6);
        config.operator_fee_scalar = Some(0);
        config.operator_fee_constant = Some(0);
        config.min_base_fee = Some(7);
        config.da_footprint_gas_scalar = Some(139);
        let start = Observed {
            block: L2BlockRef {
                number: first,
                hash: digest(0x22, first),
                parent_hash: digest(0x22, first - 1),
                timestamp: time,
                l1_origin_number: origin.number,
                l1_origin_hash: origin.hash,
                sequence_number: 3,
            },
            config: config,
            prev_randao: origin.mix_hash,
            fee_recipient: cfg.sequencer_fee_vault,
            gas_limit: config.gas_limit,
            parent_beacon_block_root: origin.parent_beacon_block_root,
            transactions_root: [0; 32],
            extra_data: Vec::new(),
        };
        Scene { cfg: cfg, l1: l1, l2: vec![start], batches: Vec::new() }
    }

    fn epoch_for(&self, parent: &L2BlockRef) -> usize {
        let time = derive::l2_block_timestamp(self.cfg, parent.number + 1);
        let current = (parent.l1_origin_number - L1_FIRST) as usize;
        if time != parent.timestamp && current + 1 < self.l1.len() && self.l1[current + 1].epoch.header.timestamp <= time {
            current + 1
        } else {
            current
        }
    }

    fn grow(&mut self, count: usize) {
        let mut made: usize = 0;
        while made < count {
            let parent = &self.l2[self.l2.len() - 1];
            let epoch = &self.l1[self.epoch_for(&parent.block)].epoch;
            let mut attributes = derive::prepare_payload_attributes(self.cfg, &derive::ETHEREUM_MAINNET_BLOB_SCHEDULE, &parent.block, &parent.config, epoch).unwrap();
            let number = parent.block.number + 1;
            let transactions = vec![vec![2u8, number as u8], vec![1u8, 7]];
            self.batches.push(SingleBatch {
                parent_hash: parent.block.hash,
                epoch_num: attributes.l1_origin_number,
                epoch_hash: attributes.l1_origin_hash,
                timestamp: attributes.timestamp,
                transactions: transactions.clone(),
            });
            attributes.transactions.extend(transactions);
            let next = seen(0x22, number, parent.block.hash, &attributes);
            self.l2.push(next);
            made += 1;
        }
    }

    fn post(&mut self, l1_index: usize, from: usize, to: usize) {
        let data = channel(l1_index as u8, &self.batches[from..to]);
        self.l1[l1_index].inbox.push(InboxData { sender: BATCHER, kind: InboxKind::Calldata, data: data });
    }

    fn follower(&self) -> Follower<'static> {
        Follower::new(self.cfg, derive::ETHEREUM_MAINNET_BLOB_SCHEDULE, self.l2.clone(), self.l2[0].block.number).unwrap()
    }

    fn run(&self, follower: &mut Follower) -> Action {
        let mut steps: usize = 0;
        loop {
            steps += 1;
            assert!(steps < 100_000);
            match follower.step() {
                Action::Fetch(number) => match self.l1.get((number - L1_FIRST) as usize) {
                    Some(input) => follower.provide(input.clone()),
                    None => return Action::Fetch(number),
                },
                Action::Check(number) => follower.canonical(number, &self.l1[(number - L1_FIRST) as usize].epoch.header.hash),
                Action::Safe(_) => {}
                other => return other,
            }
        }
    }
}

fn each_block_time(test: fn(u64)) {
    test(TWO_SECOND_BLOCK);
    test(SUBSECOND_BLOCK);
}

#[test]
fn safe_follows_the_batches_l1_holds() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 100);
        scene.grow(90);
        scene.post(70, 0, 40);
        scene.post(75, 40, 90);
        let mut follower = scene.follower();
        assert!(follower.step() == Action::Fetch(L1_FIRST + 60 - derive::GRANITE_CHANNEL_TIMEOUT));
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 100));
        assert!(follower.safe() == scene.l2[90].block);
        assert!(follower.resets() == 0);
    });
}

#[test]
fn a_block_l1_disagrees_with_is_rebuilt_from_its_parent() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 80);
        scene.grow(20);
        scene.post(70, 0, 20);
        let honest = scene.l2.clone();
        scene.l2.truncate(12);
        scene.l2[11].transactions_root = [9; 32];
        let mut follower = scene.follower();
        let build = match scene.run(&mut follower) {
            Action::Build(build) => build,
            _ => panic!("the wrong block was accepted"),
        };
        assert!(build.replaces == Some(Field::Transactions));
        assert!(build.parent == honest[10].block);
        assert!(follower.rewind(build.parent.number));
        let mut at: usize = 11;
        while at <= 20 {
            let build = match scene.run(&mut follower) {
                Action::Build(build) => build,
                _ => panic!("no block to build"),
            };
            assert!(build.replaces.is_none());
            let built = seen(0x22, build.parent.number + 1, build.parent.hash, &build.attributes);
            assert!(built == honest[at]);
            assert!(follower.observe(built));
            at += 1;
        }
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 80));
        assert!(follower.safe() == honest[20].block);
    });
}

#[test]
fn a_batch_that_cannot_run_leaves_only_the_deposits() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 80);
        scene.grow(6);
        scene.post(70, 0, 6);
        scene.l2.truncate(4);
        let mut follower = scene.follower();
        let build = match scene.run(&mut follower) {
            Action::Build(build) => build,
            _ => panic!("no block to build"),
        };
        let deposits = build.attributes.transactions.len() - 2;
        follower.refuse();
        let reduced = match follower.step() {
            Action::Build(build) => build,
            _ => panic!("no deposits-only block"),
        };
        assert!(reduced.parent == build.parent);
        assert!(reduced.attributes.transactions.as_slice() == &build.attributes.transactions[..deposits]);
        assert!(follower.observe(seen(0x33, reduced.parent.number + 1, reduced.parent.hash, &reduced.attributes)));
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 80));
        assert!(follower.safe().hash == digest(0x33, reduced.parent.number + 1));
        let mut again = scene.follower();
        assert!(matches!(scene.run(&mut again), Action::Build(_)));
        again.refuse();
        again.refuse();
        assert!(again.step() == Action::Halted(Halt::DepositsRefused));
    });
}

#[test]
fn an_l1_reorg_takes_back_what_the_lost_blocks_proved() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 80);
        scene.grow(30);
        scene.post(70, 0, 10);
        scene.post(75, 10, 30);
        let mut follower = scene.follower();
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 80));
        assert!(follower.safe() == scene.l2[30].block);
        let mut index: usize = 73;
        while index < 80 {
            let time = scene.l1[index].epoch.header.timestamp;
            let parent = scene.l1[index - 1].epoch.header.hash;
            scene.l1[index] = l1_block(0x99, index as u64, parent, time);
            index += 1;
        }
        let parent = scene.l1[79].epoch.header.hash;
        let time = scene.l1[79].epoch.header.timestamp + 12;
        scene.l1.push(l1_block(0x99, 80, parent, time));
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 81));
        assert!(follower.safe() == scene.l2[10].block);
        assert!(follower.resets() == 1);
        let parent = scene.l1[80].epoch.header.hash;
        scene.l1.push(l1_block(0x99, 81, parent, time + 12));
        scene.post(81, 10, 30);
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 82));
        assert!(follower.safe() == scene.l2[30].block);
    });
}

#[test]
fn finality_follows_the_l1_block_that_carried_the_batch() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 80);
        scene.grow(30);
        scene.post(70, 0, 10);
        scene.post(75, 10, 30);
        let mut follower = scene.follower();
        scene.run(&mut follower);
        assert!(follower.finalize(L1_FIRST + 69) == Some(scene.l2[0].block));
        assert!(follower.finalize(L1_FIRST + 70) == Some(scene.l2[10].block));
        assert!(follower.finalize(L1_FIRST + 74).is_none());
        assert!(follower.finalize(L1_FIRST + 79) == Some(scene.l2[30].block));
        assert!(follower.finalized() == Some(follower.safe()));
    });
}

#[test]
fn going_back_below_the_safe_block_derives_it_again() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 80);
        scene.grow(30);
        scene.post(70, 0, 10);
        scene.post(75, 10, 30);
        let mut follower = scene.follower();
        scene.run(&mut follower);
        assert!(follower.finalize(L1_FIRST + 70) == Some(scene.l2[10].block));
        assert!(!follower.rewind(scene.l2[9].block.number));
        assert!(follower.rewind(scene.l2[20].block.number));
        assert!(follower.head() == scene.l2[20].block);
        let build = match scene.run(&mut follower) {
            Action::Build(build) => build,
            _ => panic!("no block to build"),
        };
        assert!(build.parent == scene.l2[20].block);
        let mut at: usize = 21;
        while at <= 30 {
            assert!(follower.observe(scene.l2[at].clone()));
            at += 1;
        }
        scene.run(&mut follower);
        assert!(follower.safe() == scene.l2[30].block);
    });
}

#[test]
fn a_doubted_block_is_asked_for_once_more() {
    each_block_time(|first| {
        let mut scene = Scene::new(first, 80);
        scene.grow(20);
        scene.post(70, 0, 20);
        let mut follower = scene.follower();
        follower.doubt(scene.l2[8].block.number);
        let build = match scene.run(&mut follower) {
            Action::Build(build) => build,
            _ => panic!("the doubted block was accepted"),
        };
        assert!(build.parent == scene.l2[7].block);
        assert!(build.replaces.is_some());
        assert!(follower.rewind(build.parent.number));
        let mut at: usize = 8;
        while at <= 20 {
            assert!(follower.observe(scene.l2[at].clone()));
            at += 1;
        }
        assert!(scene.run(&mut follower) == Action::Fetch(L1_FIRST + 80));
        assert!(follower.safe() == scene.l2[20].block);
    });
}

fn step(tag: u8, number: u64, parent: u8) -> Step {
    Step { number: number, hash: digest(tag, number), parent_hash: digest(parent, number - 1), header: Vec::new(), first_transaction: Vec::new() }
}

#[test]
fn a_trail_only_holds_blocks_that_link() {
    let mut trail = Trail::new(4);
    let mut number: u64 = 10;
    while number < 19 {
        trail.push(step(1, number, 1));
        number += 1;
    }
    assert!(trail.first().unwrap().number == 15);
    assert!(trail.last().unwrap().number == 18);
    assert!(!trail.prepend(vec![step(1, 13, 1)]));
    assert!(!trail.prepend(vec![step(2, 14, 1)]));
    assert!(!trail.prepend(vec![step(1, 12, 1), step(1, 14, 1)]));
    assert!(trail.prepend(vec![step(1, 13, 1), step(1, 14, 1)]));
    assert!(trail.at(13).unwrap().hash == digest(1, 13));
    assert!(trail.at(12).is_none() && trail.at(19).is_none());
    assert!(trail.since(17).len() == 2 && trail.since(1).len() == 6);
    trail.rewind(16);
    assert!(trail.last().unwrap().number == 16);
    trail.push(step(2, 17, 1));
    assert!(trail.first().unwrap().number == 13);
    trail.push(step(3, 18, 3));
    assert!(trail.first().unwrap().number == 18);
    trail.rewind(12);
    assert!(trail.last().is_none());
}

#[test]
fn blocks_must_continue_the_chain() {
    let mut scene = Scene::new(TWO_SECOND_BLOCK, 70);
    scene.grow(3);
    let mut follower = scene.follower();
    assert!(!follower.observe(scene.l2[3].clone()));
    assert!(follower.rewind(scene.l2[1].block.number));
    assert!(!follower.observe(scene.l2[3].clone()));
    assert!(follower.observe(scene.l2[2].clone()));
    let apart = vec![scene.l2[0].clone(), scene.l2[2].clone()];
    assert!(Follower::new(scene.cfg, derive::ETHEREUM_MAINNET_BLOB_SCHEDULE, apart, scene.l2[0].block.number).is_none());
}
