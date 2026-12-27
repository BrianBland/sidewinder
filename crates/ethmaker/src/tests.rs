use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use ethsim::Chain;
use ethsim::Crowd;
use ethsim::Era;
use ethsim::Mood;
use ethsim::World;
use ethsim::address_of;
use evm::Address;
use evm::B256;
use evm::NoNatives;
use poolservice::Door;
use sched::StateReader;
use txpool::Limits;
use txpool::Step;
use u256::U256;

use crate::compose::Built;
use crate::maker::Maker;
use crate::maker::Settings;
use crate::sim::Ledger;
use crate::sim::Plot;
use crate::sim::intent_after;
use crate::sim::law_after;

type Shop = Maker<Plot, NoNatives>;

fn settings(chain: &Chain) -> Settings {
    Settings { config: chain.config, workers: 2, slot_seconds: 12, extra_data: b"test".to_vec(), gas_target: None, least_tip: 0, worker_starts: || (), render: |_| Vec::new() }
}

fn fill(door: &Door, world: &Arc<World>, crowd: &mut Crowd, count: usize) -> usize {
    let mut ledger = Ledger(Arc::clone(world));
    let mut taken = 0;
    for _ in 0..count {
        let who = crowd.someone();
        let address = address_of(who);
        let nonce = door.next_nonce(&address).unwrap_or_else(|| world.info(&address).map_or(0, |info| info.nonce));
        let raw = crowd.draw(who, nonce);
        taken += door.submit(&mut ledger, raw).is_ok() as usize;
    }
    taken
}

fn wait_for(shop: &Shop, id: &[u8; 8], enough: impl Fn(&Built) -> bool) -> Arc<Built> {
    let began = Instant::now();
    loop {
        if let Some(best) = shop.best(id).filter(|best| enough(best) || began.elapsed() > Duration::from_millis(1_500)) {
            return best;
        }
        assert!(began.elapsed() < Duration::from_secs(10), "no block came");
        std::thread::sleep(Duration::from_micros(200));
    }
}

fn judged(chain: &Chain, built: &Built) -> ethsim::Verdict {
    let raws: Vec<&[u8]> = built.transactions.iter().map(|tx| tx.raw.as_slice()).collect();
    let senders: Vec<Address> = built.transactions.iter().map(|tx| tx.sender).collect();
    let verdict = chain.judge(&built.header, &raws, &senders, &built.withdrawals, built.list.as_deref(), &[0xfe; 20]).unwrap();
    assert!(verdict.paid == built.value, "the value is not what the fee recipient got");
    assert!(verdict.chain.hash == built.hash && verdict.gas_used == built.gas_used);
    verdict
}

fn touched(before: &World, after: &World) -> Vec<Address> {
    let mut out: Vec<Address> = Vec::new();
    after.each(|address, info, _, _| {
        if before.info(address) != Some(*info) {
            out.push(*address);
        }
    });
    before.each(|address, _, _, _| {
        if after.info(address).is_none() {
            out.push(*address);
        }
    });
    out
}

fn follow(door: &Door, before: &World, chain: &Chain, included: Vec<B256>) {
    let step = Step { law: law_after(chain), height: chain.number, head: chain.hash, finalized: chain.number - 1, included, touched: touched(before, &chain.world), returned: Vec::new() };
    door.follow(&mut Ledger(Arc::clone(&chain.world)), step);
}

fn run(era: Era, mood: Mood, seed: u64, gas_limit: u64, blocks: usize, each: usize) -> (usize, usize) {
    let mut chain = Chain::begin(era, gas_limit, Chain::people(60, 2));
    let mut crowd = Crowd::new(seed, 60, 2, mood);
    crowd.with_cells = era != Era::Prague;
    let door = Door::new(law_after(&chain), Limits::usual());
    follow(&door, &World::default(), &chain, Vec::new());
    door.set_follows(true);
    let shop: Shop = Maker::start(settings(&chain), door.clone(), NoNatives).unwrap();
    let (mut count, mut blobs) = (0, 0);
    for turn in 0..blocks {
        shop.stand(Arc::new(Plot(Arc::clone(&chain.world))), chain.header.clone(), chain.hash);
        fill(&door, &chain.world, &mut crowd, each);
        if turn % 2 == 0 {
            std::thread::sleep(Duration::from_millis(crowd.dice.below(30)));
        }
        let id = (turn as u64 + 1).to_be_bytes();
        shop.order(id, chain.hash, intent_after(&chain, era, turn as u8));
        let first = wait_for(&shop, &id, |built| !built.transactions.is_empty());
        let mut best = Arc::clone(&first);
        for _ in 0..3 {
            fill(&door, &chain.world, &mut crowd, each / 10);
            let before = best.value;
            std::thread::sleep(Duration::from_millis(crowd.dice.below(25)));
            best = shop.best(&id).unwrap();
            assert!(!best.value.lt(before), "a worse block took the place of a better one");
        }
        let fetched = shop.payload(&id).unwrap();
        assert!(!fetched.value.lt(best.value));
        judged(&chain, &first);
        let verdict = judged(&chain, &fetched);
        count += fetched.transactions.len();
        blobs += fetched.blobs;
        let included: Vec<B256> = fetched.transactions.iter().map(|tx| tx.hash).collect();
        let before = Arc::clone(&chain.world);
        chain = verdict.chain;
        follow(&door, &before, &chain, included);
    }
    shop.close();
    (count, blobs)
}

#[test]
fn calm_blocks_are_valid_and_full() {
    for era in Era::ALL {
        let (count, _) = run(era, Mood::Calm, 11 + era.time(), 10_000_000, 4, 150);
        assert!(count > 100, "{count} in {era:?}");
    }
}

#[test]
fn hostile_pools_give_valid_blocks() {
    for (seed, era) in [(1, Era::Prague), (2, Era::Osaka), (3, Era::Amsterdam), (4, Era::Amsterdam)] {
        let (count, blobs) = run(era, Mood::Hostile, seed, 30_000_000, 3, 120);
        assert!(count > 50 && blobs > 0, "{count} with {blobs} blobs in {era:?}");
    }
}

#[test]
fn a_block_is_there_before_the_pool_has_anything() {
    let chain = Chain::begin(Era::Amsterdam, 30_000_000, Chain::people(3, 1));
    let door = Door::new(law_after(&chain), Limits::usual());
    let shop: Shop = Maker::start(settings(&chain), door, NoNatives).unwrap();
    let id = [7; 8];
    shop.order(id, chain.hash, intent_after(&chain, Era::Amsterdam, 1));
    shop.stand(Arc::new(Plot(Arc::clone(&chain.world))), chain.header.clone(), chain.hash);
    let built = shop.payload(&id).unwrap();
    assert!(built.transactions.is_empty() && built.value == U256::ZERO && built.requests.len() == 2);
    judged(&chain, &built);
    assert!(shop.payload(&[8; 8]).is_none());
    shop.close();
}

#[test]
fn an_order_for_an_unknown_parent_ends_without_a_block() {
    let chain = Chain::begin(Era::Osaka, 30_000_000, Chain::people(3, 1));
    let door = Door::new(law_after(&chain), Limits::usual());
    let shop: Shop = Maker::start(settings(&chain), door, NoNatives).unwrap();
    shop.stand(Arc::new(Plot(Arc::clone(&chain.world))), chain.header.clone(), chain.hash);
    shop.order([1; 8], [9; 32], intent_after(&chain, Era::Osaka, 1));
    assert!(shop.payload(&[1; 8]).is_none());
    shop.close();
}

#[test]
fn a_block_on_the_parent_of_the_head_waits_until_the_pool_has_gone_back_too() {
    let (chain, door, shop, _) = opened(2, 30_000_000);
    let mut intent = intent_after(&chain, Era::Osaka, 0);
    shop.order([0; 8], chain.hash, intent.clone());
    let mined = wait_for(&shop, &[0; 8], |built| !built.transactions.is_empty());
    let next = judged(&chain, &mined).chain;
    let has_them_again = (1..6u8).any(|turn| {
        shop.stand(Arc::new(Plot(Arc::clone(&next.world))), next.header.clone(), next.hash);
        follow(&door, &chain.world, &next, mined.transactions.iter().map(|tx| tx.hash).collect());
        shop.stand(Arc::new(Plot(Arc::clone(&chain.world))), chain.header.clone(), chain.hash);
        intent.prev_randao = [turn; 32];
        shop.order([turn; 8], chain.hash, intent.clone());
        std::thread::sleep(Duration::from_millis(8));
        let returned = mined.transactions.iter().map(|tx| tx.raw.clone()).collect();
        let step = Step { law: law_after(&chain), height: chain.number, head: chain.hash, finalized: 0, included: Vec::new(), touched: touched(&next.world, &chain.world), returned };
        door.follow(&mut Ledger(Arc::clone(&chain.world)), step);
        let built = shop.payload(&[turn; 8]).unwrap();
        judged(&chain, &built);
        built.transactions.len() >= mined.transactions.len()
    });
    assert!(has_them_again);
    shop.close();
}

fn drafts(shop: &Shop) -> u64 {
    shop.counts().drafts.load(std::sync::atomic::Ordering::Relaxed)
}

fn opened(workers: usize, gas_limit: u64) -> (Chain, Door, Shop, Crowd) {
    let chain = Chain::begin(Era::Osaka, gas_limit, Chain::people(40, 1));
    let door = Door::new(law_after(&chain), Limits::usual());
    follow(&door, &World::default(), &chain, Vec::new());
    door.set_follows(true);
    let mut settings = settings(&chain);
    settings.workers = workers;
    let shop: Shop = Maker::start(settings, door.clone(), NoNatives).unwrap();
    let mut crowd = Crowd::new(5, 20, 1, Mood::Calm);
    shop.stand(Arc::new(Plot(Arc::clone(&chain.world))), chain.header.clone(), chain.hash);
    assert!(fill(&door, &chain.world, &mut crowd, 40) > 20);
    (chain, door, shop, crowd)
}

#[test]
fn drafts_go_on_after_an_order_for_another_parent() {
    let (chain, door, shop, mut crowd) = opened(1, 30_000_000);
    shop.order([1; 8], [9; 32], intent_after(&chain, Era::Osaka, 1));
    let before = drafts(&shop);
    let began = Instant::now();
    while drafts(&shop) < before + 2 {
        fill(&door, &chain.world, &mut crowd, 1);
        assert!(began.elapsed() < Duration::from_secs(10), "no drafts any more");
        std::thread::sleep(Duration::from_millis(5));
    }
    shop.close();
}

#[test]
fn a_better_transaction_gets_into_a_block_that_came_from_a_draft() {
    let (chain, door, shop, _) = opened(2, 1_000_000);
    let mut intent = intent_after(&chain, Era::Osaka, 0);
    for turn in 0..6u8 {
        let before = drafts(&shop);
        let began = Instant::now();
        while turn > 0 && drafts(&shop) == before && began.elapsed() < Duration::from_millis(600) {
            std::thread::sleep(Duration::from_millis(1));
        }
        intent.prev_randao = [turn; 32];
        shop.order([turn + 1; 8], chain.hash, intent.clone());
        let first = wait_for(&shop, &[turn + 1; 8], |built| !built.transactions.is_empty());
        let mut fields = ethsim::Fields::plain(0);
        (fields.to, fields.gas, fields.tip) = (Some(address_of(1)), 21_000, 2_100_000_000 * (turn as u64 + 1));
        let who = (20..40).find(|who| door.next_nonce(&address_of(*who)).is_none()).unwrap();
        let hash = door.submit(&mut Ledger(Arc::clone(&chain.world)), fields.sign(who)).unwrap();
        let better = wait_for(&shop, &[turn + 1; 8], |built| built.transactions.iter().any(|tx| tx.hash == hash));
        assert!(better.transactions.iter().any(|tx| tx.hash == hash), "turn {turn}: {} then {}", first.transactions.len(), better.transactions.len());
        judged(&chain, &better);
        shop.payload(&[turn + 1; 8]).unwrap();
    }
    shop.close();
}

fn settled(shop: &Shop, id: &[u8; 8]) -> U256 {
    let (mut value, mut since) = (U256::ZERO, Instant::now());
    while since.elapsed() < Duration::from_millis(120) {
        let now = shop.best(id).map_or(U256::ZERO, |best| best.value);
        if now != value {
            (value, since) = (now, Instant::now());
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    value
}

#[test]
fn a_block_improved_in_steps_is_worth_as_much_as_one_built_at_once() {
    let (chain, door, shop, mut crowd) = opened(2, 1_000_000);
    let intent = intent_after(&chain, Era::Osaka, 0);
    let (mut steps, mut once) = (0.0, 0.0);
    for turn in 0..3u8 {
        shop.order([turn; 8], chain.hash, intent.clone());
        for _ in 0..5 {
            fill(&door, &chain.world, &mut crowd, 2);
            settled(&shop, &[turn; 8]);
        }
        let improved = settled(&shop, &[turn; 8]).low_u128() as f64;
        let mut other = intent.clone();
        other.fee_recipient = [turn; 20];
        shop.order([turn + 100; 8], chain.hash, other);
        let whole = settled(&shop, &[turn + 100; 8]).low_u128() as f64;
        assert!(improved >= whole * 0.95, "turn {turn}: {improved} in steps, {whole} at once");
        (steps, once) = (steps + improved, once + whole);
    }
    assert!(steps >= once * 0.98, "{steps} in steps, {once} at once");
    shop.close();
}

#[test]
fn limits_far_above_the_use_do_not_leave_the_block_empty() {
    let (chain, door, shop, _) = opened(2, 1_000_000);
    for who in 20..40 {
        for nonce in 0..4 {
            let mut fields = ethsim::Fields::plain(nonce);
            (fields.to, fields.gas, fields.tip) = (Some(address_of(1)), 500_000, 3_000_000_000);
            door.submit(&mut Ledger(Arc::clone(&chain.world)), fields.sign(who)).unwrap();
        }
    }
    shop.order([1; 8], chain.hash, intent_after(&chain, Era::Osaka, 0));
    let full = wait_for(&shop, &[1; 8], |built| built.gas_used > 480_000);
    assert!(full.gas_used > 480_000, "{} gas in {} transactions", full.gas_used, full.transactions.len());
    judged(&chain, &full);
    shop.close();
}

#[test]
fn without_workers_nothing_is_done_before_the_order() {
    let (chain, _, shop, _) = opened(0, 30_000_000);
    std::thread::sleep(Duration::from_millis(100));
    assert!(drafts(&shop) == 0);
    shop.order([2; 8], chain.hash, intent_after(&chain, Era::Osaka, 1));
    let built = shop.payload(&[2; 8]).unwrap();
    assert!(!built.transactions.is_empty());
    judged(&chain, &built);
    shop.close();
}

#[test]
fn a_world_reads_as_the_pool_sees_it() {
    let world = Arc::new(Chain::people(3, 1));
    assert!(Plot(Arc::clone(&world)).account(&address_of(1)).unwrap().unwrap().nonce == 0);
}
