use std::time::Duration;
use std::time::Instant;

use forkchoice::Balances;
use forkchoice::Block;
use forkchoice::Chain;
use forkchoice::Checkpoint;
use forkchoice::Config;
use forkchoice::PayloadVote;
use forkchoice::Root;
use forkchoice::Store;
use forkchoice::Vote;

const AGGREGATES: usize = 64;

struct Net {
    config: Config,
    validators: usize,
    slots: Vec<Vec<u32>>,
    inside: Duration,
    asked: [u64; 3],
}

fn active(index: usize) -> bool {
    index % 5 < 2
}

fn mix(value: u64) -> u64 {
    let mut word = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    word ^ (word >> 31)
}

fn name(number: u64, salt: u64) -> Root {
    let mut out = [0u8; 32];
    for part in 0..4 {
        out[part * 8..part * 8 + 8].copy_from_slice(&mix(number ^ mix(salt + part as u64)).to_le_bytes());
    }
    out
}

impl Net {
    fn new(config: Config, validators: usize) -> Net {
        let per_epoch = config.slots_per_epoch as usize;
        let mut order: Vec<u32> = (0..validators).filter(|index| active(*index)).map(|index| index as u32).collect();
        for place in (1..order.len()).rev() {
            order.swap(place, (mix(place as u64) % (place as u64 + 1)) as usize);
        }
        let mut slots: Vec<Vec<u32>> = vec![Vec::new(); per_epoch];
        for (rank, index) in order.iter().enumerate() {
            slots[rank % per_epoch].push(*index);
        }
        Net { config, validators, slots, inside: Duration::ZERO, asked: [0; 3] }
    }
}

impl Chain for Net {
    fn balances(&mut self, checkpoint: &Checkpoint) -> Option<Balances> {
        let started = Instant::now();
        let turn = checkpoint.epoch as usize * 7919;
        let balances = Balances::filled(self.config.increment, self.validators, |index| {
            let gwei = if index % 16 == 0 {
                2_048_000_000_000
            } else if (index + turn) % 1024 == 1 {
                31_000_000_000
            } else {
                32_000_000_000
            };
            (gwei, active(index), false)
        });
        self.inside += started.elapsed();
        self.asked[0] += 1;
        Some(balances)
    }

    fn committees(&mut self, _state: &Root, slot: u64, members: &mut Vec<u32>) -> bool {
        let started = Instant::now();
        members.extend_from_slice(&self.slots[(slot % self.config.slots_per_epoch) as usize]);
        self.inside += started.elapsed();
        self.asked[1] += 1;
        true
    }

    fn slashed_since_epoch_start(&mut self, _state: &Root, _slashed: &mut Vec<u32>) -> bool {
        self.asked[2] += 1;
        true
    }
}

#[derive(Default)]
struct Times {
    tick: Vec<u64>,
    block: Vec<u64>,
    votes: Vec<u64>,
    head: Vec<u64>,
    confirm: Vec<u64>,
    change: Vec<u64>,
}

fn nanos(span: Duration) -> u64 {
    span.as_nanos() as u64
}

fn shown(name: &str, samples: &[u64]) -> String {
    if samples.is_empty() {
        return String::new();
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let micro = |value: u64| value as f64 / 1000.0;
    format!("  {name:22} median {:9.1} us   worst {:9.1} us   ({} samples)\n", micro(sorted[sorted.len() / 2]), micro(sorted[sorted.len() - 1]), sorted.len())
}

struct Run {
    store: Store,
    net: Net,
    roots: Vec<Root>,
    starts: Vec<Root>,
    three: bool,
    final_moves: bool,
}

impl Run {
    fn new(config: Config, validators: usize, final_moves: bool) -> Run {
        let root = name(0, 1);
        let point = Checkpoint { epoch: 0, root };
        let anchor = Block {
            root,
            parent: [0u8; 32],
            slot: 0,
            proposer: 0,
            justified: point,
            finalized: point,
            unrealized_justified: point,
            unrealized_finalized: point,
            payload_hash: name(0, 2),
            parent_payload_hash: name(0, 3),
            payload_validated: true,
            attester_slashings: 0,
        };
        let mut store = Store::new(config, 0, &anchor, 0).expect("a store");
        store.on_payload(&root, true).expect("a payload");
        Run { store, net: Net::new(config, validators), roots: vec![root], starts: vec![root], three: config.gloas_at(0), final_moves }
    }

    fn slot(&mut self, slot: u64, parts: &str, times: Option<&mut Times>) {
        let config = self.net.config;
        let per_epoch = config.slots_per_epoch;
        let epoch = (slot / per_epoch) as usize;
        let inside = self.net.inside;
        let started = Instant::now();
        let late = if parts.contains('l') { config.slot_ms - 1 } else { 0 };
        self.store.on_tick(slot * config.slot_ms + late).expect("a tick");
        let tick = started.elapsed();
        let started = Instant::now();
        if parts.contains('c') {
            self.store.on_fast_confirmation(&mut self.net).expect("a confirmation");
        }
        let confirm = started.elapsed().saturating_sub(self.net.inside - inside);
        let confirmed = self.net.inside;
        let root = name(slot, 1);
        if slot % per_epoch == 0 {
            self.starts.push(root);
        }
        let at = |epoch: usize| Checkpoint { epoch: epoch as u64, root: self.starts[epoch] };
        let late = slot % per_epoch >= per_epoch * 2 / 3 + 1;
        let steady = if self.final_moves { epoch.saturating_sub(1) } else { 0 };
        let block = Block {
            root,
            parent: self.roots[slot as usize - 1],
            slot,
            proposer: slot % 1000,
            justified: at(steady),
            finalized: at(steady.saturating_sub(1)),
            unrealized_justified: at(if self.final_moves && late { epoch } else { steady }),
            unrealized_finalized: at(if self.final_moves && late { steady } else { steady.saturating_sub(1) }),
            payload_hash: name(slot, 2),
            parent_payload_hash: name(slot - 1, 2),
            payload_validated: true,
            attester_slashings: 0,
        };
        let started = Instant::now();
        assert_eq!(self.store.on_block(&block, &mut self.net), Ok(true));
        let added = started.elapsed();
        self.roots.push(root);
        if self.three {
            self.store.on_payload(&root, true).expect("a payload");
            let positions: Vec<u32> = (0..config.ptc_size as u32).collect();
            let vote = PayloadVote { block: root, slot, present: true, available: true };
            self.store.on_payload_attestation(&vote, &positions, false).expect("payload votes");
        }
        let voted = slot - 1;
        let target = Checkpoint { epoch: voted / per_epoch, root: self.starts[(voted / per_epoch) as usize] };
        let vote = Vote { slot: voted, index: 0, block: self.roots[voted as usize], target };
        let members = &self.net.slots[(voted % per_epoch) as usize];
        let size = members.len().div_ceil(AGGREGATES);
        let started = Instant::now();
        if parts.contains('v') {
            for aggregate in members.chunks(size) {
                self.store.on_attestation(&vote, aggregate, false).expect("a vote");
            }
        }
        let votes = started.elapsed();
        let started = Instant::now();
        if parts.contains('h') {
            let head = self.store.head(&mut self.net).expect("a head");
            assert_eq!(head.root, root);
        }
        let headed = started.elapsed();
        let asked = self.net.inside - confirmed;
        if let Some(times) = times {
            times.tick.push(nanos(tick));
            times.votes.push(nanos(votes));
            times.confirm.push(nanos(confirm));
            if asked > Duration::from_micros(500) {
                times.change.push(nanos((added + headed).saturating_sub(asked)));
            } else {
                times.block.push(nanos(added));
                times.head.push(nanos(headed));
            }
        }
    }
}

fn measure(label: &str, config: Config, validators: usize, warm: u64, measured: u64, final_moves: bool, parts: &str, warm_parts: &str) {
    let mut run = Run::new(config, validators, final_moves);
    let mut slot = 1;
    while slot <= warm {
        run.slot(slot, warm_parts, None);
        slot += 1;
    }
    let mut times = Times::default();
    while slot <= warm + measured {
        run.slot(slot, parts, Some(&mut times));
        slot += 1;
    }
    let voters = run.net.slots[0].len();
    let confirmed = run.store.slot_of(&run.store.confirmed_root()).unwrap_or(0);
    print!("{label}: {} blocks in the tree, {validators} validators, {voters} votes per slot in {AGGREGATES} aggregates, parts {parts:?}\n", run.store.blocks());
    print!("{}", shown("votes of a slot", &times.votes));
    print!("{}", shown("head after them", &times.head));
    print!("{}", shown("block", &times.block));
    print!("{}", shown("tick", &times.tick));
    if final_moves {
        print!("{}", shown("fast confirmation", &times.confirm));
        print!("{}", shown("new balances, recount", &times.change));
        println!("  confirmed slot {confirmed} at slot {}, finalized epoch {}", slot - 1, run.store.finalized().epoch);
    }
    println!("  the chain was asked for balances {} times, committees {} times, slashed {} times", run.net.asked[0], run.net.asked[1], run.net.asked[2]);
}

fn usage() -> ! {
    eprintln!("usage: forkchoice_driver [fulu|gloas moving|still PARTS SLOTS [VALIDATORS [WARM [SLOTS_PER_EPOCH [WARM_PARTS]]]]]");
    eprintln!("PARTS: letters of v (votes of the slot), h (head after them), c (fast confirmation), l (the tick late in the slot, so the block is not timely), or - for none");
    eprintln!("WARM_PARTS: the same for the warm-up slots, all three if not given");
    eprintln!("fulu|gloas balances COUNT [VALIDATORS]: only asks the stand-in chain for balances COUNT times");
    std::process::exit(2);
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let number = |at: usize, otherwise: u64| -> u64 {
        match words.get(at) {
            Some(word) => word.parse().unwrap_or_else(|_| usage()),
            None => otherwise,
        }
    };
    let fulu = Config::mainnet();
    let mut gloas = Config::mainnet();
    gloas.gloas_epoch = 0;
    if words.is_empty() {
        for (name, config) in [("fulu", fulu), ("gloas", gloas)] {
            measure(&format!("{name}, finality moving"), config, 2_430_000, 160, 96, true, "vhc", "vhc");
            measure(&format!("{name}, no finality"), config, 2_430_000, 10_000 - 64, 64, false, "vhc", "vhc");
        }
        return;
    }
    if words.len() < 3 {
        usage();
    }
    let mut config = match words[0].as_str() {
        "fulu" => fulu,
        "gloas" => gloas,
        _ => usage(),
    };
    if words[1] == "balances" {
        let mut net = Net::new(config, number(3, 2_430_000) as usize);
        let mut sum = 0;
        for _ in 0..number(2, 0) {
            sum += net.balances(&Checkpoint { epoch: 0, root: [0u8; 32] }).map(|balances| balances.voting).unwrap_or(0);
        }
        println!("balances asked {} times, {sum}", net.asked[0]);
        return;
    }
    let final_moves = match words[1].as_str() {
        "moving" => true,
        "still" => false,
        _ => usage(),
    };
    config.slots_per_epoch = number(6, config.slots_per_epoch);
    let warm_parts = words.get(7).map(|word| word.as_str()).unwrap_or("vhc");
    measure(&words[..2].join(" "), config, number(4, 2_430_000) as usize, number(5, 160), number(3, 96), final_moves, &words[2], warm_parts);
}
