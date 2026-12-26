use std::cell::RefCell;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use beaconchain::{anchor, Chain, Data, Everything, Fate, Root, Shelf};
use beaconstate::Config;
use keyed::HashMap;

use crate::replay::numbered;
use crate::walk::{network_in, swap, Dice, GRAFFITI};

#[derive(Default)]
struct Bodies(RefCell<HashMap<Root, Vec<u8>>>);

impl Shelf for Bodies {
    fn keep(&mut self, root: &Root, _slot: u64, signed: &[u8]) {
        self.0.borrow_mut().insert(*root, signed.to_vec());
    }

    fn body(&self, root: &Root) -> Option<Vec<u8>> {
        self.0.borrow().get(root).cloned()
    }
}

struct Perhaps(bool);

impl Data for Perhaps {
    fn here(&self, _root: &Root, _slot: u64, _commitments: usize) -> bool {
        self.0
    }
}

pub fn run(words: &[String]) -> bool {
    let outcome = straight(Path::new(&words[0])).and_then(|()| tangled(Path::new(&words[0]), 1)).and_then(|()| tangled(Path::new(&words[0]), 2));
    if let Err(fault) = &outcome {
        println!("chain: {fault}");
    }
    outcome.is_ok()
}

struct Tape {
    config: Config,
    genesis_ms: u64,
    state: Vec<u8>,
    network: beacon::Network,
    blocks: Vec<(u64, Vec<u8>)>,
}

fn tape(folder: &Path) -> Result<Tape, String> {
    let (start, path) = numbered(folder, "state-").into_iter().next().ok_or("no state-<slot>.ssz in the folder")?;
    let state = std::fs::read(path).map_err(|fault| fault.to_string())?;
    let network = network_in(&state).ok_or("a state of an unknown network")?;
    let config = Config::of(&network).ok_or("a network without rules")?;
    let genesis_ms = u64::from_le_bytes(state[..8].try_into().unwrap()) * 1000;
    let blocks = numbered(folder, "block-").into_iter().filter(|(slot, _)| *slot > start).map(|(slot, path)| (slot, std::fs::read(path).unwrap())).collect();
    Ok(Tape { config, genesis_ms, state, network, blocks })
}

impl Tape {
    fn chain(&self) -> Result<Chain<Bodies>, String> {
        let anchor = anchor::read(&self.network, &self.state, 8).map_err(|fault| format!("{fault:?}"))?;
        Chain::new(anchor, &self.config, self.genesis_ms, u64::MAX, &[5; 32], Bodies::default()).map_err(|trouble| format!("the anchor: {trouble:?}"))
    }

    fn at(&self, slot: u64, into: u64) -> u64 {
        self.genesis_ms + slot * self.config.slot_duration_ms + into
    }
}

fn straight(folder: &Path) -> Result<(), String> {
    let tape = tape(folder)?;
    let started = Instant::now();
    let mut chain = tape.chain()?;
    println!("anchor in {:.0} ms, finalized epoch {}", started.elapsed().as_secs_f64() * 1e3, chain.finalized().epoch);
    let (mut imports, mut heads, mut idle, mut confirms, mut sums) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut unsure = 0;
    for (slot, block) in &tape.blocks {
        let began = Instant::now();
        chain.tick(tape.at(*slot, 0)).map_err(|trouble| format!("tick: {trouble:?}"))?;
        if let Err(trouble) = chain.confirm() {
            unsure += 1;
            if unsure == 1 {
                println!("slot {slot}: not confirmed: {trouble:?}");
            }
        }
        confirms.push(began.elapsed().as_secs_f64() * 1e3);
        chain.tick(tape.at(*slot, 1500)).map_err(|trouble| format!("tick: {trouble:?}"))?;
        let began = Instant::now();
        let mut fate = chain.import(block, &Everything, false);
        if let Fate::NoPayload(_, parent) = fate {
            chain.payload_here(&parent, None).map_err(|refusal| format!("slot {slot}: the payload of the parent: {refusal:?}"))?;
            fate = chain.import(block, &Everything, false);
        }
        let root = match fate {
            Fate::Imported(root) => root,
            other => return Err(format!("slot {slot}: {other:?}")),
        };
        imports.push(began.elapsed().as_secs_f64() * 1e3);
        let began = Instant::now();
        let head = chain.head().map_err(|trouble| format!("slot {slot}: the head: {trouble:?}"))?;
        heads.push(began.elapsed().as_secs_f64() * 1e3);
        if head.node.root != root || head.slot != *slot {
            return Err(format!("slot {slot}: the head is at {}", head.slot));
        }
        let began = Instant::now();
        chain.prepare().map_err(|trouble| format!("slot {slot}: ahead: {trouble:?}"))?;
        idle.push(began.elapsed().as_secs_f64() * 1e3);
        let began = Instant::now();
        let due = chain.take_unsummed();
        for unsummed in &due {
            chain.put_sums(&Arc::new(unsummed.summed()));
        }
        if !due.is_empty() {
            sums.push(began.elapsed().as_secs_f64() * 1e3 / due.len() as f64);
        }
    }
    let head = chain.head().map_err(|trouble| format!("{trouble:?}"))?;
    println!("{} blocks: justified {} final {} confirmed hash {:02x}{:02x}{:02x}, {} records, {} steps", tape.blocks.len(), head.justified.epoch, head.finalized.epoch, head.safe[0], head.safe[1], head.safe[2], chain.facts().len(), chain.walker().len());
    for (name, times) in [("import", &mut imports), ("head", &mut heads), ("ahead", &mut idle), ("confirm", &mut confirms), ("sums of an epoch, elsewhere", &mut sums)] {
        times.sort_by(f64::total_cmp);
        println!("{name}: p50 {:.2} ms, p90 {:.2} ms, most {:.2} ms", times[times.len() / 2], times[times.len() * 9 / 10], times[times.len() - 1]);
    }
    Ok(())
}

fn tangled(folder: &Path, seed: u64) -> Result<(), String> {
    let tape = tape(folder)?;
    let mut chain = tape.chain()?;
    let mut dice = Dice(seed);
    let mut waiting: Vec<(Root, Vec<u8>, bool)> = Vec::new();
    let mut parents = vec![chain.finalized().root];
    let mut slots = HashMap::from_iter([(parents[0], 0)]);
    let mut counts: HashMap<&'static str, usize> = HashMap::default();
    let mut note = |name: &'static str| *counts.entry(name).or_insert(0) += 1;
    let mut trunk = Vec::new();
    for (at, (slot, block)) in tape.blocks.iter().enumerate() {
        chain.tick(tape.at(*slot, dice.below(11_000) as u64)).map_err(|trouble| format!("tick: {trouble:?}"))?;
        let _ = chain.confirm();
        if let Some((next, later)) = tape.blocks.get(at + 1) {
            match chain.import(later, &Everything, true) {
                Fate::Early(_, when) if when == *next => note("early"),
                other => return Err(format!("slot {next} at slot {slot}: {other:?}")),
            }
        }
        let mut bent = block.clone();
        bent[100 + 48 + dice.below(32)] ^= 1;
        let bent_root = match chain.import(&bent, &Everything, true) {
            Fate::Imported(root) => root,
            Fate::NoParent(root, _) | Fate::ParentPending(root, _) | Fate::NoPayload(root, _) => root,
            other => return Err(format!("slot {slot}: another state root, unchecked: {other:?}")),
        };
        slots.insert(bent_root, *slot);
        let mut arrivals = vec![(block.clone(), true)];
        for _ in 0..dice.below(3) {
            let parent = parents[parents.len() - 1 - dice.below(parents.len().min(8))];
            let mut other = tape.blocks[at.saturating_sub(dice.below(4))].1.clone();
            if slots[&parent] >= u64::from_le_bytes(other[100..108].try_into().unwrap()) {
                continue;
            }
            let old: Root = other[116..148].try_into().unwrap();
            swap(&mut other, &old, &parent);
            other[GRAFFITI] ^= 1 + dice.below(255) as u8;
            arrivals.push((other, false));
        }
        if dice.below(2) == 0 {
            arrivals.reverse();
        }
        let mut late = Vec::new();
        for (body, main) in arrivals {
            if dice.below(4) == 0 {
                late.push((body, main));
                continue;
            }
            offer(&mut chain, body, main, &mut dice, &mut waiting, &mut parents, &mut slots, &mut trunk, &mut note)?;
        }
        for (body, main) in late {
            offer(&mut chain, body, main, &mut dice, &mut waiting, &mut parents, &mut slots, &mut trunk, &mut note)?;
        }
        let head = chain.head().map_err(|trouble| format!("slot {slot}: the head: {trouble:?}"))?;
        let anchor = trunk.len().checked_sub(4).map(|at| trunk[at]);
        if let Some(low) = anchor {
            let low_slot = slots[&low];
            if gossiprules::Chain::ancestor(chain.facts(), &head.node.root, low_slot) != Some(low) {
                return Err(format!("slot {slot}: the head left the chain that has the votes"));
            }
        }
        if dice.below(3) == 0 {
            chain.prepare().map_err(|trouble| format!("slot {slot}: ahead: {trouble:?}"))?;
        }
    }
    let mut names: Vec<_> = counts.into_iter().collect();
    names.sort();
    println!("tangled {seed}: {names:?}, final {}", chain.finalized().epoch);
    println!("chain ok");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn offer(
    chain: &mut Chain<Bodies>,
    body: Vec<u8>,
    main: bool,
    dice: &mut Dice,
    waiting: &mut Vec<(Root, Vec<u8>, bool)>,
    parents: &mut Vec<Root>,
    slots: &mut HashMap<Root, u64>,
    trunk: &mut Vec<Root>,
    note: &mut impl FnMut(&'static str),
) -> Result<(), String> {
    let mut ready = vec![(body, main)];
    while let Some((body, main)) = ready.pop() {
        let slot = u64::from_le_bytes(body[100..108].try_into().unwrap());
        let available = dice.below(3) != 0;
        let mut fate = chain.import(&body, &Perhaps(available), true);
        if let Fate::NoPayload(_, parent) = fate {
            note("before the payload");
            chain.payload_here(&parent, None).map_err(|refusal| format!("slot {slot}: the payload of the parent: {refusal:?}"))?;
            fate = chain.import(&body, &Perhaps(available), true);
        }
        if let Fate::NoData(root) = fate {
            note("without data");
            if chain.import(&body, &Everything, true) != Fate::Known(root) {
                return Err(String::from("a block without its data is not known"));
            }
            fate = chain.admit(&root);
        }
        match fate {
            Fate::Imported(root) => {
                note(if main { "main" } else { "side" });
                if chain.import(&body, &Everything, true) != Fate::Known(root) {
                    return Err(String::from("an imported block is not known"));
                }
                parents.push(root);
                slots.insert(root, slot);
                if main {
                    trunk.push(root);
                }
                let mut at = 0;
                while at < waiting.len() {
                    if waiting[at].0 == root {
                        let (_, body, main) = waiting.remove(at);
                        ready.push((body, main));
                    } else {
                        at += 1;
                    }
                }
            }
            Fate::NoParent(_, parent) | Fate::ParentPending(_, parent) => {
                note("before its parent");
                waiting.push((parent, body, main));
            }
            Fate::Refused(Some(root), reason) if !main => {
                note("refused");
                match chain.import(&body, &Everything, true) {
                    Fate::Refused(Some(again), _) if again == root => {}
                    other => return Err(format!("a refused block ({reason:?}) came back as {other:?}")),
                }
            }
            Fate::Old(_) if !main => note("old"),
            other => return Err(format!("slot {slot}: main {main}: {other:?}")),
        }
    }
    Ok(())
}
