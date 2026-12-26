use std::path::Path;
use std::time::Instant;

use beacon::Network;
use beaconchain::{anchor, Checks, Halt, Root, Route, Walker};
use beaconstate::Config;
use keyed::HashMap;
use statetransition::views;

use crate::replay::numbered;

pub const GRAFFITI: usize = 4 + 96 + 84 + 168;
const UNSIGNED: Checks = Checks { signatures: false, state_root: false, execution_valid: true };

pub struct Dice(pub u64);

impl Dice {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    pub fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

struct Leaf {
    parent: Root,
    slot: u64,
    body: Vec<u8>,
    state_root: Root,
    source: usize,
}

#[derive(Default)]
struct Tree(HashMap<Root, Leaf>);

impl Route for Tree {
    fn parent(&self, root: &Root) -> Option<Root> {
        self.0.get(root).map(|leaf| leaf.parent)
    }

    fn body(&self, root: &Root) -> Option<Vec<u8>> {
        self.0.get(root).map(|leaf| leaf.body.clone()).filter(|body| !body.is_empty())
    }
}

pub fn swap(bytes: &mut [u8], old: &Root, new: &Root) {
    let mut at = 0;
    while at + 32 <= bytes.len() {
        if bytes[at..at + 32] == old[..] {
            bytes[at..at + 32].copy_from_slice(new);
            at += 32;
        } else {
            at += 1;
        }
    }
}

pub fn network_in(bytes: &[u8]) -> Option<Network> {
    [Network::mainnet(), Network::sepolia(), Network::hoodi()].into_iter().find(|network| bytes[8..40] == network.genesis_validators_root)
}

pub fn run(words: &[String]) -> bool {
    match walk(Path::new(&words[0]), words.get(1).and_then(|word| word.parse().ok()).unwrap_or(600)) {
        Ok(()) => true,
        Err(fault) => {
            println!("walk: {fault}");
            false
        }
    }
}

fn walk(folder: &Path, hops: usize) -> Result<(), String> {
    let (start, path) = numbered(folder, "state-").into_iter().next().ok_or("no state-<slot>.ssz in the folder")?;
    let bytes = std::fs::read(path).map_err(|fault| fault.to_string())?;
    let network = network_in(&bytes).ok_or("a state of an unknown network")?;
    let config = Config::of(&network).ok_or("a network without rules")?;
    let begin = || anchor::read(&network, &bytes, 4).map(|anchor| Walker::new(anchor, &config, &[3; 32])).map_err(|fault| format!("{fault:?}"));
    let blocks: Vec<Vec<u8>> = numbered(folder, "block-").into_iter().filter(|(slot, _)| *slot > start).map(|(_, path)| std::fs::read(path).unwrap()).collect();
    let mut walker = begin()?;
    let first = walker.root();
    let first_state = walker.parts().0.root();
    let (mut tree, mut order, mut dice, mut refused, mut forks) = (Tree::default(), vec![first], Dice(1), 0, 0);
    let mut main = first;
    let mut state_roots = HashMap::from_iter([(first, first_state)]);
    for (at, block) in blocks.iter().enumerate() {
        let mut tries = vec![(main, at, block.clone(), true)];
        for _ in 0..dice.below(3) {
            let parent = order[order.len() - 1 - dice.below(order.len().min(12))];
            let source = tree.0.get(&parent).map_or(0, |leaf| leaf.source + 1).max(at.saturating_sub(dice.below(6))).min(blocks.len() - 1);
            let mut other = blocks[source].clone();
            let old: Root = other[116..148].try_into().unwrap();
            swap(&mut other, &old, &parent);
            other[GRAFFITI] ^= 1 + dice.below(255) as u8;
            tries.push((parent, source, other, false));
        }
        for (parent, source, body, real) in tries {
            walker.go_to(&parent, &tree).map_err(|halt| format!("to a parent: {halt:?}"))?;
            let forms = {
                let slot = u64::from_le_bytes(body[100..108].try_into().unwrap());
                if slot > walker.slot() && dice.below(2) == 0 {
                    walker.go_ahead(slot).map_err(|refusal| refusal.reason.to_string())?;
                }
                walker.state().forms().clone()
            };
            let (view, _) = views::parse_signed(forms.as_ref(), &body).map_err(|refusal| refusal.reason.to_string())?;
            let (root, slot, claimed) = (view.root, view.slot, view.state_root);
            if tree.0.contains_key(&root) {
                continue;
            }
            match walker.apply(&root, &body, &UNSIGNED) {
                Ok(()) => {
                    let state_root = walker.parts().0.root();
                    if real && state_root != claimed {
                        return Err(format!("slot {slot}: the state root is not the block's"));
                    }
                    tree.0.insert(root, Leaf { parent, slot, body, state_root, source });
                    state_roots.insert(root, state_root);
                    order.push(root);
                    if real {
                        main = root;
                    } else {
                        forks += 1;
                    }
                }
                Err(refusal) if real => return Err(format!("slot {slot}: {}", refusal.reason)),
                Err(_) => {
                    refused += 1;
                    walker.come_back();
                    if walker.parts().0.root() != state_roots[&parent] {
                        return Err(format!("slot {slot}: a refused block changed the state"));
                    }
                }
            }
        }
    }
    println!("tree of {} blocks, {forks} of them on side branches, {refused} refused", order.len() - 1);
    for _ in 0..12 {
        let target = order[dice.below(order.len())];
        let mut fresh = begin()?;
        fresh.go_to(&target, &tree).map_err(|halt| format!("fresh: {halt:?}"))?;
        if fresh.parts().0.root() != state_roots[&target] {
            return Err(String::from("a fresh walk ends in another state"));
        }
    }
    let (started, mut redone, mut longest) = (Instant::now(), 0, 0);
    for hop in 0..hops {
        let near = dice.below(4) != 0;
        let target = if near { order[order.len() - 1 - dice.below(order.len().min(9))] } else { order[dice.below(order.len())] };
        let done = walker.go_to(&target, &tree).map_err(|halt| format!("hop {hop}: {halt:?}"))?;
        redone += done;
        longest = longest.max(done);
        if walker.root() != target {
            return Err(format!("hop {hop}: stands elsewhere"));
        }
        let slot = tree.0.get(&target).map_or(start, |leaf| leaf.slot);
        match dice.below(3) {
            0 => {
                walker.go_ahead(slot + 1 + dice.below(40) as u64).map_err(|refusal| refusal.reason.to_string())?;
                if dice.below(2) == 0 {
                    continue;
                }
                walker.go_ahead(slot + 41).map_err(|refusal| refusal.reason.to_string())?;
                walker.come_back();
            }
            1 => walker.come_back(),
            _ => continue,
        }
        if walker.parts().0.root() != state_roots[&target] || walker.slot() != slot {
            return Err(format!("hop {hop}: the state is not the one of that block"));
        }
    }
    println!("{hops} hops, {redone} blocks redone, {longest} at most in one hop, {:.2} s", started.elapsed().as_secs_f64());
    settled(&mut walker, &tree, &order, &state_roots, &main, &mut dice)?;
    let mut walker = begin()?;
    let strange = [7u8; 32];
    if walker.go_to(&strange, &tree) != Err(Halt::Unknown(strange)) {
        return Err(String::from("an unknown block was found"));
    }
    if let Some(leaf) = tree.0.get_mut(&main) {
        leaf.body.clear();
    }
    let away = walker.go_to(&first, &tree);
    let lost = walker.go_to(&main, &tree);
    if away != Ok(0) || lost != Err(Halt::NoBody(main)) || walker.parts().0.root() != first_state {
        return Err(format!("without a body: {lost:?}"));
    }
    println!("walk ok");
    Ok(())
}

fn settled(walker: &mut Walker, tree: &Tree, order: &[Root], state_roots: &HashMap<Root, Root>, main: &Root, dice: &mut Dice) -> Result<(), String> {
    walker.go_to(main, tree).map_err(|halt| format!("to the head: {halt:?}"))?;
    let mut trunk = vec![*main];
    while let Some(parent) = tree.parent(&trunk[trunk.len() - 1]) {
        trunk.push(parent);
    }
    trunk.reverse();
    let mut at = 0;
    let (mut held, mut lost) = (0, 0);
    while at < trunk.len() {
        let target = order[dice.below(order.len())];
        let mut above = target;
        while above != trunk[at] && tree.parent(&above).is_some() {
            above = tree.parent(&above).unwrap();
        }
        let stands = above == trunk[at];
        let went = walker.go_to(&target, tree);
        if went.is_ok() != stands {
            return Err(format!("settled at {at}: {went:?}"));
        }
        let expected = if stands { target } else { walker.root() };
        walker.come_back();
        if walker.parts().0.root() != state_roots[&expected] {
            return Err(format!("settled at {at}: another state"));
        }
        if stands { held += 1 } else { lost += 1 }
        walker.go_to(main, tree).map_err(|halt| format!("back to the head: {halt:?}"))?;
        if dice.below(2) == 0 {
            walker.go_ahead(walker.slot() + 1).map_err(|refusal| refusal.reason.to_string())?;
        }
        if dice.below(3) == 0 {
            at = (at + 1 + dice.below(9)).min(trunk.len());
            if at < trunk.len() && (!walker.settle(&trunk[at]) || walker.len() != trunk.len() - 1 - at) {
                return Err(format!("cannot settle at {at}"));
            }
        }
    }
    println!("settling: {held} hops above the settled block, {lost} refused below it");
    if held < 10 || lost < 10 { Err(String::from("too few hops")) } else { Ok(()) }
}
