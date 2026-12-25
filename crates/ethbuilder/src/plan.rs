use std::cmp::Ordering;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

const ROUNDS: usize = 24;
const CLOSE: f64 = 0.99;
const SEEDS: usize = 8;
const NOBODY: u32 = u32::MAX;
const DIMENSIONS: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Item {
    pub value: u128,
    pub tip: u128,
    pub execution: u64,
    pub state: u64,
    pub blobs: u64,
    pub execution_limit: u64,
    pub state_limit: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Space {
    pub execution: u64,
    pub state: u64,
    pub blobs: u64,
}

impl Space {
    fn without(&self, item: &Item) -> Space {
        Space { execution: self.execution - item.execution, state: self.state - item.state, blobs: self.blobs - item.blobs }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pick {
    pub chain: u32,
    pub at: u32,
}

pub struct Plan {
    pub picks: Vec<Pick>,
    pub spare: Vec<Pick>,
    pub value: u128,
    pub bound: f64,
}

#[derive(Clone, Copy)]
struct Run {
    chain: u32,
    from: u32,
    to: u32,
    value: f64,
    use_of: [f64; DIMENSIONS],
}

type Prices = [f64; DIMENSIONS];

fn weights(item: &Item, space: &Space) -> [f64; DIMENSIONS] {
    let share = |used: u64, whole: u64| if whole == 0 { used as f64 } else { used as f64 / whole as f64 };
    [share(item.execution, space.execution), share(item.state, space.state), share(item.blobs, space.blobs)]
}

fn cost(use_of: &[f64; DIMENSIONS], prices: &Prices) -> f64 {
    use_of[0] * prices[0] + use_of[1] * prices[1] + use_of[2] * prices[2]
}

fn fits(item: &Item, space: &Space) -> bool {
    item.execution_limit <= space.execution && item.state_limit <= space.state && item.blobs <= space.blobs
}

fn join(run: &mut Run, next: &Run) {
    run.to = next.to;
    run.value += next.value;
    for at in 0..DIMENSIONS {
        run.use_of[at] += next.use_of[at];
    }
}

fn denser(left: &Run, right: &Run, prices: &Prices) -> bool {
    left.value * cost(&right.use_of, prices) > right.value * cost(&left.use_of, prices)
}

fn runs(chains: &[Vec<Item>], space: &Space, prices: &Prices) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    for (chain, items) in chains.iter().enumerate() {
        let first = out.len();
        for (at, item) in items.iter().enumerate() {
            if !fits(item, space) {
                break;
            }
            out.push(Run { chain: chain as u32, from: at as u32, to: at as u32 + 1, value: item.value as f64, use_of: weights(item, space) });
            while out.len() - first > 1 && denser(&out[out.len() - 1], &out[out.len() - 2], prices) {
                let last = out[out.len() - 1];
                out.pop();
                if let Some(before) = out.last_mut() {
                    join(before, &last);
                }
            }
        }
    }
    out
}

fn taken_at(runs: &[Run], prices: &Prices) -> (f64, [f64; DIMENSIONS]) {
    let mut bound = prices[0] + prices[1] + prices[2];
    let mut used = [0f64; DIMENSIONS];
    for run in runs.iter() {
        let gain = run.value - cost(&run.use_of, prices);
        if gain > 0.0 {
            bound += gain;
            for at in 0..DIMENSIONS {
                used[at] += run.use_of[at];
            }
        }
    }
    (bound, used)
}

fn single(chains: &[Vec<Item>], space: &Space, at: usize) -> (f64, Prices, [f64; DIMENSIONS]) {
    let mut prices = [0f64; DIMENSIONS];
    prices[at] = 1.0;
    let mut order = runs(chains, space, &prices);
    let density = |run: &Run| if run.use_of[at] > 0.0 { run.value / run.use_of[at] } else { f64::INFINITY };
    order.sort_unstable_by(|left, right| density(right).partial_cmp(&density(left)).unwrap_or(Ordering::Equal));
    let mut used = 0f64;
    prices[at] = 0.0;
    for run in order.iter() {
        if used + run.use_of[at] > 1.0 {
            prices[at] = density(run);
            break;
        }
        used += run.use_of[at];
    }
    let (bound, used) = taken_at(order.as_slice(), &prices);
    (bound, prices, used)
}

fn price(chains: &[Vec<Item>], space: &Space) -> (f64, Prices) {
    let mut best = single(chains, space, 0);
    for at in 1..DIMENSIONS {
        let other = single(chains, space, at);
        if other.0 < best.0 {
            best = other;
        }
    }
    if best.2.iter().all(|used| *used <= 1.000_001) {
        return (best.0, best.1);
    }
    let scale = best.1.iter().fold(0f64, |most, price| most.max(*price));
    let mut prices = best.1;
    let mut step = scale / 2.0;
    let mut round = 0;
    while round < ROUNDS {
        let (bound, used) = taken_at(runs(chains, space, &prices).as_slice(), &prices);
        if bound < best.0 {
            best = (bound, prices, used);
        }
        let slope = [1.0 - used[0], 1.0 - used[1], 1.0 - used[2]];
        let length = slope.iter().fold(0f64, |most, slope| most.max(slope.abs()));
        if length == 0.0 {
            break;
        }
        for at in 0..DIMENSIONS {
            prices[at] = (prices[at] - step * slope[at] / length.max(1.0)).max(0.0);
        }
        step *= 0.75;
        if round % 6 == 5 {
            prices = best.1;
        }
        round += 1;
    }
    (best.0, best.1)
}

struct Fill<'c> {
    chains: &'c [Vec<Item>],
    whole: Space,
    left: Space,
    lengths: Vec<u32>,
    value: u128,
}

impl Fill<'_> {
    fn take(&mut self, chain: u32) -> bool {
        let at = self.lengths[chain as usize];
        let Some(item) = self.chains[chain as usize].get(at as usize) else { return false };
        if !fits(item, &self.whole) || item.execution > self.left.execution || item.state > self.left.state || item.blobs > self.left.blobs {
            return false;
        }
        self.left = self.left.without(item);
        self.lengths[chain as usize] = at + 1;
        self.value += item.value;
        true
    }

    fn give_back(&mut self, chain: u32) {
        let at = self.lengths[chain as usize] - 1;
        let item = &self.chains[chain as usize][at as usize];
        self.left = Space { execution: self.left.execution + item.execution, state: self.left.state + item.state, blobs: self.left.blobs + item.blobs };
        self.lengths[chain as usize] = at;
        self.value -= item.value;
    }
}

fn greedy<'c>(chains: &'c [Vec<Item>], space: &Space, prices: &Prices, largest: bool) -> Fill<'c> {
    let mut order = runs(chains, space, prices);
    let density = |run: &Run| {
        let cost = cost(&run.use_of, prices);
        if cost > 0.0 { run.value / cost } else { f64::INFINITY }
    };
    order.sort_unstable_by(|left, right| {
        density(right).partial_cmp(&density(left)).unwrap_or(Ordering::Equal).then(right.value.partial_cmp(&left.value).unwrap_or(Ordering::Equal)).then((left.chain, left.from).cmp(&(right.chain, right.from)))
    });
    let mut fill = Fill { chains, whole: *space, left: *space, lengths: vec![0; chains.len()], value: 0 };
    let worth = |chain: &Vec<Item>| chain.iter().scan(*space, |left, item| fits(item, left).then(|| *left = left.without(item)).map(|_| item.value)).sum::<u128>();
    if let Some((chain, _)) = chains.iter().enumerate().filter(|_| largest).max_by_key(|(_, chain)| worth(chain)) {
        while fill.take(chain as u32) {}
    }
    for run in order.iter() {
        while fill.lengths[run.chain as usize] >= run.from && fill.lengths[run.chain as usize] < run.to {
            if !fill.take(run.chain) {
                break;
            }
        }
    }
    for run in order.iter() {
        while fill.take(run.chain) {}
    }
    fill
}

fn exchange(fill: &mut Fill, most: usize) {
    let mut tried = 0;
    let mut improved = true;
    while improved {
        improved = false;
        for out in 0..fill.chains.len() as u32 {
            if fill.lengths[out as usize] == 0 {
                continue;
            }
            let (before, lengths, left) = (fill.value, fill.lengths.clone(), fill.left);
            let mut best: Option<(u128, Vec<u32>, Space)> = None;
            while fill.lengths[out as usize] > 0 {
                fill.give_back(out);
                let (held, held_left, held_value) = (fill.lengths.clone(), fill.left, fill.value);
                for first in 0..fill.chains.len() as u32 {
                    if first == out || !fill.take(first) {
                        continue;
                    }
                    for next in 0..fill.chains.len() as u32 {
                        while (next != out || fill.lengths[out as usize] == 0) && fill.take(next) {}
                    }
                    if fill.value > before && best.as_ref().is_none_or(|best| best.0 < fill.value) {
                        best = Some((fill.value, fill.lengths.clone(), fill.left));
                    }
                    (fill.lengths, fill.left, fill.value) = (held.clone(), held_left, held_value);
                    tried += 1;
                    if tried > most {
                        break;
                    }
                }
                if tried > most {
                    break;
                }
            }
            match best {
                Some(better) => {
                    (fill.value, fill.lengths, fill.left) = better;
                    improved = true;
                }
                None => (fill.value, fill.lengths, fill.left) = (before, lengths, left),
            }
            if tried > most {
                return;
            }
        }
    }
}

struct Last {
    tip: u128,
    chain: u32,
}

impl PartialEq for Last {
    fn eq(&self, other: &Last) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Last {}

impl PartialOrd for Last {
    fn partial_cmp(&self, other: &Last) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Last {
    fn cmp(&self, other: &Last) -> Ordering {
        other.tip.cmp(&self.tip).then(self.chain.cmp(&other.chain))
    }
}

pub fn order(chains: &[Vec<Item>], lengths: &[u32], space: &Space) -> (Vec<Pick>, Vec<Pick>) {
    let mut left: Vec<u32> = lengths.to_vec();
    let (mut execution, mut state) = (0u64, 0u64);
    for (items, length) in chains.iter().zip(lengths.iter()) {
        for item in items[..*length as usize].iter() {
            execution += item.execution;
            state += item.state;
        }
    }
    let mut ready: BinaryHeap<Last> = BinaryHeap::new();
    let mut by_execution: BinaryHeap<Reverse<(u64, u32)>> = BinaryHeap::new();
    let mut by_state: BinaryHeap<Reverse<(u64, u32)>> = BinaryHeap::new();
    let offer = |by_execution: &mut BinaryHeap<Reverse<(u64, u32)>>, left: &[u32], chain: u32| {
        if left[chain as usize] > 0 {
            let item = &chains[chain as usize][left[chain as usize] as usize - 1];
            by_execution.push(Reverse((item.execution_limit.saturating_sub(item.execution), chain)));
        }
    };
    for chain in 0..chains.len() as u32 {
        offer(&mut by_execution, left.as_slice(), chain);
    }
    let mut back: Vec<Pick> = Vec::new();
    let mut dropped: Vec<Pick> = Vec::new();
    loop {
        while by_execution.peek().is_some_and(|Reverse((slack, _))| execution + slack <= space.execution) {
            if let Some(Reverse((_, chain))) = by_execution.pop() {
                let item = &chains[chain as usize][left[chain as usize] as usize - 1];
                by_state.push(Reverse((item.state_limit.saturating_sub(item.state), chain)));
            }
        }
        while by_state.peek().is_some_and(|Reverse((slack, _))| state + slack <= space.state) {
            if let Some(Reverse((_, chain))) = by_state.pop() {
                let item = &chains[chain as usize][left[chain as usize] as usize - 1];
                ready.push(Last { tip: item.tip, chain });
            }
        }
        let (chain, kept) = match ready.pop() {
            Some(last) => (last.chain, true),
            None => {
                let value_of = |chain: u32| chains[chain as usize][left[chain as usize] as usize - 1].value;
                let blocked = by_execution.iter().chain(by_state.iter()).map(|Reverse((_, chain))| *chain).min_by_key(|chain| (value_of(*chain), *chain));
                let Some(chain) = blocked else { break };
                by_execution.retain(|Reverse((_, other))| *other != chain);
                by_state.retain(|Reverse((_, other))| *other != chain);
                (chain, false)
            }
        };
        left[chain as usize] -= 1;
        let at = left[chain as usize];
        let item = &chains[chain as usize][at as usize];
        execution -= item.execution;
        state -= item.state;
        if kept {
            back.push(Pick { chain, at });
        } else {
            back.retain(|pick| {
                let after = pick.chain == chain;
                if after {
                    dropped.push(*pick);
                }
                !after
            });
            dropped.push(Pick { chain, at });
        }
        offer(&mut by_execution, left.as_slice(), chain);
    }
    back.reverse();
    dropped.sort_unstable_by_key(|pick| (pick.chain, pick.at));
    (back, dropped)
}

struct Filled {
    picks: Vec<Pick>,
    spare: Vec<Pick>,
    value: u128,
}

fn filled(chains: &[Vec<Item>], picks: Vec<Pick>, ranked: &[Pick], space: &Space) -> Filled {
    let item_of = |pick: &Pick| &chains[pick.chain as usize][pick.at as usize];
    let mut out = Filled { picks, spare: Vec::new(), value: 0 };
    let mut room = *space;
    let mut lengths: Vec<u32> = vec![0; chains.len()];
    for at in 0..out.picks.len() {
        let pick = out.picks[at];
        lengths[pick.chain as usize] += 1;
        out.value += item_of(&pick).value;
        room = room.without(item_of(&pick));
    }
    let mut found = true;
    while found {
        found = false;
        for pick in ranked.iter() {
            if lengths[pick.chain as usize] == pick.at && fits(item_of(pick), &room) {
                lengths[pick.chain as usize] += 1;
                out.value += item_of(pick).value;
                room = room.without(item_of(pick));
                out.picks.push(*pick);
                found = true;
            }
        }
    }
    out.spare.extend(ranked.iter().filter(|pick| lengths[pick.chain as usize] <= pick.at).copied());
    out
}

pub fn plan(chains: &[Vec<Item>], space: &Space, effort: usize) -> Plan {
    let (bound, prices) = price(chains, space);
    let mut fill = greedy(chains, space, &prices, false);
    for at in 0..=DIMENSIONS {
        if fill.value as f64 >= bound * CLOSE {
            break;
        }
        let mut alone = prices;
        if at < DIMENSIONS {
            alone = [0f64; DIMENSIONS];
            alone[at] = 1.0;
        }
        let other = greedy(chains, space, &alone, at == DIMENSIONS);
        if other.value > fill.value {
            fill = other;
        }
    }
    if effort > 0 {
        exchange(&mut fill, effort);
    }
    let mut ranked: Vec<Pick> = Vec::new();
    for (chain, items) in chains.iter().enumerate() {
        ranked.extend((0..items.len() as u32).map(|at| Pick { chain: chain as u32, at }));
    }
    let item_of = |pick: &Pick| &chains[pick.chain as usize][pick.at as usize];
    ranked.sort_unstable_by(|left, right| item_of(right).tip.cmp(&item_of(left).tip).then((left.chain, left.at).cmp(&(right.chain, right.at))));
    let (picks, dropped) = order(chains, fill.lengths.as_slice(), space);
    let mut best = filled(chains, picks, ranked.as_slice(), space);
    if !dropped.is_empty() {
        let mut by_value = ranked.clone();
        by_value.sort_by_key(|pick| Reverse(item_of(pick).value));
        let mut seeds: Vec<u32> = vec![NOBODY];
        for pick in dropped.iter().chain(by_value.iter()).take(SEEDS) {
            if !seeds.contains(&pick.chain) {
                seeds.push(pick.chain);
            }
        }
        for seed in seeds {
            for ranked in [ranked.as_slice(), by_value.as_slice()] {
                let mut picks: Vec<Pick> = Vec::new();
                let mut left = *space;
                for (at, item) in chains.get(seed as usize).into_iter().flatten().enumerate() {
                    if !fits(item, &left) {
                        break;
                    }
                    left = left.without(item);
                    picks.push(Pick { chain: seed, at: at as u32 });
                }
                let other = filled(chains, picks, ranked, space);
                if other.value > best.value {
                    best = other;
                }
            }
        }
    }
    Plan { picks: best.picks, spare: best.spare, value: best.value, bound }
}
