use crate::{hex, sender_key, Item};
use evm::B256;
use std::collections::BTreeMap;

const SECOND: u64 = 1_000_000_000;
const LONG_GAP: u64 = 8192;
const LONGEST_GAP: u64 = 200_000_000;
const CANDIDATES: usize = 4;
const REMEMBERED: usize = 64;
const QUIET_NS: u64 = 4 * SECOND;
const STALL_NS: u64 = 20 * SECOND;
const HOPELESS_NS: u64 = 30 * SECOND;
const FIRM_RANGES: usize = 3;

pub enum Stop {
    Block(String),
    Node(String),
}

impl From<String> for Stop {
    fn from(reason: String) -> Stop {
        Stop::Node(reason)
    }
}

impl Stop {
    pub fn reason(self) -> String {
        match self {
            Stop::Block(reason) | Stop::Node(reason) => reason,
        }
    }
}

pub struct Shelf {
    items: BTreeMap<u64, Vec<Item>>,
    fetched_bytes: usize,
    heard_bytes: usize,
}

impl Shelf {
    pub fn new() -> Shelf {
        Shelf { items: BTreeMap::new(), fetched_bytes: 0, heard_bytes: 0 }
    }

    fn count(&mut self, item: &Item, arriving: bool) {
        let size = item.header.len() + item.body.len() + item.receipts.len();
        let total = if item.received_ms == 0 { &mut self.fetched_bytes } else { &mut self.heard_bytes };
        *total = if arriving { *total + size } else { *total - size };
    }

    pub fn fetched_bytes(&self) -> usize {
        self.fetched_bytes
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn at(&self, number: u64) -> &[Item] {
        self.items.get(&number).map_or(&[], |items| items.as_slice())
    }

    pub fn lead(&self, next: u64) -> Option<(u64, B256)> {
        self.items.range(next..).find_map(|(number, items)| items.iter().find(|item| item.vouched).map(|item| (*number, item.parent_hash)))
    }

    pub fn put(&mut self, item: Item, recovery: &mut node::Recovery) {
        let held = self.items.entry(item.number).or_default();
        if let Some(same) = held.iter_mut().find(|other| other.hash == item.hash) {
            same.vouched |= item.vouched;
            return;
        }
        let mut displaced = None;
        if held.len() >= CANDIDATES {
            match held.iter().position(|other| item.vouched && !other.vouched) {
                Some(at) => displaced = Some(held.swap_remove(at)),
                None => return,
            }
        }
        if let Some(old) = displaced {
            self.lose(&old, recovery);
        }
        recovery.submit(sender_key(&item.hash), item.body.as_slice());
        self.count(&item, true);
        self.items.entry(item.number).or_default().push(item);
    }

    fn lose(&mut self, item: &Item, recovery: &mut node::Recovery) {
        self.count(item, false);
        recovery.forget(sender_key(&item.hash));
    }

    pub fn clear(&mut self, number: u64, recovery: &mut node::Recovery) {
        for item in self.items.remove(&number).unwrap_or_default() {
            self.lose(&item, recovery);
        }
    }

    pub fn clear_below(&mut self, next: u64, recovery: &mut node::Recovery) {
        while let Some((&number, _)) = self.items.first_key_value() {
            if number >= next {
                return;
            }
            self.clear(number, recovery);
        }
    }

    pub fn clear_unvouched(&mut self, recovery: &mut node::Recovery) {
        let numbers: Vec<u64> = self.items.keys().copied().collect();
        for number in numbers {
            let (kept, lost): (Vec<Item>, Vec<Item>) = self.items.remove(&number).unwrap_or_default().into_iter().partition(|item| item.vouched);
            for item in lost {
                self.lose(&item, recovery);
            }
            if !kept.is_empty() {
                self.items.insert(number, kept);
            }
        }
    }

    pub fn shed(&mut self, limit: usize, above: u64, recovery: &mut node::Recovery) {
        while self.heard_bytes > limit {
            let Some(number) = self.items.range(above.saturating_add(1)..).find(|(_, items)| items.iter().any(|item| item.received_ms != 0)).map(|(number, _)| *number) else { return };
            self.clear(number, recovery);
        }
    }

    pub fn take_next(&mut self, next: u64, parent: &B256, recovery: &mut node::Recovery) -> Result<Option<Item>, Vec<Item>> {
        self.clear_below(next, recovery);
        let Some(mut candidates) = self.items.remove(&next) else { return Ok(None) };
        for item in candidates.iter() {
            self.count(item, false);
        }
        match candidates.iter().position(|item| item.parent_hash == *parent) {
            Some(at) => {
                let taken = candidates.swap_remove(at);
                for item in candidates.iter() {
                    recovery.forget(sender_key(&item.hash));
                }
                Ok(Some(taken))
            }
            None => {
                for item in candidates.iter() {
                    recovery.forget(sender_key(&item.hash));
                }
                Err(candidates)
            }
        }
    }
}

pub struct View {
    pub now: u64,
    pub next: u64,
    pub parent: B256,
    pub lead: Option<(u64, B256)>,
    pub held: bool,
    pub tip: u64,
    pub estimate: u64,
    pub limit: u64,
}

#[derive(Clone, Copy)]
struct Goal {
    first: u64,
    last: u64,
    vouched: bool,
    agreed: bool,
    firm: bool,
}

#[derive(Clone, Copy)]
enum State {
    Idle,
    Vote(u64),
    Walk(Goal),
    Fetch(Goal),
}

pub struct Guide {
    state: State,
    listens: bool,
    undo: u64,
    rest_until: u64,
    began: u64,
    heard_at: u64,
    attempts: u64,
    mark: (u64, usize),
    moved_at: u64,
    proven: u64,
    signed: u64,
    first_word: u64,
    waiting_said_at: u64,
    refused: Vec<(B256, Vec<[u8; 2]>)>,
    refused_at: Option<(u64, u64)>,
    doubtful: Option<u64>,
}

impl Guide {
    pub fn new(listens: bool, undo: u64, first_word_s: u64, head: u64, now: u64) -> Guide {
        Guide { state: State::Idle, listens, undo, rest_until: 0, began: now, heard_at: 0, attempts: 0, mark: (0, 0), moved_at: now, proven: head, signed: head, first_word: first_word_s * SECOND, waiting_said_at: 0, refused: Vec::new(), refused_at: None, doubtful: None }
    }

    pub fn signed(&self) -> u64 {
        self.signed
    }

    pub fn busy(&self) -> bool {
        !matches!(self.state, State::Idle)
    }

    fn goal(&self) -> Option<Goal> {
        match self.state {
            State::Walk(goal) | State::Fetch(goal) => Some(goal),
            State::Idle | State::Vote(_) => None,
        }
    }

    pub fn last(&self) -> u64 {
        self.goal().map_or(0, |goal| goal.last)
    }

    pub fn vouched(&self) -> bool {
        self.goal().is_some_and(|goal| goal.vouched)
    }

    pub fn agreed(&self) -> bool {
        self.goal().is_some_and(|goal| goal.agreed)
    }

    pub fn reset(&mut self) {
        self.state = State::Idle;
    }

    pub fn rest(&mut self, net: &mut elnet::Node, now: u64, seconds: u64) {
        net.abandon();
        self.state = State::Idle;
        self.rest_until = now + seconds * SECOND;
    }

    pub fn executed(&mut self, number: u64, vouched: bool) {
        if vouched {
            self.signed = self.signed.max(number);
        }
        if vouched || self.goal().is_some_and(|goal| goal.firm && number <= goal.last) {
            self.proven = self.proven.max(number);
        }
        self.refused_at = None;
    }

    pub fn rewound(&mut self, target: u64) {
        self.proven = self.proven.min(target);
        self.signed = self.signed.min(target);
        self.state = State::Idle;
    }

    pub fn refuse(&mut self, number: u64, hash: B256, range: Option<[u8; 2]>, now: u64) -> usize {
        self.refused_at = self.refused_at.filter(|(at, _)| *at == number).or(Some((number, now)));
        let at = match self.refused.iter().position(|(known, _)| *known == hash) {
            Some(at) => at,
            None => {
                if self.refused.len() == REMEMBERED {
                    self.refused.remove(0);
                }
                self.refused.push((hash, Vec::new()));
                self.refused.len() - 1
            }
        };
        let ranges = &mut self.refused[at].1;
        if let Some(range) = range.filter(|range| !ranges.contains(range)) {
            ranges.push(range);
        }
        ranges.len()
    }

    pub fn hopeless(&self, now: u64) -> bool {
        self.refused_at.is_some_and(|(_, since)| now - since > HOPELESS_NS)
    }

    pub fn step(&mut self, net: &mut elnet::Node, view: &View) -> Option<(B256, bool)> {
        if view.lead.is_some() {
            self.heard_at = view.now;
        }
        match self.state {
            State::Idle => {
                self.choose(net, view);
                None
            }
            State::Vote(number) => {
                if net.vote_open() {
                    return None;
                }
                match net.vote() {
                    Some(outcome) if outcome.voters > 1 && outcome.ranges * 2 <= outcome.voters => {
                        println!("I\tvote_split\t{}\tranges\t{}/{}\tasking again", number, outcome.ranges, outcome.voters);
                        self.attempts += 1;
                        self.rest(net, view.now, 5);
                    }
                    Some(outcome) => {
                        println!("I\tvote\t{}\t0x{}\tranges\t{}/{}", number, hex(&outcome.hash), outcome.ranges, outcome.voters);
                        let agreed = outcome.ranges >= 2 && outcome.ranges * 2 > outcome.voters;
                        self.attempts = 0;
                        self.fetch(net, view, Goal { first: view.next, last: number, vouched: false, agreed, firm: agreed && outcome.ranges >= FIRM_RANGES }, outcome.hash);
                    }
                    None => {
                        self.attempts += 1;
                        self.rest(net, view.now, 2);
                    }
                }
                None
            }
            State::Walk(goal) => {
                if goal.first != view.next {
                    self.rest(net, view.now, 0);
                    return None;
                }
                let Some(found) = net.walked_parent() else {
                    self.watch(net, view, (view.next, net.walk_left().unwrap_or(0)));
                    return None;
                };
                if found == view.parent && net.start_walked(found, goal.first, goal.last) {
                    println!("I\twalked\t{}..{}", goal.first, goal.last);
                    self.state = State::Fetch(goal);
                    self.moved_at = view.now;
                    return None;
                }
                println!("I\twalk_apart\t{}\t0x{}\tours\t0x{}\tagreed\t{}", goal.first - 1, hex(&found), hex(&view.parent), goal.agreed);
                self.rest(net, view.now, 5);
                Some((found, goal.vouched)).filter(|_| goal.agreed)
            }
            State::Fetch(goal) => {
                if view.next > goal.last {
                    self.state = State::Idle;
                } else if !view.held {
                    if net.is_done() {
                        self.rest(net, view.now, 1);
                    } else {
                        self.watch(net, view, (view.next, net.verified_headers()));
                    }
                } else {
                    self.moved_at = view.now;
                }
                None
            }
        }
    }

    fn watch(&mut self, net: &mut elnet::Node, view: &View, mark: (u64, usize)) {
        if mark != self.mark {
            self.mark = mark;
            self.moved_at = view.now;
        } else if view.now - self.moved_at > STALL_NS {
            println!("I\tcatch_up_stalled\t{}..{}\tasking again", view.next, self.last());
            self.attempts += 1;
            self.doubtful = Some(self.last() + 1).filter(|_| self.vouched());
            self.rest(net, view.now, 1);
        }
    }

    pub fn take_doubtful(&mut self) -> Option<u64> {
        self.doubtful.take()
    }

    fn choose(&mut self, net: &mut elnet::Node, view: &View) {
        if view.held || view.now < self.rest_until {
            return;
        }
        if let Some((number, hash)) = view.lead {
            if number > view.next {
                self.fetch(net, view, Goal { first: view.next, last: number - 1, vouched: true, agreed: true, firm: true }, hash);
            }
            return;
        }
        if self.listens {
            let (since, patience) = if self.heard_at == 0 { (self.began, self.first_word) } else { (self.heard_at, QUIET_NS) };
            if view.now - since < patience {
                return;
            }
        }
        let mut target = view.tip;
        if view.estimate > target && target != 0 && self.attempts % 2 == 0 {
            target = view.estimate;
        }
        target = target.min(view.limit).min(view.next.saturating_add(LONGEST_GAP));
        if target < view.next {
            return;
        }
        if self.listens {
            let room = self.proven + self.undo / 2;
            if view.next > room {
                if view.now - self.waiting_said_at > 60 * SECOND {
                    self.waiting_said_at = view.now;
                    println!("E\tunproven\t{}\tblocks since {} rest on the word of too few peers: waiting for a signed block or for peers in {} address ranges that agree", view.next - 1 - self.proven, self.proven, FIRM_RANGES);
                }
                if view.now - self.moved_at < 5 * SECOND {
                    return;
                }
                self.moved_at = view.now;
            } else {
                target = target.min(room);
            }
        }
        net.start_vote(target);
        self.state = State::Vote(target);
    }

    fn fetch(&mut self, net: &mut elnet::Node, view: &View, goal: Goal, anchor: B256) {
        let room = self.proven + self.undo / 2;
        if goal.last < view.next || goal.last - view.next > LONGEST_GAP || (self.listens && !goal.firm && goal.last > room) {
            self.rest(net, view.now, 2);
            return;
        }
        net.set_anchor_certain(goal.vouched);
        if goal.last - goal.first >= LONG_GAP {
            net.start_walk(goal.first, goal.last, anchor);
            self.state = State::Walk(goal);
        } else {
            net.start_backfill_known(goal.first, goal.last, Some(anchor), if goal.vouched { goal.last } else { 0 });
            self.state = State::Fetch(goal);
        }
        self.mark = (view.next, 0);
        self.moved_at = view.now;
        println!("I\tgap\t{}..{}\tvouched\t{}", goal.first, goal.last, goal.vouched as u8);
    }
}
