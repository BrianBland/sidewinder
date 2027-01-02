use crate::{hex, Item, Signers};
use elnet::blocks::{Fate, Floor, Target};
use evm::B256;
use keyed::lawful::HashSet;
use std::collections::{BTreeMap, VecDeque};

const SECOND: u64 = 1_000_000_000;
const AHEAD: u64 = 32_768;
const LONGEST_GAP: u64 = 200_000_000;
const CANDIDATES: usize = 4;
const REMEMBERED: usize = 64;
const QUIET_NS: u64 = 4 * SECOND;
const ABANDON_NS: u64 = 20 * SECOND;
const HOPELESS_NS: u64 = 30 * SECOND;
const FIRM_RANGES: usize = 3;
const FIRST_SPAN: u64 = 64;
const SPAN_NS: u64 = 20 * SECOND;
const SHUN_NS: u64 = 5 * SECOND;
const SHUN_AT_MOST_NS: u64 = 600 * SECOND;
const DEEP_REFUSALS: u32 = 3;

pub struct Shelf {
    recovery: node::Recovery,
    items: BTreeMap<u64, Vec<Item>>,
    fetched_bytes: usize,
    heard_bytes: usize,
}

impl Shelf {
    pub fn new(recovery: node::Recovery) -> Shelf {
        Shelf { recovery, items: BTreeMap::new(), fetched_bytes: 0, heard_bytes: 0 }
    }

    fn count(&mut self, item: &Item, arriving: bool) {
        let size = item.header.len() + item.body.len();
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

    pub fn put(&mut self, mut item: Item) {
        let held = self.items.entry(item.number).or_default();
        if let Some(same) = held.iter_mut().find(|other| other.hash == item.hash) {
            same.vouched |= item.vouched;
            return;
        }
        let mut displaced = None;
        if held.len() >= CANDIDATES {
            displaced = held.extract_if(.., |other| item.vouched && !other.vouched).next();
            if displaced.is_none() {
                return;
            }
        }
        if let Some(old) = displaced {
            self.count(&old, false);
        }
        if let Signers::Unasked = item.signers {
            item.signers = self.recovery.submit(&item.body).map_or(Signers::Unasked, Signers::Asked);
        }
        self.count(&item, true);
        self.items.entry(item.number).or_default().push(item);
    }

    pub fn clear(&mut self, number: u64) {
        for item in self.items.remove(&number).unwrap_or_default() {
            self.count(&item, false);
        }
    }

    pub fn clear_below(&mut self, next: u64) {
        while let Some((&number, _)) = self.items.first_key_value() {
            if number >= next {
                return;
            }
            self.clear(number);
        }
    }

    pub fn clear_unvouched(&mut self) {
        let numbers: Vec<u64> = self.items.keys().copied().collect();
        for number in numbers {
            let (kept, lost): (Vec<Item>, Vec<Item>) = self.items.remove(&number).unwrap_or_default().into_iter().partition(|item| item.vouched);
            for item in lost {
                self.count(&item, false);
            }
            if !kept.is_empty() {
                self.items.insert(number, kept);
            }
        }
    }

    pub fn shed(&mut self, limit: usize, above: u64) {
        while self.heard_bytes > limit {
            let Some(number) = self.items.range(above.saturating_add(1)..).find(|(_, items)| items.iter().any(|item| item.received_ms != 0)).map(|(number, _)| *number) else { return };
            self.clear(number);
        }
    }

    pub fn take_next(&mut self, next: u64, parent: &B256) -> Result<Option<Item>, Vec<Item>> {
        self.clear_below(next);
        let Some(mut candidates) = self.items.remove(&next) else { return Ok(None) };
        for item in candidates.iter() {
            self.count(item, false);
        }
        let taken = candidates.extract_if(.., |item| item.parent_hash == *parent).next();
        if taken.is_some() { Ok(taken) } else { Err(candidates) }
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
    pub reach: Reach,
}

#[derive(Clone, Copy)]
pub struct Reach {
    pub lowest: u64,
    pub stop: u64,
    pub by_undo: bool,
}

#[derive(Clone, Copy)]
pub enum Purpose {
    Older,
    Rival { signed: bool },
}

pub struct Span {
    pub purpose: Purpose,
    pub first: u64,
    pub last: u64,
    pub anchor: B256,
    pub items: Vec<Item>,
    began: u64,
}

struct Shunned {
    rival: B256,
    until: u64,
    pause: u64,
}

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Word {
    Few,
    Agreed,
    Firm,
    Signed,
    Milestone,
}

#[derive(Clone, Copy)]
struct Goal {
    first: u64,
    last: u64,
    anchor: B256,
    word: Word,
}

enum State {
    Idle,
    Vote(u64),
    Fetch(Goal),
    Gather(Span),
}

pub struct Guide {
    milestones: Vec<(u64, B256)>,
    state: State,
    listens: bool,
    undo: u64,
    rest_until: u64,
    began: u64,
    heard_at: u64,
    attempts: u64,
    mark: (u64, u64),
    moved_at: u64,
    proven: u64,
    signed: u64,
    first_word: u64,
    waiting_said_at: u64,
    refused: VecDeque<(B256, Vec<[u8; 2]>)>,
    refused_at: Option<(u64, u64)>,
    shunned: Option<Shunned>,
    too_deep: u32,
}

impl Guide {
    pub fn new(milestones: Vec<(u64, B256)>, listens: bool, undo: u64, first_word_s: u64, head: u64, now: u64) -> Guide {
        Guide { milestones, state: State::Idle, listens, undo, rest_until: 0, began: now, heard_at: 0, attempts: 0, mark: (0, 0), moved_at: now, proven: head, signed: head, first_word: first_word_s * SECOND, waiting_said_at: 0, refused: VecDeque::new(), refused_at: None, shunned: None, too_deep: 0 }
    }

    pub fn signed(&self) -> u64 {
        self.signed
    }

    pub fn idle(&self) -> bool {
        matches!(self.state, State::Idle)
    }

    pub fn weighing(&self) -> bool {
        matches!(self.state, State::Gather(Span { purpose: Purpose::Rival { .. }, .. }))
    }

    pub fn keep(&mut self, item: Item) -> Option<Item> {
        match &mut self.state {
            State::Gather(span) if (span.first..=span.last).contains(&item.number) => {
                span.items.push(item);
                None
            }
            State::Idle | State::Vote(_) | State::Fetch(_) | State::Gather(_) => Some(item),
        }
    }

    pub fn gather(&mut self, net: &mut elnet::Node, purpose: Purpose, (first, last, anchor): (u64, u64, B256), now: u64) {
        net.start_fetch(Target { hash: anchor, number: Some(last) }, Floor::Count(last - first + 1));
        self.state = State::Gather(Span { purpose, first, last, anchor, items: Vec::new(), began: now });
    }

    pub fn gathered(&mut self, now: u64) -> Option<Span> {
        let State::Gather(span) = &self.state else { return None };
        let whole = span.items.len() as u64 == span.last - span.first + 1;
        if !whole && now - span.began < SPAN_NS {
            return None;
        }
        let State::Gather(mut span) = std::mem::replace(&mut self.state, State::Idle) else { return None };
        if whole {
            span.items.sort_by_key(|item| item.number);
            return Some(span);
        }
        println!("I\tancestors_late\t{}..{}\tgot\t{}", span.first, span.last, span.items.len());
        if let Purpose::Rival { .. } = span.purpose {
            self.shun(span.anchor, now);
        }
        None
    }

    fn shun(&mut self, rival: B256, now: u64) {
        let pause = self.shunned.as_ref().filter(|shunned| shunned.rival == rival).map_or(SHUN_NS, |shunned| (shunned.pause * 2).min(SHUN_AT_MOST_NS));
        self.shunned = Some(Shunned { rival, until: now + pause, pause });
    }

    fn give_up(&mut self, rival: B256, signed: bool, reach: Reach, now: u64) {
        println!("I\trival_refused\t0x{}\tbelow\t{}", hex(&rival), reach.lowest);
        self.too_deep += u32::from(signed && reach.by_undo);
        self.shun(rival, now);
    }

    pub fn out_of_reach(&self) -> bool {
        self.too_deep >= DEEP_REFUSALS
    }

    pub fn weigh(&mut self, net: &mut elnet::Node, reach: Reach, head: u64, rival: (B256, bool), now: u64) -> bool {
        let (rival, signed) = rival;
        if self.weighing() || self.shunned.as_ref().is_some_and(|shunned| shunned.rival == rival && now < shunned.until) {
            return self.weighing();
        }
        if reach.lowest >= head {
            self.give_up(rival, signed, reach, now);
            return false;
        }
        println!("I\trival\t{}\t0x{}", head, hex(&rival));
        self.gather(net, Purpose::Rival { signed }, (reach.stop.max((head + 1).saturating_sub(FIRST_SPAN)), head, rival), now);
        true
    }

    pub fn widen(&mut self, net: &mut elnet::Node, reach: Reach, span: &Span, signed: bool, now: u64) {
        if span.first <= reach.stop {
            return self.give_up(span.anchor, signed, reach, now);
        }
        let length = (span.last + 1 - span.first) * 4;
        self.gather(net, span.purpose, (reach.stop.max((span.last + 1).saturating_sub(length)), span.last, span.anchor), now);
    }

    fn goal(&self) -> Option<Goal> {
        match self.state {
            State::Fetch(goal) => Some(goal),
            State::Idle | State::Vote(_) | State::Gather(_) => None,
        }
    }

    pub fn last(&self) -> u64 {
        self.goal().map_or(0, |goal| goal.last)
    }

    pub fn vouched(&self) -> bool {
        self.goal().is_some_and(|goal| goal.word >= Word::Signed)
    }

    pub fn by_milestones(&self) -> bool {
        self.goal().is_some_and(|goal| goal.word == Word::Milestone)
    }

    pub fn agreed(&self) -> bool {
        self.goal().is_some_and(|goal| goal.word >= Word::Agreed)
    }

    pub fn rest(&mut self, net: &mut elnet::Node, now: u64, seconds: u64) {
        net.abandon();
        self.state = State::Idle;
        self.rest_until = now + seconds * SECOND;
    }

    pub fn executed(&mut self, number: u64, vouched: bool) {
        if vouched {
            self.signed = self.signed.max(number);
            self.too_deep = 0;
        }
        if vouched || self.goal().is_some_and(|goal| goal.word >= Word::Firm && number <= goal.last) {
            self.proven = self.proven.max(number);
        }
        self.refused_at = None;
    }

    pub fn rewound(&mut self, target: u64) {
        self.proven = self.proven.min(target);
        self.signed = self.signed.min(target);
        self.too_deep = 0;
        self.state = State::Idle;
    }

    pub fn refuse(&mut self, number: u64, hash: B256, range: Option<[u8; 2]>, now: u64) -> usize {
        self.refused_at = self.refused_at.filter(|(at, _)| *at == number).or(Some((number, now)));
        if let Some((_, ranges)) = self.refused.iter_mut().find(|(known, _)| *known == hash) {
            ranges.extend(range.filter(|range| !ranges.contains(range)));
            return ranges.len();
        }
        if self.refused.len() == REMEMBERED {
            let _ = self.refused.pop_front();
        }
        self.refused.push_back((hash, range.into_iter().collect()));
        usize::from(range.is_some())
    }

    pub fn hopeless(&self, now: u64) -> bool {
        self.refused_at.is_some_and(|(_, since)| now - since > HOPELESS_NS)
    }

    pub fn step(&mut self, net: &mut elnet::Node, view: &View) -> Option<u64> {
        if view.lead.is_some() {
            self.heard_at = view.now;
        }
        match self.state {
            State::Gather(Span { purpose: Purpose::Rival { .. }, .. }) => None,
            State::Idle | State::Gather(Span { purpose: Purpose::Older, .. }) => {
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
                        let word = match outcome.ranges {
                            ranges if ranges < 2 || ranges * 2 <= outcome.voters => Word::Few,
                            ranges if ranges < FIRM_RANGES => Word::Agreed,
                            _ => Word::Firm,
                        };
                        self.attempts = 0;
                        self.fetch(net, view, Goal { first: view.next, last: number, anchor: outcome.hash, word });
                    }
                    None => {
                        self.attempts += 1;
                        self.rest(net, view.now, 2);
                    }
                }
                None
            }
            State::Fetch(goal) => {
                if goal.word == Word::Milestone && view.next <= view.limit {
                    self.look_ahead(net, view, goal);
                }
                if view.next > self.last() {
                    self.state = State::Idle;
                    return None;
                }
                if view.held {
                    self.moved_at = view.now;
                    return None;
                }
                match net.fate() {
                    Fate::Going => return self.watch(net, view),
                    Fate::Done | Fate::TooFar => self.rest(net, view.now, 1),
                    Fate::Apart(found) => self.apart(net, view, goal, found),
                }
                None
            }
        }
    }

    fn apart(&mut self, net: &mut elnet::Node, view: &View, goal: Goal, found: B256) {
        println!("I\twalk_apart\t{}\t0x{}\tours\t0x{}\tagreed\t{}", goal.first - 1, hex(&found), hex(&view.parent), goal.word >= Word::Agreed);
        self.rest(net, view.now, 5);
        let is_rival = goal.word >= Word::Agreed && goal.first == view.next;
        if !is_rival || !self.weigh(net, view.reach, view.next - 1, (found, goal.word >= Word::Signed), view.now) {
            self.refuse(view.next, goal.anchor, None, view.now);
        }
    }

    fn milestone(&self, first: u64) -> Option<Goal> {
        let (last, anchor) = *self.milestones.get(self.milestones.partition_point(|(number, _)| *number < first))?;
        Some(Goal { first, last, anchor, word: Word::Milestone })
    }

    fn look_ahead(&mut self, net: &mut elnet::Node, view: &View, goal: Goal) {
        if goal.last >= view.limit {
            return;
        }
        let Some(ahead) = self.milestone(goal.last + 1) else { return };
        if goal.last - view.next.min(goal.last) < AHEAD {
            net.reach(ahead.last, ahead.anchor);
            println!("I\tahead\t{}..{}", ahead.first, ahead.last);
            self.state = State::Fetch(Goal { first: goal.first, ..ahead });
        }
    }

    fn watch(&mut self, net: &mut elnet::Node, view: &View) -> Option<u64> {
        let mark = (view.next, net.fetched().map_or(0, |stats| stats.items));
        let mut doubtful = None;
        if mark != self.mark {
            self.mark = mark;
            self.moved_at = view.now;
        } else if view.now - self.moved_at > ABANDON_NS {
            println!("I\tcatch_up_stalled\t{}..{}\tasking again", view.next, self.last());
            self.attempts += 1;
            doubtful = Some(self.last() + 1).filter(|_| self.vouched());
            self.rest(net, view.now, 1);
        }
        doubtful
    }

    fn choose(&mut self, net: &mut elnet::Node, view: &View) {
        if view.held || view.now < self.rest_until {
            return;
        }
        if let Some(goal) = self.milestone(view.next).filter(|_| view.next <= view.limit) {
            self.fetch(net, view, goal);
            return;
        }
        if let Some((number, hash)) = view.lead {
            if number > view.next {
                self.fetch(net, view, Goal { first: view.next, last: number - 1, anchor: hash, word: Word::Signed });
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
                    news!("E\tunproven\t{}\tblocks since {} rest on the word of too few peers: waiting for a signed block or for peers in {} address ranges that agree", view.next - 1 - self.proven, self.proven, FIRM_RANGES);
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

    fn fetch(&mut self, net: &mut elnet::Node, view: &View, goal: Goal) {
        let room = self.proven + self.undo / 2;
        if goal.last < view.next || goal.last - view.next > LONGEST_GAP || (self.listens && goal.word < Word::Firm && goal.last > room) {
            self.rest(net, view.now, 2);
            return;
        }
        let mut hashes = HashSet::default();
        hashes.insert(view.parent);
        net.start_fetch(Target { hash: goal.anchor, number: Some(goal.last) }, Floor::Known { hashes, lowest: goal.first });
        self.state = State::Fetch(goal);
        self.mark = (view.next, 0);
        self.moved_at = view.now;
        println!("I\tgap\t{}..{}\tvouched\t{}", goal.first, goal.last, u8::from(goal.word >= Word::Signed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fetch_that_brings_nothing_for_twenty_seconds_is_given_up_and_its_end_is_doubted() {
        let mut config = elnet::Config::base_mainnet(&[1; 32], &[2; 32]);
        config.tcp_port = None;
        config.udp_port = None;
        let mut net = elnet::Node::new(config).expect("a node");
        let mut guide = Guide::new(Vec::new(), true, 64, 0, 10, SECOND);
        let mut view = View { now: SECOND, next: 11, parent: [1; 32], lead: Some((12, [2; 32])), held: false, tip: 12, estimate: 0, limit: 12, reach: Reach { lowest: 0, stop: 0, by_undo: false } };
        guide.step(&mut net, &view);
        assert!(!guide.idle() && net.fate() == Fate::Going);
        view.now = 21 * SECOND;
        assert!(guide.step(&mut net, &view).is_none() && !guide.idle());
        view.now += 1;
        assert!(guide.step(&mut net, &view) == Some(12) && guide.idle());
    }
}
