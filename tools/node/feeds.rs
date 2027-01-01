use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use json::Writer;
use keyed::HashMap;
use http::Chunk;
use rpc::{Answer, BlockTag, BloomProbe, LogFilter, Refusal, SubscriptionKind, INVALID_PARAMS, LIMIT_EXCEEDED, SERVER_ERROR};

use crate::history::{Entry, FoundLogs, LogSpot};
use crate::rpc_service::{hold, random_hex_id};

const FILTER_TIMEOUT: Duration = Duration::from_secs(300);
const MOST_FILTERS: usize = 1024;
const MOST_EVENTS: usize = 4096;
const MOST_EVENT_BYTES: usize = 128 << 20;
const MOST_SUBSCRIPTIONS: usize = 1024;
const MOST_SUBSCRIPTIONS_OF_ONE: usize = 32;

#[derive(Clone)]
pub enum ChainEvent {
    Added(Arc<Entry>),
    Removed(Arc<Entry>),
}

impl ChainEvent {
    fn entry(&self) -> &Entry {
        match self {
            ChainEvent::Added(entry) | ChainEvent::Removed(entry) => entry,
        }
    }
}

#[derive(Clone)]
pub enum Interest {
    Blocks,
    Logs(LogFilter),
}

struct Filter {
    interest: Interest,
    next: u64,
    asked: Instant,
}

pub struct Feed {
    events: VecDeque<ChainEvent>,
    first: u64,
    bytes: usize,
    most_bytes: usize,
    filters: HashMap<Vec<u8>, Filter>,
    readers: HashMap<usize, Option<u64>>,
}

enum Seen {
    Event(ChainEvent),
    NotYet,
    Lost,
}

fn no_filter<T>() -> Result<T, Refusal> {
    Err(Refusal::new(SERVER_ERROR, "filter not found"))
}

impl Feed {
    pub fn new() -> Feed {
        Feed { events: VecDeque::new(), first: 1, bytes: 0, most_bytes: MOST_EVENT_BYTES, filters: HashMap::default(), readers: HashMap::default() }
    }

    pub fn is_read(&self) -> bool {
        self.readers.values().any(Option::is_some)
    }

    pub fn end(&self) -> u64 {
        self.first + self.events.len() as u64
    }

    fn forget_first(&mut self) {
        if let Some(event) = self.events.pop_front() {
            self.bytes = self.bytes.saturating_sub(event.entry().bytes_weight());
            self.first += 1;
        }
    }

    fn sweep(&mut self, now: Instant) {
        self.filters.retain(|_, filter| now.saturating_duration_since(filter.asked) < FILTER_TIMEOUT);
        let wanted = self.filters.values().map(|filter| filter.next).chain(self.readers.values().flatten().copied()).min().unwrap_or(u64::MAX);
        while self.first < wanted && !self.events.is_empty() {
            self.forget_first();
        }
    }

    pub fn push(&mut self, event: ChainEvent, now: Instant) {
        self.bytes = self.bytes.saturating_add(event.entry().bytes_weight());
        self.events.push_back(event);
        self.sweep(now);
        while self.events.len() > MOST_EVENTS || self.bytes > self.most_bytes {
            self.forget_first();
        }
    }

    fn see(&self, at: u64) -> Seen {
        match at.checked_sub(self.first) {
            Some(place) => self.events.get(place as usize).map_or(Seen::NotYet, |event| Seen::Event(event.clone())),
            None => Seen::Lost,
        }
    }

    pub fn install(&mut self, interest: Interest, now: Instant) -> Result<Vec<u8>, Refusal> {
        self.sweep(now);
        if self.filters.len() >= MOST_FILTERS {
            return Err(Refusal::new(LIMIT_EXCEEDED, "too many filters"));
        }
        let id = random_hex_id();
        self.filters.insert(id.clone(), Filter { interest, next: self.end(), asked: now });
        Ok(id)
    }

    pub fn uninstall(&mut self, id: &[u8], now: Instant) -> bool {
        let removed = self.filters.remove(id).is_some();
        self.sweep(now);
        removed
    }

    fn asked(&mut self, id: &[u8], now: Instant) -> Result<&mut Filter, Refusal> {
        self.sweep(now);
        match self.filters.get_mut(id) {
            Some(filter) => {
                filter.asked = now;
                Ok(filter)
            }
            None => no_filter(),
        }
    }

    pub fn changes(&mut self, id: &[u8], now: Instant) -> Result<(Interest, Vec<ChainEvent>, u64), Refusal> {
        let filter = self.asked(id, now)?;
        let (interest, next) = (filter.interest.clone(), filter.next);
        let Some(seen) = next.checked_sub(self.first) else {
            self.uninstall(id, now);
            return no_filter();
        };
        Ok((interest, self.events.iter().skip(seen as usize).cloned().collect(), self.end()))
    }

    pub fn told(&mut self, id: &[u8], next: u64) {
        if let Some(filter) = self.filters.get_mut(id) {
            filter.next = filter.next.max(next);
        }
    }

    pub fn criteria(&mut self, id: &[u8], now: Instant) -> Result<LogFilter, Refusal> {
        match &self.asked(id, now)?.interest {
            Interest::Logs(filter) => Ok(filter.clone()),
            Interest::Blocks => no_filter(),
        }
    }
}

fn hashes_of(events: &[ChainEvent], most_bytes: usize) -> Result<Answer, Refusal> {
    let mut out = Writer::new();
    out.begin_array();
    for event in events {
        if let ChainEvent::Added(entry) = event {
            out.hex_bytes(entry.hash().as_slice());
            if out.as_slice().len() > most_bytes {
                return Err(Refusal::new(LIMIT_EXCEEDED, "response too large"));
            }
        }
    }
    out.end_array();
    Ok(Answer::Json(out.into_bytes()))
}

pub fn render_changes(interest: &Interest, events: &[ChainEvent], most_bytes: usize) -> Result<Answer, Refusal> {
    let filter = match interest {
        Interest::Blocks => return hashes_of(events, most_bytes),
        Interest::Logs(filter) => filter,
    };
    let mut found = FoundLogs::new(filter, most_bytes);
    for event in events {
        let (entry, removed) = match event {
            ChainEvent::Added(entry) => (entry, false),
            ChainEvent::Removed(entry) => (entry, true),
        };
        let below = matches!(filter.from_block, Some(BlockTag::Number(from)) if entry.number() < from);
        let above = matches!(filter.to_block, Some(BlockTag::Number(to)) if entry.number() > to);
        if !below && !above {
            found.of_block(entry, removed)?;
        }
    }
    Ok(found.finish())
}

enum Wanted {
    Heads,
    Logs(LogFilter, BloomProbe),
}

impl Wanted {
    fn next(&self, event: &ChainEvent, from: Option<LogSpot>) -> Option<(LogSpot, Vec<u8>)> {
        let (entry, removed) = match event {
            ChainEvent::Added(entry) => (entry, false),
            ChainEvent::Removed(entry) => (entry, true),
        };
        match self {
            Wanted::Heads if from.is_some() || removed => None,
            Wanted::Heads => {
                let mut out = Writer::new();
                entry.render_header(&mut out);
                Some((LogSpot::default(), out.into_bytes()))
            }
            Wanted::Logs(_, probe) if from.is_none() && !entry.bloom_may_match(probe) => None,
            Wanted::Logs(filter, _) => entry.next_log(filter, from.unwrap_or_default(), removed),
        }
    }
}

#[derive(Clone, Copy)]
struct Spot {
    event: u64,
    log: Option<LogSpot>,
}

struct Subscription {
    id: Vec<u8>,
    client: u64,
    wanted: Wanted,
    next: Option<Spot>,
}

pub struct Subscribers {
    feed: Arc<Mutex<Feed>>,
    reader: usize,
    list: Vec<Subscription>,
}

fn notification(id: &[u8], result: Vec<u8>) -> Vec<Chunk> {
    let mut head = b"{\"jsonrpc\":\"2.0\",\"method\":\"eth_subscription\",\"params\":{\"subscription\":\"".to_vec();
    head.extend_from_slice(id);
    head.extend_from_slice(b"\",\"result\":");
    vec![Chunk::Owned(head), Chunk::Owned(result), Chunk::Owned(b"}}".to_vec())]
}

impl Subscribers {
    pub fn new(feed: &Arc<Mutex<Feed>>) -> Subscribers {
        let mut held = hold(feed);
        let reader = held.readers.len();
        held.readers.insert(reader, None);
        Subscribers { feed: Arc::clone(feed), reader, list: Vec::new() }
    }

    pub fn subscribe(&mut self, client: u64, kind: SubscriptionKind) -> Result<Answer, Refusal> {
        let wanted = match kind {
            SubscriptionKind::NewHeads => Wanted::Heads,
            SubscriptionKind::Logs(filter) => {
                let probe = BloomProbe::new(&filter);
                Wanted::Logs(filter, probe)
            }
            SubscriptionKind::Unsupported => return Err(Refusal::new(INVALID_PARAMS, "unsupported subscription type")),
        };
        let of_one = self.list.iter().filter(|held| held.client == client).count();
        if self.list.len() >= MOST_SUBSCRIPTIONS || of_one >= MOST_SUBSCRIPTIONS_OF_ONE {
            return Err(Refusal::new(LIMIT_EXCEEDED, "too many subscriptions"));
        }
        let id = random_hex_id();
        self.list.push(Subscription { id: id.clone(), client, wanted, next: None });
        crate::metrics::rpc_ws_subscriptions(self.list.len());
        Ok(Answer::Text(id))
    }

    fn keep(&mut self, stays: impl Fn(&Subscription) -> bool) -> bool {
        let before = self.list.len();
        self.list.retain(stays);
        crate::metrics::rpc_ws_subscriptions(self.list.len());
        self.list.len() < before
    }

    pub fn unsubscribe(&mut self, client: u64, id: &[u8]) -> bool {
        self.keep(|held| held.client != client || held.id != id)
    }

    pub fn leave(&mut self, client: u64) {
        self.keep(|held| held.client != client);
    }

    pub fn has(&self, client: u64) -> bool {
        self.list.iter().any(|held| held.client == client)
    }

    fn mark(&self, feed: &mut Feed) -> Option<u64> {
        let from = self.list.iter().filter_map(|held| Some(held.next?.event)).min();
        feed.readers.insert(self.reader, from);
        from
    }

    pub fn begin(&mut self, client: u64) {
        let mut feed = hold(&self.feed);
        let start = Spot { event: feed.end(), log: None };
        for held in self.list.iter_mut().filter(|held| held.client == client) {
            held.next = held.next.or(Some(start));
        }
        self.mark(&mut feed);
    }

    pub fn waiting(&self) -> bool {
        let mut feed = hold(&self.feed);
        self.mark(&mut feed).is_some_and(|event| event < feed.end())
    }

    pub fn lost(&self) -> Option<u64> {
        let feed = hold(&self.feed);
        self.list.iter().find(|held| held.next.is_some_and(|spot| matches!(feed.see(spot.event), Seen::Lost))).map(|held| held.client)
    }

    pub fn next(&mut self) -> Option<(u64, Vec<Chunk>)> {
        loop {
            let (held, spot) = self.list.iter_mut().filter_map(|held| held.next.map(|spot| (held, spot))).min_by_key(|(_, spot)| spot.event)?;
            let Seen::Event(event) = hold(&self.feed).see(spot.event) else { return None };
            match held.wanted.next(&event, spot.log) {
                Some((log, result)) => {
                    held.next = Some(Spot { event: spot.event, log: Some(log) });
                    return Some((held.client, notification(held.id.as_slice(), result)));
                }
                None => held.next = Some(Spot { event: spot.event + 1, log: None }),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc_service::tests::test_entry;

    fn all_logs() -> LogFilter {
        LogFilter { block_hash: None, from_block: None, to_block: None, addresses: Vec::new(), topics: Vec::new() }
    }

    fn added(number: u64, logs: usize, data: usize) -> ChainEvent {
        ChainEvent::Added(test_entry(number, logs, data))
    }

    fn subscribers() -> (Arc<Mutex<Feed>>, Subscribers) {
        let feed = Arc::new(Mutex::new(Feed::new()));
        let subscribers = Subscribers::new(&feed);
        (feed, subscribers)
    }

    fn json(answer: Answer) -> Vec<u8> {
        match answer {
            Answer::Json(text) | Answer::Text(text) => text,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_subscription_is_told_every_log_once_and_in_order() {
        let (feed, mut subscribers) = subscribers();
        let ids: Vec<Vec<u8>> = (0..32).map(|_| json(subscribers.subscribe(1, SubscriptionKind::Logs(all_logs())).unwrap())).collect();
        assert!(subscribers.subscribe(1, SubscriptionKind::NewHeads).is_err());
        hold(&feed).push(added(1, 5, 64), Instant::now());
        assert!(!subscribers.waiting() && subscribers.next().is_none());
        subscribers.begin(1);
        hold(&feed).push(added(2, 400, 64), Instant::now());
        hold(&feed).push(added(3, 7, 64), Instant::now());
        assert!(subscribers.waiting());
        let mut told: HashMap<Vec<u8>, Vec<(u64, u64)>> = HashMap::default();
        while let Some((client, chunks)) = subscribers.next() {
            assert_eq!(client, 1);
            let text: Vec<u8> = chunks.iter().flat_map(|chunk| chunk.bytes().iter().copied()).collect();
            let document = json::Document::parse(&text).unwrap();
            let params = document.root().get(b"params").unwrap();
            let number = |name: &[u8]| hex::decode_quantity_u64(params.get(b"result").unwrap().get(name).unwrap().as_str_raw().unwrap()).unwrap();
            told.entry(params.get(b"subscription").unwrap().as_str_raw().unwrap().to_vec()).or_default().push((number(b"blockNumber"), number(b"logIndex")));
        }
        let every: Vec<(u64, u64)> = (0..400).map(|at| (2, at)).chain((0..7).map(|at| (3, at))).collect();
        assert!(ids.iter().all(|id| told[id] == every));
        assert!(!subscribers.waiting());
        hold(&feed).push(added(4, 0, 0), Instant::now());
        assert_eq!(hold(&feed).events.len(), 1);
        assert!(subscribers.unsubscribe(1, &ids[0]) && !subscribers.unsubscribe(2, &ids[1]));
        subscribers.leave(1);
        assert!(!subscribers.has(1) && !subscribers.waiting());
    }

    #[test]
    fn subscribers_at_one_port_keep_their_place_while_another_port_has_none() {
        let (feed, mut public) = subscribers();
        let engine = Subscribers::new(&feed);
        public.subscribe(1, SubscriptionKind::NewHeads).unwrap();
        public.begin(1);
        assert!(!engine.waiting());
        hold(&feed).push(added(1, 0, 0), Instant::now());
        assert!(public.lost().is_none() && public.next().is_some());
    }

    #[test]
    fn at_most_1024_subscriptions_are_held() {
        let (_, mut subscribers) = subscribers();
        for client in 0..32 {
            for _ in 0..32 {
                assert!(subscribers.subscribe(client, SubscriptionKind::NewHeads).is_ok());
            }
        }
        assert!(subscribers.subscribe(33, SubscriptionKind::NewHeads).is_err());
    }

    #[test]
    fn a_subscriber_the_feed_has_outrun_is_lost() {
        let (feed, mut subscribers) = subscribers();
        for client in [10, 20] {
            subscribers.subscribe(client, SubscriptionKind::NewHeads).unwrap();
            subscribers.begin(client);
        }
        hold(&feed).most_bytes = 4 * test_entry(1, 0, 0).bytes_weight();
        for number in 1..=4 {
            hold(&feed).push(added(number, 0, 0), Instant::now());
        }
        assert!(subscribers.lost().is_none());
        hold(&feed).push(added(5, 0, 0), Instant::now());
        for client in [10, 20] {
            assert!(subscribers.next().is_none() && subscribers.lost() == Some(client));
            subscribers.leave(client);
        }
        assert!(subscribers.lost().is_none() && !subscribers.waiting());
    }

    #[test]
    fn events_are_held_only_for_filters_and_within_bounds() {
        let now = Instant::now();
        let mut feed = Feed::new();
        feed.push(added(1, 2, 32), now);
        assert!(feed.events.is_empty() && feed.bytes == 0);
        let id = feed.install(Interest::Blocks, now).unwrap();
        for number in 2..5 {
            feed.push(added(number, 2, 32), now);
        }
        assert!(feed.events.len() == 3 && feed.bytes > 0);
        assert!(feed.uninstall(&id, now) && !feed.uninstall(&id, now));
        assert!(feed.events.is_empty() && feed.bytes == 0);
        let id = feed.install(Interest::Blocks, now).unwrap();
        feed.most_bytes = 2 * test_entry(10, 100, 1024).bytes_weight();
        for number in 10..15 {
            feed.push(added(number, 100, 1024), now);
        }
        assert!(feed.events.len() == 2 && feed.bytes <= feed.most_bytes);
        assert!(feed.changes(&id, now).err() == Some(Refusal::new(SERVER_ERROR, "filter not found")));
        assert!(feed.filters.is_empty() && feed.events.is_empty());
        feed.install(Interest::Blocks, now).unwrap();
        feed.push(added(16, 0, 0), now + FILTER_TIMEOUT);
        assert!(feed.filters.is_empty() && feed.events.is_empty());
    }

    #[test]
    fn a_filter_tells_its_changes_again_when_the_answer_was_too_large() {
        let now = Instant::now();
        let mut feed = Feed::new();
        let id = feed.install(Interest::Logs(all_logs()), now).unwrap();
        feed.push(added(1, 10, 64), now);
        let (interest, events, _) = feed.changes(&id, now).unwrap();
        assert_eq!(render_changes(&interest, &events, 128).err().unwrap().code, LIMIT_EXCEEDED);
        let (interest, events, next) = feed.changes(&id, now).unwrap();
        let text = json(render_changes(&interest, &events, 1 << 20).unwrap());
        assert_eq!(json::Document::parse(&text).unwrap().root().len(), 10);
        feed.told(&id, next);
        assert!(feed.changes(&id, now).unwrap().1.is_empty());
        assert!(feed.criteria(&id, now).unwrap() == all_logs());
    }
}
