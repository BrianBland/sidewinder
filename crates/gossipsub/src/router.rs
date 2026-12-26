use std::collections::VecDeque;

use crate::rpc::{MessageId, RpcBuilder, RpcView};

pub type PeerKey = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    Gossipsub,
    Floodsub,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PenaltyReason {
    InvalidMessage,
    RejectedMessage,
    GraftDuringBackoff,
    BrokenPromise,
    ControlFlood,
    MessageFlood,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Message { peer: PeerKey, index: usize, id: MessageId },
    Penalty { peer: PeerKey, reason: PenaltyReason, total: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validation {
    Accept,
    Reject,
    Ignore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    Duplicate,
    TooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outbound {
    pub peer: PeerKey,
    pub frame: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub mesh_target: usize,
    pub mesh_low: usize,
    pub mesh_high: usize,
    pub mesh_outbound_min: usize,
    pub gossip_lazy: usize,
    pub gossip_factor_percent: usize,
    pub history_length: u32,
    pub history_gossip: u32,
    pub heartbeat_ms: u64,
    pub seen_ttl_ms: u64,
    pub prune_backoff_seconds: u64,
    pub unsubscribe_backoff_seconds: u64,
    pub backoff_slack_ms: u64,
    pub max_backoff_seconds: u64,
    pub iwant_followup_ms: u64,
    pub max_ihave_length: usize,
    pub max_ihave_messages: u32,
    pub gossip_retransmission: u8,
    pub max_transmit_bytes: usize,
    pub strict_no_sign: bool,
    pub penalty_threshold: u32,
    pub penalty_decay_heartbeats: u32,
    pub max_peer_topics: usize,
    pub max_pending_validation: usize,
    pub max_promises: usize,
    pub max_seen: usize,
    pub reject_penalty: u32,
    pub idontwant_bytes: usize,
    pub max_idontwant: usize,
    pub idontwant_ms: u64,
    pub max_messages_per_heartbeat: u32,
    pub max_promise_penalty: u32,
}

impl Config {
    pub const OP_STACK: Config = Config {
        mesh_target: 8,
        mesh_low: 6,
        mesh_high: 12,
        mesh_outbound_min: 2,
        gossip_lazy: 6,
        gossip_factor_percent: 25,
        history_length: 12,
        history_gossip: 3,
        heartbeat_ms: 500,
        seen_ttl_ms: 120_000,
        prune_backoff_seconds: 60,
        unsubscribe_backoff_seconds: 10,
        backoff_slack_ms: 1_500,
        max_backoff_seconds: 3_600,
        iwant_followup_ms: 3_000,
        max_ihave_length: 5000,
        max_ihave_messages: 10,
        gossip_retransmission: 3,
        max_transmit_bytes: 10 * 1_048_576,
        strict_no_sign: true,
        penalty_threshold: 10,
        penalty_decay_heartbeats: 20,
        max_peer_topics: 64,
        max_pending_validation: 256,
        max_promises: 5000,
        max_seen: 8192,
        reject_penalty: 10,
        idontwant_bytes: 0,
        max_idontwant: 0,
        idontwant_ms: 3_000,
        max_messages_per_heartbeat: u32::MAX,
        max_promise_penalty: u32::MAX,
    };
}

const PENALTY_INVALID_MESSAGE: u32 = 10;
const PENALTY_GRAFT_DURING_BACKOFF: u32 = 5;
const PENALTY_BROKEN_PROMISE: u32 = 1;
const PENALTY_CONTROL_FLOOD: u32 = 1;
const PENALTY_MESSAGE_FLOOD: u32 = 2;
const MAX_DUPLICATE_SENDERS: usize = 32;

struct Peer {
    key: PeerKey,
    kind: PeerKind,
    outbound: bool,
    topics: Vec<Vec<u8>>,
    penalty: u32,
    ihave_messages: u32,
    ids_requested: usize,
    builder: RpcBuilder,
    refuses: bool,
    unwanted: VecDeque<(MessageId, u64)>,
    told: usize,
    messages: u32,
    broken: u32,
}

struct Topic {
    name: Vec<u8>,
    subscribed: bool,
    mesh: Vec<PeerKey>,
    backoff: Vec<(PeerKey, u64)>,
}

struct Cached {
    id: MessageId,
    topic: usize,
    data: Vec<u8>,
    age: u32,
    served: Vec<(PeerKey, u8)>,
}

struct Pending {
    turn: u64,
    senders: Vec<PeerKey>,
}

struct Promise {
    id: MessageId,
    peer: PeerKey,
    deadline_ms: u64,
}

pub struct Router {
    config: Config,
    random_state: u64,
    peers: Vec<Peer>,
    topics: Vec<Topic>,
    cache: Vec<Cached>,
    seen: keyed::HashMap<MessageId, u64>,
    seen_order: VecDeque<(MessageId, u64)>,
    pending: keyed::HashMap<MessageId, Pending>,
    pending_order: VecDeque<(MessageId, u64)>,
    turns: u64,
    promises: Vec<Promise>,
    broken_promises: u64,
    outbound: Vec<Outbound>,
    heartbeats: u32,
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    for index in 0..left.len() {
        if left[index] != right[index] {
            return false;
        }
    }
    true
}

fn copy_bytes(source: &[u8]) -> Vec<u8> {
    let mut copy = Vec::new();
    copy.extend_from_slice(source);
    copy
}

fn position_of(keys: &[PeerKey], key: PeerKey) -> Option<usize> {
    for index in 0..keys.len() {
        if keys[index] == key {
            return Some(index);
        }
    }
    None
}

impl Peer {
    fn has_topic(&self, name: &[u8]) -> bool {
        for index in 0..self.topics.len() {
            if same_bytes(&self.topics[index], name) {
                return true;
            }
        }
        false
    }
}

impl Topic {
    fn backoff_until(&self, peer: PeerKey) -> u64 {
        for index in 0..self.backoff.len() {
            if self.backoff[index].0 == peer {
                return self.backoff[index].1;
            }
        }
        0
    }

    fn set_backoff(&mut self, peer: PeerKey, until_ms: u64) {
        for index in 0..self.backoff.len() {
            if self.backoff[index].0 == peer {
                if self.backoff[index].1 < until_ms {
                    self.backoff[index].1 = until_ms;
                }
                return;
            }
        }
        self.backoff.push((peer, until_ms));
    }
}

impl Router {
    pub fn new(config: Config, seed: u64) -> Router {
        Router {
            config,
            random_state: seed | 1,
            peers: Vec::new(),
            topics: Vec::new(),
            cache: Vec::new(),
            seen: keyed::HashMap::default(),
            seen_order: VecDeque::new(),
            pending: keyed::HashMap::default(),
            pending_order: VecDeque::new(),
            turns: 0,
            promises: Vec::new(),
            broken_promises: 0,
            outbound: Vec::new(),
            heartbeats: 0,
        }
    }

    fn random(&mut self) -> u64 {
        let mut state = self.random_state;
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        self.random_state = state;
        state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn shuffle(&mut self, keys: &mut Vec<PeerKey>) {
        let mut remaining = keys.len();
        while remaining > 1 {
            let pick = (self.random() % remaining as u64) as usize;
            remaining -= 1;
            let moved = keys[pick];
            keys[pick] = keys[remaining];
            keys[remaining] = moved;
        }
    }

    fn peer_index(&self, key: PeerKey) -> Option<usize> {
        for index in 0..self.peers.len() {
            if self.peers[index].key == key {
                return Some(index);
            }
        }
        None
    }

    fn topic_index(&self, name: &[u8]) -> Option<usize> {
        for index in 0..self.topics.len() {
            if same_bytes(&self.topics[index].name, name) {
                return Some(index);
            }
        }
        None
    }

    fn subscribed_topic(&self, name: &[u8]) -> Option<usize> {
        match self.topic_index(name) {
            Some(index) => {
                if self.topics[index].subscribed {
                    Some(index)
                } else {
                    None
                }
            }
            None => None,
        }
    }

    fn is_bad(&self, peer: usize) -> bool {
        self.peers[peer].penalty >= self.config.penalty_threshold
    }

    fn penalize(&mut self, key: PeerKey, amount: u32, reason: PenaltyReason, events: &mut Vec<Event>) {
        if let Some(index) = self.peer_index(key) {
            let total = self.peers[index].penalty.saturating_add(amount);
            self.peers[index].penalty = total;
            events.push(Event::Penalty { peer: key, reason, total });
        }
    }

    fn is_seen(&self, id: &MessageId) -> bool {
        self.seen.contains_key(id)
    }

    fn forget_oldest_seen(&mut self) {
        if let Some((id, expiry)) = self.seen_order.pop_front() {
            if self.seen.get(&id).copied() == Some(expiry) {
                self.seen.remove(&id);
            }
        }
    }

    fn hold(&mut self, id: &MessageId, sender: PeerKey) {
        while self.pending.len() >= self.config.max_pending_validation {
            match self.pending_order.pop_front() {
                Some((oldest, turn)) => {
                    if self.pending.get(&oldest).is_some_and(|held| held.turn == turn) {
                        self.pending.remove(&oldest);
                    }
                }
                None => break,
            }
        }
        if self.pending_order.len() > 2 * self.config.max_pending_validation + 16 {
            let mut kept: VecDeque<(MessageId, u64)> = VecDeque::new();
            while let Some((held, turn)) = self.pending_order.pop_front() {
                if self.pending.get(&held).is_some_and(|entry| entry.turn == turn) {
                    kept.push_back((held, turn));
                }
            }
            self.pending_order = kept;
        }
        self.turns += 1;
        let mut senders = Vec::new();
        senders.push(sender);
        self.pending.insert(*id, Pending { turn: self.turns, senders });
        self.pending_order.push_back((*id, self.turns));
    }

    pub fn held_count(&self) -> usize {
        self.pending.len()
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub fn broken_promises(&self) -> u64 {
        self.broken_promises
    }

    pub fn set_refuses(&mut self, key: PeerKey) {
        if let Some(index) = self.peer_index(key) {
            self.peers[index].refuses = true;
        }
    }

    fn is_unwanted(&self, peer: usize, id: &MessageId) -> bool {
        let unwanted = &self.peers[peer].unwanted;
        for index in 0..unwanted.len() {
            if unwanted[index].0 == *id {
                return true;
            }
        }
        false
    }

    fn on_idontwant(&mut self, peer: usize, input: &[u8], view: &RpcView, now_ms: u64, events: &mut Vec<Event>) {
        if self.config.max_idontwant == 0 || view.idontwant.is_empty() {
            return;
        }
        let key = self.peers[peer].key;
        let until = now_ms + self.config.idontwant_ms;
        for index in 0..view.idontwant.len() {
            if self.peers[peer].told >= self.config.max_idontwant {
                if self.peers[peer].told == self.config.max_idontwant {
                    self.peers[peer].told += 1;
                    self.penalize(key, PENALTY_CONTROL_FLOOD, PenaltyReason::ControlFlood, events);
                }
                return;
            }
            let id = match MessageId::new(view.idontwant[index].of(input)) {
                Some(id) => id,
                None => continue,
            };
            self.peers[peer].told += 1;
            if self.peers[peer].unwanted.len() >= self.config.max_idontwant {
                self.peers[peer].unwanted.pop_front();
            }
            self.peers[peer].unwanted.push_back((id, until));
        }
    }

    fn refuse_copies(&mut self, topic: usize, from: PeerKey, id: &MessageId) {
        for slot in 0..self.topics[topic].mesh.len() {
            let key = self.topics[topic].mesh[slot];
            if key == from {
                continue;
            }
            if let Some(peer) = self.peer_index(key) {
                if self.peers[peer].refuses {
                    let mut ids = Vec::new();
                    ids.push(*id);
                    self.peers[peer].builder.add_idontwant(&ids);
                }
            }
        }
    }

    pub fn admit_messages(&mut self, key: PeerKey, count: usize, events: &mut Vec<Event>) -> usize {
        let peer = match self.peer_index(key) {
            Some(index) => index,
            None => return 0,
        };
        let limit = self.config.max_messages_per_heartbeat;
        let before = self.peers[peer].messages;
        let after = before.saturating_add(if count > u32::MAX as usize { u32::MAX } else { count as u32 });
        self.peers[peer].messages = after;
        if after <= limit {
            return count;
        }
        if before <= limit {
            self.penalize(key, PENALTY_MESSAGE_FLOOD, PenaltyReason::MessageFlood, events);
        }
        (limit - if before < limit { before } else { limit }) as usize
    }

    pub fn topic_peers(&self, name: &[u8]) -> usize {
        let mut count = 0;
        for index in 0..self.peers.len() {
            if self.peers[index].has_topic(name) {
                count += 1;
            }
        }
        count
    }

    pub fn peer_has_topic(&self, key: PeerKey, name: &[u8]) -> bool {
        match self.peer_index(key) {
            Some(index) => self.peers[index].has_topic(name),
            None => false,
        }
    }

    pub fn in_any_mesh(&self, key: PeerKey) -> bool {
        for topic in 0..self.topics.len() {
            if position_of(&self.topics[topic].mesh, key).is_some() {
                return true;
            }
        }
        false
    }

    fn flush_peer(&mut self, index: usize) {
        if self.peers[index].builder.is_empty() {
            return;
        }
        let mut frame = Vec::new();
        self.peers[index].builder.finish_frame(&mut frame);
        self.outbound.push(Outbound { peer: self.peers[index].key, frame });
    }

    fn flush(&mut self) {
        for index in 0..self.peers.len() {
            self.flush_peer(index);
        }
    }

    fn queue_message(&mut self, peer: usize, topic: &[u8], data: &[u8]) {
        let size = RpcBuilder::message_len(topic, data);
        if !self.peers[peer].builder.is_empty() && self.peers[peer].builder.body_len() + size > self.config.max_transmit_bytes {
            self.flush_peer(peer);
        }
        self.peers[peer].builder.add_message(topic, data);
    }

    fn prune_peer(&mut self, topic: usize, key: PeerKey, backoff_seconds: u64, now_ms: u64) {
        self.topics[topic].set_backoff(key, now_ms + backoff_seconds * 1000);
        if let Some(peer) = self.peer_index(key) {
            self.peers[peer].builder.add_prune(&self.topics[topic].name, backoff_seconds);
        }
    }

    fn graft_peer(&mut self, topic: usize, key: PeerKey) {
        if let Some(peer) = self.peer_index(key) {
            self.topics[topic].mesh.push(key);
            self.peers[peer].builder.add_graft(&self.topics[topic].name);
        }
    }

    fn graft_candidates(&mut self, topic: usize, now_ms: u64, outbound_only: bool) -> Vec<PeerKey> {
        let mut candidates = Vec::new();
        for index in 0..self.peers.len() {
            let peer = &self.peers[index];
            if peer.kind != PeerKind::Gossipsub || (outbound_only && !peer.outbound) || self.is_bad(index) {
                continue;
            }
            let entry = &self.topics[topic];
            if !peer.has_topic(&entry.name) || position_of(&entry.mesh, peer.key).is_some() {
                continue;
            }
            let until = entry.backoff_until(peer.key);
            if until != 0 && now_ms < until + self.config.backoff_slack_ms {
                continue;
            }
            candidates.push(peer.key);
        }
        self.shuffle(&mut candidates);
        candidates
    }

    fn fill_mesh(&mut self, topic: usize, now_ms: u64) {
        let size = self.topics[topic].mesh.len();
        if size >= self.config.mesh_low {
            return;
        }
        let candidates = self.graft_candidates(topic, now_ms, false);
        let wanted = self.config.mesh_target - size;
        for index in 0..candidates.len() {
            if index == wanted {
                break;
            }
            self.graft_peer(topic, candidates[index]);
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn mesh_peers(&self, topic: &[u8]) -> &[PeerKey] {
        match self.topic_index(topic) {
            Some(index) => &self.topics[index].mesh,
            None => &[],
        }
    }

    pub fn is_subscribed(&self, topic: &[u8]) -> bool {
        self.subscribed_topic(topic).is_some()
    }

    pub fn peer_penalty(&self, peer: PeerKey) -> Option<u32> {
        match self.peer_index(peer) {
            Some(index) => Some(self.peers[index].penalty),
            None => None,
        }
    }

    pub fn take_outbound(&mut self, out: &mut Vec<Outbound>) {
        out.append(&mut self.outbound);
    }

    pub fn add_peer(&mut self, key: PeerKey, kind: PeerKind, outbound: bool) -> bool {
        if self.peer_index(key).is_some() {
            return false;
        }
        let mut builder = RpcBuilder::new();
        for index in 0..self.topics.len() {
            if self.topics[index].subscribed {
                builder.add_subscription(true, &self.topics[index].name);
            }
        }
        self.peers.push(Peer {
            key,
            kind,
            outbound,
            topics: Vec::new(),
            penalty: 0,
            ihave_messages: 0,
            ids_requested: 0,
            builder,
            refuses: false,
            unwanted: VecDeque::new(),
            told: 0,
            messages: 0,
            broken: 0,
        });
        self.flush();
        true
    }

    pub fn remove_peer(&mut self, key: PeerKey) {
        if let Some(index) = self.peer_index(key) {
            self.peers.swap_remove(index);
        }
        for topic in 0..self.topics.len() {
            if let Some(index) = position_of(&self.topics[topic].mesh, key) {
                self.topics[topic].mesh.swap_remove(index);
            }
        }
        let mut index = 0;
        while index < self.promises.len() {
            if self.promises[index].peer == key {
                self.promises.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    pub fn subscribe(&mut self, name: &[u8], now_ms: u64) -> bool {
        let topic = match self.topic_index(name) {
            Some(index) => index,
            None => {
                self.topics.push(Topic { name: copy_bytes(name), subscribed: false, mesh: Vec::new(), backoff: Vec::new() });
                self.topics.len() - 1
            }
        };
        if self.topics[topic].subscribed {
            return false;
        }
        self.topics[topic].subscribed = true;
        for index in 0..self.peers.len() {
            self.peers[index].builder.add_subscription(true, name);
        }
        self.fill_mesh(topic, now_ms);
        self.flush();
        true
    }

    pub fn unsubscribe(&mut self, name: &[u8], now_ms: u64) -> bool {
        let topic = match self.subscribed_topic(name) {
            Some(index) => index,
            None => return false,
        };
        self.topics[topic].subscribed = false;
        let mut mesh = Vec::new();
        mesh.append(&mut self.topics[topic].mesh);
        for index in 0..mesh.len() {
            self.prune_peer(topic, mesh[index], self.config.unsubscribe_backoff_seconds, now_ms);
        }
        for index in 0..self.peers.len() {
            self.peers[index].builder.add_subscription(false, name);
        }
        self.flush();
        true
    }

    fn on_subscription(&mut self, peer: usize, name: &[u8], subscribe: bool) {
        let mut found = None;
        for index in 0..self.peers[peer].topics.len() {
            if same_bytes(&self.peers[peer].topics[index], name) {
                found = Some(index);
            }
        }
        if subscribe {
            if found.is_none() && self.peers[peer].topics.len() < self.config.max_peer_topics {
                self.peers[peer].topics.push(copy_bytes(name));
            }
            return;
        }
        if let Some(index) = found {
            self.peers[peer].topics.swap_remove(index);
        }
        let key = self.peers[peer].key;
        if let Some(topic) = self.topic_index(name) {
            if let Some(index) = position_of(&self.topics[topic].mesh, key) {
                self.topics[topic].mesh.swap_remove(index);
            }
        }
    }

    fn mark_seen(&mut self, id: &MessageId, now_ms: u64) {
        while self.seen.len() >= self.config.max_seen && !self.seen_order.is_empty() {
            self.forget_oldest_seen();
        }
        let expiry = now_ms + self.config.seen_ttl_ms;
        self.seen.insert(*id, expiry);
        self.seen_order.push_back((*id, expiry));
    }

    fn on_message(
        &mut self,
        key: PeerKey,
        index: usize,
        topic: Option<&[u8]>,
        has_author_fields: bool,
        size: usize,
        id: &MessageId,
        now_ms: u64,
        events: &mut Vec<Event>,
    ) {
        let name = match topic {
            Some(name) => name,
            None => {
                self.penalize(key, PENALTY_INVALID_MESSAGE, PenaltyReason::InvalidMessage, events);
                return;
            }
        };
        if self.config.strict_no_sign && has_author_fields {
            self.penalize(key, PENALTY_INVALID_MESSAGE, PenaltyReason::InvalidMessage, events);
            return;
        }
        let topic = match self.subscribed_topic(name) {
            Some(topic) => topic,
            None => return,
        };
        if self.is_seen(id) {
            if let Some(held) = self.pending.get_mut(id) {
                if held.senders.len() < MAX_DUPLICATE_SENDERS {
                    held.senders.push(key);
                }
            }
            return;
        }
        let mut entry = 0;
        while entry < self.promises.len() {
            if self.promises[entry].id == *id {
                self.promises.swap_remove(entry);
            } else {
                entry += 1;
            }
        }
        self.mark_seen(id, now_ms);
        self.hold(id, key);
        if self.config.idontwant_bytes != 0 && size >= self.config.idontwant_bytes {
            self.refuse_copies(topic, key, id);
        }
        events.push(Event::Message { peer: key, index, id: *id });
    }

    fn on_ihave(&mut self, peer: usize, input: &[u8], view: &RpcView, now_ms: u64, events: &mut Vec<Event>) {
        if view.ihave.is_empty() || self.is_bad(peer) || self.peers[peer].kind != PeerKind::Gossipsub {
            return;
        }
        let key = self.peers[peer].key;
        self.peers[peer].ihave_messages += 1;
        if self.peers[peer].ihave_messages > self.config.max_ihave_messages {
            if self.peers[peer].ihave_messages == self.config.max_ihave_messages + 1 {
                self.penalize(key, PENALTY_CONTROL_FLOOD, PenaltyReason::ControlFlood, events);
            }
            return;
        }
        let mut wanted: Vec<MessageId> = Vec::new();
        for entry in 0..view.ihave.len() {
            let advertised = view.ihave[entry];
            if self.subscribed_topic(advertised.topic.of(input)).is_none() {
                continue;
            }
            for offset in 0..advertised.id_count {
                if self.peers[peer].ids_requested + wanted.len() >= self.config.max_ihave_length {
                    break;
                }
                if self.promises.len() + wanted.len() >= self.config.max_promises {
                    break;
                }
                let id = match MessageId::new(view.ihave_ids[advertised.first_id + offset].of(input)) {
                    Some(id) => id,
                    None => continue,
                };
                if self.is_seen(&id) {
                    continue;
                }
                let mut requested = false;
                for promise in 0..self.promises.len() {
                    if self.promises[promise].id == id {
                        requested = true;
                        break;
                    }
                }
                for earlier in 0..wanted.len() {
                    if wanted[earlier] == id {
                        requested = true;
                        break;
                    }
                }
                if !requested {
                    wanted.push(id);
                }
            }
        }
        if wanted.is_empty() {
            return;
        }
        self.peers[peer].ids_requested += wanted.len();
        self.peers[peer].builder.add_iwant(&wanted);
        for index in 0..wanted.len() {
            self.promises.push(Promise { id: wanted[index], peer: key, deadline_ms: now_ms + self.config.iwant_followup_ms });
        }
    }

    fn on_iwant(&mut self, peer: usize, input: &[u8], view: &RpcView) {
        if self.is_bad(peer) {
            return;
        }
        let key = self.peers[peer].key;
        for index in 0..view.iwant_ids.len() {
            let id = match MessageId::new(view.iwant_ids[index].of(input)) {
                Some(id) => id,
                None => continue,
            };
            let mut found = None;
            for entry in 0..self.cache.len() {
                if self.cache[entry].id == id {
                    found = Some(entry);
                    break;
                }
            }
            let entry = match found {
                Some(entry) => entry,
                None => continue,
            };
            let limit = self.config.gossip_retransmission;
            let mut allowed = true;
            let mut counted = false;
            for slot in 0..self.cache[entry].served.len() {
                if self.cache[entry].served[slot].0 == key {
                    counted = true;
                    if self.cache[entry].served[slot].1 >= limit {
                        allowed = false;
                    } else {
                        self.cache[entry].served[slot].1 += 1;
                    }
                }
            }
            if !counted {
                self.cache[entry].served.push((key, 1));
            }
            if !allowed {
                continue;
            }
            let topic = self.cache[entry].topic;
            let size = RpcBuilder::message_len(&self.topics[topic].name, &self.cache[entry].data);
            if !self.peers[peer].builder.is_empty() && self.peers[peer].builder.body_len() + size > self.config.max_transmit_bytes {
                self.flush_peer(peer);
            }
            self.peers[peer].builder.add_message(&self.topics[topic].name, &self.cache[entry].data);
        }
    }

    fn on_graft(&mut self, peer: usize, name: &[u8], now_ms: u64, events: &mut Vec<Event>) {
        let topic = match self.subscribed_topic(name) {
            Some(index) => index,
            None => return,
        };
        let key = self.peers[peer].key;
        if self.peers[peer].kind != PeerKind::Gossipsub || position_of(&self.topics[topic].mesh, key).is_some() {
            return;
        }
        let backoff = self.config.prune_backoff_seconds;
        if now_ms < self.topics[topic].backoff_until(key) {
            self.penalize(key, PENALTY_GRAFT_DURING_BACKOFF, PenaltyReason::GraftDuringBackoff, events);
            self.prune_peer(topic, key, backoff, now_ms);
            return;
        }
        if self.is_bad(peer) || (self.topics[topic].mesh.len() >= self.config.mesh_high && !self.peers[peer].outbound) {
            self.prune_peer(topic, key, backoff, now_ms);
            return;
        }
        self.topics[topic].mesh.push(key);
    }

    fn on_prune(&mut self, peer: usize, name: &[u8], backoff_seconds: Option<u64>, now_ms: u64) {
        let topic = match self.topic_index(name) {
            Some(index) => index,
            None => return,
        };
        let key = self.peers[peer].key;
        if let Some(index) = position_of(&self.topics[topic].mesh, key) {
            self.topics[topic].mesh.swap_remove(index);
        }
        let mut seconds = match backoff_seconds {
            Some(seconds) => seconds,
            None => self.config.prune_backoff_seconds,
        };
        if seconds > self.config.max_backoff_seconds {
            seconds = self.config.max_backoff_seconds;
        }
        self.topics[topic].set_backoff(key, now_ms + seconds * 1000);
    }

    pub fn handle_rpc(&mut self, key: PeerKey, input: &[u8], view: &RpcView, ids: &[MessageId], now_ms: u64, events: &mut Vec<Event>) -> bool {
        let peer = match self.peer_index(key) {
            Some(index) => index,
            None => return false,
        };
        if ids.len() != view.messages.len() {
            return false;
        }
        for index in 0..view.subscriptions.len() {
            let subscription = view.subscriptions[index];
            self.on_subscription(peer, subscription.topic.of(input), subscription.subscribe);
        }
        for index in 0..view.messages.len() {
            let message = view.messages[index];
            let topic = match message.topic {
                Some(span) => Some(span.of(input)),
                None => None,
            };
            self.on_message(key, index, topic, message.has_author_fields, message.data.len(), &ids[index], now_ms, events);
        }
        if self.peers[peer].kind == PeerKind::Gossipsub {
            for index in 0..view.graft.len() {
                self.on_graft(peer, view.graft[index].of(input), now_ms, events);
            }
            for index in 0..view.prune.len() {
                let prune = view.prune[index];
                self.on_prune(peer, prune.topic.of(input), prune.backoff_seconds, now_ms);
            }
            self.on_ihave(peer, input, view, now_ms, events);
            self.on_iwant(peer, input, view);
            self.on_idontwant(peer, input, view, now_ms, events);
        }
        self.flush();
        true
    }

    fn remember(&mut self, id: &MessageId, topic: usize, data: &[u8], now_ms: u64) {
        self.mark_seen(id, now_ms);
        self.cache.push(Cached { id: *id, topic, data: copy_bytes(data), age: 0, served: Vec::new() });
    }

    fn forward(&mut self, topic: usize, id: &MessageId, data: &[u8], excluded: &[PeerKey], fallback_to_subscribers: bool) -> usize {
        let mut targets = Vec::new();
        targets.extend_from_slice(&self.topics[topic].mesh);
        let mut flood = Vec::new();
        for index in 0..self.peers.len() {
            let peer = &self.peers[index];
            if !peer.has_topic(&self.topics[topic].name) {
                continue;
            }
            if peer.kind == PeerKind::Floodsub {
                targets.push(peer.key);
            } else if !self.is_bad(index) && position_of(&targets, peer.key).is_none() {
                flood.push(peer.key);
            }
        }
        if fallback_to_subscribers && self.topics[topic].mesh.is_empty() {
            self.shuffle(&mut flood);
            flood.truncate(self.config.mesh_target);
            targets.append(&mut flood);
        }
        let name = copy_bytes(&self.topics[topic].name);
        let mut sent = 0;
        for index in 0..targets.len() {
            if position_of(excluded, targets[index]).is_some() {
                continue;
            }
            if let Some(peer) = self.peer_index(targets[index]) {
                if !self.peers[peer].unwanted.is_empty() && self.is_unwanted(peer, id) {
                    continue;
                }
                self.queue_message(peer, &name, data);
                sent += 1;
            }
        }
        sent
    }

    pub fn report_late_reject(&mut self, sender: PeerKey, events: &mut Vec<Event>) {
        self.penalize(sender, self.config.reject_penalty, PenaltyReason::RejectedMessage, events);
    }

    pub fn report_validation(&mut self, id: &MessageId, topic: &[u8], data: &[u8], validation: Validation, now_ms: u64, events: &mut Vec<Event>) {
        let senders = match self.pending.remove(id) {
            Some(held) => held.senders,
            None => Vec::new(),
        };
        if validation == Validation::Reject {
            if !senders.is_empty() {
                self.penalize(senders[0], self.config.reject_penalty, PenaltyReason::RejectedMessage, events);
            }
            return;
        }
        if validation == Validation::Ignore {
            return;
        }
        let topic = match self.subscribed_topic(topic) {
            Some(index) => index,
            None => return,
        };
        if !self.is_seen(id) {
            self.mark_seen(id, now_ms);
        }
        self.cache.push(Cached { id: *id, topic, data: copy_bytes(data), age: 0, served: Vec::new() });
        self.forward(topic, id, data, &senders, false);
        self.flush();
    }

    pub fn publish(&mut self, name: &[u8], data: &[u8], id: &MessageId, now_ms: u64) -> Result<usize, PublishError> {
        if RpcBuilder::message_len(name, data) > self.config.max_transmit_bytes {
            return Err(PublishError::TooLarge);
        }
        if self.is_seen(id) {
            return Err(PublishError::Duplicate);
        }
        let topic = match self.topic_index(name) {
            Some(index) => index,
            None => {
                self.topics.push(Topic { name: copy_bytes(name), subscribed: false, mesh: Vec::new(), backoff: Vec::new() });
                self.topics.len() - 1
            }
        };
        self.remember(id, topic, data, now_ms);
        let sent = self.forward(topic, id, data, &[], true);
        self.flush();
        Ok(sent)
    }

    fn maintain_mesh(&mut self, topic: usize, now_ms: u64) {
        let mut index = 0;
        while index < self.topics[topic].mesh.len() {
            let key = self.topics[topic].mesh[index];
            let bad = match self.peer_index(key) {
                Some(peer) => self.is_bad(peer),
                None => true,
            };
            if bad {
                self.topics[topic].mesh.swap_remove(index);
                self.prune_peer(topic, key, self.config.prune_backoff_seconds, now_ms);
            } else {
                index += 1;
            }
        }
        self.fill_mesh(topic, now_ms);
        if self.topics[topic].mesh.len() > self.config.mesh_high {
            let mut mesh = Vec::new();
            mesh.append(&mut self.topics[topic].mesh);
            self.shuffle(&mut mesh);
            let target = self.config.mesh_target;
            let mut outbound_kept = 0;
            for slot in 0..target {
                if self.is_outbound(mesh[slot]) {
                    outbound_kept += 1;
                }
            }
            let mut scan = target;
            let mut replace = 0;
            while outbound_kept < self.config.mesh_outbound_min && scan < mesh.len() && replace < target {
                if !self.is_outbound(mesh[scan]) {
                    scan += 1;
                    continue;
                }
                if self.is_outbound(mesh[replace]) {
                    replace += 1;
                    continue;
                }
                let moved = mesh[scan];
                mesh[scan] = mesh[replace];
                mesh[replace] = moved;
                outbound_kept += 1;
                scan += 1;
                replace += 1;
            }
            for slot in target..mesh.len() {
                self.prune_peer(topic, mesh[slot], self.config.prune_backoff_seconds, now_ms);
            }
            mesh.truncate(target);
            self.topics[topic].mesh = mesh;
        }
        if self.topics[topic].mesh.len() >= self.config.mesh_low {
            let mut outbound = 0;
            for slot in 0..self.topics[topic].mesh.len() {
                if self.is_outbound(self.topics[topic].mesh[slot]) {
                    outbound += 1;
                }
            }
            if outbound < self.config.mesh_outbound_min {
                let candidates = self.graft_candidates(topic, now_ms, true);
                let wanted = self.config.mesh_outbound_min - outbound;
                for slot in 0..candidates.len() {
                    if slot == wanted {
                        break;
                    }
                    self.graft_peer(topic, candidates[slot]);
                }
            }
        }
    }

    fn is_outbound(&self, key: PeerKey) -> bool {
        match self.peer_index(key) {
            Some(peer) => self.peers[peer].outbound,
            None => false,
        }
    }

    fn emit_gossip(&mut self, topic: usize) {
        let mut ids: Vec<MessageId> = Vec::new();
        let mut entry = self.cache.len();
        while entry > 0 && ids.len() < self.config.max_ihave_length {
            entry -= 1;
            if self.cache[entry].topic == topic && self.cache[entry].age < self.config.history_gossip {
                ids.push(self.cache[entry].id);
            }
        }
        if ids.is_empty() {
            return;
        }
        let mut candidates = Vec::new();
        for index in 0..self.peers.len() {
            let peer = &self.peers[index];
            if peer.kind != PeerKind::Gossipsub || self.is_bad(index) || !peer.has_topic(&self.topics[topic].name) {
                continue;
            }
            if position_of(&self.topics[topic].mesh, peer.key).is_none() {
                candidates.push(peer.key);
            }
        }
        let mut target = (candidates.len() * self.config.gossip_factor_percent + 99) / 100;
        if target < self.config.gossip_lazy {
            target = self.config.gossip_lazy;
        }
        self.shuffle(&mut candidates);
        for index in 0..candidates.len() {
            if index == target {
                break;
            }
            if let Some(peer) = self.peer_index(candidates[index]) {
                self.peers[peer].builder.add_ihave(&self.topics[topic].name, &ids);
            }
        }
    }

    pub fn heartbeat(&mut self, now_ms: u64, events: &mut Vec<Event>) {
        self.heartbeats = self.heartbeats.wrapping_add(1);
        let decay = self.config.penalty_decay_heartbeats != 0 && self.heartbeats % self.config.penalty_decay_heartbeats == 0;
        for index in 0..self.peers.len() {
            self.peers[index].ihave_messages = 0;
            self.peers[index].ids_requested = 0;
            self.peers[index].told = 0;
            self.peers[index].messages = 0;
            self.peers[index].broken = 0;
            while self.peers[index].unwanted.front().is_some_and(|entry| entry.1 <= now_ms) {
                self.peers[index].unwanted.pop_front();
            }
            if decay && self.peers[index].penalty > 0 {
                self.peers[index].penalty -= 1;
            }
        }
        let mut index = 0;
        while index < self.promises.len() {
            if self.promises[index].deadline_ms <= now_ms {
                let broken = self.promises.swap_remove(index);
                self.broken_promises += 1;
                if let Some(peer) = self.peer_index(broken.peer) {
                    if self.peers[peer].broken < self.config.max_promise_penalty {
                        self.peers[peer].broken += 1;
                        self.penalize(broken.peer, PENALTY_BROKEN_PROMISE, PenaltyReason::BrokenPromise, events);
                    }
                }
            } else {
                index += 1;
            }
        }
        for topic in 0..self.topics.len() {
            let mut slot = 0;
            while slot < self.topics[topic].backoff.len() {
                if self.topics[topic].backoff[slot].1 + self.config.backoff_slack_ms <= now_ms {
                    self.topics[topic].backoff.swap_remove(slot);
                } else {
                    slot += 1;
                }
            }
            if self.topics[topic].subscribed {
                self.maintain_mesh(topic, now_ms);
                self.emit_gossip(topic);
            }
        }
        let mut kept = 0;
        for index in 0..self.cache.len() {
            self.cache[index].age += 1;
            if self.cache[index].age < self.config.history_length {
                self.cache.swap(kept, index);
                kept += 1;
            }
        }
        self.cache.truncate(kept);
        while self.seen_order.front().is_some_and(|entry| entry.1 <= now_ms) {
            self.forget_oldest_seen();
        }
        self.flush();
    }
}
