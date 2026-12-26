use crate::account::Account;
use crate::account::EMPTY_ROOT;
use crate::header::Header;
use crate::message as wire;
use crate::range::Cell;
use crate::range::Leaves;
use crate::range::Outcome;
use crate::range::Verifier;
use crate::stream::below;
use crate::stream::lane_end;
use crate::stream::lane_last;
use crate::stream::lane_of;
use crate::stream::lane_start;
use crate::stream::progress;
use crate::stream::Stream;
use crate::work::Done;
use crate::work::Job;
use crate::work::Opened;
use crate::work::Out;
use crate::work::Rules;
use crate::work::Stored;
use crate::work::Task;
use crate::work::Verdict;
use crate::Error;
use keyed::HashMap;

const ZERO: [u8; 32] = [0u8; 32];
const LAST: [u8; 32] = [0xffu8; 32];
pub const GONE: [u8; 32] = [0u8; 32];
pub const LANE_MAIN: u64 = u64::MAX;
pub const LANE_CODES: u64 = u64::MAX - 1;
pub const LANE_CHAIN: u64 = u64::MAX - 2;
pub const LANE_PARTS: u64 = 1 << 40;
pub const DROP_LIED: u8 = 0;
pub const DROP_LATE: u8 = 1;
pub const DROP_EMPTY: u8 = 2;
pub const DROP_SLOW: u8 = 3;
const LEAST_LARGE: u64 = 256;
const REFETCH_BYTES: u64 = 4096;
const CODE_WANTED: u8 = 1;
const CODE_STORED: u8 = 2;
const CODE_ORDERED: u8 = 3;
const CODE_BOOK_PARTS: usize = 256;
const LINK_WANTED: u8 = 0;
const LINK_ASKED: u8 = 1;
const LINK_STORED: u8 = 2;

#[derive(Clone, Copy)]
pub struct Config {
    pub shard_bits: u8,
    pub active_shards: usize,
    pub inflight: usize,
    pub first_bytes: u64,
    pub least_bytes: u64,
    pub most_bytes: u64,
    pub timeout_ms: u64,
    pub strikes: u32,
    pub empties: u32,
    pub storage_run: usize,
    pub code_run: usize,
    pub list_run: usize,
    pub stale_blocks: u64,
    pub pending_bytes: usize,
    pub slow_factor: u64,
    pub keep_peers: usize,
    pub first_id: u64,
    pub rules: Rules,
}

impl Config {
    pub fn new() -> Config {
        Config {
            shard_bits: 8,
            active_shards: 48,
            inflight: 3,
            first_bytes: 524_288,
            least_bytes: 16_384,
            most_bytes: wire::SOFT_RESPONSE_LIMIT_BYTES,
            timeout_ms: 8000,
            strikes: 3,
            empties: 12,
            storage_run: 384,
            code_run: 256,
            list_run: wire::MAX_LISTS_PER_REQUEST,
            stale_blocks: 96,
            pending_bytes: 268_435_456,
            slow_factor: 8,
            keep_peers: 3,
            first_id: 0,
            rules: Rules { account_leaves: 1, storage_leaves: 8, deepest: 8, large_slots: 600_000 },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pivot {
    pub number: u64,
    pub hash: [u8; 32],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub first: Pivot,
    pub accounts: u64,
    pub account_bytes: u64,
    pub depth: u8,
    pub shard_bits: u8,
}

pub struct Slots {
    pub account: usize,
    pub slots: Leaves,
    pub cells: Vec<Cell>,
    pub depth: u8,
}

pub struct Batch {
    pub shard: u64,
    pub pivot: u64,
    pub keys: Vec<[u8; 32]>,
    pub accounts: Vec<Account>,
    pub storages: Vec<Slots>,
    pub larges: Vec<(usize, u64)>,
    pub cells: Vec<Cell>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LargeStart {
    pub id: u64,
    pub shard: u64,
    pub account: [u8; 32],
    pub slots: u64,
    pub bytes: u64,
    pub depth: u8,
    pub part_bits: u8,
}

pub struct PartSlots {
    pub large: u64,
    pub part: u32,
    pub pivot: u64,
    pub slots: Leaves,
    pub cells: Vec<Cell>,
    pub last: bool,
}

pub enum Order {
    Plan(Plan),
    Batch(Batch),
    Seal { shard: u64, owed: Vec<[u8; 32]> },
    Large(LargeStart),
    Part(PartSlots),
    LargeDone { id: u64, slots: u64, bytes: u64 },
    Code { hash: [u8; 32], code: Vec<u8> },
    Header { number: u64, hash: [u8; 32], raw: Vec<u8> },
    List { number: u64, hash: [u8; 32], raw: Vec<u8> },
}

pub struct Ticket {
    pub id: u64,
    pub lane: u64,
    pub bytes: usize,
    pub order: Order,
}

pub struct Send {
    pub peer: u64,
    pub snap: bool,
    pub code: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Dropped {
    pub peer: u64,
    pub lied: bool,
    pub why: Option<Error>,
    pub cause: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Fork { number: u64 },
    NoList { number: u64 },
    Cells(Error),
    Resume,
}

pub struct LargeResume {
    pub start: LargeStart,
    pub done: Vec<bool>,
    pub slots: u64,
    pub bytes: u64,
}

pub struct Resume {
    pub plan: Plan,
    pub sealed: Vec<u64>,
    pub owed: Vec<[u8; 32]>,
    pub codes: Vec<[u8; 32]>,
    pub larges: Vec<LargeResume>,
    pub reached: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stats {
    pub requests: u64,
    pub answers: u64,
    pub timeouts: u64,
    pub empties: u64,
    pub lies: u64,
    pub slow_drops: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub accounts: u64,
    pub slots: u64,
    pub codes: u64,
    pub code_bytes: u64,
    pub lists: u64,
    pub headers: u64,
    pub batches: u64,
    pub stale_batches: u64,
    pub larges: u64,
    pub refetches: u64,
    pub sealed: u64,
    pub wait_no_peers_ms: u64,
    pub wait_peers_ms: u64,
    pub wait_work_ms: u64,
    pub wait_store_ms: u64,
}

#[derive(Clone, Copy)]
struct Ack {
    bytes: usize,
    seals: Option<usize>,
    ends: Option<usize>,
    code: Option<[u8; 32]>,
}

struct Peer {
    id: u64,
    snap: u64,
    eth: u64,
    inflight: usize,
    bytes: u64,
    rate: u64,
    answers: u64,
    strikes: u32,
    empties: u32,
    floor: u64,
    ahead: u64,
    ahead_until: u64,
    code_quiet: u64,
}

struct Flight {
    id: u64,
    peer: u64,
    sent_at: u64,
    deadline: u64,
    asked: u64,
    snap: bool,
    code: u64,
    task: Task,
}

struct Mark {
    number: u64,
    hash: [u8; 32],
    root: Option<[u8; 32]>,
    cursor: [u8; 32],
    need: u64,
    asked: bool,
    joined: bool,
    refused: u32,
    dead: bool,
    held: Vec<(Header, Vec<u8>)>,
}

struct Link {
    number: u64,
    hash: [u8; 32],
    list_hash: [u8; 32],
    state: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WantState {
    Todo,
    Asked,
    Open,
    Tailing,
    Done,
    Large,
}

struct Want {
    account: usize,
    key: [u8; 32],
    root: [u8; 32],
    state: WantState,
    next: [u8; 32],
    slots: Leaves,
    got: usize,
    cells: Vec<Cell>,
    depth: usize,
    large: u64,
}

struct Held {
    serial: u64,
    pivot: usize,
    leaves: Leaves,
    accounts: Vec<Account>,
    cells: Vec<Cell>,
    outcome: Outcome,
    wants: Vec<Want>,
    open: usize,
    bytes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShardState {
    Waiting,
    Idle,
    Asked,
    Holding,
    Sealing,
    Sealed,
}

struct Shard {
    state: ShardState,
    cursor: [u8; 32],
    last: [u8; 32],
    end: Option<[u8; 32]>,
    stream: Stream,
    held: Option<Held>,
    serial: u64,
    codes: Vec<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PartState {
    Idle,
    Asked,
    Done,
}

struct Part {
    state: PartState,
    cursor: [u8; 32],
    last: [u8; 32],
    end: Option<[u8; 32]>,
    stream: Stream,
}

struct Large {
    start: LargeStart,
    roots: Vec<(usize, [u8; 32])>,
    parts: Vec<Part>,
    open: usize,
    refetching: bool,
    slots: u64,
    bytes: u64,
    done: bool,
}

struct CodeBook {
    parts: Vec<HashMap<[u8; 32], u8>>,
}

impl CodeBook {
    fn new() -> CodeBook {
        let mut parts: Vec<HashMap<[u8; 32], u8>> = Vec::new();
        while parts.len() < CODE_BOOK_PARTS {
            parts.push(HashMap::default());
        }
        CodeBook { parts: parts }
    }

    fn get(&self, hash: &[u8; 32]) -> Option<&u8> {
        self.parts[hash[0] as usize].get(hash)
    }

    fn insert(&mut self, hash: [u8; 32], state: u8) {
        self.parts[hash[0] as usize].insert(hash, state);
    }
}

pub struct Engine {
    config: Config,
    verifier: Verifier,
    peers: Vec<Peer>,
    flights: Vec<Flight>,
    next_id: u64,
    marks: Vec<Mark>,
    links: Vec<Link>,
    plan: Option<Plan>,
    surveying: bool,
    shards: Vec<Shard>,
    next_shard: usize,
    active: usize,
    larges: Vec<Large>,
    large_of: HashMap<[u8; 32], usize>,
    codes: CodeBook,
    codes_wanted: Vec<[u8; 32]>,
    codes_open: usize,
    least_head: u64,
    large_slots: u64,
    batch_bytes: u64,
    work_storage: Vec<usize>,
    work_tail: Vec<(usize, usize)>,
    work_part: Vec<(usize, usize)>,
    work_shard: Vec<usize>,
    orders: Vec<Ticket>,
    next_ticket: u64,
    unacked: HashMap<u64, Ack>,
    unacked_bytes: usize,
    sends: Vec<Send>,
    drops: Vec<Dropped>,
    fault: Option<Fault>,
    last_poll: u64,
    pub stats: Stats,
}

impl Stats {
    pub fn new() -> Stats {
        fresh_stats()
    }
}

fn fresh_stats() -> Stats {
    Stats {
        requests: 0,
        answers: 0,
        timeouts: 0,
        empties: 0,
        lies: 0,
        slow_drops: 0,
        bytes_in: 0,
        bytes_out: 0,
        accounts: 0,
        slots: 0,
        codes: 0,
        code_bytes: 0,
        lists: 0,
        headers: 0,
        batches: 0,
        stale_batches: 0,
        larges: 0,
        refetches: 0,
        sealed: 0,
        wait_no_peers_ms: 0,
        wait_peers_ms: 0,
        wait_work_ms: 0,
        wait_store_ms: 0,
    }
}

fn slot_bytes(slots: &Leaves) -> u64 {
    slots.bytes.len() as u64 + 32 * slots.len() as u64
}

impl Engine {
    pub fn new(config: Config, first: Pivot) -> Engine {
        let mut engine = Engine {
            config: config,
            verifier: Verifier::new(),
            peers: Vec::new(),
            flights: Vec::new(),
            next_id: config.first_id,
            marks: Vec::new(),
            links: Vec::new(),
            plan: None,
            surveying: false,
            shards: Vec::new(),
            next_shard: 0,
            active: 0,
            larges: Vec::new(),
            large_of: HashMap::default(),
            codes: CodeBook::new(),
            codes_wanted: Vec::new(),
            codes_open: 0,
            least_head: 0,
            large_slots: config.rules.large_slots,
            batch_bytes: config.most_bytes,
            work_storage: Vec::new(),
            work_tail: Vec::new(),
            work_part: Vec::new(),
            work_shard: Vec::new(),
            orders: Vec::new(),
            next_ticket: 0,
            unacked: HashMap::default(),
            unacked_bytes: 0,
            sends: Vec::new(),
            drops: Vec::new(),
            fault: None,
            last_poll: 0,
            stats: fresh_stats(),
        };
        engine.marks.push(Mark { number: first.number, hash: first.hash, root: None, cursor: first.hash, need: 1, asked: false, joined: false, refused: 0, dead: false, held: Vec::new() });
        engine
    }

    pub fn resumed(config: Config, resume: Resume) -> Engine {
        let mut engine = Engine::new(config, resume.plan.first);
        engine.marks[0].dead = true;
        engine.least_head = resume.reached;
        engine.lay_out(&resume.plan);
        let mut index: usize = 0;
        while index < resume.sealed.len() {
            let shard = resume.sealed[index] as usize;
            if shard < engine.shards.len() && engine.shards[shard].state != ShardState::Sealed {
                engine.shards[shard].state = ShardState::Sealed;
                engine.stats.sealed += 1;
            } else {
                engine.fault = Some(Fault::Resume);
            }
            index += 1;
        }
        index = 0;
        while index < resume.codes.len() {
            engine.codes.insert(resume.codes[index], CODE_STORED);
            index += 1;
        }
        index = 0;
        while index < resume.owed.len() {
            engine.want_code(&resume.owed[index]);
            index += 1;
        }
        for large in resume.larges.into_iter() {
            if large.start.id != engine.larges.len() as u64 || large.done.len() != 1usize << large.start.part_bits as u32 {
                engine.fault = Some(Fault::Resume);
                break;
            }
            let at = engine.open_large(large.start);
            let mut part: usize = 0;
            while part < large.done.len() {
                if large.done[part] {
                    engine.larges[at].parts[part].state = PartState::Done;
                    engine.larges[at].open -= 1;
                }
                part += 1;
            }
            engine.larges[at].slots = large.slots;
            engine.larges[at].bytes = large.bytes;
            if engine.larges[at].open == 0 {
                engine.larges[at].done = true;
            }
        }
        engine
    }

    pub fn rules(&self) -> Rules {
        self.config.rules
    }

    pub fn plan(&self) -> Option<Plan> {
        self.plan
    }

    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    pub fn head(&self) -> Option<(Pivot, [u8; 32])> {
        let mut index = self.marks.len();
        while index > 0 {
            index -= 1;
            let mark = &self.marks[index];
            match mark.root {
                Some(root) => {
                    if mark.joined {
                        return Some((Pivot { number: mark.number, hash: mark.hash }, root));
                    }
                }
                None => {}
            }
        }
        None
    }

    fn has_all_state(&self) -> bool {
        if self.plan.is_none() || self.codes_open != 0 || self.stats.sealed as usize != self.shards.len() {
            return false;
        }
        let mut index: usize = 0;
        while index < self.larges.len() {
            if !self.larges[index].done {
                return false;
            }
            index += 1;
        }
        true
    }

    pub fn finished(&self) -> bool {
        if self.fault.is_some() || !self.has_all_state() || self.unacked.len() != 0 || self.orders.len() != 0 {
            return false;
        }
        match self.head() {
            Some((head, _)) => {
                if head.number < self.least_head {
                    return false;
                }
            }
            None => return false,
        }
        let mut index: usize = 0;
        while index < self.marks.len() {
            if !self.marks[index].joined {
                return false;
            }
            index += 1;
        }
        index = 0;
        while index < self.links.len() {
            if self.links[index].state != LINK_STORED {
                return false;
            }
            index += 1;
        }
        true
    }

    pub fn take_sends(&mut self) -> Vec<Send> {
        core::mem::replace(&mut self.sends, Vec::new())
    }

    pub fn take_drops(&mut self) -> Vec<Dropped> {
        core::mem::replace(&mut self.drops, Vec::new())
    }

    pub fn take_orders(&mut self) -> Vec<Ticket> {
        core::mem::replace(&mut self.orders, Vec::new())
    }

    pub fn stored(&mut self, ticket: u64) {
        let ack = match self.unacked.remove(&ticket) {
            Some(ack) => ack,
            None => return,
        };
        self.unacked_bytes -= ack.bytes;
        match ack.seals {
            Some(shard) => {
                self.shards[shard].state = ShardState::Sealed;
                self.stats.sealed += 1;
            }
            None => {}
        }
        match ack.ends {
            Some(large) => self.larges[large].done = true,
            None => {}
        }
        match ack.code {
            Some(hash) => self.codes.insert(hash, CODE_STORED),
            None => {}
        }
    }

    pub fn pivot(&mut self, pivot: Pivot) {
        let newest = &self.marks[self.marks.len() - 1];
        if pivot.number <= newest.number || (self.has_all_state() && newest.number >= self.least_head) {
            return;
        }
        let need = pivot.number - newest.number;
        self.marks.push(Mark { number: pivot.number, hash: pivot.hash, root: None, cursor: pivot.hash, need: need, asked: false, joined: false, refused: 0, dead: false, held: Vec::new() });
    }

    pub fn peer_ready(&mut self, id: u64, snap: u64, eth: u64) {
        if self.peer_index(id).is_some() {
            return;
        }
        self.peers.push(Peer {
            id: id,
            snap: snap,
            eth: eth,
            inflight: 0,
            bytes: self.config.first_bytes,
            rate: 0,
            answers: 0,
            strikes: 0,
            empties: 0,
            floor: 0,
            ahead: u64::MAX,
            ahead_until: 0,
            code_quiet: 0,
        });
    }

    pub fn peer_gone(&mut self, id: u64) {
        match self.peer_index(id) {
            Some(index) => {
                self.peers.swap_remove(index);
            }
            None => return,
        }
        let mut index: usize = 0;
        while index < self.flights.len() {
            if self.flights[index].peer == id {
                let flight = self.flights.swap_remove(index);
                self.requeue(flight.task);
            } else {
                index += 1;
            }
        }
    }

    pub fn peers(&self) -> usize {
        self.peers.len()
    }

    pub fn flights(&self) -> usize {
        self.flights.len()
    }

    pub fn codes_wanted(&self) -> usize {
        self.codes_wanted.len()
    }

    pub fn held_leaves(&self) -> u64 {
        let mut leaves: u64 = 0;
        let mut shard: usize = 0;
        while shard < self.shards.len() {
            if let Some(held) = &self.shards[shard].held {
                leaves += held.leaves.len() as u64;
                let mut want: usize = 0;
                while want < held.wants.len() {
                    leaves += held.wants[want].slots.len() as u64;
                    want += 1;
                }
            }
            shard += 1;
        }
        leaves
    }

    fn peer_index(&self, id: u64) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.peers.len() {
            if self.peers[index].id == id {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn order(&mut self, lane: u64, bytes: usize, order: Order) -> u64 {
        self.next_ticket += 1;
        let id = self.next_ticket;
        let code = match &order {
            Order::Code { hash, code: _ } => Some(*hash),
            _ => None,
        };
        self.unacked.insert(id, Ack { bytes: bytes, seals: None, ends: None, code: code });
        self.unacked_bytes += bytes;
        self.orders.push(Ticket { id: id, lane: lane, bytes: bytes, order: order });
        id
    }

    fn lay_out(&mut self, plan: &Plan) {
        self.plan = Some(*plan);
        let count = 1u64 << plan.shard_bits as u32;
        let mut index: u64 = 0;
        while index < count {
            let end = lane_end(index, plan.shard_bits);
            self.shards.push(Shard {
                state: ShardState::Waiting,
                cursor: lane_start(index, plan.shard_bits),
                last: lane_last(index, plan.shard_bits),
                end: end,
                stream: Stream::new(plan.depth as usize, end),
                held: None,
                serial: 0,
                codes: Vec::new(),
            });
            index += 1;
        }
    }

    fn open_large(&mut self, start: LargeStart) -> usize {
        let count = 1u64 << start.part_bits as u32;
        let mut parts: Vec<Part> = Vec::new();
        let mut index: u64 = 0;
        while index < count {
            let end = lane_end(index, start.part_bits);
            parts.push(Part { state: PartState::Idle, cursor: lane_start(index, start.part_bits), last: lane_last(index, start.part_bits), end: end, stream: Stream::new(start.depth as usize, end) });
            index += 1;
        }
        let at = self.larges.len();
        self.larges.push(Large { start: start, roots: Vec::new(), parts: parts, open: count as usize, refetching: false, slots: 0, bytes: 0, done: false });
        self.large_of.insert(start.account, at);
        let mut part: usize = 0;
        while part < count as usize {
            self.work_part.push((at, part));
            part += 1;
        }
        at
    }

    fn want_code(&mut self, hash: &[u8; 32]) {
        if self.codes.get(hash).is_none() {
            self.codes.insert(*hash, CODE_WANTED);
            self.codes_wanted.push(*hash);
            self.codes_open += 1;
        }
    }

    fn usable(&self) -> Option<usize> {
        let mut index = self.marks.len();
        while index > 0 {
            index -= 1;
            if self.marks[index].root.is_some() && !self.marks[index].dead {
                return Some(index);
            }
        }
        None
    }

    fn serves(&self, peer: usize, mark: usize, now: u64) -> bool {
        let peer = &self.peers[peer];
        let number = self.marks[mark].number;
        if peer.snap == 0 || number < peer.floor {
            return false;
        }
        !(number >= peer.ahead && now < peer.ahead_until)
    }

    fn requeue(&mut self, task: Task) {
        match task {
            Task::Survey { .. } => self.surveying = false,
            Task::Accounts { shard, serial, .. } => {
                if self.shards[shard].state == ShardState::Asked && self.shards[shard].serial == serial {
                    self.shards[shard].state = ShardState::Idle;
                    self.work_shard.push(shard);
                }
            }
            Task::Storage { shard, serial, first, keys, .. } => {
                let mut again = false;
                match &mut self.shards[shard].held {
                    Some(held) => {
                        if held.serial == serial {
                            let mut index = first;
                            while index < first + keys.len() {
                                if held.wants[index].state == WantState::Asked {
                                    held.wants[index].state = WantState::Todo;
                                    again = true;
                                }
                                index += 1;
                            }
                        }
                    }
                    None => {}
                }
                if again {
                    self.work_storage.push(shard);
                }
            }
            Task::Tail { shard, serial, want, slots, .. } => {
                let mut todo = false;
                let mut tail = false;
                match &mut self.shards[shard].held {
                    Some(held) => {
                        if held.serial == serial && held.wants[want].state == WantState::Tailing {
                            if slots.len() == 0 {
                                held.wants[want].state = WantState::Todo;
                                todo = true;
                            } else {
                                held.wants[want].slots = slots;
                                held.wants[want].state = WantState::Open;
                                tail = true;
                            }
                        }
                    }
                    None => {}
                }
                if todo {
                    self.work_storage.push(shard);
                }
                if tail {
                    self.work_tail.push((shard, want));
                }
            }
            Task::Part { large, part, .. } => {
                if self.larges[large].parts[part].state == PartState::Asked {
                    self.larges[large].parts[part].state = PartState::Idle;
                    self.work_part.push((large, part));
                }
            }
            Task::Refetch { large, .. } => self.larges[large].refetching = false,
            Task::Codes { hashes } => {
                let mut index: usize = 0;
                while index < hashes.len() {
                    self.codes_wanted.push(hashes[index]);
                    index += 1;
                }
            }
            Task::Headers { mark, .. } => self.marks[mark].asked = false,
            Task::Lists { first, wanted } => {
                let mut index = first;
                while index < first + wanted.len() {
                    if self.links[index].state == LINK_ASKED {
                        self.links[index].state = LINK_WANTED;
                    }
                    index += 1;
                }
            }
        }
    }

    fn drop_peer(&mut self, id: u64, cause: u8, why: Option<Error>) {
        let lied = cause == DROP_LIED;
        if self.peer_index(id).is_none() {
            return;
        }
        self.drops.push(Dropped { peer: id, lied: lied, why: why, cause: cause });
        self.peer_gone(id);
    }

    pub fn reply(&mut self, peer: u64, snap: bool, code: u64, data: Vec<u8>, now: u64) -> Option<Job> {
        let id = match wire::request_id_of(data.as_slice()) {
            Ok(id) => id,
            Err(_) => return None,
        };
        let mut found: Option<usize> = None;
        let mut index: usize = 0;
        while index < self.flights.len() {
            if self.flights[index].id == id && self.flights[index].peer == peer {
                found = Some(index);
                break;
            }
            index += 1;
        }
        let flight = match found {
            Some(index) => self.flights.swap_remove(index),
            None => return None,
        };
        match self.peer_index(peer) {
            Some(index) => {
                if self.peers[index].inflight > 0 {
                    self.peers[index].inflight -= 1;
                }
            }
            None => {}
        }
        if flight.snap != snap || flight.code != code {
            self.drop_peer(peer, DROP_LIED, Some(Error::TrailingField));
            self.requeue(flight.task);
            return None;
        }
        self.stats.answers += 1;
        self.stats.bytes_in += data.len() as u64;
        let _ = now;
        Some(Job { peer: peer, sent_at: flight.sent_at, asked: flight.asked, data: data, task: flight.task })
    }

    fn ends_early(&self, task: &Task, leaves: &Leaves) -> bool {
        let last = match task {
            Task::Accounts { shard, .. } => self.shards[*shard].last,
            Task::Part { large, part, .. } => self.larges[*large].parts[*part].last,
            _ => return true,
        };
        leaves.len() == 0 || leaves.keys[leaves.len() - 1] < last
    }

    fn learn(&mut self, done: &Done, now: u64, full: bool) {
        let index = match self.peer_index(done.peer) {
            Some(index) => index,
            None => return,
        };
        let least = self.config.least_bytes;
        let most = self.config.most_bytes;
        let peer = &mut self.peers[index];
        peer.strikes = 0;
        peer.empties = 0;
        if done.asked == 0 {
            return;
        }
        let elapsed = if now > done.sent_at { now - done.sent_at } else { 1 };
        let rate = done.bytes * 1000 / elapsed;
        peer.rate = if peer.answers == 0 { rate } else { (peer.rate * 3 + rate) / 4 };
        peer.answers += 1;
        if full && done.bytes * 2 < done.asked {
            let wanted = done.bytes * 2;
            peer.bytes = if wanted < least { least } else { wanted };
        } else if elapsed * 2 > self.config.timeout_ms {
            peer.bytes = if peer.bytes / 2 < least { least } else { peer.bytes / 2 };
        } else if done.bytes * 5 >= done.asked * 4 && elapsed * 4 < self.config.timeout_ms {
            peer.bytes = if peer.bytes * 2 > most { most } else { peer.bytes * 2 };
        }
    }

    fn too_slow(&self, id: u64) -> bool {
        let index = match self.peer_index(id) {
            Some(index) => index,
            None => return false,
        };
        if self.peers[index].answers < 4 {
            return false;
        }
        let mut rates: Vec<u64> = Vec::new();
        let mut at: usize = 0;
        while at < self.peers.len() {
            if self.peers[at].answers >= 4 && self.peers[at].snap != 0 {
                rates.push(self.peers[at].rate);
            }
            at += 1;
        }
        if rates.len() < 4 {
            return false;
        }
        rates.sort();
        let median = rates[rates.len() / 2];
        self.peers[index].rate * self.config.slow_factor < median
    }

    pub fn done(&mut self, done: Done, now: u64) {
        match done.verdict {
            Verdict::Lie(error) => {
                self.stats.lies += 1;
                self.drop_peer(done.peer, DROP_LIED, Some(error));
                self.requeue(done.task);
                return;
            }
            Verdict::Empty => {
                self.stats.empties += 1;
                self.empty(done.peer, &done.task, now);
                self.requeue(done.task);
                return;
            }
            Verdict::Good => {}
        }
        let peer = done.peer;
        let bytes = done.bytes;
        let mut full = false;
        match &done.out {
            Out::Accounts { leaves, outcome, .. } => full = outcome.more && self.ends_early(&done.task, leaves),
            Out::Part { slots, outcome, .. } => full = outcome.more && self.ends_early(&done.task, slots),
            Out::Tail { complete, .. } => full = complete.is_none(),
            Out::Storage { open, .. } => full = open.is_some(),
            _ => {}
        }
        self.learn(&done, now, full);
        match (done.task, done.out) {
            (Task::Survey { pivot, .. }, Out::Accounts { leaves, accounts, cells, outcome, depth, estimate }) => {
                self.surveyed(pivot, leaves, accounts, cells, outcome, depth, estimate, bytes)
            }
            (Task::Accounts { shard, serial, pivot, .. }, Out::Accounts { leaves, accounts, cells, outcome, .. }) => {
                if self.shards[shard].state == ShardState::Asked && self.shards[shard].serial == serial {
                    self.accounts(shard, pivot, leaves, accounts, cells, outcome);
                }
            }
            (Task::Storage { shard, serial, first, keys, .. }, Out::Storage { done, open }) => self.storage(shard, serial, first, keys.len(), done, open, bytes),
            (Task::Tail { shard, serial, want, .. }, Out::Tail { slots, added, complete, next }) => self.tail(shard, serial, want, slots, added, complete, next),
            (Task::Part { large, part, pivot, .. }, Out::Part { slots, cells, outcome }) => self.part(large, part, pivot, slots, cells, outcome),
            (Task::Refetch { large, pivot, .. }, Out::Refetch { root }) => {
                self.stats.refetches += 1;
                self.larges[large].refetching = false;
                let root = match root {
                    Some(root) => root,
                    None => GONE,
                };
                self.larges[large].roots.push((pivot, root));
            }
            (Task::Codes { hashes }, Out::Codes { codes }) => self.coded(hashes, codes),
            (Task::Headers { mark, .. }, Out::Headers { headers }) => self.headers(mark, headers),
            (Task::Lists { first, wanted }, Out::Lists { lists }) => self.lists(first, wanted.len(), lists),
            _ => {}
        }
        if self.too_slow(peer) && self.peers.len() > self.config.keep_peers {
            self.stats.slow_drops += 1;
            self.drop_peer(peer, DROP_SLOW, None);
        }
    }

    fn empty(&mut self, peer: u64, task: &Task, now: u64) {
        let index = match self.peer_index(peer) {
            Some(index) => index,
            None => return,
        };
        self.peers[index].empties += 1;
        if self.peers[index].empties >= self.config.empties {
            if self.peers.len() > self.config.keep_peers {
                self.drop_peer(peer, DROP_EMPTY, None);
                return;
            }
            self.peers[index].empties = 0;
        }
        let mark = match task {
            Task::Survey { pivot, .. } => Some(*pivot),
            Task::Accounts { pivot, .. } => Some(*pivot),
            Task::Part { pivot, .. } => Some(*pivot),
            Task::Refetch { pivot, .. } => Some(*pivot),
            Task::Storage { shard, serial, .. } => self.held_pivot(*shard, *serial),
            Task::Tail { shard, serial, .. } => self.held_pivot(*shard, *serial),
            Task::Codes { .. } => {
                self.peers[index].code_quiet = now + self.config.timeout_ms;
                None
            }
            _ => None,
        };
        let mark = match mark {
            Some(mark) => mark,
            None => return,
        };
        let number = self.marks[mark].number;
        let newest = match self.usable() {
            Some(newest) => newest,
            None => mark,
        };
        if mark >= newest {
            self.peers[index].ahead = number;
            self.peers[index].ahead_until = now + 2000;
        } else {
            if self.peers[index].floor <= number {
                self.peers[index].floor = number + 1;
            }
            self.marks[mark].refused += 1;
            let mut servers: u32 = 0;
            let mut at: usize = 0;
            while at < self.peers.len() {
                if self.peers[at].snap != 0 {
                    servers += 1;
                }
                at += 1;
            }
            if self.marks[mark].refused >= servers {
                self.marks[mark].dead = true;
            }
        }
    }

    fn held_pivot(&self, shard: usize, serial: u64) -> Option<usize> {
        match &self.shards[shard].held {
            Some(held) => {
                if held.serial == serial {
                    return Some(held.pivot);
                }
                None
            }
            None => None,
        }
    }

    fn surveyed(&mut self, pivot: usize, leaves: Leaves, accounts: Vec<Account>, cells: Vec<Cell>, outcome: Outcome, depth: usize, estimate: u64, bytes: u64) {
        self.surveying = false;
        if self.plan.is_some() {
            return;
        }
        let mut bits = self.config.shard_bits as usize;
        if bits > 4 * depth {
            bits = 4 * depth;
        }
        let count = leaves.len() as u64;
        let account_bytes = if count == 0 { 0 } else { (bytes as u128 * estimate as u128 / count as u128) as u64 };
        let first = Pivot { number: self.marks[0].number, hash: self.marks[0].hash };
        let plan = Plan { first: first, accounts: estimate, account_bytes: account_bytes, depth: depth as u8, shard_bits: bits as u8 };
        self.lay_out(&plan);
        self.order(LANE_MAIN, 0, Order::Plan(plan));
        self.shards[0].state = ShardState::Asked;
        self.active += 1;
        self.next_shard = 1;
        self.accounts(0, pivot, leaves, accounts, cells, outcome);
    }

    fn accounts(&mut self, shard: usize, pivot: usize, mut leaves: Leaves, mut accounts: Vec<Account>, cells: Vec<Cell>, outcome: Outcome) {
        let step = progress(&leaves, outcome.more, &self.shards[shard].end);
        leaves.truncate(step.kept);
        accounts.truncate(step.kept);
        let mut wants: Vec<Want> = Vec::new();
        let mut open: usize = 0;
        let mut index: usize = 0;
        while index < accounts.len() {
            if accounts[index].has_code() {
                let hash = accounts[index].code_hash;
                self.want_code(&hash);
                self.shards[shard].codes.push(hash);
            }
            if accounts[index].has_storage() {
                let key = leaves.keys[index];
                let mut want = Want { account: index, key: key, root: accounts[index].storage_root, state: WantState::Todo, next: ZERO, slots: Leaves::new(), got: 0, cells: Vec::new(), depth: 0, large: 0 };
                match self.large_of.get(&key) {
                    Some(at) => {
                        let at = *at;
                        want.state = WantState::Large;
                        want.large = self.larges[at].start.id;
                        self.larges[at].roots.push((pivot, want.root));
                    }
                    None => open += 1,
                }
                wants.push(want);
            }
            index += 1;
        }
        self.shards[shard].serial += 1;
        let serial = self.shards[shard].serial;
        let bytes = leaves.bytes.len() + 32 * leaves.len();
        let outcome = Outcome { more: !step.finished, head: outcome.head, tail: outcome.tail };
        self.shards[shard].held = Some(Held { serial: serial, pivot: pivot, leaves: leaves, accounts: accounts, cells: cells, outcome: outcome, wants: wants, open: open, bytes: bytes });
        self.shards[shard].state = ShardState::Holding;
        if open == 0 {
            self.flush(shard);
        } else {
            self.work_storage.push(shard);
        }
    }

    fn flush(&mut self, shard: usize) {
        let held = match self.shards[shard].held.take() {
            Some(held) => held,
            None => return,
        };
        let mut cells: Vec<Cell> = Vec::new();
        let more = held.outcome.more;
        let whole = Outcome { more: more, head: held.outcome.head, tail: held.outcome.tail };
        let step = match self.shards[shard].stream.absorb(&mut self.verifier, &held.leaves, held.cells.as_slice(), &whole, &mut cells) {
            Ok(step) => step,
            Err(error) => {
                self.fault = Some(Fault::Cells(error));
                return;
            }
        };
        let mut storages: Vec<Slots> = Vec::new();
        let mut larges: Vec<(usize, u64)> = Vec::new();
        let mut bytes = held.bytes;
        for want in held.wants.into_iter() {
            if want.state == WantState::Large {
                larges.push((want.account, want.large));
            } else {
                bytes += want.slots.bytes.len() + 32 * want.slots.len();
                self.stats.slots += want.slots.len() as u64;
                storages.push(Slots { account: want.account, slots: want.slots, cells: want.cells, depth: want.depth as u8 });
            }
        }
        self.stats.accounts += held.accounts.len() as u64;
        self.stats.batches += 1;
        let grown = self.batch_bytes + self.batch_bytes / 8;
        self.batch_bytes = if grown < self.config.most_bytes { grown } else { self.config.most_bytes };
        let batch = Batch { shard: shard as u64, pivot: self.marks[held.pivot].number, keys: held.leaves.keys, accounts: held.accounts, storages: storages, larges: larges, cells: cells };
        self.order(shard as u64, bytes, Order::Batch(batch));
        if step.finished {
            let mut owed: Vec<[u8; 32]> = Vec::new();
            let mut codes: Vec<[u8; 32]> = Vec::new();
            core::mem::swap(&mut codes, &mut self.shards[shard].codes);
            let mut index: usize = 0;
            while index < codes.len() {
                match self.codes.get(&codes[index]) {
                    Some(state) => {
                        if *state != CODE_STORED {
                            owed.push(codes[index]);
                        }
                    }
                    None => {}
                }
                index += 1;
            }
            owed.sort();
            owed.dedup();
            let ticket = self.order(shard as u64, 0, Order::Seal { shard: shard as u64, owed: owed });
            self.unacked.insert(ticket, Ack { bytes: 0, seals: Some(shard), ends: None, code: None });
            self.shards[shard].state = ShardState::Sealing;
            self.active -= 1;
        } else {
            self.shards[shard].cursor = step.next;
            self.shards[shard].state = ShardState::Idle;
            self.work_shard.push(shard);
        }
    }

    fn storage(&mut self, shard: usize, serial: u64, first: usize, asked: usize, done: Vec<Stored>, open: Option<Opened>, bytes: u64) {
        let pivot = match self.held_pivot(shard, serial) {
            Some(pivot) => pivot,
            None => return,
        };
        let mut at = first;
        let mut closed: usize = 0;
        {
            let held = match &mut self.shards[shard].held {
                Some(held) => held,
                None => return,
            };
            for stored in done.into_iter() {
                let want = &mut held.wants[at];
                if want.state == WantState::Asked {
                    want.slots = stored.slots;
                    want.cells = stored.cells;
                    want.depth = stored.depth;
                    want.state = WantState::Done;
                    closed += 1;
                }
                at += 1;
            }
        }
        let mut tail: Option<usize> = None;
        match open {
            Some(opened) => {
                let (key, root, asked_state) = match &self.shards[shard].held {
                    Some(held) => (held.wants[at].key, held.wants[at].root, held.wants[at].state == WantState::Asked),
                    None => return,
                };
                if asked_state {
                    match opened.large {
                        Some((cells, outcome, depth)) => {
                            let count = opened.slots.len() as u64;
                            let each = if count == 0 { 0 } else { bytes / count };
                            let part_bits: u8 = if opened.estimate / 256 >= self.config.rules.large_slots { 8 } else { 4 };
                            let start = LargeStart { id: self.larges.len() as u64, shard: shard as u64, account: key, slots: opened.estimate, bytes: opened.estimate.saturating_mul(each), depth: depth as u8, part_bits: part_bits };
                            let large = self.open_large(start);
                            self.stats.larges += 1;
                            self.larges[large].roots.push((pivot, root));
                            self.order(LANE_MAIN, 0, Order::Large(start));
                            match &mut self.shards[shard].held {
                                Some(held) => {
                                    held.wants[at].state = WantState::Large;
                                    held.wants[at].large = start.id;
                                }
                                None => {}
                            }
                            closed += 1;
                            self.larges[large].parts[0].state = PartState::Asked;
                            self.part(large, 0, pivot, opened.slots, cells, outcome);
                        }
                        None => match &mut self.shards[shard].held {
                            Some(held) => {
                                let want = &mut held.wants[at];
                                match crate::stream::successor(&opened.slots.keys[opened.slots.len() - 1]) {
                                    Some(next) => {
                                        want.next = next;
                                        want.got = opened.slots.len();
                                        want.slots = opened.slots;
                                        want.state = WantState::Open;
                                        tail = Some(at);
                                    }
                                    None => want.state = WantState::Todo,
                                }
                            }
                            None => {}
                        },
                    }
                }
                at += 1;
            }
            None => {}
        }
        let mut again = false;
        let mut flush = false;
        match &mut self.shards[shard].held {
            Some(held) => {
                while at < first + asked {
                    if held.wants[at].state == WantState::Asked {
                        held.wants[at].state = WantState::Todo;
                        again = true;
                    }
                    at += 1;
                }
                held.open -= closed;
                flush = held.open == 0;
            }
            None => {}
        }
        match tail {
            Some(want) => self.work_tail.push((shard, want)),
            None => {}
        }
        if again {
            self.work_storage.push(shard);
        }
        if flush {
            self.flush(shard);
        }
    }

    fn tail(&mut self, shard: usize, serial: u64, want: usize, slots: Leaves, added: usize, complete: Option<(Vec<Cell>, usize)>, next: [u8; 32]) {
        let _ = added;
        let mut flush = false;
        let mut more = false;
        match &mut self.shards[shard].held {
            Some(held) => {
                if held.serial != serial || held.wants[want].state != WantState::Tailing {
                    return;
                }
                let target = &mut held.wants[want];
                target.got = slots.len();
                target.slots = slots;
                match complete {
                    Some((cells, depth)) => {
                        target.cells = cells;
                        target.depth = depth;
                        target.state = WantState::Done;
                        held.open -= 1;
                        flush = held.open == 0;
                    }
                    None => {
                        target.next = next;
                        target.state = WantState::Open;
                        more = true;
                    }
                }
            }
            None => return,
        }
        if more {
            self.work_tail.push((shard, want));
        }
        if flush {
            self.flush(shard);
        }
    }

    fn part(&mut self, large: usize, part: usize, pivot: usize, slots: Leaves, cells: Vec<Cell>, outcome: Outcome) {
        if self.larges[large].parts[part].state != PartState::Asked {
            return;
        }
        let mut out: Vec<Cell> = Vec::new();
        let step = match self.larges[large].parts[part].stream.absorb(&mut self.verifier, &slots, cells.as_slice(), &outcome, &mut out) {
            Ok(step) => step,
            Err(error) => {
                self.fault = Some(Fault::Cells(error));
                return;
            }
        };
        let mut kept = slots;
        kept.truncate(step.kept);
        self.close_part(large, part, pivot, kept, out, step.finished, step.next);
    }

    fn close_part(&mut self, large: usize, part: usize, pivot: usize, kept: Leaves, cells: Vec<Cell>, finished: bool, next: [u8; 32]) {
        let bytes = slot_bytes(&kept);
        self.larges[large].slots += kept.len() as u64;
        self.larges[large].bytes += bytes;
        self.stats.slots += kept.len() as u64;
        let id = self.larges[large].start.id;
        let lane = LANE_PARTS + id * 256 + part as u64;
        let number = self.marks[pivot].number;
        self.order(lane, bytes as usize, Order::Part(PartSlots { large: id, part: part as u32, pivot: number, slots: kept, cells: cells, last: finished }));
        if finished {
            self.larges[large].parts[part].state = PartState::Done;
            self.larges[large].open -= 1;
            if self.larges[large].open == 0 {
                let ticket = self.order(LANE_MAIN, 0, Order::LargeDone { id: id, slots: self.larges[large].slots, bytes: self.larges[large].bytes });
                self.unacked.insert(ticket, Ack { bytes: 0, seals: None, ends: Some(large), code: None });
            }
        } else {
            self.larges[large].parts[part].cursor = next;
            self.larges[large].parts[part].state = PartState::Idle;
            self.work_part.push((large, part));
        }
    }

    fn coded(&mut self, hashes: Vec<[u8; 32]>, codes: Vec<(usize, Vec<u8>)>) {
        let mut got: Vec<bool> = Vec::new();
        got.resize(hashes.len(), false);
        for (index, code) in codes.into_iter() {
            got[index] = true;
            let hash = hashes[index];
            let state = match self.codes.get(&hash) {
                Some(state) => *state,
                None => CODE_STORED,
            };
            if state == CODE_WANTED {
                self.codes.insert(hash, CODE_ORDERED);
                self.codes_open -= 1;
                self.stats.codes += 1;
                self.stats.code_bytes += code.len() as u64;
                let bytes = code.len();
                self.order(LANE_CODES, bytes, Order::Code { hash: hash, code: code });
            }
        }
        let mut index: usize = 0;
        while index < hashes.len() {
            if !got[index] {
                self.codes_wanted.push(hashes[index]);
            }
            index += 1;
        }
    }

    fn headers(&mut self, mark: usize, headers: Vec<(Header, Vec<u8>)>) {
        self.marks[mark].asked = false;
        if self.marks[mark].joined && self.marks[mark].root.is_some() {
            return;
        }
        for (header, raw) in headers.into_iter() {
            if self.marks[mark].root.is_none() {
                self.marks[mark].root = Some(header.state_root);
                if mark == 0 && self.plan.is_none() {
                    self.marks[mark].number = header.number;
                }
            }
            self.marks[mark].cursor = header.parent_hash;
            if self.marks[mark].need > 0 {
                self.marks[mark].need -= 1;
            }
            self.marks[mark].held.push((header, raw));
        }
        if self.marks[mark].need != 0 {
            return;
        }
        if mark > 0 && self.marks[mark].cursor != self.marks[mark - 1].hash {
            self.fault = Some(Fault::Fork { number: self.marks[mark - 1].number });
            return;
        }
        let mut held: Vec<(Header, Vec<u8>)> = Vec::new();
        core::mem::swap(&mut held, &mut self.marks[mark].held);
        while let Some((header, raw)) = held.pop() {
            self.stats.headers += 1;
            if mark > 0 {
                match header.list_hash {
                    Some(list_hash) => self.links.push(Link { number: header.number, hash: header.hash, list_hash: list_hash, state: LINK_WANTED }),
                    None => {
                        self.fault = Some(Fault::NoList { number: header.number });
                        return;
                    }
                }
            }
            let bytes = raw.len();
            self.order(LANE_CHAIN, bytes, Order::Header { number: header.number, hash: header.hash, raw: raw });
        }
        self.marks[mark].joined = true;
    }

    fn lists(&mut self, first: usize, asked: usize, lists: Vec<Vec<u8>>) {
        let mut at = first;
        for raw in lists.into_iter() {
            if self.links[at].state == LINK_ASKED {
                self.links[at].state = LINK_STORED;
                self.stats.lists += 1;
                let bytes = raw.len();
                let number = self.links[at].number;
                let hash = self.links[at].hash;
                self.order(LANE_CHAIN, bytes, Order::List { number: number, hash: hash, raw: raw });
            }
            at += 1;
        }
        while at < first + asked {
            if self.links[at].state == LINK_ASKED {
                self.links[at].state = LINK_WANTED;
            }
            at += 1;
        }
    }

    fn launch(&mut self, peer: usize, now: u64, snap: bool, code: u64, reply: u64, asked: u64, payload: Vec<u8>, task: Task) {
        let id = self.next_id;
        let rate = self.peers[peer].rate;
        let mut patience = self.config.timeout_ms;
        if rate > 0 && asked > 0 {
            let expected = asked * 4000 / rate;
            if expected > patience {
                patience = expected;
            }
        }
        self.peers[peer].inflight += 1;
        self.stats.requests += 1;
        self.stats.bytes_out += payload.len() as u64;
        self.flights.push(Flight { id: id, peer: self.peers[peer].id, sent_at: now, deadline: now + patience, asked: asked, snap: snap, code: reply, task: task });
        self.sends.push(Send { peer: self.peers[peer].id, snap: snap, code: code, payload: payload });
    }

    fn fresh_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn ask_headers(&mut self, peer: usize, now: u64) -> bool {
        let mut mark: usize = 0;
        while mark < self.marks.len() {
            let ready = mark == 0 || self.marks[mark - 1].joined;
            if !self.marks[mark].joined && !self.marks[mark].asked && ready {
                break;
            }
            mark += 1;
        }
        if mark == self.marks.len() {
            return false;
        }
        let count = if self.marks[mark].need > wire::MAX_HEADERS_PER_REQUEST { wire::MAX_HEADERS_PER_REQUEST } else { self.marks[mark].need };
        let expect = self.marks[mark].cursor;
        let id = self.fresh_id();
        let mut payload: Vec<u8> = Vec::new();
        wire::encode_get_headers(id, &expect, count, true, &mut payload);
        self.marks[mark].asked = true;
        self.launch(peer, now, false, wire::ETH_GET_BLOCK_HEADERS, wire::ETH_BLOCK_HEADERS, 0, payload, Task::Headers { mark: mark, expect: expect, count: count });
        true
    }

    fn ask_lists(&mut self, peer: usize, now: u64) -> bool {
        let by_snap = self.peers[peer].snap >= wire::SNAP2;
        if !by_snap && self.peers[peer].eth < 71 {
            return false;
        }
        let mut first: usize = 0;
        while first < self.links.len() && self.links[first].state != LINK_WANTED {
            first += 1;
        }
        if first == self.links.len() {
            return false;
        }
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut wanted: Vec<[u8; 32]> = Vec::new();
        let mut at = first;
        while at < self.links.len() && self.links[at].state == LINK_WANTED && hashes.len() < self.config.list_run {
            hashes.push(self.links[at].hash);
            wanted.push(self.links[at].list_hash);
            self.links[at].state = LINK_ASKED;
            at += 1;
        }
        let id = self.fresh_id();
        let mut payload: Vec<u8> = Vec::new();
        let task = Task::Lists { first: first, wanted: wanted };
        if by_snap {
            wire::encode_hash_request(id, hashes.as_slice(), self.config.most_bytes, &mut payload);
            self.launch(peer, now, true, wire::GET_BLOCK_ACCESS_LISTS, wire::BLOCK_ACCESS_LISTS, 0, payload, task);
        } else {
            wire::encode_get_lists(id, hashes.as_slice(), &mut payload);
            self.launch(peer, now, false, wire::ETH_GET_BLOCK_ACCESS_LISTS, wire::ETH_BLOCK_ACCESS_LISTS, 0, payload, task);
        }
        true
    }

    fn ask_survey(&mut self, peer: usize, now: u64) -> bool {
        if self.plan.is_some() || self.surveying {
            return false;
        }
        let pivot = match self.usable() {
            Some(pivot) => pivot,
            None => return false,
        };
        if !self.serves(peer, pivot, now) {
            return false;
        }
        let root = match self.marks[pivot].root {
            Some(root) => root,
            None => return false,
        };
        let id = self.fresh_id();
        let asked = self.peers[peer].bytes;
        let mut payload: Vec<u8> = Vec::new();
        wire::encode_get_account_range(&wire::GetAccountRange { request_id: id, root: root, origin: ZERO, limit: LAST, bytes: asked }, &mut payload);
        self.surveying = true;
        self.launch(peer, now, true, wire::GET_ACCOUNT_RANGE, wire::ACCOUNT_RANGE, asked, payload, Task::Survey { pivot: pivot, root: root });
        true
    }

    fn ask_storage(&mut self, peer: usize, now: u64) -> bool {
        let mut tried: usize = 0;
        let total = self.work_storage.len();
        while tried < total {
            tried += 1;
            let shard = match self.work_storage.pop() {
                Some(shard) => shard,
                None => return false,
            };
            let (pivot, serial) = match &self.shards[shard].held {
                Some(held) => (held.pivot, held.serial),
                None => continue,
            };
            if !self.serves(peer, pivot, now) {
                self.work_storage.insert(0, shard);
                continue;
            }
            let root = match self.marks[pivot].root {
                Some(root) => root,
                None => continue,
            };
            let run = self.config.storage_run;
            let mut keys: Vec<[u8; 32]> = Vec::new();
            let mut roots: Vec<[u8; 32]> = Vec::new();
            let mut first: usize = 0;
            let mut left = false;
            match &mut self.shards[shard].held {
                Some(held) => {
                    let mut at: usize = 0;
                    while at < held.wants.len() && held.wants[at].state != WantState::Todo {
                        at += 1;
                    }
                    first = at;
                    while at < held.wants.len() && held.wants[at].state == WantState::Todo && keys.len() < run {
                        keys.push(held.wants[at].key);
                        roots.push(held.wants[at].root);
                        held.wants[at].state = WantState::Asked;
                        at += 1;
                    }
                    while at < held.wants.len() {
                        if held.wants[at].state == WantState::Todo {
                            left = true;
                        }
                        at += 1;
                    }
                }
                None => {}
            }
            if left {
                self.work_storage.push(shard);
            }
            if keys.len() == 0 {
                continue;
            }
            let id = self.fresh_id();
            let asked = self.peers[peer].bytes;
            let mut payload: Vec<u8> = Vec::new();
            wire::encode_get_storage_ranges(&wire::GetStorageRanges { request_id: id, root: root, accounts: keys.as_slice(), origin: None, limit: None, bytes: asked }, &mut payload);
            self.launch(peer, now, true, wire::GET_STORAGE_RANGES, wire::STORAGE_RANGES, asked, payload, Task::Storage { shard: shard, serial: serial, first: first, keys: keys, roots: roots, large_slots: self.large_slots });
            return true;
        }
        false
    }

    fn ask_tail(&mut self, peer: usize, now: u64) -> bool {
        let mut tried: usize = 0;
        let total = self.work_tail.len();
        while tried < total {
            tried += 1;
            let (shard, want) = match self.work_tail.pop() {
                Some(work) => work,
                None => return false,
            };
            let (pivot, serial) = match &self.shards[shard].held {
                Some(held) => (held.pivot, held.serial),
                None => continue,
            };
            if !self.serves(peer, pivot, now) {
                self.work_tail.insert(0, (shard, want));
                continue;
            }
            let state_root = match self.marks[pivot].root {
                Some(root) => root,
                None => continue,
            };
            let mut slots = Leaves::new();
            let (key, root, origin) = match &mut self.shards[shard].held {
                Some(held) => {
                    if want >= held.wants.len() || held.wants[want].state != WantState::Open {
                        continue;
                    }
                    core::mem::swap(&mut slots, &mut held.wants[want].slots);
                    held.wants[want].state = WantState::Tailing;
                    (held.wants[want].key, held.wants[want].root, held.wants[want].next)
                }
                None => continue,
            };
            let id = self.fresh_id();
            let asked = self.peers[peer].bytes;
            let keys = [key];
            let mut payload: Vec<u8> = Vec::new();
            wire::encode_get_storage_ranges(&wire::GetStorageRanges { request_id: id, root: state_root, accounts: &keys, origin: Some(origin), limit: Some(LAST), bytes: asked }, &mut payload);
            self.launch(peer, now, true, wire::GET_STORAGE_RANGES, wire::STORAGE_RANGES, asked, payload, Task::Tail { shard: shard, serial: serial, want: want, root: root, origin: origin, slots: slots });
            return true;
        }
        false
    }

    fn ask_part(&mut self, peer: usize, now: u64) -> bool {
        let pivot = match self.usable() {
            Some(pivot) => pivot,
            None => return false,
        };
        if !self.serves(peer, pivot, now) {
            return false;
        }
        let state_root = match self.marks[pivot].root {
            Some(root) => root,
            None => return false,
        };
        let mut tried: usize = 0;
        let total = self.work_part.len();
        while tried < total {
            tried += 1;
            let (large, part) = match self.work_part.pop() {
                Some(work) => work,
                None => return false,
            };
            if self.larges[large].parts[part].state != PartState::Idle {
                continue;
            }
            let mut root: Option<[u8; 32]> = None;
            let mut index: usize = 0;
            while index < self.larges[large].roots.len() {
                if self.larges[large].roots[index].0 == pivot {
                    root = Some(self.larges[large].roots[index].1);
                }
                index += 1;
            }
            let root = match root {
                Some(root) => root,
                None => {
                    self.work_part.insert(0, (large, part));
                    if self.larges[large].refetching {
                        continue;
                    }
                    let key = self.larges[large].start.account;
                    let id = self.fresh_id();
                    let mut payload: Vec<u8> = Vec::new();
                    wire::encode_get_account_range(&wire::GetAccountRange { request_id: id, root: state_root, origin: key, limit: key, bytes: REFETCH_BYTES }, &mut payload);
                    self.larges[large].refetching = true;
                    self.launch(peer, now, true, wire::GET_ACCOUNT_RANGE, wire::ACCOUNT_RANGE, 0, payload, Task::Refetch { large: large, pivot: pivot, root: state_root, key: key });
                    return true;
                }
            };
            if root == GONE || root == EMPTY_ROOT {
                let mut cells: Vec<Cell> = Vec::new();
                match self.larges[large].parts[part].stream.close(&mut self.verifier, &mut cells) {
                    Ok(()) => {}
                    Err(error) => {
                        self.fault = Some(Fault::Cells(error));
                        return false;
                    }
                }
                self.close_part(large, part, pivot, Leaves::new(), cells, true, ZERO);
                continue;
            }
            let origin = self.larges[large].parts[part].cursor;
            let limit = self.larges[large].parts[part].last;
            let depth = self.larges[large].start.depth as usize;
            let key = self.larges[large].start.account;
            let id = self.fresh_id();
            let asked = self.peers[peer].bytes;
            let keys = [key];
            let mut payload: Vec<u8> = Vec::new();
            wire::encode_get_storage_ranges(&wire::GetStorageRanges { request_id: id, root: state_root, accounts: &keys, origin: Some(origin), limit: Some(limit), bytes: asked }, &mut payload);
            self.larges[large].parts[part].state = PartState::Asked;
            self.launch(peer, now, true, wire::GET_STORAGE_RANGES, wire::STORAGE_RANGES, asked, payload, Task::Part { large: large, part: part, pivot: pivot, root: root, origin: origin, depth: depth });
            return true;
        }
        false
    }

    fn ask_codes(&mut self, peer: usize, now: u64, eager: bool) -> bool {
        if self.peers[peer].snap == 0 || now < self.peers[peer].code_quiet || self.codes_wanted.len() == 0 {
            return false;
        }
        if !eager && self.codes_wanted.len() < self.config.code_run {
            return false;
        }
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        while hashes.len() < self.config.code_run && hashes.len() < wire::MAX_CODES_PER_REQUEST {
            match self.codes_wanted.pop() {
                Some(hash) => hashes.push(hash),
                None => break,
            }
        }
        let id = self.fresh_id();
        let asked = self.peers[peer].bytes;
        let mut payload: Vec<u8> = Vec::new();
        wire::encode_hash_request(id, hashes.as_slice(), asked, &mut payload);
        self.launch(peer, now, true, wire::GET_BYTE_CODES, wire::BYTE_CODES, 0, payload, Task::Codes { hashes: hashes });
        true
    }

    fn ask_shard(&mut self, peer: usize, now: u64) -> bool {
        let plan = match self.plan {
            Some(plan) => plan,
            None => return false,
        };
        let pivot = match self.usable() {
            Some(pivot) => pivot,
            None => return false,
        };
        if !self.serves(peer, pivot, now) {
            return false;
        }
        let root = match self.marks[pivot].root {
            Some(root) => root,
            None => return false,
        };
        while self.active < self.config.active_shards && self.next_shard < self.shards.len() {
            let shard = self.next_shard;
            self.next_shard += 1;
            if self.shards[shard].state == ShardState::Waiting {
                self.shards[shard].state = ShardState::Idle;
                self.active += 1;
                self.work_shard.push(shard);
            }
        }
        loop {
            let shard = match self.work_shard.pop() {
                Some(shard) => shard,
                None => return false,
            };
            if self.shards[shard].state != ShardState::Idle {
                continue;
            }
            self.shards[shard].serial += 1;
            let serial = self.shards[shard].serial;
            let origin = self.shards[shard].cursor;
            let limit = self.shards[shard].last;
            let id = self.fresh_id();
            let asked = if self.peers[peer].bytes < self.batch_bytes { self.peers[peer].bytes } else { self.batch_bytes };
            let mut payload: Vec<u8> = Vec::new();
            wire::encode_get_account_range(&wire::GetAccountRange { request_id: id, root: root, origin: origin, limit: limit, bytes: asked }, &mut payload);
            self.shards[shard].state = ShardState::Asked;
            self.launch(peer, now, true, wire::GET_ACCOUNT_RANGE, wire::ACCOUNT_RANGE, asked, payload, Task::Accounts { shard: shard, serial: serial, pivot: pivot, root: root, origin: origin, depth: plan.depth as usize });
            return true;
        }
    }

    fn expire(&mut self, now: u64) {
        let mut index: usize = 0;
        while index < self.flights.len() {
            if self.flights[index].deadline > now {
                index += 1;
                continue;
            }
            let flight = self.flights.swap_remove(index);
            self.stats.timeouts += 1;
            let mut gone = false;
            match self.peer_index(flight.peer) {
                Some(peer) => {
                    if self.peers[peer].inflight > 0 {
                        self.peers[peer].inflight -= 1;
                    }
                    self.peers[peer].strikes += 1;
                    let least = self.config.least_bytes;
                    self.peers[peer].bytes = if self.peers[peer].bytes / 2 < least { least } else { self.peers[peer].bytes / 2 };
                    gone = self.peers[peer].strikes >= self.config.strikes;
                    if gone && self.peers.len() <= self.config.keep_peers {
                        gone = false;
                        self.peers[peer].strikes = 0;
                    }
                }
                None => {}
            }
            self.requeue(flight.task);
            if gone {
                self.stats.slow_drops += 1;
                self.drop_peer(flight.peer, DROP_LATE, None);
                index = 0;
            }
        }
    }

    fn lighten(&mut self, shard: usize) {
        let held = match &self.shards[shard].held {
            Some(held) => held,
            None => return,
        };
        let mut got: usize = 0;
        let mut index: usize = 0;
        while index < held.wants.len() {
            let want = &held.wants[index];
            if (want.state == WantState::Open || want.state == WantState::Tailing) && want.got > got {
                got = want.got;
            }
            index += 1;
        }
        let half = got as u64 / 2;
        if half >= LEAST_LARGE && half < self.large_slots {
            self.large_slots = half;
            return;
        }
        let most = if (held.bytes as u64) < self.batch_bytes { held.bytes as u64 } else { self.batch_bytes };
        self.batch_bytes = if most / 2 < self.config.least_bytes { self.config.least_bytes } else { most / 2 };
    }

    fn stale(&mut self) {
        let newest = match self.usable() {
            Some(newest) => self.marks[newest].number,
            None => return,
        };
        let mut shard: usize = 0;
        while shard < self.shards.len() {
            let mut stale = false;
            match &self.shards[shard].held {
                Some(held) => {
                    let mark = &self.marks[held.pivot];
                    stale = mark.dead || mark.number + self.config.stale_blocks < newest;
                }
                None => {}
            }
            if stale {
                self.lighten(shard);
                self.shards[shard].held = None;
                self.shards[shard].state = ShardState::Idle;
                self.work_shard.push(shard);
                self.stats.stale_batches += 1;
            }
            shard += 1;
        }
    }

    pub fn poll(&mut self, now: u64) {
        let elapsed = if self.last_poll == 0 || now < self.last_poll { 0 } else { now - self.last_poll };
        self.last_poll = now;
        if self.fault.is_some() {
            return;
        }
        self.expire(now);
        self.stale();
        let held_back = self.unacked_bytes > self.config.pending_bytes;
        let mut order: Vec<usize> = Vec::new();
        let mut index: usize = 0;
        while index < self.peers.len() {
            order.push(index);
            index += 1;
        }
        let peers = &self.peers;
        order.sort_by(|left, right| peers[*right].rate.cmp(&peers[*left].rate));
        let mut free: usize = 0;
        let mut issued: usize = 0;
        let mut round: usize = 0;
        while round < self.config.inflight {
            index = 0;
            while index < order.len() {
                let peer = order[index];
                index += 1;
                if peer >= self.peers.len() || self.peers[peer].inflight > round {
                    continue;
                }
                let sent = self.ask_headers(peer, now)
                    || self.ask_survey(peer, now)
                    || self.ask_storage(peer, now)
                    || self.ask_tail(peer, now)
                    || self.ask_codes(peer, now, false)
                    || (!held_back && self.ask_part(peer, now))
                    || (!held_back && self.ask_shard(peer, now))
                    || self.ask_codes(peer, now, true)
                    || self.ask_lists(peer, now);
                if sent {
                    issued += 1;
                } else {
                    free += 1;
                }
            }
            round += 1;
        }
        let _ = issued;
        if self.finished() {
            return;
        }
        if self.peers.len() == 0 {
            self.stats.wait_no_peers_ms += elapsed;
        } else if held_back {
            self.stats.wait_store_ms += elapsed;
        } else if free == 0 {
            self.stats.wait_peers_ms += elapsed;
        } else if self.flights.len() == 0 {
            self.stats.wait_work_ms += elapsed;
        }
    }
}
