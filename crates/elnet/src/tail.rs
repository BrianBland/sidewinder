use ethwire::message as wire;
use rlp::Rlp;

pub const HEADERS_PER_REQUEST: u64 = 1024;
pub const BODIES_PER_REQUEST: usize = 128;
pub const RECEIPTS_PER_REQUEST: usize = 128;
pub const HELD_BYTES: usize = 67_108_864;

const OMMERS: usize = 1;
const TRANSACTIONS: usize = 4;
const RECEIPTS: usize = 5;
const WITHDRAWALS: usize = 16;
const STRIKES: u32 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Malformed,
    Header,
    Number,
    Body,
    Receipts,
    Fork,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Roots {
    pub ommers: [u8; 32],
    pub transactions: [u8; 32],
    pub receipts: [u8; 32],
    pub withdrawals: Option<[u8; 32]>,
}

pub struct Block {
    pub number: u64,
    pub hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub receipts: Vec<u8>,
}

pub struct Ask {
    pub peer: u64,
    pub code: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Dropped {
    pub peer: u64,
    pub lied: bool,
    pub fault: Option<Fault>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stats {
    pub headers: u64,
    pub bodies: u64,
    pub receipts: u64,
    pub bytes: u64,
    pub requests: u64,
    pub timeouts: u64,
    pub lies: u64,
    pub short: u64,
    pub pieces: u64,
}

struct Slot {
    hash: [u8; 32],
    roots: Roots,
    header: Vec<u8>,
    body: Option<Vec<u8>>,
    receipts: Option<Vec<u8>>,
    body_asked: bool,
    receipts_asked: bool,
    partial: Vec<u8>,
    partial_count: u64,
    given: bool,
}

struct Span {
    cursor: [u8; 32],
    next: u64,
    floor: u64,
    link: Option<[u8; 32]>,
    asked: bool,
}

enum Kind {
    Headers([u8; 32]),
    Bodies(Vec<u64>),
    Receipts(Vec<u64>, u64),
}

struct Flight {
    id: u64,
    sent: u64,
    kind: Kind,
    let_go: bool,
}

struct Peer {
    id: u64,
    eth: u64,
    flight: Option<Flight>,
    strikes: u32,
}

pub struct Tail {
    count: u64,
    timeout_ms: u64,
    patience_ms: u64,
    bodies_at_once: usize,
    receipts_at_once: usize,
    next_id: u64,
    base: u64,
    top: Option<(u64, [u8; 32])>,
    wanted: Option<(u64, [u8; 32])>,
    span: Option<Span>,
    slots: Vec<Option<Slot>>,
    complete: u64,
    held: usize,
    most_held: usize,
    ready: Vec<u64>,
    peers: Vec<Peer>,
    asks: Vec<Ask>,
    drops: Vec<Dropped>,
    fault: Option<Fault>,
    stats: Stats,
}

fn field_hash<'a>(item: &Rlp<'a>) -> Result<[u8; 32], Fault> {
    match item.as_hash() {
        Ok(hash) => Ok(hash),
        Err(_) => Err(Fault::Malformed),
    }
}

pub fn roots_of(raw: &[u8]) -> Result<Roots, Fault> {
    let outer = match rlp::decode_exact(raw) {
        Ok(item) => item,
        Err(_) => return Err(Fault::Malformed),
    };
    let mut fields = match outer.items() {
        Ok(fields) => fields,
        Err(_) => return Err(Fault::Malformed),
    };
    let mut roots = Roots { ommers: [0u8; 32], transactions: [0u8; 32], receipts: [0u8; 32], withdrawals: None };
    let mut index: usize = 0;
    loop {
        let field = match fields.next() {
            None => break,
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(field)) => field,
        };
        if index == OMMERS {
            roots.ommers = field_hash(&field)?;
        } else if index == TRANSACTIONS {
            roots.transactions = field_hash(&field)?;
        } else if index == RECEIPTS {
            roots.receipts = field_hash(&field)?;
        } else if index == WITHDRAWALS {
            roots.withdrawals = Some(field_hash(&field)?);
        }
        index += 1;
    }
    if index <= RECEIPTS {
        return Err(Fault::Malformed);
    }
    Ok(roots)
}

pub fn check_body<'a>(roots: &Roots, body: &Rlp<'a>) -> Result<(), Fault> {
    let decoded = match wire::decode_block_body(body) {
        Ok(decoded) => decoded,
        Err(_) => return Err(Fault::Malformed),
    };
    if keccak::keccak256(decoded.ommers.raw()) != roots.ommers {
        return Err(Fault::Body);
    }
    let mut envelopes: Vec<&[u8]> = Vec::new();
    let mut cursor = decoded.transactions;
    loop {
        match cursor.next() {
            None => break,
            Some(Err(_)) => return Err(Fault::Malformed),
            Some(Ok(envelope)) => envelopes.push(envelope),
        }
    }
    if types::ordered_trie_root(envelopes.as_slice()) != roots.transactions {
        return Err(Fault::Body);
    }
    match (decoded.withdrawals, roots.withdrawals) {
        (None, None) => Ok(()),
        (Some(list), Some(root)) => {
            let mut items: Vec<&[u8]> = Vec::new();
            let mut cursor = match list.items() {
                Ok(cursor) => cursor,
                Err(_) => return Err(Fault::Malformed),
            };
            loop {
                match cursor.next() {
                    None => break,
                    Some(Err(_)) => return Err(Fault::Malformed),
                    Some(Ok(item)) => {
                        if !item.is_list() {
                            return Err(Fault::Malformed);
                        }
                        items.push(item.raw());
                    }
                }
            }
            if types::ordered_trie_root(items.as_slice()) != root {
                return Err(Fault::Body);
            }
            Ok(())
        }
        _ => Err(Fault::Body),
    }
}

pub fn check_receipts<'a>(roots: &Roots, block: &Rlp<'a>, version: u64) -> Result<Vec<u8>, Fault> {
    match crate::chain::encode_receipts(block, version) {
        Ok(encodings) => {
            if encodings.root != roots.receipts {
                return Err(Fault::Receipts);
            }
            Ok(encodings.compact)
        }
        Err(_) => Err(Fault::Malformed),
    }
}

impl Tail {
    pub fn new(count: u64, first_id: u64, timeout_ms: u64) -> Tail {
        Tail {
            count: if count == 0 { 1 } else { count },
            timeout_ms: timeout_ms,
            patience_ms: timeout_ms,
            bodies_at_once: BODIES_PER_REQUEST,
            receipts_at_once: RECEIPTS_PER_REQUEST,
            next_id: first_id,
            base: 0,
            top: None,
            wanted: None,
            span: None,
            slots: Vec::new(),
            complete: 0,
            held: 0,
            most_held: HELD_BYTES,
            ready: Vec::new(),
            peers: Vec::new(),
            asks: Vec::new(),
            drops: Vec::new(),
            fault: None,
            stats: Stats { headers: 0, bodies: 0, receipts: 0, bytes: 0, requests: 0, timeouts: 0, lies: 0, short: 0, pieces: 0 },
        }
    }

    pub fn set_batches(&mut self, bodies: usize, receipts: usize) {
        self.bodies_at_once = if bodies == 0 { 1 } else if bodies > BODIES_PER_REQUEST { BODIES_PER_REQUEST } else { bodies };
        self.receipts_at_once = if receipts == 0 { 1 } else if receipts > RECEIPTS_PER_REQUEST { RECEIPTS_PER_REQUEST } else { receipts };
    }

    pub fn set_patience(&mut self, ms: u64) {
        self.patience_ms = ms;
    }

    pub fn adopt(&mut self, base: u64, top: u64, hash: [u8; 32]) -> bool {
        if self.top.is_some() || self.wanted.is_some() || top < base {
            return false;
        }
        self.base = base;
        self.top = Some((top, hash));
        self.slots = Vec::new();
        let mut number = base;
        while number <= top {
            self.slots.push(None);
            number += 1;
        }
        self.complete = top - base + 1;
        true
    }

    pub fn set_held(&mut self, bytes: usize) {
        self.most_held = bytes;
    }

    pub fn held(&self) -> usize {
        self.held
    }

    pub fn anchor(&mut self, number: u64, hash: [u8; 32]) {
        match self.wanted {
            Some((known, _)) => {
                if number <= known {
                    return;
                }
            }
            None => {}
        }
        match self.top {
            Some((known, _)) => {
                if number <= known {
                    return;
                }
            }
            None => {}
        }
        self.wanted = Some((number, hash));
    }

    pub fn owns(&self, id: u64) -> bool {
        let mut index: usize = 0;
        while index < self.peers.len() {
            match &self.peers[index].flight {
                Some(flight) => {
                    if flight.id == id {
                        return true;
                    }
                }
                None => {}
            }
            index += 1;
        }
        false
    }

    pub fn range(&self) -> Option<(u64, u64)> {
        match self.top {
            Some((top, _)) => Some((self.base, top)),
            None => None,
        }
    }

    pub fn done(&self) -> bool {
        match self.top {
            Some((top, _)) => self.span.is_none() && self.wanted.is_none() && self.complete == top - self.base + 1,
            None => false,
        }
    }

    pub fn fault(&self) -> Option<Fault> {
        self.fault
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    pub fn take_asks(&mut self) -> Vec<Ask> {
        core::mem::replace(&mut self.asks, Vec::new())
    }

    pub fn take_drops(&mut self) -> Vec<Dropped> {
        core::mem::replace(&mut self.drops, Vec::new())
    }

    pub fn take_blocks(&mut self) -> Vec<Block> {
        let mut blocks: Vec<Block> = Vec::new();
        let ready = core::mem::replace(&mut self.ready, Vec::new());
        let mut index: usize = 0;
        while index < ready.len() {
            let number = ready[index];
            index += 1;
            let slot = match self.slots[(number - self.base) as usize].as_mut() {
                Some(slot) => slot,
                None => continue,
            };
            let body = match slot.body.take() {
                Some(body) => body,
                None => continue,
            };
            let receipts = match slot.receipts.take() {
                Some(receipts) => receipts,
                None => continue,
            };
            let freed = body.len() + receipts.len();
            self.held = if self.held > freed { self.held - freed } else { 0 };
            blocks.push(Block { number: number, hash: slot.hash, header: core::mem::replace(&mut slot.header, Vec::new()), body: body, receipts: receipts });
        }
        blocks
    }

    pub fn peer_ready(&mut self, id: u64, eth: u64) {
        if self.peer_index(id).is_none() {
            self.peers.push(Peer { id: id, eth: eth, flight: None, strikes: 0 });
        }
    }

    pub fn peer_gone(&mut self, id: u64) {
        match self.peer_index(id) {
            Some(index) => {
                self.release(index);
                self.peers.swap_remove(index);
            }
            None => {}
        }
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

    fn slot_mut(&mut self, number: u64) -> Option<&mut Slot> {
        if number < self.base {
            return None;
        }
        let index = (number - self.base) as usize;
        if index >= self.slots.len() {
            return None;
        }
        self.slots[index].as_mut()
    }

    fn release(&mut self, peer: usize) {
        match self.peers[peer].flight.take() {
            Some(flight) => {
                if !flight.let_go {
                    self.open_again(&flight.kind);
                }
            }
            None => {}
        }
    }

    fn let_go(&mut self, peer: usize) {
        let mut flight = match self.peers[peer].flight.take() {
            Some(flight) => flight,
            None => return,
        };
        if !flight.let_go {
            self.open_again(&flight.kind);
            flight.let_go = true;
        }
        self.peers[peer].flight = Some(flight);
    }

    fn open_again(&mut self, kind: &Kind) {
        match kind {
            Kind::Headers(cursor) => match self.span.as_mut() {
                Some(span) => {
                    if span.cursor == *cursor {
                        span.asked = false;
                    }
                }
                None => {}
            },
            Kind::Bodies(numbers) => {
                let mut index: usize = 0;
                while index < numbers.len() {
                    match self.slot_mut(numbers[index]) {
                        Some(slot) => slot.body_asked = false,
                        None => {}
                    }
                    index += 1;
                }
            }
            Kind::Receipts(numbers, _) => {
                let mut index: usize = 0;
                while index < numbers.len() {
                    match self.slot_mut(numbers[index]) {
                        Some(slot) => slot.receipts_asked = false,
                        None => {}
                    }
                    index += 1;
                }
            }
        }
    }

    fn drop_peer(&mut self, peer: usize, fault: Option<Fault>) {
        self.release(peer);
        let id = self.peers[peer].id;
        if fault.is_some() {
            self.stats.lies += 1;
        }
        self.drops.push(Dropped { peer: id, lied: fault.is_some(), fault: fault });
        self.peers.swap_remove(peer);
    }

    fn strike(&mut self, peer: usize) {
        self.release(peer);
        self.peers[peer].strikes += 1;
        if self.peers[peer].strikes >= STRIKES && self.peers.len() > 1 {
            self.drop_peer(peer, None);
        }
    }

    fn open_span(&mut self) {
        if self.span.is_some() || self.fault.is_some() {
            return;
        }
        let (number, hash) = match self.wanted.take() {
            Some(wanted) => wanted,
            None => return,
        };
        match self.top {
            None => {
                self.base = if number + 1 > self.count { number + 1 - self.count } else { 0 };
                self.span = Some(Span { cursor: hash, next: number, floor: self.base, link: None, asked: false });
            }
            Some((top, top_hash)) => {
                if number <= top {
                    return;
                }
                self.span = Some(Span { cursor: hash, next: number, floor: top + 1, link: Some(top_hash), asked: false });
            }
        }
        let size = (number - self.base + 1) as usize;
        while self.slots.len() < size {
            self.slots.push(None);
        }
        self.top = Some((number, hash));
    }

    fn launch(&mut self, peer: usize, now: u64, code: u64, payload: Vec<u8>, id: u64, kind: Kind) {
        self.stats.requests += 1;
        self.asks.push(Ask { peer: self.peers[peer].id, code: code, payload: payload });
        self.peers[peer].flight = Some(Flight { id: id, sent: now, kind: kind, let_go: false });
    }

    fn fresh_id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    fn ask(&mut self, peer: usize, now: u64) {
        let pending = match self.span.as_ref() {
            Some(span) => {
                if span.asked {
                    None
                } else {
                    Some((span.cursor, span.next - span.floor + 1))
                }
            }
            None => None,
        };
        match pending {
            Some((cursor, left)) => {
                let id = self.fresh_id();
                let limit = if left > HEADERS_PER_REQUEST { HEADERS_PER_REQUEST } else { left };
                let mut payload: Vec<u8> = Vec::new();
                wire::encode_get_block_headers(&wire::GetBlockHeaders { request_id: id, start: wire::BlockId::Hash(cursor), limit: limit, skip: 0, reverse: true }, &mut payload);
                match self.span.as_mut() {
                    Some(span) => span.asked = true,
                    None => {}
                }
                self.launch(peer, now, wire::GET_BLOCK_HEADERS, payload, id, Kind::Headers(cursor));
                return;
            }
            None => {}
        }
        let eth = self.peers[peer].eth;
        let mut numbers: Vec<u64> = Vec::new();
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        let mut index: usize = 0;
        let room = self.held < self.most_held;
        while index < self.slots.len() && numbers.len() < self.bodies_at_once {
            match self.slots[index].as_mut() {
                Some(slot) => {
                    if !slot.given && slot.body.is_none() && !slot.body_asked && (room || slot.receipts.is_some()) {
                        slot.body_asked = true;
                        numbers.push(self.base + index as u64);
                        hashes.push(slot.hash);
                    }
                }
                None => {}
            }
            index += 1;
        }
        if numbers.len() > 0 {
            let id = self.fresh_id();
            let mut payload: Vec<u8> = Vec::new();
            wire::encode_hash_request(id, hashes.as_slice(), &mut payload);
            self.launch(peer, now, wire::GET_BLOCK_BODIES, payload, id, Kind::Bodies(numbers));
            return;
        }
        let mut first: u64 = 0;
        index = 0;
        while eth >= wire::ETH70 && index < self.slots.len() && numbers.len() == 0 {
            match self.slots[index].as_mut() {
                Some(slot) => {
                    if !slot.given && slot.receipts.is_none() && !slot.receipts_asked && slot.partial_count > 0 {
                        slot.receipts_asked = true;
                        numbers.push(self.base + index as u64);
                        hashes.push(slot.hash);
                        first = slot.partial_count;
                    }
                }
                None => {}
            }
            index += 1;
        }
        index = 0;
        while index < self.slots.len() && numbers.len() < self.receipts_at_once {
            match self.slots[index].as_mut() {
                Some(slot) => {
                    if !slot.given && slot.receipts.is_none() && !slot.receipts_asked && (slot.partial_count == 0 || eth < wire::ETH70) {
                        slot.partial = Vec::new();
                        slot.partial_count = 0;
                        slot.receipts_asked = true;
                        numbers.push(self.base + index as u64);
                        hashes.push(slot.hash);
                    }
                }
                None => {}
            }
            index += 1;
        }
        if numbers.len() > 0 {
            let id = self.fresh_id();
            let mut payload: Vec<u8> = Vec::new();
            if eth >= wire::ETH70 {
                wire::encode_get_receipts70(id, first, hashes.as_slice(), &mut payload);
            } else {
                wire::encode_hash_request(id, hashes.as_slice(), &mut payload);
            }
            self.launch(peer, now, wire::GET_RECEIPTS, payload, id, Kind::Receipts(numbers, first));
        }
    }

    pub fn poll(&mut self, now: u64) {
        if self.fault.is_some() {
            return;
        }
        self.open_span();
        let mut peer: usize = 0;
        while peer < self.peers.len() {
            let out = match &self.peers[peer].flight {
                Some(flight) => now.saturating_sub(flight.sent),
                None => 0,
            };
            let late = out >= self.timeout_ms;
            if out >= self.patience_ms {
                self.let_go(peer);
            }
            if late {
                self.stats.timeouts += 1;
                let before = self.peers.len();
                self.strike(peer);
                if self.peers.len() < before {
                    continue;
                }
            }
            peer += 1;
        }
        peer = 0;
        while peer < self.peers.len() {
            if self.peers[peer].flight.is_none() {
                self.ask(peer, now);
            }
            peer += 1;
        }
    }

    pub fn reply(&mut self, peer: u64, code: u64, data: &[u8]) {
        let index = match self.peer_index(peer) {
            Some(index) => index,
            None => return,
        };
        let response = match wire::decode_receipts(data, if code == wire::RECEIPTS { self.peers[index].eth } else { wire::ETH69 }) {
            Ok(response) => response,
            Err(_) => {
                self.drop_peer(index, Some(Fault::Malformed));
                return;
            }
        };
        let matches = match &self.peers[index].flight {
            Some(flight) => {
                let expected = match flight.kind {
                    Kind::Headers(_) => wire::BLOCK_HEADERS,
                    Kind::Bodies(_) => wire::BLOCK_BODIES,
                    Kind::Receipts(_, _) => wire::RECEIPTS,
                };
                flight.id == response.request_id && expected == code
            }
            None => false,
        };
        if !matches {
            return;
        }
        self.stats.bytes += data.len() as u64;
        let flight = match self.peers[index].flight.take() {
            Some(flight) => flight,
            None => return,
        };
        let version = self.peers[index].eth;
        let outcome = match &flight.kind {
            Kind::Headers(cursor) => self.headers(cursor, response.blocks),
            Kind::Bodies(numbers) => self.bodies(numbers.as_slice(), response.blocks),
            Kind::Receipts(numbers, first) => self.receipts(numbers.as_slice(), *first, response.blocks, response.last_incomplete, version),
        };
        self.peers[index].flight = Some(flight);
        match outcome {
            Ok(0) => self.strike(index),
            Ok(_) => {
                self.release(index);
                self.peers[index].strikes = 0;
            }
            Err(Fault::Fork) => {
                self.release(index);
                self.fault = Some(Fault::Fork);
            }
            Err(fault) => self.drop_peer(index, Some(fault)),
        }
    }

    fn headers<'a>(&mut self, asked: &[u8; 32], mut items: wire::ItemCursor<'a>) -> Result<usize, Fault> {
        let mut taken: usize = 0;
        match self.span.as_ref() {
            Some(span) => {
                if span.cursor != *asked {
                    return Ok(1);
                }
            }
            None => {}
        }
        loop {
            let (cursor, next, floor, link) = match self.span.as_ref() {
                Some(span) => (span.cursor, span.next, span.floor, span.link),
                None => return Ok(taken + 1),
            };
            let item = match items.next() {
                None => return Ok(taken),
                Some(Err(_)) => return Err(Fault::Malformed),
                Some(Ok(item)) => item,
            };
            let raw = item.raw();
            let header = match snap::header::decode(raw) {
                Ok(header) => header,
                Err(_) => return Err(Fault::Malformed),
            };
            if header.hash != cursor {
                return Err(Fault::Header);
            }
            if header.number != next {
                return Err(Fault::Number);
            }
            let roots = roots_of(raw)?;
            let place = (next - self.base) as usize;
            self.slots[place] = Some(Slot { hash: header.hash, roots: roots, header: raw.to_vec(), body: None, receipts: None, body_asked: false, receipts_asked: false, partial: Vec::new(), partial_count: 0, given: false });
            self.stats.headers += 1;
            taken += 1;
            if next == floor {
                self.span = None;
                match link {
                    Some(hash) => {
                        if header.parent_hash != hash {
                            return Err(Fault::Fork);
                        }
                    }
                    None => {}
                }
                return Ok(taken);
            }
            match self.span.as_mut() {
                Some(span) => {
                    span.cursor = header.parent_hash;
                    span.next = next - 1;
                    span.asked = false;
                }
                None => {}
            }
        }
    }

    fn settle(&mut self, number: u64) {
        let finished = match self.slot_mut(number) {
            Some(slot) => {
                if !slot.given && slot.body.is_some() && slot.receipts.is_some() {
                    slot.given = true;
                    true
                } else {
                    false
                }
            }
            None => false,
        };
        if finished {
            self.complete += 1;
            self.ready.push(number);
        }
    }

    fn bodies<'a>(&mut self, numbers: &[u64], mut items: wire::ItemCursor<'a>) -> Result<usize, Fault> {
        let mut taken: usize = 0;
        let mut at: usize = 0;
        loop {
            let item = match items.next() {
                None => break,
                Some(Err(_)) => return Err(Fault::Malformed),
                Some(Ok(item)) => item,
            };
            let mut matched = false;
            while at < numbers.len() && !matched {
                let number = numbers[at];
                at += 1;
                let mut more: usize = 0;
                let slot = match self.slot_mut(number) {
                    Some(slot) => slot,
                    None => continue,
                };
                match check_body(&slot.roots, &item) {
                    Ok(()) => {
                        if slot.body.is_none() && !slot.given {
                            let raw = item.raw().to_vec();
                            more = raw.len();
                            slot.body = Some(raw);
                        }
                        matched = true;
                    }
                    Err(Fault::Malformed) => return Err(Fault::Malformed),
                    Err(_) => {}
                }
                self.held += more;
                if more > 0 {
                    self.stats.bodies += 1;
                    self.settle(number);
                }
            }
            if !matched {
                return Err(Fault::Body);
            }
            taken += 1;
        }
        if taken < numbers.len() {
            self.stats.short += 1;
        }
        Ok(taken)
    }

    fn receipts<'a>(&mut self, numbers: &[u64], first: u64, mut items: wire::ItemCursor<'a>, last_incomplete: bool, version: u64) -> Result<usize, Fault> {
        let total = match items.count() {
            Ok(total) => total,
            Err(_) => return Err(Fault::Malformed),
        };
        let mut taken: usize = 0;
        let mut at: usize = 0;
        let mut seen: usize = 0;
        loop {
            let item = match items.next() {
                None => break,
                Some(Err(_)) => return Err(Fault::Malformed),
                Some(Ok(item)) => item,
            };
            seen += 1;
            let open = last_incomplete && seen == total;
            if seen == 1 && (open || first > 0) {
                let number = numbers[0];
                at = 1;
                let added = match wire::ReceiptCursor::over(&item, version) {
                    Ok(cursor) => {
                        let mut cursor = cursor;
                        let mut added: u64 = 0;
                        while cursor.next().is_some() {
                            added += 1;
                        }
                        added
                    }
                    Err(_) => return Err(Fault::Malformed),
                };
                let slot = match self.slot_mut(number) {
                    Some(slot) => slot,
                    None => return Ok(taken + 1),
                };
                if slot.partial_count != first || slot.receipts.is_some() || slot.given {
                    return Ok(taken + 1);
                }
                slot.partial.extend_from_slice(item.payload());
                slot.partial_count += added;
                if open {
                    if added == 0 {
                        return Err(Fault::Receipts);
                    }
                    self.stats.pieces += 1;
                    return Ok(taken + 1);
                }
                let mut whole: Vec<u8> = Vec::with_capacity(slot.partial.len() + 9);
                rlp::encode_list_header(&mut whole, slot.partial.len());
                whole.extend_from_slice(slot.partial.as_slice());
                slot.partial = Vec::new();
                slot.partial_count = 0;
                let block = match rlp::decode_exact(whole.as_slice()) {
                    Ok(block) => block,
                    Err(_) => return Err(Fault::Malformed),
                };
                let compact = check_receipts(&slot.roots, &block, version)?;
                let mut more: usize = 0;
                if slot.receipts.is_none() {
                    more = compact.len();
                    slot.receipts = Some(compact);
                }
                self.held += more;
                self.stats.receipts += 1;
                self.settle(number);
                taken += 1;
                continue;
            }
            if open {
                break;
            }
            let mut matched = false;
            while at < numbers.len() && !matched {
                let number = numbers[at];
                at += 1;
                let mut more: usize = 0;
                let slot = match self.slot_mut(number) {
                    Some(slot) => slot,
                    None => continue,
                };
                match check_receipts(&slot.roots, &item, version) {
                    Ok(compact) => {
                        if slot.receipts.is_none() && !slot.given {
                            more = compact.len();
                            slot.receipts = Some(compact);
                        }
                        matched = true;
                    }
                    Err(Fault::Malformed) => return Err(Fault::Malformed),
                    Err(_) => {}
                }
                self.held += more;
                if more > 0 {
                    self.stats.receipts += 1;
                    self.settle(number);
                }
            }
            if !matched {
                return Err(Fault::Receipts);
            }
            taken += 1;
        }
        if taken < numbers.len() {
            self.stats.short += 1;
        }
        Ok(taken)
    }
}
