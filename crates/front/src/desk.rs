use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::OnceLock;

use engine::EnvelopeVersion;
use executor::Roll;
use keyed::HashMap;
use payload::Version;
use rpc::Call;
use rpc::Chunk;
use rpc::Desk;
use rpc::Reply;
use rpc::Request;
use rpc::Scope;
use rpc::Submitted;

use crate::link::Ends;
use crate::link::Job;
use crate::link::Note;
use crate::recovery::Helpers;
use crate::recovery::Intake;
use crate::recovery::Slice;
use crate::seal::render;
use crate::track::Claim;
use crate::track::Track;

const SLICE_TRANSACTIONS: usize = 16;
const INLINE_TRANSACTIONS: usize = 4;
const REMEMBERED: usize = 1 << 16;
const FIRST_SEAL_LIMIT_NANOS: u64 = 4_000_000_000;
const SERVER_ERROR: i32 = -32000;

struct Exchange {
    batch: bool,
    parts: Vec<Option<Vec<Chunk>>>,
    missing: usize,
}

#[derive(Clone)]
struct Address {
    client: u64,
    part: usize,
    id: Vec<u8>,
    silent: bool,
}

enum Step {
    Slice { slice: Arc<Slice>, owners: Vec<Address>, helped: bool },
    Call { to: Address, request: Request<'static>, roll: Option<Arc<Roll>> },
}

struct Waiter {
    to: Address,
    payload: [u8; 8],
    version: EnvelopeVersion,
    track: Arc<Track>,
    arrived: u64,
}

struct Known {
    young: HashMap<[u8; 32], [u8; 20]>,
    old: HashMap<[u8; 32], [u8; 20]>,
}

impl Known {
    fn find(&self, hash: &[u8; 32]) -> Option<[u8; 20]> {
        match self.young.get(hash) {
            Some(sender) => Some(*sender),
            None => self.old.get(hash).copied(),
        }
    }

    fn remember(&mut self, hash: [u8; 32], sender: [u8; 20]) {
        if self.young.len() >= REMEMBERED {
            self.old = std::mem::take(&mut self.young);
        }
        self.young.insert(hash, sender);
    }
}

pub struct Front<I> {
    ends: Ends,
    intake: Arc<I>,
    helpers: Helpers,
    tracks: HashMap<[u8; 8], Arc<Track>>,
    exchanges: HashMap<u64, Exchange>,
    asked: HashMap<(u64, usize), Address>,
    line: VecDeque<Step>,
    waiters: Vec<Waiter>,
    finished: VecDeque<(u64, Vec<Chunk>)>,
    known: Known,
    halted: bool,
}

fn whole(bytes: Vec<u8>) -> Vec<Chunk> {
    let mut chunks: Vec<Chunk> = Vec::with_capacity(1);
    chunks.push(Chunk::Owned(bytes));
    chunks
}

fn flattened(chunks: Vec<Chunk>) -> Vec<u8> {
    let mut length: usize = 0;
    for chunk in chunks.iter() {
        length += chunk.bytes().len();
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(length);
    for chunk in chunks.iter() {
        bytes.extend_from_slice(chunk.bytes());
    }
    bytes
}

fn refusal(to: &Address, code: i32, message: &[u8]) -> Vec<Chunk> {
    whole(rpc::render_reply(to.id.as_slice(), to.silent, &Reply::Error { code, message }))
}

fn envelope(to: &Address, body: Vec<Chunk>) -> Vec<Chunk> {
    if to.silent {
        return Vec::new();
    }
    let mut writer = json::Writer::new();
    jsonrpc::begin_result(&mut writer, to.id.as_slice());
    let mut chunks: Vec<Chunk> = Vec::with_capacity(body.len() + 2);
    chunks.push(Chunk::Owned(writer.into_bytes()));
    for chunk in body {
        chunks.push(chunk);
    }
    let mut writer = json::Writer::new();
    jsonrpc::end_result(&mut writer);
    chunks.push(Chunk::Owned(writer.into_bytes()));
    chunks
}

impl<I: Intake> Front<I> {
    pub fn new(ends: Ends, intake: I, helpers: usize) -> Front<I> {
        let intake = Arc::new(intake);
        let helpers = Helpers::new(helpers, &intake, &ends.front_bell);
        Front {
            ends,
            intake,
            helpers,
            tracks: HashMap::default(),
            exchanges: HashMap::default(),
            asked: HashMap::default(),
            line: VecDeque::new(),
            waiters: Vec::new(),
            finished: VecDeque::new(),
            known: Known { young: HashMap::default(), old: HashMap::default() },
            halted: false,
        }
    }

    pub fn halted(&self) -> bool {
        self.halted
    }

    pub fn timeout_millis(&self) -> i32 {
        match self.line.front() {
            Some(Step::Slice { slice, owners: _, helped: false }) if slice.admitted.get().is_none() => return 0,
            _ => {}
        }
        if self.waiters.is_empty() { 1000 } else { 10 }
    }

    fn complete(&mut self, client: u64, part: usize, body: Vec<Chunk>) {
        let done = match self.exchanges.get_mut(&client) {
            Some(exchange) => {
                if exchange.parts[part].is_none() {
                    exchange.missing -= 1;
                }
                exchange.parts[part] = Some(body);
                exchange.missing == 0
            }
            None => return,
        };
        if !done {
            return;
        }
        let exchange = match self.exchanges.remove(&client) {
            Some(exchange) => exchange,
            None => return,
        };
        if !exchange.batch {
            let mut body: Vec<Chunk> = Vec::new();
            for part in exchange.parts {
                body = part.unwrap_or_default();
            }
            self.finished.push_back((client, body));
            return;
        }
        let replies: Vec<Vec<u8>> = exchange.parts.into_iter().map(|part| flattened(part.unwrap_or_default())).collect();
        let mut out: Vec<u8> = Vec::new();
        rpc::join_replies(true, replies.as_slice(), &mut out);
        self.finished.push_back((client, whole(out)));
    }

    fn serve(&mut self, to: &Address, payload: [u8; 8], version: EnvelopeVersion, track: &Arc<Track>, arrived: u64) -> Option<Vec<Chunk>> {
        if version.payload_version() != Version::V4 {
            return Some(refusal(to, engine::UNSUPPORTED_FORK, engine::message_for(engine::UNSUPPORTED_FORK)));
        }
        match track.claim() {
            Claim::Waiting => None,
            Claim::Failed => Some(refusal(to, SERVER_ERROR, b"payload build failed")),
            Claim::Served { seals, count } => {
                let claimed = sys::time::monotonic_nanos();
                let transactions = match seals.last().and_then(|node| node.value()) {
                    Some(seal) => seal.transactions,
                    None => 0,
                };
                let body = match render(version, seals.as_slice()) {
                    Some(body) => envelope(to, body),
                    None => refusal(to, jsonrpc::INTERNAL_ERROR, jsonrpc::message_for(jsonrpc::INTERNAL_ERROR)),
                };
                let rendered = sys::time::monotonic_nanos();
                self.ends.jobs.push(Job::Served { id: payload, track: track.clone(), count, transactions, arrived, claimed, rendered });
                self.ends.engine_bell.ring();
                Some(body)
            }
        }
    }

    fn enlist(&mut self, raws: Vec<Vec<u8>>, owners: Vec<Address>) {
        let total = raws.len();
        let spans: Vec<&[u8]> = raws.iter().map(|raw| raw.as_slice()).collect();
        let mut hashes: Vec<[u8; 32]> = vec![[0u8; 32]; total];
        keccak::keccak256_many(spans.as_slice(), hashes.as_mut_slice());
        let mut raws = raws.into_iter();
        let mut owners = owners.into_iter();
        let mut start: usize = 0;
        while start < total {
            let end = if start + SLICE_TRANSACTIONS < total { start + SLICE_TRANSACTIONS } else { total };
            let known: Vec<Option<[u8; 20]>> = hashes[start..end].iter().map(|hash| self.known.find(hash)).collect();
            let slice = Arc::new(Slice {
                raws: raws.by_ref().take(end - start).collect(),
                hashes: hashes[start..end].to_vec(),
                known,
                admitted: OnceLock::new(),
            });
            let helped = total > INLINE_TRANSACTIONS && self.helpers.give(&slice);
            self.line.push_back(Step::Slice { slice, owners: owners.by_ref().take(end - start).collect(), helped });
            start = end;
        }
    }

    fn roll_of(&self, request: &Request) -> Option<Arc<Roll>> {
        let submitted = match request {
            Request::NewPayload(submitted) => submitted,
            _ => return None,
        };
        let payload = submitted.payload().ok()?;
        let roll = Arc::new(Roll::new(types::Bundle::new(submitted.ssz.clone(), payload.transaction_ranges()), payload.gas_used()));
        self.helpers.sign(&roll);
        Some(roll)
    }

    fn forward(&mut self, to: Address, request: Request<'static>, roll: Option<Arc<Roll>>) {
        if self.halted {
            let body = refusal(&to, SERVER_ERROR, b"engine stopped");
            self.complete(to.client, to.part, body);
            return;
        }
        self.asked.insert((to.client, to.part), to.clone());
        self.ends.call(Job::Call { client: to.client, part: to.part, id: to.id, silent: to.silent, request, roll });
    }

    fn hand_over(&mut self, slice: &Slice, owners: Vec<Address>) {
        let admitted = match slice.admitted.get() {
            Some(admitted) => admitted,
            None => return,
        };
        let mut index: usize = 0;
        for to in owners {
            let body = match &admitted[index] {
                Ok(_) if self.halted => refusal(&to, SERVER_ERROR, b"engine stopped"),
                Ok(admitted) => {
                    self.known.remember(slice.hashes[index], admitted.tx.sender);
                    self.ends.jobs.push(Job::Transaction { admitted: admitted.clone(), client: to.client, part: to.part });
                    self.asked.insert((to.client, to.part), to);
                    index += 1;
                    continue;
                }
                Err(message) => refusal(&to, SERVER_ERROR, message.as_bytes()),
            };
            self.complete(to.client, to.part, body);
            index += 1;
        }
        self.ends.engine_bell.ring();
    }

    fn move_line(&mut self) {
        let mut inline = true;
        loop {
            match self.line.front() {
                Some(Step::Slice { slice, owners: _, helped }) => {
                    if slice.admitted.get().is_none() {
                        if *helped || !inline {
                            return;
                        }
                        slice.admit(&*self.intake);
                        inline = false;
                    }
                }
                Some(Step::Call { .. }) => {}
                None => return,
            }
            match self.line.pop_front() {
                Some(Step::Slice { slice, owners, helped: _ }) => self.hand_over(&slice, owners),
                Some(Step::Call { to, request, roll }) => self.forward(to, request, roll),
                None => return,
            }
        }
    }

    fn take_notes(&mut self) {
        while let Some(node) = self.ends.notes.advance() {
            match node.value() {
                Some(Note::Opened { id, track }) => {
                    self.tracks.insert(*id, track.clone());
                }
                Some(Note::Cleared) => self.tracks.clear(),
                Some(Note::Answer { client, part, body }) => {
                    self.asked.remove(&(*client, *part));
                    self.complete(*client, *part, vec![Chunk::Shared(body.clone())]);
                }
                Some(Note::Verdict { client, part, hash, refusal: refused }) => {
                    if let Some(to) = self.asked.remove(&(*client, *part)) {
                        let body = match refused {
                            Some(text) => refusal(&to, SERVER_ERROR, text.as_bytes()),
                            None => whole(rpc::render_reply(to.id.as_slice(), to.silent, &Reply::TransactionHash(*hash))),
                        };
                        self.complete(*client, *part, body);
                    }
                }
                None => {}
            }
        }
    }

    fn retry_waiters(&mut self) {
        if self.waiters.is_empty() {
            return;
        }
        let now = sys::time::monotonic_nanos();
        for waiter in std::mem::take(&mut self.waiters) {
            match self.serve(&waiter.to, waiter.payload, waiter.version, &waiter.track, waiter.arrived) {
                Some(body) => self.complete(waiter.to.client, waiter.to.part, body),
                None if now.saturating_sub(waiter.arrived) > FIRST_SEAL_LIMIT_NANOS && waiter.track.withdraw() => {
                    let body = refusal(&waiter.to, SERVER_ERROR, b"payload is not built yet");
                    self.complete(waiter.to.client, waiter.to.part, body);
                }
                None => self.waiters.push(waiter),
            }
        }
    }

    fn halt(&mut self) {
        if self.halted || !self.ends.stopped.load(Ordering::Acquire) {
            return;
        }
        self.take_notes();
        self.halted = true;
        for (_, to) in std::mem::take(&mut self.asked) {
            let body = refusal(&to, SERVER_ERROR, b"engine stopped");
            self.complete(to.client, to.part, body);
        }
    }
}

impl<I: Intake> Desk for Front<I> {
    fn submit(&mut self, client: u64, scope: Scope, body: &[u8]) -> Submitted {
        let arrived = sys::time::monotonic_nanos();
        self.take_notes();
        let decoded = rpc::decode_body(scope, body);
        let count = decoded.calls.len();
        let mut parts: Vec<Option<Vec<Chunk>>> = Vec::with_capacity(count);
        while parts.len() < count {
            parts.push(None);
        }
        self.exchanges.insert(client, Exchange { batch: decoded.batch, parts, missing: count });
        let mut raws: Vec<Vec<u8>> = Vec::new();
        let mut owners: Vec<Address> = Vec::new();
        let mut part: usize = 0;
        for call in decoded.calls {
            match call {
                Call::Settled(reply) => self.complete(client, part, whole(reply)),
                Call::Open { id, silent, request } => {
                    let to = Address { client, part, id, silent };
                    match request {
                        Request::SendRawTransaction(raw) => {
                            raws.push(raw);
                            owners.push(to);
                        }
                        request => {
                            let track = match &request {
                                Request::GetPayload { version, id } => self.tracks.get(id).cloned().map(|track| (*version, *id, track)),
                                _ => None,
                            };
                            match track {
                                Some((version, payload, track)) => match self.serve(&to, payload, version, &track, arrived) {
                                    Some(body) => self.complete(client, part, body),
                                    None => self.waiters.push(Waiter { to, payload, version, track, arrived }),
                                },
                                None => {
                                    if !raws.is_empty() {
                                        self.enlist(std::mem::take(&mut raws), std::mem::take(&mut owners));
                                    }
                                    let roll = self.roll_of(&request);
                                    self.line.push_back(Step::Call { to, request, roll });
                                }
                            }
                        }
                    }
                }
            }
            part += 1;
        }
        if !raws.is_empty() {
            self.enlist(raws, owners);
        }
        match self.finished.back() {
            Some((done, _)) if *done == client => match self.finished.pop_back() {
                Some((_, body)) => Submitted::Now(body),
                None => Submitted::Later,
            },
            _ => Submitted::Later,
        }
    }

    fn work(&mut self) -> bool {
        self.ends.front_bell.quiet();
        self.take_notes();
        self.retry_waiters();
        self.halt();
        self.move_line();
        self.halt();
        !self.finished.is_empty()
    }

    fn settle(&mut self) -> Option<(u64, Vec<Chunk>)> {
        self.finished.pop_front()
    }

    fn bell(&self) -> Option<i32> {
        Some(self.ends.front_bell.fd())
    }
}
