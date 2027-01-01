use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;

use elnet::fetch::{goes_whole, Blame, Fetcher, Known, Told, BLOB_KIND};
use elnet::{Ask, Kind, Node};
use ethwire::message;
use evm::B256;
use keyed::HashMap;
use txpool::{Arrival, Fault, Note};

const FIRST_ID: u64 = elnet::node::FIRST_RELAYED_ID + (1 << 61);
const MOST_NOTES: usize = 4096;
const MOST_ANNOUNCED: usize = 4096;
const MOST_WHOLE_BYTES: usize = 100 * 1024;
const MOST_ANSWER_BYTES: usize = 2 * 1024 * 1024;
const MOST_ANSWERED: usize = 256;
const WAITING_NOTES: usize = 256;

pub trait Pool: Send + Sync {
    fn offer(&self, arrivals: Vec<Arrival>) -> usize;
    fn wants(&self, hashes: &[B256]) -> Vec<bool>;
    fn write(&self, hash: &B256, out: &mut Vec<u8>) -> bool;
    fn known(&self, most: usize) -> Vec<Note>;
    fn listen(&self, ear: Box<dyn Fn(&[Note]) + Send + Sync>);
    fn complain(&self, ear: Box<dyn Fn(u64, Fault) + Send + Sync>);
    fn follows(&self) -> bool;
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Tally {
    pub announced_in: u64,
    pub whole_in: u64,
    pub fetched: u64,
    pub offered: u64,
    pub taken: u64,
    pub announced_out: u64,
    pub whole_out: u64,
    pub whole_out_bytes: u64,
    pub served: u64,
    pub liars: u64,
}

pub struct Gossip {
    pool: Arc<dyn Pool>,
    fetcher: Fetcher,
    notes: Receiver<Vec<Note>>,
    faults: Receiver<(u64, Fault)>,
    mates: HashMap<u64, Known>,
    seed: u64,
    pub tally: Tally,
}

fn packed(payload: &[u8], literal: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if literal || snappy::compress(payload, &mut out).is_err() {
        out.clear();
        elnet::serve::pack_literal(payload, &mut out);
    }
    out
}

impl Gossip {
    pub fn new(pool: Arc<dyn Pool>, seed: u64) -> Gossip {
        let (told, notes) = sync_channel::<Vec<Note>>(WAITING_NOTES);
        let (blamed, faults) = sync_channel::<(u64, Fault)>(WAITING_NOTES);
        pool.listen(Box::new(move |notes: &[Note]| {
            let _ = told.try_send(notes.to_vec());
        }));
        pool.complain(Box::new(move |peer: u64, fault: Fault| {
            let _ = blamed.try_send((peer, fault));
        }));
        Gossip { pool, fetcher: Fetcher::new(FIRST_ID), notes, faults, mates: HashMap::default(), seed, tally: Tally::default() }
    }

    pub fn counts(&self) -> elnet::fetch::Counts {
        self.fetcher.counts
    }

    pub fn waiting(&self) -> usize {
        self.fetcher.waiting()
    }

    fn liar(&mut self, node: &mut Node, peer: u64) {
        self.tally.liars += 1;
        self.fetcher.left(peer);
        self.mates.remove(&peer);
        node.drop_peer(peer, true);
    }

    pub fn takes(&mut self, node: &mut Node, ask: &Ask) -> bool {
        match ask.kind {
            Kind::Announcement => self.announced(node, ask),
            Kind::Broadcast => self.broadcast(node, ask),
            Kind::Pooled => self.asked(node, ask),
            Kind::Headers | Kind::Bodies | Kind::Receipts | Kind::AccessLists | Kind::AccountRange | Kind::StorageRanges | Kind::ByteCodes | Kind::TrieNodes | Kind::SnapAccessLists => return false,
        }
        true
    }

    fn asked(&mut self, node: &mut Node, ask: &Ask) {
        let began = crate::run::now_ns();
        let packed = self.answer(ask);
        let cost = elnet::Cost { reads: 0, micros: (crate::run::now_ns() - began) / 1000 };
        let _ = node.answer(ask.peer, ask.ticket, packed.as_slice(), cost);
    }

    fn announced(&mut self, node: &mut Node, ask: &Ask) {
        let Ok(mut heard) = message::decode_new_pooled_transaction_hashes(&ask.data) else { return self.liar(node, ask.peer) };
        let (mut items, mut hashes): (Vec<Told>, Vec<B256>) = (Vec::new(), Vec::new());
        let mut at = 0;
        while let (Some(Ok(hash)), Some(Ok(size)), Some(kind)) = (heard.hashes.next(), heard.sizes.next(), heard.types.get(at).copied()) {
            at += 1;
            if at > MOST_ANNOUNCED {
                break;
            }
            if let Some(known) = self.mates.get_mut(&ask.peer) {
                known.add(&hash);
            }
            items.push(Told { hash, kind, size: size.min(u32::MAX as u64) as u32 });
            hashes.push(hash);
        }
        self.tally.announced_in += at as u64;
        if items.is_empty() || !self.pool.follows() {
            return;
        }
        let wanted = self.pool.wants(&hashes);
        let mut keep = wanted.iter().copied().chain(std::iter::repeat(false));
        items.retain(|_| keep.next().unwrap_or(false));
        self.fetcher.told(ask.peer, &items);
    }

    fn broadcast(&mut self, node: &mut Node, ask: &Ask) {
        let Ok(mut envelopes) = message::decode_transactions(&ask.data) else { return self.liar(node, ask.peer) };
        let mut arrivals = Vec::new();
        while let Some(envelope) = envelopes.next() {
            let found = envelope.ok().and_then(|envelope| message::transaction_hash(envelope).map(|(hash, kind)| (envelope, hash, kind)));
            let Some((envelope, hash, kind)) = found else { return self.liar(node, ask.peer) };
            if kind == BLOB_KIND {
                return self.liar(node, ask.peer);
            }
            arrivals.push(Arrival { peer: ask.peer, raw: envelope.to_vec() });
            self.fetcher.arrived(&hash);
            if let Some(known) = self.mates.get_mut(&ask.peer) {
                known.add(&hash);
            }
        }
        self.tally.whole_in += arrivals.len() as u64;
        if self.pool.follows() && !arrivals.is_empty() {
            self.tally.offered += arrivals.len() as u64;
            self.tally.taken += self.pool.offer(arrivals) as u64;
        }
    }

    pub fn reply(&mut self, node: &mut Node, peer: u64, code: u64, data: &[u8]) {
        if code != message::POOLED_TRANSACTIONS {
            return;
        }
        let Ok((id, mut envelopes)) = message::decode_pooled_transactions(data) else { return self.liar(node, peer) };
        let (mut got, mut raws): (Vec<Told>, Vec<&[u8]>) = (Vec::new(), Vec::new());
        while let Some(envelope) = envelopes.next() {
            let Some((envelope, (hash, kind))) = envelope.ok().and_then(|envelope| message::transaction_hash(envelope).map(|found| (envelope, found))) else { return self.liar(node, peer) };
            got.push(Told { hash, kind, size: envelope.len().min(u32::MAX as usize) as u32 });
            raws.push(envelope);
        }
        let mut fresh = Vec::new();
        let blame = self.fetcher.delivered(peer, id, &got, &mut fresh);
        let mut arrivals = Vec::new();
        for (raw, fresh) in raws.iter().zip(fresh) {
            if fresh {
                arrivals.push(Arrival { peer, raw: raw.to_vec() });
            }
        }
        self.tally.fetched += arrivals.len() as u64;
        if !arrivals.is_empty() {
            self.tally.offered += arrivals.len() as u64;
            self.tally.taken += self.pool.offer(arrivals) as u64;
        }
        if blame == Blame::Mismatch {
            self.liar(node, peer);
        }
    }

    pub fn answer(&mut self, ask: &Ask) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut id, mut items, mut blobs) = (0, Vec::new(), false);
        if let Ok(mut request) = message::decode_hash_request(&ask.data) {
            id = request.request_id;
            let (mut bytes, mut raw) = (0, Vec::new());
            while let Some(Ok(hash)) = request.hashes.next() {
                if items.len() >= MOST_ANSWERED || bytes >= MOST_ANSWER_BYTES {
                    break;
                }
                raw.clear();
                if self.pool.write(&hash, &mut raw) && !raw.is_empty() {
                    blobs |= raw.first() == Some(&BLOB_KIND);
                    let mut item = Vec::with_capacity(raw.len() + 5);
                    message::put_transaction(&mut item, &raw);
                    bytes += item.len();
                    items.push(item);
                }
            }
        }
        let parts: Vec<&[u8]> = items.iter().map(|item| item.as_slice()).collect();
        message::encode_response(id, &parts, &mut out);
        self.tally.served += items.len() as u64;
        packed(&out, blobs)
    }

    fn announce(&mut self, node: &mut Node, peer: u64, notes: &[Note]) {
        for part in notes.chunks(MOST_ANNOUNCED) {
            let kinds: Vec<u8> = part.iter().map(|note| note.kind).collect();
            let sizes: Vec<u64> = part.iter().map(|note| u64::from(note.size)).collect();
            let hashes: Vec<B256> = part.iter().map(|note| note.hash).collect();
            let mut out = Vec::new();
            let done = message::encode_new_pooled_transaction_hashes(&kinds, &sizes, &hashes, &mut out);
            if done.is_ok() && node.request(peer, false, message::NEW_POOLED_TRANSACTION_HASHES, &out) {
                self.tally.announced_out += hashes.len() as u64;
            }
        }
    }

    fn spread(&mut self, node: &mut Node, order: &[u64]) {
        let mut notes: Vec<Note> = Vec::new();
        while notes.len() < MOST_NOTES {
            match self.notes.try_recv() {
                Ok(more) => notes.extend(more),
                Err(_) => break,
            }
        }
        if notes.is_empty() || order.is_empty() {
            return;
        }
        let mut raws: Vec<Option<Vec<u8>>> = Vec::new();
        for note in notes.iter() {
            let mut raw = Vec::new();
            let small = note.kind != BLOB_KIND && note.size <= elnet::fetch::WHOLE_UP_TO;
            raws.push((small && self.pool.write(&note.hash, &mut raw)).then_some(raw));
        }
        for (place, peer) in order.iter().enumerate() {
            let Some(known) = self.mates.get_mut(peer) else { continue };
            let (mut said, mut whole, mut bytes): (Vec<Note>, Vec<&[u8]>, usize) = (Vec::new(), Vec::new(), 0);
            for (note, raw) in notes.iter().zip(raws.iter()) {
                if note.origin == *peer || !known.add(&note.hash) {
                    continue;
                }
                match raw {
                    Some(raw) if goes_whole(&note.hash, note.kind, note.size, place, order.len()) && bytes + raw.len() <= MOST_WHOLE_BYTES => {
                        bytes += raw.len();
                        whole.push(raw.as_slice());
                    }
                    _ => said.push(*note),
                }
            }
            if !whole.is_empty() {
                let mut out = Vec::new();
                message::encode_transactions(&whole, &mut out);
                if node.request(*peer, false, message::TRANSACTIONS, &out) {
                    self.tally.whole_out += whole.len() as u64;
                    self.tally.whole_out_bytes += bytes as u64;
                }
            }
            self.announce(node, *peer, &said);
        }
    }

    pub fn step(&mut self, node: &mut Node, ready: &[u64], now: u64) {
        let mut order = ready.to_vec();
        order.sort_unstable();
        let gone: Vec<u64> = self.mates.keys().filter(|peer| order.binary_search(peer).is_err()).copied().collect();
        for peer in gone {
            self.mates.remove(&peer);
            self.fetcher.left(peer);
        }
        while let Ok((peer, _)) = self.faults.try_recv() {
            if self.mates.contains_key(&peer) {
                self.liar(node, peer);
            }
        }
        let follows = self.pool.follows();
        for peer in order.iter() {
            if self.mates.contains_key(peer) {
                continue;
            }
            let mut known = Known::new(self.seed ^ peer.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            if follows {
                let notes = self.pool.known(MOST_ANNOUNCED);
                for note in notes.iter() {
                    known.add(&note.hash);
                }
                self.announce(node, *peer, &notes);
            }
            self.mates.insert(*peer, known);
        }
        if !follows {
            while self.notes.try_recv().is_ok() {}
            return;
        }
        self.spread(node, &order);
        let (mut requests, mut blamed) = (Vec::new(), Vec::new());
        self.fetcher.plan(now, &mut requests, &mut blamed);
        for request in requests {
            let mut out = Vec::new();
            message::encode_hash_request(request.id, &request.hashes, &mut out);
            if !node.request(request.peer, false, message::GET_POOLED_TRANSACTIONS, &out) {
                self.fetcher.failed(request.peer, request.id);
            }
        }
        for (peer, _) in blamed {
            self.fetcher.left(peer);
            self.mates.remove(&peer);
            node.drop_peer(peer, false);
        }
    }
}
