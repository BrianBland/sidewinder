use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;

use elnet::fetch::{goes_whole, Blame, Fetcher, Known, Told, BLOB_KIND};
use elnet::{Ask, Node};
use ethwire::message;
use evm::B256;
use keyed::HashMap;

const FIRST_ID: u64 = elnet::node::FIRST_RELAYED_ID + (1 << 61);
const MOST_NOTES: usize = 4096;
const MOST_ANNOUNCED: usize = 4096;
const MOST_WHOLE_BYTES: usize = 100 * 1024;
const MOST_ANSWER_BYTES: usize = 2 * 1024 * 1024;
const MOST_ANSWERED: usize = 256;
const WAITING_NOTES: usize = 256;

pub struct Arrival {
    pub peer: u64,
    pub raw: Vec<u8>,
    pub cells: Option<(u128, Vec<u8>)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Note {
    pub hash: B256,
    pub kind: u8,
    pub size: u32,
    pub slim: u32,
    pub columns: u128,
    pub origin: u64,
    pub local: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    Malformed,
    Signature,
    Sidecar,
}

pub trait Pool: Send + Sync {
    fn offer(&self, arrivals: Vec<Arrival>) -> usize;
    fn wants(&self, hashes: &[B256]) -> Vec<bool>;
    fn write(&self, hash: &B256, slim: bool, out: &mut Vec<u8>) -> bool;
    fn cells(&self, hash: &B256, mask: u128) -> Option<(u128, Vec<u8>)>;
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
    pub notes_lost: u64,
}

struct Mate {
    known: Known,
}

pub struct Gossip {
    pool: Arc<dyn Pool>,
    fetcher: Fetcher,
    notes: Receiver<Vec<Note>>,
    faults: Receiver<(u64, Fault)>,
    mates: HashMap<u64, Mate>,
    seed: u64,
    pub tally: Tally,
}

pub fn hash_of(envelope: &[u8]) -> Option<(B256, u8)> {
    message::transaction_hash(envelope)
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
        if ask.snap {
            return false;
        }
        if ask.ticket == 0 {
            if ask.code == message::NEW_POOLED_TRANSACTION_HASHES {
                self.announced(node, ask);
            } else if ask.code == message::TRANSACTIONS {
                self.broadcast(node, ask);
            }
            return true;
        }
        if ask.code != message::GET_POOLED_TRANSACTIONS && ask.code != message::GET_CELLS {
            return false;
        }
        let began = crate::run::now_ns();
        let (code, packed) = self.answer(ask);
        let cost = elnet::Cost { reads: 0, micros: (crate::run::now_ns() - began) / 1000 };
        let _ = node.answer(ask.peer, ask.ticket, false, code, packed.as_slice(), cost);
        true
    }

    fn announced(&mut self, node: &mut Node, ask: &Ask) {
        let decoded = if ask.version >= message::ETH72 { message::decode_new_pooled_transaction_hashes72(&ask.data).map(|(hashes, _)| hashes) } else { message::decode_new_pooled_transaction_hashes(&ask.data) };
        let Ok(mut heard) = decoded else { return self.liar(node, ask.peer) };
        let (mut items, mut hashes): (Vec<Told>, Vec<B256>) = (Vec::new(), Vec::new());
        let mut at = 0;
        while let (Some(Ok(hash)), Some(Ok(size))) = (heard.hashes.next(), heard.sizes.next()) {
            let kind = heard.types[at];
            at += 1;
            if at > MOST_ANNOUNCED {
                break;
            }
            if let Some(mate) = self.mates.get_mut(&ask.peer) {
                mate.known.add(&hash);
            }
            if kind == BLOB_KIND && ask.version >= message::ETH72 {
                continue;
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
            let found = envelope.ok().and_then(|envelope| hash_of(envelope).map(|(hash, kind)| (envelope, hash, kind)));
            let Some((envelope, hash, kind)) = found else { return self.liar(node, ask.peer) };
            if kind == BLOB_KIND {
                return self.liar(node, ask.peer);
            }
            arrivals.push(Arrival { peer: ask.peer, raw: envelope.to_vec(), cells: None });
            self.fetcher.arrived(&hash);
            if let Some(mate) = self.mates.get_mut(&ask.peer) {
                mate.known.add(&hash);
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
            let Some((envelope, (hash, kind))) = envelope.ok().and_then(|envelope| hash_of(envelope).map(|found| (envelope, found))) else { return self.liar(node, peer) };
            got.push(Told { hash, kind, size: envelope.len().min(u32::MAX as usize) as u32 });
            raws.push(envelope);
        }
        let mut fresh = Vec::new();
        let blame = self.fetcher.delivered(peer, id, &got, &mut fresh);
        let mut arrivals = Vec::new();
        for (at, raw) in raws.iter().enumerate() {
            if fresh[at] {
                arrivals.push(Arrival { peer, raw: raw.to_vec(), cells: None });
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

    pub fn answer(&mut self, ask: &Ask) -> (u64, Vec<u8>) {
        let mut out = Vec::new();
        if ask.code == message::GET_CELLS {
            let (mut held, mut groups): (Vec<B256>, Vec<Vec<u8>>) = (Vec::new(), Vec::new());
            let (mut id, mut mask) = (0, 0);
            if let Ok(mut request) = message::decode_get_cells(&ask.data) {
                (id, mask) = (request.request_id, request.cells);
                let mut bytes = 0;
                while let Some(Ok(hash)) = request.hashes.next() {
                    if held.len() >= MOST_ANSWERED || bytes >= MOST_ANSWER_BYTES {
                        break;
                    }
                    if let Some((_, cells)) = self.pool.cells(&hash, mask).filter(|(have, _)| *have == mask && mask != 0) {
                        bytes += cells.len();
                        held.push(hash);
                        groups.push(cells);
                    }
                }
            }
            let parts: Vec<&[u8]> = groups.iter().map(|group| group.as_slice()).collect();
            if message::encode_cells(id, &held, &parts, if held.is_empty() { 0 } else { mask }, &mut out).is_err() {
                out.clear();
                let _ = message::encode_cells(id, &[], &[], 0, &mut out);
            }
            self.tally.served += held.len() as u64;
            return (message::CELLS, packed(&out, true));
        }
        let (mut id, mut items, mut blobs) = (0, Vec::new(), false);
        if let Ok(mut request) = message::decode_hash_request(&ask.data) {
            id = request.request_id;
            let (mut bytes, mut raw) = (0, Vec::new());
            while let Some(Ok(hash)) = request.hashes.next() {
                if items.len() >= MOST_ANSWERED || bytes >= MOST_ANSWER_BYTES {
                    break;
                }
                raw.clear();
                if self.pool.write(&hash, ask.version >= message::ETH72, &mut raw) && !raw.is_empty() {
                    blobs |= raw[0] == BLOB_KIND;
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
        (message::POOLED_TRANSACTIONS, packed(&out, blobs))
    }

    fn announce(&mut self, node: &mut Node, peer: u64, version: u64, notes: &[Note]) {
        let mut from = 0;
        while from < notes.len() {
            let columns = if version >= message::ETH72 && notes[from].kind == BLOB_KIND { notes[from].columns } else { 0 };
            let (mut kinds, mut sizes, mut hashes) = (Vec::new(), Vec::new(), Vec::new());
            while from < notes.len() && hashes.len() < MOST_ANNOUNCED {
                let note = &notes[from];
                let blob = version >= message::ETH72 && note.kind == BLOB_KIND;
                if (if blob { note.columns } else { 0 }) != columns {
                    break;
                }
                kinds.push(note.kind);
                sizes.push(u64::from(if blob { note.slim } else { note.size }));
                hashes.push(note.hash);
                from += 1;
            }
            let mut out = Vec::new();
            let done = if version >= message::ETH72 { message::encode_new_pooled_transaction_hashes72(&kinds, &sizes, &hashes, columns, &mut out) } else { message::encode_new_pooled_transaction_hashes(&kinds, &sizes, &hashes, &mut out) };
            if done.is_ok() && node.request(peer, false, message::NEW_POOLED_TRANSACTION_HASHES, &out) {
                self.tally.announced_out += hashes.len() as u64;
            }
        }
    }

    fn spread(&mut self, node: &mut Node, order: &[(u64, u64)]) {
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
            raws.push((small && self.pool.write(&note.hash, false, &mut raw)).then_some(raw));
        }
        for (place, (peer, version)) in order.iter().enumerate() {
            let Some(mate) = self.mates.get_mut(peer) else { continue };
            let (mut said, mut whole, mut bytes): (Vec<Note>, Vec<&[u8]>, usize) = (Vec::new(), Vec::new(), 0);
            for (at, note) in notes.iter().enumerate() {
                if note.origin == *peer || !mate.known.add(&note.hash) {
                    continue;
                }
                match &raws[at] {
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
            self.announce(node, *peer, *version, &said);
        }
    }

    pub fn step(&mut self, node: &mut Node, ready: &[(u64, u64)], now: u64) {
        let mut order: Vec<(u64, u64)> = ready.to_vec();
        order.sort_unstable();
        let gone: Vec<u64> = self.mates.keys().filter(|peer| order.binary_search_by_key(*peer, |(id, _)| *id).is_err()).copied().collect();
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
        for (peer, version) in order.iter() {
            if self.mates.contains_key(peer) {
                continue;
            }
            let mut mate = Mate { known: Known::new(self.seed ^ peer.wrapping_mul(0x9e37_79b9_7f4a_7c15)) };
            if follows {
                let notes = self.pool.known(MOST_ANNOUNCED);
                for note in notes.iter() {
                    mate.known.add(&note.hash);
                }
                self.announce(node, *peer, *version, &notes);
            }
            self.mates.insert(*peer, mate);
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
