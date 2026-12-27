use std::collections::VecDeque;

use ::ethereum::EthBlock;
use ethwire::message::{self, BlockId, GetBlockHeaders};
use evm::B256;
use keyed::{HashMap, HashSet};

use crate::chain::Payload;

const HEADERS_AT_ONCE: u64 = 512;
const BODIES_AT_ONCE: usize = 24;
const LISTS_AT_ONCE: usize = 24;
const BLOCKS_AHEAD: usize = 256;
const ASKS_EACH: usize = 2;
const PATIENCE_MS: u64 = 8_000;
const STRIKES: u32 = 4;
const ASK_AGAIN_MS: u64 = 3_000;
pub const MOST_HEADERS: usize = 1 << 17;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Seen {
    pub id: u64,
    pub version: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ask {
    pub peer: u64,
    pub code: u64,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Heard {
    Fine,
    Nothing,
    Lie,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    Going,
    Done,
    TooFar,
    Apart,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Headers,
    Bodies,
    Lists,
}

struct Asked {
    peer: u64,
    kind: Kind,
    blocks: Vec<usize>,
    since: u64,
}

struct Part {
    hash: B256,
    number: u64,
    header: Vec<u8>,
    list_hash: Option<B256>,
    body: Option<Vec<u8>>,
    list: Option<Vec<u8>>,
    body_asked: bool,
    list_asked: bool,
}

impl Part {
    fn is_whole(&self) -> bool {
        self.body.is_some() && (self.list_hash.is_none() || self.list.is_some())
    }
}

#[derive(Default)]
struct Record {
    strikes: u32,
    without: HashMap<B256, u64>,
}

pub struct BlockFetch {
    known: HashSet<B256>,
    lowest: u64,
    next: B256,
    linked: bool,
    fate: Fate,
    parts: VecDeque<Part>,
    given: usize,
    asked: HashMap<u64, Asked>,
    records: HashMap<u64, Record>,
    next_id: u64,
    turn: usize,
    now: u64,
}

impl BlockFetch {
    pub fn new(target: B256, known: HashSet<B256>, lowest: u64, first_id: u64) -> BlockFetch {
        let linked = known.contains(&target);
        BlockFetch {
            known,
            lowest,
            next: target,
            linked,
            fate: if linked { Fate::Done } else { Fate::Going },
            parts: VecDeque::new(),
            given: 0,
            asked: HashMap::default(),
            records: HashMap::default(),
            next_id: first_id,
            turn: (first_id % u32::MAX as u64) as usize,
            now: 0,
        }
    }

    pub fn fate(&self) -> Fate {
        self.fate
    }

    pub fn next_id(&self) -> u64 {
        self.next_id
    }

    pub fn left(&self) -> usize {
        self.parts.len()
    }

    fn forget(&mut self, asked: Asked) {
        for at in asked.blocks {
            let Some(part) = at.checked_sub(self.given).and_then(|at| self.parts.get_mut(at)) else { continue };
            match asked.kind {
                Kind::Bodies => part.body_asked = false,
                Kind::Lists => part.list_asked = false,
                Kind::Headers => {}
            }
        }
    }

    pub fn lost(&mut self, peer: u64) {
        let gone: Vec<u64> = self.asked.iter().filter(|(_, asked)| asked.peer == peer).map(|(id, _)| *id).collect();
        for id in gone {
            if let Some(asked) = self.asked.remove(&id) {
                self.forget(asked);
            }
        }
        self.records.remove(&peer);
    }

    pub fn late(&mut self, now: u64) -> Vec<u64> {
        self.now = now;
        let late: Vec<u64> = self.asked.iter().filter(|(_, asked)| now.saturating_sub(asked.since) > PATIENCE_MS).map(|(id, _)| *id).collect();
        let mut useless = Vec::new();
        for id in late {
            let Some(asked) = self.asked.remove(&id) else { continue };
            let record = self.records.entry(asked.peer).or_default();
            record.strikes += 1;
            if record.strikes >= STRIKES && !useless.contains(&asked.peer) {
                useless.push(asked.peer);
            }
            self.forget(asked);
        }
        useless
    }

    fn may_have(&self, peer: u64, hash: &B256) -> bool {
        !self.records.get(&peer).is_some_and(|record| record.without.get(hash).is_some_and(|since| self.now.saturating_sub(*since) < ASK_AGAIN_MS))
    }

    fn put(&mut self, peer: u64, kind: Kind, blocks: Vec<usize>, now: u64) -> Ask {
        let id = self.next_id;
        self.next_id += 1;
        let hashes: Vec<B256> = blocks.iter().filter_map(|at| self.parts.get(at.checked_sub(self.given)?)).map(|part| part.hash).collect();
        let mut data = Vec::new();
        let code = match kind {
            Kind::Headers => {
                message::encode_get_block_headers(&GetBlockHeaders { request_id: id, start: BlockId::Hash(self.next), limit: HEADERS_AT_ONCE, skip: 0, reverse: true }, &mut data);
                message::GET_BLOCK_HEADERS
            }
            Kind::Bodies => {
                message::encode_hash_request(id, &hashes, &mut data);
                message::GET_BLOCK_BODIES
            }
            Kind::Lists => {
                message::encode_hash_request(id, &hashes, &mut data);
                message::GET_BLOCK_ACCESS_LISTS
            }
        };
        self.asked.insert(id, Asked { peer, kind, blocks, since: now });
        Ask { peer, code, data }
    }

    fn missing(&mut self, peer: u64, kind: Kind, most: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for (at, part) in self.parts.iter().enumerate().take(BLOCKS_AHEAD) {
            let wants = match kind {
                Kind::Bodies => part.body.is_none() && !part.body_asked,
                _ => part.list_hash.is_some() && part.list.is_none() && !part.list_asked,
            };
            if wants && self.may_have(peer, &part.hash) {
                out.push(at + self.given);
                if out.len() == most {
                    break;
                }
            }
        }
        for at in out.iter() {
            let Some(part) = at.checked_sub(self.given).and_then(|at| self.parts.get_mut(at)) else { continue };
            match kind {
                Kind::Bodies => part.body_asked = true,
                _ => part.list_asked = true,
            }
        }
        out
    }

    pub fn asks(&mut self, peers: &[Seen], now: u64) -> Vec<Ask> {
        self.now = now;
        let mut out = Vec::new();
        if self.fate != Fate::Going || peers.is_empty() {
            return out;
        }
        self.turn = (self.turn + 1) % peers.len();
        for step in 0..peers.len() {
            let Some(peer) = peers.get((self.turn + step) % peers.len()).copied() else { continue };
            let mut room = ASKS_EACH.saturating_sub(self.asked.values().filter(|asked| asked.peer == peer.id).count());
            if !self.linked {
                let target = self.next;
                if room > 0 && self.may_have(peer.id, &target) && self.asked.is_empty() {
                    out.push(self.put(peer.id, Kind::Headers, Vec::new(), now));
                }
                continue;
            }
            for (kind, most) in [(Kind::Lists, LISTS_AT_ONCE), (Kind::Bodies, BODIES_AT_ONCE)] {
                if room == 0 || (kind == Kind::Lists && peer.version < message::ETH71) {
                    continue;
                }
                let blocks = self.missing(peer.id, kind, most);
                if !blocks.is_empty() {
                    out.push(self.put(peer.id, kind, blocks, now));
                    room -= 1;
                }
            }
        }
        out
    }

    pub fn hear(&mut self, peer: u64, code: u64, data: &[u8]) -> Heard {
        let Ok(response) = message::decode_response(data) else { return Heard::Lie };
        if self.asked.get(&response.request_id).is_none_or(|asked| asked.peer != peer) {
            return Heard::Nothing;
        }
        let Some(asked) = self.asked.remove(&response.request_id) else { return Heard::Nothing };
        let wanted = match asked.kind {
            Kind::Headers => message::BLOCK_HEADERS,
            Kind::Bodies => message::BLOCK_BODIES,
            Kind::Lists => message::BLOCK_ACCESS_LISTS,
        };
        if code != wanted {
            self.forget(asked);
            return Heard::Lie;
        }
        let mut items = Vec::new();
        let mut cursor = response.items;
        while let Some(item) = cursor.next() {
            match item {
                Ok(item) => items.push(item),
                Err(_) => {
                    self.forget(asked);
                    return Heard::Lie;
                }
            }
        }
        let heard = match asked.kind {
            Kind::Headers => self.hear_headers(&items),
            Kind::Bodies => self.hear_bodies(&asked.blocks, &items),
            Kind::Lists => self.hear_lists(&asked.blocks, &items),
        };
        let record = self.records.entry(peer).or_default();
        match heard {
            Heard::Fine => record.strikes = 0,
            Heard::Nothing if asked.kind == Kind::Headers => {
                record.without.insert(self.next, self.now);
            }
            Heard::Nothing => {
                record.without.extend(asked.blocks.iter().filter_map(|at| Some(self.parts.get(at.checked_sub(self.given)?)?.hash)).map(|hash| (hash, self.now)));
            }
            Heard::Lie => {}
        }
        self.forget(asked);
        heard
    }

    fn hear_headers(&mut self, items: &[rlp::Rlp]) -> Heard {
        if items.is_empty() {
            return Heard::Nothing;
        }
        if items.len() as u64 > HEADERS_AT_ONCE {
            return Heard::Lie;
        }
        for item in items {
            let raw = item.raw();
            let hash = keccak::keccak256(raw);
            if hash != self.next {
                return Heard::Lie;
            }
            let Ok(header) = types::decode_header(raw) else { return Heard::Lie };
            if self.parts.front().is_some_and(|child| child.number != header.number + 1) {
                self.fate = Fate::Apart;
                return Heard::Fine;
            }
            self.parts.push_front(Part {
                hash,
                number: header.number,
                header: raw.to_vec(),
                list_hash: header.block_access_list_hash,
                body: None,
                list: None,
                body_asked: false,
                list_asked: false,
            });
            self.next = header.parent_hash;
            if self.known.contains(&self.next) {
                self.linked = true;
                return Heard::Fine;
            }
            if header.number <= self.lowest {
                self.fate = Fate::Apart;
                return Heard::Fine;
            }
            if self.parts.len() >= MOST_HEADERS {
                self.fate = Fate::TooFar;
                return Heard::Fine;
            }
        }
        Heard::Fine
    }

    fn hear_bodies(&mut self, blocks: &[usize], items: &[rlp::Rlp]) -> Heard {
        if items.is_empty() {
            return Heard::Nothing;
        }
        let mut waiting = blocks.iter();
        for item in items {
            if !item.is_list() {
                return Heard::Lie;
            }
            let taken = loop {
                let Some(at) = waiting.next() else { return Heard::Lie };
                let Some(part) = at.checked_sub(self.given).and_then(|at| self.parts.get_mut(at)) else { continue };
                if part.body.is_some() || belongs(&part.header, item) {
                    break part;
                }
            };
            if taken.body.is_none() {
                taken.body = Some(item.raw().to_vec());
            }
        }
        Heard::Fine
    }

    fn hear_lists(&mut self, blocks: &[usize], items: &[rlp::Rlp]) -> Heard {
        if items.len() > blocks.len() {
            return Heard::Lie;
        }
        let mut found = false;
        for (at, item) in blocks.iter().zip(items) {
            let raw = if item.is_list() { item.raw() } else { item.payload() };
            let Some(part) = at.checked_sub(self.given).and_then(|at| self.parts.get_mut(at)) else { continue };
            if raw.is_empty() || part.list.is_some() {
                continue;
            }
            if part.list_hash != Some(keccak::keccak256(raw)) {
                return Heard::Lie;
            }
            part.list = Some(raw.to_vec());
            found = true;
        }
        if found { Heard::Fine } else { Heard::Nothing }
    }

    pub fn take(&mut self, most: usize) -> Vec<Payload> {
        let mut out = Vec::new();
        while self.linked && out.len() < most && self.parts.front().is_some_and(Part::is_whole) {
            let Some(part) = self.parts.pop_front() else { break };
            self.given += 1;
            let Ok(parent) = types::decode_header(&part.header).map(|header| header.parent_hash) else { break };
            out.push(Payload { number: part.number, hash: part.hash, parent, header: part.header, body: part.body.unwrap_or_default(), list: part.list });
        }
        if self.linked && self.parts.is_empty() {
            self.fate = Fate::Done;
        }
        out
    }
}

pub fn joined(header: &[u8], body: &rlp::Rlp) -> Vec<u8> {
    let mut raw = Vec::with_capacity(header.len() + body.payload().len() + 9);
    let whole = rlp::begin_list(&mut raw);
    raw.extend_from_slice(header);
    raw.extend_from_slice(body.payload());
    rlp::end_list(&mut raw, whole);
    raw
}

fn belongs(header: &[u8], body: &rlp::Rlp) -> bool {
    let raw = joined(header, body);
    let Ok(block) = EthBlock::decode(&raw) else { return false };
    block.ommers == 0 && block.transactions_root() == block.header.transactions_root && Some(block.withdrawals_root()) == block.header.withdrawals_root
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Made {
        hash: B256,
        header: Vec<u8>,
        body: Vec<u8>,
        list: Vec<u8>,
    }

    fn made(count: u64, listed: bool) -> Vec<Made> {
        let mut out: Vec<Made> = Vec::new();
        for number in 1..=count {
            let mut transaction = vec![2u8];
            let inner = rlp::begin_list(&mut transaction);
            rlp::encode_u64(&mut transaction, number);
            rlp::end_list(&mut transaction, inner);
            let mut list = Vec::new();
            let inner = rlp::begin_list(&mut list);
            rlp::encode_u64(&mut list, number);
            rlp::end_list(&mut list, inner);
            let root = types::ordered_trie_root(&[transaction.as_slice()]);
            let header = types::Header {
                parent_hash: out.last().map_or([7; 32], |parent| parent.hash),
                ommers_hash: keccak::keccak256(&[0xc0]),
                beneficiary: [0; 20],
                state_root: [1; 32],
                transactions_root: root,
                receipts_root: [2; 32],
                logs_bloom: [0; 256],
                difficulty: u256::U256::ZERO,
                number,
                gas_limit: 30_000_000,
                gas_used: 21_000,
                timestamp: number * 12,
                extra_data: &[],
                mix_hash: [0; 32],
                nonce: [0; 8],
                base_fee: Some(u256::U256::from_u64(7)),
                withdrawals_root: Some(types::ordered_trie_root(&[])),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some([3; 32]),
                requests_hash: Some([4; 32]),
                block_access_list_hash: if listed { Some(keccak::keccak256(&list)) } else { None },
                slot_number: if listed { Some(number) } else { None },
            };
            let mut raw = Vec::new();
            header.encode(&mut raw);
            let mut body = Vec::new();
            let whole = rlp::begin_list(&mut body);
            let transactions = rlp::begin_list(&mut body);
            rlp::encode_bytes(&mut body, &transaction);
            rlp::end_list(&mut body, transactions);
            body.extend_from_slice(&[0xc0, 0xc0]);
            rlp::end_list(&mut body, whole);
            out.push(Made { hash: keccak::keccak256(&raw), header: raw, body, list });
        }
        out
    }

    fn hashes_of(data: &[u8]) -> (u64, Vec<B256>) {
        let request = message::decode_hash_request(data).unwrap();
        let mut hashes = request.hashes;
        (request.request_id, std::iter::from_fn(|| hashes.next()).map(|hash| hash.unwrap()).collect())
    }

    fn honest(chain: &[Made], ask: &Ask, most: usize, spoil: Option<Kind>) -> (u64, Vec<u8>) {
        let find = |hash: &B256| chain.iter().position(|block| block.hash == *hash);
        let mut items: Vec<Vec<u8>> = Vec::new();
        let (code, id) = match ask.code {
            message::GET_BLOCK_HEADERS => {
                let request = message::decode_get_block_headers(&ask.data).unwrap();
                assert!(request.reverse && request.skip == 0);
                let BlockId::Hash(hash) = request.start else { panic!("by number") };
                if let Some(at) = find(&hash) {
                    items.extend(chain[..=at].iter().rev().take(most.min(request.limit as usize)).map(|block| block.header.clone()));
                }
                (message::BLOCK_HEADERS, request.request_id)
            }
            message::GET_BLOCK_BODIES => {
                let (id, hashes) = hashes_of(&ask.data);
                items.extend(hashes.iter().filter_map(find).take(most).map(|at| chain[at].body.clone()));
                (message::BLOCK_BODIES, id)
            }
            _ => {
                let (id, hashes) = hashes_of(&ask.data);
                items.extend(hashes.iter().take(most).map(|hash| find(hash).map_or(vec![0x80], |at| chain[at].list.clone())));
                (message::BLOCK_ACCESS_LISTS, id)
            }
        };
        let hurt = matches!((spoil, code), (Some(Kind::Headers), message::BLOCK_HEADERS) | (Some(Kind::Bodies), message::BLOCK_BODIES) | (Some(Kind::Lists), message::BLOCK_ACCESS_LISTS));
        if let Some(last) = items.last_mut().filter(|_| hurt) {
            let at = last.len() - if code == message::BLOCK_BODIES { 3 } else { 1 };
            last[at] ^= 1;
        }
        let views: Vec<&[u8]> = items.iter().map(Vec::as_slice).collect();
        let mut data = Vec::new();
        message::encode_response(id, &views, &mut data);
        (code, data)
    }

    fn run(chain: &[Made], known: usize, listed: bool, spoil: Option<Kind>) -> (Vec<Payload>, Vec<u64>) {
        let mut quest = BlockFetch::new(chain.last().unwrap().hash, [chain[known].hash].into_iter().collect(), 0, 100);
        let mut peers = vec![Seen { id: 1, version: 71 }, Seen { id: 2, version: if listed { 71 } else { 69 } }, Seen { id: 3, version: 71 }];
        let mut out = Vec::new();
        let mut liars = Vec::new();
        for round in 0..400u64 {
            for ask in quest.asks(&peers, round * 10) {
                let (code, data) = honest(chain, &ask, 9, spoil.filter(|_| ask.peer == 1));
                match quest.hear(ask.peer, code, &data) {
                    Heard::Lie => {
                        liars.push(ask.peer);
                        quest.lost(ask.peer);
                        peers.retain(|peer| peer.id != ask.peer);
                    }
                    Heard::Nothing | Heard::Fine => {}
                }
            }
            out.extend(quest.take(5));
            if quest.fate() != Fate::Going {
                break;
            }
        }
        assert_eq!(quest.fate(), Fate::Done);
        (out, liars)
    }

    #[test]
    fn the_way_back_to_a_known_block_is_found_and_walked_forth() {
        for listed in [false, true] {
            let chain = made(60, listed);
            let (blocks, liars) = run(&chain, 20, listed, None);
            assert!(liars.is_empty());
            assert_eq!(blocks.iter().map(|block| block.number).collect::<Vec<u64>>(), (22..=60).collect::<Vec<u64>>());
            for (block, made) in blocks.iter().zip(&chain[21..]) {
                assert!(block.hash == made.hash && block.header == made.header && block.body == made.body);
                assert_eq!(block.list, listed.then(|| made.list.clone()));
            }
        }
    }

    #[test]
    fn a_peer_that_lies_is_named_and_its_part_comes_from_another() {
        let chain = made(60, true);
        for kind in [Kind::Headers, Kind::Bodies, Kind::Lists] {
            let (blocks, liars) = run(&chain, 20, true, Some(kind));
            assert_eq!(liars, [1], "{:?}", kind);
            assert_eq!(blocks.len(), 39);
            assert!(blocks.iter().zip(&chain[21..]).all(|(block, made)| block.body == made.body && block.list.as_ref() == Some(&made.list)));
        }
    }

    #[test]
    fn a_chain_that_does_not_meet_ours_is_told_apart() {
        let chain = made(30, false);
        let mut quest = BlockFetch::new(chain[29].hash, [[9; 32]].into_iter().collect(), 10, 100);
        let peers = [Seen { id: 1, version: 69 }];
        while quest.fate() == Fate::Going {
            for ask in quest.asks(&peers, 0) {
                let (code, data) = honest(&chain, &ask, 9, None);
                assert_eq!(quest.hear(ask.peer, code, &data), Heard::Fine);
            }
        }
        assert_eq!(quest.fate(), Fate::Apart);
        assert!(quest.take(9).is_empty());
    }

    #[test]
    fn peers_that_have_a_block_only_later_are_asked_again() {
        let chain = made(30, true);
        let peers = [Seen { id: 1, version: 71 }, Seen { id: 2, version: 71 }];
        for late in [Kind::Headers, Kind::Bodies, Kind::Lists] {
            let code = match late {
                Kind::Headers => message::GET_BLOCK_HEADERS,
                Kind::Bodies => message::GET_BLOCK_BODIES,
                Kind::Lists => message::GET_BLOCK_ACCESS_LISTS,
            };
            let mut quest = BlockFetch::new(chain[29].hash, [chain[19].hash].into_iter().collect(), 0, 100);
            let (mut blocks, mut refusals, mut now) = (Vec::new(), 0, 0);
            while quest.fate() == Fate::Going {
                for ask in quest.asks(&peers, now) {
                    let empty = ask.code == code && now < 5_000;
                    let (code, data) = honest(if empty { &[] } else { &chain }, &ask, 9, None);
                    let heard = quest.hear(ask.peer, code, &data);
                    assert_eq!(heard, if empty { Heard::Nothing } else { Heard::Fine });
                    refusals += usize::from(empty);
                }
                assert!(quest.late(now).is_empty());
                blocks.extend(quest.take(50));
                now += 100;
                assert!(now < 8_000, "{:?} never came", late);
            }
            assert_eq!(quest.fate(), Fate::Done);
            assert_eq!(blocks.iter().map(|block| block.number).collect::<Vec<u64>>(), (21..=30).collect::<Vec<u64>>());
            assert_eq!(refusals, 4, "{:?}", late);
        }
    }

    #[test]
    fn one_search_after_another_begins_with_another_peer() {
        let chain = made(3, false);
        let peers: Vec<Seen> = (1..=7).map(|id| Seen { id, version: 69 }).collect();
        let mut first = Vec::new();
        for id in 100..107 {
            let mut quest = BlockFetch::new(chain[2].hash, [chain[0].hash].into_iter().collect(), 0, id);
            let asks = quest.asks(&peers, 0);
            assert_eq!(asks.len(), 1);
            first.push(asks[0].peer);
        }
        first.sort();
        assert_eq!(first, [1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn silence_costs_a_peer_its_place() {
        let chain = made(5, false);
        let mut quest = BlockFetch::new(chain[4].hash, [chain[0].hash].into_iter().collect(), 0, 100);
        let peers = [Seen { id: 1, version: 69 }];
        let mut useless = Vec::new();
        for round in 0..u64::from(STRIKES) {
            assert_eq!(quest.asks(&peers, round * 10_000).len(), 1);
            assert!(quest.asks(&peers, round * 10_000).is_empty());
            useless = quest.late(round * 10_000 + PATIENCE_MS + 1);
        }
        assert_eq!(useless, [1]);
        let (code, data) = honest(&chain, &quest.asks(&peers, 99_000)[0], 9, None);
        assert_eq!(quest.hear(2, code, &data), Heard::Nothing);
        assert_eq!(quest.hear(1, code, &data), Heard::Fine);
    }
}
