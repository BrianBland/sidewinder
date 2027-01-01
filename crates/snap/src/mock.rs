use crate::account;
use crate::account::Account;
use crate::account::EMPTY_CODE_HASH;
use crate::account::EMPTY_ROOT;
use crate::message as wire;
use crate::stream::below;
use crate::sync::{Config, Dropped, Engine, Pivot};
use crate::work::Worker;
use keccak::keccak256;
use trie::HashBuilder;

const ZERO: [u8; 32] = [0u8; 32];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub key: [u8; 32],
    pub number: [u8; 32],
    pub value: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Entry {
    pub key: [u8; 32],
    pub address: [u8; 20],
    pub account: Account,
    pub slots: Vec<Slot>,
}

#[derive(Clone)]
pub struct Touch {
    pub key: [u8; 32],
    pub address: [u8; 20],
    pub account: Option<Account>,
    pub slots: Vec<Slot>,
    pub code: Option<Vec<u8>>,
}

pub struct Block {
    pub number: u64,
    pub hash: [u8; 32],
    pub root: [u8; 32],
    pub header: Vec<u8>,
    pub list: Vec<u8>,
    pub touches: Vec<Touch>,
    pub entries: Vec<Entry>,
}

pub struct World {
    pub blocks: Vec<Block>,
    pub window: u64,
    pub base: u64,
    codes: Vec<([u8; 32], Vec<u8>)>,
    entries: Vec<Entry>,
    touches: Vec<Touch>,
}

pub fn word(value: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[24..32].copy_from_slice(&value.to_be_bytes());
    out
}

pub fn address(index: u64) -> [u8; 20] {
    let hash = keccak256(&index.to_be_bytes());
    let mut out = [0u8; 20];
    out.copy_from_slice(&hash[0..20]);
    out
}

fn trimmed(value: &[u8; 32]) -> &[u8] {
    &value[value.iter().take_while(|byte| **byte == 0).count()..]
}

pub fn slot_body(value: &[u8; 32], out: &mut Vec<u8>) {
    rlp::encode_bytes(out, trimmed(value));
}

fn place<T>(items: &[T], key: &[u8; 32], key_of: impl Fn(&T) -> &[u8; 32]) -> Result<usize, usize> {
    let at = items.partition_point(|item| below(key_of(item), key));
    if items.get(at).is_some_and(|item| key_of(item) == key) { Ok(at) } else { Err(at) }
}

fn find(entries: &[Entry], key: &[u8; 32]) -> Result<usize, usize> {
    place(entries, key, |entry| &entry.key)
}

fn find_slot(slots: &[Slot], key: &[u8; 32]) -> Result<usize, usize> {
    place(slots, key, |slot| &slot.key)
}

fn encoded(encode: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    encode(&mut out);
    out
}

fn slot_pairs(slots: &[Slot]) -> Vec<([u8; 32], Vec<u8>)> {
    slots.iter().map(|slot| (slot.key, encoded(|out| slot_body(&slot.value, out)))).collect()
}

fn account_pairs(entries: &[Entry]) -> Vec<([u8; 32], Vec<u8>)> {
    entries.iter().map(|entry| (entry.key, encoded(|out| account::encode_full(&entry.account, out)))).collect()
}

fn root_of(pairs: &[([u8; 32], Vec<u8>)]) -> [u8; 32] {
    let mut builder = HashBuilder::new();
    for (key, body) in pairs.iter() {
        builder.add_leaf(key.as_slice(), body.as_slice()).expect("leaves in order");
    }
    builder.root()
}

fn prove(pairs: &[([u8; 32], Vec<u8>)], targets: &[[u8; 32]]) -> Vec<Vec<u8>> {
    let slices: Vec<&[u8]> = targets.iter().map(|target| target.as_slice()).collect();
    let mut builder = HashBuilder::new();
    builder.set_proof_targets(slices.as_slice()).expect("targets in order");
    for (key, body) in pairs.iter() {
        builder.add_leaf(key.as_slice(), body.as_slice()).expect("leaves in order");
    }
    builder.root();
    let mut nodes: Vec<Vec<u8>> = Vec::new();
    for target in slices.iter() {
        let mut found: Vec<&[u8]> = Vec::new();
        builder.proof().proof_for(target, &mut found);
        for node in found.iter() {
            if !nodes.iter().any(|known| known.as_slice() == *node) {
                nodes.push(node.to_vec());
            }
        }
    }
    nodes
}

fn put_proof(out: &mut Vec<u8>, nodes: &[Vec<u8>]) {
    let slices: Vec<&[u8]> = nodes.iter().map(|node| node.as_slice()).collect();
    wire::put_blobs(out, slices.as_slice());
}

fn header_of(parent: &[u8; 32], root: &[u8; 32], number: u64, list_hash: &[u8; 32]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let marker = rlp::begin_list(&mut out);
    rlp::encode_bytes(&mut out, parent);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_bytes(&mut out, &[0u8; 20]);
    rlp::encode_bytes(&mut out, root);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_bytes(&mut out, &[0u8; 256]);
    rlp::encode_u64(&mut out, 0);
    rlp::encode_u64(&mut out, number);
    rlp::encode_u64(&mut out, 60_000_000);
    rlp::encode_u64(&mut out, 0);
    rlp::encode_u64(&mut out, 1_800_000_000 + 12 * number);
    rlp::encode_bytes(&mut out, &[]);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_bytes(&mut out, &[0u8; 8]);
    rlp::encode_u64(&mut out, 7);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_u64(&mut out, 0);
    rlp::encode_u64(&mut out, 0);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_bytes(&mut out, &ZERO);
    rlp::encode_bytes(&mut out, list_hash);
    rlp::encode_u64(&mut out, number);
    rlp::end_list(&mut out, marker);
    out
}

fn plain_list(touches: &[Touch]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let marker = rlp::begin_list(&mut out);
    for touch in touches.iter() {
        let entry = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, &touch.address);
        match &touch.account {
            Some(value) => account::encode_slim(value, &mut out),
            None => rlp::encode_bytes(&mut out, &[]),
        }
        let slots = rlp::begin_list(&mut out);
        for slot in touch.slots.iter() {
            rlp::encode_bytes(&mut out, &slot.number);
            rlp::encode_bytes(&mut out, trimmed(&slot.value));
        }
        rlp::end_list(&mut out, slots);
        rlp::end_list(&mut out, entry);
    }
    rlp::end_list(&mut out, marker);
    out
}

impl World {
    pub fn new(window: u64, base: u64) -> World {
        World { blocks: Vec::new(), window: window, base: base, codes: Vec::new(), entries: Vec::new(), touches: Vec::new() }
    }

    fn touch(&mut self, address: &[u8; 20]) -> &mut Touch {
        let at = match self.touches.iter().position(|touch| touch.address == *address) {
            Some(at) => at,
            None => {
                self.touches.push(Touch { key: keccak256(address), address: *address, account: None, slots: Vec::new(), code: None });
                self.touches.len() - 1
            }
        };
        &mut self.touches[at]
    }

    fn entry(&mut self, address: &[u8; 20]) -> &mut Entry {
        let key = keccak256(address);
        let at = match find(self.entries.as_slice(), &key) {
            Ok(at) => at,
            Err(at) => {
                let fresh = Account { nonce: 0, balance: ZERO, storage_root: EMPTY_ROOT, code_hash: EMPTY_CODE_HASH };
                self.entries.insert(at, Entry { key: key, address: *address, account: fresh, slots: Vec::new() });
                at
            }
        };
        &mut self.entries[at]
    }

    pub fn exists(&self, address: &[u8; 20]) -> bool {
        find(self.entries.as_slice(), &keccak256(address)).is_ok()
    }

    pub fn slot_numbers(&self, address: &[u8; 20]) -> Vec<[u8; 32]> {
        match find(self.entries.as_slice(), &keccak256(address)) {
            Ok(at) => self.entries[at].slots.iter().map(|slot| slot.number).collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn set_balance(&mut self, address: &[u8; 20], balance: u64, nonce: u64) {
        let account = &mut self.entry(address).account;
        account.balance = word(balance);
        account.nonce = nonce;
        self.touch(address);
    }

    pub fn set_code(&mut self, address: &[u8; 20], code: &[u8]) {
        let hash = keccak256(code);
        let account = &mut self.entry(address).account;
        account.code_hash = hash;
        account.nonce = account.nonce.max(1);
        if self.code(&hash).is_none() {
            self.codes.push((hash, code.to_vec()));
        }
        self.touch(address).code = Some(code.to_vec());
    }

    pub fn set_slot(&mut self, address: &[u8; 20], number: &[u8; 32], value: &[u8; 32]) {
        let slot = Slot { key: keccak256(number), number: *number, value: *value };
        let slots = &mut self.entry(address).slots;
        match (find_slot(slots.as_slice(), &slot.key), *value == ZERO) {
            (Ok(at), true) => {
                slots.remove(at);
            }
            (Ok(at), false) => slots[at] = slot,
            (Err(at), false) => slots.insert(at, slot),
            (Err(_), true) => {}
        }
        let touched = &mut self.touch(address).slots;
        match touched.iter().position(|known| known.key == slot.key) {
            Some(at) => touched[at] = slot,
            None => touched.push(slot),
        }
    }

    pub fn clear_slots(&mut self, address: &[u8; 20]) {
        for number in self.slot_numbers(address) {
            self.set_slot(address, &number, &ZERO);
        }
    }

    pub fn destroy(&mut self, address: &[u8; 20]) {
        self.clear_slots(address);
        if let Ok(at) = find(self.entries.as_slice(), &keccak256(address)) {
            self.entries.remove(at);
        }
        self.touch(address);
    }

    pub fn pending(&self) -> &[Touch] {
        self.touches.as_slice()
    }

    pub fn settle(&mut self) {
        for touch in self.touches.iter_mut() {
            touch.account = match find(self.entries.as_slice(), &touch.key) {
                Ok(at) => {
                    let entry = &mut self.entries[at];
                    entry.account.storage_root = root_of(slot_pairs(entry.slots.as_slice()).as_slice());
                    Some(entry.account)
                }
                Err(_) => None,
            };
        }
    }

    pub fn seal(&mut self, list: Option<Vec<u8>>) -> u64 {
        self.settle();
        let touches = core::mem::take(&mut self.touches);
        let root = root_of(account_pairs(self.entries.as_slice()).as_slice());
        let number = self.base + self.blocks.len() as u64;
        let parent = match self.blocks.last() {
            Some(block) => block.hash,
            None => ZERO,
        };
        let list = match list {
            Some(list) => list,
            None => plain_list(touches.as_slice()),
        };
        let header = header_of(&parent, &root, number, &keccak256(list.as_slice()));
        let hash = keccak256(header.as_slice());
        self.blocks.push(Block { number: number, hash: hash, root: root, header: header, list: list, touches: touches, entries: self.entries.clone() });
        number
    }

    pub fn head(&self) -> &Block {
        &self.blocks[self.blocks.len() - 1]
    }

    pub fn block(&self, number: u64) -> &Block {
        &self.blocks[(number - self.base) as usize]
    }

    fn code(&self, hash: &[u8; 32]) -> Option<&[u8]> {
        self.codes.iter().find(|(known, _)| known == hash).map(|(_, code)| code.as_slice())
    }

    fn served(&self, root: &[u8; 32], behind: u64) -> Option<&Block> {
        let newest = self.blocks.len().saturating_sub(behind as usize);
        self.blocks[..newest].iter().rev().take(self.window as usize).find(|block| block.root == *root)
    }

    fn by_hash(&self, hash: &[u8; 32]) -> Option<usize> {
        self.blocks.iter().position(|block| block.hash == *hash)
    }

    fn account_range(&self, payload: &[u8], cap: u64, behind: u64) -> Option<Vec<u8>> {
        let request = wire::decode_get_account_range(payload).ok()?;
        let mut out: Vec<u8> = Vec::new();
        let (marker, list) = wire::begin_entries(request.request_id, &mut out);
        let Some(block) = self.served(&request.root, behind) else {
            rlp::end_list(&mut out, list);
            wire::put_blobs(&mut out, &[]);
            rlp::end_list(&mut out, marker);
            return Some(out);
        };
        let entries = block.entries.as_slice();
        let first = entries.partition_point(|entry| entry.key < request.origin);
        let (mut size, mut last) = (0, None);
        for entry in entries[first..].iter() {
            let slim = encoded(|out| account::encode_slim(&entry.account, out));
            wire::put_account(&mut out, &entry.key, slim.as_slice());
            size += 34 + slim.len() as u64;
            last = Some(entry.key);
            if size >= request.bytes.min(cap) || !below(&entry.key, &request.limit) {
                break;
            }
        }
        rlp::end_list(&mut out, list);
        if request.origin == ZERO && last == entries.last().map(|entry| entry.key) {
            wire::put_blobs(&mut out, &[]);
        } else {
            let targets: Vec<[u8; 32]> = [request.origin].into_iter().chain(last).collect();
            put_proof(&mut out, prove(account_pairs(entries).as_slice(), targets.as_slice()).as_slice());
        }
        rlp::end_list(&mut out, marker);
        Some(out)
    }

    fn storage_ranges(&self, payload: &[u8], cap: u64, behind: u64) -> Option<Vec<u8>> {
        let request = wire::decode_get_storage_ranges(payload).ok()?;
        let mut out: Vec<u8> = Vec::new();
        let marker = rlp::begin_list(&mut out);
        rlp::encode_u64(&mut out, request.request_id);
        let lists = rlp::begin_list(&mut out);
        let mut nodes: Vec<Vec<u8>> = Vec::new();
        let entries = match self.served(&request.root, behind) {
            Some(block) => block.entries.as_slice(),
            None => &[],
        };
        let (budget, mut size) = (request.bytes.min(cap), 0);
        let mut accounts = request.accounts;
        for at in core::iter::from_fn(|| accounts.next()?.ok()).map_while(|key| find(entries, &key).ok()) {
            let slots = entries[at].slots.as_slice();
            let first = slots.partition_point(|slot| slot.key < request.origin);
            let list = rlp::begin_list(&mut out);
            let mut last = None;
            for slot in slots[first..].iter() {
                let body = encoded(|out| slot_body(&slot.value, out));
                wire::put_entry(&mut out, &slot.key, body.as_slice());
                size += 34 + body.len() as u64;
                last = Some(slot.key);
                if size >= budget || !below(&slot.key, &request.limit) {
                    break;
                }
            }
            rlp::end_list(&mut out, list);
            let cut = last.is_some() && last != slots.last().map(|slot| slot.key);
            if request.origin != ZERO || cut {
                let targets: Vec<[u8; 32]> = [request.origin].into_iter().chain(last).collect();
                nodes = prove(slot_pairs(slots).as_slice(), targets.as_slice());
                break;
            }
            if size >= budget {
                break;
            }
        }
        rlp::end_list(&mut out, lists);
        put_proof(&mut out, nodes.as_slice());
        rlp::end_list(&mut out, marker);
        Some(out)
    }

    fn byte_codes(&self, payload: &[u8], cap: u64) -> Option<Vec<u8>> {
        let mut request = wire::decode_hash_request(payload).ok()?;
        let mut found: Vec<&[u8]> = Vec::new();
        let mut size: u64 = 0;
        while let Some(Ok(hash)) = request.hashes.next() {
            if let Some(code) = self.code(&hash) {
                found.push(code);
                size += code.len() as u64;
            }
            if size >= request.bytes.min(cap) {
                break;
            }
        }
        Some(encoded(|out| wire::encode_blobs(request.request_id, found.as_slice(), out)))
    }

    fn lists(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let mut request = wire::decode_hash_request(payload).ok()?;
        let mut found: Vec<&[u8]> = Vec::new();
        while let Some(Ok(hash)) = request.hashes.next() {
            found.push(match self.by_hash(&hash) {
                Some(at) => self.blocks[at].list.as_slice(),
                None => &[],
            });
        }
        Some(encoded(|out| wire::encode_block_access_lists(request.request_id, found.as_slice(), out)))
    }

    fn headers(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let mut fields = rlp::decode_exact(payload).ok()?.items().ok()?;
        let request_id = fields.next()?.ok()?.as_u64().ok()?;
        let mut parts = fields.next()?.ok()?.items().ok()?;
        let start = parts.next()?.ok()?.as_hash().ok()?;
        let count = parts.next()?.ok()?.as_u64().ok()?;
        let found: Vec<&[u8]> = self.blocks.iter().rev().skip_while(|block| block.hash != start).take(count as usize).map(|block| block.header.as_slice()).collect();
        Some(encoded(|out| wire::encode_block_access_lists(request_id, found.as_slice(), out)))
    }

    pub fn serve(&self, snap: bool, code: u64, payload: &[u8], cap: u64, behind: u64) -> Option<(u64, Vec<u8>)> {
        Some(match (snap, code) {
            (true, wire::GET_ACCOUNT_RANGE) => (wire::ACCOUNT_RANGE, self.account_range(payload, cap, behind)?),
            (true, wire::GET_STORAGE_RANGES) => (wire::STORAGE_RANGES, self.storage_ranges(payload, cap, behind)?),
            (true, wire::GET_BYTE_CODES) => (wire::BYTE_CODES, self.byte_codes(payload, cap)?),
            (true, wire::GET_BLOCK_ACCESS_LISTS) => (wire::BLOCK_ACCESS_LISTS, self.lists(payload)?),
            (false, wire::ETH_GET_BLOCK_HEADERS) => (wire::ETH_BLOCK_HEADERS, self.headers(payload)?),
            _ => return None,
        })
    }
}

pub const LIE_DROP: u8 = 0;
pub const LIE_FLIP: u8 = 1;

fn without_the_middle(reply: &[u8]) -> Option<Vec<u8>> {
    let range = wire::decode_account_range(reply).ok()?;
    let mut entries = range.accounts;
    let mut all: Vec<([u8; 32], &[u8])> = Vec::new();
    while let Some(Ok(entry)) = entries.next() {
        all.push(entry);
    }
    let mut proof: Vec<&[u8]> = Vec::new();
    range.proof.collect(&mut proof).ok()?;
    if all.len() < 3 {
        return None;
    }
    all.remove(all.len() / 2);
    let mut out: Vec<u8> = Vec::new();
    let (marker, list) = wire::begin_entries(range.request_id, &mut out);
    for (key, body) in all.iter() {
        wire::put_account(&mut out, key, body);
    }
    rlp::end_list(&mut out, list);
    wire::put_blobs(&mut out, proof.as_slice());
    rlp::end_list(&mut out, marker);
    Some(out)
}

fn tamper(snap: bool, code: u64, reply: &[u8], kind: u8) -> Vec<u8> {
    let short = if kind == LIE_DROP && snap && code == wire::ACCOUNT_RANGE { without_the_middle(reply) } else { None };
    if let Some(short) = short {
        return short;
    }
    let mut out = reply.to_vec();
    if out.len() > 16 {
        let at = out.len() - 1 - (out.len() / 3);
        out[at] ^= 0x01;
    }
    out
}

pub struct Dice(u64);

impl Dice {
    pub fn new(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for byte in out.iter_mut() {
            *byte = (self.next() >> 24) as u8;
        }
    }
}

fn code_of(index: u64) -> Vec<u8> {
    let mut code = vec![0x60u8; 40 + (index % 90) as usize];
    code[0..8].copy_from_slice(&index.to_be_bytes());
    code
}

pub fn fill_slots(world: &mut World, dice: &mut Dice, address: &[u8; 20], count: usize) {
    for _ in 0..count {
        let mut number = [0u8; 32];
        dice.fill(&mut number);
        let mut value = [0u8; 32];
        let width = 1 + dice.below(32);
        dice.fill(&mut value[32 - width..]);
        if value[32 - width] == 0 {
            value[32 - width] = 1;
        }
        world.set_slot(address, &number, &value);
    }
}

pub struct Town {
    pub plain: Vec<[u8; 20]>,
    pub contracts: Vec<[u8; 20]>,
    pub mediums: Vec<[u8; 20]>,
    pub larges: Vec<[u8; 20]>,
    next: u64,
}

impl Town {
    pub fn found(world: &mut World, dice: &mut Dice, sizes: [usize; 4], large_slots: usize) -> Town {
        let [plain, contracts, mediums, larges] = sizes;
        let mut town = Town { plain: Vec::new(), contracts: Vec::new(), mediums: Vec::new(), larges: Vec::new(), next: 0 };
        for _ in 0..plain {
            let address = town.settler();
            world.set_balance(&address, 1 + dice.next() % 1_000_000, dice.next() % 50);
            town.plain.push(address);
        }
        for index in 0..contracts {
            let address = town.settler();
            world.set_balance(&address, dice.next() % 1000, 1);
            world.set_code(&address, code_of((index % 23) as u64).as_slice());
            if index % 5 != 0 {
                let count = if index % 17 == 3 { 150 + dice.below(200) } else { 1 + dice.below(30) };
                fill_slots(world, dice, &address, count);
            }
            town.contracts.push(address);
        }
        for index in 0..mediums {
            let address = town.settler();
            world.set_code(&address, code_of(1000 + index as u64).as_slice());
            let count = 1100 + dice.below(500);
            fill_slots(world, dice, &address, count);
            town.mediums.push(address);
        }
        for index in 0..larges {
            let address = town.settler();
            world.set_code(&address, code_of(2000 + index as u64).as_slice());
            fill_slots(world, dice, &address, large_slots);
            town.larges.push(address);
        }
        town
    }

    fn settler(&mut self) -> [u8; 20] {
        self.next += 1;
        address(self.next - 1)
    }

    pub fn busy_block(&mut self, world: &mut World, dice: &mut Dice, round: u64) {
        for _ in 0..8 {
            if let Some(address) = living(world, dice, &self.plain) {
                world.set_balance(&address, 1 + dice.next() % 1_000_000, 1 + dice.next() % 90);
            }
        }
        for _ in 0..4 {
            if let Some(address) = living(world, dice, &self.contracts) {
                fill_slots(world, dice, &address, 2);
                change_slots(world, dice, &address, &[ZERO, word(round + 5)]);
            }
        }
        let moved = word(round * 7 + 1);
        for address in self.mediums.iter().chain(self.larges.iter()).filter(|address| world.exists(address)).copied().collect::<Vec<_>>() {
            fill_slots(world, dice, &address, 3);
            change_slots(world, dice, &address, &[moved, moved, moved, ZERO]);
        }
        if round % 3 == 0 {
            let address = self.settler();
            world.set_balance(&address, 5, 1);
            world.set_code(&address, code_of(5000 + round).as_slice());
            fill_slots(world, dice, &address, 6);
            self.contracts.push(address);
        }
        let doomed = match round % 4 {
            1 => living(world, dice, &self.plain),
            3 => living(world, dice, &self.contracts),
            _ => None,
        };
        if let Some(address) = doomed {
            world.destroy(&address);
        }
        let emptied = if round % 5 == 2 { living(world, dice, &self.contracts) } else { None };
        if let Some(address) = emptied {
            world.clear_slots(&address);
        }
    }
}

fn living(world: &World, dice: &mut Dice, among: &[[u8; 20]]) -> Option<[u8; 20]> {
    Some(among[dice.below(among.len())]).filter(|address| world.exists(address))
}

fn change_slots(world: &mut World, dice: &mut Dice, address: &[u8; 20], values: &[[u8; 32]]) {
    let numbers = world.slot_numbers(address);
    if numbers.len() > 3 {
        for value in values {
            world.set_slot(address, &numbers[dice.below(numbers.len())], value);
        }
    }
}

pub struct Peer {
    pub id: u64,
    pub delay: u64,
    pub cap: u64,
    pub lie: Option<(u8, u64)>,
    pub behind: u64,
    pub replies: u64,
    pub alive: bool,
}

impl Peer {
    fn answer(&mut self, world: &World, snap: bool, code: u64, payload: &[u8]) -> Option<(u64, Vec<u8>)> {
        let (code, reply) = world.serve(snap, code, payload, self.cap, self.behind)?;
        self.replies += 1;
        match self.lie {
            Some((kind, every)) if self.replies % every == 0 => Some((code, tamper(snap, code, reply.as_slice(), kind))),
            Some(_) | None => Some((code, reply)),
        }
    }
}

pub fn fair(id: u64, delay: u64) -> Peer {
    Peer { id: id, delay: delay, cap: u64::MAX, lie: None, behind: 0, replies: 0, alive: true }
}

pub struct Wire {
    pub world: World,
    pub peers: Vec<Peer>,
    pub engine: Engine,
    worker: Worker,
    pub now: u64,
    pub waiting: Vec<(u64, u64, bool, u64, Vec<u8>)>,
    pub dropped: Vec<Dropped>,
}

impl Wire {
    pub fn new(world: World, peers: Vec<Peer>, config: Config) -> Wire {
        let head = world.head();
        let engine = Engine::new(config, Pivot { number: head.number, hash: head.hash });
        let mut wire = Wire { world: world, peers: peers, engine: engine, worker: Worker::new(config.rules), now: 1000, waiting: Vec::new(), dropped: Vec::new() };
        wire.greet();
        wire
    }

    pub fn greet(&mut self) {
        for peer in self.peers.iter().filter(|peer| peer.alive) {
            self.engine.peer_ready(peer.id);
        }
    }

    pub fn pivot(&mut self) {
        let head = self.world.head();
        self.engine.pivot(Pivot { number: head.number, hash: head.hash });
    }

    pub fn step(&mut self) {
        self.now += 10;
        self.engine.poll(self.now);
        for send in self.engine.take_sends() {
            let peer = self.peers.iter_mut().find(|peer| peer.id == send.peer).unwrap();
            if !peer.alive {
                continue;
            }
            if let Some((code, reply)) = peer.answer(&self.world, send.snap, send.code, send.payload.as_slice()) {
                self.waiting.push((self.now + peer.delay, send.peer, send.snap, code, reply));
            }
        }
        let mut index = 0;
        while index < self.waiting.len() {
            if self.waiting[index].0 > self.now {
                index += 1;
                continue;
            }
            let (_, peer, snap, code, data) = self.waiting.remove(index);
            if let Some(job) = self.engine.reply(peer, snap, code, data) {
                let done = job.run(&mut self.worker);
                self.engine.done(done, self.now);
            }
        }
        for dropped in self.engine.take_drops() {
            self.peers.iter_mut().find(|peer| peer.id == dropped.peer).unwrap().alive = false;
            self.dropped.push(dropped);
        }
    }
}
