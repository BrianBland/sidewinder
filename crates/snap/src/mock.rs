use crate::account;
use crate::account::Account;
use crate::account::EMPTY_CODE_HASH;
use crate::account::EMPTY_ROOT;
use crate::message as wire;
use crate::stream::below;
use keccak::keccak256;
use trie::HashBuilder;

const ZERO: [u8; 32] = [0u8; 32];
const LAST: [u8; 32] = [0xffu8; 32];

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
    let mut start: usize = 0;
    while start < 32 && value[start] == 0 {
        start += 1;
    }
    &value[start..32]
}

pub fn slot_body(value: &[u8; 32], out: &mut Vec<u8>) {
    rlp::encode_bytes(out, trimmed(value));
}

fn find(entries: &[Entry], key: &[u8; 32]) -> Result<usize, usize> {
    let mut low: usize = 0;
    let mut high = entries.len();
    while low < high {
        let middle = low + (high - low) / 2;
        if entries[middle].key == *key {
            return Ok(middle);
        }
        if below(&entries[middle].key, key) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Err(low)
}

fn find_slot(slots: &[Slot], key: &[u8; 32]) -> Result<usize, usize> {
    let mut low: usize = 0;
    let mut high = slots.len();
    while low < high {
        let middle = low + (high - low) / 2;
        if slots[middle].key == *key {
            return Ok(middle);
        }
        if below(&slots[middle].key, key) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Err(low)
}

fn slot_pairs(slots: &[Slot]) -> Vec<([u8; 32], Vec<u8>)> {
    let mut pairs: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(slots.len());
    let mut index: usize = 0;
    while index < slots.len() {
        let mut body: Vec<u8> = Vec::new();
        slot_body(&slots[index].value, &mut body);
        pairs.push((slots[index].key, body));
        index += 1;
    }
    pairs
}

fn account_pairs(entries: &[Entry]) -> Vec<([u8; 32], Vec<u8>)> {
    let mut pairs: Vec<([u8; 32], Vec<u8>)> = Vec::with_capacity(entries.len());
    let mut index: usize = 0;
    while index < entries.len() {
        let mut body: Vec<u8> = Vec::new();
        account::encode_full(&entries[index].account, &mut body);
        pairs.push((entries[index].key, body));
        index += 1;
    }
    pairs
}

pub fn root_of(pairs: &[([u8; 32], Vec<u8>)]) -> [u8; 32] {
    let mut builder = HashBuilder::new();
    let mut index: usize = 0;
    while index < pairs.len() {
        match builder.add_leaf(pairs[index].0.as_slice(), pairs[index].1.as_slice()) {
            Ok(()) => {}
            Err(_) => return ZERO,
        }
        index += 1;
    }
    builder.root()
}

fn prove(pairs: &[([u8; 32], Vec<u8>)], targets: &[[u8; 32]]) -> Vec<Vec<u8>> {
    let mut slices: Vec<&[u8]> = Vec::new();
    let mut index: usize = 0;
    while index < targets.len() {
        slices.push(targets[index].as_slice());
        index += 1;
    }
    let mut builder = HashBuilder::new();
    let mut nodes: Vec<Vec<u8>> = Vec::new();
    if builder.set_proof_targets(slices.as_slice()).is_err() {
        return nodes;
    }
    index = 0;
    while index < pairs.len() {
        if builder.add_leaf(pairs[index].0.as_slice(), pairs[index].1.as_slice()).is_err() {
            return nodes;
        }
        index += 1;
    }
    builder.root();
    index = 0;
    while index < targets.len() {
        let mut found: Vec<&[u8]> = Vec::new();
        builder.proof().proof_for(targets[index].as_slice(), &mut found);
        let mut at: usize = 0;
        while at < found.len() {
            let mut known = false;
            let mut other: usize = 0;
            while other < nodes.len() {
                if nodes[other].as_slice() == found[at] {
                    known = true;
                }
                other += 1;
            }
            if !known {
                let mut copy: Vec<u8> = Vec::new();
                copy.extend_from_slice(found[at]);
                nodes.push(copy);
            }
            at += 1;
        }
        index += 1;
    }
    nodes
}

fn put_proof(out: &mut Vec<u8>, nodes: &[Vec<u8>]) {
    let mut slices: Vec<&[u8]> = Vec::new();
    let mut index: usize = 0;
    while index < nodes.len() {
        slices.push(nodes[index].as_slice());
        index += 1;
    }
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
    let mut index: usize = 0;
    while index < touches.len() {
        let touch = &touches[index];
        let entry = rlp::begin_list(&mut out);
        rlp::encode_bytes(&mut out, &touch.address);
        match &touch.account {
            Some(value) => account::encode_slim(value, &mut out),
            None => rlp::encode_bytes(&mut out, &[]),
        }
        let slots = rlp::begin_list(&mut out);
        let mut at: usize = 0;
        while at < touch.slots.len() {
            rlp::encode_bytes(&mut out, &touch.slots[at].number);
            rlp::encode_bytes(&mut out, trimmed(&touch.slots[at].value));
            at += 1;
        }
        rlp::end_list(&mut out, slots);
        rlp::end_list(&mut out, entry);
        index += 1;
    }
    rlp::end_list(&mut out, marker);
    out
}

impl World {
    pub fn new(window: u64, base: u64) -> World {
        World { blocks: Vec::new(), window: window, base: base, codes: Vec::new(), entries: Vec::new(), touches: Vec::new() }
    }

    fn touch(&mut self, address: &[u8; 20]) -> usize {
        let key = keccak256(address);
        let mut index: usize = 0;
        while index < self.touches.len() {
            if self.touches[index].key == key {
                return index;
            }
            index += 1;
        }
        self.touches.push(Touch { key: key, address: *address, account: None, slots: Vec::new(), code: None });
        self.touches.len() - 1
    }

    fn entry(&mut self, address: &[u8; 20]) -> usize {
        let key = keccak256(address);
        match find(self.entries.as_slice(), &key) {
            Ok(index) => index,
            Err(index) => {
                let fresh = Account { nonce: 0, balance: ZERO, storage_root: EMPTY_ROOT, code_hash: EMPTY_CODE_HASH };
                self.entries.insert(index, Entry { key: key, address: *address, account: fresh, slots: Vec::new() });
                index
            }
        }
    }

    pub fn exists(&self, address: &[u8; 20]) -> bool {
        find(self.entries.as_slice(), &keccak256(address)).is_ok()
    }

    pub fn slots_of(&self, address: &[u8; 20]) -> usize {
        match find(self.entries.as_slice(), &keccak256(address)) {
            Ok(index) => self.entries[index].slots.len(),
            Err(_) => 0,
        }
    }

    pub fn slot_numbers(&self, address: &[u8; 20]) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        match find(self.entries.as_slice(), &keccak256(address)) {
            Ok(index) => {
                let mut at: usize = 0;
                while at < self.entries[index].slots.len() {
                    out.push(self.entries[index].slots[at].number);
                    at += 1;
                }
            }
            Err(_) => {}
        }
        out
    }

    pub fn set_balance(&mut self, address: &[u8; 20], balance: u64, nonce: u64) {
        let index = self.entry(address);
        self.entries[index].account.balance = word(balance);
        self.entries[index].account.nonce = nonce;
        self.touch(address);
    }

    pub fn set_code(&mut self, address: &[u8; 20], code: &[u8]) {
        let index = self.entry(address);
        let hash = keccak256(code);
        self.entries[index].account.code_hash = hash;
        if self.entries[index].account.nonce == 0 {
            self.entries[index].account.nonce = 1;
        }
        let mut known = false;
        let mut at: usize = 0;
        while at < self.codes.len() {
            if self.codes[at].0 == hash {
                known = true;
            }
            at += 1;
        }
        let mut copy: Vec<u8> = Vec::new();
        copy.extend_from_slice(code);
        if !known {
            self.codes.push((hash, copy.clone()));
        }
        let touch = self.touch(address);
        self.touches[touch].code = Some(copy);
    }

    pub fn set_slot(&mut self, address: &[u8; 20], number: &[u8; 32], value: &[u8; 32]) {
        let index = self.entry(address);
        let key = keccak256(number);
        let slot = Slot { key: key, number: *number, value: *value };
        match find_slot(self.entries[index].slots.as_slice(), &key) {
            Ok(at) => {
                if *value == ZERO {
                    self.entries[index].slots.remove(at);
                } else {
                    self.entries[index].slots[at] = slot;
                }
            }
            Err(at) => {
                if *value != ZERO {
                    self.entries[index].slots.insert(at, slot);
                }
            }
        }
        let touch = self.touch(address);
        let mut at: usize = 0;
        while at < self.touches[touch].slots.len() {
            if self.touches[touch].slots[at].key == key {
                self.touches[touch].slots[at] = slot;
                return;
            }
            at += 1;
        }
        self.touches[touch].slots.push(slot);
    }

    pub fn clear_slots(&mut self, address: &[u8; 20]) {
        let numbers = self.slot_numbers(address);
        let mut index: usize = 0;
        while index < numbers.len() {
            self.set_slot(address, &numbers[index], &ZERO);
            index += 1;
        }
    }

    pub fn destroy(&mut self, address: &[u8; 20]) {
        self.clear_slots(address);
        let key = keccak256(address);
        match find(self.entries.as_slice(), &key) {
            Ok(index) => {
                self.entries.remove(index);
            }
            Err(_) => {}
        }
        self.touch(address);
    }

    pub fn pending(&self) -> &[Touch] {
        self.touches.as_slice()
    }

    pub fn settle(&mut self) {
        let mut index: usize = 0;
        while index < self.touches.len() {
            let key = self.touches[index].key;
            match find(self.entries.as_slice(), &key) {
                Ok(at) => {
                    let pairs = slot_pairs(self.entries[at].slots.as_slice());
                    self.entries[at].account.storage_root = root_of(pairs.as_slice());
                    self.touches[index].account = Some(self.entries[at].account);
                }
                Err(_) => self.touches[index].account = None,
            }
            index += 1;
        }
    }

    pub fn seal(&mut self, list: Option<Vec<u8>>) -> u64 {
        self.settle();
        let mut touches: Vec<Touch> = Vec::new();
        core::mem::swap(&mut touches, &mut self.touches);
        let pairs = account_pairs(self.entries.as_slice());
        let root = root_of(pairs.as_slice());
        let number = self.base + self.blocks.len() as u64;
        let parent = if self.blocks.len() == 0 { ZERO } else { self.blocks[self.blocks.len() - 1].hash };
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

    pub fn code(&self, hash: &[u8; 32]) -> Option<&[u8]> {
        let mut index: usize = 0;
        while index < self.codes.len() {
            if self.codes[index].0 == *hash {
                return Some(self.codes[index].1.as_slice());
            }
            index += 1;
        }
        None
    }

    fn served(&self, root: &[u8; 32], behind: u64) -> Option<&Block> {
        let count = self.blocks.len() as u64;
        let newest = if behind >= count { 0 } else { count - behind };
        let mut index = newest;
        while index > 0 {
            index -= 1;
            if index + self.window < newest {
                break;
            }
            if self.blocks[index as usize].root == *root {
                return Some(&self.blocks[index as usize]);
            }
        }
        None
    }

    fn by_hash(&self, hash: &[u8; 32]) -> Option<usize> {
        let mut index: usize = 0;
        while index < self.blocks.len() {
            if self.blocks[index].hash == *hash {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn account_range(&self, payload: &[u8], cap: u64, behind: u64) -> Option<Vec<u8>> {
        let request = match wire::decode_get_account_range(payload) {
            Ok(request) => request,
            Err(_) => return None,
        };
        let mut out: Vec<u8> = Vec::new();
        let (marker, list) = wire::begin_entries(request.request_id, &mut out);
        let block = match self.served(&request.root, behind) {
            Some(block) => block,
            None => {
                rlp::end_list(&mut out, list);
                wire::put_blobs(&mut out, &[]);
                rlp::end_list(&mut out, marker);
                return Some(out);
            }
        };
        let entries = block.entries.as_slice();
        let budget = if request.bytes < cap { request.bytes } else { cap };
        let first = match find(entries, &request.origin) {
            Ok(index) => index,
            Err(index) => index,
        };
        let mut at = first;
        let mut size: u64 = 0;
        let mut slim: Vec<u8> = Vec::new();
        while at < entries.len() {
            slim.clear();
            account::encode_slim(&entries[at].account, &mut slim);
            wire::put_account(&mut out, &entries[at].key, slim.as_slice());
            size += 34 + slim.len() as u64;
            at += 1;
            if size >= budget || !below(&entries[at - 1].key, &request.limit) {
                break;
            }
        }
        rlp::end_list(&mut out, list);
        if request.origin == ZERO && at == entries.len() {
            wire::put_blobs(&mut out, &[]);
        } else {
            let pairs = account_pairs(entries);
            let mut targets: Vec<[u8; 32]> = Vec::new();
            targets.push(request.origin);
            if at > first {
                targets.push(entries[at - 1].key);
            }
            let nodes = prove(pairs.as_slice(), targets.as_slice());
            put_proof(&mut out, nodes.as_slice());
        }
        rlp::end_list(&mut out, marker);
        Some(out)
    }

    fn storage_ranges(&self, payload: &[u8], cap: u64, behind: u64) -> Option<Vec<u8>> {
        let request = match wire::decode_get_storage_ranges(payload) {
            Ok(request) => request,
            Err(_) => return None,
        };
        let mut out: Vec<u8> = Vec::new();
        let marker = rlp::begin_list(&mut out);
        rlp::encode_u64(&mut out, request.request_id);
        let lists = rlp::begin_list(&mut out);
        let mut nodes: Vec<Vec<u8>> = Vec::new();
        match self.served(&request.root, behind) {
            Some(block) => {
                let budget = if request.bytes < cap { request.bytes } else { cap };
                let mut size: u64 = 0;
                let mut accounts = request.accounts;
                let mut origin = request.origin;
                loop {
                    let key = match accounts.next() {
                        Some(Ok(key)) => key,
                        _ => break,
                    };
                    let entry = match find(block.entries.as_slice(), &key) {
                        Ok(index) => &block.entries[index],
                        Err(_) => break,
                    };
                    let slots = entry.slots.as_slice();
                    let first = match find_slot(slots, &origin) {
                        Ok(index) => index,
                        Err(index) => index,
                    };
                    let list = rlp::begin_list(&mut out);
                    let mut at = first;
                    let mut cut = false;
                    let mut body: Vec<u8> = Vec::new();
                    while at < slots.len() {
                        body.clear();
                        slot_body(&slots[at].value, &mut body);
                        wire::put_entry(&mut out, &slots[at].key, body.as_slice());
                        size += 34 + body.len() as u64;
                        at += 1;
                        if size >= budget || !below(&slots[at - 1].key, &request.limit) {
                            cut = at < slots.len();
                            break;
                        }
                    }
                    rlp::end_list(&mut out, list);
                    if origin != ZERO || cut {
                        let pairs = slot_pairs(slots);
                        let mut targets: Vec<[u8; 32]> = Vec::new();
                        targets.push(origin);
                        if at > first {
                            targets.push(slots[at - 1].key);
                        }
                        nodes = prove(pairs.as_slice(), targets.as_slice());
                        break;
                    }
                    if size >= budget {
                        break;
                    }
                    origin = ZERO;
                }
            }
            None => {}
        }
        rlp::end_list(&mut out, lists);
        put_proof(&mut out, nodes.as_slice());
        rlp::end_list(&mut out, marker);
        Some(out)
    }

    fn byte_codes(&self, payload: &[u8], cap: u64) -> Option<Vec<u8>> {
        let request = match wire::decode_hash_request(payload) {
            Ok(request) => request,
            Err(_) => return None,
        };
        let budget = if request.bytes < cap { request.bytes } else { cap };
        let mut found: Vec<&[u8]> = Vec::new();
        let mut size: u64 = 0;
        let mut hashes = request.hashes;
        loop {
            let hash = match hashes.next() {
                Some(Ok(hash)) => hash,
                _ => break,
            };
            match self.code(&hash) {
                Some(code) => {
                    found.push(code);
                    size += code.len() as u64;
                }
                None => {}
            }
            if size >= budget {
                break;
            }
        }
        let mut out: Vec<u8> = Vec::new();
        wire::encode_blobs(request.request_id, found.as_slice(), &mut out);
        Some(out)
    }

    fn lists(&self, id: u64, mut hashes: wire::Hashes) -> Option<Vec<u8>> {
        let mut found: Vec<&[u8]> = Vec::new();
        loop {
            let hash = match hashes.next() {
                Some(Ok(hash)) => hash,
                _ => break,
            };
            match self.by_hash(&hash) {
                Some(index) => found.push(self.blocks[index].list.as_slice()),
                None => found.push(&[]),
            }
        }
        let mut out: Vec<u8> = Vec::new();
        wire::encode_block_access_lists(id, found.as_slice(), &mut out);
        Some(out)
    }

    fn headers(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let request = match wire::decode_get_headers(payload) {
            Ok(request) => request,
            Err(_) => return None,
        };
        if request.skip != 0 {
            return None;
        }
        let mut found: Vec<&[u8]> = Vec::new();
        match self.by_hash(&request.start) {
            Some(start) => {
                let mut index = start;
                loop {
                    if found.len() as u64 >= request.count {
                        break;
                    }
                    found.push(self.blocks[index].header.as_slice());
                    if request.reverse {
                        if index == 0 {
                            break;
                        }
                        index -= 1;
                    } else {
                        index += 1;
                        if index == self.blocks.len() {
                            break;
                        }
                    }
                }
            }
            None => {}
        }
        let mut out: Vec<u8> = Vec::new();
        wire::encode_headers(request.request_id, found.as_slice(), &mut out);
        Some(out)
    }

    pub fn serve(&self, snap: bool, code: u64, payload: &[u8], cap: u64, behind: u64) -> Option<(u64, Vec<u8>)> {
        if snap {
            if code == wire::GET_ACCOUNT_RANGE {
                return self.account_range(payload, cap, behind).map(|reply| (wire::ACCOUNT_RANGE, reply));
            }
            if code == wire::GET_STORAGE_RANGES {
                return self.storage_ranges(payload, cap, behind).map(|reply| (wire::STORAGE_RANGES, reply));
            }
            if code == wire::GET_BYTE_CODES {
                return self.byte_codes(payload, cap).map(|reply| (wire::BYTE_CODES, reply));
            }
            if code == wire::GET_BLOCK_ACCESS_LISTS {
                let request = match wire::decode_hash_request(payload) {
                    Ok(request) => request,
                    Err(_) => return None,
                };
                return self.lists(request.request_id, request.hashes).map(|reply| (wire::BLOCK_ACCESS_LISTS, reply));
            }
            return None;
        }
        if code == wire::ETH_GET_BLOCK_HEADERS {
            return self.headers(payload).map(|reply| (wire::ETH_BLOCK_HEADERS, reply));
        }
        if code == wire::ETH_GET_BLOCK_ACCESS_LISTS {
            let request = match wire::decode_get_lists(payload) {
                Ok(request) => request,
                Err(_) => return None,
            };
            return self.lists(request.request_id, request.hashes).map(|reply| (wire::ETH_BLOCK_ACCESS_LISTS, reply));
        }
        None
    }
}

pub const LIE_DROP: u8 = 0;
pub const LIE_FLIP: u8 = 1;
pub const LIE_OLD: u8 = 2;

pub fn tamper(snap: bool, code: u64, reply: &[u8], kind: u8) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    if kind == LIE_DROP && snap && code == wire::ACCOUNT_RANGE {
        match wire::decode_account_range(reply) {
            Ok(range) => {
                let mut entries = range.accounts;
                let mut all: Vec<([u8; 32], &[u8])> = Vec::new();
                loop {
                    match entries.next() {
                        Some(Ok(entry)) => all.push(entry),
                        _ => break,
                    }
                }
                let mut proof: Vec<&[u8]> = Vec::new();
                if all.len() >= 3 && range.proof.collect(&mut proof).is_ok() {
                    let (marker, list) = wire::begin_entries(range.request_id, &mut out);
                    let mut index: usize = 0;
                    while index < all.len() {
                        if index != all.len() / 2 {
                            wire::put_account(&mut out, &all[index].0, all[index].1);
                        }
                        index += 1;
                    }
                    rlp::end_list(&mut out, list);
                    wire::put_blobs(&mut out, proof.as_slice());
                    rlp::end_list(&mut out, marker);
                    return out;
                }
            }
            Err(_) => {}
        }
    }
    out.extend_from_slice(reply);
    if out.len() > 16 {
        let at = out.len() - 1 - (out.len() / 3);
        out[at] ^= 0x01;
    }
    out
}

pub fn limit_of() -> [u8; 32] {
    LAST
}
