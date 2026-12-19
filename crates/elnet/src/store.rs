use ethwire::message::BlockId;
use ethwire::message::GetBlockHeaders;

pub struct StoredBlock {
    pub number: u64,
    pub hash: [u8; 32],
    pub header: Vec<u8>,
    pub body: Vec<u8>,
    pub receipts: Vec<u8>,
}

pub struct Store {
    blocks: Vec<StoredBlock>,
}

pub const RESPONSE_BYTE_LIMIT: usize = 2 * 1024 * 1024;
pub const BODIES_PER_RESPONSE: usize = 1024;

impl Store {
    pub fn new() -> Store {
        Store { blocks: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn insert(&mut self, block: StoredBlock) {
        let mut slot: usize = 0;
        while slot < self.blocks.len() && self.blocks[slot].number < block.number {
            slot += 1;
        }
        if slot < self.blocks.len() && self.blocks[slot].number == block.number {
            self.blocks[slot] = block;
        } else {
            self.blocks.insert(slot, block);
        }
    }

    pub fn range(&self) -> Option<(u64, u64)> {
        if self.blocks.len() == 0 {
            return None;
        }
        Some((self.blocks[0].number, self.blocks[self.blocks.len() - 1].number))
    }

    pub fn by_number(&self, number: u64) -> Option<&StoredBlock> {
        let mut low: usize = 0;
        let mut high: usize = self.blocks.len();
        while low < high {
            let middle = low + (high - low) / 2;
            if self.blocks[middle].number < number {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        if low < self.blocks.len() && self.blocks[low].number == number {
            Some(&self.blocks[low])
        } else {
            None
        }
    }

    pub fn by_hash(&self, hash: &[u8; 32]) -> Option<&StoredBlock> {
        let mut index: usize = 0;
        while index < self.blocks.len() {
            if self.blocks[index].hash == *hash {
                return Some(&self.blocks[index]);
            }
            index += 1;
        }
        None
    }

    pub fn headers(&self, request: &GetBlockHeaders, out: &mut Vec<u8>) {
        let marker = rlp::begin_list(out);
        rlp::encode_u64(out, request.request_id);
        let list = rlp::begin_list(out);
        let start = match request.start {
            BlockId::Number(number) => Some(number),
            BlockId::Hash(hash) => match self.by_hash(&hash) {
                Some(block) => Some(block.number),
                None => None,
            },
        };
        let mut limit = request.limit;
        if limit > ethwire::message::MAX_HEADERS_PER_REQUEST {
            limit = ethwire::message::MAX_HEADERS_PER_REQUEST;
        }
        let step = request.skip.saturating_add(1);
        let mut next = start;
        let mut sent: u64 = 0;
        let mut bytes: usize = 0;
        while sent < limit && bytes < RESPONSE_BYTE_LIMIT {
            let number = match next {
                Some(number) => number,
                None => break,
            };
            match self.by_number(number) {
                Some(block) => {
                    out.extend_from_slice(block.header.as_slice());
                    bytes += block.header.len();
                }
                None => break,
            }
            sent += 1;
            next = if request.reverse { number.checked_sub(step) } else { number.checked_add(step) };
        }
        rlp::end_list(out, list);
        rlp::end_list(out, marker);
    }

    pub fn bodies<'a>(&self, request: &ethwire::message::HashRequest<'a>, out: &mut Vec<u8>) {
        let marker = rlp::begin_list(out);
        rlp::encode_u64(out, request.request_id);
        let list = rlp::begin_list(out);
        let mut hashes = request.hashes;
        let mut bytes: usize = 0;
        let mut sent: usize = 0;
        while bytes < RESPONSE_BYTE_LIMIT && sent < BODIES_PER_RESPONSE {
            let hash = match hashes.next() {
                Some(Ok(hash)) => hash,
                _ => break,
            };
            match self.by_hash(&hash) {
                Some(block) => {
                    out.extend_from_slice(block.body.as_slice());
                    bytes += block.body.len();
                    sent += 1;
                }
                None => {}
            }
        }
        rlp::end_list(out, list);
        rlp::end_list(out, marker);
    }

    pub fn receipts<'a>(&self, request: &ethwire::message::HashRequest<'a>, version: u64, out: &mut Vec<u8>) {
        let marker = rlp::begin_list(out);
        rlp::encode_u64(out, request.request_id);
        let list = rlp::begin_list(out);
        let mut hashes = request.hashes;
        let mut bytes: usize = 0;
        let mut sent: usize = 0;
        while bytes < RESPONSE_BYTE_LIMIT && sent < BODIES_PER_RESPONSE {
            let hash = match hashes.next() {
                Some(Ok(hash)) => hash,
                _ => break,
            };
            match self.by_hash(&hash) {
                Some(block) => {
                    if version >= ethwire::message::ETH69 {
                        out.extend_from_slice(block.receipts.as_slice());
                        bytes += block.receipts.len();
                    } else {
                        let converted = match rlp::decode_exact(block.receipts.as_slice()) {
                            Ok(item) => crate::chain::encode_receipts(&item, ethwire::message::ETH69),
                            Err(_) => Err(crate::chain::Fault::Malformed),
                        };
                        match converted {
                            Ok(encodings) => {
                                out.extend_from_slice(encodings.legacy.as_slice());
                                bytes += encodings.legacy.len();
                            }
                            Err(_) => break,
                        }
                    }
                    sent += 1;
                }
                None => {}
            }
        }
        rlp::end_list(out, list);
        rlp::end_list(out, marker);
    }
}

pub fn empty_response(request_id: u64, out: &mut Vec<u8>) {
    ethwire::message::encode_response(request_id, &[], out);
}
