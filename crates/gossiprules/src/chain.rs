use keyed::lawful::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Unknown,
    Pending,
    Failed,
    Imported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payload {
    NotValidated,
    Valid,
    Invalidated,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bid {
    pub parent_block_hash: [u8; 32],
    pub block_hash: [u8; 32],
    pub prev_randao: [u8; 32],
    pub gas_limit: u64,
    pub builder_index: u64,
    pub execution_requests_root: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct After {
    pub latest_block_hash: [u8; 32],
    pub withdrawals_root: [u8; 32],
    pub proposer: u64,
}

pub trait Chain {
    fn status(&self, root: &[u8; 32]) -> Status;
    fn slot(&self, root: &[u8; 32]) -> Option<u64>;
    fn parent(&self, root: &[u8; 32]) -> Option<[u8; 32]>;
    fn payload(&self, root: &[u8; 32]) -> Payload;
    fn payload_seen(&self, root: &[u8; 32]) -> bool;
    fn bid(&self, root: &[u8; 32]) -> Option<Bid>;
    fn commitments(&self, root: &[u8; 32]) -> Option<&[u8]>;
    fn after(&self, root: &[u8; 32]) -> Option<After>;
    fn execution_head(&self, root: &[u8; 32]) -> Option<[u8; 32]>;
    fn payload_gas_limit_before(&self, root: &[u8; 32]) -> Option<u64>;
    fn ancestor(&self, root: &[u8; 32], slot: u64) -> Option<[u8; 32]>;
    fn decision(&self, root: &[u8; 32], slot: u64) -> [u8; 32];
    fn finalized(&self) -> (u64, [u8; 32]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlainBlock {
    pub root: [u8; 32],
    pub parent: [u8; 32],
    pub slot: u64,
    pub status: Status,
    pub payload: Payload,
    pub payload_seen: bool,
    pub payload_gas_limit: Option<u64>,
    pub bid: Option<Bid>,
    pub after: Option<After>,
}

impl PlainBlock {
    pub fn new(root: [u8; 32], parent: [u8; 32], slot: u64, status: Status) -> PlainBlock {
        PlainBlock { root: root, parent: parent, slot: slot, status: status, payload: Payload::NotValidated, payload_seen: false, payload_gas_limit: None, bid: None, after: None }
    }
}

pub struct PlainChain {
    pub blocks: Vec<PlainBlock>,
    pub places: HashMap<[u8; 32], usize>,
    pub commitments: Vec<Vec<u8>>,
    pub finalized_epoch: u64,
    pub finalized_root: [u8; 32],
    pub head: [u8; 32],
}

impl PlainChain {
    pub fn new() -> PlainChain {
        PlainChain { blocks: Vec::new(), places: HashMap::default(), commitments: Vec::new(), finalized_epoch: 0, finalized_root: [0u8; 32], head: [0u8; 32] }
    }

    pub fn add(&mut self, block: PlainBlock) {
        match self.places.get(&block.root) {
            Some(place) => {
                if let Some(held) = self.blocks.get_mut(*place) {
                    *held = block;
                }
            }
            None => {
                self.places.insert(block.root, self.blocks.len());
                self.blocks.push(block);
                self.commitments.push(Vec::new());
            }
        }
    }

    pub fn set_commitments(&mut self, root: &[u8; 32], commitments: &[u8]) {
        if let Some(place) = self.places.get(root) {
            let mut held: Vec<u8> = Vec::with_capacity(commitments.len());
            held.extend_from_slice(commitments);
            if let Some(kept) = self.commitments.get_mut(*place) {
                *kept = held;
            }
        }
    }

    pub fn find(&self, root: &[u8; 32]) -> Option<&PlainBlock> {
        match self.places.get(root) {
            Some(place) => self.blocks.get(*place),
            None => None,
        }
    }

    pub fn set_status(&mut self, root: &[u8; 32], status: Status) {
        if let Some(place) = self.places.get(root) {
            if let Some(block) = self.blocks.get_mut(*place) {
                block.status = status;
            }
        }
    }
}

impl Chain for PlainChain {
    fn status(&self, root: &[u8; 32]) -> Status {
        match self.find(root) {
            Some(block) => block.status,
            None => Status::Unknown,
        }
    }

    fn slot(&self, root: &[u8; 32]) -> Option<u64> {
        match self.find(root) {
            Some(block) => Some(block.slot),
            None => None,
        }
    }

    fn parent(&self, root: &[u8; 32]) -> Option<[u8; 32]> {
        match self.find(root) {
            Some(block) => Some(block.parent),
            None => None,
        }
    }

    fn payload(&self, root: &[u8; 32]) -> Payload {
        match self.find(root) {
            Some(block) => block.payload,
            None => Payload::NotValidated,
        }
    }

    fn payload_seen(&self, root: &[u8; 32]) -> bool {
        match self.find(root) {
            Some(block) => block.payload_seen,
            None => false,
        }
    }

    fn bid(&self, root: &[u8; 32]) -> Option<Bid> {
        match self.find(root) {
            Some(block) => block.bid,
            None => None,
        }
    }

    fn commitments(&self, root: &[u8; 32]) -> Option<&[u8]> {
        match self.places.get(root) {
            Some(place) => match self.commitments.get(*place) {
                Some(held) => Some(held.as_slice()),
                None => None,
            },
            None => None,
        }
    }

    fn after(&self, root: &[u8; 32]) -> Option<After> {
        match self.find(root) {
            Some(block) => block.after,
            None => None,
        }
    }

    fn execution_head(&self, root: &[u8; 32]) -> Option<[u8; 32]> {
        Some(self.after(root)?.latest_block_hash)
    }

    fn payload_gas_limit_before(&self, root: &[u8; 32]) -> Option<u64> {
        let mut at = *root;
        let mut steps: usize = 0;
        while steps <= self.blocks.len() {
            let block = self.find(&at)?;
            let parent = self.find(&block.parent)?;
            if block.root == parent.root {
                return None;
            }
            let full = match (block.bid, parent.bid) {
                (Some(own), Some(before)) => own.parent_block_hash == before.block_hash,
                _ => false,
            };
            if full {
                return parent.payload_gas_limit;
            }
            at = block.parent;
            steps += 1;
        }
        None
    }

    fn ancestor(&self, root: &[u8; 32], slot: u64) -> Option<[u8; 32]> {
        let mut at = *root;
        let mut steps: usize = 0;
        while steps <= self.blocks.len() {
            let block = self.find(&at)?;
            if block.slot <= slot {
                return Some(at);
            }
            at = block.parent;
            steps += 1;
        }
        None
    }

    fn decision(&self, root: &[u8; 32], slot: u64) -> [u8; 32] {
        let mut at = *root;
        let mut steps: usize = 0;
        while steps <= self.blocks.len() {
            let block = match self.find(&at) {
                Some(block) => block,
                None => return at,
            };
            if block.slot <= slot || self.find(&block.parent).is_none() {
                return at;
            }
            at = block.parent;
            steps += 1;
        }
        at
    }

    fn finalized(&self) -> (u64, [u8; 32]) {
        (self.finalized_epoch, self.finalized_root)
    }
}
