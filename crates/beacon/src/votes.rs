use crate::config::Network;
use crate::follow::Follower;
use crate::hash::array32;
use crate::hash::hash_pair;
use crate::light::number;
use crate::light::Header;
use crate::light::Update;
use crate::rules::signers_in;
use crate::signature::aggregate_holds;
use crate::signature::joined;
use crate::store::Seated;
use crate::store::DOMAIN_SYNC_COMMITTEE;

pub const PARTS: usize = 4;
const AROUND_THE_BITS: usize = 344;
const BITS_AT: usize = 56;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub slot: u64,
    pub root: [u8; 32],
    pub part: usize,
    pub bits: Vec<u8>,
    pub signature: [u8; 96],
}

pub fn vote_of(network: &Network, plain: &[u8]) -> Option<Vote> {
    let width = network.preset.committee_size / (8 * PARTS);
    if plain.len() != AROUND_THE_BITS + width {
        return None;
    }
    let part = number(&plain[48..BITS_AT]);
    let mut bits: Vec<u8> = Vec::with_capacity(width);
    bits.extend_from_slice(&plain[BITS_AT..BITS_AT + width]);
    if part >= PARTS as u64 || signers_in(bits.as_slice()) == 0 {
        return None;
    }
    let mut signature = [0u8; 96];
    signature.copy_from_slice(&plain[BITS_AT + width..BITS_AT + width + 96]);
    Some(Vote { slot: number(&plain[8..16]), root: array32(&plain[16..48]), part: part as usize, bits: bits, signature: signature })
}

fn signed_by(network: &Network, seated: &Seated, vote: &Vote) -> bool {
    let first = vote.part * vote.bits.len() * 8;
    let mut keys = Vec::with_capacity(vote.bits.len() * 8);
    let mut index: usize = 0;
    while index < vote.bits.len() * 8 {
        if (vote.bits[index / 8] >> (index % 8)) & 1 == 1 {
            keys.push(seated.keys[first + index]);
        }
        index += 1;
    }
    let version = network.version_at(network.epoch_of(vote.slot));
    let message = hash_pair(&vote.root, &network.domain(DOMAIN_SYNC_COMMITTEE, version));
    aggregate_holds(keys.as_slice(), message.as_slice(), &vote.signature)
}

impl Follower {
    pub fn vote_holds(&self, vote: &Vote) -> Option<bool> {
        self.seated_at(vote.slot + 1).map(|seated| signed_by(self.network(), seated, vote))
    }
}

pub struct Votes {
    slot: u64,
    parts: [Option<Vote>; PARTS],
}

impl Votes {
    pub fn new() -> Votes {
        Votes { slot: 0, parts: [None, None, None, None] }
    }

    pub fn improves(&self, vote: &Vote) -> bool {
        if vote.slot != self.slot {
            return vote.slot > self.slot;
        }
        match &self.parts[vote.part] {
            Some(held) => signers_in(vote.bits.as_slice()) > signers_in(held.bits.as_slice()),
            None => true,
        }
    }

    pub fn take(&mut self, vote: Vote) {
        if vote.slot != self.slot {
            self.slot = vote.slot;
            self.parts = [None, None, None, None];
        }
        let part = vote.part;
        self.parts[part] = Some(vote);
    }

    pub fn signers(&self) -> u64 {
        self.parts.iter().flatten().map(|vote| signers_in(vote.bits.as_slice())).sum()
    }

    pub fn update(&self, network: &Network, header: &Header) -> Option<Update> {
        let width = network.preset.committee_size / (8 * PARTS);
        let mut bits = vec![0u8; PARTS * width];
        let mut signatures: Vec<[u8; 96]> = Vec::with_capacity(PARTS);
        for vote in self.parts.iter().flatten() {
            bits[vote.part * width..(vote.part + 1) * width].copy_from_slice(vote.bits.as_slice());
            signatures.push(vote.signature);
        }
        Some(Update {
            attested: header.clone(),
            committee: None,
            committee_branch: Vec::new(),
            finalized: None,
            finality_branch: Vec::new(),
            sound: true,
            bits: bits,
            signature: joined(signatures.as_slice())?,
            signature_slot: self.slot + 1,
        })
    }
}
