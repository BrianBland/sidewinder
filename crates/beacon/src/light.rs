use bls12_381::g1::G1Affine;

use crate::config::Fork;
use crate::config::Network;
use crate::hash::array32;
use crate::hash::branch_root;
use crate::hash::is_zero;
use crate::hash::same_bytes;
use crate::schema::Span;
use crate::signature::public_key;
use crate::types::Types;

pub const EXECUTION_DEPTH: usize = 11;
const PAYLOAD_DEPTH: usize = 4;
const HEADER_BYTES: usize = 112;
const BLOCK_HASH_FIELD: usize = 12;
const CAPELLA_FIELDS: usize = 15;
const DENEB_FIELDS: usize = 17;

const CAPELLA_HASH_INDEX: u64 = 412;
const DENEB_HASH_INDEX: u64 = 812;
const GLOAS_HASH_INDEX: u64 = 2856;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Beacon {
    pub slot: u64,
    pub proposer: u64,
    pub parent_root: [u8; 32],
    pub state_root: [u8; 32],
    pub body_root: [u8; 32],
    pub root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub beacon: Beacon,
    pub execution_hash: [u8; 32],
    pub execution_branch: Vec<[u8; 32]>,
    pub sound: bool,
    pub empty: bool,
}

#[derive(Clone)]
pub struct Committee {
    pub bytes: Vec<u8>,
    pub root: [u8; 32],
}

#[derive(Clone)]
pub struct Bootstrap {
    pub header: Header,
    pub committee: Committee,
    pub branch: Vec<[u8; 32]>,
}

#[derive(Clone)]
pub struct Update {
    pub attested: Header,
    pub committee: Option<Committee>,
    pub committee_branch: Vec<[u8; 32]>,
    pub finalized: Option<Header>,
    pub finality_branch: Vec<[u8; 32]>,
    pub sound: bool,
    pub bits: Vec<u8>,
    pub signature: [u8; 96],
    pub signature_slot: u64,
}

pub fn number(bytes: &[u8]) -> u64 {
    let mut out: u64 = 0;
    let mut index: usize = 0;
    while index < 8 && index < bytes.len() {
        out |= (bytes[index] as u64) << (8 * index);
        index += 1;
    }
    out
}

pub fn nodes(bytes: &[u8]) -> Vec<[u8; 32]> {
    let mut out: Vec<[u8; 32]> = Vec::with_capacity(bytes.len() / 32);
    let mut at: usize = 0;
    while at + 32 <= bytes.len() {
        out.push(array32(&bytes[at..at + 32]));
        at += 32;
    }
    out
}

pub fn depth_of(index: u64) -> usize {
    if index == 0 { 0 } else { 63 - index.leading_zeros() as usize }
}

pub fn padded_branch_holds(leaf: &[u8; 32], branch: &[[u8; 32]], index: u64, root: &[u8; 32]) -> bool {
    let depth = depth_of(index);
    if branch.len() < depth {
        return false;
    }
    let extra = branch.len() - depth;
    let mut at: usize = 0;
    while at < extra {
        if !is_zero(branch[at].as_slice()) {
            return false;
        }
        at += 1;
    }
    same_bytes(branch_root(leaf, &branch[extra..], index).as_slice(), root.as_slice())
}

pub fn finality_index(fork: Fork) -> u64 {
    if fork.at_least(Fork::Gloas) {
        735
    } else if fork.at_least(Fork::Electra) {
        169
    } else {
        105
    }
}

pub fn current_committee_index(fork: Fork) -> u64 {
    if fork.at_least(Fork::Gloas) {
        2945
    } else if fork.at_least(Fork::Electra) {
        86
    } else {
        54
    }
}

pub fn next_committee_index(fork: Fork) -> u64 {
    current_committee_index(fork) + 1
}

pub fn beacon_of(types: &Types, bytes: &[u8]) -> Option<Beacon> {
    if bytes.len() != HEADER_BYTES {
        return None;
    }
    Some(Beacon {
        slot: number(&bytes[0..8]),
        proposer: number(&bytes[8..16]),
        parent_root: array32(&bytes[16..48]),
        state_root: array32(&bytes[48..80]),
        body_root: array32(&bytes[80..112]),
        root: types.schema.root(types.header, bytes)?,
    })
}

fn all_zero(branch: &[[u8; 32]]) -> bool {
    let mut index: usize = 0;
    while index < branch.len() {
        if !is_zero(branch[index].as_slice()) {
            return false;
        }
        index += 1;
    }
    true
}

fn hash_proof(types: &Types, execution: &[u8], fields: usize) -> Option<([u8; 32], Vec<[u8; 32]>)> {
    let id = types.execution_header?;
    let roots = types.schema.field_roots(id, execution)?;
    if roots.len() < fields {
        return None;
    }
    let mut index = fields;
    while index < roots.len() {
        if !is_zero(roots[index].as_slice()) {
            return None;
        }
        index += 1;
    }
    let mut branch: Vec<[u8; 32]> = Vec::with_capacity(EXECUTION_DEPTH);
    let depth: usize = if fields > 16 { 5 } else { 4 };
    let mut padding: usize = depth + PAYLOAD_DEPTH;
    while padding < EXECUTION_DEPTH {
        branch.push([0u8; 32]);
        padding += 1;
    }
    types.schema.push_siblings(&roots[0..fields], BLOCK_HASH_FIELD, depth, &mut branch);
    Some((roots[BLOCK_HASH_FIELD], branch))
}

fn empty_execution(types: &Types, execution: &[u8]) -> bool {
    match types.execution_header {
        Some(id) => match types.schema.fields(id, execution) {
            Some(spans) => {
                let mut index: usize = 0;
                while index < spans.len() {
                    if !is_zero(spans[index].of(execution)) || (index == 10 && !spans[index].is_empty()) {
                        return false;
                    }
                    index += 1;
                }
                true
            }
            None => false,
        },
        None => execution.is_empty(),
    }
}

pub fn header_of(network: &Network, types: &Types, bytes: &[u8]) -> Option<Header> {
    let spans = types.schema.fields(types.light_header, bytes)?;
    let plain = spans[0].of(bytes);
    let beacon = beacon_of(types, plain)?;
    let blank = is_zero(plain);
    let mut nothing: Vec<[u8; 32]> = Vec::with_capacity(EXECUTION_DEPTH);
    while nothing.len() < EXECUTION_DEPTH {
        nothing.push([0u8; 32]);
    }
    if spans.len() == 1 {
        let sound = !network.fork_of_slot(beacon.slot).at_least(Fork::Capella);
        return Some(Header { beacon: beacon, execution_hash: [0u8; 32], execution_branch: nothing, sound: sound, empty: blank });
    }
    let own = network.fork_of_slot(beacon.slot);
    let given = nodes(spans[2].of(bytes));
    let execution = spans[1].of(bytes);
    if types.fork.at_least(Fork::Gloas) {
        let hash = array32(execution);
        let clear = is_zero(execution) && all_zero(given.as_slice());
        let sound = execution_holds(own, &hash, given.as_slice(), &beacon.body_root);
        return Some(Header { beacon: beacon, execution_hash: hash, execution_branch: given, sound: sound, empty: blank && clear });
    }
    types.schema.root(types.execution_header?, execution)?;
    let clear = empty_execution(types, execution) && all_zero(given.as_slice());
    if (blank && clear) || !own.at_least(Fork::Capella) {
        return Some(Header { beacon: beacon, execution_hash: [0u8; 32], execution_branch: nothing, sound: clear, empty: blank && clear });
    }
    let fields = if own.at_least(Fork::Deneb) { DENEB_FIELDS } else { CAPELLA_FIELDS };
    match hash_proof(types, execution, fields) {
        Some((hash, mut branch)) => {
            branch.extend_from_slice(given.as_slice());
            let sound = !own.at_least(Fork::Gloas) && execution_holds(own, &hash, branch.as_slice(), &beacon.body_root);
            Some(Header { beacon: beacon, execution_hash: hash, execution_branch: branch, sound: sound, empty: false })
        }
        None => Some(Header { beacon: beacon, execution_hash: [0u8; 32], execution_branch: nothing, sound: false, empty: false }),
    }
}

pub fn execution_holds(fork: Fork, hash: &[u8; 32], branch: &[[u8; 32]], body_root: &[u8; 32]) -> bool {
    if fork.at_least(Fork::Gloas) {
        padded_branch_holds(hash, branch, GLOAS_HASH_INDEX, body_root)
    } else if fork.at_least(Fork::Deneb) {
        padded_branch_holds(hash, branch, DENEB_HASH_INDEX, body_root)
    } else if fork.at_least(Fork::Capella) {
        padded_branch_holds(hash, branch, CAPELLA_HASH_INDEX, body_root)
    } else {
        is_zero(hash.as_slice()) && all_zero(branch)
    }
}

impl Header {
    pub fn execution_root(&self, network: &Network) -> [u8; 32] {
        let fork = network.fork_of_slot(self.beacon.slot);
        if fork.at_least(Fork::Gloas) || !fork.at_least(Fork::Capella) || self.execution_branch.len() < EXECUTION_DEPTH {
            return self.execution_hash;
        }
        let deneb = fork.at_least(Fork::Deneb);
        let first = EXECUTION_DEPTH - PAYLOAD_DEPTH - if deneb { 5 } else { 4 };
        let index: u64 = if deneb { 44 } else { 28 };
        branch_root(&self.execution_hash, &self.execution_branch[first..EXECUTION_DEPTH - PAYLOAD_DEPTH], index)
    }
}

fn committee_of(types: &Types, bytes: &[u8]) -> Option<Committee> {
    let root = types.schema.root(types.committee, bytes)?;
    let mut copy: Vec<u8> = Vec::with_capacity(bytes.len());
    copy.extend_from_slice(bytes);
    Some(Committee { bytes: copy, root: root })
}

impl Committee {
    pub fn keys(&self) -> Option<Vec<G1Affine>> {
        let count = self.bytes.len() / 48;
        if count < 2 {
            return None;
        }
        let mut keys: Vec<G1Affine> = Vec::with_capacity(count - 1);
        let mut index: usize = 0;
        while index < count - 1 {
            keys.push(public_key(&self.bytes[48 * index..48 * index + 48])?);
            index += 1;
        }
        Some(keys)
    }
}

pub fn bootstrap_of(network: &Network, types: &Types, bytes: &[u8]) -> Option<Bootstrap> {
    let spans = types.schema.fields(types.bootstrap, bytes)?;
    Some(Bootstrap {
        header: header_of(network, types, spans[0].of(bytes))?,
        committee: committee_of(types, spans[1].of(bytes))?,
        branch: nodes(spans[2].of(bytes)),
    })
}

struct Parts {
    attested: Span,
    committee: Option<Span>,
    committee_branch: Option<Span>,
    finalized: Option<Span>,
    finality_branch: Option<Span>,
    aggregate: Span,
    slot: Span,
}

fn assemble(network: &Network, types: &Types, bytes: &[u8], parts: &Parts) -> Option<Update> {
    let mut sound = true;
    let mut committee: Option<Committee> = None;
    let mut committee_branch: Vec<[u8; 32]> = Vec::new();
    if let (Some(value), Some(branch)) = (parts.committee, parts.committee_branch) {
        committee_branch = nodes(branch.of(bytes));
        if all_zero(committee_branch.as_slice()) {
            sound = sound && is_zero(value.of(bytes));
        } else {
            committee = Some(committee_of(types, value.of(bytes))?);
        }
    }
    let mut finalized: Option<Header> = None;
    let mut finality_branch: Vec<[u8; 32]> = Vec::new();
    if let (Some(value), Some(branch)) = (parts.finalized, parts.finality_branch) {
        finality_branch = nodes(branch.of(bytes));
        let header = header_of(network, types, value.of(bytes))?;
        if all_zero(finality_branch.as_slice()) {
            sound = sound && header.empty;
        } else {
            finalized = Some(header);
        }
    }
    let aggregate = parts.aggregate.of(bytes);
    let split = aggregate.len() - 96;
    let mut bits: Vec<u8> = Vec::with_capacity(split);
    bits.extend_from_slice(&aggregate[..split]);
    let mut signature = [0u8; 96];
    let mut index: usize = 0;
    while index < 96 {
        signature[index] = aggregate[split + index];
        index += 1;
    }
    types.schema.root(types.aggregate, aggregate)?;
    Some(Update {
        attested: header_of(network, types, parts.attested.of(bytes))?,
        committee: committee,
        committee_branch: committee_branch,
        finalized: finalized,
        finality_branch: finality_branch,
        sound: sound,
        bits: bits,
        signature: signature,
        signature_slot: number(parts.slot.of(bytes)),
    })
}

pub fn update_of(network: &Network, types: &Types, bytes: &[u8]) -> Option<Update> {
    let spans = types.schema.fields(types.update, bytes)?;
    let parts = Parts {
        attested: spans[0],
        committee: Some(spans[1]),
        committee_branch: Some(spans[2]),
        finalized: Some(spans[3]),
        finality_branch: Some(spans[4]),
        aggregate: spans[5],
        slot: spans[6],
    };
    assemble(network, types, bytes, &parts)
}

pub fn finality_update_of(network: &Network, types: &Types, bytes: &[u8]) -> Option<Update> {
    let spans = types.schema.fields(types.finality_update, bytes)?;
    let parts = Parts {
        attested: spans[0],
        committee: None,
        committee_branch: None,
        finalized: Some(spans[1]),
        finality_branch: Some(spans[2]),
        aggregate: spans[3],
        slot: spans[4],
    };
    assemble(network, types, bytes, &parts)
}

pub fn optimistic_update_of(network: &Network, types: &Types, bytes: &[u8]) -> Option<Update> {
    let spans = types.schema.fields(types.optimistic_update, bytes)?;
    let parts = Parts {
        attested: spans[0],
        committee: None,
        committee_branch: None,
        finalized: None,
        finality_branch: None,
        aggregate: spans[1],
        slot: spans[2],
    };
    assemble(network, types, bytes, &parts)
}

impl Update {
    pub fn signers(&self) -> u64 {
        crate::rules::signers_in(self.bits.as_slice())
    }

    pub fn finalized_slot(&self) -> u64 {
        match &self.finalized {
            Some(header) => header.beacon.slot,
            None => 0,
        }
    }
}
