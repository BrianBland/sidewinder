use bls12_381::g1::g1_affine_to_compressed;
use bls12_381::g1::g1_from_affine;
use bls12_381::g1::g1_mul_u64;
use bls12_381::g1::g1_to_affine;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_mul_u64;
use bls12_381::g2::g2_to_affine;
use bls12_381::fp::fp_is_lexicographically_largest;
use bls12_381::fp::fp_is_zero;
use bls12_381::fp::fp_to_be_bytes;

use crate::config::BlobLimit;
use crate::config::Fork;
use crate::config::Network;
use crate::config::Scheduled;
use crate::config::MINIMAL_PRESET;
use crate::hash::hash_pair;
use crate::light::beacon_of;
use crate::signature::hash_to_curve;
use crate::types::Types;

pub const SIZE: usize = 32;

pub fn network() -> Network {
    Network {
        preset: MINIMAL_PRESET,
        genesis_time: 1_000,
        slot_ms: 12_000,
        genesis_validators_root: [7; 32],
        forks: vec![
            Scheduled { fork: Fork::Phase0, epoch: 0, version: [0, 0, 0, 9] },
            Scheduled { fork: Fork::Fulu, epoch: 0, version: [6, 0, 0, 9] },
            Scheduled { fork: Fork::Gloas, epoch: 0, version: [7, 0, 0, 9] },
            Scheduled { fork: Fork::Gloas, epoch: 40, version: [8, 0, 0, 9] },
        ],
        blob_schedule: vec![BlobLimit { epoch: 0, blobs: 6 }],
    }
}

#[derive(Clone)]
pub struct Tree {
    leaves: Vec<(u64, [u8; 32])>,
    salt: u8,
}

impl Tree {
    pub fn new(salt: u8) -> Tree {
        Tree { leaves: Vec::new(), salt }
    }

    pub fn put(&mut self, index: u64, value: [u8; 32]) {
        self.leaves.push((index, value));
    }

    pub fn node(&self, index: u64) -> [u8; 32] {
        let mut above = false;
        for (leaf, value) in self.leaves.iter() {
            if *leaf == index {
                return *value;
            }
            let mut up = *leaf;
            while up > index {
                up /= 2;
            }
            above = above || up == index;
        }
        if above {
            return hash_pair(&self.node(2 * index), &self.node(2 * index + 1));
        }
        let mut filler = [self.salt; 32];
        filler[0..8].copy_from_slice(&index.to_le_bytes());
        filler
    }

    pub fn branch(&self, index: u64) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        let mut at = index;
        while at > 1 {
            out.push(self.node(at ^ 1));
            at /= 2;
        }
        out
    }
}

pub fn committee(tag: u64) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for index in 0..SIZE as u64 + 1 {
        let point = g1_mul_u64(&g1_from_affine(&G1_GENERATOR), tag * 1000 + index + 1);
        out.extend_from_slice(&g1_affine_to_compressed(&g1_to_affine(&point)));
    }
    out
}

pub fn sign(tag: u64, count: usize, message: &[u8; 32]) -> (Vec<u8>, [u8; 96]) {
    let mut bits = vec![0u8; SIZE / 8];
    let mut secret: u64 = 0;
    for index in 0..count {
        bits[index / 8] |= 1 << (index % 8);
        secret += tag * 1000 + index as u64 + 1;
    }
    let point = g2_to_affine(&g2_mul_u64(&g2_from_affine(&hash_to_curve(message)), secret));
    let mut out = [0u8; 96];
    out[0..48].copy_from_slice(&fp_to_be_bytes(&point.x.c1));
    out[48..96].copy_from_slice(&fp_to_be_bytes(&point.x.c0));
    let leading = if fp_is_zero(&point.y.c1) { &point.y.c0 } else { &point.y.c1 };
    out[0] |= if fp_is_lexicographically_largest(leading) { 0xa0 } else { 0x80 };
    (bits, out)
}

#[derive(Clone)]
pub struct Plan {
    pub attested: u64,
    pub finalized: u64,
    pub signature_slot: u64,
    pub signers: usize,
    pub tag: u64,
    pub next: Option<u64>,
    pub salt: u8,
    pub final_salt: u8,
    pub version_slot: u64,
}

pub fn plan(attested: u64, finalized: u64) -> Plan {
    let period = attested / 64;
    Plan {
        attested,
        finalized,
        signature_slot: attested + 1,
        signers: 22,
        tag: 1 + (attested + 1) / 64,
        next: Some(2 + period),
        salt: 1,
        final_salt: 1,
        version_slot: attested,
    }
}

pub struct Made {
    pub header: Vec<u8>,
    pub root: [u8; 32],
    pub hash: [u8; 32],
    pub state: Tree,
}

pub const OTHER_CHAIN: u8 = 100;

fn seated(slot: u64, salt: u8) -> u64 {
    slot / 64 + if salt == OTHER_CHAIN { 51 } else { 1 }
}

pub fn header(types: &Types, slot: u64, salt: u8, finalized: Option<[u8; 32]>) -> Made {
    let tag = seated(slot, salt);
    let mut state = Tree::new(salt);
    if let Some(root) = finalized {
        state.put(735, root);
    }
    for (index, tag) in [(2945, tag), (2946, tag + 1)] {
        state.put(index, types.schema.root(types.committee, &committee(tag)).unwrap());
    }
    let mut body = Tree::new(salt);
    let mut hash = [salt; 32];
    hash[0..8].copy_from_slice(&slot.to_le_bytes());
    body.put(2856, hash);
    let mut plain: Vec<u8> = Vec::new();
    plain.extend_from_slice(&slot.to_le_bytes());
    plain.extend_from_slice(&5u64.to_le_bytes());
    plain.extend_from_slice(&[salt; 32]);
    plain.extend_from_slice(&state.node(1));
    plain.extend_from_slice(&body.node(1));
    let root = beacon_of(types, &plain).unwrap().root;
    let mut light = plain.clone();
    light.extend_from_slice(&hash);
    for node in body.branch(2856) {
        light.extend_from_slice(&node);
    }
    Made { header: light, root, hash, state }
}

pub fn bootstrap(types: &Types, slot: u64, salt: u8) -> (Vec<u8>, [u8; 32]) {
    let made = header(types, slot, salt, None);
    let mut out = made.header.clone();
    out.extend_from_slice(&committee(seated(slot, salt)));
    for node in made.state.branch(2945) {
        out.extend_from_slice(&node);
    }
    (out, made.root)
}

pub struct Bytes {
    pub update: Vec<u8>,
    pub finality: Vec<u8>,
    pub optimistic: Vec<u8>,
    pub attested: [u8; 32],
    pub finalized: [u8; 32],
}

pub fn update(network: &Network, types: &Types, plan: &Plan) -> Bytes {
    let finalized = header(types, plan.finalized, plan.final_salt, None);
    let attested = header(types, plan.attested, plan.salt, Some(finalized.root));
    let version = network.version_at(network.epoch_of(plan.version_slot));
    let message = hash_pair(&attested.root, &network.domain([7, 0, 0, 0], version));
    let (bits, signature) = sign(plan.tag, plan.signers, &message);
    let mut tail: Vec<u8> = bits;
    tail.extend_from_slice(&signature);
    tail.extend_from_slice(&plan.signature_slot.to_le_bytes());
    let mut proof: Vec<u8> = finalized.header.clone();
    for node in attested.state.branch(735) {
        proof.extend_from_slice(&node);
    }
    let mut full = attested.header.clone();
    match plan.next {
        Some(tag) => {
            full.extend_from_slice(&committee(tag));
            for node in attested.state.branch(2946) {
                full.extend_from_slice(&node);
            }
        }
        None => full.extend_from_slice(&vec![0u8; 48 * (SIZE + 1) + 32 * 11]),
    }
    full.extend_from_slice(&proof);
    full.extend_from_slice(&tail);
    let mut finality = attested.header.clone();
    finality.extend_from_slice(&proof);
    finality.extend_from_slice(&tail);
    let mut optimistic = attested.header.clone();
    optimistic.extend_from_slice(&tail);
    Bytes { update: full, finality, optimistic, attested: attested.root, finalized: finalized.root }
}
