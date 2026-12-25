use bls12_381::fp::fp_eq;
use bls12_381::fp12::fp12_eq;
use bls12_381::fp12::Fp12;
use bls12_381::g1::G1Affine;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g2::g2_add_affine;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::g2_affine_in_subgroup;
use bls12_381::g2::g2_to_affine;
use bls12_381::g2::G2Affine;
use bls12_381::g2::G2Projective;
use bls12_381::g2::G2_INFINITY;

use crate::config::Network;
use crate::hash::array32;
use crate::hash::hash_pair;
use crate::hash::same_bytes;
use crate::light::number;
use crate::light::Header;
use crate::light::Update;
use crate::signature::compressed;
use crate::signature::hash_to_curve;
use crate::signature::holds;
use crate::signature::paired;
use crate::store::Seated;
use crate::store::DOMAIN_SYNC_COMMITTEE;

pub const SINGLE_BYTES: usize = 144;
const MOST_TRIALS: usize = 2_048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Single {
    pub slot: u64,
    pub root: [u8; 32],
    pub validator: u64,
    pub signature: [u8; 96],
}

pub fn single_of(plain: &[u8]) -> Option<Single> {
    if plain.len() != SINGLE_BYTES {
        return None;
    }
    let mut signature = [0u8; 96];
    signature.copy_from_slice(&plain[48..144]);
    Some(Single { slot: number(&plain[0..8]), root: array32(&plain[8..40]), validator: number(&plain[40..48]), signature: signature })
}

struct Message {
    root: [u8; 32],
    point: G2Affine,
}

struct Member {
    key: G1Affine,
    seats: Vec<usize>,
    named: bool,
}

pub struct Roll {
    committee: [u8; 32],
    size: usize,
    members: Vec<Member>,
    names: Vec<(u64, usize)>,
    message: [u8; 32],
    table: Vec<(Fp12, usize)>,
    slot: u64,
    trials: usize,
}

fn same_key(left: &G1Affine, right: &G1Affine) -> bool {
    fp_eq(&left.x, &right.x) && fp_eq(&left.y, &right.y)
}

impl Roll {
    pub fn new(seated: &Seated) -> Roll {
        let mut members: Vec<Member> = Vec::with_capacity(seated.keys.len());
        for (seat, key) in seated.keys.iter().enumerate() {
            match members.iter_mut().find(|member| same_key(&member.key, key)) {
                Some(member) => member.seats.push(seat),
                None => members.push(Member { key: *key, seats: vec![seat], named: false }),
            }
        }
        Roll {
            committee: seated.committee.root,
            size: seated.keys.len(),
            members: members,
            names: Vec::new(),
            message: [0; 32],
            table: Vec::new(),
            slot: 0,
            trials: 0,
        }
    }

    pub fn is_of(&self, seated: &Seated) -> bool {
        same_bytes(self.committee.as_slice(), seated.committee.root.as_slice())
    }

    pub fn named(&self) -> usize {
        self.names.len()
    }

    pub fn member(&self, validator: u64) -> Option<usize> {
        let at = self.names.partition_point(|name| name.0 < validator);
        if at < self.names.len() && self.names[at].0 == validator { Some(self.names[at].1) } else { None }
    }

    pub fn name(&mut self, singles: &Singles, validator: u64, signature: &G2Affine) -> Option<usize> {
        let message = &singles.message;
        if singles.slot > self.slot {
            self.slot = singles.slot;
            self.trials = 0;
        }
        if self.trials >= MOST_TRIALS || !g2_affine_in_subgroup(signature) {
            return None;
        }
        self.trials += 1;
        if !same_bytes(self.message.as_slice(), message.root.as_slice()) {
            self.message = message.root;
            self.table.clear();
            for (index, member) in self.members.iter().enumerate() {
                if !member.named {
                    self.table.push((paired(&member.key, &message.point), index));
                    self.trials += 1;
                }
            }
        }
        let value = paired(&G1_GENERATOR, signature);
        let place = self.table.iter().position(|entry| fp12_eq(&entry.0, &value))?;
        let member = self.table.swap_remove(place).1;
        self.members[member].named = true;
        let at = self.names.partition_point(|name| name.0 < validator);
        self.names.insert(at, (validator, member));
        Some(member)
    }
}

struct Held {
    member: usize,
    signature: G2Affine,
    from: u64,
}

pub struct Singles {
    slot: u64,
    message: Message,
    held: Vec<Held>,
    sum: G2Projective,
    signers: u64,
    strangers: u64,
    wary: bool,
}

impl Singles {
    pub fn new(network: &Network, slot: u64, block: &[u8; 32]) -> Singles {
        let version = network.version_at(network.epoch_of(slot));
        let root = hash_pair(block, &network.domain(DOMAIN_SYNC_COMMITTEE, version));
        let message = Message { root: root, point: hash_to_curve(root.as_slice()) };
        Singles { slot: slot, message: message, held: Vec::new(), sum: G2_INFINITY, signers: 0, strangers: 0, wary: false }
    }

    pub fn slot(&self) -> u64 {
        self.slot
    }

    pub fn signers(&self) -> u64 {
        self.signers
    }

    pub fn strangers(&self) -> u64 {
        self.strangers
    }

    pub fn pass_over(&mut self) {
        self.strangers += 1;
    }

    fn put(&mut self, roll: &Roll, held: Held) {
        for _ in roll.members[held.member].seats.iter() {
            self.sum = g2_add_affine(&self.sum, &held.signature);
            self.signers += 1;
        }
        self.held.push(held);
    }

    pub fn take(&mut self, roll: &Roll, member: usize, signature: G2Affine, from: u64) -> bool {
        if self.held.iter().any(|held| held.member == member) {
            return true;
        }
        if self.wary && !roll.signed(&self.message, member, &signature) {
            return false;
        }
        self.put(roll, Held { member: member, signature: signature, from: from });
        true
    }

    pub fn weed(&mut self, roll: &Roll) -> Vec<u64> {
        let mut keys: Vec<G1Affine> = Vec::with_capacity(roll.size);
        for held in self.held.iter() {
            let member = &roll.members[held.member];
            keys.resize(keys.len() + member.seats.len(), member.key);
        }
        if self.wary || holds(keys.as_slice(), &self.message.point, &g2_to_affine(&self.sum)) {
            return Vec::new();
        }
        let all = core::mem::replace(&mut self.held, Vec::new());
        self.sum = G2_INFINITY;
        self.signers = 0;
        self.wary = true;
        let mut liars: Vec<u64> = Vec::new();
        for held in all {
            if roll.signed(&self.message, held.member, &held.signature) {
                self.put(roll, held);
            } else {
                liars.push(held.from);
            }
        }
        liars
    }

    pub fn update(&self, roll: &Roll, header: &Header) -> Update {
        let mut bits = vec![0u8; roll.size / 8];
        for held in self.held.iter() {
            for seat in roll.members[held.member].seats.iter() {
                bits[seat / 8] |= 1 << (seat % 8);
            }
        }
        Update {
            attested: header.clone(),
            committee: None,
            committee_branch: Vec::new(),
            finalized: None,
            finality_branch: Vec::new(),
            sound: true,
            bits: bits,
            signature: compressed(&g2_to_affine(&self.sum)),
            signature_slot: self.slot + 1,
        }
    }
}

impl Roll {
    fn signed(&self, message: &Message, member: usize, signature: &G2Affine) -> bool {
        holds(&[self.members[member].key], &message.point, signature)
    }
}

pub fn point_of(signature: &[u8; 96]) -> Option<G2Affine> {
    let point = g2_affine_from_compressed(signature)?;
    if point.infinity { None } else { Some(point) }
}
