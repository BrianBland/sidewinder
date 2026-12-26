use beacon::signature;
use beaconstate::BeaconState;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::G1Affine;
use bls12_381::g1::G1Projective;
use bls12_381::g1::g1_add;
use bls12_381::g1::g1_add_affine;
use bls12_381::g1::g1_affine_neg;
use bls12_381::g1::g1_from_affine;
use bls12_381::g1::g1_is_infinity;
use bls12_381::g1::g1_mul_u64;
use bls12_381::g1::g1_to_affine;
use bls12_381::g2::G2_INFINITY;
use bls12_381::g2::G2Affine;
use bls12_381::g2::g2_add;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::g2_affine_in_subgroup;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_is_infinity;
use bls12_381::g2::g2_mul_u64;
use bls12_381::g2::g2_to_affine;
use bls12_381::pairing::pairing_product_is_one;

use crate::context::Context;
use crate::parts;

pub enum Keys {
    Validators(Vec<u32>),
    Raw([u8; 48]),
    Point(G1Affine),
}

pub struct Item {
    pub keys: Keys,
    pub message: [u8; 32],
    pub signature: [u8; 96],
}

pub struct Signatures {
    pub items: Vec<Item>,
    pub wanted: bool,
}

struct Ready {
    key: G1Affine,
    message: G2Affine,
    signed: G2Affine,
}

impl Signatures {
    pub fn new(wanted: bool) -> Signatures {
        Signatures { items: Vec::new(), wanted: wanted }
    }

    pub fn push(&mut self, keys: Keys, message: [u8; 32], signature: [u8; 96]) {
        if self.wanted {
            self.items.push(Item { keys: keys, message: message, signature: signature });
        }
    }

    pub fn validator(&mut self, index: usize, message: [u8; 32], signature: [u8; 96]) {
        if self.wanted {
            self.items.push(Item { keys: Keys::Validators(vec![index as u32]), message: message, signature: signature });
        }
    }
}

struct Piece {
    item: usize,
    start: usize,
    end: usize,
}

const LEAST_PIECE: usize = 256;

fn sum_of(state: &BeaconState, indices: &[u32]) -> Option<G1Projective> {
    let mut total = G1_INFINITY;
    let mut at: usize = 0;
    while at < indices.len() {
        total = g1_add_affine(&total, &state.held_point(indices[at] as usize)?);
        at += 1;
    }
    Some(total)
}

fn pieces(set: &Signatures, lanes: usize) -> Vec<Piece> {
    let mut whole: usize = 0;
    for item in set.items.iter() {
        if let Keys::Validators(indices) = &item.keys {
            whole += indices.len();
        }
    }
    let share = whole.div_ceil(lanes * 2);
    let most = if share > LEAST_PIECE { share } else { LEAST_PIECE };
    let mut out: Vec<Piece> = Vec::new();
    for (at, item) in set.items.iter().enumerate() {
        if let Keys::Validators(indices) = &item.keys {
            let mut start: usize = 0;
            while start < indices.len() {
                let end = if indices.len() - start > most { start + most } else { indices.len() };
                out.push(Piece { item: at, start: start, end: end });
                start = end;
            }
        }
    }
    out
}

fn summed_keys(state: &mut BeaconState, set: &Signatures, lanes: usize) -> Vec<Option<G1Affine>> {
    for item in set.items.iter() {
        if let Keys::Validators(indices) = &item.keys {
            state.warm_points(indices.as_slice());
        }
    }
    let state: &BeaconState = state;
    let cut = pieces(set, lanes);
    let cut = cut.as_slice();
    let made = parts::joined(parts::in_parts(cut.len(), parts::lanes(lanes, cut.len(), 1), |start: usize, end: usize| -> Vec<Option<G1Projective>> {
        let mut out: Vec<Option<G1Projective>> = Vec::with_capacity(end - start);
        let mut at = start;
        while at < end {
            let piece = &cut[at];
            out.push(match &set.items[piece.item].keys {
                Keys::Validators(indices) => sum_of(state, &indices[piece.start..piece.end]),
                _ => None,
            });
            at += 1;
        }
        out
    }));
    let mut sums: Vec<Option<G1Projective>> = Vec::with_capacity(set.items.len());
    for item in set.items.iter() {
        sums.push(match &item.keys {
            Keys::Validators(indices) => if indices.is_empty() { None } else { Some(G1_INFINITY) },
            _ => None,
        });
    }
    for (piece, part) in cut.iter().zip(made.iter()) {
        sums[piece.item] = match (sums[piece.item], part) {
            (Some(held), Some(more)) => Some(g1_add(&held, more)),
            _ => None,
        };
    }
    let mut keys: Vec<Option<G1Affine>> = Vec::with_capacity(sums.len());
    for sum in sums.iter() {
        keys.push(match sum {
            Some(total) => if g1_is_infinity(total) { None } else { Some(g1_to_affine(total)) },
            None => None,
        });
    }
    keys
}

fn ready(item: &Item, summed: &Option<G1Affine>) -> Option<Ready> {
    let key = match &item.keys {
        Keys::Validators(_) => (*summed)?,
        Keys::Raw(bytes) => signature::public_key(bytes.as_slice())?,
        Keys::Point(point) => if point.infinity { return None } else { *point },
    };
    let signed = g2_affine_from_compressed(&item.signature)?;
    if signed.infinity || !g2_affine_in_subgroup(&signed) {
        return None;
    }
    Some(Ready { key: key, message: signature::hash_to_curve(item.message.as_slice()), signed: signed })
}

fn one_holds(ready: &Ready) -> bool {
    let left = [ready.key, g1_affine_neg(&G1_GENERATOR)];
    let right = [ready.message, ready.signed];
    pairing_product_is_one(left.as_slice(), right.as_slice())
}

fn each_holds(prepared: &[Ready]) -> bool {
    let mut at: usize = 0;
    while at < prepared.len() {
        if !one_holds(&prepared[at]) {
            return false;
        }
        at += 1;
    }
    true
}

fn batch_holds(items: &[Item], keys: &[Option<G1Affine>], factors: Option<&[u64]>) -> bool {
    let count = items.len();
    let mut prepared: Vec<Ready> = Vec::with_capacity(count);
    let mut at: usize = 0;
    while at < count {
        match ready(&items[at], &keys[at]) {
            Some(item) => prepared.push(item),
            None => return false,
        }
        at += 1;
    }
    let factors = match factors {
        Some(factors) => factors,
        None => return each_holds(prepared.as_slice()),
    };
    if count < 2 {
        return each_holds(prepared.as_slice());
    }
    let mut left: Vec<G1Affine> = Vec::with_capacity(count + 1);
    let mut right: Vec<G2Affine> = Vec::with_capacity(count + 1);
    let mut total = G2_INFINITY;
    at = 0;
    while at < count {
        let by = factors[at];
        left.push(g1_to_affine(&g1_mul_u64(&g1_from_affine(&prepared[at].key), by)));
        right.push(prepared[at].message);
        total = g2_add(&total, &g2_mul_u64(&g2_from_affine(&prepared[at].signed), by));
        at += 1;
    }
    if g2_is_infinity(&total) {
        return each_holds(prepared.as_slice());
    }
    left.push(g1_affine_neg(&G1_GENERATOR));
    right.push(g2_to_affine(&total));
    pairing_product_is_one(left.as_slice(), right.as_slice())
}

pub fn verify(ctx: &mut Context, state: &mut BeaconState, set: &Signatures) -> bool {
    let count = set.items.len();
    if count == 0 {
        return true;
    }
    let threads = if ctx.threads == 0 { state.threads() } else { ctx.threads };
    let lanes = if threads < 1 { 1 } else { threads };
    let keys = summed_keys(state, set, lanes);
    let factors = if count > 1 { ctx.factors(count) } else { None };
    let items = set.items.as_slice();
    let keys = keys.as_slice();
    let factors = factors.as_deref();
    let verdicts = parts::in_parts(count, parts::lanes(lanes, count, 1), |start: usize, end: usize| -> bool {
        batch_holds(&items[start..end], &keys[start..end], factors.map(|all: &[u64]| &all[start..end]))
    });
    for verdict in verdicts.iter() {
        if !*verdict {
            return false;
        }
    }
    true
}
