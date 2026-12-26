use beacon::signature::hash_to_curve;
use bls12_381::g1::G1_GENERATOR;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::G1Affine;
use bls12_381::g1::G1Projective;
use bls12_381::g1::g1_add;
use bls12_381::g1::g1_affine_neg;
use bls12_381::g1::g1_is_infinity;
use bls12_381::g1::g1_mul_u64;
use bls12_381::g1::g1_to_affine;
use bls12_381::g2::G2_INFINITY;
use bls12_381::g2::G2Affine;
use bls12_381::g2::G2Projective;
use bls12_381::g2::g2_add;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::g2_affine_in_subgroup;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_is_infinity;
use bls12_381::g2::g2_mul_u64;
use bls12_381::g2::g2_to_affine;
use bls12_381::pairing::pairing_product_is_one;
use keyed::HashMap;
use kzg::cells::Cells;
use sha256::sha256;

use crate::claim::CellClaim;
use crate::claim::Claim;
use crate::claim::MOST_SETS;
use crate::claim::Outcome;
use crate::claim::SignatureSet;
use crate::wire::CELL_BYTES;
use crate::wire::KEY_BYTES;

pub struct Batch {
    pub keys: Vec<G1Projective>,
    pub plain_keys: Vec<G1Projective>,
    pub signed: Vec<G2Projective>,
    pub plain_signed: Vec<G2Affine>,
    pub message: Vec<usize>,
    pub hashed: Vec<G2Affine>,
    pub sound: Vec<bool>,
    pub checks: usize,
}

pub fn signature_point(bytes: &[u8; 96]) -> Option<G2Affine> {
    let point = g2_affine_from_compressed(bytes)?;
    if point.infinity || !g2_affine_in_subgroup(&point) { None } else { Some(point) }
}

pub struct Factors {
    seed: [u8; 32],
    batch: u64,
}

impl Factors {
    pub fn new(seed: [u8; 32]) -> Factors {
        Factors { seed: seed, batch: 0 }
    }

    pub fn draw(&mut self, count: usize) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::with_capacity(count);
        let mut input = [0u8; 48];
        input[0..32].copy_from_slice(self.seed.as_slice());
        input[32..40].copy_from_slice(self.batch.to_le_bytes().as_slice());
        self.batch = self.batch.wrapping_add(1);
        let mut block: u64 = 0;
        while out.len() < count {
            input[40..48].copy_from_slice(block.to_le_bytes().as_slice());
            let hash = sha256(input.as_slice());
            let mut word: usize = 0;
            while word < 4 && out.len() < count {
                let value = crate::wire::number(hash.as_slice(), 8 * word);
                out.push(if value == 0 { 1 } else { value });
                word += 1;
            }
            block += 1;
        }
        out
    }
}

pub fn prepare(sets: &[SignatureSet], factors: &mut Factors) -> Batch {
    let drawn = factors.draw(sets.len());
    weighted(sets, drawn.as_slice())
}

fn weighted(sets: &[SignatureSet], drawn: &[u64]) -> Batch {
    let count = sets.len();
    let mut batch = Batch {
        keys: Vec::with_capacity(count),
        plain_keys: Vec::with_capacity(count),
        signed: Vec::with_capacity(count),
        plain_signed: Vec::with_capacity(count),
        message: Vec::with_capacity(count),
        hashed: Vec::new(),
        sound: Vec::with_capacity(count),
        checks: 0,
    };
    let mut places: HashMap<[u8; 32], usize> = HashMap::default();
    let mut at: usize = 0;
    while at < count {
        let set = &sets[at];
        let point = if g1_is_infinity(&set.key) { None } else { signature_point(&set.signature) };
        match point {
            Some(signed) => {
                let place = match places.get(&set.message) {
                    Some(place) => *place,
                    None => {
                        batch.hashed.push(hash_to_curve(set.message.as_slice()));
                        places.insert(set.message, batch.hashed.len() - 1);
                        batch.hashed.len() - 1
                    }
                };
                let by = if at < drawn.len() { drawn[at] } else { 1 };
                batch.keys.push(g1_mul_u64(&set.key, by));
                batch.plain_keys.push(set.key);
                batch.signed.push(g2_mul_u64(&g2_from_affine(&signed), by));
                batch.plain_signed.push(signed);
                batch.message.push(place);
                batch.sound.push(true);
            }
            None => {
                batch.keys.push(G1_INFINITY);
                batch.plain_keys.push(G1_INFINITY);
                batch.signed.push(G2_INFINITY);
                batch.plain_signed.push(G2Affine { x: bls12_381::fp2::FP2_ZERO, y: bls12_381::fp2::FP2_ZERO, infinity: true });
                batch.message.push(0);
                batch.sound.push(false);
            }
        }
        at += 1;
    }
    batch
}

impl Batch {
    pub fn one_holds(&mut self, at: usize) -> bool {
        if !self.sound[at] {
            return false;
        }
        self.checks += 1;
        let left = [g1_to_affine(&self.plain_keys[at]), g1_affine_neg(&G1_GENERATOR)];
        let right = [self.hashed[self.message[at]], self.plain_signed[at]];
        pairing_product_is_one(left.as_slice(), right.as_slice())
    }

    pub fn holds(&mut self, picked: &[usize]) -> bool {
        if picked.is_empty() {
            return true;
        }
        if picked.len() == 1 {
            return self.one_holds(picked[0]);
        }
        let mut sums: Vec<G1Projective> = Vec::new();
        let mut which: Vec<usize> = Vec::new();
        let mut places: HashMap<usize, usize> = HashMap::default();
        let mut total = G2_INFINITY;
        let mut at: usize = 0;
        while at < picked.len() {
            let index = picked[at];
            if !self.sound[index] {
                return false;
            }
            let message = self.message[index];
            match places.get(&message) {
                Some(place) => sums[*place] = g1_add(&sums[*place], &self.keys[index]),
                None => {
                    places.insert(message, sums.len());
                    sums.push(self.keys[index]);
                    which.push(message);
                }
            }
            total = g2_add(&total, &self.signed[index]);
            at += 1;
        }
        let mut plain = g2_is_infinity(&total);
        at = 0;
        while at < sums.len() {
            if g1_is_infinity(&sums[at]) {
                plain = true;
            }
            at += 1;
        }
        if plain {
            at = 0;
            while at < picked.len() {
                if !self.one_holds(picked[at]) {
                    return false;
                }
                at += 1;
            }
            return true;
        }
        self.checks += 1;
        let mut left: Vec<G1Affine> = Vec::with_capacity(sums.len() + 1);
        let mut right: Vec<G2Affine> = Vec::with_capacity(sums.len() + 1);
        at = 0;
        while at < sums.len() {
            left.push(g1_to_affine(&sums[at]));
            right.push(self.hashed[which[at]]);
            at += 1;
        }
        left.push(g1_affine_neg(&G1_GENERATOR));
        right.push(g2_to_affine(&total));
        pairing_product_is_one(left.as_slice(), right.as_slice())
    }

    fn split(&mut self, picked: &[usize], known_bad: bool, out: &mut Vec<bool>) {
        if picked.is_empty() {
            return;
        }
        if !known_bad && self.holds(picked) {
            return;
        }
        if picked.len() == 1 {
            out[picked[0]] = false;
            return;
        }
        let middle = picked.len() / 2;
        let first_fine = self.holds(&picked[0..middle]);
        if first_fine {
            self.split(&picked[middle..], true, out);
        } else {
            self.split(&picked[0..middle], true, out);
            self.split(&picked[middle..], false, out);
        }
    }

    pub fn judge(&mut self) -> Vec<bool> {
        let count = self.sound.len();
        let mut out: Vec<bool> = Vec::with_capacity(count);
        let mut picked: Vec<usize> = Vec::with_capacity(count);
        let mut at: usize = 0;
        while at < count {
            out.push(self.sound[at]);
            if self.sound[at] {
                picked.push(at);
            }
            at += 1;
        }
        self.split(picked.as_slice(), false, &mut out);
        out
    }
}

pub fn verify(sets: &[SignatureSet], factors: &mut Factors) -> Vec<bool> {
    prepare(sets, factors).judge()
}

pub fn verify_one(set: &SignatureSet) -> bool {
    let one = [1u64; 1];
    let mut batch = weighted(std::slice::from_ref(set), one.as_slice());
    batch.one_holds(0)
}

pub fn outcomes(claims: &[Claim], messages: &[&[u8]], kernel: Option<&Cells>, factors: &mut Factors) -> Vec<Outcome> {
    let mut sets: Vec<SignatureSet> = Vec::new();
    let mut at: usize = 0;
    while at < claims.len() {
        let mut index: usize = 0;
        while index < claims[at].sets.len() && index < MOST_SETS {
            sets.push(claims[at].sets[index]);
            index += 1;
        }
        at += 1;
    }
    let held = verify(sets.as_slice(), factors);
    let mut out: Vec<Outcome> = Vec::with_capacity(claims.len());
    let mut next: usize = 0;
    at = 0;
    while at < claims.len() {
        let mut outcome = Outcome::all();
        let mut fine = true;
        let mut index: usize = 0;
        while index < claims[at].sets.len() && index < MOST_SETS {
            outcome.signatures[index] = held[next];
            fine = fine && held[next];
            next += 1;
            index += 1;
        }
        if let Some(cells) = &claims[at].cells {
            outcome.cells = match kernel {
                Some(kernel) => fine && at < messages.len() && claims[at].after_signatures.is_accept() && cells.holds(messages[at], kernel),
                None => false,
            };
        }
        out.push(outcome);
        at += 1;
    }
    out
}

struct Shown<'a> {
    column: usize,
    cells: &'a [u8],
    commitments: &'a [u8],
    proofs: &'a [u8],
}

fn shown<'a>(claim: &'a CellClaim, bytes: &'a [u8]) -> Option<Shown<'a>> {
    let cells = claim.cells.within(bytes)?;
    let proofs = claim.proofs.within(bytes)?;
    let rows = cells.len() / CELL_BYTES;
    if rows == 0 || cells.len() != rows * CELL_BYTES || proofs.len() != rows * KEY_BYTES || claim.commitments.len() != rows * KEY_BYTES {
        return None;
    }
    if claim.column > usize::MAX as u64 {
        return None;
    }
    Some(Shown { column: claim.column as usize, cells: cells, commitments: claim.commitments.as_slice(), proofs: proofs })
}

fn grid(read: &[Option<Shown>], picked: &[usize], kernel: &Cells) -> bool {
    let mut commitments: Vec<&[u8]> = Vec::new();
    let mut places: Vec<(usize, usize)> = Vec::new();
    let mut cells: Vec<&[u8]> = Vec::new();
    let mut proofs: Vec<&[u8]> = Vec::new();
    let mut at: usize = 0;
    while at < picked.len() {
        if let Some(one) = &read[picked[at]] {
            let rows = one.cells.len() / CELL_BYTES;
            let base = commitments.len();
            let mut row: usize = 0;
            while row < rows {
                commitments.push(&one.commitments[KEY_BYTES * row..KEY_BYTES * row + KEY_BYTES]);
                places.push((base + row, one.column));
                cells.push(&one.cells[CELL_BYTES * row..CELL_BYTES * row + CELL_BYTES]);
                proofs.push(&one.proofs[KEY_BYTES * row..KEY_BYTES * row + KEY_BYTES]);
                row += 1;
            }
        }
        at += 1;
    }
    kernel.grid_holds(commitments.as_slice(), places.as_slice(), cells.as_slice(), proofs.as_slice())
}

fn halves(read: &[Option<Shown>], picked: &[usize], kernel: &Cells, known_bad: bool, out: &mut Vec<bool>) {
    if picked.is_empty() {
        return;
    }
    if !known_bad && grid(read, picked, kernel) {
        return;
    }
    if picked.len() == 1 {
        out[picked[0]] = false;
        return;
    }
    let middle = picked.len() / 2;
    let left_holds = grid(read, &picked[..middle], kernel);
    if left_holds {
        halves(read, &picked[middle..], kernel, true, out);
    } else {
        halves(read, &picked[..middle], kernel, true, out);
        halves(read, &picked[middle..], kernel, false, out);
    }
}

pub fn cells(claims: &[(&CellClaim, &[u8])], kernel: &Cells) -> Vec<bool> {
    let mut read: Vec<Option<Shown>> = Vec::with_capacity(claims.len());
    let mut out: Vec<bool> = Vec::with_capacity(claims.len());
    let mut picked: Vec<usize> = Vec::with_capacity(claims.len());
    let mut at: usize = 0;
    while at < claims.len() {
        let one = shown(claims[at].0, claims[at].1);
        out.push(one.is_some());
        if one.is_some() {
            picked.push(at);
        }
        read.push(one);
        at += 1;
    }
    halves(read.as_slice(), picked.as_slice(), kernel, false, &mut out);
    out
}
