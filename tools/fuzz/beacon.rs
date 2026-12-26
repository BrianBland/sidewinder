use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use beacon::columns::{self, Assembled, Assembler, Column};
use beacon::config::{Fork, Network, MAINNET_PRESET, MINIMAL_PRESET};
use beacon::follow::{Follower, Need, Notice, Refusal};
use beacon::hash::{branch_root, hash_pair};
use beacon::light::{self, Bootstrap, Committee, Update};
use beacon::roll::{point_of, single_of, Roll, Singles};
use beacon::rules::Fault;
use beacon::schema::{Kind, Schema, Span, TypeId};
use beacon::signature::aggregate_holds;
use beacon::synthetic;
use beacon::types::Types;
use beacon::votes::{vote_of, Votes};
use bls12_381::constants::SCALAR_MODULUS_BE;
use bls12_381::g1::G1Affine;
use fuzz_engine::Digest;
use kzg::cells::BYTES_PER_CELL;
use lightclient::wire::{self, Reading, Status};
use snappy::frame;
use u256::U256;

use crate::beacon_vectors;
use crate::kzg_vectors;
use crate::world::Take;

const FORKS: [Fork; 8] = [
    Fork::Phase0,
    Fork::Altair,
    Fork::Bellatrix,
    Fork::Capella,
    Fork::Deneb,
    Fork::Electra,
    Fork::Fulu,
    Fork::Gloas,
];

fn types_table() -> &'static Vec<Types> {
    static TABLE: OnceLock<Vec<Types>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut out = Vec::with_capacity(16);
        for preset in [MINIMAL_PRESET, MAINNET_PRESET] {
            for fork in FORKS {
                out.push(Types::new(preset, fork));
            }
        }
        out
    })
}

fn types_for(preset: usize, fork: usize) -> &'static Types {
    &types_table()[(preset & 1) * 8 + (fork % 8)]
}

fn all_types(types: &Types) -> Vec<TypeId> {
    let mut ids = vec![
        types.header,
        types.signed_header,
        types.committee,
        types.aggregate,
        types.light_header,
        types.bootstrap,
        types.update,
        types.finality_update,
        types.optimistic_update,
        types.payload,
        types.transactions,
        types.withdrawals,
        types.requests,
        types.commitments,
        types.column,
        types.column_sidecar,
        types.columns_by_root,
    ];
    for extra in [
        types.execution_header,
        types.body,
        types.block,
        types.signed_block,
        types.bid,
        types.signed_bid,
        types.envelope,
        types.signed_envelope,
    ] {
        if let Some(id) = extra {
            ids.push(id);
        }
    }
    ids
}

fn reencode_container(schema: &Schema, fields: &[TypeId], spans: &[Span], bytes: &[u8]) -> Vec<u8> {
    let mut fixed = Vec::new();
    let mut variable = Vec::new();
    let fixed_len: usize = fields.iter().map(|id| schema.fixed_size(*id).unwrap_or(4)).sum();
    for (index, field_id) in fields.iter().enumerate() {
        let slice = spans[index].of(bytes);
        if schema.fixed_size(*field_id).is_some() {
            fixed.extend_from_slice(slice);
        } else {
            let offset = (fixed_len + variable.len()) as u32;
            fixed.extend_from_slice(&offset.to_le_bytes());
            variable.extend_from_slice(slice);
        }
    }
    fixed.extend_from_slice(&variable);
    fixed
}

fn reencode_items(schema: &Schema, element: TypeId, spans: &[Span], bytes: &[u8]) -> Vec<u8> {
    if spans.is_empty() {
        return Vec::new();
    }
    if schema.fixed_size(element).is_some() {
        let mut out = Vec::with_capacity(bytes.len());
        for span in spans {
            out.extend_from_slice(span.of(bytes));
        }
        return out;
    }
    let header_len = spans.len() * 4;
    let mut fixed = Vec::with_capacity(header_len);
    let mut variable = Vec::new();
    for span in spans {
        let offset = (header_len + variable.len()) as u32;
        fixed.extend_from_slice(&offset.to_le_bytes());
        variable.extend_from_slice(span.of(bytes));
    }
    fixed.extend_from_slice(&variable);
    fixed
}

pub fn canonical_encode(schema: &Schema, id: TypeId, bytes: &[u8]) -> Option<Vec<u8>> {
    match schema.kind(id) {
        Kind::Uint(size) | Kind::Bytes(size) => (bytes.len() == *size).then(|| bytes.to_vec()),
        Kind::Bool => (bytes.len() == 1 && bytes[0] <= 1).then(|| vec![bytes[0]]),
        Kind::ByteList(limit) | Kind::ProgressiveBytes(limit) => (bytes.len() as u64 <= *limit).then(|| bytes.to_vec()),
        Kind::BitVector(bits) => {
            if bytes.len() != bits.div_ceil(8) {
                return None;
            }
            if *bits % 8 != 0 && bytes[bytes.len() - 1] >> (*bits % 8) != 0 {
                return None;
            }
            Some(bytes.to_vec())
        }
        Kind::BitList(limit) | Kind::ProgressiveBitList(limit) => {
            let last = *bytes.last()?;
            if last == 0 {
                return None;
            }
            let bits = 8 * bytes.len() - 1 - last.leading_zeros() as usize;
            if bits as u64 > *limit {
                return None;
            }
            let mut out = vec![0u8; bits / 8 + 1];
            for bit in 0..bits {
                if (bytes[bit / 8] >> (bit % 8)) & 1 == 1 {
                    out[bit / 8] |= 1 << (bit % 8);
                }
            }
            out[bits / 8] |= 1 << (bits % 8);
            Some(out)
        }
        Kind::Vector(element, _) | Kind::List(element, _) | Kind::ProgressiveList(element, _) => {
            let spans = schema.items(id, bytes)?;
            if spans.is_empty() {
                return Some(Vec::new());
            }
            if schema.fixed_size(*element).is_some() {
                let mut out = Vec::with_capacity(bytes.len());
                for span in spans {
                    out.extend_from_slice(&canonical_encode(schema, *element, span.of(bytes))?);
                }
                return Some(out);
            }
            let header_len = spans.len() * 4;
            let mut fixed = Vec::with_capacity(header_len);
            let mut variable = Vec::new();
            for span in spans {
                let encoded = canonical_encode(schema, *element, span.of(bytes))?;
                fixed.extend_from_slice(&((header_len + variable.len()) as u32).to_le_bytes());
                variable.extend_from_slice(&encoded);
            }
            fixed.extend_from_slice(&variable);
            Some(fixed)
        }
        Kind::Container(fields) | Kind::ProgressiveContainer(fields) => {
            let spans = schema.fields(id, bytes)?;
            let fixed_len: usize = fields.iter().map(|field| schema.fixed_size(*field).unwrap_or(4)).sum();
            let mut fixed = Vec::with_capacity(fixed_len);
            let mut variable = Vec::new();
            for (index, field) in fields.iter().enumerate() {
                let encoded = canonical_encode(schema, *field, spans[index].of(bytes))?;
                if schema.fixed_size(*field).is_some() {
                    fixed.extend_from_slice(&encoded);
                } else {
                    fixed.extend_from_slice(&((fixed_len + variable.len()) as u32).to_le_bytes());
                    variable.extend_from_slice(&encoded);
                }
            }
            fixed.extend_from_slice(&variable);
            Some(fixed)
        }
    }
}

fn check_proofs(schema: &Schema, id: TypeId, bytes: &[u8], whole: &[u8; 32], path: &mut Vec<usize>, depth: usize, digest: &mut Digest) {
    let fields = match schema.kind(id) {
        Kind::Container(fields) | Kind::ProgressiveContainer(fields) => fields,
        _ => return,
    };
    for field in 0..fields.len() {
        path.push(field);
        let mut branch = Vec::new();
        let leaf = schema.prove(id, bytes, path, &mut branch).expect("prove must succeed for valid container");
        let gindex = schema.proof_index(id, path).expect("proof_index must succeed");
        let folded = branch_root(&leaf, &branch, gindex);
        assert_eq!(folded, *whole, "SSZ proof branch does not fold back to root");
        digest.bytes(&leaf);
        digest.word(gindex);
        if depth > 1 {
            if let Some(spans) = schema.fields(id, bytes) {
                let child = fields[field];
                if matches!(schema.kind(child), Kind::Container(_) | Kind::ProgressiveContainer(_)) {
                    let child_root = schema.root(child, spans[field].of(bytes)).unwrap();
                    assert_eq!(leaf, child_root);
                    check_nested(schema, id, bytes, whole, child, path, depth - 1, digest);
                }
            }
        }
        path.pop();
    }
}

fn check_nested(
    schema: &Schema,
    root_id: TypeId,
    root_bytes: &[u8],
    whole: &[u8; 32],
    current: TypeId,
    path: &mut Vec<usize>,
    depth: usize,
    digest: &mut Digest,
) {
    let fields = match schema.kind(current) {
        Kind::Container(fields) | Kind::ProgressiveContainer(fields) => fields,
        _ => return,
    };
    for field in 0..fields.len() {
        path.push(field);
        let mut branch = Vec::new();
        let leaf = schema.prove(root_id, root_bytes, path, &mut branch).expect("nested prove must succeed");
        let gindex = schema.proof_index(root_id, path).expect("nested proof_index must succeed");
        assert_eq!(branch_root(&leaf, &branch, gindex), *whole, "nested SSZ proof failed");
        digest.bytes(&leaf);
        digest.word(gindex);
        if depth > 1 && matches!(schema.kind(fields[field]), Kind::Container(_) | Kind::ProgressiveContainer(_)) {
            check_nested(schema, root_id, root_bytes, whole, fields[field], path, depth - 1, digest);
        }
        path.pop();
    }
}

pub fn ssz_containers(input: &[u8]) -> u64 {
    if input.len() < 2 {
        return 0;
    }
    let preset = (input[0] & 1) as usize;
    let fork = ((input[0] >> 1) & 7) as usize;
    let types = types_for(preset, fork);
    let list = all_types(types);
    let id = list[input[1] as usize % list.len()];
    let data = &input[2..];
    let schema = &types.schema;
    let mut digest = Digest::new();
    digest.word(preset as u64);
    digest.word(fork as u64);
    digest.word(id as u64);
    if let Some(spans) = schema.fields(id, data) {
        digest.word(spans.len() as u64);
        match schema.kind(id) {
            Kind::Container(fields) | Kind::ProgressiveContainer(fields) => {
                assert_eq!(reencode_container(schema, fields, &spans, data), data, "container spans do not re-encode");
            }
            _ => panic!("fields succeeded on non-container"),
        }
    }
    if let Some(spans) = schema.items(id, data) {
        digest.word(spans.len() as u64);
        match schema.kind(id) {
            Kind::Vector(el, _) | Kind::List(el, _) | Kind::ProgressiveList(el, _) => {
                assert_eq!(reencode_items(schema, *el, &spans, data), data, "list spans do not re-encode");
            }
            _ => panic!("items succeeded on non-sequence"),
        }
    }
    if let Some(root) = schema.root(id, data) {
        digest.bytes(&root);
        let again = canonical_encode(schema, id, data).expect("accepted SSZ must re-encode");
        assert_eq!(again, data, "accepted SSZ does not have unique encoding");
        let mut path = Vec::new();
        check_proofs(schema, id, data, &root, &mut path, 3, &mut digest);
    }
    digest.finish()
}

pub fn sample_ssz(schema: &Schema, id: TypeId, items: usize, fill: u8) -> Vec<u8> {
    match schema.kind(id) {
        Kind::Uint(size) | Kind::Bytes(size) => vec![fill; *size],
        Kind::Bool => vec![fill & 1],
        Kind::ByteList(limit) | Kind::ProgressiveBytes(limit) => vec![fill; (items * 4).min(*limit as usize)],
        Kind::BitVector(bits) => {
            let mut out = vec![fill; bits.div_ceil(8)];
            if *bits % 8 != 0 {
                let last = out.len() - 1;
                out[last] &= (1u8 << (*bits % 8)) - 1;
            }
            out
        }
        Kind::BitList(limit) | Kind::ProgressiveBitList(limit) => {
            let count = (items * 3).min(*limit as usize);
            let mut out = vec![0u8; count / 8 + 1];
            for bit in 0..count {
                if (fill.wrapping_add(bit as u8)) & 1 == 1 {
                    out[bit / 8] |= 1 << (bit % 8);
                }
            }
            out[count / 8] |= 1 << (count % 8);
            out
        }
        Kind::Vector(element, length) => {
            if schema.fixed_size(*element).is_some() {
                let one = sample_ssz(schema, *element, items, fill);
                let mut out = Vec::with_capacity(one.len() * *length);
                for index in 0..*length {
                    let mut copy = one.clone();
                    if !copy.is_empty() {
                        copy[0] ^= index as u8;
                    }
                    out.extend_from_slice(&copy);
                }
                return out;
            }
            let mut fixed = Vec::with_capacity(*length * 4);
            let mut variable = Vec::new();
            let header = *length * 4;
            for index in 0..*length {
                let one = sample_ssz(schema, *element, items, fill.wrapping_add(index as u8));
                fixed.extend_from_slice(&((header + variable.len()) as u32).to_le_bytes());
                variable.extend_from_slice(&one);
            }
            fixed.extend_from_slice(&variable);
            fixed
        }
        Kind::List(element, limit) | Kind::ProgressiveList(element, limit) => {
            let count = items.min(*limit as usize);
            if count == 0 {
                return Vec::new();
            }
            if schema.fixed_size(*element).is_some() {
                let mut out = Vec::new();
                for index in 0..count {
                    out.extend_from_slice(&sample_ssz(schema, *element, items.saturating_sub(1), fill.wrapping_add(index as u8)));
                }
                return out;
            }
            let header = count * 4;
            let mut fixed = Vec::with_capacity(header);
            let mut variable = Vec::new();
            for index in 0..count {
                let one = sample_ssz(schema, *element, items.saturating_sub(1), fill.wrapping_add(index as u8));
                fixed.extend_from_slice(&((header + variable.len()) as u32).to_le_bytes());
                variable.extend_from_slice(&one);
            }
            fixed.extend_from_slice(&variable);
            fixed
        }
        Kind::Container(fields) | Kind::ProgressiveContainer(fields) => {
            let fixed_len: usize = fields.iter().map(|field| schema.fixed_size(*field).unwrap_or(4)).sum();
            let mut fixed = Vec::with_capacity(fixed_len);
            let mut variable = Vec::new();
            for (index, field) in fields.iter().enumerate() {
                let one = sample_ssz(schema, *field, items, fill.wrapping_add(index as u8));
                if schema.fixed_size(*field).is_some() {
                    fixed.extend_from_slice(&one);
                } else {
                    fixed.extend_from_slice(&((fixed_len + variable.len()) as u32).to_le_bytes());
                    variable.extend_from_slice(&one);
                }
            }
            fixed.extend_from_slice(&variable);
            fixed
        }
    }
}

pub fn ssz_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for fork in 0..8usize {
        let types = types_for(0, fork);
        let list = all_types(types);
        for (index, id) in list.iter().enumerate() {
            for items in [0usize, 1] {
                let body = sample_ssz(&types.schema, *id, items, (fork * 7 + index + items) as u8);
                if body.len() <= 65000 {
                    let mut seed = Vec::with_capacity(body.len() + 2);
                    seed.push((fork << 1) as u8);
                    seed.push(index as u8);
                    seed.extend_from_slice(&body);
                    seeds.push(seed);
                }
            }
        }
    }
    for fork in [0usize, 3, 4, 5, 6, 7] {
        let types = types_for(1, fork);
        let list = all_types(types);
        for (index, id) in list.iter().enumerate() {
            let body = sample_ssz(&types.schema, *id, 0, (fork + index) as u8);
            if body.len() <= 65000 {
                let mut seed = Vec::with_capacity(body.len() + 2);
                seed.push(((fork << 1) | 1) as u8);
                seed.push(index as u8);
                seed.extend_from_slice(&body);
                seeds.push(seed);
            }
        }
    }
    let gloas_min = types_for(0, 7);
    let gloas_list = all_types(gloas_min);
    let boot_idx = gloas_list.iter().position(|id| *id == gloas_min.bootstrap).unwrap() as u8;
    let upd_idx = gloas_list.iter().position(|id| *id == gloas_min.update).unwrap() as u8;
    let mut boot_seed = vec![7 << 1, boot_idx];
    boot_seed.extend_from_slice(beacon_vectors::CHAIN_BOOTSTRAP);
    seeds.push(boot_seed);
    for (_, bytes, _, _) in beacon_vectors::CHAIN_STEPS.iter().take(4) {
        if !bytes.is_empty() {
            let mut seed = vec![7 << 1, upd_idx];
            seed.extend_from_slice(bytes);
            seeds.push(seed);
        }
    }
    seeds
}

fn synthetic_network() -> &'static Network {
    static NET: OnceLock<Network> = OnceLock::new();
    NET.get_or_init(synthetic::network)
}

fn cached_committee(tag: u64) -> &'static Vec<u8> {
    static CACHE: OnceLock<[OnceLock<Vec<u8>>; 64]> = OnceLock::new();
    let table = CACHE.get_or_init(|| std::array::from_fn(|_| OnceLock::new()));
    let slot = (tag as usize) % table.len();
    table[slot].get_or_init(|| synthetic::committee(slot as u64))
}

fn make_header(types: &Types, slot: u64, salt: u8, finalized: Option<[u8; 32]>) -> synthetic::Made {
    let tag = slot / 64 + if salt == synthetic::OTHER_CHAIN { 51 } else { 1 };
    let mut state = synthetic::Tree::new(salt);
    if let Some(root) = finalized {
        state.put(735, root);
    }
    for (index, tag) in [(2945u64, tag), (2946u64, tag + 1)] {
        state.put(index, types.schema.root(types.committee, cached_committee(tag)).unwrap());
    }
    let mut body = synthetic::Tree::new(salt);
    let mut hash = [salt; 32];
    hash[0..8].copy_from_slice(&slot.to_le_bytes());
    body.put(2856, hash);
    let mut plain = Vec::with_capacity(112);
    plain.extend_from_slice(&slot.to_le_bytes());
    plain.extend_from_slice(&5u64.to_le_bytes());
    plain.extend_from_slice(&[salt; 32]);
    plain.extend_from_slice(&state.node(1));
    plain.extend_from_slice(&body.node(1));
    let root = light::beacon_of(types, &plain).unwrap().root;
    let mut light_bytes = plain;
    light_bytes.extend_from_slice(&hash);
    for node in body.branch(2856) {
        light_bytes.extend_from_slice(&node);
    }
    synthetic::Made { header: light_bytes, root, hash, state }
}

fn make_bootstrap(types: &Types, slot: u64, salt: u8) -> (Vec<u8>, [u8; 32]) {
    let made = make_header(types, slot, salt, None);
    let tag = slot / 64 + if salt == synthetic::OTHER_CHAIN { 51 } else { 1 };
    let mut out = made.header.clone();
    out.extend_from_slice(cached_committee(tag));
    for node in made.state.branch(2945) {
        out.extend_from_slice(&node);
    }
    (out, made.root)
}

fn make_update(network: &Network, types: &Types, plan: &synthetic::Plan) -> synthetic::Bytes {
    let finalized = make_header(types, plan.finalized, plan.final_salt, None);
    let attested = make_header(types, plan.attested, plan.salt, Some(finalized.root));
    let version = network.version_at(network.epoch_of(plan.version_slot));
    let message = hash_pair(&attested.root, &network.domain([7, 0, 0, 0], version));
    let (bits, signature) = synthetic::sign(plan.tag, plan.signers, &message);
    let mut tail = bits;
    tail.extend_from_slice(&signature);
    tail.extend_from_slice(&plan.signature_slot.to_le_bytes());
    let mut proof = finalized.header.clone();
    for node in attested.state.branch(735) {
        proof.extend_from_slice(&node);
    }
    let mut full = attested.header.clone();
    match plan.next {
        Some(tag) => {
            full.extend_from_slice(cached_committee(tag));
            for node in attested.state.branch(2946) {
                full.extend_from_slice(&node);
            }
        }
        None => full.extend_from_slice(&vec![0u8; 48 * (synthetic::SIZE + 1) + 32 * 11]),
    }
    full.extend_from_slice(&proof);
    full.extend_from_slice(&tail);
    let mut finality = attested.header.clone();
    finality.extend_from_slice(&proof);
    finality.extend_from_slice(&tail);
    let mut optimistic = attested.header.clone();
    optimistic.extend_from_slice(&tail);
    synthetic::Bytes { update: full, finality, optimistic, attested: attested.root, finalized: finalized.root }
}

struct LightModel {
    network: Network,
    checkpoints: Vec<[u8; 32]>,
    committees: BTreeMap<u64, Vec<([u8; 32], Vec<G1Affine>)>>,
    signed_heads: BTreeSet<(u64, [u8; 32])>,
    signed_finals: BTreeSet<(u64, [u8; 32])>,
    last_final: Option<(u64, [u8; 32])>,
    halted: bool,
}

impl LightModel {
    fn new(network: Network, checkpoints: &[[u8; 32]]) -> LightModel {
        LightModel {
            network,
            checkpoints: checkpoints.to_vec(),
            committees: BTreeMap::new(),
            signed_heads: BTreeSet::new(),
            signed_finals: BTreeSet::new(),
            last_final: None,
            halted: false,
        }
    }

    fn record_committee(&mut self, period: u64, committee: &Committee) {
        if let Some(keys) = committee.keys() {
            let entry = self.committees.entry(period).or_default();
            if !entry.iter().any(|(root, _)| *root == committee.root) {
                entry.push((committee.root, keys));
            }
        }
    }

    fn on_bootstrap(&mut self, bootstrap: &Bootstrap) {
        if self.halted {
            return;
        }
        let slot = bootstrap.header.beacon.slot;
        if !self.checkpoints.contains(&bootstrap.header.beacon.root) {
            return;
        }
        if !bootstrap.header.sound {
            return;
        }
        let branch = &bootstrap.branch;
        if branch.len() != 11 || branch_root(&bootstrap.committee.root, branch, 2945) != bootstrap.header.beacon.state_root {
            return;
        }
        let period = self.network.period_of(slot);
        self.record_committee(period, &bootstrap.committee);
        self.signed_finals.insert((slot, bootstrap.header.beacon.root));
    }

    fn verify_update(&mut self, update: &Update, now: u64) {
        if self.halted {
            return;
        }
        let count: u64 = update.bits.iter().map(|byte| byte.count_ones() as u64).sum();
        let size = self.network.preset.committee_size as u64;
        if count > size || count * 3 < size * 2 {
            return;
        }
        if update.signature_slot > now || update.signature_slot <= update.attested.beacon.slot {
            return;
        }
        let sig_period = self.network.period_of(update.signature_slot);
        let Some(candidates) = self.committees.get(&sig_period) else { return };
        let before = update.signature_slot.saturating_sub(1);
        let version = self.network.version_at(self.network.epoch_of(before));
        let signing_root = hash_pair(&update.attested.beacon.root, &self.network.domain([7, 0, 0, 0], version));
        let mut valid_sig = false;
        for (_, keys) in candidates {
            let mut active = Vec::with_capacity(keys.len());
            for (index, key) in keys.iter().enumerate() {
                if index / 8 < update.bits.len() && (update.bits[index / 8] >> (index % 8)) & 1 == 1 {
                    active.push(*key);
                }
            }
            if aggregate_holds(&active, &signing_root, &update.signature) {
                valid_sig = true;
                break;
            }
        }
        if !valid_sig {
            return;
        }
        if !update.sound || !update.attested.sound {
            return;
        }
        self.signed_heads.insert((update.attested.beacon.slot, update.attested.beacon.root));
        if let Some(finalized) = &update.finalized {
            if finalized.beacon.slot <= update.attested.beacon.slot && (finalized.empty || finalized.sound) {
                let leaf = if finalized.empty { [0u8; 32] } else { finalized.beacon.root };
                if update.finality_branch.len() == 9
                    && branch_root(&leaf, &update.finality_branch, 735) == update.attested.beacon.state_root
                {
                    self.signed_finals.insert((finalized.beacon.slot, finalized.beacon.root));
                }
            }
        }
        if let Some(committee) = &update.committee {
            if update.committee_branch.len() == 11
                && branch_root(&committee.root, &update.committee_branch, 2946) == update.attested.beacon.state_root
            {
                let next_period = self.network.period_of(update.attested.beacon.slot) + 1;
                self.record_committee(next_period, committee);
            }
        }
    }

    fn check_after(&mut self, follower: &Follower, result: &Result<Vec<Notice>, Refusal>, now: u64) {
        if self.halted {
            assert_eq!(*result, Err(Refusal::Halted), "update accepted after contradiction");
            assert!(follower.halted().is_some(), "halted state was cleared");
            assert_eq!(follower.need(now), Need::Nothing);
            assert!(!follower.is_ready(now));
            return;
        }
        if follower.halted().is_some() {
            self.halted = true;
            assert_eq!(*result, Err(Refusal::Halted), "contradiction did not return Halted");
            assert_eq!(follower.need(now), Need::Nothing);
            assert!(!follower.is_ready(now));
            return;
        }
        if let Ok(notices) = result {
            for notice in notices {
                match notice {
                    Notice::Head(head) => {
                        assert!(head.signers as u64 * 3 >= self.network.preset.committee_size as u64 * 2, "head signed by less than 2/3");
                        assert!(self.signed_heads.contains(&(head.slot, head.beacon_root)), "head was not signed by 2/3 of its period committee");
                    }
                    Notice::Final(last) => {
                        assert!(last.signers as u64 * 3 >= self.network.preset.committee_size as u64 * 2, "final signed by less than 2/3");
                        assert!(self.signed_finals.contains(&(last.slot, last.beacon_root)), "final was not proven under 2/3 signed attested header");
                        if let Some((prev_slot, _)) = self.last_final {
                            assert!(last.slot > prev_slot, "finalized notice went backwards");
                        }
                    }
                }
            }
        }
        if let Some(last) = follower.finalized() {
            assert!(self.signed_finals.contains(&(last.slot, last.beacon_root)), "follower finalized without 2/3 committee proof");
            if let Some((prev_slot, prev_root)) = self.last_final {
                assert!(last.slot >= prev_slot, "finalized slot went backwards");
                if last.slot == prev_slot {
                    assert_eq!(last.beacon_root, prev_root, "finalized root changed at same slot");
                }
            }
            self.last_final = Some((last.slot, last.beacon_root));
        }
        if let Some(head) = follower.head() {
            assert!(self.signed_heads.contains(&(head.slot, head.beacon_root)), "follower head without 2/3 committee signature");
        }
    }
}

fn mutate_bytes(bytes: &mut [u8], kind: u8, pos_byte: u8) {
    if bytes.is_empty() {
        return;
    }
    let at = match kind {
        1 => (pos_byte as usize) % 112.min(bytes.len()),
        2 => 112 + (pos_byte as usize) % (bytes.len().saturating_sub(112).max(1)),
        3 => bytes.len().saturating_sub(1 + (pos_byte as usize) % 108.min(bytes.len())),
        4 => {
            let start = bytes.len().saturating_sub(108);
            if start < bytes.len() {
                bytes[start + (pos_byte as usize) % 4.min(bytes.len() - start)] ^= 1 << (pos_byte & 7);
            }
            return;
        }
        5 => {
            if bytes.len() >= 64 {
                let base = (pos_byte as usize * 32) % (bytes.len() - 64);
                for index in 0..32 {
                    bytes.swap(base + index, base + 32 + index);
                }
            }
            return;
        }
        _ => return,
    };
    if at < bytes.len() {
        bytes[at] ^= 1 << (pos_byte & 7);
    }
}

fn voted(follower: &Follower, slot: u64, salt: u8, choices: [u8; 4]) -> Option<Update> {
    let (network, types) = (synthetic_network(), types_for(0, 7));
    let made = make_header(types, slot, salt, None);
    let mut votes = Votes::new();
    let mut signers = 0;
    for (part, choice) in choices.into_iter().enumerate() {
        let count = (choice & 15).min(8) as usize;
        if count == 0 {
            continue;
        }
        let bytes = synthetic::vote(network, slot, &made.root, part, count);
        let vote = vote_of(network, &bytes).expect("a vote in the right form");
        if choice & 0x80 != 0 {
            let mut bent = bytes.clone();
            let at = 8 + (choice as usize >> 4) * 17 % 145;
            bent[at] ^= 1 | choice << 1;
            if let Some(bent) = vote_of(network, &bent) {
                let same = bent.root == vote.root && bent.part == vote.part && bent.bits == vote.bits && bent.signature == vote.signature;
                assert!(same || follower.vote_holds(&bent) != Some(true), "a vote nobody signed was taken");
            }
        }
        if follower.vote_holds(&vote) == Some(true) {
            assert!(votes.improves(&vote));
            votes.take(vote);
            signers += count as u64;
        }
    }
    assert_eq!(votes.signers(), signers);
    votes.update(network, &light::header_of(network, types, &made.header)?)
}

fn singly_voted(follower: &Follower, slot: u64, salt: u8, choices: [u8; 4]) -> Option<Update> {
    let (network, types) = (synthetic_network(), types_for(0, 7));
    let made = make_header(types, slot, salt, None);
    let seated = follower.seated_at(slot + 1)?;
    let known = synthetic::single(network, slot, &made.root, 0, 0);
    if seated.keys.is_empty() || !aggregate_holds(&seated.keys[..1], &message_of(network, slot, &made.root), &single_of(&known)?.signature) {
        return None;
    }
    let mut roll = Roll::new(seated);
    let mut lesson = Singles::new(network, slot, &made.root);
    let mut singles = Singles::new(network, slot, &made.root);
    let taught = u32::from_le_bytes(choices);
    let bent = taught.rotate_right(13) & taught.rotate_left(7);
    let mut honest = 0;
    let mut liars = Vec::new();
    for seat in 0..synthetic::SIZE {
        let single = single_of(&synthetic::single(network, slot, &made.root, seat, 7 * seat as u64)).expect("a single vote");
        let point = point_of(&single.signature).expect("a signature");
        if taught >> seat & 1 == 1 {
            assert_eq!(roll.name(&lesson, single.validator, &point), Some(seat), "a key was given to another validator");
            assert!(roll.name(&lesson, single.validator + 1, &point).is_none(), "one key for two validators");
            assert!(lesson.take(&roll, seat, point, 0));
            let lies = bent >> seat & 1 == 1;
            let told = if lies { point_of(&single_of(&synthetic::single(network, slot, &[seat as u8; 32], seat, 0))?.signature)? } else { point };
            assert!(singles.take(&roll, roll.member(single.validator).expect("a named validator"), told, seat as u64));
            if lies { liars.push(seat as u64) } else { honest += 1 }
        }
    }
    assert!(lesson.weed(&roll).is_empty(), "true votes were weeded out");
    if singles.signers() > 0 {
        assert_eq!(singles.weed(&roll), liars, "the wrong votes were weeded out");
    }
    assert_eq!(singles.signers(), honest);
    if honest == 0 { None } else { Some(singles.update(&roll, &light::header_of(network, types, &made.header)?)) }
}

fn message_of(network: &Network, slot: u64, root: &[u8; 32]) -> [u8; 32] {
    hash_pair(root, &network.domain([7, 0, 0, 0], network.version_at(network.epoch_of(slot))))
}

pub fn light_client(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut take = Take(input);
    let mode = take.byte();
    if mode & 3 == 0 {
        let preset = ((mode >> 2) & 1) as usize;
        let fork = 1 + ((mode >> 3) as usize % 7);
        let which = (mode >> 6) & 3;
        let types = types_for(preset, fork);
        let network = if preset == 0 { synthetic_network().clone() } else { Network::mainnet() };
        let data = take.0;
        match which {
            0 => {
                if let Some(boot) = light::bootstrap_of(&network, types, data) {
                    digest.bytes(&boot.header.beacon.root);
                    digest.bytes(&boot.header.execution_root(&network));
                    digest.word(boot.committee.keys().is_some() as u64);
                }
            }
            1 => {
                if let Some(upd) = light::update_of(&network, types, data) {
                    digest.bytes(&upd.attested.beacon.root);
                    digest.word(upd.signers());
                    digest.word(upd.finalized_slot());
                }
            }
            2 => {
                if let Some(upd) = light::finality_update_of(&network, types, data) {
                    digest.bytes(&upd.attested.beacon.root);
                    digest.word(upd.signers());
                    digest.word(upd.finalized_slot());
                }
            }
            _ => {
                if let Some(upd) = light::optimistic_update_of(&network, types, data) {
                    digest.bytes(&upd.attested.beacon.root);
                    digest.word(upd.signers());
                }
            }
        }
        return digest.finish();
    }

    let network = synthetic_network();
    let types = types_for(0, 7);
    let two_cp = (mode & 4) != 0;
    let slot0 = 8 + (take.byte() as u64 % 32);
    let salt0 = 1 + (take.byte() % 3);
    let boot0 = make_bootstrap(types, slot0, salt0);
    let mut checkpoints = vec![boot0.1];
    let mut boots = vec![boot0.0];
    if two_cp {
        let slot1 = slot0 + (take.byte() as u64 % 80);
        let salt1 = match take.byte() % 3 {
            0 => salt0,
            1 => synthetic::OTHER_CHAIN,
            _ => salt0 + 1,
        };
        let boot1 = make_bootstrap(types, slot1, salt1);
        checkpoints.push(boot1.1);
        boots.push(boot1.0);
    }
    let mut follower = Follower::new(network.clone(), &checkpoints);
    let mut model = LightModel::new(network.clone(), &checkpoints);
    for mut raw in boots {
        let mut_b = take.byte();
        if mut_b & 7 == 7 {
            mutate_bytes(&mut raw, 1 + (mut_b >> 3) % 5, mut_b);
        }
        if let Some(parsed) = light::bootstrap_of(network, types, &raw) {
            model.on_bootstrap(&parsed);
            let res = follower.on_bootstrap(&parsed);
            digest.word(res.is_ok() as u64);
        }
    }

    let mut cur_slot = slot0;
    let mut history: Vec<Update> = Vec::new();
    let mut steps = 0usize;
    while !take.0.is_empty() && steps < 8 {
        steps += 1;
        let cmd = take.byte();
        let a_delta = take.byte() as u64;
        let f_delta = take.byte() as u64;
        let s_delta = take.byte() as u64;
        let extra = take.byte();
        let mut_op = take.byte();

        let by_votes = matches!(cmd & 15, 13 | 14);
        let (update, now) = if by_votes {
            let slot = cur_slot + 1 + (a_delta % 72);
            let votes = if cmd & 15 == 13 { singly_voted } else { voted };
            let Some(update) = votes(&follower, slot, if cmd & 64 == 0 { salt0 } else { salt0.wrapping_add(1) }, [f_delta as u8, s_delta as u8, extra, mut_op]) else { continue };
            (update, slot + 1)
        } else if (cmd & 15) == 15 && !history.is_empty() {
            let picked = history[(a_delta as usize) % history.len()].clone();
            let now = cur_slot + 1 + (s_delta % 128);
            (picked, now)
        } else {
            let attested = if cmd & 16 == 0 {
                cur_slot + 1 + (a_delta % 72)
            } else {
                slot0 + (a_delta % 256)
            };
            let finalized = attested.saturating_sub(f_delta % 40);
            let sig_slot = if cmd & 32 == 0 { attested + 1 + (s_delta % 4) } else { attested.saturating_add(s_delta % 80) };
            let now = if extra & 16 == 0 { sig_slot + (extra as u64 & 7) } else { sig_slot.saturating_sub(1 + (extra as u64 & 3)) };
            let signers = match extra & 7 {
                0 => 22,
                1 => 23,
                2 => 32,
                3 => 21,
                4 => 0,
                5 => 16,
                _ => 22 + (extra as usize >> 5),
            };
            let mut plan = synthetic::plan(attested, finalized);
            plan.signature_slot = sig_slot;
            plan.signers = signers.min(synthetic::SIZE);
            plan.salt = match (cmd >> 6) & 3 {
                0 | 1 => salt0,
                2 => salt0.wrapping_add(1),
                _ => synthetic::OTHER_CHAIN,
            };
            plan.final_salt = if extra & 8 == 0 { plan.salt } else { plan.salt.wrapping_add(1) };
            plan.tag = match (mut_op >> 5) & 3 {
                0 | 1 => sig_slot / 64 + if plan.salt == synthetic::OTHER_CHAIN { 51 } else { 1 },
                2 => 1 + sig_slot / 64,
                _ => (sig_slot / 64 + 2) % 32,
            };
            plan.next = match (mut_op >> 3) & 3 {
                0 | 1 => Some(attested / 64 + 2 + if plan.salt == synthetic::OTHER_CHAIN { 50 } else { 0 }),
                2 => None,
                _ => Some((attested / 64 + 9) % 32),
            };
            if extra & 32 != 0 {
                plan.version_slot = 320;
            }
            let built = make_update(network, types, &plan);
            let mut raw = match cmd % 3 {
                0 => built.update,
                1 => built.finality,
                _ => built.optimistic,
            };
            let mkind = mut_op & 7;
            if mkind >= 1 && mkind <= 5 {
                mutate_bytes(&mut raw, mkind, a_delta as u8);
            }
            let parsed = match cmd % 3 {
                0 => light::update_of(network, types, &raw),
                1 => light::finality_update_of(network, types, &raw),
                _ => light::optimistic_update_of(network, types, &raw),
            };
            let Some(parsed) = parsed else { continue };
            cur_slot = cur_slot.max(attested);
            (parsed, now)
        };

        digest.word(follower.is_stale(&update) as u64);
        model.verify_update(&update, now);
        let result = follower.on_update(&update, now);
        assert!(!by_votes || result != Err(Refusal::Fault(Fault::Signature)), "votes that hold one by one do not hold together");
        model.check_after(&follower, &result, now);
        if model.halted {
            let extra_boot = make_bootstrap(types, slot0 + 64, salt0).0;
            if let Some(parsed) = light::bootstrap_of(network, types, &extra_boot) {
                assert_eq!(follower.on_bootstrap(&parsed), Err(Refusal::Halted));
            }
        }
        digest.text(&result.is_ok());
        if let Some(h) = follower.head() {
            digest.word(h.slot);
            digest.bytes(&h.beacon_root);
        }
        if let Some(f) = follower.finalized() {
            digest.word(f.slot);
            digest.bytes(&f.beacon_root);
            digest.text(&follower.agrees(network.epoch_of(f.slot), &f.beacon_root));
        }
        history.push(update);
    }
    digest.finish()
}

pub fn light_client_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let mut raw_boot = vec![0 | (6 << 3)];
    raw_boot.extend_from_slice(beacon_vectors::CHAIN_BOOTSTRAP);
    seeds.push(raw_boot);
    for (_, bytes, _, _) in beacon_vectors::CHAIN_STEPS.iter().take(3) {
        if !bytes.is_empty() {
            let mut seed = vec![0 | (6 << 3) | (1 << 6)];
            seed.extend_from_slice(bytes);
            seeds.push(seed);
        }
    }
    let net = synthetic_network();
    let types = types_for(0, 7);
    let built = make_update(net, types, &synthetic::plan(40, 24));
    for (which, bytes) in [(1u8, &built.update), (2, &built.finality), (3, &built.optimistic)] {
        let mut seed = vec![0 | (6 << 3) | (which << 6)];
        seed.extend_from_slice(bytes);
        seeds.push(seed);
    }
    seeds.push(vec![
        1, 8, 0, 0,
        0, 24, 16, 0, 0, 0,
        0, 60, 12, 0, 1, 0,
        1, 60, 10, 0, 2, 0,
        2, 5, 0, 0, 0, 0,
    ]);
    seeds.push(vec![
        1, 8, 0, 0,
        0, 30, 12, 0, 3, 0,
        0, 30, 12, 0, 0, 0,
        128, 30, 12, 0, 0, 0,
        0, 40, 8, 0, 0, 0,
    ]);
    seeds.push(vec![
        5, 8, 0, 56, 0, 0, 0,
        0, 24, 16, 0, 0, 0,
        0, 60, 12, 0, 0, 0,
    ]);
    seeds.push(vec![
        5, 8, 0, 56, 1, 0, 0,
        0, 24, 16, 0, 0, 0,
        0, 60, 12, 0, 0, 0,
    ]);
    seeds.push(vec![
        1, 8, 0, 0,
        0, 24, 16, 0, 0, 0,
        14, 5, 0x98, 0xa8, 0, 0xf6,
        14, 5, 0xc8, 8, 0xd5, 0,
        78, 36, 8, 0xe8, 8, 0xb8,
        78, 0, 8, 8, 8, 8,
        13, 3, 0xff, 0xff, 0x7f, 0xff,
        77, 9, 0xff, 0xef, 0xff, 0x3f,
        13, 1, 0x35, 0xf2, 0xff, 0xff,
    ]);
    seeds
}

fn split_positions(cuts: &[u8], len: usize) -> Vec<usize> {
    let mut points: Vec<usize> = cuts.iter().map(|byte| (*byte as usize * len) / 256).collect();
    points.push(0);
    points.push(len);
    points.sort_unstable();
    points.dedup();
    points
}

pub fn beacon_wire(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut take = Take(input);
    let mode = take.byte();
    match mode & 3 {
        0 => {
            let data = take.0;
            if let Some(status) = Status::decode(data) {
                let again = status.encode(data.len() == 92);
                assert_eq!(again, data, "Status encode/decode mismatch");
                let v1 = status.encode(false);
                let v2 = status.encode(true);
                assert_eq!(Status::decode(&v1).unwrap().head_slot, status.head_slot);
                assert_eq!(Status::decode(&v2).unwrap(), status);
                digest.bytes(&again);
            }
            if let Some(cgc) = wire::custody_in(data) {
                digest.word(cgc);
            }
            for version in 1..=3 {
                let meta = wire::metadata(version);
                digest.bytes(&meta);
                if version == 3 {
                    assert_eq!(wire::custody_in(&meta), Some(0));
                }
            }
            let mut root = [0u8; 32];
            for (index, byte) in data.iter().take(32).enumerate() {
                root[index] = *byte;
            }
            let cols: Vec<usize> = data.iter().take(16).map(|byte| (*byte as usize) % 128).collect();
            digest.bytes(&wire::columns_request(&root, &cols));
            let d = [root[0], root[1], root[2], root[3]];
            digest.bytes(&wire::topic(d, &data[..data.len().min(32)]));
        }
        1 => {
            let most = (u16::from_le_bytes([take.byte(), take.byte()]) as usize).min(65536);
            let code = take.byte();
            let data = take.0;
            if let Ok(plain) = wire::read_request(data, most) {
                assert!(plain.len() <= most && !plain.is_empty());
                let again = wire::request(&plain);
                let back = wire::read_request(&again, most).expect("re-encoded request must decode");
                assert_eq!(back, plain);
                digest.bytes(&plain);
            }
            if data.len() <= 4096 {
                let encoded = wire::answer(code, data);
                let mut reader = Reading::new(false, data.len().max(256));
                let mut chunks = Vec::new();
                if code == wire::SUCCESS || data.len() <= 256 {
                    reader.feed(&encoded, &mut chunks).expect("answer must round-trip through Reading");
                    assert!(reader.is_clean());
                    assert_eq!(chunks.len(), 1);
                    assert_eq!(chunks[0].code, code);
                    assert_eq!(chunks[0].plain, data);
                }
                digest.bytes(&encoded);
            }
        }
        2 => {
            let wanted = (u16::from_le_bytes([take.byte(), take.byte()]) as usize).min(65536);
            let cut_count = (take.byte() as usize) % 32;
            let cuts = take.piece(cut_count);
            let data = take.0;
            let mut whole = frame::Decoder::new(wanted);
            let whole_res = whole.feed(data);

            let points = split_positions(cuts, data.len());
            let mut piece = frame::Decoder::new(wanted);
            let mut held = Vec::new();
            let mut total_used = 0usize;
            let mut piece_err = None;
            for window in points.windows(2) {
                held.extend_from_slice(&data[window[0]..window[1]]);
                match piece.feed(&held) {
                    Ok(used) => {
                        total_used += used;
                        held.drain(..used);
                    }
                    Err(error) => {
                        piece_err = Some(error);
                        break;
                    }
                }
            }
            match (whole_res, piece_err) {
                (Ok(used), None) => {
                    assert_eq!(total_used, used, "snappy frame consumed bytes differ whole vs pieces");
                    assert_eq!(piece.is_done(), whole.is_done(), "snappy frame done differs whole vs pieces");
                    assert_eq!(piece.plain, whole.plain, "snappy frame plain differs whole vs pieces");
                    if whole.is_done() {
                        let mut again = Vec::new();
                        frame::encode(&whole.plain, &mut again);
                        let mut check = frame::Decoder::new(whole.plain.len());
                        let used2 = check.feed(&again).expect("re-encoded snappy frame must decode");
                        assert!(check.is_done() && used2 == again.len() && check.plain == whole.plain);
                    }
                    digest.word(used as u64);
                    digest.bytes(&whole.plain);
                }
                (Err(e1), Some(e2)) => {
                    assert_eq!(e1, e2, "snappy frame errors differ whole vs pieces");
                    digest.text(&e1);
                }
                (left, right) => panic!("snappy frame whole vs pieces disagree: {left:?} vs {right:?}"),
            }
        }
        _ => {
            let context = (mode & 4) != 0;
            let most = (u16::from_le_bytes([take.byte(), take.byte()]) as usize).min(65536);
            let cut_count = (take.byte() as usize) % 32;
            let cuts = take.piece(cut_count);
            let data = take.0;

            let mut whole = Reading::new(context, most);
            let mut whole_chunks = Vec::new();
            let whole_res = whole.feed(data, &mut whole_chunks);

            let points = split_positions(cuts, data.len());
            let mut piece = Reading::new(context, most);
            let mut piece_chunks = Vec::new();
            let mut piece_res = Ok(());
            for window in points.windows(2) {
                if let Err(error) = piece.feed(&data[window[0]..window[1]], &mut piece_chunks) {
                    piece_res = Err(error);
                    break;
                }
            }
            assert_eq!(whole_res, piece_res, "Reading result differs whole vs pieces");
            assert_eq!(whole_chunks, piece_chunks, "Reading chunks differ whole vs pieces");
            if whole_res.is_ok() {
                assert_eq!(whole.is_clean(), piece.is_clean(), "Reading is_clean differs whole vs pieces");
            }
            digest.word(whole_chunks.len() as u64);
            for chunk in &whole_chunks {
                let limit = if chunk.code == wire::SUCCESS { most } else { 256 };
                assert!(chunk.plain.len() <= limit, "Reading emitted chunk exceeding limit");
                digest.word(chunk.code as u64);
                digest.bytes(&chunk.digest);
                digest.bytes(&chunk.plain);
            }
        }
    }
    digest.finish()
}

pub fn beacon_wire_seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let status = Status {
        digest: [1, 2, 3, 4],
        finalized_root: [5; 32],
        finalized_epoch: 100,
        head_root: [6; 32],
        head_slot: 3250,
        earliest_slot: 1000,
    };
    seeds.push([vec![0], status.encode(false)].concat());
    seeds.push([vec![0], status.encode(true)].concat());
    seeds.push([vec![0], wire::metadata(3)].concat());
    let req = wire::request(b"hello beacon wire request payload");
    seeds.push([vec![1, 0, 1, 0], req].concat());
    let plain = b"snappy framed beacon test data repeated repeated repeated";
    let mut framed = Vec::new();
    frame::encode(plain, &mut framed);
    let len = (plain.len() as u16).to_le_bytes();
    seeds.push([vec![2, len[0], len[1], 4, 10, 50, 120, 200], framed.clone()].concat());
    let mut with_skip = framed[..10].to_vec();
    with_skip.extend_from_slice(&[0x80, 20, 0, 0]);
    with_skip.extend_from_slice(&[0xaa; 20]);
    with_skip.extend_from_slice(&framed[10..]);
    let mut byte_cuts = vec![2, len[0], len[1], 24];
    for step in 0..24u8 {
        byte_cuts.push(step * 10);
    }
    byte_cuts.extend_from_slice(&with_skip);
    seeds.push(byte_cuts);
    let ans = wire::answer(0, plain);
    seeds.push([vec![3, 0, 1, 5, 5, 20, 60, 140, 220], ans.clone(), ans.clone()].concat());
    let mut ctx_chunk = vec![0, 0xaa, 0xbb, 0xcc, 0xdd];
    ctx_chunk.extend_from_slice(&wire::request(plain));
    seeds.push([vec![7, 0, 1, 5, 10, 30, 80, 150, 210], ctx_chunk.clone(), ctx_chunk].concat());
    seeds
}

struct BlobPack {
    blob: Vec<u8>,
    extended: Vec<u8>,
    commitment: [u8; 48],
}

struct ColumnFixture {
    assembler: Assembler,
    first: BlobPack,
    second: OnceLock<BlobPack>,
    fulu_sidecar: Vec<u8>,
    gloas_sidecar: Vec<u8>,
    fulu_body: Vec<u8>,
    gloas_body: Vec<u8>,
}

impl ColumnFixture {
    fn pack(&self, row: usize) -> &BlobPack {
        if row == 0 {
            &self.first
        } else {
            self.second.get_or_init(|| {
                let mut c1 = vec![[0u8; 32]; 8];
                c1[0][31] = 5;
                c1[2][31] = 13;
                c1[6][31] = 19;
                let blob = eval_poly(&c1);
                let extended = self.assembler.cells.extend(&blob).unwrap();
                let commitment = self.assembler.committer.commit(&blob).unwrap();
                BlobPack { blob, extended, commitment }
            })
        }
    }
}

fn eval_poly(coefficients: &[[u8; 32]]) -> Vec<u8> {
    let modulus = U256::from_be_bytes(&SCALAR_MODULUS_BE);
    let root = U256::from_be_bytes(&kzg_vectors::ROOT_OF_UNITY);
    let mut blob = vec![0u8; 131072];
    let mut x = U256::from_u64(1);
    for power in 0..4096u32 {
        let mut value = U256::ZERO;
        for coeff in coefficients.iter().rev() {
            value = value.mulmod(x, modulus).addmod(U256::from_be_bytes(coeff), modulus);
        }
        let at = 32 * (power.reverse_bits() >> 20) as usize;
        blob[at..at + 32].copy_from_slice(&value.to_be_bytes());
        x = x.mulmod(root, modulus);
    }
    blob
}

fn column_fixture() -> &'static ColumnFixture {
    static FIX: OnceLock<ColumnFixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let assembler = Assembler::new();
        let mut c0 = vec![[0u8; 32]; 8];
        c0[0][31] = 3;
        c0[3][31] = 7;
        c0[7][31] = 11;
        let b0 = eval_poly(&c0);
        let e0 = assembler.cells.extend(&b0).unwrap();
        let cm0 = assembler.committer.commit(&b0).unwrap();

        let fulu_types = types_for(0, 6);
        let gloas_types = types_for(0, 7);
        let fulu_body = sample_ssz(&fulu_types.schema, fulu_types.body.unwrap(), 1, 7);
        let gloas_body = sample_ssz(&gloas_types.schema, gloas_types.body.unwrap(), 1, 9);

        let mut inf = [0u8; 48];
        inf[0] = 0xc0;
        let cell0 = &e0[0..BYTES_PER_CELL];
        let cm_root = fulu_types.schema.root(fulu_types.commitments, &cm0).unwrap();
        let mut tree = synthetic::Tree::new(2);
        tree.put(27, cm_root);
        let mut header = Vec::with_capacity(112);
        header.extend_from_slice(&16u64.to_le_bytes());
        header.extend_from_slice(&1u64.to_le_bytes());
        header.extend_from_slice(&[2; 32]);
        header.extend_from_slice(&[3; 32]);
        header.extend_from_slice(&tree.node(1));
        let mut signed_header = header;
        signed_header.extend_from_slice(&[0u8; 96]);
        let branch = tree.branch(27);

        let fixed_fulu = 8 + 4 + 4 + 4 + 208 + 128;
        let off_col = fixed_fulu as u32;
        let off_cm = off_col + BYTES_PER_CELL as u32;
        let off_pr = off_cm + 48;
        let mut fulu_sidecar = Vec::new();
        fulu_sidecar.extend_from_slice(&0u64.to_le_bytes());
        fulu_sidecar.extend_from_slice(&off_col.to_le_bytes());
        fulu_sidecar.extend_from_slice(&off_cm.to_le_bytes());
        fulu_sidecar.extend_from_slice(&off_pr.to_le_bytes());
        fulu_sidecar.extend_from_slice(&signed_header);
        for node in &branch {
            fulu_sidecar.extend_from_slice(node);
        }
        fulu_sidecar.extend_from_slice(cell0);
        fulu_sidecar.extend_from_slice(&cm0);
        fulu_sidecar.extend_from_slice(&inf);

        let fixed_gloas = 8 + 4 + 4 + 8 + 32;
        let mut gloas_sidecar = Vec::new();
        gloas_sidecar.extend_from_slice(&0u64.to_le_bytes());
        gloas_sidecar.extend_from_slice(&(fixed_gloas as u32).to_le_bytes());
        gloas_sidecar.extend_from_slice(&((fixed_gloas + BYTES_PER_CELL) as u32).to_le_bytes());
        gloas_sidecar.extend_from_slice(&16u64.to_le_bytes());
        gloas_sidecar.extend_from_slice(&[9; 32]);
        gloas_sidecar.extend_from_slice(cell0);
        gloas_sidecar.extend_from_slice(&inf);

        ColumnFixture {
            assembler,
            first: BlobPack { blob: b0, extended: e0, commitment: cm0 },
            second: OnceLock::new(),
            fulu_sidecar,
            gloas_sidecar,
            fulu_body,
            gloas_body,
        }
    })
}

pub fn data_columns(input: &[u8]) -> u64 {
    let mut digest = Digest::new();
    let mut take = Take(input);
    let mode = take.byte();
    let fix = column_fixture();
    match mode & 15 {
        0..=9 => {
            let gloas = (mode & 16) != 0;
            let preset = ((mode >> 5) & 1) as usize;
            let types = types_for(preset, if gloas { 7 } else { 6 });
            let network = if preset == 0 { synthetic_network().clone() } else { Network::mainnet() };
            let mut assembled_sidecar = Vec::new();
            let raw = if (mode & 15) >= 5 && gloas && take.0.len() <= 128 {
                let mut hdr = vec![0u8; 56];
                let copy = take.0.len().min(56);
                hdr[..copy].copy_from_slice(&take.0[..copy]);
                assembled_sidecar.extend_from_slice(&hdr);
                assembled_sidecar.extend_from_slice(&fix.gloas_sidecar[56..]);
                assembled_sidecar.as_slice()
            } else {
                take.0
            };
            match columns::read(&network, types, raw) {
                Ok(col) => {
                    assert!(col.index < 128 && col.count() > 0);
                    assert!(col.count() as u64 <= network.blob_limit_at(network.epoch_of(col.slot)).blobs, "column exceeded blob limit");
                    assert_eq!(col.proofs.len(), col.count() * 48);
                    digest.word(col.index as u64);
                    digest.word(col.slot);
                    digest.bytes(&col.block_root);
                    digest.bytes(col.cell(0));
                    if !col.commitments.is_empty() {
                        let hashes = columns::versioned_hashes(&col.commitments);
                        let rows = columns::rows_of(&col.commitments, &hashes).expect("rows_of must find its own hashes");
                        assert_eq!(rows.len(), hashes.len());
                        digest.word(rows.len() as u64);
                    }
                }
                Err(fault) => digest.text(&fault),
            }
        }
        10..=13 => {
            let gloas = (mode & 16) != 0;
            let types = types_for(((mode >> 5) & 1) as usize, if gloas { 7 } else { 6 });
            if let Some(commitments) = columns::commitments_of(types, take.0) {
                assert_eq!(commitments.len() % 48, 0);
                let hashes = columns::versioned_hashes(&commitments);
                let mut queried = hashes.clone();
                queried.reverse();
                if let Some(rows) = columns::rows_of(&commitments, &queried) {
                    assert_eq!(rows.len(), queried.len());
                    for (index, row) in rows.iter().enumerate() {
                        let mut one = [0u8; 48];
                        one.copy_from_slice(&commitments[48 * row..48 * row + 48]);
                        assert_eq!(kzg::kzg_to_versioned_hash(&one), queried[index]);
                    }
                    digest.word(rows.len() as u64);
                }
                if !hashes.is_empty() {
                    let mut missing = hashes[0];
                    missing[0] ^= 0xff;
                    assert!(columns::rows_of(&commitments, &[missing]).is_none());
                }
                digest.bytes(&commitments);
            }
        }
        _ => {
            let count = 1 + ((mode >> 4) & 1) as usize;
            let order_kind = (mode >> 5) & 3;
            let damage_kind = take.byte();
            let target_col_raw = take.byte();
            let target_col = (target_col_raw as usize) % 64;
            let mut probe = fix.gloas_sidecar.clone();
            probe[0] = target_col_raw;
            if let Ok(col) = columns::read(synthetic_network(), types_for(0, 7), &probe) {
                assert!(col.index < 128 && col.count() > 0);
                digest.word(col.index as u64);
            }
            let target_row = (take.byte() as usize) % count;
            let target_off = u16::from_le_bytes([take.byte(), take.byte()]) as usize % BYTES_PER_CELL;
            let flip = take.byte() | 1;
            let step = (take.byte() as usize * 2 + 1) % 128;
            let start = (take.byte() as usize) % 128;

            let mut indices: Vec<usize> = match order_kind {
                0 => (0..64).collect(),
                1 => (64..128).collect(),
                2 => (0..64).map(|i| (start + i * step) % 128).collect(),
                _ => (0..64).map(|i| if i == target_col { (i + 1) % 64 } else { i }).collect(),
            };
            let distinct = {
                let mut seen = [false; 128];
                indices.iter().all(|&c| {
                    if c >= 128 || seen[c] {
                        false
                    } else {
                        seen[c] = true;
                        true
                    }
                })
            };

            let mut inf = [0u8; 48];
            inf[0] = 0xc0;
            let mut cols: Vec<Column> = Vec::with_capacity(64);
            for &col_idx in &indices {
                let mut cells = Vec::with_capacity(count * BYTES_PER_CELL);
                let mut proofs = Vec::with_capacity(count * 48);
                for row in 0..count {
                    let pack = fix.pack(row);
                    cells.extend_from_slice(&pack.extended[col_idx * BYTES_PER_CELL..(col_idx + 1) * BYTES_PER_CELL]);
                    proofs.extend_from_slice(&inf);
                }
                cols.push(Column { index: col_idx, slot: 16, block_root: [1; 32], cells, proofs, commitments: Vec::new() });
            }
            let mut commitments = Vec::with_capacity(count * 48);
            for row in 0..count {
                commitments.extend_from_slice(&fix.pack(row).commitment);
            }
            let rows: Vec<usize> = match (mode >> 7) & 1 {
                0 => (0..count).collect(),
                _ => vec![count - 1],
            };
            let valid_rows = rows.iter().all(|&r| r < count);

            let mut damaged_cell_in_rows = false;
            match damage_kind % 6 {
                0 => {}
                1 => {
                    let at = target_row * BYTES_PER_CELL + target_off;
                    cols[target_col].cells[at] ^= flip;
                    damaged_cell_in_rows = rows.contains(&target_row);
                }
                2 => {
                    let at = target_row * BYTES_PER_CELL + (target_off / 32) * 32;
                    cols[target_col].cells[at..at + 32].copy_from_slice(&SCALAR_MODULUS_BE);
                    damaged_cell_in_rows = rows.contains(&target_row);
                }
                3 => {
                    let at = target_row * 48 + (target_off % 48);
                    commitments[at] ^= flip;
                }
                4 => {
                    let at = target_row * 48 + (target_off % 48);
                    cols[target_col].proofs[at] ^= flip;
                }
                _ => {
                    cols[target_col].cells.truncate(0);
                    indices[target_col] = cols[target_col].index;
                }
            }

            let refs: Vec<&Column> = cols.iter().collect();
            let result = fix.assembler.assemble(&refs, &commitments, &rows);
            match &result {
                Assembled::Blobs(blobs) => {
                    assert_eq!(blobs.len(), rows.len(), "assembled blob count mismatch");
                    for (blob, &row) in blobs.iter().zip(&rows) {
                        let got = fix.assembler.committer.commit(blob).expect("assembled blob must commit");
                        assert_eq!(got.as_slice(), &commitments[48 * row..48 * row + 48], "assembled blob has wrong commitment");
                    }
                    if damage_kind % 6 == 0 && distinct && valid_rows {
                        for (blob, &row) in blobs.iter().zip(&rows) {
                            assert_eq!(blob.as_slice(), fix.pack(row).blob.as_slice());
                        }
                    }
                    digest.word(1);
                    for blob in blobs {
                        digest.bytes(&blob[..64.min(blob.len())]);
                    }
                }
                Assembled::Bad(liars) => {
                    assert!(!(damage_kind % 6 == 0 && distinct && valid_rows), "honest columns reported as bad");
                    if damaged_cell_in_rows && distinct && valid_rows {
                        assert!(liars.contains(&cols[target_col].index), "liar was not identified");
                    }
                    digest.word(2);
                    for liar in liars {
                        digest.word(*liar as u64);
                    }
                }
                Assembled::Unusable => {
                    assert!(!(damage_kind % 6 == 0 && distinct && valid_rows), "honest columns reported unusable");
                    digest.word(3);
                }
            }
        }
    }
    digest.finish()
}

pub fn column_seeds() -> Vec<Vec<u8>> {
    let fix = column_fixture();
    let mut edge_hdr = fix.gloas_sidecar[..56].to_vec();
    edge_hdr[0] = 127;
    vec![
        [vec![0], fix.fulu_sidecar.clone()].concat(),
        [vec![16], fix.gloas_sidecar.clone()].concat(),
        [vec![21], edge_hdr].concat(),
        [vec![10], fix.fulu_body.clone()].concat(),
        [vec![26], fix.gloas_body.clone()].concat(),
        vec![14, 0, 0, 0, 0, 0, 1, 1, 0],
        vec![14, 1, 7, 0, 12, 0, 1, 1, 0],
        vec![14 | (1 << 5), 1, 13, 0, 31, 0, 1, 1, 0],
    ]
}
