use std::sync::Arc;

use beacon::Network;
use beacon::types::Types;
use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Fork;
use beaconstate::Forms;
use beaconstate::blank::container;
use beaconstate::blank::zero;
use beaconstate::bytes::number_chunk;
use beaconstate::bytes::root_at;
use beaconstate::place::blob;
use keyed::HashMap;
use statetransition::Checks;
use statetransition::Context;
use statetransition::Refusal;
use statetransition::access;
use statetransition::block;
use statetransition::gloas;
use statetransition::registry;
use statetransition::views;

use crate::blobs;
use crate::genesis;
use crate::genesis::Setup;
use crate::keys::Keys;
use crate::ssz;

pub type Root = [u8; 32];

const STATE_ROOT_AT: usize = 48;
const SIGNED_HEAD: usize = 100;
const MOST_VOTED_SLOTS: u64 = 8;
const BLOB_GAS: u64 = 131_072;
const COMMITMENTS_FIELD: usize = 11;
const UNKNOWN_HASH: Root = [0xbb; 32];
const FEE_RECIPIENT: [u8; 20] = [0xfe; 20];
const DOMAIN_SELECTION_PROOF: [u8; 4] = [5, 0, 0, 0];
const DOMAIN_PROPOSER_PREFERENCES: [u8; 4] = [13, 0, 0, 0];
const BUILDER_KEYS_FROM: u64 = 1 << 32;
const DOMAIN_AGGREGATE_AND_PROOF: [u8; 4] = [6, 0, 0, 0];
const DOMAIN_SYNC_SELECTION_PROOF: [u8; 4] = [8, 0, 0, 0];
const DOMAIN_CONTRIBUTION_AND_PROOF: [u8; 4] = [9, 0, 0, 0];
const AGGREGATE_HEAD: u32 = 108;
pub const ATTESTATION_SUBNETS: u64 = 64;
pub const SYNC_SUBNETS: u64 = 4;
pub const TARGET_AGGREGATORS: u64 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    Unknown(Root),
    Rules(Refusal),
    Slot(u64),
    Encoding,
}

impl From<Refusal> for Trouble {
    fn from(refusal: Refusal) -> Trouble {
        Trouble::Rules(refusal)
    }
}

#[derive(Clone, Debug)]
pub enum Who {
    All,
    Nobody,
    Below(u32),
    From(u32),
    Share(u64, u64),
    Those(Vec<u32>),
    Except(Vec<u32>),
}

impl Who {
    pub fn has(&self, validator: u32) -> bool {
        match self {
            Who::All => true,
            Who::Nobody => false,
            Who::Below(bound) => validator < *bound,
            Who::From(bound) => validator >= *bound,
            Who::Share(percent, salt) => {
                let mixed = (u64::from(validator) ^ *salt).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                (mixed >> 33) % 100 < *percent
            }
            Who::Those(list) => list.contains(&validator),
            Who::Except(list) => !list.contains(&validator),
        }
    }
}

#[derive(Clone, Debug)]
pub struct With {
    pub attestations: Vec<Vec<u8>>,
    pub sync: Who,
    pub proposer_slashings: Vec<Vec<u8>>,
    pub attester_slashings: Vec<Vec<u8>>,
    pub exits: Vec<Vec<u8>>,
    pub bls_changes: Vec<Vec<u8>>,
    pub graffiti: [u8; 32],
    pub transactions: Vec<Vec<u8>>,
    pub blobs: Vec<usize>,
    pub on_payload: bool,
    pub payload_votes: Vec<Vec<u8>>,
    pub builder_deposits: Vec<Vec<u8>>,
    pub builder: Option<(u64, u64, u64)>,
}

impl With {
    pub fn new() -> With {
        With {
            attestations: Vec::new(),
            sync: Who::All,
            proposer_slashings: Vec::new(),
            attester_slashings: Vec::new(),
            exits: Vec::new(),
            bls_changes: Vec::new(),
            graffiti: [0u8; 32],
            transactions: Vec::new(),
            blobs: Vec::new(),
            on_payload: true,
            payload_votes: Vec::new(),
            builder_deposits: Vec::new(),
            builder: None,
        }
    }

    pub fn tagged(tag: u8) -> With {
        let mut with = With::new();
        with.graffiti = [tag; 32];
        with
    }
}

impl Default for With {
    fn default() -> With {
        With::new()
    }
}

#[derive(Clone, Debug)]
pub struct Made {
    pub root: Root,
    pub parent: Root,
    pub slot: u64,
    pub proposer: u64,
    pub state_root: Root,
    pub body_root: Root,
    pub signature: [u8; 96],
    pub signed: Vec<u8>,
    pub hash: Root,
    pub number: u64,
    pub blobs: Vec<usize>,
    pub inclusion: [Root; 4],
    pub gloas: bool,
    pub on_payload: bool,
    pub parent_hash: Root,
    pub envelope: Vec<u8>,
    pub requests: Vec<u8>,
    pub builder: u64,
}

impl Made {
    pub fn signed_header(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(208);
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.proposer.to_le_bytes());
        out.extend_from_slice(&self.parent);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.body_root);
        out.extend_from_slice(&self.signature);
        out
    }
}

#[derive(Clone, Debug)]
pub struct Votes {
    pub slot: u64,
    pub head: Root,
    pub data: [u8; 128],
    pub committees: Vec<Vec<u32>>,
    pub voted: Vec<Vec<bool>>,
}

impl Votes {
    pub fn voters(&self) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        let mut index: usize = 0;
        while index < self.committees.len() {
            let mut at: usize = 0;
            while at < self.committees[index].len() {
                if self.voted[index][at] {
                    out.push(self.committees[index][at]);
                }
                at += 1;
            }
            index += 1;
        }
        out
    }

    pub fn keep(&mut self, who: &Who) {
        let mut index: usize = 0;
        while index < self.committees.len() {
            let mut at: usize = 0;
            while at < self.committees[index].len() {
                self.voted[index][at] = self.voted[index][at] && who.has(self.committees[index][at]);
                at += 1;
            }
            index += 1;
        }
    }

    pub fn target_epoch(&self) -> u64 {
        beaconstate::bytes::u64_at(&self.data, 88)
    }

    pub fn without_payload(mut self) -> Votes {
        self.data[8..16].copy_from_slice(&0u64.to_le_bytes());
        self
    }
}

struct Laid {
    plain: Vec<u8>,
    body_root: Root,
    inclusion: [Root; 4],
}

pub struct Maker {
    pub setup: Setup,
    pub network: Network,
    pub config: Config,
    pub keys: Keys,
    genesis: Vec<u8>,
    genesis_root: Root,
    genesis_hash: Root,
    ctx: Context,
    state: BeaconState,
    start: usize,
    path: Vec<(Root, usize)>,
    made: HashMap<Root, Made>,
    types: [Types; 2],
}

fn branch_of(leaves: &[Root], index: usize) -> [Root; 4] {
    let mut level: Vec<Root> = leaves.to_vec();
    level.resize(16, [0u8; 32]);
    let mut out = [[0u8; 32]; 4];
    let mut at = index;
    let mut depth: usize = 0;
    while depth < 4 {
        out[depth] = level[at ^ 1];
        let mut above: Vec<Root> = Vec::with_capacity(level.len() / 2);
        let mut pair: usize = 0;
        while pair < level.len() {
            above.push(beacon::hash::hash_pair(&level[pair], &level[pair + 1]));
            pair += 2;
        }
        level = above;
        at /= 2;
        depth += 1;
    }
    out
}

fn tree(forms: &Forms, leaves: &[Root]) -> Root {
    let mut depth: usize = 0;
    while (1usize << depth) < leaves.len() {
        depth += 1;
    }
    forms.schema.merkleize(leaves.to_vec(), depth)
}

fn signature_root(forms: &Forms, signature: &[u8; 96]) -> Root {
    let mut leaves = [[0u8; 32]; 3];
    let mut at: usize = 0;
    while at < 3 {
        leaves[at].copy_from_slice(&signature[at * 32..at * 32 + 32]);
        at += 1;
    }
    tree(forms, &leaves)
}

pub fn builder_secret(which: u64) -> crate::keys::Secret {
    crate::keys::interop_secret(BUILDER_KEYS_FROM + which)
}

pub fn builder_key(which: u64) -> [u8; 48] {
    crate::keys::public_of(&builder_secret(which))
}

pub fn builder_address(which: u64) -> [u8; 20] {
    let mut address = [0xb1u8; 20];
    address[12..].copy_from_slice(&which.to_be_bytes());
    address
}

pub fn selected(proof: &[u8; 96], members: usize) -> bool {
    let each = members as u64 / TARGET_AGGREGATORS;
    let digest = sha256::sha256(proof);
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(first) % each.max(1) == 0
}

fn checks(state_root: bool) -> Checks {
    Checks { signatures: false, state_root: state_root, execution_valid: true }
}

impl Maker {
    pub fn new(setup: &Setup) -> Result<Maker, Trouble> {
        let keys = Keys::interop(setup.validators);
        let unrooted = genesis::network(setup, [0u8; 32]);
        let config = Config::of(&unrooted).ok_or(Trouble::Encoding)?;
        let mut first = genesis::genesis(setup, &config, &keys)?;
        let bytes = first.encode();
        let network = genesis::network(setup, access::genesis_validators_root(&first));
        let forms = first.forms().clone();
        let state_root = first.root();
        let mut header = first.blob(blob::LATEST_BLOCK_HEADER).to_vec();
        header[80 - 32..80].copy_from_slice(&state_root);
        let genesis_root = forms.schema.root(forms.header, header.as_slice()).ok_or(Trouble::Encoding)?;
        let state = BeaconState::decode(&forms, bytes.as_slice(), 1).ok_or(Trouble::Encoding)?;
        let start = state.mark();
        let preset = network.preset;
        Ok(Maker {
            setup: setup.clone(),
            network: network,
            ctx: Context::new(&config),
            config: config,
            keys: keys,
            genesis: bytes,
            genesis_root: genesis_root,
            genesis_hash: genesis::FIRST_HASH,
            state: state,
            start: start,
            path: Vec::new(),
            made: HashMap::default(),
            types: [Types::new(preset, beacon::Fork::Fulu), Types::new(preset, beacon::Fork::Gloas)],
        })
    }

    pub fn genesis(&self) -> &[u8] {
        self.genesis.as_slice()
    }

    pub fn genesis_root(&self) -> Root {
        self.genesis_root
    }

    pub fn get(&self, root: &Root) -> Option<&Made> {
        self.made.get(root)
    }

    pub fn signed(&self, root: &Root) -> &[u8] {
        match self.made.get(root) {
            Some(made) => made.signed.as_slice(),
            None => &[],
        }
    }

    pub fn slot_of(&self, root: &Root) -> Option<u64> {
        if *root == self.genesis_root {
            return Some(0);
        }
        self.made.get(root).map(|made| made.slot)
    }

    pub fn parent_of(&self, root: &Root) -> Option<Root> {
        self.made.get(root).map(|made| made.parent)
    }

    pub fn slot_ms(&self, slot: u64) -> u64 {
        self.network.slot_start_ms(slot)
    }

    pub fn state(&mut self, root: &Root, slot: u64) -> Result<&mut BeaconState, Trouble> {
        self.stand(root, slot)?;
        Ok(&mut self.state)
    }

    pub fn state_bytes(&mut self, root: &Root, slot: u64) -> Result<Vec<u8>, Trouble> {
        self.stand(root, slot)?;
        Ok(self.state.encode())
    }

    pub fn checkpoints(&mut self, root: &Root) -> Result<[(u64, Root); 4], Trouble> {
        let slot = self.slot_of(root).ok_or(Trouble::Unknown(*root))?;
        self.stand(root, slot)?;
        let justified = access::checkpoint(&self.state, blob::CURRENT_JUSTIFIED);
        let finalized = access::checkpoint(&self.state, blob::FINALIZED);
        let unrealized = statetransition::epoch::unrealized_checkpoints(&mut self.ctx, &mut self.state)?;
        Ok([(justified.epoch, justified.root), (finalized.epoch, finalized.root), (unrealized.0.epoch, unrealized.0.root), (unrealized.1.epoch, unrealized.1.root)])
    }

    fn version_at(&self, epoch: u64) -> [u8; 4] {
        if epoch >= self.config.gloas_fork_epoch { self.config.gloas_fork_version } else { self.config.fulu_fork_version }
    }

    pub fn domain(&self, kind: &[u8; 4], epoch: u64) -> [u8; 32] {
        access::compute_domain(kind, &self.version_at(epoch), &self.network.genesis_validators_root)
    }

    fn chain_to(&self, root: &Root) -> Result<Vec<Root>, Trouble> {
        let mut chain: Vec<Root> = Vec::new();
        let mut at = *root;
        while at != self.genesis_root {
            match self.made.get(&at) {
                Some(made) => {
                    chain.push(at);
                    at = made.parent;
                }
                None => return Err(Trouble::Unknown(at)),
            }
        }
        chain.reverse();
        Ok(chain)
    }

    fn stand(&mut self, root: &Root, slot: u64) -> Result<(), Trouble> {
        let chain = self.chain_to(root)?;
        let mut same: usize = 0;
        while same < chain.len() && same < self.path.len() && self.path[same].0 == chain[same] {
            same += 1;
        }
        let next = if same < chain.len() { self.made[&chain[same]].slot } else { slot };
        if same < self.path.len() || access::slot(&self.state) > next {
            let mark = if same == 0 { self.start } else { self.path[same - 1].1 };
            if !self.state.undo_to(mark) {
                return Err(Trouble::Encoding);
            }
            self.ctx.refresh(&self.state);
            self.path.truncate(same);
        }
        let mut at = same;
        while at < chain.len() {
            let made = &self.made[&chain[at]];
            if access::slot(&self.state) < made.slot {
                statetransition::process_slots(&mut self.ctx, &mut self.state, made.slot)?;
            }
            statetransition::block_transition(&mut self.ctx, &mut self.state, made.signed.as_slice(), &checks(true))?;
            self.path.push((chain[at], self.state.mark()));
            at += 1;
        }
        let here = access::slot(&self.state);
        if slot < here {
            return Err(Trouble::Slot(slot));
        }
        if slot > here {
            statetransition::process_slots(&mut self.ctx, &mut self.state, slot)?;
        }
        Ok(())
    }

    pub fn proposer(&mut self, parent: &Root, slot: u64) -> Result<u64, Trouble> {
        self.stand(parent, slot)?;
        Ok(self.ctx.proposer_index(&self.state)? as u64)
    }

    pub fn votes(&mut self, head: &Root, slot: u64, who: &Who) -> Result<Votes, Trouble> {
        self.stand(head, slot)?;
        let preset = self.config.preset;
        let epoch = slot / preset.slots_per_epoch;
        let start = epoch * preset.slots_per_epoch;
        let head_slot = self.slot_of(head).ok_or(Trouble::Unknown(*head))?;
        let target = if head_slot <= start { *head } else { access::block_root_at_slot(&preset, &self.state, start)? };
        let mut data = [0u8; 128];
        data[..8].copy_from_slice(&slot.to_le_bytes());
        if self.state.forms().fork.is_gloas() && head_slot < slot {
            data[8..16].copy_from_slice(&1u64.to_le_bytes());
        }
        data[16..48].copy_from_slice(head);
        data[48..88].copy_from_slice(self.state.blob(blob::CURRENT_JUSTIFIED));
        data[88..96].copy_from_slice(&epoch.to_le_bytes());
        data[96..].copy_from_slice(&target);
        let shuffling = self.ctx.shuffling(&self.state, epoch)?;
        let mut committees: Vec<Vec<u32>> = Vec::new();
        let mut voted: Vec<Vec<bool>> = Vec::new();
        let mut index: u64 = 0;
        while index < shuffling.committees_per_slot {
            let members = shuffling.committee(&preset, slot, index)?.to_vec();
            voted.push(members.iter().map(|member| who.has(*member)).collect());
            committees.push(members);
            index += 1;
        }
        Ok(Votes { slot: slot, head: *head, data: data, committees: committees, voted: voted })
    }

    fn forms_at(&self, slot: u64) -> Arc<Forms> {
        let gloas = slot / self.config.preset.slots_per_epoch >= self.config.gloas_fork_epoch;
        Arc::new(Forms::new(&self.config.preset, if gloas { Fork::Gloas } else { Fork::Fulu }))
    }

    pub fn vote_message(&self, votes: &Votes) -> Result<[u8; 32], Trouble> {
        let forms = self.forms_at(votes.slot);
        let root = forms.schema.root(forms.attestation_data, &votes.data).ok_or(Trouble::Encoding)?;
        Ok(access::signing_root(&root, &self.domain(&access::DOMAIN_BEACON_ATTESTER, votes.target_epoch())))
    }

    pub fn attestation(&mut self, votes: &Votes) -> Result<Option<Vec<u8>>, Trouble> {
        let voters = votes.voters();
        if voters.is_empty() {
            return Ok(None);
        }
        let forms = self.forms_at(votes.slot);
        let mut bits: Vec<bool> = Vec::new();
        let mut seats = vec![false; self.config.preset.max_committees_per_slot as usize];
        let mut index: usize = 0;
        while index < votes.committees.len() {
            if votes.voted[index].iter().any(|voted| *voted) {
                seats[index] = true;
                bits.extend_from_slice(votes.voted[index].as_slice());
            }
            index += 1;
        }
        let message = self.vote_message(votes)?;
        let signature = self.keys.sign_all(voters.as_slice(), &message);
        let parts = [ssz::bitlist(bits.as_slice()), votes.data.to_vec(), signature.to_vec(), ssz::bitvector(seats.as_slice())];
        Ok(Some(container(&forms.schema, forms.attestation, &parts).ok_or(Trouble::Encoding)?))
    }

    fn payload(&mut self, forms: &Forms, parent: &Root, parent_hash: &Root, number: u64, withdrawals: Vec<u8>, requests: &[u8], with: &With) -> Result<(Vec<u8>, Root), Trouble> {
        let schema = &forms.schema;
        let preset = self.config.preset;
        let slot = access::slot(&self.state);
        let gloas = forms.fork.is_gloas();
        let mut fee = vec![0u8; 32];
        fee[..8].copy_from_slice(&genesis::BASE_FEE.to_le_bytes());
        let mut state_root = [0x53u8; 32];
        state_root[..8].copy_from_slice(&slot.to_le_bytes());
        state_root[8..16].copy_from_slice(&with.graffiti[..8]);
        let mut parts: Vec<Vec<u8>> = vec![
            parent_hash.to_vec(),
            FEE_RECIPIENT.to_vec(),
            state_root.to_vec(),
            vec![0x54; 32],
            vec![0u8; 256],
            access::randao_mix(&preset, &self.state, slot / preset.slots_per_epoch).to_vec(),
            number.to_le_bytes().to_vec(),
            genesis::GAS_LIMIT.to_le_bytes().to_vec(),
            (21_000 * with.transactions.len() as u64).to_le_bytes().to_vec(),
            block::time_at_slot(&self.ctx, &self.state)?.to_le_bytes().to_vec(),
            Vec::new(),
            fee,
            vec![0u8; 32],
            ssz::listed(with.transactions.as_slice()),
            withdrawals,
            (BLOB_GAS * with.blobs.len() as u64).to_le_bytes().to_vec(),
            0u64.to_le_bytes().to_vec(),
        ];
        if gloas {
            parts.push(with.graffiti[..4].to_vec());
            parts.push(slot.to_le_bytes().to_vec());
        }
        let unhashed = container(schema, forms.payload, parts.as_slice()).ok_or(Trouble::Encoding)?;
        let hash = beacon::execution::hash_of(&self.types[gloas as usize], unhashed.as_slice(), requests, parent).ok_or(Trouble::Encoding)?;
        parts[views::PAYLOAD_BLOCK_HASH] = hash.to_vec();
        Ok((container(schema, forms.payload, parts.as_slice()).ok_or(Trouble::Encoding)?, hash))
    }

    fn lay(&mut self, forms: &Forms, slot: u64, proposer: usize, parent: &Root, parts: &[Vec<u8>]) -> Result<Laid, Trouble> {
        let schema = &forms.schema;
        let body = container(schema, forms.body, parts).ok_or(Trouble::Encoding)?;
        let (body_root, inclusion) = {
            let parsed = views::parse_body(forms, body.as_slice())?;
            (parsed.root, if forms.fork.is_gloas() { [[0u8; 32]; 4] } else { branch_of(parsed.roots.as_slice(), COMMITMENTS_FIELD) })
        };
        let block_parts = [slot.to_le_bytes().to_vec(), (proposer as u64).to_le_bytes().to_vec(), parent.to_vec(), vec![0u8; 32], body];
        let plain = container(schema, forms.block, &block_parts).ok_or(Trouble::Encoding)?;
        let unsigned = container(schema, forms.signed_block, &[plain.clone(), vec![0u8; 96]]).ok_or(Trouble::Encoding)?;
        let before = self.state.mark();
        if let Err(refusal) = statetransition::block_transition(&mut self.ctx, &mut self.state, unsigned.as_slice(), &checks(false)) {
            self.state.undo_to(before);
            self.ctx.refresh(&self.state);
            return Err(Trouble::Rules(refusal));
        }
        Ok(Laid { plain: plain, body_root: body_root, inclusion: inclusion })
    }

    fn sync_aggregate(&mut self, slot: u64, who: &Who) -> Result<Vec<u8>, Trouble> {
        let preset = self.config.preset;
        let members = block::sync_members(&mut self.ctx, &mut self.state)?;
        let before = slot - 1;
        let root = access::block_root_at_slot(&preset, &self.state, before)?;
        let message = access::signing_root(&root, &self.domain(&access::DOMAIN_SYNC_COMMITTEE, before / preset.slots_per_epoch));
        let bits: Vec<bool> = members.indices.iter().map(|member| who.has(*member)).collect();
        let signers: Vec<u32> = members.indices.iter().copied().filter(|member| who.has(*member)).collect();
        let mut out = ssz::bitvector(bits.as_slice());
        out.extend_from_slice(&self.keys.sign_all(signers.as_slice(), &message));
        Ok(out)
    }

    pub fn sign_block(&mut self, block: &[u8]) -> Result<Vec<u8>, Trouble> {
        let slot = beaconstate::bytes::u64_at(block, 0);
        let proposer = beaconstate::bytes::u64_at(block, 8) as usize;
        let forms = self.forms_at(slot);
        let root = forms.schema.root(forms.block, block).ok_or(Trouble::Encoding)?;
        let message = access::signing_root(&root, &self.domain(&access::DOMAIN_BEACON_PROPOSER, slot / self.config.preset.slots_per_epoch));
        let signature = self.keys.sign(proposer, &message);
        container(&forms.schema, forms.signed_block, &[block.to_vec(), signature.to_vec()]).ok_or(Trouble::Encoding)
    }

    pub fn block(&mut self, parent: &Root, slot: u64, with: &With) -> Result<Root, Trouble> {
        let parent_slot = self.slot_of(parent).ok_or(Trouble::Unknown(*parent))?;
        if slot <= parent_slot {
            return Err(Trouble::Slot(slot));
        }
        self.stand(parent, slot)?;
        let forms = self.state.forms().clone();
        let schema = &forms.schema;
        let preset = self.config.preset;
        let epoch = slot / preset.slots_per_epoch;
        let gloas = forms.fork.is_gloas();
        let proposer = self.ctx.proposer_index(&self.state)?;
        let reveal = self.keys.sign(proposer, &access::signing_root(&number_chunk(epoch), &self.domain(&access::DOMAIN_RANDAO, epoch)));
        let (parent_number, parent_base) = match self.made.get(parent) {
            Some(made) => (made.number, made.number - 1),
            None => (0, 0),
        };
        let sync = self.sync_aggregate(slot, &with.sync)?;
        let mut commitments: Vec<u8> = Vec::with_capacity(48 * with.blobs.len());
        for number in with.blobs.iter() {
            commitments.extend_from_slice(&blobs::blob(*number).ok_or(Trouble::Encoding)?.commitment);
        }
        let mut parts: Vec<Vec<u8>> = vec![
            reveal.to_vec(),
            self.state.blob(blob::ETH1_DATA).to_vec(),
            with.graffiti.to_vec(),
            ssz::joined(with.proposer_slashings.as_slice()),
            ssz::listed(with.attester_slashings.as_slice()),
            ssz::listed(with.attestations.as_slice()),
            Vec::new(),
            ssz::joined(with.exits.as_slice()),
            sync,
        ];
        let no_requests = zero(schema, forms.requests);
        let requests = if gloas && !with.builder_deposits.is_empty() {
            let lists = [Vec::new(), Vec::new(), Vec::new(), ssz::joined(with.builder_deposits.as_slice()), Vec::new()];
            container(schema, forms.requests, &lists).ok_or(Trouble::Encoding)?
        } else {
            no_requests.clone()
        };
        let (builder, value, builder_key) = match with.builder {
            Some((index, key, value)) if gloas => (index, value, Some(key)),
            _ => (gloas::SELF_BUILD, 0, None),
        };
        let (laid, hash, parent_hash, number, on_payload, payload) = if gloas {
            let bid_form = forms.bid.ok_or(Trouble::Encoding)?;
            let signed_form = forms.signed_bid.ok_or(Trouble::Encoding)?;
            let offered = {
                let held = views::parts(schema, bid_form, self.state.blob(blob::LATEST_BID))?;
                root_at(held[views::BID_BLOCK_HASH], 0)
            };
            let latest = root_at(self.state.blob(blob::LATEST_EXECUTION), 0);
            let on_payload = with.on_payload || latest == offered;
            let parent_hash = if on_payload { offered } else { latest };
            let number = if on_payload { parent_number + 1 } else { parent_base + 1 };
            let randao = access::randao_mix(&preset, &self.state, epoch);
            let requests_root = schema.root(forms.requests, requests.as_slice()).ok_or(Trouble::Encoding)?;
            let bid_of = |hash: &Root| -> Option<Vec<u8>> {
                let bid = [
                    parent_hash.to_vec(),
                    parent.to_vec(),
                    hash.to_vec(),
                    randao.to_vec(),
                    FEE_RECIPIENT.to_vec(),
                    genesis::GAS_LIMIT.to_le_bytes().to_vec(),
                    builder.to_le_bytes().to_vec(),
                    slot.to_le_bytes().to_vec(),
                    value.to_le_bytes().to_vec(),
                    0u64.to_le_bytes().to_vec(),
                    commitments.clone(),
                    requests_root.to_vec(),
                ];
                container(schema, bid_form, &bid)
            };
            let unsigned = |bid: Vec<u8>| container(schema, signed_form, &[bid, registry::infinity_signature().to_vec()]);
            let parent_requests = match self.made.get(parent) {
                Some(made) if on_payload && made.gloas => made.requests.clone(),
                _ => no_requests.clone(),
            };
            parts.push(ssz::joined(with.bls_changes.as_slice()));
            parts.push(bid_of(&UNKNOWN_HASH).and_then(unsigned).ok_or(Trouble::Encoding)?);
            parts.push(ssz::joined(with.payload_votes.as_slice()));
            parts.push(parent_requests);
            let before = self.state.mark();
            self.lay(&forms, slot, proposer, parent, parts.as_slice())?;
            let withdrawals = self.state.blob(blob::EXPECTED_WITHDRAWALS).to_vec();
            if !self.state.undo_to(before) {
                return Err(Trouble::Encoding);
            }
            self.ctx.refresh(&self.state);
            let (payload, hash) = self.payload(&forms, parent, &parent_hash, number, withdrawals, requests.as_slice(), with)?;
            let bid = bid_of(&hash).ok_or(Trouble::Encoding)?;
            parts[views::GLOAS_BODY_BID] = match builder_key {
                Some(key) => {
                    let object = schema.root(bid_form, bid.as_slice()).ok_or(Trouble::Encoding)?;
                    let seal = self.keys.sign_with(&builder_secret(key), &access::signing_root(&object, &self.domain(&access::DOMAIN_BEACON_BUILDER, epoch)));
                    container(schema, signed_form, &[bid, seal.to_vec()]).ok_or(Trouble::Encoding)?
                }
                None => unsigned(bid).ok_or(Trouble::Encoding)?,
            };
            (self.lay(&forms, slot, proposer, parent, parts.as_slice())?, hash, parent_hash, number, on_payload, payload)
        } else {
            let header_form = forms.payload_header.ok_or(Trouble::Encoding)?;
            let parent_hash = {
                let held = views::parts(schema, header_form, self.state.blob(blob::LATEST_EXECUTION))?;
                root_at(held[views::PAYLOAD_BLOCK_HASH], 0)
            };
            let expected = block::expected_withdrawals(&self.ctx, &self.state)?;
            let (payload, hash) = self.payload(&forms, parent, &parent_hash, parent_number + 1, block::withdrawal_bytes(expected.withdrawals.as_slice()), no_requests.as_slice(), with)?;
            parts.push(payload);
            parts.push(ssz::joined(with.bls_changes.as_slice()));
            parts.push(commitments);
            parts.push(no_requests.clone());
            (self.lay(&forms, slot, proposer, parent, parts.as_slice())?, hash, parent_hash, parent_number + 1, true, Vec::new())
        };
        let mut plain = laid.plain;
        let state_root = self.state.root();
        plain[STATE_ROOT_AT..STATE_ROOT_AT + 32].copy_from_slice(&state_root);
        let root = schema.root(forms.block, plain.as_slice()).ok_or(Trouble::Encoding)?;
        let signed = self.sign_block(plain.as_slice())?;
        let mut signature = [0u8; 96];
        signature.copy_from_slice(&signed[4..SIGNED_HEAD]);
        let envelope = if gloas {
            let form = forms.envelope.ok_or(Trouble::Encoding)?;
            let signed_form = forms.signed_envelope.ok_or(Trouble::Encoding)?;
            let message = container(schema, form, &[payload, requests.clone(), builder.to_le_bytes().to_vec(), root.to_vec(), parent.to_vec()]).ok_or(Trouble::Encoding)?;
            let sent = schema.root(form, message.as_slice()).ok_or(Trouble::Encoding)?;
            let sealed = access::signing_root(&sent, &self.domain(&access::DOMAIN_BEACON_BUILDER, epoch));
            let seal = match builder_key {
                Some(key) => self.keys.sign_with(&builder_secret(key), &sealed),
                None => self.keys.sign(proposer, &sealed),
            };
            container(schema, signed_form, &[message, seal.to_vec()]).ok_or(Trouble::Encoding)?
        } else {
            Vec::new()
        };
        self.path.push((root, self.state.mark()));
        self.made.insert(
            root,
            Made {
                root: root,
                parent: *parent,
                slot: slot,
                proposer: proposer as u64,
                state_root: state_root,
                body_root: laid.body_root,
                signature: signature,
                signed: signed,
                hash: hash,
                number: number,
                blobs: with.blobs.clone(),
                inclusion: laid.inclusion,
                gloas: gloas,
                on_payload: on_payload,
                parent_hash: parent_hash,
                envelope: envelope,
                requests: requests,
                builder: builder,
            },
        );
        Ok(root)
    }

    pub fn envelope(&self, root: &Root) -> &[u8] {
        match self.made.get(root) {
            Some(made) => made.envelope.as_slice(),
            None => &[],
        }
    }

    pub fn payload_committee(&mut self, root: &Root) -> Result<Vec<u32>, Trouble> {
        let slot = self.slot_of(root).ok_or(Trouble::Unknown(*root))?;
        self.stand(root, slot)?;
        Ok(gloas::payload_committee(&self.ctx, &self.state, slot)?)
    }

    fn payload_data(&self, root: &Root, present: bool, available: bool) -> Result<(Vec<u8>, [u8; 32]), Trouble> {
        let slot = self.slot_of(root).ok_or(Trouble::Unknown(*root))?;
        let forms = self.forms_at(slot);
        let form = forms.payload_attestation_data.ok_or(Trouble::Slot(slot))?;
        let mut data = root.to_vec();
        data.extend_from_slice(&slot.to_le_bytes());
        data.push(present as u8);
        data.push(available as u8);
        let hashed = forms.schema.root(form, data.as_slice()).ok_or(Trouble::Encoding)?;
        Ok((data, access::signing_root(&hashed, &self.domain(&access::DOMAIN_PTC_ATTESTER, slot / self.config.preset.slots_per_epoch))))
    }

    pub fn payload_votes(&mut self, root: &Root, who: &Who, present: bool, available: bool) -> Result<Option<Vec<u8>>, Trouble> {
        let committee = self.payload_committee(root)?;
        let (data, message) = self.payload_data(root, present, available)?;
        let bits: Vec<bool> = committee.iter().map(|member| who.has(*member)).collect();
        let signers: Vec<u32> = committee.iter().copied().filter(|member| who.has(*member)).collect();
        if signers.is_empty() {
            return Ok(None);
        }
        let mut out = ssz::bitvector(bits.as_slice());
        out.extend_from_slice(data.as_slice());
        out.extend_from_slice(&self.keys.sign_all(signers.as_slice(), &message));
        Ok(Some(out))
    }

    pub fn payload_vote(&mut self, root: &Root, validator: u32, present: bool, available: bool) -> Result<Vec<u8>, Trouble> {
        let (data, message) = self.payload_data(root, present, available)?;
        let mut out = u64::from(validator).to_le_bytes().to_vec();
        out.extend_from_slice(data.as_slice());
        out.extend_from_slice(&self.keys.sign(validator as usize, &message));
        Ok(out)
    }

    pub fn sidecar(&self, root: &Root, column: usize) -> Result<Vec<u8>, Trouble> {
        let made = self.made.get(root).ok_or(Trouble::Unknown(*root))?;
        if made.blobs.is_empty() || column >= kzg::cells::COLUMNS {
            return Err(Trouble::Encoding);
        }
        let types = &self.types[made.gloas as usize];
        let mut cells: Vec<u8> = Vec::new();
        let mut commitments: Vec<u8> = Vec::new();
        let mut proofs: Vec<u8> = Vec::new();
        for number in made.blobs.iter() {
            let blob = blobs::blob(*number).ok_or(Trouble::Encoding)?;
            cells.extend_from_slice(blob.cell(column));
            commitments.extend_from_slice(&blob.commitment);
            proofs.extend_from_slice(&blob.proofs[column]);
        }
        let mut inclusion: Vec<u8> = Vec::with_capacity(128);
        for node in made.inclusion.iter() {
            inclusion.extend_from_slice(node);
        }
        if made.gloas {
            let parts = [(column as u64).to_le_bytes().to_vec(), cells, proofs, made.slot.to_le_bytes().to_vec(), root.to_vec()];
            return container(&types.schema, types.column_sidecar, &parts).ok_or(Trouble::Encoding);
        }
        let parts = [(column as u64).to_le_bytes().to_vec(), cells, commitments, proofs, made.signed_header(), inclusion];
        container(&types.schema, types.column_sidecar, &parts).ok_or(Trouble::Encoding)
    }

    pub fn extend(&mut self, parent: &Root, slot: u64, who: &Who) -> Result<Root, Trouble> {
        let with = self.honest(parent, slot, who)?;
        self.block(parent, slot, &with)
    }

    pub fn honest(&mut self, parent: &Root, slot: u64, who: &Who) -> Result<With, Trouble> {
        self.honest_on(parent, slot, who, true)
    }

    pub fn honest_without_payload(&mut self, parent: &Root, slot: u64, who: &Who) -> Result<With, Trouble> {
        self.honest_on(parent, slot, who, false)
    }

    fn honest_on(&mut self, parent: &Root, slot: u64, who: &Who, on_payload: bool) -> Result<With, Trouble> {
        let parent_slot = self.slot_of(parent).ok_or(Trouble::Unknown(*parent))?;
        let mut with = With::new();
        with.sync = who.clone();
        with.on_payload = on_payload;
        if slot == parent_slot + 1 && self.made.get(parent).is_some_and(|made| made.gloas) {
            if let Some(votes) = self.payload_votes(parent, who, on_payload, on_payload)? {
                with.payload_votes.push(votes);
            }
        }
        let mut voted = slot.saturating_sub(MOST_VOTED_SLOTS).max(parent_slot);
        while voted < slot {
            let mut votes = self.votes(parent, voted, who)?;
            if !on_payload {
                votes = votes.without_payload();
            }
            if let Some(attestation) = self.attestation(&votes)? {
                with.attestations.push(attestation);
            }
            voted += 1;
        }
        Ok(with)
    }

    pub fn proposer_slashing(&self, first: &Root, second: &Root) -> Option<Vec<u8>> {
        let mut out = self.made.get(first)?.signed_header();
        out.extend_from_slice(self.made.get(second)?.signed_header().as_slice());
        Some(out)
    }

    fn indexed(&mut self, votes: &Votes) -> Result<Vec<u8>, Trouble> {
        let forms = self.forms_at(votes.slot);
        let mut voters = votes.voters();
        voters.sort_unstable();
        voters.dedup();
        let message = self.vote_message(votes)?;
        let signature = self.keys.sign_all(voters.as_slice(), &message);
        let indices: Vec<u64> = voters.iter().map(|voter| u64::from(*voter)).collect();
        container(&forms.schema, forms.indexed_attestation, &[ssz::numbers(indices.as_slice()), votes.data.to_vec(), signature.to_vec()]).ok_or(Trouble::Encoding)
    }

    pub fn attester_slashing(&mut self, first: &Votes, second: &Votes) -> Result<Vec<u8>, Trouble> {
        let forms = self.forms_at(first.slot);
        let both = [self.indexed(first)?, self.indexed(second)?];
        container(&forms.schema, forms.attester_slashing, &both).ok_or(Trouble::Encoding)
    }

    pub fn exit(&mut self, validator: u64, epoch: u64) -> Result<Vec<u8>, Trouble> {
        let forms = self.forms_at(0);
        let mut plain = epoch.to_le_bytes().to_vec();
        plain.extend_from_slice(&validator.to_le_bytes());
        let root = forms.schema.root(forms.voluntary_exit, plain.as_slice()).ok_or(Trouble::Encoding)?;
        let domain = access::compute_domain(&access::DOMAIN_VOLUNTARY_EXIT, &self.config.capella_fork_version, &self.network.genesis_validators_root);
        plain.extend_from_slice(&self.keys.sign(validator as usize, &access::signing_root(&root, &domain)));
        Ok(plain)
    }
}

impl Maker {
    pub fn vote_subnet(&self, votes: &Votes, committee: usize) -> u64 {
        let into = votes.slot % self.config.preset.slots_per_epoch;
        (votes.committees.len() as u64 * into + committee as u64) % ATTESTATION_SUBNETS
    }

    pub fn single_vote(&mut self, votes: &Votes, committee: usize, validator: u32) -> Result<Vec<u8>, Trouble> {
        let message = self.vote_message(votes)?;
        let mut out = (committee as u64).to_le_bytes().to_vec();
        out.extend_from_slice(&u64::from(validator).to_le_bytes());
        out.extend_from_slice(&votes.data);
        out.extend_from_slice(&self.keys.sign(validator as usize, &message));
        Ok(out)
    }

    fn aggregator_of(&mut self, members: &[u32], message: &[u8; 32], skip: usize) -> Option<(u32, [u8; 96])> {
        let mut passed: usize = 0;
        let mut at: usize = 0;
        while at < members.len() {
            let proof = self.keys.sign(members[at] as usize, message);
            if selected(&proof, members.len()) {
                if passed == skip {
                    return Some((members[at], proof));
                }
                passed += 1;
            }
            at += 1;
        }
        None
    }

    pub fn aggregate(&mut self, votes: &Votes, committee: usize) -> Result<Option<Vec<u8>>, Trouble> {
        self.aggregate_by(votes, committee, 0)
    }

    pub fn aggregate_by(&mut self, votes: &Votes, committee: usize, skip: usize) -> Result<Option<Vec<u8>>, Trouble> {
        let (members, voted) = match (votes.committees.get(committee), votes.voted.get(committee)) {
            (Some(members), Some(voted)) => (members.clone(), voted.clone()),
            _ => return Ok(None),
        };
        let voters: Vec<u32> = members.iter().zip(voted.iter()).filter(|(_, voted)| **voted).map(|(member, _)| *member).collect();
        if voters.is_empty() {
            return Ok(None);
        }
        let forms = self.forms_at(votes.slot);
        let epoch = votes.target_epoch();
        let asked = access::signing_root(&number_chunk(votes.slot), &self.domain(&DOMAIN_SELECTION_PROOF, epoch));
        let (aggregator, proof) = match self.aggregator_of(members.as_slice(), &asked, skip) {
            Some(found) => found,
            None => return Ok(None),
        };
        let mut seats = vec![false; self.config.preset.max_committees_per_slot as usize];
        seats[committee] = true;
        let vote = self.vote_message(votes)?;
        let signature = self.keys.sign_all(voters.as_slice(), &vote);
        let parts = [ssz::bitlist(voted.as_slice()), votes.data.to_vec(), signature.to_vec(), ssz::bitvector(seats.as_slice())];
        let attestation = container(&forms.schema, forms.attestation, &parts).ok_or(Trouble::Encoding)?;
        let mut message = u64::from(aggregator).to_le_bytes().to_vec();
        message.extend_from_slice(&AGGREGATE_HEAD.to_le_bytes());
        message.extend_from_slice(&proof);
        message.extend_from_slice(attestation.as_slice());
        let root = match forms.by_name("AggregateAndProof") {
            Some(form) if forms.fork.is_gloas() => forms.schema.root(form, message.as_slice()).ok_or(Trouble::Encoding)?,
            _ => {
                let held = forms.schema.root(forms.attestation, attestation.as_slice()).ok_or(Trouble::Encoding)?;
                tree(&forms, &[number_chunk(u64::from(aggregator)), held, signature_root(&forms, &proof)])
            }
        };
        let seal = self.keys.sign(aggregator as usize, &access::signing_root(&root, &self.domain(&DOMAIN_AGGREGATE_AND_PROOF, epoch)));
        let mut out = 100u32.to_le_bytes().to_vec();
        out.extend_from_slice(&seal);
        out.extend_from_slice(message.as_slice());
        Ok(Some(out))
    }

    pub fn sync_committee(&mut self, head: &Root, slot: u64) -> Result<Vec<u32>, Trouble> {
        self.stand(head, slot + 1)?;
        Ok(block::sync_members(&mut self.ctx, &mut self.state)?.indices.to_vec())
    }

    pub fn sync_subnets(&mut self, head: &Root, slot: u64, validator: u32) -> Result<Vec<u64>, Trouble> {
        let members = self.sync_committee(head, slot)?;
        let size = members.len() / SYNC_SUBNETS as usize;
        let mut found: Vec<u64> = Vec::new();
        let mut at: usize = 0;
        while at < members.len() && size > 0 {
            let subnet = (at / size) as u64;
            if members[at] == validator && !found.contains(&subnet) {
                found.push(subnet);
            }
            at += 1;
        }
        Ok(found)
    }

    pub fn sync_message(&mut self, head: &Root, slot: u64, validator: u32) -> Result<Vec<u8>, Trouble> {
        let message = access::signing_root(head, &self.domain(&access::DOMAIN_SYNC_COMMITTEE, slot / self.config.preset.slots_per_epoch));
        let mut out = slot.to_le_bytes().to_vec();
        out.extend_from_slice(head);
        out.extend_from_slice(&u64::from(validator).to_le_bytes());
        out.extend_from_slice(&self.keys.sign(validator as usize, &message));
        Ok(out)
    }

    pub fn contribution(&mut self, head: &Root, slot: u64, subcommittee: u64, who: &Who) -> Result<Option<Vec<u8>>, Trouble> {
        let members = self.sync_committee(head, slot)?;
        let size = members.len() / SYNC_SUBNETS as usize;
        let start = subcommittee as usize * size;
        let part: Vec<u32> = match members.get(start..start + size) {
            Some(part) => part.to_vec(),
            None => return Ok(None),
        };
        let bits: Vec<bool> = part.iter().map(|member| who.has(*member)).collect();
        let signers: Vec<u32> = part.iter().copied().filter(|member| who.has(*member)).collect();
        if signers.is_empty() {
            return Ok(None);
        }
        let forms = self.forms_at(slot);
        let epoch = slot / self.config.preset.slots_per_epoch;
        let choice = tree(&forms, &[number_chunk(slot), number_chunk(subcommittee)]);
        let asked = access::signing_root(&choice, &self.domain(&DOMAIN_SYNC_SELECTION_PROOF, epoch));
        let (aggregator, proof) = match self.aggregator_of(part.as_slice(), &asked, 0) {
            Some(found) => found,
            None => return Ok(None),
        };
        let vote = access::signing_root(head, &self.domain(&access::DOMAIN_SYNC_COMMITTEE, epoch));
        let signature = self.keys.sign_all(signers.as_slice(), &vote);
        let seats = ssz::bitvector(bits.as_slice());
        let mut seats_chunk = [0u8; 32];
        if seats.len() > 32 {
            return Err(Trouble::Encoding);
        }
        seats_chunk[..seats.len()].copy_from_slice(seats.as_slice());
        let held = tree(&forms, &[number_chunk(slot), *head, number_chunk(subcommittee), seats_chunk, signature_root(&forms, &signature)]);
        let root = tree(&forms, &[number_chunk(u64::from(aggregator)), held, signature_root(&forms, &proof)]);
        let seal = self.keys.sign(aggregator as usize, &access::signing_root(&root, &self.domain(&DOMAIN_CONTRIBUTION_AND_PROOF, epoch)));
        let mut out = u64::from(aggregator).to_le_bytes().to_vec();
        out.extend_from_slice(&slot.to_le_bytes());
        out.extend_from_slice(head);
        out.extend_from_slice(&subcommittee.to_le_bytes());
        out.extend_from_slice(seats.as_slice());
        out.extend_from_slice(&signature);
        out.extend_from_slice(&proof);
        out.extend_from_slice(&seal);
        Ok(Some(out))
    }

    pub fn bls_change(&mut self, validator: u64, address: &[u8; 20]) -> Result<Vec<u8>, Trouble> {
        let forms = self.forms_at(0);
        let mut plain = validator.to_le_bytes().to_vec();
        plain.extend_from_slice(self.keys.public(validator as usize));
        plain.extend_from_slice(address);
        let root = forms.schema.root(forms.bls_change, plain.as_slice()).ok_or(Trouble::Encoding)?;
        let domain = access::compute_domain(&access::DOMAIN_BLS_TO_EXECUTION_CHANGE, &self.config.genesis_fork_version, &self.network.genesis_validators_root);
        plain.extend_from_slice(&self.keys.sign(validator as usize, &access::signing_root(&root, &domain)));
        Ok(plain)
    }
}

impl Maker {
    pub fn builder_deposit(&mut self, which: u64, amount: u64) -> Result<Vec<u8>, Trouble> {
        let forms = self.forms_at(0);
        let secret = builder_secret(which);
        let mut credentials = [0u8; 32];
        credentials[0] = access::BUILDER_PREFIX;
        credentials[12..].copy_from_slice(&builder_address(which));
        let mut message = crate::keys::public_of(&secret).to_vec();
        message.extend_from_slice(&credentials);
        message.extend_from_slice(&amount.to_le_bytes());
        let root = forms.schema.root(forms.deposit_message, message.as_slice()).ok_or(Trouble::Encoding)?;
        let domain = access::compute_domain(&access::DOMAIN_BUILDER_DEPOSIT, &self.config.genesis_fork_version, &[0u8; 32]);
        message.extend_from_slice(&self.keys.sign_with(&secret, &access::signing_root(&root, &domain)));
        Ok(message)
    }

    pub fn builder_index(&mut self, head: &Root, which: u64) -> Result<Option<u64>, Trouble> {
        let slot = self.slot_of(head).ok_or(Trouble::Unknown(*head))?;
        self.stand(head, slot)?;
        Ok(gloas::find_builder(&self.state, &builder_key(which)).map(|index| index as u64))
    }

    pub fn dependent_root(&mut self, head: &Root, slot: u64) -> Result<Root, Trouble> {
        let preset = self.config.preset;
        let epoch = slot / preset.slots_per_epoch;
        let decision = (epoch.saturating_sub(1) * preset.slots_per_epoch).saturating_sub(1);
        let head_slot = self.slot_of(head).ok_or(Trouble::Unknown(*head))?;
        if head_slot <= decision {
            return Ok(*head);
        }
        self.stand(head, head_slot)?;
        Ok(access::block_root_at_slot(&preset, &self.state, decision)?)
    }

    pub fn preferences(&mut self, dependent: &Root, slot: u64, validator: u64, fee_recipient: &[u8; 20], gas_limit: u64) -> Result<Vec<u8>, Trouble> {
        let forms = self.forms_at(slot);
        let form = forms.by_name("ProposerPreferences").ok_or(Trouble::Slot(slot))?;
        let mut message = dependent.to_vec();
        message.extend_from_slice(&slot.to_le_bytes());
        message.extend_from_slice(&validator.to_le_bytes());
        message.extend_from_slice(fee_recipient);
        message.extend_from_slice(&gas_limit.to_le_bytes());
        let root = forms.schema.root(form, message.as_slice()).ok_or(Trouble::Encoding)?;
        let domain = self.domain(&DOMAIN_PROPOSER_PREFERENCES, slot / self.config.preset.slots_per_epoch);
        message.extend_from_slice(&self.keys.sign(validator as usize, &access::signing_root(&root, &domain)));
        Ok(message)
    }

    pub fn bid(&mut self, parent: &Root, slot: u64, builder: (u64, u64, u64), on_payload: bool, fee_recipient: &[u8; 20], gas_limit: u64, tag: u8) -> Result<Vec<u8>, Trouble> {
        self.stand(parent, slot)?;
        let forms = self.state.forms().clone();
        let schema = &forms.schema;
        let (bid_form, signed_form) = match (forms.bid, forms.signed_bid) {
            (Some(bid), Some(signed)) => (bid, signed),
            _ => return Err(Trouble::Slot(slot)),
        };
        let epoch = slot / self.config.preset.slots_per_epoch;
        let offered = {
            let held = views::parts(schema, bid_form, self.state.blob(blob::LATEST_BID))?;
            root_at(held[views::BID_BLOCK_HASH], 0)
        };
        let parent_hash = if on_payload { offered } else { root_at(self.state.blob(blob::LATEST_EXECUTION), 0) };
        let requests_root = schema.root(forms.requests, zero(schema, forms.requests).as_slice()).ok_or(Trouble::Encoding)?;
        let parts = [
            parent_hash.to_vec(),
            parent.to_vec(),
            vec![tag; 32],
            access::randao_mix(&self.config.preset, &self.state, epoch).to_vec(),
            fee_recipient.to_vec(),
            gas_limit.to_le_bytes().to_vec(),
            builder.0.to_le_bytes().to_vec(),
            slot.to_le_bytes().to_vec(),
            builder.2.to_le_bytes().to_vec(),
            0u64.to_le_bytes().to_vec(),
            Vec::new(),
            requests_root.to_vec(),
        ];
        let bid = container(schema, bid_form, &parts).ok_or(Trouble::Encoding)?;
        let object = schema.root(bid_form, bid.as_slice()).ok_or(Trouble::Encoding)?;
        let seal = self.keys.sign_with(&builder_secret(builder.1), &access::signing_root(&object, &self.domain(&access::DOMAIN_BEACON_BUILDER, epoch)));
        container(schema, signed_form, &[bid, seal.to_vec()]).ok_or(Trouble::Encoding)
    }
}

