use std::sync::Arc;

use beaconstate::Config;
use beaconstate::Forms;
use beaconstate::bytes::version_at;
use beaconstate::bytes::u64_at;
use gossiprules::Rules;
use gossiprules::asked;
use gossiprules::claim::CellClaim;
use gossiprules::column::MOST_COMMITMENTS;
use gossiprules::envelope;
use gossiprules::gloas::block_column;
use gossiprules::roots::header_root;
use gossiprules::wire::column_sidecar;
use statetransition::views;

use crate::Root;

const MESSAGE_AT: usize = 100;
const BODY_OFFSET_AT: usize = 180;

pub struct Told {
    pub root: Root,
    pub slot: u64,
    pub gloas: bool,
    pub commitments: Vec<u8>,
}

pub struct Column {
    pub root: Root,
    pub slot: u64,
    pub index: u64,
}

pub struct Envelope {
    pub root: Root,
    pub slot: u64,
    pub gas_limit: u64,
    pub exits: Vec<u8>,
}

pub struct Judge {
    rules: [Rules; 2],
    forms: [Arc<Forms>; 2],
    gloas_from: u64,
}

fn commitments_of<'a>(forms: &Forms, signed: &'a [u8]) -> Option<&'a [u8]> {
    if signed.len() < BODY_OFFSET_AT + 4 {
        return None;
    }
    let from = MESSAGE_AT.saturating_add(u32::from_le_bytes(version_at(signed, BODY_OFFSET_AT)) as usize);
    if from > signed.len() {
        return None;
    }
    let body = views::parts(&forms.schema, forms.body, &signed[from..]).ok()?;
    if !forms.fork.is_gloas() {
        return Some(*body.get(views::FULU_BODY_COMMITMENTS)?);
    }
    let offer = views::parts(&forms.schema, forms.signed_bid?, *body.get(views::GLOAS_BODY_BID)?).ok()?;
    let bid = views::parts(&forms.schema, forms.bid?, *offer.first()?).ok()?;
    Some(*bid.get(views::BID_COMMITMENTS)?)
}

impl Judge {
    pub fn new(config: &Config, forms: &[Arc<Forms>; 2], genesis_time: u64) -> Judge {
        Judge {
            rules: [Rules::new(config, &forms[0], genesis_time), Rules::new(config, &forms[1], genesis_time)],
            forms: [Arc::clone(&forms[0]), Arc::clone(&forms[1])],
            gloas_from: config.gloas_fork_epoch.saturating_mul(config.preset.slots_per_epoch),
        }
    }

    pub fn told(&self, root: &Root, signed: &[u8]) -> Option<Told> {
        if signed.len() < MESSAGE_AT + 8 {
            return None;
        }
        let slot = u64_at(signed, MESSAGE_AT);
        let gloas = slot >= self.gloas_from;
        let held = commitments_of(&self.forms[gloas as usize], signed)?;
        let mut commitments: Vec<u8> = Vec::with_capacity(held.len());
        commitments.extend_from_slice(held);
        Some(Told { root: *root, slot: slot, gloas: gloas, commitments: commitments })
    }

    pub fn envelope_of(&self, signed: &[u8]) -> Option<Envelope> {
        let sent = envelope::envelope(&self.rules[1], signed)?;
        let held = envelope::builder_exits(&self.rules[1], &sent)?;
        let mut exits: Vec<u8> = Vec::with_capacity(held.len());
        exits.extend_from_slice(held);
        Some(Envelope { root: sent.block_root, slot: sent.slot, gas_limit: u64_at(*sent.payload.get(views::PAYLOAD_GAS_LIMIT)?, 0), exits: exits })
    }

    pub fn column_of(&self, sidecar: &[u8], gloas: bool) -> Option<Column> {
        let rules = &self.rules[gloas as usize];
        if gloas {
            let held = block_column(sidecar, MOST_COMMITMENTS)?;
            return Some(Column { root: held.block_root, slot: held.slot, index: held.index });
        }
        let held = column_sidecar(sidecar, rules.config.preset.kzg_commitments_inclusion_proof_depth as usize, MOST_COMMITMENTS)?;
        Some(Column { root: header_root(&rules.zeros, held.header.bytes), slot: held.header.slot, index: held.index })
    }

    pub fn column(&self, told: &Told, sidecar: &[u8]) -> Option<CellClaim> {
        asked::column(&self.rules[told.gloas as usize], sidecar, &told.root, told.slot, told.commitments.as_slice())
    }
}
