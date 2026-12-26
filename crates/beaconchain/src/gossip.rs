use std::sync::Arc;

use beaconstate::BeaconState;
use beaconstate::Config;
use beaconstate::Forms;
use beaconstate::Preset;
use beaconstate::bytes::address_at;
use beaconstate::bytes::key_at;
use beaconstate::bytes::root_at;
use beaconstate::bytes::u64_at;
use beaconstate::forms::BUILDER_PENDING_PAYMENT_BYTES;
use beaconstate::forms::BUILDER_PENDING_WITHDRAWAL_BYTES;
use beaconstate::place::records;
use beaconstate::validators::ACTIVATION;
use beaconstate::validators::EXIT;
use beaconstate::validators::WITHDRAWABLE;
use forkchoice::PayloadVote;
use gossiprules::Claim;
use gossiprules::Live;
use gossiprules::Look;
use gossiprules::Outcome;
use gossiprules::Rules;
use gossiprules::Seen;
use gossiprules::Verdict;
use gossiprules::View;
use gossiprules::asked;
use gossiprules::attestation;
use gossiprules::bid;
use gossiprules::block;
use gossiprules::chain::BuilderFacts;
use gossiprules::chain::ValidatorFacts;
use gossiprules::claim::Mark;
use gossiprules::claim::settle;
use gossiprules::column;
use gossiprules::envelope;
use gossiprules::operations;
use gossiprules::preferences;
use gossiprules::ptc;
use gossiprules::sync;
use gossiprules::wire::Bits;
use statetransition::access;
use statetransition::registry;

use crate::Root;
use crate::chain::Chain;
use crate::chain::block_slot;
use crate::chain::Shelf;
use crate::facts::Facts;

const ATTESTER_AT: usize = 8;
const DATA_AT: usize = 16;
const DATA_END: usize = 144;
const BUILDER_VERSION: usize = 48;
const BUILDER_ADDRESS: usize = 49;
const BUILDER_BALANCE: usize = 69;
const BUILDER_DEPOSIT_EPOCH: usize = 77;
const BUILDER_WITHDRAWABLE_EPOCH: usize = 85;
const PAYMENT_WITHDRAWAL: usize = 8;
const OWED_AMOUNT: usize = 20;
const OWED_BUILDER: usize = 28;
const PAYLOAD_VOTE_BYTES: usize = 146;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Block,
    Aggregate,
    Attestation(u64),
    SyncMessage(u64),
    Contribution,
    Exit,
    ProposerSlashing,
    AttesterSlashing,
    BlsChange,
    Column(u64),
    Payload,
    PayloadAttestation,
    Preferences,
    Bid,
}

pub struct Looked {
    pub look: Look,
    pub root: Option<Root>,
}

pub struct Ears {
    rules: [Rules; 2],
    seen: Seen,
}

struct LiveState<'a> {
    state: &'a BeaconState,
    preset: Preset,
    finalized_epoch: u64,
    sealed: Option<(u64, BuilderFacts)>,
}

pub fn builder_of(state: &BeaconState, index: u64) -> Option<BuilderFacts> {
    if index >= state.record_count(records::BUILDERS) as u64 {
        return None;
    }
    let held = state.record(records::BUILDERS, index as usize);
    Some(BuilderFacts {
        key: key_at(held, 0),
        version: *held.get(BUILDER_VERSION)?,
        address: address_at(held, BUILDER_ADDRESS),
        balance: u64_at(held, BUILDER_BALANCE),
        deposit_epoch: u64_at(held, BUILDER_DEPOSIT_EPOCH),
        withdrawable_epoch: u64_at(held, BUILDER_WITHDRAWABLE_EPOCH),
    })
}

fn sealed_in(facts: &Facts, root: &Root) -> Option<(u64, BuilderFacts)> {
    match &facts.find(root)?.offer {
        Some(offer) => Some((offer.bid.builder_index, offer.builder?)),
        None => None,
    }
}

impl<'a> Live for LiveState<'a> {
    fn epoch(&self) -> u64 {
        access::current_epoch(&self.preset, self.state)
    }

    fn validator_count(&self) -> u64 {
        self.state.validator_count() as u64
    }

    fn validator(&self, index: u64) -> Option<ValidatorFacts> {
        if index >= self.state.validator_count() as u64 {
            return None;
        }
        let held = self.state.validator(index as usize);
        Some(ValidatorFacts {
            key: held.pubkey,
            credentials: held.credentials,
            slashed: held.slashed,
            activation_epoch: held.epochs[ACTIVATION],
            exit_epoch: held.epochs[EXIT],
            withdrawable_epoch: held.epochs[WITHDRAWABLE],
        })
    }

    fn pending_balance_to_withdraw(&self, index: u64) -> u64 {
        match registry::pending_balance_to_withdraw(self.state, index as usize) {
            Ok(amount) => amount,
            Err(_) => u64::MAX,
        }
    }

    fn finalized_epoch(&self) -> u64 {
        self.finalized_epoch
    }

    fn builder_count(&self) -> u64 {
        self.state.record_count(records::BUILDERS) as u64
    }

    fn builder(&self, index: u64) -> Option<BuilderFacts> {
        match self.sealed {
            Some((held, facts)) if held == index => Some(facts),
            _ => builder_of(self.state, index),
        }
    }

    fn builder_pending(&self, index: u64) -> u64 {
        let owed = pending_of(self.state.record_bytes(records::BUILDER_PENDING_WITHDRAWALS), BUILDER_PENDING_WITHDRAWAL_BYTES, OWED_BUILDER, OWED_AMOUNT, index);
        owed.saturating_add(pending_of(self.state.record_bytes(records::BUILDER_PENDING_PAYMENTS), BUILDER_PENDING_PAYMENT_BYTES, PAYMENT_WITHDRAWAL + OWED_BUILDER, PAYMENT_WITHDRAWAL + OWED_AMOUNT, index))
    }
}

fn pending_of(bytes: &[u8], width: usize, builder_at: usize, amount_at: usize, builder: u64) -> u64 {
    let mut sum: u64 = 0;
    let mut at: usize = 0;
    while width > 0 && bytes.len() - at >= width {
        let one = &bytes[at..];
        if u64_at(one, builder_at) == builder {
            sum = sum.saturating_add(u64_at(one, amount_at));
        }
        at += width;
    }
    sum
}

fn those_set(members: &[u32], bits: &Bits) -> Vec<u32> {
    let mut found: Vec<u32> = Vec::with_capacity(members.len());
    let mut at: usize = 0;
    while at < members.len() && at < bits.len as usize {
        if bits.get(at) {
            found.push(members[at]);
        }
        at += 1;
    }
    found
}

impl Ears {
    pub fn new(config: &Config, forms: &[Arc<Forms>; 2], genesis_time: u64, attester_slashings_disabled_epoch: u64) -> Ears {
        let mut first = Rules::new(config, &forms[0], genesis_time);
        let mut second = Rules::new(config, &forms[1], genesis_time);
        first.attester_slashings_disabled_epoch = attester_slashings_disabled_epoch;
        second.attester_slashings_disabled_epoch = attester_slashings_disabled_epoch;
        Ears { rules: [first, second], seen: Seen::new() }
    }

    pub fn turn(&mut self, now_ms: u64, final_slot: u64) {
        self.seen.advance(&self.rules[0].clock, now_ms, final_slot);
    }

    pub fn look<S: Shelf>(&self, chain: &Chain<S>, kind: Kind, gloas: bool, bytes: &[u8], now_ms: u64) -> Looked {
        let view = View { rules: if gloas { &self.rules[1] } else { &self.rules[0] }, seen: &self.seen, chain: chain.facts(), known: chain.known(), now_ms: now_ms };
        let sealed = match kind {
            Kind::Payload => match envelope::envelope(view.rules, bytes) {
                Some(sent) => sealed_in(chain.facts(), &sent.block_root),
                None => None,
            },
            _ => None,
        };
        let live = LiveState { state: chain.walker().state(), preset: view.rules.config.preset, finalized_epoch: chain.finalized().epoch, sealed: sealed };
        let look = match kind {
            Kind::Block => {
                let looked = block::look_block(&view, bytes);
                return Looked { look: looked.look, root: looked.root };
            }
            Kind::Aggregate => attestation::look_aggregate(&view, bytes),
            Kind::Attestation(subnet) => attestation::look_attestation(&view, bytes, subnet),
            Kind::SyncMessage(subnet) => sync::look_sync_message(&view, bytes, subnet),
            Kind::Contribution => sync::look_contribution(&view, bytes),
            Kind::Exit => operations::look_exit(&view, &live, bytes),
            Kind::ProposerSlashing => operations::look_proposer_slashing(&view, &live, bytes),
            Kind::AttesterSlashing => operations::look_attester_slashing(&view, &live, bytes),
            Kind::BlsChange => operations::look_bls_change(&view, &live, bytes),
            Kind::Column(subnet) => column::look_column(&view, bytes, subnet),
            Kind::Payload => envelope::look_envelope(&view, &live, bytes),
            Kind::PayloadAttestation => ptc::look_payload_attestation(&view, bytes),
            Kind::Preferences => preferences::look_preferences(&view, bytes),
            Kind::Bid => match bid::wanted(&view.rules.forms, bytes) {
                Some((parent, slot)) if !chain.stands_at(&parent, slot) => Look::Done(Verdict::Ignore("the state of the bid's parent is not at hand")),
                _ => bid::look_bid(&view, &live, bytes),
            },
        };
        Looked { look: look, root: None }
    }

    pub fn look_asked<S: Shelf>(&self, chain: &Chain<S>, envelope: &[u8], root: &Root, slot: u64, now_ms: u64) -> Option<Claim> {
        let view = View { rules: &self.rules[1], seen: &self.seen, chain: chain.facts(), known: chain.known(), now_ms: now_ms };
        let live = LiveState { state: chain.walker().state(), preset: view.rules.config.preset, finalized_epoch: chain.finalized().epoch, sealed: sealed_in(chain.facts(), root) };
        asked::envelope(&view, &live, envelope, root, slot)
    }

    pub fn look_asked_block<S: Shelf>(&self, chain: &Chain<S>, bytes: &[u8], root: &Root, now_ms: u64) -> Option<Claim> {
        let gloas = chain.is_gloas(block_slot(&chain.forms()[0], bytes)?);
        let view = View { rules: &self.rules[gloas as usize], seen: &self.seen, chain: chain.facts(), known: chain.known(), now_ms: now_ms };
        asked::block(&view, bytes, root)
    }

    pub fn settle<S: Shelf>(&mut self, chain: &mut Chain<S>, bytes: &[u8], claim: &Claim, outcome: &Outcome) -> Verdict {
        let verdict = settle(&mut self.seen, claim, outcome);
        if verdict.is_accept() {
            self.count(chain, bytes, &claim.mark);
        }
        verdict
    }

    fn count<S: Shelf>(&self, chain: &mut Chain<S>, bytes: &[u8], mark: &Mark) {
        match mark {
            Mark::Attestation { .. } => {
                if bytes.len() >= DATA_END {
                    drop(chain.vote(&bytes[DATA_AT..DATA_END], &[u64_at(bytes, ATTESTER_AT) as u32]));
                }
            }
            Mark::Aggregate { epoch, data, committee, bits, .. } => {
                let per_epoch = self.rules[0].clock.slots_per_epoch;
                let attesters = match chain.facts().committees_of(&root_at(data.as_slice(), 16), *epoch) {
                    Some(committees) => match committees.committee(per_epoch, u64_at(data.as_slice(), 0), *committee) {
                        Some(members) => those_set(members, bits),
                        None => Vec::new(),
                    },
                    None => Vec::new(),
                };
                drop(chain.vote(data.as_slice(), attesters.as_slice()));
            }
            Mark::AttesterSlashing { validators } => {
                let mut both: Vec<u32> = Vec::with_capacity(validators.len());
                for validator in validators.iter() {
                    both.push(*validator as u32);
                }
                drop(chain.equivocated(both.as_slice()));
            }
            Mark::PayloadAttestation { slot, validator } => {
                if bytes.len() == PAYLOAD_VOTE_BYTES {
                    let vote = PayloadVote { block: root_at(bytes, 8), slot: *slot, present: bytes[48] == 1, available: bytes[49] == 1 };
                    let positions = match chain.known().head.ptc_of(self.rules[1].clock.slots_per_epoch, *slot) {
                        Some(members) => places_of(members, *validator),
                        None => Vec::new(),
                    };
                    drop(chain.payload_vote(&vote, positions.as_slice()));
                }
            }
            _ => {}
        }
    }
}

fn places_of(members: &[u64], validator: u64) -> Vec<u32> {
    let mut found: Vec<u32> = Vec::new();
    let mut at: usize = 0;
    while at < members.len() {
        if members[at] == validator {
            found.push(at as u32);
        }
        at += 1;
    }
    found
}
