use beacon::signature::public_key;
use bls12_381::g1::G1_INFINITY;
use bls12_381::g1::G1Projective;
use bls12_381::g1::g1_add_affine;
use bls12_381::g1::g1_from_affine;
use sha256::sha256;

use crate::chain::Chain;
use crate::chain::Live;
use crate::chain::ValidatorFacts;
use crate::claim::Claim;
use crate::claim::Look;
use crate::claim::claimed;
use crate::claim::Mark;
use crate::claim::SignatureSet;
use crate::epochs::Epochs;
use crate::roots;
use crate::rules::DOMAIN_BEACON_ATTESTER;
use crate::rules::DOMAIN_BEACON_PROPOSER;
use crate::rules::DOMAIN_BLS_TO_EXECUTION_CHANGE;
use crate::rules::DOMAIN_VOLUNTARY_EXIT;
use crate::rules::FAR_FUTURE_EPOCH;
use crate::verdict::MALFORMED;
use crate::verdict::Verdict;
use crate::view::View;
use crate::wire;
use crate::wire::Indexed;

fn point_of(epochs: &Epochs, index: u64, facts: &ValidatorFacts) -> Option<G1Projective> {
    match epochs.keys.point(index) {
        Some(point) => Some(g1_from_affine(&point)),
        None => match public_key(facts.key.as_slice()) {
            Some(point) => Some(g1_from_affine(&point)),
            None => None,
        },
    }
}

fn slashable(facts: &ValidatorFacts, epoch: u64) -> bool {
    !facts.slashed && facts.activation_epoch <= epoch && epoch < facts.withdrawable_epoch
}

fn plain(sets: Vec<SignatureSet>, after: Verdict, mark: Mark) -> Look {
    claimed(Claim { sets: sets, cells: None, after_signatures: after, after_cells: Verdict::Accept, mark: mark })
}

pub fn look_exit<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let signed = match wire::signed_exit(bytes) {
        Some(signed) => signed,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let index = signed.validator_index;
    if view.seen.exit(index) {
        return Look::Done(Verdict::Ignore("already seen voluntary exit for this validator"));
    }
    if rules.clock.is_future_epoch(signed.epoch, view.now_ms) {
        return Look::Done(Verdict::Ignore("voluntary exit epoch is in the future"));
    }
    let facts = match live.validator(index) {
        Some(facts) => facts,
        None => return Look::Done(Verdict::Reject("validator index out of range")),
    };
    let epoch = live.epoch();
    if facts.exit_epoch != FAR_FUTURE_EPOCH {
        return Look::Done(Verdict::Ignore("validator has already initiated exit"));
    }
    if !(facts.activation_epoch <= epoch && epoch < facts.exit_epoch) {
        return Look::Done(Verdict::Reject("validator is not active"));
    }
    if (epoch as u128) < (facts.activation_epoch as u128) + (rules.config.shard_committee_period as u128) {
        return Look::Done(Verdict::Reject("validator has not been active long enough"));
    }
    if live.pending_balance_to_withdraw(index) != 0 {
        return Look::Done(Verdict::Ignore("validator has pending partial withdrawals"));
    }
    let reason = "invalid voluntary exit signature";
    let head = &view.known.head;
    let key = match point_of(head, index, &facts) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let domain = head.domain_with(&DOMAIN_VOLUNTARY_EXIT, &rules.config.capella_fork_version);
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&roots::exit_root(signed.epoch, index), &domain), signature: wire::signature(signed.signature, 0), reason: reason });
    plain(sets, Verdict::Accept, Mark::Exit { validator: index })
}

pub fn look_proposer_slashing<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let slashing = match wire::proposer_slashing(bytes) {
        Some(slashing) => slashing,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let index = slashing.first.proposer_index;
    if view.seen.proposer_slashing(index) {
        return Look::Done(Verdict::Ignore("already seen proposer slashing for this proposer"));
    }
    if slashing.first.slot != slashing.second.slot {
        return Look::Done(Verdict::Reject("header slots do not match"));
    }
    if slashing.first.proposer_index != slashing.second.proposer_index {
        return Look::Done(Verdict::Reject("header proposer indices do not match"));
    }
    if slashing.first.bytes == slashing.second.bytes {
        return Look::Done(Verdict::Reject("headers are not different"));
    }
    let facts = match live.validator(index) {
        Some(facts) => facts,
        None => return Look::Done(Verdict::Reject("proposer index out of range")),
    };
    if !slashable(&facts, live.epoch()) {
        return Look::Done(Verdict::Reject("proposer is not slashable"));
    }
    let reason = "invalid proposer slashing signature";
    let head = &view.known.head;
    let key = match point_of(head, index, &facts) {
        Some(key) => key,
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(2);
    let headers = [slashing.first, slashing.second];
    let mut at: usize = 0;
    while at < 2 {
        let domain = head.domain(&DOMAIN_BEACON_PROPOSER, rules.clock.epoch_of(headers[at].slot));
        let object = roots::header_root(&rules.zeros, headers[at].bytes);
        sets.push(SignatureSet { key: key, message: roots::signing_root(&object, &domain), signature: wire::signature(headers[at].signature, 0), reason: reason });
        at += 1;
    }
    plain(sets, Verdict::Accept, Mark::ProposerSlashing { validator: index })
}

fn sorted_set(indexed: &Indexed) -> bool {
    let count = indexed.count();
    if count == 0 {
        return false;
    }
    let mut at: usize = 1;
    while at < count {
        if indexed.index(at - 1) >= indexed.index(at) {
            return false;
        }
        at += 1;
    }
    true
}

fn common(first: &Indexed, second: &Indexed) -> Vec<u64> {
    let mut left: Vec<u64> = Vec::with_capacity(first.count());
    let mut at: usize = 0;
    while at < first.count() {
        left.push(first.index(at));
        at += 1;
    }
    left.sort_unstable();
    let mut right: Vec<u64> = Vec::with_capacity(second.count());
    at = 0;
    while at < second.count() {
        right.push(second.index(at));
        at += 1;
    }
    right.sort_unstable();
    let mut out: Vec<u64> = Vec::new();
    let mut one: usize = 0;
    let mut two: usize = 0;
    while one < left.len() && two < right.len() {
        if left[one] < right[two] {
            one += 1;
        } else if left[one] > right[two] {
            two += 1;
        } else {
            if out.is_empty() || out[out.len() - 1] != left[one] {
                out.push(left[one]);
            }
            one += 1;
            two += 1;
        }
    }
    out
}

fn in_range<L: Live>(live: &L, indexed: &Indexed) -> bool {
    let count = live.validator_count();
    let mut at: usize = 0;
    while at < indexed.count() {
        if indexed.index(at) >= count {
            return false;
        }
        at += 1;
    }
    true
}

fn indexed_set<L: Live>(rules: &crate::rules::Rules, head: &Epochs, live: &L, indexed: &Indexed, reason: &'static str) -> Option<SignatureSet> {
    if !sorted_set(indexed) {
        return None;
    }
    let mut total = G1_INFINITY;
    let mut at: usize = 0;
    while at < indexed.count() {
        let index = indexed.index(at);
        let point = match head.keys.point(index) {
            Some(point) => point,
            None => public_key(live.validator(index)?.key.as_slice())?,
        };
        total = g1_add_affine(&total, &point);
        at += 1;
    }
    let domain = head.domain(&DOMAIN_BEACON_ATTESTER, indexed.data.target_epoch);
    let object = roots::data_root(&rules.zeros, indexed.data.bytes);
    Some(SignatureSet { key: total, message: roots::signing_root(&object, &domain), signature: wire::signature(indexed.signature, 0), reason: reason })
}

pub fn look_attester_slashing<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8]) -> Look {
    let rules = view.rules;
    if !rules.clock.is_future_epoch(rules.attester_slashings_disabled_epoch, view.now_ms) {
        return Look::Done(Verdict::Ignore("attester slashings are disabled"));
    }
    let slashing = match wire::attester_slashing(bytes, rules.bit_limit()) {
        Some(slashing) => slashing,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let both = common(&slashing.first, &slashing.second);
    let mut fresh = false;
    let mut at: usize = 0;
    while at < both.len() {
        if !view.seen.attester_slashing(both[at]) {
            fresh = true;
        }
        at += 1;
    }
    if !fresh {
        return Look::Done(Verdict::Ignore("all attester slashing indices already seen"));
    }
    let one = &slashing.first.data;
    let two = &slashing.second.data;
    let double = one.bytes != two.bytes && one.target_epoch == two.target_epoch;
    let surround = one.source_epoch < two.source_epoch && two.target_epoch < one.target_epoch;
    if !double && !surround {
        return Look::Done(Verdict::Reject("attestation data is not slashable"));
    }
    let head = &view.known.head;
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(2);
    if !in_range(live, &slashing.first) {
        return Look::Done(Verdict::Reject("validator index out of range in indexed attestation 1"));
    }
    let first_reason = "invalid indexed attestation 1";
    match indexed_set(rules, head, live, &slashing.first, first_reason) {
        Some(set) => sets.push(set),
        None => return Look::Done(Verdict::Reject(first_reason)),
    }
    let mut after = Verdict::Accept;
    let second_reason = "invalid indexed attestation 2";
    if !in_range(live, &slashing.second) {
        after = Verdict::Reject("validator index out of range in indexed attestation 2");
    } else {
        match indexed_set(rules, head, live, &slashing.second, second_reason) {
            Some(set) => sets.push(set),
            None => after = Verdict::Reject(second_reason),
        }
    }
    if after.is_accept() {
        let epoch = live.epoch();
        let mut any = false;
        at = 0;
        while at < both.len() {
            if let Some(facts) = live.validator(both[at]) {
                if slashable(&facts, epoch) {
                    any = true;
                }
            }
            at += 1;
        }
        if !any {
            after = Verdict::Reject("no slashable validators in intersection");
        }
    }
    plain(sets, after, Mark::AttesterSlashing { validators: both })
}

pub fn look_bls_change<C: Chain, L: Live>(view: &View<C>, live: &L, bytes: &[u8]) -> Look {
    let rules = view.rules;
    let signed = match wire::signed_bls_change(bytes) {
        Some(signed) => signed,
        None => return Look::Done(Verdict::Reject(MALFORMED)),
    };
    let index = signed.validator_index;
    if view.seen.bls_change(index) {
        return Look::Done(Verdict::Ignore("already seen BLS to execution change for this validator"));
    }
    if rules.clock.is_future_epoch(rules.config.capella_fork_epoch, view.now_ms) {
        return Look::Done(Verdict::Ignore("current epoch is pre-capella"));
    }
    let facts = match live.validator(index) {
        Some(facts) => facts,
        None => return Look::Done(Verdict::Reject("validator index out of range")),
    };
    if facts.credentials[0] != 0 {
        return Look::Done(Verdict::Reject("validator does not have BLS withdrawal credentials"));
    }
    if facts.credentials[1..32] != sha256(signed.from_key)[1..32] {
        return Look::Done(Verdict::Reject("pubkey does not match validator withdrawal credentials"));
    }
    let reason = "invalid BLS to execution change signature";
    let key = match public_key(signed.from_key) {
        Some(point) => g1_from_affine(&point),
        None => return Look::Done(Verdict::Reject(reason)),
    };
    let head = &view.known.head;
    let domain = head.domain_with(&DOMAIN_BLS_TO_EXECUTION_CHANGE, &rules.config.genesis_fork_version);
    let object = roots::bls_change_root(&rules.zeros, signed.message);
    let mut sets: Vec<SignatureSet> = Vec::with_capacity(1);
    sets.push(SignatureSet { key: key, message: roots::signing_root(&object, &domain), signature: wire::signature(signed.signature, 0), reason: reason });
    plain(sets, Verdict::Accept, Mark::BlsChange { validator: index })
}
