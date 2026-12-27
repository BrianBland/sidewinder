use beacon::signature::compressed;
use beacon::signature::hash_to_curve;
use bls12_381::g2::g2_affine_from_compressed;
use bls12_381::g2::g2_from_affine;
use bls12_381::g2::g2_mul_u64;
use bls12_381::g2::g2_to_affine;

use crate::batch;
use crate::batch::Factors;
use crate::chain::BuilderFacts;
use crate::chain::Live;
use crate::chain::ValidatorFacts;
use crate::claim::Look;
use crate::claim::settle;
use crate::model::GENESIS_MS;
use crate::model::HEAD_SLOT;
use crate::model::SLOT_MS;
use crate::model::SLOTS;
use crate::model::VALIDATORS;
use crate::model::World;
use crate::model::secret;
use crate::model::world;
use crate::operations;
use crate::rules::FAR_FUTURE_EPOCH;
use crate::seen::Seen;
use crate::verdict::MALFORMED;
use crate::verdict::Verdict;
use crate::view::View;

const NOW_MS: u64 = GENESIS_MS + HEAD_SLOT * SLOT_MS;
const STATE_EPOCH: u64 = 100;

struct Table {
    epoch: u64,
    facts: Vec<ValidatorFacts>,
    pending: Vec<u64>,
}

impl Live for Table {
    fn epoch(&self) -> u64 {
        self.epoch
    }

    fn validator_count(&self) -> u64 {
        self.facts.len() as u64
    }

    fn validator(&self, index: u64) -> Option<ValidatorFacts> {
        self.facts.get(index as usize).copied()
    }

    fn pending_balance_to_withdraw(&self, index: u64) -> u64 {
        self.pending[index as usize]
    }

    fn finalized_epoch(&self) -> u64 {
        0
    }

    fn builder_count(&self) -> u64 {
        0
    }

    fn builder(&self, _index: u64) -> Option<BuilderFacts> {
        None
    }

    fn builder_pending(&self, _index: u64) -> u64 {
        0
    }
}

fn table() -> Table {
    let active = ValidatorFacts { key: [0u8; 48], credentials: [0u8; 32], slashed: false, activation_epoch: 0, exit_epoch: FAR_FUTURE_EPOCH, withdrawable_epoch: FAR_FUTURE_EPOCH };
    Table { epoch: STATE_EPOCH, facts: vec![active; VALIDATORS as usize], pending: vec![0; VALIDATORS as usize] }
}

fn signed_by(signers: &[u64], root: &[u8; 32]) -> [u8; 96] {
    let total: u64 = signers.iter().map(|signer| secret(*signer)).sum();
    compressed(&g2_to_affine(&g2_mul_u64(&g2_from_affine(&hash_to_curve(root)), total)))
}

fn exit_bytes(epoch: u64, validator: u64, signature: &[u8; 96]) -> Vec<u8> {
    let mut out = Vec::with_capacity(112);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&validator.to_le_bytes());
    out.extend_from_slice(signature);
    out
}

fn judge_exit(world: &World, seen: &mut Seen, live: &Table, epoch: u64, validator: u64, signer: u64) -> Verdict {
    let unsigned = exit_bytes(epoch, validator, &[0u8; 96]);
    let root = {
        let view = View { rules: &world.rules, seen: seen, chain: &world.chain, known: &world.known, now_ms: NOW_MS };
        match operations::look_exit(&view, live, &unsigned) {
            Look::Done(verdict) => return verdict,
            Look::Claim(claim) => claim.sets[0].message,
        }
    };
    let bytes = exit_bytes(epoch, validator, &signed_by(&[signer], &root));
    let claim = {
        let view = View { rules: &world.rules, seen: seen, chain: &world.chain, known: &world.known, now_ms: NOW_MS };
        match operations::look_exit(&view, live, &bytes) {
            Look::Done(verdict) => return verdict,
            Look::Claim(claim) => claim,
        }
    };
    let claims = [claim];
    let outcomes = batch::outcomes(&claims, &[bytes.as_slice()], None, &mut Factors::new([3u8; 32]));
    settle(seen, &claims[0], &outcomes[0])
}

#[test]
fn an_exit_passes_from_the_first_epoch_the_validator_may_leave() {
    let world = world();
    let period = world.rules.config.shard_committee_period;
    assert!(period > 1 && period < STATE_EPOCH);
    let current = HEAD_SLOT / SLOTS;
    let mut live = table();
    live.facts[1].activation_epoch = STATE_EPOCH - period;
    live.facts[2].activation_epoch = STATE_EPOCH - period + 1;
    live.facts[3].activation_epoch = STATE_EPOCH + 1;
    live.facts[4].exit_epoch = STATE_EPOCH + 5;
    live.pending[5] = 1;
    live.facts[6].activation_epoch = STATE_EPOCH;
    live.facts[7].activation_epoch = STATE_EPOCH - period - 1;
    let mut seen = Seen::new();
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 2, 2), Verdict::Reject("validator has not been active long enough"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 6, 6), Verdict::Reject("validator has not been active long enough"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 3, 3), Verdict::Reject("validator is not active"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 4, 4), Verdict::Ignore("validator has already initiated exit"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 5, 5), Verdict::Ignore("validator has pending partial withdrawals"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current + 1, 1, 1), Verdict::Ignore("voluntary exit epoch is in the future"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, VALIDATORS, 1), Verdict::Reject("validator index out of range"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 1, 8), Verdict::Reject("invalid voluntary exit signature"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 1, 1), Verdict::Accept);
    assert_eq!(judge_exit(&world, &mut seen, &live, current, 1, 1), Verdict::Ignore("already seen voluntary exit for this validator"));
    assert_eq!(judge_exit(&world, &mut seen, &live, current - 1, 7, 7), Verdict::Accept);
    assert_eq!(judge_exit(&world, &mut seen, &live, 0, 0, 0), Verdict::Accept);
    let view = View { rules: &world.rules, seen: &seen, chain: &world.chain, known: &world.known, now_ms: NOW_MS };
    match operations::look_exit(&view, &live, &exit_bytes(current, 9, &[0u8; 96])[0..111]) {
        Look::Done(verdict) => assert_eq!(verdict, Verdict::Reject(MALFORMED)),
        Look::Claim(_) => panic!("a short exit became a claim"),
    }
}

#[derive(Clone)]
struct Votes {
    indices: Vec<u64>,
    source: u64,
    target: u64,
    mark: u8,
}

fn indexed_bytes(votes: &Votes, signature: &[u8; 96]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&228u32.to_le_bytes());
    out.extend_from_slice(&17u64.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&[votes.mark; 32]);
    out.extend_from_slice(&votes.source.to_le_bytes());
    out.extend_from_slice(&[0x51u8; 32]);
    out.extend_from_slice(&votes.target.to_le_bytes());
    out.extend_from_slice(&[votes.mark; 32]);
    out.extend_from_slice(signature);
    for index in &votes.indices {
        out.extend_from_slice(&index.to_le_bytes());
    }
    out
}

fn slashing_bytes(first: &Votes, second: &Votes, signatures: &[[u8; 96]; 2]) -> Vec<u8> {
    let one = indexed_bytes(first, &signatures[0]);
    let two = indexed_bytes(second, &signatures[1]);
    let mut out = Vec::new();
    out.extend_from_slice(&8u32.to_le_bytes());
    out.extend_from_slice(&(8 + one.len() as u32).to_le_bytes());
    out.extend_from_slice(&one);
    out.extend_from_slice(&two);
    out
}

fn judge_slashing(world: &World, seen: &mut Seen, live: &Table, first: &Votes, second: &Votes, signers: [&[u64]; 2]) -> Verdict {
    let unsigned = slashing_bytes(first, second, &[[0u8; 96]; 2]);
    let roots: Vec<[u8; 32]> = {
        let view = View { rules: &world.rules, seen: seen, chain: &world.chain, known: &world.known, now_ms: NOW_MS };
        match operations::look_attester_slashing(&view, live, &unsigned) {
            Look::Done(verdict) => return verdict,
            Look::Claim(claim) => claim.sets.iter().map(|set| set.message).collect(),
        }
    };
    let mut signatures = [[0u8; 96]; 2];
    for (at, root) in roots.iter().enumerate() {
        signatures[at] = signed_by(signers[at], root);
    }
    let bytes = slashing_bytes(first, second, &signatures);
    let claim = {
        let view = View { rules: &world.rules, seen: seen, chain: &world.chain, known: &world.known, now_ms: NOW_MS };
        match operations::look_attester_slashing(&view, live, &bytes) {
            Look::Done(verdict) => return verdict,
            Look::Claim(claim) => claim,
        }
    };
    let claims = [claim];
    let outcomes = batch::outcomes(&claims, &[bytes.as_slice()], None, &mut Factors::new([4u8; 32]));
    settle(seen, &claims[0], &outcomes[0])
}

fn votes(indices: &[u64], source: u64, target: u64, mark: u8) -> Votes {
    Votes { indices: indices.to_vec(), source: source, target: target, mark: mark }
}

#[test]
fn two_votes_are_slashable_when_they_share_a_target_or_the_first_surrounds_the_second() {
    let world = world();
    let live = table();
    let not_slashable = Verdict::Reject("attestation data is not slashable");
    let rows: [(u64, u64, u8, u64, u64, u8, Verdict); 10] = [
        (1, 2, 7, 1, 2, 7, not_slashable),
        (1, 2, 7, 1, 2, 8, Verdict::Accept),
        (0, 2, 7, 1, 2, 7, Verdict::Accept),
        (1, 4, 7, 2, 3, 8, Verdict::Accept),
        (1, 4, 7, 2, 3, 7, Verdict::Accept),
        (2, 3, 7, 1, 4, 8, not_slashable),
        (1, 4, 7, 1, 3, 8, not_slashable),
        (1, 2, 7, 3, 4, 8, not_slashable),
        (1, 4, 7, 2, 5, 8, not_slashable),
        (1, 3, 7, 2, 4, 8, not_slashable),
    ];
    for (at, row) in rows.iter().enumerate() {
        let mut seen = Seen::new();
        let first = votes(&[3, 11, 40], row.0, row.1, row.2);
        let second = votes(&[11, 40, 77], row.3, row.4, row.5);
        let verdict = judge_slashing(&world, &mut seen, &live, &first, &second, [&[3, 11, 40], &[11, 40, 77]]);
        assert_eq!(verdict, row.6, "row {}", at);
        assert_eq!(seen.attester_slashing(11) && seen.attester_slashing(40), row.6 == Verdict::Accept, "row {}", at);
        assert!(!seen.attester_slashing(3) && !seen.attester_slashing(77), "row {}", at);
    }
}

#[test]
fn a_slashing_needs_both_signatures_sorted_voters_and_someone_left_to_slash() {
    let world = world();
    let mut live = table();
    let first = votes(&[3, 11, 40], 1, 4, 7);
    let second = votes(&[11, 40, 77], 2, 3, 8);
    let mut seen = Seen::new();
    assert_eq!(judge_slashing(&world, &mut seen, &live, &first, &second, [&[3, 11], &[11, 40, 77]]), Verdict::Reject("invalid indexed attestation 1"));
    assert_eq!(judge_slashing(&world, &mut seen, &live, &first, &second, [&[3, 11, 40], &[11, 40]]), Verdict::Reject("invalid indexed attestation 2"));
    assert_eq!(judge_slashing(&world, &mut seen, &live, &votes(&[11, 3, 40], 1, 4, 7), &second, [&[3, 11, 40], &[11, 40, 77]]), Verdict::Reject("invalid indexed attestation 1"));
    assert_eq!(judge_slashing(&world, &mut seen, &live, &first, &votes(&[11, 11, 40], 2, 3, 8), [&[3, 11, 40], &[11, 11, 40]]), Verdict::Reject("invalid indexed attestation 2"));
    assert_eq!(judge_slashing(&world, &mut seen, &live, &votes(&[11, VALIDATORS], 1, 4, 7), &second, [&[11], &[11, 40, 77]]), Verdict::Reject("validator index out of range in indexed attestation 1"));
    assert!(!seen.attester_slashing(11) && !seen.attester_slashing(40));
    live.facts[11].slashed = true;
    live.facts[40].withdrawable_epoch = STATE_EPOCH;
    assert_eq!(judge_slashing(&world, &mut seen, &live, &first, &second, [&[3, 11, 40], &[11, 40, 77]]), Verdict::Reject("no slashable validators in intersection"));
    live.facts[40].withdrawable_epoch = STATE_EPOCH + 1;
    assert_eq!(judge_slashing(&world, &mut seen, &live, &first, &second, [&[3, 11, 40], &[11, 40, 77]]), Verdict::Accept);
    assert_eq!(judge_slashing(&world, &mut seen, &live, &first, &second, [&[3, 11, 40], &[11, 40, 77]]), Verdict::Ignore("all attester slashing indices already seen"));
    let wider = votes(&[11, 40, 41, 77], 2, 3, 8);
    assert_eq!(judge_slashing(&world, &mut seen, &live, &votes(&[3, 11, 40, 41], 1, 4, 7), &wider, [&[3, 11, 40, 41], &[11, 40, 41, 77]]), Verdict::Accept);
    assert!(seen.attester_slashing(41));
}

#[test]
fn a_point_of_the_curve_outside_the_subgroup_is_no_signature() {
    let mut on_curve = 0;
    for mark in 1..=80u8 {
        let mut bytes = [0u8; 96];
        bytes[0] = 0x80 | if mark % 2 == 0 { 0x20 } else { 0 };
        bytes[95] = mark;
        bytes[47] = mark / 3;
        if g2_affine_from_compressed(&bytes).is_some() {
            on_curve += 1;
            assert!(batch::signature_point(&bytes).is_none(), "x = {}", mark);
        }
    }
    assert!(on_curve >= 20, "only {} points on the curve", on_curve);
    let real = signed_by(&[5], &[9u8; 32]);
    assert!(batch::signature_point(&real).is_some());
    let mut nothing = [0u8; 96];
    nothing[0] = 0xc0;
    assert!(g2_affine_from_compressed(&nothing).is_some());
    assert!(batch::signature_point(&nothing).is_none());
}

#[test]
fn a_batch_of_any_size_finds_exactly_the_sets_that_do_not_hold() {
    use bls12_381::g1::g1_from_affine;
    use bls12_381::g1::g1_mul_u64;
    use bls12_381::g1::G1_GENERATOR;
    let set = |signer: u64, message: u8, by: u64| crate::claim::SignatureSet {
        key: g1_mul_u64(&g1_from_affine(&G1_GENERATOR), secret(signer)),
        message: [message; 32],
        signature: signed_by(&[by], &[message; 32]),
        reason: "bad",
    };
    for count in [1u64, 7, 8, 9, 20] {
        let good: Vec<crate::claim::SignatureSet> = (0..count).map(|at| set(at, (at % 3) as u8, at)).collect();
        assert!(batch::verify(&good, &mut Factors::new([count as u8; 32])).iter().all(|holds| *holds), "{count}");
        for bad in [0, count / 2, count - 1] {
            let mut sets = good.clone();
            sets[bad as usize] = set(bad, 1, bad + 1);
            let held = batch::verify(&sets, &mut Factors::new([bad as u8; 32]));
            assert!(held.iter().enumerate().all(|(at, holds)| *holds == (at as u64 != bad)), "{count} {bad}");
        }
    }
    let mut swapped = vec![set(1, 5, 2), set(2, 5, 1)];
    swapped.extend((3..12).map(|at| set(at, 5, at)));
    let held = batch::verify(&swapped, &mut Factors::new([3; 32]));
    assert!(!held[0] && !held[1] && held[2..].iter().all(|holds| *holds));
}
