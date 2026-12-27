use std::sync::Arc;

use beaconstate::Config;
use beaconstate::Fork;
use beaconstate::Forms;
use beaconstate::preset::MINIMAL;
use kzg::Cells;
use kzg::Committer;

use crate::asked;
use crate::batch;
use crate::batch::Factors;
use crate::bits::covers;
use crate::claim::CellClaim;
use crate::claim::Span;
use crate::clock::Clock;
use crate::clock::subnet_of_committee;
use crate::roots;
use crate::rules::Rules;
use crate::wire::CELL_BYTES;

const SLOT: u64 = 9;

fn rules(gloas: bool) -> Rules {
    let mut config = Config::minimal();
    if gloas {
        config.gloas_fork_epoch = 0;
    }
    let forms = Arc::new(Forms::new(&MINIMAL, if gloas { Fork::Gloas } else { Fork::Fulu }));
    Rules::new(&config, &forms, 1_000)
}

fn header(slot: u64, mark: u8) -> Vec<u8> {
    let mut out = vec![0u8; 208];
    out[0..8].copy_from_slice(&slot.to_le_bytes());
    out[8..16].copy_from_slice(&7u64.to_le_bytes());
    out[16] = mark;
    out[80] = 5;
    out
}

fn fulu_sidecar(index: u64, signed_header: &[u8], cells: &[u8], commitments: &[u8], proofs: &[u8]) -> Vec<u8> {
    let fixed = 20 + 208 + 32 * MINIMAL.kzg_commitments_inclusion_proof_depth as usize;
    let mut out = Vec::new();
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&(fixed as u32).to_le_bytes());
    out.extend_from_slice(&((fixed + cells.len()) as u32).to_le_bytes());
    out.extend_from_slice(&((fixed + cells.len() + commitments.len()) as u32).to_le_bytes());
    out.extend_from_slice(signed_header);
    out.resize(fixed, 0);
    out.extend_from_slice(cells);
    out.extend_from_slice(commitments);
    out.extend_from_slice(proofs);
    out
}

fn gloas_sidecar(index: u64, slot: u64, root: &[u8; 32], cells: &[u8], proofs: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(&((56 + cells.len()) as u32).to_le_bytes());
    out.extend_from_slice(&slot.to_le_bytes());
    out.extend_from_slice(root);
    out.extend_from_slice(cells);
    out.extend_from_slice(proofs);
    out
}

fn filled(len: usize, with: u8) -> Vec<u8> {
    vec![with; len]
}

#[test]
fn an_asked_fulu_column_must_fit_the_block_in_every_part() {
    let rules = rules(false);
    let signed = header(SLOT, 1);
    let root = roots::header_root(&rules.zeros, &signed[0..112]);
    let cells = filled(2 * CELL_BYTES, 3);
    let commitments = filled(96, 4);
    let proofs = filled(96, 5);
    let good = fulu_sidecar(6, &signed, &cells, &commitments, &proofs);
    let claim = asked::column(&rules, &good, &root, SLOT, &commitments).unwrap();
    assert_eq!(claim.column, 6);
    assert_eq!(claim.cells.within(&good).unwrap(), cells.as_slice());
    assert_eq!(claim.proofs.within(&good).unwrap(), proofs.as_slice());
    assert_eq!(claim.commitments, commitments);

    let mut other_root = root;
    other_root[31] ^= 1;
    assert!(asked::column(&rules, &good, &other_root, SLOT, &commitments).is_none());
    assert!(asked::column(&rules, &good, &root, SLOT + 1, &commitments).is_none());
    let other_header = fulu_sidecar(6, &header(SLOT, 2), &cells, &commitments, &proofs);
    assert!(asked::column(&rules, &other_header, &root, SLOT, &commitments).is_none());
    let mut changed = commitments.clone();
    changed[95] ^= 1;
    assert!(asked::column(&rules, &good, &root, SLOT, &changed).is_none());
    assert!(asked::column(&rules, &good, &root, SLOT, &commitments[0..48]).is_none());
    assert!(asked::column(&rules, &good, &root, SLOT, &filled(144, 4)).is_none());
    let high = fulu_sidecar(MINIMAL.number_of_columns, &signed, &cells, &commitments, &proofs);
    assert!(asked::column(&rules, &high, &root, SLOT, &commitments).is_none());
    let last = fulu_sidecar(MINIMAL.number_of_columns - 1, &signed, &cells, &commitments, &proofs);
    assert!(asked::column(&rules, &last, &root, SLOT, &commitments).is_some());
    let few_proofs = fulu_sidecar(6, &signed, &cells, &commitments, &proofs[0..48]);
    assert!(asked::column(&rules, &few_proofs, &root, SLOT, &commitments).is_none());
    let few_cells = fulu_sidecar(6, &signed, &cells[0..CELL_BYTES], &commitments, &proofs);
    assert!(asked::column(&rules, &few_cells, &root, SLOT, &commitments).is_none());
    let empty = fulu_sidecar(6, &signed, &[], &[], &[]);
    assert!(asked::column(&rules, &empty, &root, SLOT, &[]).is_none());
    assert!(asked::column(&rules, &good[0..good.len() - 1], &root, SLOT, &commitments).is_none());
    assert!(asked::column(&rules, &good[0..100], &root, SLOT, &commitments).is_none());
    let mut bad_offset = good.clone();
    bad_offset[8] ^= 1;
    assert!(asked::column(&rules, &bad_offset, &root, SLOT, &commitments).is_none());
}

#[test]
fn an_asked_gloas_column_takes_the_commitments_of_its_block() {
    let rules = rules(true);
    let root = [8u8; 32];
    let cells = filled(2 * CELL_BYTES, 3);
    let commitments = filled(96, 4);
    let proofs = filled(96, 5);
    let good = gloas_sidecar(6, SLOT, &root, &cells, &proofs);
    let claim = asked::column(&rules, &good, &root, SLOT, &commitments).unwrap();
    assert_eq!(claim.column, 6);
    assert_eq!(claim.cells.within(&good).unwrap(), cells.as_slice());
    assert_eq!(claim.proofs.within(&good).unwrap(), proofs.as_slice());
    assert_eq!(claim.commitments, commitments);
    assert!(asked::column(&rules, &good, &[9u8; 32], SLOT, &commitments).is_none());
    assert!(asked::column(&rules, &good, &root, SLOT + 1, &commitments).is_none());
    assert!(asked::column(&rules, &good, &root, SLOT, &commitments[0..48]).is_none());
    assert!(asked::column(&rules, &good, &root, SLOT, &filled(144, 4)).is_none());
    let high = gloas_sidecar(MINIMAL.number_of_columns, SLOT, &root, &cells, &proofs);
    assert!(asked::column(&rules, &high, &root, SLOT, &commitments).is_none());
    let few_proofs = gloas_sidecar(6, SLOT, &root, &cells, &proofs[0..48]);
    assert!(asked::column(&rules, &few_proofs, &root, SLOT, &commitments).is_none());
    let empty = gloas_sidecar(6, SLOT, &root, &[], &[]);
    assert!(asked::column(&rules, &empty, &root, SLOT, &[]).is_none());
    assert!(asked::column(&rules, &good[0..good.len() - 1], &root, SLOT, &commitments).is_none());
    let fulu = rules_of_fulu_reading(&good, &root, &commitments);
    assert!(fulu);
}

fn rules_of_fulu_reading(gloas_bytes: &[u8], root: &[u8; 32], commitments: &[u8]) -> bool {
    asked::column(&rules(false), gloas_bytes, root, SLOT, commitments).is_none()
}

fn blob() -> Vec<u8> {
    let mut out = vec![0u8; 4096 * 32];
    for element in 0..4096usize {
        out[32 * element + 30] = (element % 251) as u8;
        out[32 * element + 31] = (element / 251) as u8 + 1;
    }
    out
}

struct Columns {
    messages: Vec<Vec<u8>>,
    commitments: Vec<u8>,
    root: [u8; 32],
}

fn eight_columns(kernel: &Cells) -> Columns {
    let committer = Committer::new();
    let blob = blob();
    let commitment = committer.commit(&blob).unwrap();
    let extended = kernel.extend(&blob).unwrap();
    let proofs = kernel.prove(&committer, &blob).unwrap();
    let mut commitments = Vec::new();
    commitments.extend_from_slice(&commitment);
    commitments.extend_from_slice(&commitment);
    let root = [8u8; 32];
    let mut messages = Vec::new();
    for column in [0usize, 1, 2, 3, 64, 100, 126, 127] {
        let cell = &extended[CELL_BYTES * column..CELL_BYTES * (column + 1)];
        let mut cells = Vec::new();
        cells.extend_from_slice(cell);
        cells.extend_from_slice(cell);
        let mut shown = Vec::new();
        shown.extend_from_slice(&proofs[column]);
        shown.extend_from_slice(&proofs[column]);
        messages.push(gloas_sidecar(column as u64, SLOT, &root, &cells, &shown));
    }
    Columns { messages, commitments, root }
}

fn claims_of(rules: &Rules, columns: &Columns) -> Vec<CellClaim> {
    columns.messages.iter().map(|message| asked::column(rules, message, &columns.root, SLOT, &columns.commitments).unwrap()).collect()
}

fn judged(claims: &[CellClaim], messages: &[Vec<u8>], kernel: &Cells) -> Vec<bool> {
    let pairs: Vec<(&CellClaim, &[u8])> = claims.iter().zip(messages.iter()).map(|(claim, message)| (claim, message.as_slice())).collect();
    batch::cells(&pairs, kernel)
}

#[test]
fn one_bad_column_among_eight_is_found_and_the_others_hold() {
    let rules = rules(true);
    let kernel = Cells::new();
    let mut columns = eight_columns(&kernel);
    let claims = claims_of(&rules, &columns);
    assert_eq!(judged(&claims, &columns.messages, &kernel), vec![true; 8]);
    for claim in claims.iter().zip(columns.messages.iter()) {
        assert!(claim.0.holds(claim.1, &kernel));
    }
    assert_eq!(judged(&claims[0..1], &columns.messages[0..1], &kernel), vec![true]);
    assert_eq!(judged(&[], &[], &kernel), Vec::<bool>::new());

    for bad in [0usize, 3, 7] {
        let kept = columns.messages[bad].clone();
        let at = 56 + 2 * CELL_BYTES - 1;
        columns.messages[bad][at] ^= 1;
        let mut expected = vec![true; 8];
        expected[bad] = false;
        assert_eq!(judged(&claims, &columns.messages, &kernel), expected);
        assert!(!claims[bad].holds(&columns.messages[bad], &kernel));
        columns.messages[bad] = kept;
    }

    let kept = columns.messages[5].clone();
    let proof_at = 56 + 2 * CELL_BYTES;
    let other: Vec<u8> = columns.messages[4][proof_at..proof_at + 48].to_vec();
    columns.messages[5][proof_at..proof_at + 48].copy_from_slice(&other);
    columns.messages[2][60] ^= 1;
    let mut expected = vec![true; 8];
    expected[2] = false;
    expected[5] = false;
    assert_eq!(judged(&claims, &columns.messages, &kernel), expected);
    columns.messages[2][60] ^= 1;
    columns.messages[5] = kept;

    let mut moved = claims_of(&rules, &columns);
    moved[1].column = 2;
    let mut expected = vec![true; 8];
    expected[1] = false;
    assert_eq!(judged(&moved, &columns.messages, &kernel), expected);

    let mut short = claims_of(&rules, &columns);
    short[6].proofs = Span { at: short[6].proofs.at, len: 48 };
    short[0].cells = Span { at: u32::MAX, len: 1 };
    let mut expected = vec![true; 8];
    expected[6] = false;
    expected[0] = false;
    assert_eq!(judged(&short, &columns.messages, &kernel), expected);

    let mut wrong_block = claims_of(&rules, &columns);
    wrong_block[4].commitments[5] ^= 1;
    let mut expected = vec![true; 8];
    expected[4] = false;
    assert_eq!(judged(&wrong_block, &columns.messages, &kernel), expected);
}

#[test]
fn factors_follow_the_seed_and_never_repeat_or_vanish() {
    let mut first = Factors::new([7u8; 32]);
    let mut again = Factors::new([7u8; 32]);
    let mut other = Factors::new([8u8; 32]);
    let drawn = first.draw(9);
    assert_eq!(drawn.len(), 9);
    assert_eq!(drawn, again.draw(9));
    assert_ne!(drawn, other.draw(9));
    let next = first.draw(9);
    assert_ne!(drawn, next);
    assert_eq!(next[0..5], again.draw(5)[..]);
    let mut all = drawn.clone();
    all.extend_from_slice(&next);
    all.extend_from_slice(&first.draw(1000));
    assert!(all.iter().all(|factor| *factor != 0));
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 1018);
    assert!(first.draw(0).is_empty());
}

#[test]
fn what_is_shorter_than_asked_reads_as_nothing_and_stops_nothing() {
    use crate::chain::{Chain, PlainChain, Status};
    use crate::seen::Lists;
    use crate::wire;
    let short = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
    assert!(wire::number(&short, 1) == 0x0908_0706_0504_0302 && wire::number(&short, 2) == 0 && wire::number(&short, usize::MAX) == 0);
    assert!(wire::offset(&short, 5) == 0x0908_0706 && wire::offset(&short, 6) == 0 && wire::root(&short, 0) == [0; 32]);
    assert!(wire::part(&[&short[..]], 0) == &short[..] && wire::part(&[&short[..]], 1).is_empty() && wire::span(&[], 3).is_empty());
    let mut bits = wire::bits_of(&[0xff; 9], 70).unwrap();
    assert!(bits.get(69) && !bits.get(70) && !bits.get(usize::MAX) && bits.count() == 70);
    bits.len = u32::MAX;
    let mut lists = Lists::new();
    lists.add(&bits);
    assert!(!bits.get(1 << 20) && !lists.covered(&bits) && lists.count() == 0);
    let zeros = roots::Zeros::new();
    let one_byte = roots::pair(&zeros.tree(&[roots::chunk_at(&[0xff], 0)], 3), &roots::chunk_of(800));
    assert!(zeros.bitlist(&[0xff], 800, 3) == one_byte && zeros.tree(&[], 99) == [0; 32]);
    let chain = PlainChain::new();
    assert!(chain.status(&[1; 32]) == Status::Unknown && chain.commitments(&[1; 32]).is_none());
    let mut batch = batch::prepare(&[], &mut Factors::new([7; 32]));
    assert!(!batch.one_holds(0) && !batch.holds(&[3, 4]) && batch.holds(&[]));
}

fn partial(bitmap: &[u8], cells: usize, proofs: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for offset in [12, 12 + bitmap.len(), 12 + bitmap.len() + cells * CELL_BYTES] {
        out.extend_from_slice(&(offset as u32).to_le_bytes());
    }
    out.extend_from_slice(bitmap);
    out.extend_from_slice(&filled(cells * CELL_BYTES, 7));
    out.extend_from_slice(&filled(proofs * 48, 9));
    out
}

#[test]
fn a_partial_column_is_read_by_its_bitmap_and_its_header_is_kept_once() {
    use crate::claim::{again, Mark};
    use crate::seen::{Seen, MOST_PARTIAL_HEADERS};
    use crate::wire;
    let bytes = partial(&[0b0010_1101], 3, 3);
    let read = wire::partial_sidecar(&bytes, false, 4, 4096).unwrap();
    assert!(read.bit_count == 5 && read.present == 3 && read.cells.len() == 3 * CELL_BYTES && read.proofs.len() == 144 && read.header.is_none());
    assert!(wire::bit_at(read.bitmap, 0) && !wire::bit_at(read.bitmap, 1) && wire::bit_at(read.bitmap, 3) && !wire::bit_at(read.bitmap, 99));
    assert!(wire::partial_sidecar(&bytes[..bytes.len() - 1], false, 4, 4096).is_none());
    assert!(wire::partial_sidecar(&bytes, true, 4, 4096).is_none() && wire::partial_sidecar(&bytes, false, 4, 4).is_none());
    assert!(wire::partial_sidecar(&partial(&[0], 0, 0), false, 4, 4096).is_none());
    let mut swapped = bytes.clone();
    swapped[4..8].copy_from_slice(&(bytes.len() as u32 + 1).to_le_bytes());
    assert!(wire::partial_sidecar(&swapped, false, 4, 4096).is_none());
    assert!(crate::partial::group(&[1; 32]).unwrap().slot.is_none() && crate::partial::group(&[1; 40]).unwrap().slot == Some(0x0101_0101_0101_0101));
    assert!(crate::partial::group(&[1; 33]).is_none());
    let mut seen = Seen::new();
    for round in 0..MOST_PARTIAL_HEADERS as u8 + 3 {
        seen.mark_partial_header(&[round; 32], 10 + round as u64, &[round; 32], &[round; 48]);
        seen.mark_partial_header(&[round; 32], 99, &[0xee; 32], &[]);
    }
    assert!(seen.partial_headers.len() == MOST_PARTIAL_HEADERS && seen.partial_header(&[2; 32]).is_none());
    let held = seen.partial_header(&[9; 32]).unwrap();
    assert!(held.slot == 19 && held.digest == [9; 32] && held.commitments == [9; 48]);
    let other = Mark::PartialHeader { root: [9; 32], slot: 19, digest: [8; 32], commitments: Vec::new() };
    let same = Mark::PartialHeader { root: [9; 32], slot: 19, digest: [9; 32], commitments: Vec::new() };
    assert!(again(&seen, &other) == crate::verdict::Verdict::Reject(crate::partial::OTHER_HEADER) && again(&seen, &same).is_accept());
    let clock = Clock { genesis_ms: 0, slot_ms: 1_000, disparity_ms: 0, slots_per_epoch: 8 };
    seen.advance(&clock, 0, 40);
    assert!(seen.partial_header(&[30; 32]).is_none() && seen.partial_header(&[31; 32]).is_some());
    seen.mark_partial_header(&[1; 32], 40, &[1; 32], &[]);
    assert!(seen.partial_header(&[1; 32]).is_none());
}

#[test]
fn a_span_never_reads_outside_the_message() {
    let message = [1u8, 2, 3, 4, 5];
    let span = Span::of(&message, &message[1..4], 1).unwrap();
    assert_eq!(span.within(&message).unwrap(), &[2u8, 3, 4]);
    assert!(span.within(&message[0..3]).is_none());
    assert!(Span::of(&message, &message[1..4], 3).is_none());
    assert!(Span::of(&message, &message[0..0], 5).is_some());
    assert!(Span::of(&message, &message[0..0], 6).is_none());
    assert!(Span { at: u32::MAX, len: u32::MAX }.within(&message).is_none());
}

#[test]
fn the_clock_turns_at_the_borders_the_spec_names() {
    let clock = Clock { genesis_ms: 1_000_000, slot_ms: 6_000, disparity_ms: 500, slots_per_epoch: 8 };
    assert!(clock.is_future_slot(10, 1_059_499));
    assert!(!clock.is_future_slot(10, 1_059_500));
    assert!(clock.is_future_slot(0, 999_499));
    assert!(!clock.is_future_slot(0, 999_500));
    assert!(!clock.is_current_slot(10, 1_059_499));
    assert!(clock.is_current_slot(10, 1_059_500));
    assert!(clock.is_current_slot(10, 1_066_500));
    assert!(!clock.is_current_slot(10, 1_066_501));
    assert!(!clock.is_within_epoch(2, 1_095_499));
    assert!(clock.is_within_epoch(2, 1_095_500));
    assert!(clock.is_within_epoch(2, 1_144_500));
    assert!(!clock.is_within_epoch(2, 1_144_501));
    assert!(!clock.is_current_or_previous_epoch(2, 1_095_499));
    assert!(clock.is_current_or_previous_epoch(2, 1_192_500));
    assert!(!clock.is_current_or_previous_epoch(2, 1_192_501));
    assert!(clock.is_current_or_next_slot(11, 1_059_500));
    assert!(!clock.is_current_or_next_slot(12, 1_059_500));
    assert_eq!(clock.epoch_of(23), 2);
    assert_eq!(clock.first_slot(3), 24);
    assert_eq!(clock.decision_slot(0), 0);
    assert_eq!(clock.decision_slot(1), 0);
    assert_eq!(clock.decision_slot(2), 7);
    assert_eq!(clock.decision_slot(3), 15);
    assert_eq!(subnet_of_committee(4, 5, 3, 64), Some(23));
    assert_eq!(subnet_of_committee(64, 31, 63, 64), Some(63));
    assert_eq!(subnet_of_committee(3, 7, 2, 64), Some(23));
    assert_eq!(subnet_of_committee(1, 0, 0, 0), None);
    assert_eq!(subnet_of_committee(u64::MAX, u64::MAX, u64::MAX, 64), Some(0));
}

#[test]
fn a_set_of_bits_is_covered_only_by_a_set_of_its_length_that_holds_all_of_it() {
    assert!(covers(&[0b1011], &[0b0011]));
    assert!(covers(&[0b1011], &[0b1011]));
    assert!(!covers(&[0b1011], &[0b0100]));
    assert!(!covers(&[0b0011], &[0b1011]));
    assert!(covers(&[7, 1 << 63], &[5, 1 << 63]));
    assert!(!covers(&[7, 0], &[5, 1]));
    assert!(!covers(&[7], &[5, 0]));
    assert!(covers(&[], &[]));
}
