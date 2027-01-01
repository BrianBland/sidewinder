use beaconwire::wire::Status;
use gossipsub::Validation;

use crate::node::GOODBYE_SHUTDOWN;
use crate::rangesync::{Command, Judgement, RangeSync, Settings, MOST_WAITING_BYTES};
use crate::sync_tests::{chain_of, ANCHOR};
use crate::tests::{Serve, World};
use crate::{Bounds, Kind, Note, Out, Standing};

struct Rng(u64);

impl Rng {
    fn pick(&mut self, count: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % count
    }
}

fn walk(seed: u64) {
    let mut rng = Rng(seed);
    let bounds = Bounds { most_held: 8, most_held_bytes: 8192, ..Bounds::USUAL };
    let mut w = World::new(&[4; 5], &[(0, 1), (0, 2), (0, 3), (0, 4)], u64::MAX, bounds);
    let head = 96;
    w.now.wall_ms = w.network.slot_start_ms(head);
    let slots: Vec<u64> = (1..=head).filter(|slot| *slot == head || rng.pick(8) != 0).collect();
    let chain = chain_of(&w.network, &slots, seed, ANCHOR, &|_| false);
    let batch_slots = 4 + rng.pick(13);
    let network = w.network.clone();
    let begin = |turn: u64| {
        let mut range = RangeSync::new(Settings {
            network: network.clone(),
            anchor_root: ANCHOR,
            anchor_slot: 0,
            batch_slots,
            columns: Vec::new(),
            most_waiting_bytes: MOST_WAITING_BYTES,
            first_id: turn << 40,
        });
        range.anchor_is_final();
        range
    };
    let mut turn = 1;
    let mut range = begin(turn);
    let mut known: Vec<(u64, Option<Status>, u128)> = Vec::new();
    for peer in 0..5 {
        let end = if peer == 0 { 0 } else if peer == 2 { 64 } else { head };
        w.stores[peer] = chain.iter().filter(|b| b.slot <= end).map(|b| (b.slot, b.block.clone())).collect();
        let last = chain.iter().rev().find(|b| b.slot <= end);
        w.nets[peer].set_status(Standing {
            head_root: last.map_or(ANCHOR, |b| b.root),
            head_slot: last.map_or(0, |b| b.slot),
            finalized_root: ANCHOR,
            finalized_epoch: 0,
            earliest_slot: 0,
        });
    }
    let mut honest = [0; 2];
    let mut accepted = 0;
    let mut gone = false;
    let mut returned = false;
    let mut flooded = false;
    for step in 0..900 {
        w.step_ms = 100 + rng.pick(901);
        if step < 60 {
            let start = rng.pick(head);
            w.stores[3].clear();
            if rng.pick(3) != 0 {
                for b in &chain {
                    if b.slot < start || b.slot > start + 16 {
                        w.stores[3].push((b.slot, b.block.clone()));
                    }
                }
            }
            w.serve[4] = match rng.pick(4) {
                0 => Serve::Whole,
                1 => Serve::Unavailable,
                _ => Serve::Never,
            };
            if step == 8 || rng.pick(8) == 0 {
                let conn = w.conn(4, 0);
                if conn != 0 {
                    w.nets[4].part(conn, GOODBYE_SHUTDOWN, w.now);
                }
            }
            if rng.pick(3) == 0 {
                w.verdicts[0] = if rng.pick(2) == 0 { None } else { Some(Validation::Ignore) };
                for i in 0..20 {
                    let mut bytes = vec![0; 500];
                    bytes[..8].copy_from_slice(&(step * 20u64 + i).to_le_bytes());
                    w.nets[3].publish(Kind::Block, &bytes, w.now);
                }
            }
        } else if step == 60 {
            w.stores[3] = w.stores[1].clone();
            w.serve[4] = Serve::Whole;
            w.verdicts[0] = Some(Validation::Ignore);
        }
        w.turn();
        for peer in 1..=2 {
            let conn = w.conn(0, peer);
            if honest[peer - 1] == 0 {
                honest[peer - 1] = conn;
            }
            assert!(conn == honest[peer - 1], "seed {seed} step {step} lost {peer}");
        }
        gone |= step >= 8 && w.conn(0, 4) == 0;
        returned |= gone && w.conn(0, 4) != 0;
        flooded |= w.nets[0].tally.unheld != 0 || w.nets[0].held_count() == bounds.most_held;
        for note in &w.notes[0] {
            if let Note::BadPeer { conn, what } = note {
                assert!(!honest.contains(conn), "seed {seed} step {step} blamed {conn} for {what}");
            }
        }
        let now = w.now;
        for out in std::mem::take(&mut w.outs[0]) {
            match out {
                Out::Status { conn, status } => learn(&mut known, &mut range, conn, Some(status), None, now.mono_ms),
                Out::Custody { conn, columns, .. } => learn(&mut known, &mut range, conn, None, Some(columns), now.mono_ms),
                Out::Gone { conn } => {
                    known.retain(|(peer, ..)| *peer != conn);
                    range.drop_peer(conn);
                }
                Out::Answered { id, chunks, outcome, .. } => range.answered(id, chunks, outcome, now.mono_ms),
                _ => {}
            }
        }
        for command in range.step(now) {
            match command {
                Command::Ask { id, asked, peer, budget } => {
                    w.nets[0].ask(id, asked, &[peer], &[], budget, now);
                }
                Command::Blame { conn, what } => w.nets[0].blame(conn, what, now),
                Command::Cancel { id } => w.nets[0].cancel(id, now),
            }
        }
        for segment in range.take_segments() {
            for block in &segment.blocks {
                assert!(chain[accepted].root == block.root, "seed {seed} step {step} slot {}", block.slot);
                accepted += 1;
            }
            range.judge(segment.serial, Judgement::Good);
        }
        for index in 0..5 {
            w.notes[index].clear();
            w.outs[index].clear();
            let net = &w.nets[index];
            assert!(net.held_count() <= bounds.most_held && net.held_bytes() <= bounds.most_held_bytes, "seed {seed} step {step}");
            assert!(net.serving_count() <= 256, "seed {seed} step {step}");
        }
        let p = range.progress();
        assert!(p.waiting_bytes <= MOST_WAITING_BYTES && p.open_asks <= 4, "seed {seed} step {step} {p:?}");
        if p.stuck {
            turn += 1;
            assert!(turn < 20, "seed {seed} step {step} is stuck again and again");
            (range, accepted) = (begin(turn), 0);
            for (conn, status, columns) in &known {
                if let Some(status) = status {
                    range.set_peer(*conn, *status, *columns, now.mono_ms);
                }
            }
            continue;
        }
        if step > 60 && p.done && p.confirmed_slot == head && returned && flooded {
            assert!(accepted == chain.len() && honest[0] != 0 && honest[1] != 0 && p.waiting_bytes == 0);
            return;
        }
    }
    panic!("seed {seed} returned {returned} flooded {flooded} {:?}", range.progress());
}

fn learn(known: &mut Vec<(u64, Option<Status>, u128)>, range: &mut RangeSync, conn: u64, status: Option<Status>, columns: Option<u128>, now_ms: u64) {
    let place = known.iter().position(|peer| peer.0 == conn);
    let (_, before, held) = place.map_or((conn, None, 0), |place| known.swap_remove(place));
    let (status, columns) = (status.or(before), columns.unwrap_or(held));
    known.push((conn, status, columns));
    if let Some(status) = status {
        range.set_peer(conn, status, columns, now_ms);
    }
}

#[test]
fn range_sync_on_a_disorderly_wire() {
    let seeds: u64 = std::env::var("SW_WALKS").ok().and_then(|count| count.parse().ok()).unwrap_or(64);
    for seed in 1..=seeds {
        walk(seed);
    }
}
